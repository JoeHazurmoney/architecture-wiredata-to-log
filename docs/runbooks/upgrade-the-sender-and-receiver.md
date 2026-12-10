---
type: Runbook
title: Upgrade the sender and receiver
description: Bring a new wd2l release into both enclaves, verify it offline, install it and restart both sides without losing events.
tags: [wd2l, runbook, sender, receiver, upgrade, release]
status: stable
---

# Upgrade the sender and receiver

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None if you follow the order. The prep steps restart nothing. The only downtime is the clean stop and start in step 7.

An upgrade has two halves. The first half needs no downtime: verify the release, install the packages and, on container hosts, load the image. Nothing restarts. The second half is the clean stop and start, in the order that loses nothing. A package upgrade does not restart wd2l, so the old code keeps running until you do the second half.

## When to use it

Use it when the project issues a new release and the change record says to install it. This also covers a patch release.

Don't use it to go back to an older version. See [Roll back an upgrade](roll-back-an-upgrade.md). Don't use it to move a host from native units to containers. See [Move a native host to containers](move-a-native-host-to-containers.md).

## Before you start

You need `sudo` on the log server in Enclave 1 and on the receiver host in Enclave 2. Have these in hand on each host:

* the release's files, carried into the enclave: the RPMs, the image tar for your platform, `SHA256SUMS`, `SHA256SUMS.sigstore.json`, the release manifest and `wd2l-<version>-verify-release.py`;
* `cosign.pub`, from a trusted channel and not only the copy attached to the release;
* cosign, as a binary from your approved software source or as the saved `hi/cosign` image. `git` is needed too, from the host's own repositories;
* the architecture of each host: `amd64` for `x86_64`, or `arm64` for `aarch64` (`uname -m`);
* a window agreed with the other enclave's team, as in [Stop, start and restart](stop-start-and-restart.md).

Then check what runs now:

```bash
rpm -qa 'wd2l*' | sort
systemctl is-active wd2l-sender wd2l-receiver     # each host shows its own unit; the other says inactive
```

**Stop if** a host runs a version more than one release behind. Read the notes of every release in between, in order. The 1.4.0 notes say this too: "From earlier releases: follow the 1.3.0 notes, then the above."

## Steps

### 1. Read the release notes first

The notes say what changed and how to upgrade. They also say whether the settings, the wire format, the auditd rules or the SIEM content changed. Find them in the release, or in `docs/releases/<version>.md`.

Look for these four things:

* a change to `/etc/wd2l/*.env` settings, which you must apply by hand;
* a change to the auditd rules in `/usr/share/wd2l/audit/`;
* a change to the SIEM content, such as alerts, indexes or the dashboard;
* a change to the wire version. If one ever changes, update the receiver first. The receiver drops frames of a version it doesn't know.

**You should see:** a statement of what changed. For 1.4.0 it says the settings, the wire format, the auditd rules and the SIEM content are those of 1.3.0.
**Stop if:** a change needs a decision you can't make. Ask the level 2 engineering team. See [If something goes wrong](#if-something-goes-wrong).

### 2. Verify the release offline (both hosts)

Verify before you install anything. This proves every file is the one the release workflow built and signed.

One step, with the script every release ships. If cosign runs from the saved image, add `--cosign ~/bin/cosign`.

```bash
python3 wd2l-<version>-verify-release.py --key cosign.pub --image-tar wd2l-<version>-image-<arch>-oci.tar
```

Or one check at a time, which is the way for a host without an image tar:

```bash
cosign verify-blob --key cosign.pub --insecure-ignore-tlog --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c SHA256SUMS
```

**You should see:** the script prints one line for each of five checks and exits 0. The checks are the signature on `SHA256SUMS`, every checksum, the manifest, the source bundle's tag and the image tar's signature. With the manual commands, `Verified OK` and a checksum line saying `OK` for every file.
The cosign warning "Skipping tlog verification" is expected, because our signatures don't go to a public log.
**Stop if:** any line says `FAIL`, or the exit status is not 0. Do not install. Go to [If something goes wrong](#if-something-goes-wrong).

### 3. Load the image and check its digest (container hosts only)

The image tar holds your platform's image with its signatures. Skip this step on native RPM hosts.

```bash
tar -xf wd2l-<version>-image-<arch>-oci.tar
sudo skopeo copy oci:wd2l-oci containers-storage:ghcr.io/joehazurmoney/wd2l:<version>
sudo podman image inspect --format '{{.Digest}}' ghcr.io/joehazurmoney/wd2l:<version>
jq -r '.image.platforms.<arch>' wd2l-<version>-release-manifest.json     # the same digest
rm -rf wd2l-oci
```

**You should see:** the two digests are the same string, `sha256:…`.
**Stop if:** they differ. Do not point the unit at that image.

### 4. Install the packages (both hosts, container and native)

The RPMs hold the code, the units, the scripts and the Quadlet templates. On a container host, the image runs the code. The units and scripts around it still come from the RPM.

On the log server in Enclave 1:

```bash
sudo dnf upgrade ./wd2l-<version>-1.el10.noarch.rpm ./wd2l-sender-<version>-1.el10.noarch.rpm
```

On the receiver host in Enclave 2:

```bash
sudo dnf upgrade ./wd2l-<version>-1.el10.noarch.rpm ./wd2l-receiver-<version>-1.el10.noarch.rpm
```

Use the `el9` files on RHEL 9. On a host that sets `localpkg_gpgcheck=1`, `dnf` refuses these RPMs, because they aren't GPG-signed. Once step 2 has passed, add `--nogpgcheck` with the security owner's approval.

Then check what changed:

```bash
rpm -qa 'wd2l*' | sort
sudo find /etc/wd2l -name '*.rpmnew'
rpm -V wd2l wd2l-sender         # on the receiver host: wd2l wd2l-receiver
```

**You should see:** the new version on every `wd2l*` package. `rpm -V` prints only the `/etc/wd2l` files you edited. Edited files stay. The packaged copy is put beside them as `.rpmnew`.
**Stop if:** a `.rpmnew` file is new and the release notes say a setting changed. Compare the two files, and put the new options into the file you keep, before you restart.

### 5. Compare the auditd rules (both hosts)

The release can change the rules that record who changes wd2l. Compare the packaged rules with the installed ones. Use `log-server.rules` on the log server and `receiver.rules` on the receiver.

```bash
diff <(grep -vE '^\s*(#|$)' /usr/share/wd2l/audit/receiver.rules | sort -u) <(sudo grep -vE '^\s*(#|$)' /etc/audit/rules.d/wd2l.rules | sort -u)
```

On a container host, repeat it for the Quadlet rules, with `receiver-quadlet.rules` or `log-server-quadlet.rules` against `/etc/audit/rules.d/wd2l-quadlet.rules`.

**You should see:** no output, which means the files match.
If they differ, copy the packaged file over the installed one and reload:

```bash
sudo cp /usr/share/wd2l/audit/receiver.rules /etc/audit/rules.d/wd2l.rules && sudo augenrules --load
```

### 6. Point the unit at the new image (container hosts only)

The unit's `Image=` line names the image Podman runs. The RPM never edits the copy in `/etc/containers/systemd/`, so you change it. Name the digest from step 3, for strict change control. Run this on each container host, on the unit files that exist there.

Some release notes also say to copy the new `.container` file over yours first. Do that only when the notes say so. For the receiver, the copy is `sudo cp /usr/share/wd2l/quadlet/wd2l-receiver.container /etc/containers/systemd/`. For the sender, use `wd2l-sender.container`. Then set `Image=` as below.

```bash
for f in /etc/containers/systemd/wd2l-*.container; do
  sudo sed -i 's|^Image=.*|Image=ghcr.io/joehazurmoney/wd2l@<digest from step 3>|' "$f"
  grep '^Image=' "$f"
done
sudo systemctl daemon-reload
systemctl is-active wd2l-sender wd2l-receiver
```

**You should see:** each file shows the new `Image=` line. The running units are still `active`, on the old image. Nothing has restarted.

### 7. Stop and start each side, in order (both hosts)

This is the only part with downtime. Follow [Stop, start and restart the sender and receiver](stop-start-and-restart.md), steps 1 to 10, for the whole system. In short, hold the aggregator, stop the sender, stop the receiver, start the receiver, start the sender, release the aggregator.

This order also puts the receiver on the new code before the sender. Both sides speak wire version 1, so either could go alone. If you ever upgrade one side alone, do the receiver first.

**You should see:** the checks in that runbook pass, including `boot <B> after stream <old id> (last seq <N>)` on the sender.
**Stop if:** that runbook tells you to stop. Go to [If something goes wrong](#if-something-goes-wrong).

### 8. Run the soak check

A soak check looks for slow problems that the first minutes don't show. Run it right after step 7 and again at the next [daily health check](daily-health-check.md). In each search, set `earliest` to cover the time since step 7 began.

Records that should not be there:

```
index=wd2l sourcetype=wd2l:health earliest=-2h type IN (gap, stream_lost, stream_missing, sender_boot_reset, gaps_forgotten) | stats count by host type
```

Time, fault and reconcile records:

```
index=wd2l sourcetype=wd2l:health earliest=-2h type=time_status | table _time host time_status time_reason
index=wd2l sourcetype=wd2l:health earliest=-2h type=fault | table _time host fault_status fault_rule fault_detail
index=wd2l sourcetype=wd2l:health earliest=-2h type=reconcile | table _time host stream balanced cut gaps_open gaps_forgotten events_delivered
```

The latest receiver health, and events per host:

```
index=wd2l sourcetype=wd2l:health earliest=-5m type=health component=receiver | stats latest(time_status) as time latest(fault_status) as fault latest(clock_offset_s) as offset latest(forgotten_gap_events) as forgotten latest(records_unrouted) as unrouted latest(events_delivered) as delivered by host
index=enclave1 earliest=-2h | stats count by host
```

**You should see:** no rows from the first search. `time` and `fault` are `ok`. `forgotten` and `unrouted` are 0. `offset` is within a few milliseconds of 0. `delivered` grows. Every expected host appears in `index=enclave1`. Reconcile records show `balanced`.
**Stop if:** any of those fail. Version 1.4.0 removed two false rule 11 alarms ("archive not written") after a restart. In 1.4.0 or later, treat a rule 11 fault as real.

## Check it worked

Each host runs the new version:

```bash
rpm -qa 'wd2l*' | sort
sudo podman ps --format '{{.Names}} {{.Image}}'            # container hosts: the new image
journalctl -u wd2l-receiver --since -10min -o cat | grep -iE 'loaded state|capturing|not confirmed|error|version'
journalctl -u wd2l-sender --since -10min -o cat | grep -iE 'boot |error|version'
```

In the SIEM, every record carries `version`:

```
index=wd2l (sourcetype=wd2l:health OR sourcetype=wd2l:sender:health) earliest=-5m | stats latest(version) by host component
```

**You should see:** the new version on both sides, no `not confirmed` warning and no `error`. The soak check of step 8 is clean.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `verify-release` prints `FAIL`, or `sha256sum -c` fails | A file was damaged or changed in transit, or the wrong `cosign.pub` | Do not install. Carry the release in again, with `cosign.pub` from a trusted channel. If it fails again, call level 2 |
| The two digests in step 3 differ | The wrong platform's tar, or a damaged copy | Check `<arch>`. Load the right tar again. Do not run that image |
| `dnf` refuses the RPMs | `localpkg_gpgcheck=1` on the host | After step 2 passes, use `--nogpgcheck` with the security owner's approval |
| A new `.rpmnew` file appears | The release changed a packaged setting | Compare it with your edited file. Put the new options into the file you keep |
| The sender or receiver won't start after step 7 | A setting the new release needs, or a wrong `Image=` | Read `journalctl -u <unit> -b`. Check the `Image=` line and `podman images`. Roll back if you can't fix it quickly |
| `gap`, `stream_lost`, `stream_missing` or `sender_boot_reset` in the soak check | The clean stop and start went wrong | Use the table in [Stop, start and restart](stop-start-and-restart.md#if-something-goes-wrong) |

To go back to the old version, see [Roll back an upgrade](roll-back-an-upgrade.md).

## Call level 2

Call the level 2 engineering team when:

* verification fails twice;
* a unit won't start on the new version and you can't see why;
* the soak check shows a `gap` or a fault that the stop and start runbook doesn't explain;
* you need to roll back.

Send them:

* this runbook's name and the step you reached;
* the old and the new version, and the host's role and install type;
* the exact commands and their output, including the `verify-release` lines;
* `journalctl` lines for `wd2l-sender` or `wd2l-receiver` with a time range around the restart;
* the stream ids from the `stream_end` and `stream_start` records.

## Related

* [Releasing wd2l](../supply-chain/releasing.md#bringing-a-release-into-an-enclave): what a release holds and how to verify each part.
* [Containers: upgrade and roll back](../deployment/containers.md#upgrade-and-roll-back) and [bring the image in](../deployment/containers.md#bring-the-image-in-offline).
* [Log server guide](../deployment/log-server.md) and [receiver guide](../deployment/receiver.md): the RPM install.
* [Planned downtime](../operations/planned-downtime.md): the order of the stop and start.
* [Release 1.4.0 notes](../releases/1.4.0.md): an example of the notes to read.
* [Design: deployment and packaging](../design/10-deployment-and-packaging.md).
* [Stop, start and restart](stop-start-and-restart.md), [Roll back an upgrade](roll-back-an-upgrade.md) and [Daily health check](daily-health-check.md).
