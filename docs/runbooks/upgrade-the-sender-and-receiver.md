---
type: Runbook
title: Upgrade the sender and receiver
description: Bring a new wd2l release into both enclaves, verify it offline, install it and restart both sides without losing events.
tags: [wd2l, runbook, sender, receiver, upgrade, release]
status: draft
---

# Upgrade the sender and receiver

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None if you follow the order. The prep steps restart nothing. The only downtime is the clean stop and start in step 7.
**Proven:** steps 1 to 8 ran on 2026-12-10, from 1.4.0rc1 to 1.4.1rc2. They ran again on 2026-12-11, from 1.4.1rc2 to 1.5.0rc1.
Steps 1 to 9 ran on 2026-12-11, from 1.5.0rc1 to 1.5.0rc2. The dashboard was replaced over REST, not by the browser steps.
All three runs used containers: a pair and a single box.
Native RPM hosts were not run. Nor were the rule 11 test or the single-box rules edit.

An upgrade has two halves. The first half needs no downtime: verify the release, install the packages and, on container hosts, load the image. Nothing restarts. The second half is the clean stop and start, in the order that loses nothing. A package upgrade does not restart wd2l, so the old code keeps running until you do the second half.
If the release changed the SIEM content, step 9 installs it last.

## When to use it

Use it when the project issues a new release and the change record says to install it. This also covers a patch release.

Don't use it to go back to an older version. See [Roll back an upgrade](roll-back-an-upgrade.md). Don't use it to move a host from native units to containers. See [Move a native host to containers](move-a-native-host-to-containers.md).

## Before you start

You need `sudo` on the log server in Enclave 1 and on the receiver host in Enclave 2. A single box is one host that runs both the sender and the receiver. On a single box, do both sides' work on that host.

Have these in hand on each host:

* every file of the release, carried into the enclave. That means each file `SHA256SUMS` names, plus `SHA256SUMS` and `SHA256SUMS.sigstore.json`. Take the files for other platforms too, because the checks read them all. With fewer files, the checksum, manifest and source checks fail.
* `cosign.pub`, from a trusted channel and not only the copy attached to the release.
* cosign, as a binary from your approved software source or as the saved `hi/cosign` image.
* `git`, from the host's own repositories. Container hosts also need `jq` and `skopeo`.
* the architecture of each host: `amd64` for `x86_64`, or `arm64` for `aarch64` (`uname -m`).
* a window agreed with the other enclave's team, as in [Stop, start and restart](stop-start-and-restart.md).

Then check what runs now:

```bash
rpm -qa 'wd2l*' | sort
systemctl is-active wd2l-sender wd2l-receiver     # a pair: one is inactive on each host. A single box: both active
sudo find /etc/wd2l -name '*.rpmnew'              # note these now, so a new one stands out later
```

Then read the "Upgrading" section of the new release's notes. It names the versions that can upgrade directly, release candidates too. For an earlier version, it says which older notes to follow first.

**Stop if** that section doesn't name the version you run. First read the older notes it points to, in order.

## Steps

### 1. Read the release notes first

The notes say what changed and how to upgrade. They also say whether the settings, the wire format, the auditd rules or the SIEM content changed. Find them in the release, or in `docs/releases/<version>.md`.

Look for these five things:

* a change to `/etc/wd2l/*.env` settings, which you must apply by hand;
* a change to the auditd rules in `/usr/share/wd2l/audit/`;
* a change to the SIEM content, such as alerts, indexes or the dashboard, which step 9 installs;
* a need to restart `wd2l-capture` or the NIC units (see step 7);
* a change to the wire version. If one ever changes, update the receiver first. The receiver drops frames of a version it doesn't know.

**You should see:** a statement of what changed. For 1.4.0 it says the settings, the wire format, the auditd rules and the SIEM content are those of 1.3.0.
**Stop if:** a change needs a decision you can't make. Ask the level 2 engineering team. See [If something goes wrong](#if-something-goes-wrong).

### 2. Verify the release offline (both hosts)

Verify before you install anything. This proves every file is the one the release workflow built and signed.

First check that the release's key is the one you trust:

```bash
cmp cosign.pub <trusted copy of cosign.pub>     # no output: the two keys match
```

If cosign runs from the saved image, it only sees files in the folder you run it in. So run the checks in the release folder, with the key there.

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
**Stop if:** `cmp` shows a difference, any line says `FAIL`, or the exit status is not 0. Do not install. Go to [If something goes wrong](#if-something-goes-wrong).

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

RPM file names write a release candidate with a dot before `rc`. So 1.4.1rc2 is `1.4.1.rc2` in an RPM name. The other release files have no dot, and `rpm -qa` shows `1.4.1~rc2`. In these commands, `<rpm version>` is the form in the RPM file names.

On the log server in Enclave 1:

```bash
sudo dnf upgrade ./wd2l-<rpm version>-1.el10.noarch.rpm ./wd2l-sender-<rpm version>-1.el10.noarch.rpm
```

On the receiver host in Enclave 2:

```bash
sudo dnf upgrade ./wd2l-<rpm version>-1.el10.noarch.rpm ./wd2l-receiver-<rpm version>-1.el10.noarch.rpm
```

On a single box, install all three packages in one command:

```bash
sudo dnf upgrade ./wd2l-<rpm version>-1.el10.noarch.rpm ./wd2l-sender-<rpm version>-1.el10.noarch.rpm ./wd2l-receiver-<rpm version>-1.el10.noarch.rpm
```

Use the `el9` files on RHEL 9. On a host that sets `localpkg_gpgcheck=1`, `dnf` refuses these RPMs, because they aren't GPG-signed. Once step 2 has passed, add `--nogpgcheck` with the security owner's approval.

Then check what changed:

```bash
rpm -qa 'wd2l*' | sort
sudo find /etc/wd2l -name '*.rpmnew'
sudo rpm -V wd2l wd2l-sender    # receiver host: wd2l wd2l-receiver. Single box: all three
```

`rpm -V` needs `sudo`. Without it, you get false "missing … Permission denied" lines. It exits non-zero when you edited a file, which is normal.

**You should see:** the new version on every `wd2l*` package. `rpm -V` prints only the `/etc/wd2l` files you edited. Edited files stay. The packaged copy is put beside them as `.rpmnew`.
**Stop if:** a `.rpmnew` file is new and the release notes say a setting changed. Compare the two files, and put the new options into the file you keep, before you restart.

### 5. Compare the auditd rules (both hosts)

The release can change the rules that record who changes wd2l. Compare the packaged rules with the installed ones.

**On a pair,** use `log-server.rules` on the log server and `receiver.rules` on the receiver:

```bash
diff <(grep -vE '^\s*(#|$)' /usr/share/wd2l/audit/receiver.rules | sort -u) <(sudo grep -vE '^\s*(#|$)' /etc/audit/rules.d/wd2l.rules | sort -u)
```

On a container host, repeat it for the Quadlet rules, with `receiver-quadlet.rules` or `log-server-quadlet.rules` against `/etc/audit/rules.d/wd2l-quadlet.rules`.

**On a single box,** each installed file holds both roles' rules. A one-role compare shows false differences. So compare each installed file with both packaged files together:

```bash
diff <(grep -hvE '^\s*(#|$)' /usr/share/wd2l/audit/log-server.rules /usr/share/wd2l/audit/receiver.rules | sort -u) <(sudo grep -vE '^\s*(#|$)' /etc/audit/rules.d/wd2l.rules | sort -u)
```

On a container host, repeat it for the Quadlet rules:

```bash
diff <(grep -hvE '^\s*(#|$)' /usr/share/wd2l/audit/log-server-quadlet.rules /usr/share/wd2l/audit/receiver-quadlet.rules | sort -u) <(sudo grep -vE '^\s*(#|$)' /etc/audit/rules.d/wd2l-quadlet.rules | sort -u)
```

**You should see:** no output, which means the files match.

If they differ on a pair, copy the packaged file over the installed one and reload. This is the receiver's command:

```bash
sudo cp /usr/share/wd2l/audit/receiver.rules /etc/audit/rules.d/wd2l.rules && sudo augenrules --load
```

If they differ on a single box, never copy one role's file over the installed one. That deletes the other role's rules. Edit the installed file instead:

* add each line the compare marks with `<`;
* ask level 2 about a line marked `>`, which is only in your file.

Then run `sudo augenrules --load`.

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

This is the only part with downtime.

Check for a backlog before you stop anything. Events already waiting make the soak check harder to read. On the receiver host, count the spooled batches:

```bash
sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l
```

In the SIEM, check the lag:

```
index=enclave1 earliest=-15m
| eval e1_s=wd2l_tx_time-_time, link_ms=(wd2l_rx_time-wd2l_tx_time)*1000, siem_s=_indextime-wd2l_rx_time
| stats median(e1_s) perc95(e1_s) median(link_ms) max(link_ms) median(siem_s) perc95(siem_s) by host
```

A count of 0 is right. Delays should be at your site's usual values. [Measuring delays](../operations/operations.md#measuring-delays) says what is healthy. If events are waiting, see [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md) first.

Note the time and fault status now, to compare in step 8. A host can have an alarm before you start.

```
index=wd2l sourcetype=wd2l:health type=health component=receiver earliest=-5m | table _time host time_status time_reason fault_status fault_detail
```

That runbook's [Before you start](stop-start-and-restart.md#before-you-start) asks you to mute three alerts. Do that first, because its numbered steps don't repeat it. It also says what to do if you can't.

Then follow [Stop, start and restart the sender and receiver](stop-start-and-restart.md), steps 1 to 10, for the whole system. In short, hold the aggregator, stop the sender, stop the receiver, start the receiver, start the sender, release the aggregator.

This order also puts the receiver on the new code before the sender. Both sides speak wire version 1, so either could go alone. If you ever upgrade one side alone, do the receiver first.

A package upgrade restarts nothing, and these steps leave `wd2l-capture` and the NIC units running. So those keep their old scripts and settings. Restart them only when the release notes say so.

**You should see:** the checks in that runbook pass, including `boot <B> after stream <old id> (last seq <N>)` on the sender.
**Stop if:** events are waiting before you stop, or that runbook tells you to stop. Go to [If something goes wrong](#if-something-goes-wrong).

### 8. Run the soak check

A soak check looks for slow problems that the first minutes don't show. Run it right after step 7 and again at the next [daily health check](daily-health-check.md).

In each search, replace `<N>` with the minutes since step 7 began. An older start picks up records from before the upgrade.

Records that should not be there:

```
index=wd2l sourcetype=wd2l:health earliest=-<N>m type IN (gap, stream_lost, stream_missing, sender_boot_reset, gaps_forgotten) | stats count by host type
```

Time, fault and reconcile records:

```
index=wd2l sourcetype=wd2l:health earliest=-<N>m type=time_status | table _time host time_status time_reason
index=wd2l sourcetype=wd2l:health earliest=-<N>m type=fault | table _time host fault_status fault_rule fault_detail
index=wd2l sourcetype=wd2l:health earliest=-<N>m type=reconcile | table _time host stream balanced cut gaps_open gaps_forgotten events_delivered
```

The latest receiver health, and events per host:

```
index=wd2l sourcetype=wd2l:health earliest=-5m type=health component=receiver | stats latest(time_status) as time latest(fault_status) as fault latest(clock_offset_s) as offset latest(forgotten_gap_events) as forgotten latest(records_unrouted) as unrouted latest(events_delivered) as delivered by host
index=enclave1 earliest=-<N>m | stats count by host
```

**You should see:**

* no rows from the first search;
* `time` and `fault` both `ok`, and the newest `time_status` and `fault` rows `ok` too;
* `forgotten` and `unrouted` at 0, and `offset` within a few milliseconds of 0;
* `delivered` growing, and every expected host in `index=enclave1`;
* reconcile records that show `balanced`.

A time alarm that was there before, with the same reason, isn't from the upgrade. Compare with your notes from step 7.

The new run has no reconcile record until about an hour after step 7. Check it then, or at the next daily health check.

**Stop if:** any of those fail, apart from that earlier time alarm. A rule 11 row needs the test below first.

**Rule 11** reads "the capture archive isn't being written". One false alarm is known, just after a receiver restart (issue #313). It is that false alarm only if all three are true:

* it was raised within a few seconds of the first heartbeat after the restart. The new `stream_start` record shows when that was;
* it cleared by itself within about a minute, so a later `fault` row shows `ok`;
* the archive then stays current, as this search shows.

```
index=wd2l sourcetype=wd2l:health type=health component=receiver earliest=-5m | table _time archive_age_s
```

`archive_age_s` should be under 15 on every row. Run the search again a few minutes later. If any test fails, treat the fault as real: stop, check `wd2l-capture` and the disk, and call level 2.

### 9. Install the new SIEM content (Enclave 2 SIEM)

Do this only when the release notes say the SIEM content changed. Wait for a clean soak check, so a failed upgrade leaves the SIEM as it was. Until you do, the dashboard and alerts may misread what the new release records.

The new files are on the receiver host, in `/usr/share/wd2l/splunk/`. The receiver package puts them there, on both install types. For another SIEM, make the same changes in your own content.

For Splunk, as in the [receiver guide](../deployment/receiver.md#example-splunk):

* `savedsearches.conf` holds the alerts and the daily report.
  1. Keep a copy of your old file.
  2. Compare your old file with the old release's file. That is `deploy/receiver/splunk/savedsearches.conf` in the old source bundle:

     ```bash
     git clone wd2l-<old version>-source.bundle wd2l-old && git -C wd2l-old checkout v<old version>
     ```

  3. Carry over each difference you want into the new file. Examples are alert actions, index names and `disabled = 0` lines from muting.
  4. Put the new file in `$SPLUNK_HOME/etc/apps/wd2l/local/`. Make Splunk's user its owner, with mode 600.
  5. Restart Splunk.
* `wd2l-health-dashboard.json` is the dashboard. Replace the old one in place. "Create new" would leave the old dashboard beside the new one.
  1. Open `wd2l_state_of_health`.
  2. Choose **Edit**, then **Source**.
  3. Save a copy of the old source.
  4. Paste the new file over the old source, and save.

  If you have no dashboard yet, see [Building it in your SIEM](../operations/state-of-health.md#building-it-in-your-siem).
* For any other file the notes name, compare it with yours first. Your `inputs.conf` holds your tokens, so never copy over it.

A SIEM restart cuts the receiver off for a short time. Expect one `HEC unreachable` error in the receiver's log. Expect a brief rule 10 fault too. Both end when the SIEM is back.

Then, on the receiver host, check that the spool is empty:

```bash
sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l     # 0
```

If it stays above 0, see [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).

> **Not yet proven.** The dashboard's browser steps have not been run. The test SIEM got the new dashboard through its REST API. Call level 2 before you use those steps for the first time.

**You should see:** the new dashboard shows data. Each alert is enabled, with your actions on it. The spool count is 0.
**Stop if** you aren't allowed to change SIEM content. Ask your SIEM admin to do this step, and note it in the change record.

## Check it worked

Each host runs the new version:

```bash
rpm -qa 'wd2l*' | sort
sudo podman ps --format '{{.Names}} {{.Image}}'            # container hosts: the new image
journalctl -u wd2l-receiver --since -10min -o cat | grep -E 'loaded state|capturing on|not confirmed|"level": "ERROR"| ERROR |Traceback'
journalctl -u wd2l-sender --since -10min -o cat | grep -E 'boot |"level": "ERROR"| ERROR |Traceback'
```

In the SIEM, every record carries `version`:

```
index=wd2l (sourcetype=wd2l:health OR sourcetype=wd2l:sender:health) earliest=-5m | stats latest(version) by host component
```

**You should see:** the new version on both sides, no `not confirmed` warning and no line marked `ERROR`. The soak check of step 8 is clean.
The search looks for the log level, because every sender counter line names `send_errors`.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `verify-release` prints `FAIL`, or `sha256sum -c` fails | A file is missing, damaged or changed, or the wrong `cosign.pub` | Do not install. Carry in every release file again, with `cosign.pub` from a trusted channel. If it fails again, call level 2 |
| The two digests in step 3 differ | The wrong platform's tar, or a damaged copy | Check `<arch>`. Load the right tar again. Do not run that image |
| `dnf` refuses the RPMs | `localpkg_gpgcheck=1` on the host | After step 2 passes, use `--nogpgcheck` with the security owner's approval |
| A new `.rpmnew` file appears | The release changed a packaged setting | Compare it with your edited file. Put the new options into the file you keep |
| The sender or receiver won't start after step 7 | A setting the new release needs, or a wrong `Image=` | Read `journalctl -u <unit> -b`. Check the `Image=` line and `podman images`. Roll back if you can't fix it quickly |
| `gap`, `stream_lost`, `stream_missing` or `sender_boot_reset` in the soak check | The clean stop and start went wrong | Use the table in [Stop, start and restart](stop-start-and-restart.md#if-something-goes-wrong) |
| A rule 11 fault: "the capture archive isn't being written" | A known false alarm (issue #313), or the capture really isn't writing | Apply the three tests in step 8. If one fails, stop, check `wd2l-capture` and call level 2 |

To go back to the old version, see [Roll back an upgrade](roll-back-an-upgrade.md).

## Call level 2

Call the level 2 engineering team when:

* verification fails twice;
* a unit won't start on the new version and you can't see why;
* the soak check shows a `gap`, or a fault that no runbook explains;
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
