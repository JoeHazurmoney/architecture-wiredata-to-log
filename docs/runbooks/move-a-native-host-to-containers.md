---
type: Runbook
title: Move a native host to containers
description: Switch the sender or the receiver on a host from the native RPM units to the container (Quadlet) units, including the audit file unlock a formerly native host needs.
tags: [wd2l, runbook, sender, receiver, containers, quadlet, migration]
status: draft
---

# Move a native host to containers

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, from native RPM to container (Quadlet).
**Events at risk:** None if you follow the order and use the clean stop and start. The move restarts the service.

wd2l can run from the release's container image instead of as a native service. The move swaps one systemd unit for another with the same name, and both read the same settings file. A host that ran natively first has audit files that are append-only. SELinux can't relabel an append-only file, so the container's first start fails unless you unlock them first. Use the container or the native unit on a host, never both.

## When to use it

Use it when the change record says a host moves to containers. Do the log server and the receiver host one at a time, or in one window.

Don't use it to upgrade. See [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md). Don't use it on a host with no Podman 4.4 or later. A host installed by hand needs the host pieces first. Install the RPMs, as the [log server guide](../deployment/log-server.md#moving-a-manual-install-to-the-rpms) or the [receiver guide](../deployment/receiver.md#moving-a-manual-install-to-the-rpms) says. Or follow the host steps of those guides.

## Before you start

You need `sudo` on the host, and a window agreed with the other enclave's team. Have the release's files for the version the host runs now, plus `cosign.pub` from a trusted channel.

Check these on the host:

```bash
cat /etc/redhat-release                        # RHEL 9.2 or later, or RHEL 10
podman --version                               # 4.4 or later
rpm -q wd2l wd2l-sender wd2l-receiver          # the host's role package is installed
grep -- --chrony-addr /etc/wd2l/*.env          # the option is there: the image has no chronyc
chronyc -h 127.0.0.1 tracking                  # as a normal user: chronyd answers on 127.0.0.1:323
ls -dZ /var/lib/wd2l /var/lib/wd2l/pcap        # container_file_t, and on the receiver netutils_tmp_t
```

If you installed the packages recently, the `wd2l` RPM has labeled `/var/lib/wd2l` for containers. On the receiver host, the `wd2l-receiver` RPM labeled the archive.

**Stop if:**

* Podman is older than 4.4, or the OS is older than RHEL 9.2;
* `--chrony-addr` is missing from the env file;
* chronyd doesn't answer. Check `cmdport` in `/etc/chrony.conf`.

These stay on the host as native units and don't change:

* the egress and capture NIC units, and nftables;
* the tcpdump archive and its prune timer;
* the audit seal timer and the auditd rules;
* chrony.

## Steps

### 1. Verify the release and load the image

The unit runs a specific image, and Podman never pulls it (`Pull=never`). Verify the release and load your platform's image. Use steps 2 and 3 of [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md#2-verify-the-release-offline-both-hosts). Note the image's digest.

```bash
sudo podman image inspect --format '{{.Digest}}' ghcr.io/joehazurmoney/wd2l:<version>
```

**You should see:** the same digest as `jq -r '.image.platforms.<arch>' wd2l-<version>-release-manifest.json`.
**Stop if:** they differ.

### 2. Stop the native units cleanly

The move is a restart, so use the clean stop. Follow [Stop, start and restart the sender and receiver](stop-start-and-restart.md). Run steps 1 to 3 for the log server, and steps 1 to 4 for the receiver host.

You can move the receiver alone and stop only `wd2l-receiver`. That is the "receiver process only" case. The capture and the sender keep running. The restart then shows as a gap, which a replay fills.

Don't start anything yet. The container's start replaces step 6 or 7 of that runbook.

**You should see:** `systemctl is-active wd2l-sender wd2l-receiver` shows `inactive` for the unit you stopped.

### 3. Switch the receiver to the container unit (Enclave 2 receiver host)

This turns off the native unit, installs the Quadlet unit and names the verified image. The native `wd2l-capture` unit keeps running.

```bash
sudo systemctl disable --now wd2l-receiver.service 2>/dev/null   # the native unit, if it was on
sudo cp /usr/share/wd2l/quadlet/wd2l-receiver.container /etc/containers/systemd/
sudo sed -i 's|^Image=.*|Image=ghcr.io/joehazurmoney/wd2l@<digest from step 1>|' \
  /etc/containers/systemd/wd2l-receiver.container
sudo cp /usr/share/wd2l/audit/receiver-quadlet.rules /etc/audit/rules.d/wd2l-quadlet.rules
sudo augenrules --load
```

Naming the digest is the choice for strict change control. The shipped file names the tag, which also works if the image is loaded under it.

**You should see:** `grep '^Image=' /etc/containers/systemd/wd2l-receiver.container` shows your digest. `augenrules --load` prints no warnings.

### 4. Unlock the audit files (a formerly native host)

The audit seal timer made every audit file append-only. SELinux can't relabel an append-only file. Podman relabels `/var/log/wd2l` only while the directory isn't labeled for containers yet. That is at the first start, and again after a `restorecon` or a full relabel. Do this in the planned window, before the start. Write it in the change record, because it changes protected audit files.

```bash
sudo sh -c 'chattr -a /var/log/wd2l/audit-*.jsonl'   # root expands the glob
```

**You should see:** no output. `lsattr /var/log/wd2l/audit-*.jsonl` (as root) shows no `a` flag.
If a first start already failed with `PermissionError` on an `audit-*.jsonl`, a file was still append-only. Unlock as above and start again. Podman relabels the files then.

### 5. Start the receiver and seal the audit files again

Reload systemd so the generator makes the unit, then start it. A Quadlet unit isn't "enabled". Its `[Install]` section takes effect at `daemon-reload`, so it starts at every boot from then on.

```bash
sudo systemctl daemon-reload && sudo systemctl start wd2l-receiver
sudo systemctl start wd2l-audit-seal.service          # the files are append-only again
journalctl -u wd2l-receiver -f
```

**You should see:** `loaded state for … streams` and `capturing on ens256`, and no `not confirmed` warning. `wd2l-audit-seal.service` returns with no error.
**Stop if:** the unit fails. Go to [If something goes wrong](#if-something-goes-wrong).

### 6. Switch the sender to the container unit (Enclave 1 log server)

Do this only after the receiver is up and capturing. It is the same as step 3, with the sender's names. Step 4 applies here too.

```bash
sudo systemctl disable --now wd2l-sender.service 2>/dev/null   # the native unit, if it was on
sudo cp /usr/share/wd2l/quadlet/wd2l-sender.container /etc/containers/systemd/
sudo sed -i 's|^Image=.*|Image=ghcr.io/joehazurmoney/wd2l@<digest from step 1>|' \
  /etc/containers/systemd/wd2l-sender.container
sudo cp /usr/share/wd2l/audit/log-server-quadlet.rules /etc/audit/rules.d/wd2l-quadlet.rules
sudo augenrules --load
sudo sh -c 'chattr -a /var/log/wd2l/audit-*.jsonl'
sudo systemctl daemon-reload && sudo systemctl start wd2l-sender
sudo systemctl start wd2l-audit-seal.service
journalctl -u wd2l-sender -n 5 --no-pager
```

**You should see:** `boot <B> after stream <old id> (last seq <N>)`. Only heartbeats flow so far.

### 7. Finish the stop and start

Run steps 8 to 10 of [Stop, start and restart](stop-start-and-restart.md) for the sides you moved. Confirm the heartbeats, release the aggregator and check the SIEM. Then turn the alerts back on.

## Check it worked

On each moved host:

```bash
systemctl is-active wd2l-receiver                     # or wd2l-sender
sudo podman ps --format '{{.Names}} {{.Image}}'       # the image you named
sudo podman top wd2l-receiver user huser              # wd2l wd2l (use wd2l-sender on the log server)
sudo podman top wd2l-receiver args                    # the options from the env file
ls -dZ /var/lib/wd2l /var/lib/wd2l/pcap               # container_file_t, and on the receiver netutils_tmp_t
ls -lt /var/lib/wd2l/pcap | head -3                   # receiver: host tcpdump still writes a new file
sudo -u wd2l wd2l-audit-report verify --dir /var/log/wd2l
```

**You should see:** the unit `active`, and the container running your image. The user is `wd2l wd2l`. The options match the env file. Host tcpdump still writes the archive. The audit chain verifies. In the SIEM, the checks of step 10 in the stop and start runbook pass.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `PermissionError` on an `audit-*.jsonl` in the journal | A file is still append-only | Run step 4 again, then start the unit |
| `ls -dZ` doesn't show `container_file_t` or `netutils_tmp_t` | The host ran an older Quadlet with `:z`, or files came from a backup | `sudo restorecon -RF /var/lib/wd2l`, then check again |
| The time alarm says "unavailable" | The container can't reach chronyd | As a normal user, `chronyc -h 127.0.0.1 tracking`. Check `cmdport` in `/etc/chrony.conf` |
| The native unit and the container unit both exist for the host | The native unit was not disabled in step 3 or 6 | Use one, never both. Run `sudo systemctl disable --now wd2l-receiver.service` (or `wd2l-sender`), then `daemon-reload` and start |
| The receiver can't verify the SIEM's certificate | The image has no CA bundle | `receiver.env` must keep `--hec-ca /etc/wd2l/siem-ca.pem` |
| `gap`, `stream_lost`, `stream_missing` or `sender_boot_reset` | The stop and start went wrong | Use the table in [Stop, start and restart](stop-start-and-restart.md#if-something-goes-wrong) |

> **Not yet proven.** Moving a host back from the container units to the native units. No document describes it. The native unit and the generated unit share a name. It is unknown how to switch back. It is also unknown what happens to the audit files and labels. Don't try it on your own. Call level 2.

## Call level 2

Call the level 2 engineering team when:

* the container won't start and the table doesn't explain it;
* the audit chain fails `verify` after the move;
* the move has to be undone;
* any record from the stop and start table stays after the restart.

Send them:

* this runbook's name and the step you reached;
* the host's role, the wd2l version and the image digest;
* the exact commands and their output, including `ls -dZ` and `lsattr`;
* `journalctl -u wd2l-receiver` or `-u wd2l-sender` lines for the time range;
* the output of `sudo podman top` for the unit.

## Related

* [Containers: the sender and receiver under systemd (Quadlet)](../deployment/containers.md): the whole procedure, SELinux, FIPS and signals.
* [ADR-0005: Quadlet](../decisions/0005-quadlet.md): why the units share the native names.
* [Planned downtime](../operations/planned-downtime.md): the order of the stop and start.
* [Design: deployment and packaging](../design/10-deployment-and-packaging.md) and [security and hardening](../design/11-security-and-hardening.md).
* [Stop, start and restart](stop-start-and-restart.md), [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md) and [Back up and rebuild a host](back-up-and-rebuild-a-host.md).
