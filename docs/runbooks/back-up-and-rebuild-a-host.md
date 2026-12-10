---
type: Runbook
title: Back up and rebuild a host
description: What to back up on the log server and the receiver host, and how to rebuild a lost host from the release and that backup.
tags: [wd2l, runbook, sender, receiver, backup, rebuild]
status: draft
---

# Back up and rebuild a host

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** The backup itself, none. During a rebuild, events sent while the receiver is down are lost to Enclave 2. A lost capture archive can't be replayed.

wd2l keeps little on a host. The release rebuilds the code, the units and the scripts. What you must back up is what you added: the settings, the tokens, the state files, the audit files and the container unit. This runbook lists them, shows how to copy them and gives the rebuild order. Much of the restore side has not been proven, and the page says where.

## When to use it

Use the backup part on a schedule set by your site. Use it also after any change to `/etc/wd2l`, a token or a unit. Use the backup part also before work that could wipe `/var/lib` or `/var/log`. Use the rebuild part when a host is lost, or when you replace its disk or its hardware.

Don't use it to roll back a version. See [Roll back an upgrade](roll-back-an-upgrade.md). Don't use it for a host that is only down and still has its disk. See [Recover from an unplanned outage](recover-from-an-unplanned-outage.md).

## Before you start

You need `sudo` on the host. You also need a place for the backup that is not on that host. Only the right people should be able to read it. The tokens in it are secrets.

Keep the release files for every version you run: the RPMs, the image tar, `SHA256SUMS`, the release manifest and `cosign.pub`. A rebuild needs them, and the enclave has no other way to get them.

What lives where, by host:

| Path | Holds | Back up? |
|---|---|---|
| `/etc/wd2l/sender.env`, `egress.env`, `aggregator.token` | Log server settings and the aggregator token | Yes. The token is a secret |
| `/etc/wd2l/receiver.env`, `capture.env`, `hec.token`, `hec-audit.token`, `siem-ca.pem` | Receiver settings, the two SIEM tokens and the SIEM's CA | Yes. The tokens are secrets |
| `/var/lib/wd2l/sender.json` | The sender's restart count and previous stream | Yes |
| `/var/lib/wd2l/state.json` | What the receiver delivered, and the open gaps | Yes |
| `/var/log/wd2l/audit-*.jsonl` | The host's audit trail, a hash chain | Yes. Read-only files |
| `/etc/containers/systemd/wd2l-sender.container` or `wd2l-receiver.container` | The container unit, with its `Image=` line | Yes, on container hosts |
| `/etc/audit/rules.d/wd2l.rules` and `wd2l-quadlet.rules` | The auditd rules | Yes, or copy them again from `/usr/share/wd2l/audit/` |
| `/etc/systemd/system/wd2l-*.service.d/` | Drop-ins you added | Yes, if you added any |
| `/var/lib/wd2l/pcap/` | The capture archive: one file an hour, kept 7 days | Your decision. See step 3 |
| `/var/lib/wd2l/spool/` | Events waiting for the SIEM | No. It empties itself. Check `spool/rejected/` first |

These come from the release, so don't back them up:

* the code;
* the units in `/usr/lib/systemd/system`;
* the scripts in `/usr/libexec/wd2l`;
* the templates in `/usr/share/wd2l`;
* the kernel receive buffer file `/usr/lib/sysctl.d/90-wd2l.conf`.

Two more copies of the audit trail exist already. The log aggregator copies the log server's audit files to the log retention server. The SIEM holds both sides' audit records in `index=wd2l_audit`.

## Steps

### 1. Back up the settings, tokens and units

This copies the files that you wrote. Run it as root so the owners and modes are kept. On a native host, leave out the container unit.

```bash
sudo tar -cpf wd2l-config-<host>.tar /etc/wd2l /etc/containers/systemd/wd2l-*.container
sudo sh -c 'tar -rpf wd2l-config-<host>.tar /etc/audit/rules.d/wd2l*.rules'
```

**You should see:** no errors, and the files listed by `tar -tf wd2l-config-<host>.tar`.
Move the archive off the host. The tokens in it let someone write to your SIEM, so limit who can read it.

### 2. Back up the state files and the audit files

A copy of a state file taken while wd2l runs is a whole file. wd2l writes a temporary file and then renames it.

```bash
sudo cp -p /var/lib/wd2l/sender.json <backup dir>     # log server
sudo cp -p /var/lib/wd2l/state.json <backup dir>      # receiver host
sudo sh -c 'cp -p /var/log/wd2l/audit-*.jsonl <backup dir>'
```

Check that the audit copy is intact. Each file carries the hash of the record before it, so a damaged copy breaks the chain.

```bash
sudo -u wd2l wd2l-audit-report verify --dir <backup dir>
```

**You should see:** a JSON result of `ok`.
**Stop if:** it says `failed`, or it exits with 1 or 2. Don't discard the originals. Go to [If something goes wrong](#if-something-goes-wrong).

### 3. Decide about the capture archive (receiver host)

The archive is the source for a replay. It holds 7 days. At 1,000 events a second and about 1 KB each, that is about 600 GB. Most sites don't back it up. If you don't, a lost archive means a window that can't be replayed. The only way to fill a gap in that window is to ask Enclave 1 to re-send it. See [Replay a time window](replay-a-time-window.md).

### 4. Look in the rejected spool (receiver host)

Events the SIEM refused wait in `/var/lib/wd2l/spool/rejected/` for a person to look at. Don't lose them silently.

```bash
sudo ls -l /var/lib/wd2l/spool/rejected/
```

**You should see:** no files. If there are some, `hec_rejected_events` is above 0. Fix the index, then move the files back into `/var/lib/wd2l/spool/`. See [Operations: routine](../operations/operations.md#routine).

### 5. Rebuild: get the release onto the new host

Do this on the new host, or the rebuilt one. First, hold the other side if a lost host's downtime could lose events.

* Receiver host lost: ask Enclave 1 to hold the aggregator and stop the sender now. See [Stop, start and restart](stop-start-and-restart.md), steps 1 and 2. Anything sent while nothing captures is lost to Enclave 2.
* Log server lost: Enclave 2 shows `heartbeat_stale`. Nothing else is at risk. The aggregator's queue and the log retention server hold the events.

The host needs RHEL 9 or RHEL 10, and for containers RHEL 9.2 or later with Podman 4.4 or later. Then verify the release and, for containers, load the image. Use steps 2 and 3 of [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md#2-verify-the-release-offline-both-hosts). Use the same version you ran before, unless the change record says otherwise.

### 6. Rebuild: install the packages

Log server in Enclave 1:

```bash
sudo dnf install ./wd2l-<version>-1.el10.noarch.rpm ./wd2l-sender-<version>-1.el10.noarch.rpm
```

Receiver host in Enclave 2:

```bash
sudo dnf install ./wd2l-<version>-1.el10.noarch.rpm ./wd2l-receiver-<version>-1.el10.noarch.rpm
```

Use the `el9` files on RHEL 9. The packages create the `wd2l` user, the `wd2l-audit` group and the directories, and they enable nothing. On a host with `localpkg_gpgcheck=1`, add `--nogpgcheck` after verification and with the security owner's approval.

**You should see:** `rpm -V wd2l wd2l-sender` (or `wd2l-receiver`) prints nothing.

### 7. Rebuild: put back the settings and tokens

Unpack the settings from step 1 over the new host, then fix the owner and mode of each token.

```bash
sudo tar -xpf wd2l-config-<host>.tar -C /
sudo chown root:wd2l /etc/wd2l/aggregator.token && sudo chmod 640 /etc/wd2l/aggregator.token       # log server
sudo chown root:wd2l /etc/wd2l/hec.token /etc/wd2l/hec-audit.token && sudo chmod 640 /etc/wd2l/hec.token /etc/wd2l/hec-audit.token   # receiver
sudo usermod -aG wd2l-audit <aggregator service account>     # log server: the aggregator copies the audit files
```

Restart the aggregator after the `usermod`, so it picks up the new group. The unpack also writes the container unit, if the backup holds one.

### 8. Rebuild: bring up the host pieces

On the log server:

```bash
sudo systemctl enable --now wd2l-egress-nic
sudo systemctl enable --now wd2l-audit-seal.timer
sudo cp /usr/share/wd2l/audit/log-server.rules /etc/audit/rules.d/wd2l.rules && sudo augenrules --load
ip neigh show dev ens224          # 10.255.255.2 lladdr 02:00:00:00:00:02 PERMANENT
```

On the receiver host:

```bash
sudo systemctl enable --now wd2l-capture-nic
sudo systemctl enable --now wd2l-capture wd2l-pcap-prune.timer
sudo systemctl enable --now wd2l-audit-seal.timer
sudo cp /usr/share/wd2l/audit/receiver.rules /etc/audit/rules.d/wd2l.rules && sudo augenrules --load
ip -d link show ens256            # UP, PROMISC, NOARP, no inet address
sysctl net.core.rmem_max          # 67108864
```

On a container host, also install the unit and its rules, as [Containers: install the unit](../deployment/containers.md#install-the-unit) says. If you restored files into `/var/lib/wd2l`, relabel once: `sudo restorecon -RF /var/lib/wd2l`. Then check `ls -dZ /var/lib/wd2l /var/lib/wd2l/pcap`. It should show `container_file_t` and `netutils_tmp_t`.

### 9. Rebuild: restore the state files and start

> **Not yet proven.** No document or test shows a state file being put back onto a rebuilt host. The known facts are these. Without `state.json`, everything before the first event seen is reported missing. Without `sender.json`, the restart count starts over and you get `sender_boot_reset`. A copy is older than the last run. The unknown is what each side reports when an old copy meets a newer sender or receiver run. Ask level 2 before you restore a state file, and before you start with none.

When level 2 agrees, put the files in place. The units' umask of `0027` gives a new file mode `0640`, so use it here.

```bash
sudo install -o wd2l -g wd2l -m 0640 <backup dir>/state.json /var/lib/wd2l/state.json     # receiver host
sudo install -o wd2l -g wd2l -m 0640 <backup dir>/sender.json /var/lib/wd2l/sender.json   # log server
```

Then start in the safe order of [Stop, start and restart](stop-start-and-restart.md), steps 6 and 7. The receiver starts first, then the sender, then you release the aggregator.

```bash
sudo systemctl enable --now wd2l-receiver     # receiver host. Container host: sudo systemctl start wd2l-receiver
sudo systemctl enable --now wd2l-sender       # log server, once the receiver is up. Container host: sudo systemctl start wd2l-sender
```

> **Not yet proven.** It is unknown whether audit files from the old host can be put back into `/var/log/wd2l`. It is also unknown whether the new host's first audit file continues their chain. The seal timer makes every audit file append-only each hour. The log retention server and the SIEM hold other copies. Ask level 2 before you restore audit files, and keep the backup unchanged.

## Check it worked

On the rebuilt host, run the end-to-end checks of its guide:

```bash
journalctl -u wd2l-sender --since -5min | grep last_seq          # log server
sudo tcpdump -i ens224 -nn -c 20                                  # only UDP .1:5514 > .2:5514
sudo nft list table inet wd2l                                     # drop counters stay at 0
journalctl -u wd2l-receiver -b --no-pager | tail -5               # receiver: loaded state … and capturing on ens256
sudo -u wd2l wd2l-audit-report verify --dir /var/log/wd2l
```

In the SIEM:

```
index=enclave1 earliest=-15m | stats count by host, sourcetype
index=wd2l sourcetype=wd2l:health type=health | head 1
    | table _time events_delivered gap_events open_gap_events heartbeat_age_s other_packets kernel_drops hec_spool_files
```

**You should see:** events for every expected host. `heartbeat_age_s` is about 1 or less. `gap_events`, `other_packets`, `kernel_drops` and `hec_spool_files` are 0. A rebuild leaves a hole in the audit trail and the timeline. Note the times in the change record.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `wd2l-audit-report verify` says `failed` on a backup copy | The copy is damaged, or a file is missing | Keep the original. Copy again. Compare with the other copies: the retention server for the log server, the SIEM for both |
| `sender_boot_reset` after a rebuild | `sender.json` was missing or older than the last run | Expected if you started with none. Record it. Ask level 2 |
| Everything before the first event is reported missing | The receiver started with no `state.json` | Expected if you started with none. Ask level 2 about replay and re-send |
| A container's first start fails with `PermissionError` on an `audit-*.jsonl` | An audit file is still append-only, because the seal timer sets that | Unlock the files as in [Move a native host to containers](move-a-native-host-to-containers.md), then start again |
| `ls -dZ` doesn't show the container label | Restored files kept the wrong SELinux label | `sudo restorecon -RF /var/lib/wd2l` |
| `other_packets` rises after the rebuild | Traffic that isn't the log flow reaches the capture NIC | `sudo tcpdump -i ens256 -nn -c 5` must show only `10.255.255.1.5514 > 10.255.255.2.5514`. Check the tap's filter and port |

## Call level 2

Call the level 2 engineering team when:

* a restore step above is marked "Not yet proven" and you need it;
* an audit file fails `verify`, and you can't explain why;
* the rebuilt host reports gaps or a boot reset you didn't expect;
* you lost a host and its backup.

Send them:

* this runbook's name and the step you reached;
* the host's role, its install type and the wd2l version you ran;
* what the backup holds, with dates, and what you lost;
* the exact commands and their output;
* `journalctl` lines for the unit, with a time range;
* the `stream_end`, `stream_start` and `gap` records around the outage.

## Related

* [Operations: routine](../operations/operations.md#routine): which files to leave alone and how the disk behaves.
* [Audit records and health monitoring: protecting the audit trail](../design/audit-and-health.md#8-protecting-the-audit-trail) and [storage](../design/audit-and-health.md#12-storage).
* [Log server guide](../deployment/log-server.md) and [receiver guide](../deployment/receiver.md): the install, with the end-to-end checks.
* [Containers](../deployment/containers.md): the Quadlet unit, SELinux labels and the first start over sealed audit files.
* [Design: deployment and packaging](../design/10-deployment-and-packaging.md), [audit and health](../design/07-audit-and-health.md) and [failure modes and recovery](../design/12-failure-modes-and-recovery.md).
* [Recover from an unplanned outage](recover-from-an-unplanned-outage.md), [Roll back an upgrade](roll-back-an-upgrade.md) and [Rotate the SIEM token and trust keys](rotate-the-siem-token-and-trust-keys.md).
