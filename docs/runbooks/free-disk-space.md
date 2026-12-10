---
type: Runbook
title: Free disk space on a wd2l host
description: Find what is filling a wd2l disk, free space safely, and know which files must never be deleted by hand.
tags: [wd2l, runbook, sender, receiver, disk, storage]
status: stable
---

# Free disk space on a wd2l host

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None if you follow the order. A full disk can stop the capture archive, the spool, the state file and the audit files. Deleting the wrong file loses events or evidence.

A full disk hurts wd2l in four ways. The archive stops, so a replay would have nothing. The spool fills, so events are dropped. The state file can't be saved. The audit files stop. The fix is to remove only what wd2l has finished with. Some files are never safe to delete by hand, and this page names them.

## When to use it

Use it when:

- `df -h` shows a wd2l disk above about 85 percent, or it is filling fast.
- The log says `spool write failed` or `can't save the state file`.
- The health record has `state_save_failed` true, `audit_ok` false, or fault rule 11 fired (`archive_stale`: the archive is not written).
- An `audit_failure` record has `reason` `low_space`.

Don't use it when the spool is big only because the SIEM is down. The spool is doing its job. Use [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md). Don't use it on the Enclave 1 retention server or the aggregator's queue. Those belong to the Enclave 1 team. See step 6.

## Before you start

- You need `sudo` on the host. The wd2l directories are not readable by normal users.
- Know which wd2l directories share a disk: `df -h /var/lib/wd2l /var/log/wd2l`. The guides advise a filesystem of its own for `/var/log/wd2l`.
- Read the table below. It is the whole safety list.

| Path | What it is | Delete by hand? |
|---|---|---|
| `/var/lib/wd2l/state.json` (receiver) | Gap tracking and what the SIEM has confirmed | **Never.** Without it, everything before the first event seen is reported missing |
| `/var/lib/wd2l/sender.json` (log server) | The sender's restart count and last stream | **Never.** The restart count starts over (`sender_boot_reset`) |
| `/var/lib/wd2l/spool/*.ndjson` | Events the SIEM has not accepted yet | **Never.** The receiver deletes each file once it is sent |
| `/var/lib/wd2l/spool/rejected/` | Events the SIEM refused | Not by you. Ask level 2. Moving them back is the normal route |
| `/var/lib/wd2l/spool/audit/` | Audit records the SIEM has not accepted | **Never** |
| `/var/log/wd2l/audit-*.jsonl` | The audit trail, kept 1 year, append-only | **Never** inside the year. The seal timer deletes them after 366 days |
| `/var/lib/wd2l/pcap/cap-*.pcap` | The capture archive: the source for a replay | Only files the prune rule would delete, and only when no gap needs them. Never the newest file |

**Stop if** you are about to delete anything not marked as safe above. Go to [Call level 2](#call-level-2).

## Steps

### 1. See what is using the space
```bash
df -h /var/lib/wd2l /var/log/wd2l
sudo du -sh /var/lib/wd2l/pcap /var/lib/wd2l/spool /var/log/wd2l
journalctl --disk-usage
```

**You should see:** sizes per directory. At full rate, the pcap archive is about 3.6 GB an hour, or about 600 GB a week. The spool is at most 10 GiB, and its `audit/` part at most 10 GiB more. The audit files stay under 2 GB a year.
**Stop if** the spool is the large one. Go to [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md). If the audit files are the large ones, go to step 4.

### 2. Check the archive prune is running (receiver host)
The archive prune timer deletes pcap files older than 7 days, hourly. It runs on the host for both container and native installs. A stopped timer is the usual reason the archive grows without limit.

```bash
systemctl list-timers wd2l-pcap-prune.timer --no-pager
systemctl status wd2l-pcap-prune.service --no-pager
sudo find /var/lib/wd2l/pcap -name 'cap-*.pcap' -mmin +10080 | head
```

**You should see:** the timer listed with a next run time. The `find` command lists files the prune is due to delete. It deletes nothing.

If the timer is not listed, enable it, then run the job once:

```bash
sudo systemctl enable --now wd2l-pcap-prune.timer
sudo systemctl start wd2l-pcap-prune.service
```

The service runs this command. It removes only `cap-*.pcap` files with a modification time older than 10,080 minutes (7 days).

```
/usr/bin/find /var/lib/wd2l/pcap -name 'cap-*.pcap' -mmin +10080 -delete
```

**You should see:** `df -h` shows space freed.
**Stop if** the timer runs but the disk is still full. The archive is too big for the disk. Go to step 3.

### 3. Shorten the archive retention (only if the disk is too small)
A shorter archive frees space for good. It also shortens the window a replay can cover. Events older than the new limit can only come back from the Enclave 1 retention server. Before you do this, check that no gap is open.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events uncommitted_at_start
```

**You should see:** `open_gap_events` 0 and `uncommitted_at_start` 0. If not, recover the gaps first with [Replay a time window](replay-a-time-window.md).

Then make a drop-in for the prune service. This example keeps 3 days (4,320 minutes).

```bash
sudo systemctl edit wd2l-pcap-prune.service
```

Put this in the editor:

```
[Service]
ExecStart=
ExecStart=/usr/bin/find /var/lib/wd2l/pcap -name 'cap-*.pcap' -mmin +4320 -delete
```

The empty `ExecStart=` is needed. It clears the packaged line. Then run the job:

```bash
sudo systemctl start wd2l-pcap-prune.service
```

**You should see:** `df -h /var/lib/wd2l` shows the space freed. Tell the level 2 engineering team that the retention changed.
**Stop if** you need to go below what your team agreed for the replay window. Call level 2.

### 4. Free space under `/var/log/wd2l` without touching audit files
Audit files are append-only (`chattr +a`) on purpose. Do not run `chattr -a` on them, and do not delete them. The seal timer (`wd2l-audit-seal.timer`) removes files last written more than 366 days ago.

The audit files stay under 2 GB a year, so they are rarely the cause. Look for other data on the same disk. Free the space by moving that data off it. If `/var/log/wd2l` shares a disk with the pcap archive, steps 2 and 3 help.

Below `--audit-min-free-mb` (256 MB free), the host writes nothing more to the audit files. Records are still forwarded, and the transfer goes on. `audit_ok` is false until there is space again.

```bash
df -h /var/log/wd2l
sudo ls -l /var/log/wd2l | tail -5
```

**You should see:** more than 256 MB free. A short while later, a new audit file starts. The first record in it is an `audit_failure` with `reason` `recovered` and the number `missed`. The floor is checked once a minute.
**Stop if** the audit files themselves seem too large (well over 2 GB a year). That is not normal. Call level 2. Do not delete them.

### 5. Check the journal
The service logs go to journald. The journal is rotated by journald's own settings. Check its size.

```bash
journalctl --disk-usage
sudo journalctl --vacuum-time=14d
```

**You should see:** a smaller journal. Vacuuming removes old operational log lines, not the audit trail. Check your site's log policy first. Skip this step if the policy says to keep the journal.

### 6. Enclave 1 hosts
On the log server, the same rules apply to `/var/lib/wd2l/sender.json` and `/var/log/wd2l`. The sender has no pcap archive and no spool.

For the Enclave 1 retention server and the aggregator's queue for it, ask the Enclave 1 team. The retention server keeps 1 year, then deletes. Nobody may delete earlier, because these are audit records. A full queue for the retention server means a window with no copy to replay from.

## Check it worked

```bash
df -h /var/lib/wd2l /var/log/wd2l
ls -lt /var/lib/wd2l/pcap | head -3
```

- The disks are below your alarm level, and the free space holds over an hour.
- A new `cap-*.pcap` file is written each hour. The health record shows `archive_age_s` under an hour, and rule 11 has cleared.
- The latest health record has `state_save_failed` false and `audit_ok` true.
- `journalctl -u wd2l-receiver --since "-10 min"` has no `spool write failed` or `can't save the state file` lines. If the state file was failing, you may see `state file … saved again`.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| Disk still full after step 2 | The archive is larger than the disk can hold for 7 days | Step 3, or ask for a bigger disk. At 1,000 events/s you need about 600 GB |
| The timer is not listed | It was never enabled | `sudo systemctl enable --now wd2l-pcap-prune.timer` |
| The prune service fails | A drop-in is wrong, or the directory is not writable | `systemctl status wd2l-pcap-prune.service` and `journalctl -u wd2l-pcap-prune.service`. Call level 2 |
| Rule 11 stays on after space is free | tcpdump is stopped, stuck, or SELinux denies it | `systemctl status wd2l-capture`. Check `ls -dZ /var/lib/wd2l/pcap`. Restart the capture. See [Reading it](../operations/state-of-health.md#reading-it) |
| `audit_ok` stays false | Below 256 MB free, or the directory could not be opened | Free more space. If the reason is `open_failed`, the receiver must be restarted. See [Stop, start and restart the sender and receiver](stop-start-and-restart.md) |
| Spool is the large one | The SIEM was unreachable | [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md) |
| `state_save_failed` stays true | The disk is full, or `/var/lib/wd2l` is read-only | Free space. If it is read-only, call level 2 |

## Call level 2

Call the level 2 engineering team if:

- you think a file outside the safe list must go;
- the audit files are much larger than expected, or `chattr` state looks wrong;
- the disk is too small for a 7-day archive and you need a new size or a new retention;
- `state_save_failed` or `audit_ok` false does not clear after you free space.

Send them:

- this runbook name and the step you reached;
- the output of `df -h`, and of the `du` command in step 1;
- the `journalctl -u wd2l-receiver` (or `wd2l-sender`) lines for the time range;
- the output of `systemctl list-timers wd2l-pcap-prune.timer`;
- the host, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Receiver](../design/05-receiver.md) and [Audit and health](../design/07-audit-and-health.md).
- Detail: [Operations](../operations/operations.md#routine) (disk), [Audit and health, storage](../design/audit-and-health.md#12-storage), [Receiver guide, capture archive](../deployment/receiver.md#3-capture-archive), [Retention server](../deployment/retention-server.md).
- Neighbours: [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md), [Replay a time window](replay-a-time-window.md), [Back up and rebuild a host](back-up-and-rebuild-a-host.md), [Daily health check](daily-health-check.md).
