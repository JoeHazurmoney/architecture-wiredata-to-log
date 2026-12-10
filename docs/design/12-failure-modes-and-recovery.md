---
type: Design
title: Failure modes and recovery
description: Each way wd2l can fail, what the system does, what the operator sees, whether data is lost, and how it is recovered, with a link to the matching runbook.
tags: [wd2l, design, failure, recovery, runbook]
status: stable
---

# 12. Failure modes and recovery

This page lists what goes wrong and what happens next. It is for the level 1 admin team who answer alerts, the level 2 engineering team, reviewers and anyone who must explain the loss guarantee. Pages 04 to 06 describe the parts that fail. Page 07 explains the records that the operator reads. This page ties them together, one failure at a time. The steps to follow are in the runbooks in `docs/runbooks/`.

## The rule behind every row

The promise is **detect and report**. Every event the sender numbers is either delivered or reported as lost, by exact number. It is never silently missing. Nothing is retransmitted, because nothing can come back across the link.

So a failure ends in one of three ways:

| Outcome | Meaning | How it is recovered |
|---|---|---|
| **Nothing lost** | The system held the data and sent it later | Nothing to do, or wait |
| **Lost but still in Enclave 2** | The packets reached the capture NIC, so the pcap archive has them | Replay the archive. Events already delivered are skipped |
| **Lost before Enclave 2** | The packets never reached the capture NIC | Re-send the window from the log retention server in Enclave 1. The events return under new numbers |

The `reason` in a `gap` record tells you which one you have.

```mermaid
flowchart TD
  G["a gap record appears"] --> R{"reason?"}
  R -->|"output_dropped"| A["received, but the SIEM path gave up<br/>replay the archive after the SIEM is healthy"]
  R -->|"receiver_restart"| B["unresolved at the last stop<br/>replay the archive"]
  R -->|"not_received"| C{"did packets reach the capture NIC?"}
  C -->|"receiver was down,<br/>capture kept running"| D["replay the archive"]
  C -->|"link down, or heartbeat stale<br/>at the same time"| E["re-send from Enclave 1"]
  C -->|"kernel_drops rising"| F["replay may still recover it,<br/>then re-send what is left"]
```

## How to read the tables

- **What the operator sees** names the record (`type=...`), the dashboard rule number, and the alert. The rules are the eleven in [audit-and-health.md](audit-and-health.md#10-where-is-the-fault-the-rules), and the panels are in [state-of-health.md](../operations/state-of-health.md#reading-it).
- **Data lost?** says whether events can be lost for good if nobody acts, and what is kept.
- Timing values are defaults: a heartbeat is stale after 5 seconds (`--hb-timeout`), a stream is lost after 60 seconds (`--stream-lost-after`), and a missing event becomes a gap after 2 seconds (`--gap-window`).

## Sender side (Enclave 1)

| Failure | What the system does | What the operator sees | Data lost? | Recovery and runbook |
|---|---|---|---|---|
| **Sender stops cleanly** (`systemctl stop`, planned work) | Stops accepting, reads what is already arriving (`--drain-timeout`, 2 s), sends a final heartbeat | `stream_end`. Rule 2, amber, `e1-sender`. The final log line has `last_seq` | No, if the aggregator was held first. Input still arriving at the stop is counted in `shutdown_unread_bytes` and has no gap record | Start it. The new run names the old one. Follow the order in [Stop, start and restart](../runbooks/stop-start-and-restart.md) |
| **Sender crashes or is killed** | systemd restarts it after 2 s (`Restart=always`). The new run has a new stream id and a higher `boot` | `heartbeat_stale` after 5 s. Rule 3, red, `e1-sender/boundary`. `stream_lost` after 60 s with no clean stop. Then `stream_start` | Input handed over but not yet numbered, up to one 256 KB receive buffer, is lost with no report. A numbered tail shows as a gap | Re-send the window from the retention server. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Sender restarts while the link is down** | The whole run ends before any packet reaches Enclave 2 | `stream_missing`, with the stream id and event count. Needs sender `--state` | Yes, that run | Re-send the window. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Sender state file lost** | The restart count starts again at 1 | `sender_boot_reset` | Nothing by itself | Find out why `/var/lib/wd2l/sender.json` did not survive. [Back up and rebuild a host](../runbooks/back-up-and-rebuild-a-host.md) |
| **Sender cannot send** (no buffer space, send error) | On a full buffer, retries up to 100 times at 1 ms. After that, or on any other send error, drops that packet and counts it | `sender_drops`, `send_errors`, a `send_failure` audit summary. Rule 6, amber, `e1-sender` | Yes. The event was numbered, so Enclave 2 reports a gap | Check CPU, the egress NIC and `--rate-pps`. Re-send. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Sender cannot write its state file** | Logs the error and keeps sending | An error in the sender's journal | No | Fix space or permissions. The restart chain is weaker until then |
| **Aggregator stops, or its queue to the sender fills** | The sender keeps sending heartbeats. The aggregator's own settings decide whether it blocks, queues or drops | `events_in` flat for 300 s (`--input-flat-after`). Rule 5, amber, `e1-input`. An input backlog over 1 MiB and growing is rule 6 | Depends on the aggregator. wd2l cannot see a drop that happens before the sender | Fix the aggregator. Events it queued drain on their own. Expected while held for planned work. [Daily health check](../runbooks/daily-health-check.md) |
| **Retention server down, or its queue full** | The transfer is unaffected. The aggregator queues the copy | Nothing in wd2l. It is not on the transfer path | No events. A window that has no copy cannot be re-sent later | Enclave 1 monitoring of the server and its queue |

## The link and the capture

| Failure | What the system does | What the operator sees | Data lost? | Recovery and runbook |
|---|---|---|---|---|
| **Link cut** (tap, fiber, optic) | Nothing arrives. The sender keeps sending into the void | Rule 1, red, `boundary`, when the capture NIC loses carrier. Rule 3 matches too, and rule 1 comes first. `heartbeat_stale`. After the link returns, `gap` with `reason=not_received` for the exact range | Yes, for the window. The archive has nothing for it | Fix the link. Re-send from Enclave 1. After recovery, an unchanged `boot` shows the sender stayed up. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Capture NIC receive errors** | Frames damaged on the way in are dropped by the NIC | CRC or frame errors rising. Rule 7, red, `boundary`, with `not_received` gaps | Yes. Neither the receiver nor the archive has them | Clean or replace the optics, check the fiber and tap port. Re-send |
| **Capture drops packets** (host too slow) | The kernel drops packets before the receiver reads them | `kernel_drops` rising. Rule 8, red, `e2-capture`. A `capture receive buffer is … KiB` warning at start means `90-wd2l.conf` is not applied | Maybe. tcpdump has its own buffer, so a replay may recover them | Replay the archive, then re-send what it does not fill. Check CPU and the receive buffer. [Replay a time window](../runbooks/replay-a-time-window.md) |
| **Packets arrive but none are wd2l frames** (wrong tap filter or wiring) | Counts and drops them | `other_packets`, `bad_frames`. Rule 4, red, `boundary`. The alert "WD2L - Unexpected traffic or damage on the tap". A `boundary_anomaly` audit record | Not by itself. Events sent meanwhile do not arrive | Fix the tap's filter or port. Tell the security owner. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Loss with no counter to explain it** | Declares the gap after 2 s | Rule 9, amber, `boundary`. This is also what the receiver's own downtime looks like while the capture runs | Yes, unless the archive has it | Check the egress NIC counters and the tap's port counters. Replay if the receiver was down, else re-send |
| **A corrupted packet** (bit damage, a truncated frame) | The CRC-32 check fails and the frame is dropped. If a piece of a split event is lost, the event is held 5 s (`--reasm-timeout`), then dropped. A wrong whole-event SHA-256 is dropped too | `bad_frames` with a reason, `reasm_expired` or `digest_mismatch`. A gap for that event. A `boundary_anomaly` audit record. The same alert as above | Yes, that event | The archive holds what arrived, so a replay cannot repair the damage. Re-send from Enclave 1. Repeated damage points to the optic or fiber |
| **Duplicate delivery** | A repeated sequence number is ignored and counted (`duplicates`). The set hash counts an event once | `duplicates` in the health summary. Twice-delivered events in the SIEM after a crash replay or a rejected batch | No | Remove copies in a search: `\| dedup wd2l_stream wd2l_seq`. Duplicates are chosen over loss |

## The receiver and the SIEM (Enclave 2)

| Failure | What the system does | What the operator sees | Data lost? | Recovery and runbook |
|---|---|---|---|---|
| **Receiver stops cleanly** | Final health record. Waits up to 15 s for queued events to reach the SIEM. Puts the rest in the spool. Saves state. tcpdump keeps capturing | The dashboard freezes. "WD2L - Receiver silent" after 15 minutes. After the restart, `gap` records with `reason=not_received` for what was sent while it was down | No. The archive has it | Replay the archive. [Stop, start and restart](../runbooks/stop-start-and-restart.md) and [Replay a time window](../runbooks/replay-a-time-window.md) |
| **Receiver crashes or is killed** | systemd restarts it after 2 s. At start it reports everything unresolved at the last stop | `gap` with `reason=receiver_restart`. `uncommitted_at_start` above 0. A warning that events "were handed to the output but not confirmed before the last stop" | No. Events in memory are reported, not assumed delivered | Replay the archive. A few events may arrive twice. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Receiver host down, capture too** | Nothing is captured while it is down | `gap` with `reason=not_received` for the window once it is back | Yes. The archive has nothing for that window | Re-send from Enclave 1. [Recover from an unplanned outage](../runbooks/recover-from-an-unplanned-outage.md) |
| **Receiver state file lost** | Without it, everything before the first event seen is reported missing | A large burst of gaps, `state_reset` in the audit trail | Not events. Gap tracking | Do not delete `/var/lib/wd2l/state.json`. Restore it from backup. [Back up and rebuild a host](../runbooks/back-up-and-rebuild-a-host.md) |
| **Receiver cannot write its state file** | Keeps receiving and retries the save every second | `state_save_failed` true in health | No, but a crash now would lose what was not saved | Free space on `/var/lib/wd2l`. [Free disk space](../runbooks/free-disk-space.md) |
| **Receiver queue to the SIEM full** (100,000 events) | Gives up the event and reports it | `hec_queue_overflow_events`, a gap with `reason=output_dropped`. Rule 10, red | Not for good. The archive has it | Fix the SIEM path, then replay the archive |
| **SIEM down, slow or unreachable** | The HEC thread writes batches to the spool and retries oldest first every 10 s | `hec_spool_files` above 0, `hec_posts_failed`. Rule 10, amber, `e2-siem`. SIEM ingest delay rising | No | The spool drains by itself when the SIEM returns. [SIEM unreachable or spool growing](../runbooks/siem-unreachable-or-spool-growing.md) |
| **SIEM down longer than the spool lasts** (10 GiB, about 2 to 3 hours at the planned peak) | The spool is full, so new events are given up and reported | `hec_spool_overflow_events`, gaps with `reason=output_dropped`. Rule 10, red | Not for good, within the archive's 7 days | Restore the SIEM, then replay the archive. [SIEM unreachable or spool growing](../runbooks/siem-unreachable-or-spool-growing.md) |
| **SIEM refuses the token** (HTTP 401 or 403) | Treated as an outage: retried and spooled. Only HTTP 400 is treated as a bad event | `hec_posts_failed` rising, the spool growing. The journal shows `HEC HTTP` errors | No, until the spool fills | Fix or rotate the token. [Rotate the SIEM token and trust keys](../runbooks/rotate-the-siem-token-and-trust-keys.md) |
| **SIEM rejects events** (HTTP 400, usually an index that does not exist) | Re-posts the batch one event at a time. Moves only the refused events to `spool/rejected/` | `hec_rejected_events` above 0. The alert "WD2L - Unexpected traffic or damage on the tap" covers SIEM rejections | Not yet. The files wait for a person | Create the index, then move the files back into `spool/`. This can duplicate events. [SIEM unreachable or spool growing](../runbooks/siem-unreachable-or-spool-growing.md) |

## Disk full

| Where | What the system does | What the operator sees | Data lost? | Recovery and runbook |
|---|---|---|---|---|
| **Capture archive** (`/var/lib/wd2l/pcap`) | tcpdump cannot write. The live receiver is unaffected | `archive_stale` once packets arrive but the newest file is 15 s old. Rule 11, amber, `e2-capture`. `archive_age_s` growing | Not live events. A replay would have nothing for that window | Free space or shorten the 7-day prune. Restart `wd2l-capture`. [Free disk space](../runbooks/free-disk-space.md) |
| **Spool** (`/var/lib/wd2l/spool`) | A batch the spool cannot take is given up and reported | `hec_spool_overflow_events`. Gaps with `reason=output_dropped`. Rule 10, red | Not for good. The archive has it | Free space, then replay. [Free disk space](../runbooks/free-disk-space.md) |
| **Audit files** (`/var/log/wd2l`, below `--audit-min-free-mb`, 256 MB) | Keeps transferring. Records are still forwarded, unchained | `audit_ok` false. `audit_failure` (`write_failed`, `low_space`). The alert "WD2L - Audit trail". Later `recovered` with `missed` | No events. The missed records exist only in the forwarded copies | Free space. A new file starts when writing works. Do not edit or delete audit files. [Free disk space](../runbooks/free-disk-space.md) |
| **Audit spool** (`<spool-dir>/audit`) | Records are lost only if queue and spool are both full | `hec_records_lost`. A log line "health or audit record lost" | Yes, those records. Local audit files still hold them | Free space. Compare the local files with the SIEM |
| **Log server disks** | Not documented in detail. The sender logs a state-write error and keeps sending. The audit floor protects the audit files | The audit alert, and the sender's journal | Depends on what fills | Free space. [Free disk space](../runbooks/free-disk-space.md) |

## Clock faults

| Failure | What the system does | What the operator sees | Data lost? | Recovery and runbook |
|---|---|---|---|---|
| **A clock is unsynced, unreadable, above stratum 3, or more than 100 ms off** | Carries on. Marks `time_status` as `alarm` with a `time_reason` | The Time tile. The alert "WD2L - Time quality" at its next run. A `time_quality` audit record | No. Time stamps from that host are wrong | Fix chrony, then the GPS receiver and time switch. [Fix a time sync fault](../runbooks/fix-a-time-sync-fault.md) |
| **The two clocks differ by more than 50 ms** | Carries on | `time_reason` "clock skew … > 0.05 s". Panel 10 | No. The link delay measure is wrong by the skew | Same. Page 09 explains the measure |
| **The sender cannot read chrony** | Sends `time_unavailable: true` in place of its time keys | `sender: unavailable` | No | Check chronyd on the log server (`cmdport`) |

## What is never recovered

Two cases stay open for good:

- **Input a crashed sender never numbered.** Up to one TCP receive buffer (256 KB by default) can be lost with no report. The aggregator's persistent queue narrows this. The events are still on the retention server, but no gap record points to them.
- **A permanent gap.** Events lost before the capture NIC can be re-sent only under new numbers. The old stream then never balances, and its dashboard tile stays red. The `gap` records and the re-send are the evidence. Open item 7 in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners) offers two ways to close it.

## Limits and open points

- **Loss is not recovered automatically.** A person runs the replay or the re-send. This is by design on a one-way link.
- **A replay has a 7-day window.** The archive is pruned after 7 days, and `--stream-retention` should be at least as long.
- **A crash replay can duplicate events.** Duplicates are preferred over loss.
- **While nothing arrives, "sender down" and "fiber cut" look the same.** Rule 3 names the pair. The heartbeat's `boot` settles it after the link returns.
- **Rules 6, 7 and 11 are not injected in the lab.** They are unit-tested only.
- **A full log server disk has no documented fault run.** The sources say the sender keeps sending when it cannot write its state file.

## What the lab proved

`lab/run-lab.sh` injects faults and `lab/check_fault.py` checks that the first fault the receiver reports names the expected segment, status and rule, and that a later record says "ok again". Each run is also checked for false alarms.

| Lab run | Expected verdict |
|---|---|
| `--fault aggregator-stop` | Rule 5, amber, `e1-input` |
| `--fault sender-stop` | Rule 2, amber, `e1-sender` |
| `--fault sender-hang` | Rule 3, red, `e1-sender/boundary` |
| `--fault tap-down` | Rule 1, red, `boundary` |
| `--fault foreign-only` | Rule 4, red, `boundary` |
| `--fault wire-loss` | Rule 9, amber, `boundary` |
| `--fault receiver-slow` | Rule 8, red, `e2-capture` |
| `--fault siem-down` | Rule 10, amber, `e2-siem` |
| `--fault clock` | A `time_status` alarm |

Other runs prove recovery. `--loss` checks that every lost event is reported by its exact number, with no false gaps. `--receiver-outage` stops the receiver, restarts it and replays the archive: everything arrives with no duplicates. `--receiver-crash` kills it: nothing is lost, and a few duplicates are allowed. `--maintenance` follows the planned-downtime order: two linked sender runs, no unread input, no gaps and no replay.

Not tested in the lab: the physical link, a real SIEM outage with a full spool, and the disk-full cases. They are covered by unit tests only, or by the guides' checks.

## Where the detail lives

- [audit-and-health.md](audit-and-health.md#10-where-is-the-fault-the-rules): the rules. [operations.md](../operations/operations.md): alerts, gap reasons, replay and re-send. [planned-downtime.md](../operations/planned-downtime.md): the planned order.
- [state-of-health.md](../operations/state-of-health.md): the dashboard and the "Reading it" table.
- [running-the-lab.md](../lab/running-the-lab.md) and `lab/run-lab.sh`.
- The runbooks, listed in [docs/runbooks/README.md](../runbooks/README.md).
- Neighbouring pages: [06. Loss detection and reconciliation](06-loss-detection-and-reconciliation.md), [07. Audit and health](07-audit-and-health.md), [11. Security and hardening](11-security-and-hardening.md), [13. Decisions](13-decisions.md).
