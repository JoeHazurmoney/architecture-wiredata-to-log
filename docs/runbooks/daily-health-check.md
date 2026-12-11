---
type: Runbook
title: Daily health check
description: The routine daily look at the state-of-health dashboard and the wd2l hosts, with what good looks like and which runbook to open when it is not.
tags: [wd2l, runbook, health, dashboard, routine]
status: stable
---

# Daily health check

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None. This is a read-only check.

The dashboard answers one question: does every event that enters Enclave 1 reach the SIEM in Enclave 2, and if not, where does it stop? The receiver works out the answer. The dashboard only draws it. Go through the checks in the order below. Each one says what good looks like and which runbook to open when it is not.

## When to use it

Use it once each working day, and after any planned work or alert. The Enclave 1 team can't see the dashboard, because nothing goes back across the link. If a fault is in Enclave 1, tell them by phone or ticket.

Don't use it to act on an alert. Start with the runbook the check names. During planned downtime the dashboard shows amber (`e1-sender`, rule 2). That is expected. See [Stop, start and restart the sender and receiver](stop-start-and-restart.md).

## Before you start

- You need to open the wd2l state-of-health dashboard in the SIEM. The panel numbers below match [Panels](../operations/state-of-health.md#panels).
- You need `sudo` on the receiver host for the host checks. Ask the Enclave 1 team for the log server checks.
- Panel 20 and any `index=wd2l_audit` search need the `wd2l_auditor` role. Without it they look empty. That is by design.
- Know whether any planned work is going on. If so, expect amber and some alerts.

## Steps

### 1. Check for alerts
Look at what fired since your last check. The alert names are:

- "WD2L - Events lost in transfer"
- "WD2L - Heartbeat stale"
- "WD2L - Sender run missing or restart chain broken"
- "WD2L - Receiver silent"
- "WD2L - Unexpected traffic or damage on the tap"
- "WD2L - Opaque content in imported logs"
- "WD2L - Fault segment"
- "WD2L - Reconciliation not balanced"
- "WD2L - Audit trail"
- "WD2L - Time quality"

"WD2L - Audit review (daily)" is a report, not an alert. It runs each morning at 07:00. Its owner needs the `wd2l_auditor` role.

**You should see:** none fired, or each one that fired already has an owner.
**If not:** use the runbook in step 2 to 9 that matches the alert. For "Opaque content", follow [Operations, opaque content](../operations/operations.md#alert-opaque-content-wd2l_opaque). It is a question for the security owner, not an outage.

### 2. Read the top row: transfer status and receiver
Panels 1, 1b, 2 and 3.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time fault_status fault_segment fault_rule fault_detail heartbeat_age_s
```

**You should see:** `fault_status` `ok`, and every box in the pipeline panel (3) green. Panel 2 (Receiver last heard) is under 90 seconds. `heartbeat_age_s` is about 1 second or less.
**If not:**

- Amber from `e1-sender`, rule 2, during planned work is fine.
- Red, or amber with no plan, or panel 2 amber or red: [Recover from an unplanned outage](recover-from-an-unplanned-outage.md).
- Panel 2 red while other panels look fine and frozen: the receiver or its host is down. Same runbook.
- `e2-siem`, rule 10: [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).
- `e2-capture`, rule 11: [Free disk space](free-disk-space.md), then check `wd2l-capture`.

### 3. Check for lost events
Panels 4 and 11.

```
index=wd2l sourcetype=wd2l:health type!=health earliest=-24h
| stats count by type reason
```

**You should see:** `open_gap_events` 0 in panel 4 (accepted losses are not counted), and no `gap`, `stream_lost`, `stream_missing`, `sender_boot_reset`, `stream_evicted` or `gaps_forgotten` records. After a planned stop you expect `stream_end`, `stream_start`, `heartbeat_stale` and `heartbeat_restored`.
**If not:** [Recover from an unplanned outage](recover-from-an-unplanned-outage.md) to read what was lost. Then [Replay a time window](replay-a-time-window.md) to recover it. A `gap` with `reason=not_received` and rising `kernel_drops` points at host capacity.

### 4. Check reconciliation
Panels 5 and 12. Reconciliation proves the SIEM holds exactly the events the sender numbered.

```
index=wd2l sourcetype=wd2l:health type=reconcile earliest=-25h
| stats latest(balanced) as balanced latest(gaps_open) as gaps_open latest(gaps_forgotten) as gaps_forgotten latest(all_gaps_accepted) as accepted by stream
```

**You should see:** every stream `balanced` true, or `accepted` true.
**If not:** open gaps explain an unbalanced stream. Replay recovers them. A **permanent gap** can't be filled, because re-sent events come back under new numbers. Once the loss is approved, record it with [Accept a loss](accept-a-loss.md). If a stream is unbalanced with **no** open gaps, that is an incident. Tell the security owner and call level 2. See [Operations, reconciliation not balanced](../operations/operations.md#alert-reconciliation-not-balanced).

### 5. Check it is keeping up
Panels 8 and 9.

**You should see:** the two lines in panel 8 (`sender_events_in` and `events_delivered`) overlap. Delays in panel 9 are at your site's normal values. Examples are 60 seconds, 50 milliseconds, 60 seconds.
**If not:** a gap between the lines is loss or backlog. Look at panels 4, 11 and 19. A rising ingest delay means the SIEM is slow: [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md). A high link delay with a good clock offset means the receiver falls behind (`kernel_drops`, CPU). See [Operations, measuring delays](../operations/operations.md#measuring-delays).

### 6. Check time
Panels 6 and 10.

**You should see:** `time_status` `ok`, `clock_offset_s` within a few milliseconds of 0, and skew inside plus or minus 50 ms.
**If not:** [Fix a time sync fault](fix-a-time-sync-fault.md).

### 7. Check both audit trails
Panel 7.

```
index=wd2l type=health (sourcetype=wd2l:health OR sourcetype=wd2l:sender:health)
| stats latest(audit_ok) as audit_ok latest(audit_verify) as audit_verify by sourcetype
```

**You should see:** `audit_ok` true on both. `audit_verify` is `ok`, or empty before the first daily check.
**If not:** `audit_ok` false means the host can't write its audit file, or its disk is below 256 MB free. See [Free disk space](free-disk-space.md). `audit_verify` `failed` means the chain is broken or the check could not run. Do not edit or delete the files. Tell the security owner. Then follow [Operations, audit trail](../operations/operations.md#alert-audit-trail).

To check the chain on the receiver host yourself:

```bash
sudo -u wd2l wd2l-audit-report verify --dir /var/log/wd2l
sudo -u wd2l python3 -m wd2l.audit verify /var/log/wd2l
```

**You should see:** a JSON result of `ok`. The command exits 0. It exits 1 on a problem or when there is nothing to verify. It exits 2 when it can't read the directory. Each host also checks itself daily. Run this only when the tile is red, or your team's schedule says so.

### 8. Check the receiver host
Run these on the receiver host (Enclave 2). Both install types use the same commands.

```bash
systemctl is-active wd2l-receiver wd2l-capture wd2l-capture-nic wd2l-pcap-prune.timer wd2l-audit-seal.timer
df -h /var/lib/wd2l /var/log/wd2l
ls -lt /var/lib/wd2l/pcap | head -3
sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l
```

Container (Quadlet) only:

```bash
sudo podman ps --format '{{.Names}} {{.Image}}'
```

**You should see:** every unit `active`. Disks below your alarm level. A new `cap-*.pcap` file this hour. A spool count of 0. The container named `wd2l-receiver` runs the version you expect.
**If not:** a stopped unit: [Recover from an unplanned outage](recover-from-an-unplanned-outage.md). A full disk: [Free disk space](free-disk-space.md). A spool above 0 that stays: [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).

Then read the counters in the SIEM.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events forgotten_gap_events uncommitted_at_start output_dropped kernel_drops other_packets bad_frames hec_spool_files hec_rejected_events hec_thread_errors state_save_failed archive_age_s reconcile_unbalanced
```

**You should see:** all 0, `state_save_failed` false, and `archive_age_s` under an hour. For `other_packets` and `bad_frames`, anything above 0 means traffic that is not the log flow, or damage on the tap. Tell the security owner and the network owner. See [Reading it](../operations/state-of-health.md#reading-it).

### 9. Check the Enclave 1 side
You can't log in to the log server from Enclave 2. Read Enclave 1's state from the SIEM, and ask the Enclave 1 team to run the unit check. Panels 14 and 15 come from the sender's own health record.

```
index=wd2l sourcetype=wd2l:sender:health | head 1
| table _time events_in clients input_backlog_bytes bad_input stall_s sender_drops send_errors nic_carrier nic_tx_errors
```

**You should see:** `events_in` growing, `sender_drops`, `send_errors` and `bad_input` at 0, and `nic_carrier` true. Truncated and opaque events stay at your sources' usual level.
**If not:** ask the Enclave 1 team to check the aggregator, the sender and the egress NIC. A flat `events_in` for 5 minutes shows as amber `e1-input`, rule 5. It is expected while the aggregator is held for planned work. The Enclave 1 team runs this on the log server:

```bash
systemctl is-active wd2l-sender wd2l-egress-nic wd2l-egress-arp wd2l-audit-seal.timer
df -h /var/lib/wd2l /var/log/wd2l
```

Container (Quadlet) only: `sudo podman ps --format '{{.Names}} {{.Image}}'`.

### 10. Record the result
Write down the date, who checked, and any item that was not green, with the runbook you opened. Keep it where your team keeps its daily notes.

## Check it worked

The check is done when you have been through steps 1 to 9. The day is healthy when all of these are true:

- No alert is open without an owner.
- `fault_status` `ok`, `time_status` `ok`, `audit_ok` true on both sides, `audit_verify` `ok` or empty.
- `open_gap_events` 0, and every stream balanced or its loss accepted.
- `hec_spool_files` 0 and `output_dropped` 0.
- All units active on both hosts, and disks below your alarm level.

## If something goes wrong

| What you see | Open |
|---|---|
| Red status, panel 2 red, or `stream_lost`, `stream_missing` or a heartbeat that stays stale | [Recover from an unplanned outage](recover-from-an-unplanned-outage.md) |
| Open gaps, `reason=receiver_restart` or `output_dropped`, or events to bring back | [Replay a time window](replay-a-time-window.md) |
| `hec_spool_files` above 0, `hec_rejected_events`, rule 10 | [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md) |
| A disk filling, rule 11, `state_save_failed`, `audit_ok` false | [Free disk space](free-disk-space.md) |
| Time tile red, skew above 50 ms | [Fix a time sync fault](fix-a-time-sync-fault.md) |
| Reconciliation and Open gap events red for one old stream | Check that it really is a permanent gap, then [Accept a loss](accept-a-loss.md) |
| Audit tile red with `failed` | Tell the security owner. [Operations, audit trail](../operations/operations.md#alert-audit-trail) |
| The dashboard is empty or frozen | Check the receiver host (step 8). Panel 2 and "WD2L - Receiver silent" cover this |

## Call level 2

Call the level 2 engineering team if:

- a runbook above did not clear the problem;
- a stream is unbalanced with no open gaps, or `audit_verify` is `failed`;
- `gaps_forgotten`, `hec_records_lost`, or `hec_thread_errors` above 0 appears;
- `other_packets` or `bad_frames` rise and the network owner has no explanation.

Send them:

- this runbook name and the step you reached;
- the search and its output, with the time range;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"`, and the same for `wd2l-sender` from the Enclave 1 team;
- the `stream` ids involved;
- the host, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Audit and health](../design/07-audit-and-health.md) and [Loss detection and reconciliation](../design/06-loss-detection-and-reconciliation.md).
- Detail: [State of health](../operations/state-of-health.md) (the questions, the six segments, [Reading it](../operations/state-of-health.md#reading-it), [Alerts](../operations/state-of-health.md#alerts)), [Operations, alerts](../operations/operations.md#alerts) and [routine](../operations/operations.md#routine).
- Neighbours: [Recover from an unplanned outage](recover-from-an-unplanned-outage.md); [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md); [Free disk space](free-disk-space.md); [Replay a time window](replay-a-time-window.md); [Accept a loss](accept-a-loss.md); [Fix a time sync fault](fix-a-time-sync-fault.md).
