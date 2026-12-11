---
type: Runbook
title: Recover from an unplanned outage
description: Find which side or segment failed after a crash, an unplanned reboot or a cut link, bring wd2l back in the safe order, and recover the lost events.
tags: [wd2l, runbook, sender, receiver, outage, replay]
status: stable
---

# Recover from an unplanned outage

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** events sent while Enclave 2 was not capturing or the link was cut. These reach Enclave 2 only if Enclave 1 sends them again. Events the receiver took but did not confirm are in the capture archive and come back with a replay.

Something stopped without warning: a crash, a reboot, or a cut link. The wire is one way, so Enclave 2 can never ask for what it missed. The order matters. Start Enclave 2 first, then the sender, so nothing is sent while nothing captures. Then read what was lost and recover it from the right place.

## When to use it

Use it when one of these happens without a plan:

- "WD2L - Heartbeat stale", "WD2L - Receiver silent", "WD2L - Fault segment" or "WD2L - Events lost in transfer" fires.
- The dashboard shows red, or its tiles are frozen.
- A host rebooted, a unit crashed, or someone reports the link or tap was cut.

Don't use it when you planned the stop. Use [Stop, start and restart the sender and receiver](stop-start-and-restart.md). Don't use it when only the SIEM is down or slow. Use [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).

## Before you start

- You need `sudo` on the Enclave 2 receiver host and on the Enclave 1 log server. You can't reach Enclave 1 from Enclave 2, so you need the Enclave 1 team by phone or ticket.
- You need SIEM search access to `index=wd2l`.
- Do not delete `/var/lib/wd2l/state.json` (receiver) or `/var/lib/wd2l/sender.json` (log server). Without the receiver's file, everything before the first event it sees is reported missing. Without the sender's file, its restart count starts over.

**Stop if** the receiver says its state file is unreadable. Do not move it aside. Go to [Call level 2](#call-level-2).

## Steps

### 1. Find which side and segment failed
The receiver names the fault, so read its verdict first. Run this in the SIEM.

```
index=wd2l sourcetype=wd2l:health type=fault | head 5
| table _time fault_status fault_segment fault_rule fault_detail previous_status
```

**You should see:** a `fault_segment` and a `fault_rule`. The common ones are below. The full table is in [Reading it](../operations/state-of-health.md#reading-it).

| Segment and rule | Meaning | Where to look |
|---|---|---|
| `boundary`, rule 1 | The capture NIC lost carrier | Optic, fiber, tap monitor port, `ip link show <nic>` |
| `e1-sender/boundary`, rule 3 | Nothing arrives and the last run did not end cleanly | Ask Enclave 1: is `wd2l-sender` running, does the egress NIC have carrier? Then tap and fiber |
| `e2-capture`, rule 8 or 11 | Kernel drops, or the archive is not written | `wd2l-capture`, host load |
| `e2-siem`, rule 10 | Delivery to the SIEM | Go to the SIEM runbook |

If the dashboard is frozen and "WD2L - Receiver silent" fired, the receiver or its host is down. Check the host directly.

On the Enclave 2 receiver host:

```bash
uptime -s
systemctl status wd2l-receiver wd2l-capture wd2l-capture-nic --no-pager
journalctl -u wd2l-receiver -b --no-pager | tail -20
```

Container (Quadlet) only:

```bash
sudo podman ps --format '{{.Names}} {{.Image}}'
```

On the Enclave 1 log server (ask the Enclave 1 team if you can't reach it):

```bash
uptime -s
systemctl status wd2l-sender wd2l-egress-nic wd2l-egress-arp --no-pager
journalctl -u wd2l-sender -b --no-pager | tail -20
```

Container (Quadlet) only:

```bash
sudo podman ps --format '{{.Names}} {{.Image}}'
```

**You should see:** which unit is not `active`, or a boot time that explains the gap. Write down the time the outage began.
**Stop if** the receiver is up and the fault is `boundary` with no carrier. This is a cable or tap problem. Tell the Enclave 1 team and the network owner. Then go on from step 4 after the link is back.

### 2. Start Enclave 2 first
The capture must run before the sender sends. Units start on their own after a reboot. A crashed unit restarts by itself after 2 seconds (`Restart=always`). Check before you start anything by hand.

If Enclave 2 will stay down a while, ask the Enclave 1 team to hold the aggregator. They then stop the sender. See steps 1 and 2 of [Stop, start and restart the sender and receiver](stop-start-and-restart.md). Events sent while the capture is down are lost to Enclave 2. The aggregator queue keeps them for the sender.

Both install types use the same commands. Run them on the receiver host.

```bash
sudo systemctl start wd2l-capture wd2l-receiver     # wd2l-capture-nic starts with them
ip -d link show ens256                  # UP, PROMISC, NOARP, no address
ls -lt /var/lib/wd2l/pcap | head -3    # a new capture file
journalctl -u wd2l-receiver -b --no-pager | tail -5
```

Replace `ens256` with your capture NIC (`IFACE` in `/etc/wd2l/capture.env`).

**You should see:** the log lines `loaded state for … streams` and `capturing on ens256, dst 10.255.255.2:5514`. After a crash you may also see this warning. It is expected, and step 6 fixes it.

```
<N> events were handed to the output but not confirmed before the last stop; they are reported as gaps (reason=receiver_restart). Replay the archive to fill them.
```

The receiver waits for chrony, up to about 3 minutes, before it starts. `heartbeat_stale` is expected until the sender runs.
**Stop if** the unit does not stay `active`, or the log says the state file is unreadable. Go to [If something goes wrong](#if-something-goes-wrong).

### 3. Start the sender on the log server (Enclave 1)
Only start it once Enclave 2 is capturing. Ask the Enclave 1 team to run this if you can't.

```bash
systemctl is-active wd2l-egress-nic
ip neigh show dev ens224                # 10.255.255.2 lladdr 02:00:00:00:00:02 PERMANENT
sudo nft list table inet wd2l | head    # the egress firewall is loaded
sudo systemctl start wd2l-sender
journalctl -u wd2l-sender -n 5 --no-pager
```

Container (Quadlet) only: if someone ran `sudo systemctl mask wd2l-sender`, run `sudo systemctl unmask wd2l-sender` first. Native hosts only: if someone disabled the unit, `sudo systemctl enable --now wd2l-sender` starts it.

**You should see:** the log line `boot <B> after stream <old id> (last seq <N>)`. The new run names the old one. Note `<N>`: it is the last number the old run sent.
**Stop if** `wd2l-egress-nic` is not `active`, or the log says the sender state is unreadable: `restart count starts over`. Go to [If something goes wrong](#if-something-goes-wrong).

### 4. Release the aggregator
If the Enclave 1 team held the aggregator, they release it now. The queue drains through the sender. Each minute, `journalctl -u wd2l-sender` shows `last_seq` rising.

If nobody held it, there is nothing to release.

### 5. Confirm the heartbeats and read what was lost
Run this in the SIEM, with the time range set to cover the outage.

```
index=wd2l sourcetype=wd2l:health type!=health earliest=-6h
| table _time type stream last_seq first_seq count reason idle_s replaced_by boot previous_boot
```

**You should see:** `stream_start` for the new run, then `heartbeat_restored`. Then you may see any of these records. Use this table to decide what to do next.

| Record | What it means | What to do |
|---|---|---|
| `gap`, `reason=receiver_restart` | The receiver stopped without a clean stop | Step 6, replay from the archive |
| `gap`, `reason=output_dropped` | The receiver took the events but could not send them | Fix the SIEM or disk first, then step 6 |
| `gap`, `reason=not_received` with the receiver up | Packets never reached the capture NIC | Check `kernel_drops` and NIC errors: [events lost](../operations/operations.md#alert-events-lost-typegap). Try step 6 anyway if `kernel_drops` rose |
| `gap`, `reason=not_received`, with `heartbeat_stale` at the same time | The link, the capture or Enclave 1 was down | Step 7, re-send from Enclave 1 |
| `stream_lost` | A sender run went quiet without a clean stop (`stream_end`) | Look for `gap` records for that `stream`. Handle them as above |
| `stream_missing` | A sender run never reached Enclave 2 | Step 7, re-send from Enclave 1 |
| `sender_boot_reset` | The sender's state file was lost or replaced | Nothing is lost by itself. Ask the Enclave 1 team why `/var/lib/wd2l/sender.json` was lost |

Also read the latest summary for the counters:

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events uncommitted_at_start output_dropped kernel_drops heartbeat_age_s fault_status
```

Write down each `stream`, `first_seq`, `last_seq`, `count` and `reason`.

### 6. Replay the capture archive
The archive is the first place to look. It holds every packet that reached the capture NIC. A replay sends only events the SIEM does not already have, so extra files are safe. After a crash, a replay can send events that already reached the SIEM. Remove duplicates in searches with `| dedup wd2l_stream wd2l_seq`.

First list the files. Each holds one hour. Pick those that cover the gap time, and one on each side.

```bash
sudo ls -l /var/lib/wd2l/pcap/
```

The archive directory is `0750 wd2l:wd2l`. Your own shell can't expand a `*` in it. Use `sh -c` under `sudo`, as below. Replace `cap-20260925*.pcap` with your files.

The replay and the live receiver share the state file and the audit directory. Stop the receiver first, or the replay refuses to start.

Native RPM:

```bash
sudo systemctl stop wd2l-receiver
sudo -u wd2l sh -c 'python3 -m wd2l.receiver \
    --pcap /var/lib/wd2l/pcap/cap-20260925*.pcap \
    --state /var/lib/wd2l/state.json \
    --hec-url https://siem.enclave2.example:8088 --hec-token-file /etc/wd2l/hec.token \
    --hec-ca /etc/wd2l/siem-ca.pem --spool-dir /var/lib/wd2l/spool \
    --default-index enclave1 --health-index wd2l \
    --audit-dir /var/log/wd2l --hec-audit-token-file /etc/wd2l/hec-audit.token'
sudo systemctl start wd2l-receiver
```

Container (Quadlet). Read the image from the unit file with `grep ^Image= /etc/containers/systemd/wd2l-receiver.container`.

```bash
sudo systemctl stop wd2l-receiver
sudo sh -c 'podman run --rm --network host --user wd2l \
  -v /etc/passwd:/etc/passwd:ro -v /etc/group:/etc/group:ro \
  -v /var/lib/wd2l:/var/lib/wd2l -v /var/log/wd2l:/var/log/wd2l:z -v /etc/wd2l:/etc/wd2l:ro,z \
  ghcr.io/joehazurmoney/wd2l:<version> wd2l-receiver \
  --pcap /var/lib/wd2l/pcap/cap-20260925*.pcap \
  --state /var/lib/wd2l/state.json \
  --hec-url https://siem.enclave2.example:8088 --hec-token-file /etc/wd2l/hec.token \
  --hec-ca /etc/wd2l/siem-ca.pem --spool-dir /var/lib/wd2l/spool \
  --default-index enclave1 --health-index wd2l \
  --audit-dir /var/log/wd2l --hec-audit-token-file /etc/wd2l/hec-audit.token \
  --chrony-addr 127.0.0.1:323'
sudo systemctl start wd2l-receiver
```

Use the values from your `/etc/wd2l/receiver.env` for the SIEM options. The values above are the examples from the guides. The replay start can wait up to about 3 minutes for the clock.

**You should see:** one JSON summary line. `late_fills` is how many gap events the replay recovered. `open_gap_events` is what is still missing.
**Stop if** the replay refuses to start because the audit directory is in use. The receiver is still running. Stop it and try again.

### 7. Ask Enclave 1 to re-send what the archive did not hold
Do this for every gap that is still open. The Enclave 1 team replays the window from the log retention server. They route it to the `wd2l-sender` output only.

Give them the `stream`, the `first_seq` and `last_seq`, and the window. For tighter bounds, find the events on either side in the SIEM:

```
index=enclave1 wd2l_stream=<stream> (wd2l_seq=<first_seq minus 1> OR wd2l_seq=<last_seq plus 1>)
```

Ask for a margin. The numbering follows the aggregator's delivery order, which is close to time order but not exact. The events arrive as new events with new numbers. Ones that had already arrived land twice. Remove them in searches with `| dedup host source _time _raw`. The details are in [Replay a time window](replay-a-time-window.md).

### 8. Confirm reconciliation
Wait for the next hourly reconcile record, or check the counters now.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events late_fills duplicates reconcile_unbalanced fault_status
index=wd2l sourcetype=wd2l:health type=reconcile earliest=-3h
| table _time stream cut balanced gaps_open gaps_forgotten events_delivered
```

**You should see:** `open_gap_events` 0 for gaps a replay filled, and `balanced` true for those streams at the next cut.
**Stop if** a stream stays unbalanced after a replay. Go to [If something goes wrong](#if-something-goes-wrong).

A gap left after steps 6 and 7 is permanent. When the loss is approved, record it with [Accept a loss](accept-a-loss.md).

## Check it worked

- `systemctl is-active wd2l-receiver wd2l-capture` says `active` on the receiver host. `systemctl is-active wd2l-sender wd2l-egress-nic` says `active` on the log server.
- The latest `type=health` record has `heartbeat_age_s` near 1 or less, `fault_status` `ok`, and `time_status` `ok`.
- `open_gap_events` is 0, or each gap left is one you sent to Enclave 1 for a re-send. Accept those once the events arrive.
- A new file appears in `/var/lib/wd2l/pcap` each hour (`archive_age_s` under an hour).
- The Enclave 1 count recovers: `index=enclave1 earliest=-15m | stats count by host`.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| Receiver starts, then stops with `state file … is unreadable` | The state file is damaged | Do not move or delete it. Go to Call level 2 |
| `stream_missing` or many gaps right after the sender started | The sender ran while nothing captured | Step 7 |
| Stream stays unbalanced after a replay | The events came from a re-send, so they have new numbers | Expected. The old stream never balances again. Check the events arrived, then [Accept a loss](accept-a-loss.md) |
| Unbalanced and no open gaps | Events counted on one side only, or changed on the way | This is not normal. Go to Call level 2. See [reconciliation not balanced](../operations/operations.md#alert-reconciliation-not-balanced) |
| `sender_boot_reset` | The sender's state file was lost | Nothing is lost by itself. Ask why the file was lost |
| Replay summary still shows `open_gap_events` above 0 | Those packets never reached the capture NIC | Step 7 |
| `state_save_failed` is true | `/var/lib/wd2l` is full or read-only | Go to [Free disk space](free-disk-space.md) |
| `gaps_forgotten` record, or `forgotten_gap_events` above 0 | A stream passed 100,000 open gap ranges. A replay can't fill the oldest | Re-send from Enclave 1. Go to Call level 2 |
| Heartbeats never return after step 3 | Link, tap or egress NIC | Ask Enclave 1 about carrier on the egress NIC, then check the tap and fiber. See [Reading it](../operations/state-of-health.md#reading-it) |
| `kernel_drops` rising | The receiver host cannot keep up | Check CPU and the NIC receive ring. See [events lost](../operations/operations.md#alert-events-lost-typegap) |

## Call level 2

Call the level 2 engineering team if:

- the state file is unreadable, or a unit will not stay up after step 2 or step 3;
- a stream is unbalanced with no open gaps;
- `gaps_forgotten` appears, or a gap cannot be recovered from the archive or from Enclave 1;
- the `boundary` fault does not clear after the Enclave 1 team and the network owner checked the link.

Send them:

- this runbook name and the step you reached;
- the output of the step 1 and step 5 searches;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"` and the same for `wd2l-sender`;
- the `stream` ids, `first_seq`, `last_seq` and `reason` of each gap;
- the host names, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Failure modes and recovery](../design/12-failure-modes-and-recovery.md) and [Loss detection and reconciliation](../design/06-loss-detection-and-reconciliation.md).
- Detail: [Operations](../operations/operations.md) (health records, gap reasons), [Planned downtime](../operations/planned-downtime.md) ("If something went wrong"), [Audit and health](../design/audit-and-health.md#10-where-is-the-fault-the-rules) (the fault rules).
- Neighbours: [Replay a time window](replay-a-time-window.md); [Accept a loss](accept-a-loss.md); [Stop, start and restart the sender and receiver](stop-start-and-restart.md); [Free disk space](free-disk-space.md); [Fix a time sync fault](fix-a-time-sync-fault.md); [Daily health check](daily-health-check.md).
