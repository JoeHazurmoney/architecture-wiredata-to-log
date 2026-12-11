---
type: Runbook
title: Replay a time window
description: Bring back events for a time window, first from the Enclave 2 capture archive, then from the Enclave 1 log retention server.
tags: [wd2l, runbook, receiver, sender, replay, retention]
status: draft
---

# Replay a time window

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None while you stop the receiver for the replay. tcpdump keeps capturing, so the stop loses nothing. After a crash, a replay can put some events in the SIEM twice.

The link is one way, so Enclave 2 can't ask for lost events again. There are two places to get them back. The capture archive on the receiver host holds every packet that reached the capture NIC. The log retention server in Enclave 1 holds a one-year copy of every event the aggregator collected. Try the archive first. It is quicker, and the events come back under their old numbers.

## When to use it

Use it when a `gap` record names events you need back, or you must recover a window by request.

| What you see | Where to replay from |
|---|---|
| `gap`, `reason=receiver_restart` or `output_dropped` | The capture archive (path A) |
| `gap`, `reason=not_received`, and the receiver was down but the capture ran | The capture archive (path A) |
| `gap` with `kernel_drops` rising | The archive may have them. Try path A, then path B for the rest |
| `gap`, `reason=not_received` with `heartbeat_stale` at the same time | Enclave 1 (path B). The packets never arrived |
| `stream_missing`, or `shutdown_unread_bytes` above 0 | Enclave 1 (path B) |
| Open gaps remain after path A | Enclave 1 (path B) |

Don't use it to fix an outage in order. Use [Recover from an unplanned outage](recover-from-an-unplanned-outage.md), which calls this page. Don't use it for a SIEM that is down. The spool sends those events by itself. See [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).

## Before you start

- You need `sudo` on the receiver host for path A. For path B you need the Enclave 1 team, by phone or ticket.
- Have the gap details from the SIEM: the `stream`, `first_seq`, `last_seq`, `count`, `reason` and the time.

```
index=wd2l sourcetype=wd2l:health type=gap earliest=-24h
| table _time stream first_seq last_seq count reason
```

- Know the SIEM options in `/etc/wd2l/receiver.env`: `--hec-url`, `--hec-token-file`, `--hec-ca`, `--spool-dir`, `--default-index`, `--health-index`.
- The replay needs the audit token too: `--hec-audit-token-file`. If your site uses one token, name the same file twice.

**Stop if** the receiver host has a full disk. Free space first with [Free disk space](free-disk-space.md).

## Steps

### Path A: replay from the Enclave 2 capture archive

### 1. Choose the archive files
Each file holds one hour. The names are `cap-<date and time>.pcap`. Pick the files that cover the gap time, and one on each side. Extra files are safe: events already delivered are skipped.

```bash
sudo ls -l --time-style=full-iso /var/lib/wd2l/pcap/
date
```

**You should see:** a file for each hour back to 7 days. A file's modification time is the last packet it holds. The SIEM and `ls` may show different time zones, so convert before you compare.
**Stop if** no file covers the window. The archive keeps 7 days. Go to path B.

### 2. Stop the live receiver
The replay and the live receiver share the state file and the audit directory. The replay refuses to start while the receiver runs.

```bash
sudo systemctl stop wd2l-receiver
```

**You should see:** `systemctl is-active wd2l-receiver` prints `inactive`. tcpdump (`wd2l-capture`) keeps running.

### 3. Run the replay
The archive directory is `0750 wd2l:wd2l`. Your own shell can't expand a `*` in it. Use `sh -c` under `sudo`, as below. Replace `cap-20260925*.pcap` with your files. You can name files one by one instead.

Native RPM:

```bash
sudo -u wd2l sh -c 'python3 -m wd2l.receiver \
    --pcap /var/lib/wd2l/pcap/cap-20260925*.pcap \
    --state /var/lib/wd2l/state.json \
    --hec-url https://siem.enclave2.example:8088 --hec-token-file /etc/wd2l/hec.token \
    --hec-ca /etc/wd2l/siem-ca.pem --spool-dir /var/lib/wd2l/spool \
    --default-index enclave1 --health-index wd2l \
    --audit-dir /var/log/wd2l --hec-audit-token-file /etc/wd2l/hec-audit.token'
```

Container (Quadlet). Read the image from the unit file with `grep ^Image= /etc/containers/systemd/wd2l-receiver.container`. `--network host` lets the replay reach the SIEM.

```bash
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
```

Use your own SIEM values from `/etc/wd2l/receiver.env`. `--audit-dir` records the replay as a `replay_run` audit record that names you. A start can wait up to about 3 minutes for the clock.

**You should see:** one JSON summary line when it ends. `late_fills` is how many gap events the replay recovered. `open_gap_events` is what is still missing.
**Stop if** it refuses to start with `audit directory … is in use by another wd2l process`. The receiver is still running. Stop it and run again.

### 4. Start the receiver again

```bash
sudo systemctl start wd2l-receiver
journalctl -u wd2l-receiver -n 5 --no-pager
```

**You should see:** `loaded state for … streams` and `capturing on ens256, dst 10.255.255.2:5514`. Use your capture NIC name in place of `ens256`. The restart shows as a gap. The next replay fills it.

### Path B: re-send from Enclave 1

### 5. Find the window
For each gap that is still open, find the events on either side. Add a margin. Numbering follows the aggregator's delivery order, which is close to time order but not exact.

```
index=enclave1 wd2l_stream=<stream> (wd2l_seq=<first_seq minus 1> OR wd2l_seq=<last_seq plus 1>)
| table _time host source wd2l_seq
```

**You should see:** the times of the events on either side of the gap. Give the Enclave 1 team the start time, the end time, and the host if only one host is affected. The Enclave 1 team can't see your SIEM. Nothing goes back across the link.

### 6. Ask Enclave 1 to replay the window
The Enclave 1 team does this on the aggregator. The aggregator reads the window back from the retention server. It routes the events to the `wd2l-sender` output **only**. Not back to the retention server, or that window is stored twice.

> **Not yet proven.** The sources describe this replay in general terms. The lab has no aggregator replay from the retention server, and no shipped file records one run end to end. The exact clicks depend on the aggregator. The retention server guide asks for a practice replay of a 5-minute window at deployment. Ask the Enclave 1 team when they last did one.

The example in the log server guide uses Cribl Stream: a Filesystem or S3 collector over the retention data. It runs for the time window. It routes to the TCP JSON destination only. Check menu names against your version.

On the log server, the Enclave 1 team can watch the sender send the replay:

```bash
journalctl -u wd2l-sender --since -5min | grep last_seq
```

**You should see:** `last_seq` climbing each minute.
**Stop if** the retention server has no copy for the window. A full queue for the retention server means a window with no copy. Go to [Call level 2](#call-level-2).

### 7. Check in Enclave 2
The events arrive as new events with new numbers, in the sender's current run.

```
index=enclave1 earliest=<window start> latest=<window end> | stats count by host
```

**You should see:** the counts for the window match what the Enclave 1 team replayed. Events that had already arrived land twice. Remove them in searches.

```
index=enclave1 earliest=<window start> latest=<window end>
| dedup host source _time _raw
```

## How duplicates are handled

| Path | Duplicates | Remove them |
|---|---|---|
| A: archive replay | Events already delivered are skipped, and counted as `duplicates`. After a **crash**, a replay can send events that had already reached the SIEM, because the receiver had not seen them confirmed | `\| dedup wd2l_stream wd2l_seq` |
| B: re-send from Enclave 1 | Events that had already arrived come back with new numbers, so nothing skips them | `\| dedup host source _time _raw` |
| Rejected files moved back | Moving files from `spool/rejected/` back can duplicate events the SIEM took from the same batch | `\| dedup wd2l_stream wd2l_seq` |

## Check it worked

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events late_fills duplicates uncommitted_at_start reconcile_unbalanced
index=wd2l sourcetype=wd2l:health type=reconcile earliest=-3h
| table _time stream cut balanced gaps_open gaps_forgotten
```

- After path A, `open_gap_events` for the filled gaps is 0, and the stream shows `balanced` true at the next cut. A replay brings events back under their old numbers.
- After path B, the old stream stays unbalanced for good. This is expected. The `gap` records and the re-sent events are the record of what happened. When the loss is approved, record it with [Accept a loss](accept-a-loss.md).
- `systemctl is-active wd2l-receiver wd2l-capture` says `active`.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| Replay refuses to start | The live receiver is running | Stop it and run again |
| The `*` matched nothing, and the replay fails on a missing file | Your shell expanded it, or the name is wrong | Use `sh -c` as in step 3, and check names with `sudo ls /var/lib/wd2l/pcap/` |
| `open_gap_events` still above 0 after path A | Those packets never reached the capture NIC | Path B |
| A replay of old files fails because a file is gone | The prune timer deleted it after 7 days | Path B |
| Replay sends events that were already in the SIEM | A crash left events unconfirmed | Expected. Use the `dedup` in the table |
| Stream stays unbalanced after path B | The events came back with new numbers | Expected. [Accept a loss](accept-a-loss.md) turns the tiles green |
| Unbalanced with no open gaps | Events counted on one side only, or changed on the way | Not normal. Call level 2. See [reconciliation not balanced](../operations/operations.md#alert-reconciliation-not-balanced) |
| `gaps_forgotten` record | A stream passed 100,000 open gap ranges. A replay can't fill the oldest | Path B. Call level 2 |

## Call level 2

Call the level 2 engineering team if:

- a replay fails for a reason not in the table above;
- the archive and the retention server both lack the window;
- a stream is unbalanced with no open gaps;
- the receiver does not start after a replay.

Send them:

- this runbook name and the step you reached;
- the exact replay command you ran, with tokens left out, and its JSON summary;
- the `gap` records: `stream`, `first_seq`, `last_seq`, `count`, `reason`;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"` and the same for `wd2l-sender`;
- the host, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Loss detection and reconciliation](../design/06-loss-detection-and-reconciliation.md) and [Failure modes and recovery](../design/12-failure-modes-and-recovery.md).
- Detail: [Operations, replay from the capture archive](../operations/operations.md#replay-from-the-capture-archive); [Operations, re-sending from Enclave 1](../operations/operations.md#re-sending-from-enclave-1); [Containers, replay from the archive](../deployment/containers.md#replay-from-the-archive).
- Detail in Enclave 1: [Retention server, replay a time window](../deployment/retention-server.md#5-replay-a-time-window); [Log server, aggregator](../deployment/log-server.md#5-log-aggregator).
- Neighbours: [Accept a loss](accept-a-loss.md), [Recover from an unplanned outage](recover-from-an-unplanned-outage.md), [Free disk space](free-disk-space.md), [Stop, start and restart the sender and receiver](stop-start-and-restart.md).
