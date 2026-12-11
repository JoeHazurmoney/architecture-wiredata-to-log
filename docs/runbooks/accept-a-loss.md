---
type: Runbook
title: Accept a loss
description: Record a permanent gap, so the dashboard counts it apart from new loss and the stream can retire.
tags: [wd2l, runbook, receiver, gaps, reconciliation, audit]
status: draft
---

# Accept a loss

**Run by:** the level 1 admin team. **Applies to:** the Enclave 2 receiver host, on container (Quadlet) and native RPM installs.
**Events at risk:** None. The receiver keeps running and nothing is deleted. After the stream retires, a replay can't add the accepted events. A stream idle over 7 days retires at once.
**Proven:** on 2026-12-11, on container hosts running 1.5.0rc1. Two receivers accepted seven streams, one command each.
The audit records and `reconcile` fields were right, and nothing needed a restart.
Native RPM hosts, `--range`, a refusal and a roll back were not run. The accepted counts never rose, and no new gap followed.
The searches and the report command were corrected afterwards, and have not all run as written.

Some gaps can never be filled. The packets never reached the capture NIC, and a re-send brings the events back under new numbers. The old stream then never balances. Its tiles stay red, so a new fault looks the same as the old one. This page records that the loss is accepted. The gap is then counted apart, and the evidence stays.

## When to use it

Use it when a gap is permanent and someone with the right to do so has accepted the loss. That means one of these:

- the events were re-sent from Enclave 1, and they arrived under new numbers;
- the events can't be had again, and the customer's process accepts that.

Don't use it before you have tried a replay. See [Replay a time window](replay-a-time-window.md). Don't use it for a stream that doesn't balance and has no gaps. That is an incident, and the command refuses it.

## Before you start

- You need `sudo` on the receiver host. The command needs the same rights as stopping the service.
- The receiver must be running. It applies the request itself.
- Have the approval and its ticket number. They go into the reason, which auditors read.
- Have the gap details from the SIEM. This search shows each receiver and its streams:

```
index=wd2l sourcetype=wd2l:health type=health earliest=-15m
| eval host=mvindex(host,0) | dedup host
| table _time host open_gap_events accepted_gap_events streams.*.open_gap_events streams.*.idle_s
```

**You should see:** one row for each receiver. A receiver with no row has sent no health record for 15 minutes. Find out why first.
`idle_s` is the seconds since a stream last sent anything. Note which host holds each stream, because you run the command there.

**Stop if** `open_gap_events` is 0 on every row. There is nothing to accept.

## Steps

### 1. Choose the stream and the ranges
Look up the stream's gaps. `earliest=0` searches all time, because a permanent gap is often old.

```
index=wd2l sourcetype=wd2l:health type=gap stream=<stream> earliest=0
| eval host=mvindex(host,0)
| table _time host stream first_seq last_seq count reason
```

**You should see:** the ranges and the reason for each. The command accepts every open gap in the stream. To accept only some, note their numbers for `--range`.
**Stop if** you haven't replayed these numbers and the capture archive may still hold them. A replay may bring them back, above all after `receiver_restart` or `output_dropped`. See [Replay a time window](replay-a-time-window.md).

The archive deletes files after 7 days, so you may be too late to replay. To check, list its oldest files on that receiver host:

```bash
sudo ls -ltr --time-style=full-iso /var/lib/wd2l/pcap/ | head -4
```

Each file is named for the time it started, as `cap-<date and time>.pcap`. The receiver records a gap only after the events were sent. So if the oldest file started after the gap's `_time`, the capture is gone. Convert time zones before you compare.

Once the capture is gone, no replay can fill the gap. You may then go on. If you still need the events, have Enclave 1 [re-send them](replay-a-time-window.md#path-b-re-send-from-enclave-1) first.

**Accepting an idle stream is final.** Suppose `idle_s` is over 604800, which is 7 days. The stream then retires as you accept it, and a later replay can't add its events.

### 2. Accept the loss
Write a reason that makes sense a year from now. `--operator` is your name. It is recorded as your own claim. Always give it, because the other fields may not name you.

Container (Quadlet). Don't add `--user 0`: root in this container may not write there.

```bash
sudo podman exec wd2l-receiver wd2l-receiver accept-loss --stream <stream> --reason "<ticket and why>" --operator <your name>
```

Native RPM:

```bash
sudo wd2l-receiver accept-loss --stream <stream> --reason "<ticket and why>" --operator <your name>
```

> **Not yet proven.** The native RPM command and `--range` have not run on real hosts. Call level 2 before your first use of either.

To accept only part, add `--range` once for each piece, for example `--range 120-228 --range 300-300`.

**You should see:** `accepted <count> events of stream <stream> as lost`. The command exits 0.
**Stop if** it says `refused`, or `no answer`. Go to [If something goes wrong](#if-something-goes-wrong).

### 3. Repeat for each stream
Run step 2 once for each stream you accept. Each stream needs its own command, on the host that holds it. You may use the same reason text again, if it is true for each stream.

## Check it worked

Wait about a minute, then run these three searches.

```
index=wd2l sourcetype=wd2l:health type=health earliest=-15m
| eval host=mvindex(host,0) | dedup host
| table _time host open_gap_events accepted_gap_events reconcile_unbalanced reconcile_accepted retired_streams
```

```
index=wd2l sourcetype=wd2l:health type=loss_accepted earliest=-1h
| eval host=mvindex(host,0)
| rex "ranges.:(?<seq_ranges>\[\[.*?\]\])"
| table _time host stream count seq_ranges actor login_auid_reported operator_self_declared reason
```

```
index=wd2l sourcetype=wd2l:health type=reconcile earliest=-1h
| eval host=mvindex(host,0)
| table _time host stream balanced gaps_open gaps_accepted all_gaps_accepted
```

**You should see:**

- One `loss_accepted` row for each command. `count` and `seq_ranges` match what you meant to accept. The `rex` line is there because Splunk shows the nested `ranges` field as blank.
- On that receiver, `open_gap_events` has dropped by the accepted count.
- For a stream heard from in the last 7 days, `accepted_gap_events` rises by the count. If that stream doesn't balance, `reconcile_accepted` counts it too.
- For a stream idle longer than `--stream-retention` (7 days), both stay 0. It retired as you accepted it, so `retired_streams` goes up. This is normal.
- An accepted stream that didn't balance still shows `balanced` false, with `all_gaps_accepted` true. A stream never compared, such as the sender's records stream, has no `reconcile` row.

> **Not yet proven.** No accepted count has risen on real hosts, because every stream there was idle. No new gap on an accepted stream has been seen. The tests cover both.

On the dashboard:

- Open gap events drops. With several receivers, that tile reads only one of them, so trust the search.
- Reconciliation turns `OK` when every other stream balances. The tile shows `OK`, `RED` or `UNKNOWN`, never a count.
- The "Reconciliation by stream" table shows which streams are accepted.

To see who asked:

- `actor` is not a person. It is root on a native host, and the receiver's user on a container host.
- `login_auid_reported` is the user id you logged in with. `operator_self_declared` is what you typed after `--operator`.
- A container may show an id with no name, such as `uid=995`. On that host, `getent passwd <id>` gives the name.
- Records from 1.5.0rc1 and earlier show such an id as `uid=995(?)`.

The audit trail also holds each `loss_accepted` record. An auditor can list them on the receiver host. The same command serves both install types, because the RPM puts the tool on the host.

```bash
sudo -u wd2l wd2l-audit-report accepted --dir /var/log/wd2l --format csv
```

**You should see:** one line for each acceptance, with its ranges.

A new gap on the same stream is open as usual. It turns the tiles red again.

A stream retires 7 days after it last sent anything (`--stream-retention`). It then drops out of both accepted counts. The audit records stay.

## If something goes wrong

| What you see | Likely cause | What to do |
|---|---|---|
| `refused: no open gap in this stream` or `in range` | It was filled, or already accepted, or the numbers are wrong | Run the searches again and check the stream and range |
| `refused: unknown stream` | The id is wrong, or the stream has retired | Check the id. A retired stream has nothing open |
| `accepted_gap_events` stays 0 | The stream was idle over 7 days, and retired at once | This is normal. Check the `loss_accepted` search |
| `no answer in 15 s; the request was withdrawn` | The receiver is not running, or is too busy | `systemctl status wd2l-receiver`, then run the command again |
| `no answer in 15 s; the receiver took the request` | It stopped while it was applying it | Check the log and the searches above before you run it again |
| `no request directory` | An older release is running, or `--state` is elsewhere | Check the version. Add `--state <file>` as in `receiver.env` |
| `Permission denied` | You ran it as a user who can't write there | Run it with `sudo` |
| The tiles stay red | Another stream still has open gaps or doesn't balance | Search `type=reconcile` and look at the other streams |
| Accepted gaps show as open again | The host was rolled back to an older release | That is expected. They are accepted again after the upgrade |

The receiver log has one line for each request. Run `journalctl -u wd2l-receiver | grep accept-loss`.

> **Not yet proven.** No refusal and no roll back has run on real hosts. Those rows come from the code and the tests.

## Call level 2

Call the level 2 engineering team if:

- a stream is unbalanced with no open gaps;
- the command says `unexpected error`;
- you accepted the wrong stream or range. There is no command to take it back.

Send them:

- this runbook name and the step you reached;
- the exact command you ran and what it printed;
- the output of the searches above;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"`;
- the host, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Loss detection and reconciliation](../design/06-loss-detection-and-reconciliation.md#accepting-a-permanent-gap) and [Audit and health](../design/07-audit-and-health.md).
- Detail: [Operations, accepting a permanent loss](../operations/operations.md#accepting-a-permanent-loss); [Audit and health, reconciliation](../design/audit-and-health.md#7-reconciliation).
- Neighbours: [Replay a time window](replay-a-time-window.md), [Recover from an unplanned outage](recover-from-an-unplanned-outage.md), [Daily health check](daily-health-check.md).
