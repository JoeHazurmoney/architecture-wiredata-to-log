---
type: Runbook
title: Accept a loss
description: Record a permanent gap, so the dashboard counts it apart from new loss and the stream can retire.
tags: [wd2l, runbook, receiver, gaps, reconciliation, audit]
status: draft
---

# Accept a loss

**Run by:** the level 1 admin team. **Applies to:** the Enclave 2 receiver host, on container (Quadlet) and native RPM installs.
**Events at risk:** None. The receiver keeps running and nothing is deleted. After the stream retires, a replay can't add the accepted events.

Some gaps can never be filled. The packets never reached the capture NIC, and a re-send brings the events back under new numbers. The old stream then never balances. Its tiles stay red, so a new fault looks the same as the old one. This page records that the loss is accepted. The gap is then counted apart, and the evidence stays.

## When to use it

Use it when a gap is permanent and someone with the right to do so has accepted the loss. That means one of these:

- the events were re-sent from Enclave 1, and they arrived under new numbers;
- the events can't be had again, and the customer's process accepts that.

Don't use it before you have tried a replay. See [Replay a time window](replay-a-time-window.md). Don't use it for a stream that doesn't balance and has no gaps. That is an incident, and the command refuses it.

> **Not yet proven.** The tests, the software lab and a container check ran this command. It has not been run on real hosts. Call level 2 before you run it there for the first time.

## Before you start

- You need `sudo` on the receiver host. The command needs the same rights as stopping the service.
- The receiver must be running. It applies the request itself.
- Have the approval and its ticket number. They go into the reason, which auditors read.
- Have the gap details from the SIEM. This lists each stream that still has open gaps:

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events accepted_gap_events streams.*.open_gap_events
```

**Stop if** `open_gap_events` is 0. There is nothing to accept.

## Steps

### 1. Choose the stream and the ranges
Look up the stream's gaps.

```
index=wd2l sourcetype=wd2l:health type=gap stream=<stream> earliest=-30d
| table _time stream first_seq last_seq count reason
```

**You should see:** the ranges and the reason for each. The command accepts every open gap in the stream. To accept only some, note their numbers for `--range`.
**Stop if** you haven't replayed these numbers yet. A replay may still bring them back, above all after `receiver_restart` or `output_dropped`. See [Replay a time window](replay-a-time-window.md).

### 2. Accept the loss
Write a reason that makes sense a year from now. `--operator` is your name. It is recorded as your own claim.

Container (Quadlet). Don't add `--user 0`: root in this container may not write there.

```bash
sudo podman exec wd2l-receiver wd2l-receiver accept-loss --stream <stream> --reason "<ticket and why>" --operator <your name>
```

Native RPM:

```bash
sudo wd2l-receiver accept-loss --stream <stream> --reason "<ticket and why>" --operator <your name>
```

To accept only part, add `--range` once for each piece, for example `--range 120-228 --range 300-300`.

**You should see:** `accepted <count> events of stream <stream> as lost`. The command exits 0.
**Stop if** it says `refused`, or `no answer`. Go to [If something goes wrong](#if-something-goes-wrong).

### 3. Repeat for each stream
Run step 2 once for each stream you accept. Each one needs its own reason.

## Check it worked

Wait about a minute, then run both searches.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time open_gap_events accepted_gap_events reconcile_unbalanced reconcile_accepted
index=wd2l sourcetype=wd2l:health type=loss_accepted earliest=-1h
| table _time stream count ranges actor operator_self_declared reason
```

- `open_gap_events` no longer counts the accepted events. `accepted_gap_events` does.
- A stream with every gap accepted still shows `balanced` false. It is counted in `reconcile_accepted`.
- On the dashboard, Open gap events drops. Reconciliation is green when every other stream balances, and says how many are accepted.
- The audit trail holds a `loss_accepted` record. An auditor can list them with `wd2l-audit-report accepted`.
- In a container, `actor` may show only a number, such as `uid=995`. For the name, run `getent passwd 995` on the host.

A new gap on the same stream is open as usual. It turns the tiles red again.

The stream retires 7 days after it last sent anything (`--stream-retention`). It then drops out of both counts. The audit records stay.

## If something goes wrong

| What you see | Likely cause | What to do |
|---|---|---|
| `refused: no open gap in this stream` or `in range` | It was filled, or already accepted, or the numbers are wrong | Run the searches again and check the stream and range |
| `refused: unknown stream` | The id is wrong, or the stream has retired | Check the id. A retired stream has nothing open |
| `no answer in 15 s; the request was withdrawn` | The receiver is not running, or is too busy | `systemctl status wd2l-receiver`, then run the command again |
| `no answer in 15 s; the receiver took the request` | It stopped while it was applying it | Check the log and the searches above before you run it again |
| `no request directory` | An older release is running, or `--state` is elsewhere | Check the version. Add `--state <file>` as in `receiver.env` |
| `Permission denied` | You ran it as a user who can't write there | Run it with `sudo` |
| The tiles stay red | Another stream still has open gaps or doesn't balance | Search `type=reconcile` and look at the other streams |
| Accepted gaps show as open again | The host was rolled back to an older release | That is expected. They are accepted again after the upgrade |

The receiver log has one line for each request. Run `journalctl -u wd2l-receiver | grep accept-loss`.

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
