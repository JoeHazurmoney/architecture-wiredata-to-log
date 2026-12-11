---
type: Design
title: Loss detection and reconciliation
description: How wd2l keeps its core promise that every event is delivered or reported lost by number, how gaps close, how both sides prove they agree, and what can never be detected.
tags: [wd2l, design, loss-detection, reconciliation, sequence-numbers]
status: stable
---

# 06. Loss detection and reconciliation

This page explains the core promise: **every event the sender numbers is either delivered intact or reported lost by its exact number.** It covers how losses are found, why each gap has a reason, how a gap closes, how both sides prove they agree, and where the promise stops. It is for reviewers, auditors and the level 2 engineering team. [04](04-sender.md) and [05](05-receiver.md) describe the two programs. [07](07-audit-and-health.md) covers the records and alerts this page produces.

## Why the promise is "report", not "recover"

Across a one-way link, the sender can never learn that a packet was lost. So wd2l can't resend anything by itself. What it can do is make every loss visible, exact and permanent in the record. A person then recovers the events from one of the two copies ([02](02-architecture.md)).

The promise has three parts:

1. **Detect.** Every missing number is noticed, including at the end of a burst and across restarts.
2. **Report.** Each loss becomes a `gap` record naming the stream, the first and last number, the count and a reason.
3. **Prove.** A set hash on each side shows that the delivered events are exactly the numbered ones, unchanged.

## What a number means

The sender gives each event the next number in its run, under one lock, before it sends anything ([04](04-sender.md)). So a number is a promise that exactly one event exists under it. A stream is one sender run, named by a random 64-bit `stream_id`. The pair (`stream_id`, `seq`) names one event forever.

**The promise starts at numbering.** Anything that never got a number is outside it: a line the aggregator never sent, or input the sender accepted but hadn't numbered when it crashed. [What can never be detected](#what-can-never-be-detected) lists these.

**A number the sender couldn't send still counts.** If a send fails, the number is already used. The receiver reports it as a gap like any other.

## How the receiver tracks numbers

For each stream the receiver keeps three things:

| Name in the code | What it is |
|---|---|
| `lo` | The lowest number not yet settled. Everything below it was delivered or declared a gap. |
| `above` | Numbers at or above `lo` that already arrived, out of order. |
| `known` | The highest number known to exist, from an event or a heartbeat's `seq`. |

When an event arrives with `seq` equal to `lo`, `lo` moves up past it and past any numbers waiting in `above`. Numbers between `lo` and `known` that haven't arrived are **holes**. A hole isn't yet a loss: it may be a piece still on its way.

**When a hole becomes a gap.** A hole is "overtaken" once something shows a higher number exists: a later event, or a heartbeat whose `seq` is higher. The receiver notes the time each time `known` grows. Once a hole has been overtaken for longer than the gap window (`--gap-window`, 2 s), it is declared a gap. The window lets a slightly late piece still arrive. It is short, because pieces are sent back to back and the link adds only milliseconds.

**Why heartbeats matter here.** Each heartbeat's `seq` is the last number sent. If the last few events of a burst are lost, no later event would arrive to overtake them. The next heartbeat does it within a second.

```mermaid
stateDiagram-v2
    [*] --> Delivered: arrives in order
    [*] --> Hole: a higher number shows it exists
    Hole --> Delivered: arrives within the gap window
    Hole --> Gap: still missing after the gap window
    Delivered --> Gap: the output gave up on it
    Gap --> Filled: arrives later, from a replay
    Filled --> [*]
    Delivered --> [*]
    Gap --> [*]: never filled, stays reported
```

"Delivered" here means handed to the output. It becomes final only once the SIEM accepts it or it is on disk, as [Delivered means durable](#delivered-means-durable) explains.

**Duplicates.** A number already delivered is dropped and counted. A number inside a declared gap is not a duplicate: it fills the gap, counts in `late_fills`, and is delivered.

## Gap reasons

Every gap carries one `reason`. The reason says where the loss happened, and so which copy can recover it.

| `reason` | What happened | Where the events are now | How to close it |
|---|---|---|---|
| `not_received` | The packets never reached the receiver: lost on the wire, the link down, the sender's send failed, or the receiver was down while tcpdump kept capturing | In the archive if tcpdump caught them. Otherwise only in Enclave 1. | Replay the archive first. If that fills nothing, re-send from Enclave 1. |
| `receiver_restart` | Holes still open, or events not yet confirmed, when the receiver last stopped or crashed | In the archive | Replay the archive |
| `output_dropped` | Received and checked, but the memory queue or the spool was full | In the archive | Fix the SIEM or the disk, then replay |

The [operations guide](../operations/operations.md#gap-reasons) gives the steps for each. The fault rules use the reasons too. New `not_received` gaps with capture NIC errors point at the fiber. With kernel drops, they point at the receiver host ([07](07-audit-and-health.md)).

## Heartbeats and silence

Numbers find losses inside a run. Heartbeats find silence: a run that stopped, or a link that broke.

| Record | When | What it tells |
|---|---|---|
| `heartbeat_stale` | No heartbeat from any stream for `--hb-timeout` (5 s) | The sender, its NIC, the tap or the fiber stopped. Written once, until heartbeats return. |
| `heartbeat_restored` | The first heartbeat after a stale one | The silence is over. |
| `stream_end` | A heartbeat with `final: true` | The run stopped on purpose. Its last number is known exactly. |
| `stream_lost` | No frame from a run for `--stream-lost-after` (60 s), and no final heartbeat | The run ended without a clean stop, or the link is down. |

**Why the final heartbeat goes three times.** Nothing acknowledges it. If the only copy were lost, a clean stop would look like a crash (`stream_lost`). Three copies, 50 ms apart, make that unlikely. The receiver acts on the first.

**The limit of a one-way link.** While nothing arrives, Enclave 2 can't tell "sender down" from "fiber cut". Once frames return, the next heartbeat settles it. An unchanged `boot` and a long `uptime` mean the sender stayed up and the link was the problem. A planned stop has no such doubt, because the final heartbeat says so.

## Linked streams across restarts

Each sender restart starts a new stream with numbers from 1. Without more, two losses would be invisible: the tail of the old run lost on the way, and a whole run that never reached Enclave 2. The sender's state file closes both ([04](04-sender.md)). Every heartbeat of a run carries:

| Key | What it says |
|---|---|
| `boot` | This run's restart count |
| `prev_stream` | The previous run's `stream_id` |
| `prev_last_seq` | The last number the previous run recorded |

On a new run's first heartbeat, the receiver checks it against what it knows.

| Case | What the receiver does | Record |
|---|---|---|
| The previous run is known, and its tail never arrived | Raises the old run's `known` to `prev_last_seq`. The tail becomes a gap after the window. | `gap`, and `stream_lost` with `replaced_by` if the old run didn't end cleanly |
| The previous run was never seen at all | Creates a placeholder for it, with `known` set to `prev_last_seq`. Every number becomes a gap. | `stream_missing` with its stream id, `boot` and `last_seq` |
| `boot` jumped by more than one | Reports the runs in between. Their ids and event counts are unknown. | `stream_missing` with `first_boot`, `last_boot` and `runs` |
| `boot` went down or stayed the same | The sender's state file was lost or replaced | `sender_boot_reset` |

```mermaid
sequenceDiagram
    participant A as Sender run A
    participant B as Sender run B
    participant R as Receiver
    A->>R: events 1 to 950, heartbeats up to 950
    Note over A,R: the link breaks, A sends 951 to 1000 into it
    A->>A: saves last_seq 1000, then restarts as run B
    Note over A,R: the link returns
    B->>R: first heartbeat, boot 8, prev_stream A, prev_last_seq 1000
    R->>R: raise A's known number to 1000
    R->>R: stream_lost for A, unless already reported
    R->>R: after the gap window, gap in A for 951 to 1000
```

**Two limits.** A receiver with no state file doesn't report runs from before it started, since it has no history to compare. The records stream isn't linked across runs, since it carries no `boot` or `prev_*` keys.

## Delivered means durable

An event counts as delivered only once it is safe: the SIEM answered HTTP 200, or it is in the on-disk spool. With the file output, it counts once the file is flushed to disk. Until then the output holds it as "pending".

**Why.** If the receiver counted an event at hand-over, a crash would lose whatever sat in memory, with no record. Instead the receiver saves pending numbers in its state file as `uncommitted`. At the next start it reports them, and any holes still open, as gaps with reason `receiver_restart`. A replay fills them.

**What it costs.** Some of those events may have reached the SIEM shortly before the crash. The replay sends them again, as duplicates with the same `wd2l_stream` and `wd2l_seq`. The design takes a duplicate over a loss.

**When the output gives up,** for a full queue or spool, the receiver takes the event back. It stops counting it as delivered and declares it a gap with reason `output_dropped`.

## Reconciliation: proving both sides agree

Gap records say what was lost. Reconciliation proves the rest arrived, unchanged and under the right numbers.

**The set hash.** Each side keeps, per data stream, a running sum modulo 2^256. Each event adds SHA-256 of its `seq` as 8 bytes big-endian, followed by the event's SHA-256 `digest`.

- **The sender** adds each event as it numbers it. Every heartbeat carries the running value as `events_hash`. The heartbeat's `seq` is the **cut**: the value covers events 1 to `seq`.
- **The receiver** adds each event once it is durable, after any failures are taken back. Every second it compares at the highest cut whose events are all settled (delivered or declared a gap) and durable.
- **Balanced** means the two values agree at the cut, and no gap at or below the cut is open.

**Why a sum.** A sum doesn't depend on order. An event that arrives out of order, or fills a gap days later from a replay, adds its term whenever it lands. An event delivered twice is dropped as a duplicate before it reaches the hash, so it counts once.

**What equal values prove.** The receiver delivered exactly the events the sender numbered up to the cut. Each event is unchanged, and each sits under its own number. A lost, duplicated, changed or renumbered event would make the sums differ.

**What it doesn't prove.** It uses no key. Someone who controls the sender, or the cable, could make both sides agree on false events. It also stops at the SIEM's collector: whether the SIEM still holds what it accepted is a separate search ([operations.md](../operations/operations.md#alert-reconciliation-not-balanced)).

### The counts on each side

| Side | Record | Key counts |
|---|---|---|
| Sender | `reconcile` audit record, hourly and at stop | `cut`, `last_seq`, `events_in`, `events_sent`, `sender_hash` |
| Receiver | `reconcile` audit record | `cut`, the sender's `events_in` and `events_sent`, `events_delivered`, `gaps_open`, `gaps_filled`, `gaps_forgotten`, `last_seq`, both hashes, `balanced` |
| Receiver | `type=reconcile` health record | `cut`, `balanced`, `gaps_open`, `gaps_forgotten`, `events_delivered`, `gaps_accepted`, `all_gaps_accepted` |
| Receiver | Every `health` summary | `reconcile_unbalanced`: runs that don't balance and aren't explained by accepted loss. `reconcile_accepted`: those that are |

The receiver writes a record hourly for each stream seen in the last hour or not balanced, and when a stream ends and settles. It writes another whenever an ended stream's cut or balance changes, for example after a replay. The health copy exists because operators can't read the audit index.

`wd2l-audit-report reconcile` puts both sides on one row per day and stream, from a SIEM export. That is the auditor's view.

**The alert.** "WD2L - Reconciliation not balanced" fires for a stream with no balanced record for an hour **and** no open, forgotten or accepted gaps. A stream with open gaps is the lost-events alert's job. An unbalanced stream with no gaps isn't normal: something was counted on one side only, or changed on the way.

**What isn't reconciled.** The records stream, and a stream restored from retirement, whose earlier history is unknown.

## How a gap closes

There are two ways back, and they end differently.

| | Replay from the Enclave 2 archive | Re-send from the Enclave 1 retention server |
|---|---|---|
| For | `receiver_restart`, `output_dropped`, and `not_received` while tcpdump kept capturing | `not_received` when the packets never reached Enclave 2 |
| Numbers | The old ones. Each event fills its own gap. | New ones, in the sender's current run |
| Records | `late_fills`, a `gap_filled` audit summary, a `replay_run` audit record | Nothing links the new events to the old gap |
| Duplicates | Events already delivered are skipped. After a crash, some may land twice. | Events that had already arrived land twice. Remove them with `dedup host source _time _raw`. |
| Balance | The old stream balances again at the next comparison | The old stream never balances again |

**Why a re-send can't rebalance.** The re-sent events get new numbers in a different run. The old run's hash still lacks their terms under the old numbers. The `gap` records and the re-sent events together are the record of what happened.

### Accepting a permanent gap

A gap that can never be filled would keep its tiles red for good. A tile that can't go green stops being read. So an operator can record that the loss is accepted, with `wd2l-receiver accept-loss`. The runbook is [Accept a loss](../runbooks/accept-a-loss.md).

| Question | Answer |
|---|---|
| Who may ask? | Whoever may stop the service. The command leaves a request file that only the receiver's user and root can write. There is no socket and no listener |
| What is stored? | The accepted ranges, in the state file. Who and why are in the `loss_accepted` audit record |
| What changes? | The gap is counted as accepted, not open. `balanced` stays false |
| What can't be accepted? | A stream that doesn't balance and has no gap. That is an incident, and such a stream never retires |
| A later gap on the stream? | It is open, and the tiles turn red again |
| A replay brings an accepted event back? | It is delivered, and leaves the accepted count |
| After the stream retires? | A replay treats its events as delivered, as for any retired stream. So replay first |

**What it doesn't fix.** Past a gap, the old stream's set hash can't show a later event that was changed but still valid. Accepting the gap records the loss. It doesn't restore that check. Set hashes per block of numbers would, and are open item 7 in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners).

## Bounded memory, and what it costs

The receiver treats its input as hostile, so its bookkeeping has limits. Each limit is reported when it bites.

| Limit | Value | When it bites | Record | Cost |
|---|---|---|---|---|
| Open gap ranges per stream | 100,000 | The oldest ranges are dropped | `gaps_forgotten`, once per stream, and `forgotten_gap_events` in every summary | A replay can't fill forgotten ranges. They stay counted. |
| Streams tracked in full | 1,000 | The quietest is dropped, preferring one with no open gaps | `stream_evicted`, with its open gap events | Its open gaps can't be filled later. |
| Retired streams remembered | 10,000 | The oldest is forgotten | None | A replay of a very old archive could deliver its events again. |
| Finished streams stay in full | 7 days (`--stream-retention`) | Settled streams retire | None | A replay that meets a retired stream treats all of it as delivered, and doesn't reconcile it. Keep the setting at least as long as the archive. |

These limits are far above normal use. Chronic loss on a broken path would need to make 100,000 separate gaps in one run before the first one bites.

## What can never be detected

The promise covers numbered events. These sit outside it, by design or by physics.

- **Input the sender accepted but never numbered.** On a crash, up to one 256 KiB TCP receive buffer can be acknowledged to the aggregator and lost. A clean stop counts it in `shutdown_unread_bytes`, but no gap names the events. The retention server still holds them.
- **Events lost before the sender.** A forwarding agent or a UDP syslog source that drops, or an aggregator that filters or loses an event, is outside wd2l. Enclave 1 monitoring covers those.
- **A tail lost in a crash's last second.** The sender saves `last_seq` at each heartbeat. Numbers sent after the last save, then lost on the wire, leave no trace if the sender crashed.
- **Runs before a receiver's state began.** A receiver with no state file can't name earlier runs. It also reports every number before the first one it sees as a gap, which is why `state.json` must be kept.
- **Runs while the sender had no state.** Without `--state`, or after its state file is lost, runs can't be linked. A lost file shows as `sender_boot_reset`, not as the runs it hides.
- **Forgery.** The checks and the set hash use no key. Someone who can write frames on the Enclave 1 cable, or who controls the sender, can make both sides agree.
- **Loss after the SIEM accepts.** The receiver's knowledge ends at HTTP 200. A search compares the SIEM's count of each stream's numbers with `events_delivered`.

## Limits and open points

- **Permanent gaps:** an operator can accept one. A changed event past it still can't be shown (open item 7, above).
- **No authenticity:** an HMAC per event is the suggested option ([accreditation notes](accreditation-notes.md#integrity-and-authenticity)). Page [14](14-encrypting-the-payload.md) discusses encryption.
- **"Delivered" isn't "indexed".** HEC indexer acknowledgement would close that ([ADR-0001](../decisions/0001-enclave-2-message-queue.md)).
- **A replay needs a person.** Nothing fills gaps by itself. The alerts make sure someone knows.

## What the lab proved

- With 1% random packet loss (`--loss 1`), every lost event was reported by its exact number. No gap was false, and none was missed.
- With the receiver stopped mid-run, the archive replay delivered exactly the missing events, with no duplicates. With it killed, nothing was lost, and some events arrived twice, as designed.
- The planned-downtime run gave two linked sender runs, no gaps and nothing to replay.
- Unit tests cover each link case: a tail lost before a crash, a run never seen, runs skipped entirely, and a boot reset. They also cover a crash with unconfirmed events, and a replay that restores the balance. A lost final heartbeat still ends the stream with its reconcile record.
- On real logs with `--interleave --loss 1`, each damaged file listed exactly the missing line numbers that the gaps implied ([multiple-files.md](multiple-files.md)).
- Not tested: a re-send from a real retention server, and the limits above at full scale.

## Where the detail lives

- `wd2l/receiver.py`: `StreamTracker`, `RangeSet`, the run links and the gap reports.
- `wd2l/reconcile.py`: `SetHash` and `StreamReconciler`.
- [interface-description.md](interface-description.md#9-streams-and-sequence-numbers): the stream and number rules.
- [audit-and-health.md](audit-and-health.md#7-reconciliation): reconciliation as built, and [the fault rules](audit-and-health.md#10-where-is-the-fault-the-rules).
- [operations.md](../operations/operations.md): health records, gap reasons, the alerts, replay and re-send.
- [accreditation-notes.md](accreditation-notes.md#completeness): the completeness argument and its one exception.
