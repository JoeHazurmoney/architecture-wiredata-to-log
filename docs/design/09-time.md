---
type: Design
title: Time
description: Why time matters on a one-way link, how wd2l measures delay by segment, how it checks both clocks, and what happens when they disagree.
tags: [wd2l, design, time, chrony, delay]
status: stable
---

# 09. Time

This page explains how wd2l treats time. It is for designers, the level 2 engineering team and anyone who must explain a time stamp to an assessor. Page 07 covers the audit records that carry time. Page 08 covers the indexed fields used here. Page 12 lists time faults beside the other failures.

## Why time matters on a one-way link

Most systems check a clock by asking another system. Here Enclave 2 cannot ask Enclave 1 anything, so it can only compare what arrives. Three jobs depend on time:

- **Evidence.** An audit record is worth little if its `ts` cannot be trusted. Reviewers join Enclave 1's and Enclave 2's records by stream, sequence and time.
- **Finding slow spots.** An event crosses the source, the aggregator, the sender, the link, the receiver and the SIEM. The delay in each part tells an operator where to look.
- **Telling a clock problem from a network problem.** A delay measured across two clocks is wrong by exactly the gap between them. The design must know that gap.

Bad time does not lose events. It makes their time stamps wrong. So a time fault is shown apart from the transfer's fault status and does not turn the pipeline red.

## Where time comes from

The assumed site layout is simple. A GPS receiver in each enclave feeds a switch that serves time at stratum 2. Hosts run chrony and sit at stratum 3. Both enclaves therefore follow GPS, not each other. If both sides are healthy, their clocks agree to a few milliseconds, and any larger difference points at time sync, not the network.

Both the sender and the receiver start only after chrony has synced. The units pull in `chrony-wait.service` (`Wants=`, not `Requires=`) and wait at most about 3 minutes. After a boot where chrony never synced, each start waits that long, then starts anyway, and the time alarm shows. That choice trades a late start for honest first time stamps without making a time-source outage block the transfer. The capture (tcpdump) does not wait.

## The three times on every event

| Time | Set by | Clock | Meaning |
|---|---|---|---|
| `_time` | The source, as parsed by the aggregator | Enclave 1 source host | When the event happened |
| `wd2l_tx_time` | The sender, at the moment it numbers the event | Enclave 1 sender host | When it left the sender |
| `wd2l_rx_time` | The receiver, when it handles the packet | Enclave 2 receiver host | When it arrived. In a replay, the capture time of the packet |
| Index time (`_indextime`) | The SIEM | SIEM host | When the SIEM stored it |

The sender stamps `wd2l_tx_time` together with the sequence number, under one lock, so time order and number order agree. Both stamps are in epoch seconds, rounded to milliseconds. You can turn them off (`--no-tx-time`, `--no-rx-time`), but the guides advise against it, because they are how delay is measured.

## How delays are split by segment

```mermaid
flowchart LR
  SRC["source writes<br/>_time"] --> AGG["aggregator"]
  AGG --> TX["sender stamps<br/>wd2l_tx_time"]
  TX --> LINK["tap and fiber"]
  LINK --> RX["receiver stamps<br/>wd2l_rx_time"]
  RX --> IDX["SIEM stores it<br/>_indextime"]
  SRC -. "Enclave 1 delay" .-> TX
  TX -. "link and receiver delay" .-> RX
  RX -. "SIEM ingest delay" .-> IDX
```

| Segment | Delay | Healthy | If it is high |
|---|---|---|---|
| Enclave 1: source, forwarder, aggregator, sender | `wd2l_tx_time − _time` | A few seconds | The aggregator queue, or the source's own clock |
| Link and receiver | `wd2l_rx_time − wd2l_tx_time` | A few milliseconds | The receiver is behind (`kernel_drops`, CPU), or the clocks differ |
| SIEM ingest | `_indextime − wd2l_rx_time` | A few seconds | The SIEM is slow, or draining the spool |

The lab measured a link delay with a median under 1 ms and a 99th percentile of about 4 ms. These are small numbers, so a clock gap of even 50 ms would hide the real delay. That is why the clock check exists.

Three readings need care:

- **Check `clock_offset_s` first.** If it is off by more than a few milliseconds, the link delay is wrong by the same amount.
- **The Enclave 1 delay can be odd or negative.** `_time` often has whole seconds, and sources have their own clocks. This usually points at the source or the aggregator's time parsing, not a slow pipeline.
- **A backlog makes the Enclave 1 delay high on purpose.** Queued events keep their original `_time`, so the delay rises while the aggregator drains and then falls back. That is normal after planned downtime.

A replay does not inflate the link delay, because a replayed event keeps its capture time.

## How each side checks its own clock

Each process reads chrony at most every 60 seconds. The receiver's interval is `--time-check-interval`. There are two ways to read it:

| Method | When | Notes |
|---|---|---|
| `chronyc -c tracking` (`--chronyc`) | Native units | Runs a command and parses the CSV line |
| `--chrony-addr HOST[:PORT]` | Containers, and the shipped `.env` files for both install types | The same request over UDP to chronyd on `127.0.0.1:323` |

The container image has no `chronyc` (ADR-0004), so it asks chronyd directly with chrony's command protocol. This also avoids an SELinux denial: `chronyc` cannot enter its own domain under `NoNewPrivileges`. chronyd answers this request by default. The setting `cmdport 0` turns it off, and then the time check reads "unavailable".

A reading has a stratum, an offset in milliseconds, a `synced` flag and a `source`. If chrony cannot be read, the reading is `synced: null`, `source: "unavailable"`, plus the error. An unreadable chrony is an alarm too, because silence must not look like health.

### The thresholds

| Check | Alarm when | Where it is set |
|---|---|---|
| Readable | chrony cannot be read: `unavailable` | Built in |
| Synced | chrony reports unsynchronised: `unsynced` | Built in |
| Stratum | Above `--max-stratum` (default 3) | The receiver's `--max-stratum` applies to both sides' readings |
| Offset | `abs(offset)` above 100 ms | `MAX_OFFSET_MS` in `wd2l/hostinfo.py`, no option yet |
| Skew | The two clocks differ by more than 50 ms | `MAX_SKEW_S` in `wd2l/hostinfo.py`, no option yet |

`--max-stratum` accepts 1 to 15. The default 3 suits a site with its own GPS time. A host on a public NTP pool may need 4 or 5. The sender has its own `--max-stratum`, but it only affects the sender's own `time_quality` audit records. The dashboard's alarm uses the receiver's value for both sides, so set it there too.

The thresholds are defaults the security and system owners confirm (open item 3 in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners)). Until then, the code defaults stand.

## Skew: comparing the two clocks

The receiver cannot read the sender's clock directly. It uses the heartbeat. Each heartbeat carries `sender_time`. The receiver subtracts it from its own time on arrival. Every such reading equals the clock offset plus every delay before the receiver read the packet. The fiber adds well under 1 ms. A busy host adds more. Delay only ever adds. So the design takes the **lowest** of the last 10 readings (about 10 seconds) as `clock_offset_s`. This is the same idea NTP uses to filter noise.

Two details keep the number honest. The skew is judged only once 3 readings are in. And the final heartbeat goes out several times, so only the first copy of a repeated `sender_time` counts. Otherwise the gap between copies would be added to the offset.

## What the receiver does with the readings

`time_status` is `ok` or `alarm`, with a `time_reason`. The receiver works it out from three things: its own reading, the sender's reading (carried in the heartbeat as `time_stratum`, `time_offset_ms` and `time_synced`, or `time_unavailable: true`) and the skew.

| Output | Where | What it does |
|---|---|---|
| `time_status` and `time_reason` | Every health summary | Drives the Time tile (panel 6) and Clock skew (panel 10) |
| A `type=time_status` health record | On every change | The alert "WD2L - Time quality" fires at its next run, every 15 minutes |
| `time_quality` in every summary and audit record | Both sides | Shows the writer's own clock state at that moment |
| A `time_quality` audit event | At start, and whenever the alarm state changes | `reason` is `ok` or the cause. The outcome is `success` or `failure` |

## What happens when the clocks disagree

| Situation | What the operator sees | What is affected |
|---|---|---|
| One clock unsynced, or chrony unreadable | `time_reason` such as `receiver: unsynced` or `sender: unavailable` | Time stamps from that host. Events still arrive |
| Stratum above the limit | `receiver: stratum 4 > 3` | Same |
| Offset above 100 ms | `sender: offset 120.0 ms > 100 ms` | Same |
| The two clocks more than 50 ms apart | `clock skew 0.081 s > 0.05 s` | The link delay measure is wrong by the skew. The audit join between enclaves is looser |
| Both fine, link delay high | No time alarm | A real delay: look at the receiver's load |

In every case the transfer goes on. No event is dropped, delayed or reordered because of time. Sequence numbers, not time stamps, drive gap detection, which is why a clock fault cannot cause a false gap or hide a real one. The cost is that the SIEM may sort some events by a wrong `wd2l_rx_time` or `_time` until the clock is fixed. The fix is on the host: `chronyc tracking`, then the GPS receiver and the time switch. See [Fix a time sync fault](../runbooks/fix-a-time-sync-fault.md).

## Limits and open points

- **The thresholds have no options.** Offset and skew limits are constants, until the owners decide them.
- **Skew has a floor.** The lowest-of-10 method still includes the fiber delay, well under 1 ms. A skew well below that cannot be seen.
- **The source's clock is not checked.** `_time` comes from the source. wd2l can show a strange Enclave 1 delay, but it cannot say whose clock is wrong.
- **A reading is up to 60 seconds old.** A clock that goes bad and recovers inside one interval is not seen.

## What the lab proved

The lab replaces `chronyc` with a stand-in, `lab/fake_chronyc.py`, which reports stratum 3 and synced. With `--chrony-udp`, `lab/fake_chronyd.py` answers over UDP as the containers expect. `sudo lab/run-lab.sh --fault clock` makes the stand-in report "Not synchronised" for about 10 seconds. `lab/check_fault.py --time-alarm` then checks that a `time_status` alarm appears and is followed by `ok`. Every other lab run is checked for a false time alarm (`--none`).

The unit tests cover the chrony parsers for both methods, the thresholds, the skew window and the first-copy rule. The runs with `--image` use the container image with the UDP method.

Not tested: a real GPS receiver and stratum-2 switch, and a real chrony going bad mid-run. The 1.4.0 release notes record that the release ran on the test hosts.

## Where the detail lives

- [audit-and-health.md, section 9](audit-and-health.md#9-time): the thresholds and the skew rule.
- [operations.md](../operations/operations.md#measuring-delays): the delay search.
- [Runbook: fix a time sync fault](../runbooks/fix-a-time-sync-fault.md) and [planned-downtime.md](../operations/planned-downtime.md) (waiting for the clock).
- Code: `wd2l/hostinfo.py` (`TimeQuality`, `time_alarm`, the chrony parsers), `wd2l/fault.py` (`time_status`), `wd2l/receiver.py` (the offset window), `wd2l/sender.py` (`wd2l_tx_time`, the heartbeat time keys).
- Neighbouring pages: [07. Audit and health](07-audit-and-health.md), [08. SIEM delivery](08-siem-delivery.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md).
