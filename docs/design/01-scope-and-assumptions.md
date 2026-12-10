---
type: Design
title: Scope and assumptions
description: What wd2l is for, what it covers and leaves out, what it assumes about the enclaves, the link, the aggregator and the SIEM, and the terms the design set uses.
tags: [wd2l, design, scope, assumptions, glossary]
status: stable
---

# 01. Scope and assumptions

Read this page first if you design, review or plan a deployment of wd2l. It says what the design is for, what it covers and what it takes for granted. [02. Architecture](02-architecture.md) builds on it with the whole path, piece by piece.

## The problem

Some sites must move security logs from one enclave to another over a link that may carry data one way only. Policy, an accreditation or the hardware rules out any return path. The receiving side still needs every log, with its original host, source and time.

Normal log transport can't work there. Syslog over TCP, forwarders with acknowledgements, message queues and HTTPS all need a reply. With no reply, a sender can't learn that an event was lost, and a receiver can't ask for it again.

wd2l (wiredata-to-log) removes that need for a reply. The sender numbers every event and sends it as UDP toward an address that never answers. A network tap copies that cable over one fiber strand to the far side. The receiver rebuilds each event from the raw packets and checks it. Completeness comes from sequence numbers and heartbeats, not from acknowledgements.

Which enclave may be the more sensitive one is set by the direction rule. It is stated once, in the [README](../../README.md), and this set links to it rather than restating it.

## The path in one picture

```mermaid
flowchart LR
  A["Log aggregator<br/>Enclave 1"] -->|"JSON lines, TCP<br/>inside one host"| S["wd2l-sender"]
  S -->|"UDP to an address<br/>that never answers"| T{{"Network tap"}}
  T ==>|"one fiber strand<br/>transmit only"| C["Capture NIC<br/>Enclave 2"]
  C --> R["wd2l-receiver"]
  C --> P[("pcap archive")]
  R -->|"HTTPS event collector"| SIEM["SIEM"]
```

Page [02](02-architecture.md) draws every part, including the copies kept on each side.

## Goals

1. **Move log events one way only,** from Enclave 1 to Enclave 2, with no return path at any layer.
2. **Account for every event.** Each event the sender numbers is either delivered intact or reported lost by its exact number. This is the core promise, and page [06](06-loss-detection-and-reconciliation.md) explains it.
3. **Keep each event as it was.** The text, time, host, source, source type and index arrive unchanged, so the SIEM parses them as it would in Enclave 1.
4. **Make lost events recoverable.** Nothing can be asked for again across the link. So each side keeps a copy that a person can replay from.
5. **Tell where a fault is.** One SIEM dashboard in Enclave 2 shows whether a problem sits in Enclave 1, at the boundary or in Enclave 2.
6. **Leave evidence.** Hash-chained audit records on both sides, and a proof that the receiver delivered exactly what the sender numbered.
7. **Treat everything that arrives as hostile.** The receiver caps sizes and memory, accepts one fixed shape and counts the rest.
8. **Stay small enough to accredit.** Standard-library Python only, no message broker, and the fewest new parts in either enclave.

## Non-goals

These are left out on purpose. Each one says why.

| Not a goal | Why |
|---|---|
| Resending lost packets automatically | Nothing can travel back, so the sender never learns of a loss. A person replays the window instead. |
| Choosing which logs cross | The log aggregator in Enclave 1 does that. wd2l sends everything it is handed and drops nothing for its content. |
| Encrypting or signing the data on the wire | The cable and tap sit under Enclave 1's physical and administrative controls. [14. Encrypting the payload](14-encrypting-the-payload.md) is a design note for a site that needs it. It isn't built. |
| Filtering content | Long encrypted, compressed or random-looking blobs are flagged and still cross ([ADR-0002](../decisions/0002-opaque-content.md)). Anything else in the text is out of scope. |
| Replacing a listed cross-domain product | The design relies on the site's acceptance of the one-strand fiber method. A commercial data diode can replace the tap-to-receiver segment if approvers require one. |
| A message bus in Enclave 2 | The pcap archive already is the replayable log ([ADR-0001](../decisions/0001-enclave-2-message-queue.md)). |
| Writing rebuilt events to files in production | Files need rotation, and rotation can lose events with no record ([ADR-0003](../decisions/0003-receiver-to-siem-delivery.md)). |
| Rebuilding the original log files | The SIEM gets events. Rebuilding a file byte for byte is a separate check ([multiple-files.md](../multiple-files.md)). |
| Being a SIEM or a dashboard product | Any SIEM that takes the HTTP event collector format works. The design ships Splunk examples only as examples. |

## What the design assumes

Each row says what the design takes as true, and what changes if it is wrong. "Not yet verified" means no real hardware has shown it yet.

### The two enclaves

| # | Assumption | If it is wrong | Status |
|---|---|---|---|
| E1 | The two enclaves meet the direction rule in the [README](../../README.md). | Don't use wd2l for that flow. The design's reasoning, for example on opaque content, rests on that rule. | A site decision, made before deployment. |
| E2 | Each enclave has its own GPS time source, served to hosts by chrony at stratum 3. | Delay figures and the skew check become noise. Events still arrive. See [09. Time](09-time.md). | Holds in the lab. Thresholds are an open item. |
| E3 | Enclave 1 has no SIEM. Enclave 2's SIEM is the only place anyone watches health. | Nothing breaks. Enclave 1's own records cross in-band anyway. | Holds. |
| E4 | Hosts run RHEL 9 or RHEL 10, or a close relative, with kernel 5.16 or newer. | Without kernel 5.16 the NIC egress filters don't load. The other firewall rules still do. | Holds on the test hosts. |

### The one-way link

| # | Assumption | If it is wrong | Status |
|---|---|---|---|
| L1 | Only the tap monitor port's transmit strand reaches Enclave 2. The other strand isn't connected. | The one-way claim rests on configuration, not physics. Don't deploy. | Not yet verified on real hardware. |
| L2 | The tap's monitor port keeps transmitting with no light on its receive side. | Some products need link forced up. Check the model before buying. | Not yet verified on real hardware. |
| L3 | The receiver NIC reports link with receive light only. | 1000BASE-SX/LX usually needs auto-negotiation off at both ends ([network.md](../deployment/network.md)). | Not yet verified on real hardware. |
| L4 | The black-hole switch port keeps the log server's link up and drops every frame. | Without link, most NICs won't transmit. A leaky port floods other traffic onto the cable. | Not yet verified on real hardware. |
| L5 | A healthy fiber loses almost nothing. | Big events suffer first, because one lost piece loses the event. Use MTU 9000 if every device allows it. | Holds in the lab. |
| L6 | The cable, the tap and the log server are under Enclave 1's physical and administrative controls. | Anyone on the cable could inject frames. The checks catch accidents, not forgery. | A site decision. See [accreditation notes](../accreditation-notes.md#integrity-and-authenticity). |

### The log aggregator

| # | Assumption | If it is wrong | Status |
|---|---|---|---|
| G1 | It writes one JSON object per line over TCP to `127.0.0.1:10070`, uncompressed. | The sender refuses gzip and counts bad lines. Some other output must convert. | Holds with rsyslog on the test hosts. Cribl Stream was the design target. |
| G2 | It sets `_time`, `host`, `source`, `sourcetype` and `index` the way Enclave 2 should see them. | Events cross, but land in the wrong index or parse badly. | A site task ([log-server.md](../deployment/log-server.md#5-log-aggregator)). |
| G3 | It has a persistent queue for its output to the sender. | A sender stop or crash can lose input. The queue narrows that window. | A site task. |
| G4 | It sends every event to a log retention server that keeps it for 1 year, and can replay a time window back to the sender. | A loss before capture can be detected but never recovered. | Not yet verified: no retention server has been built. |
| G5 | Under 1,000 events a second, about 1 KB each: about 8 Mbit/s. | The lab ran 5,000 a second in plain Python. Far above that, measure first. | Sizing assumption. |

### The SIEM

| # | Assumption | If it is wrong | Status |
|---|---|---|---|
| S1 | It accepts the HTTP event collector format (Splunk calls it HEC) over HTTPS. | Put a pipeline that accepts it in front ([ADR-0003](../decisions/0003-receiver-to-siem-delivery.md)). The receiver doesn't change. | Holds with Splunk. |
| S2 | Every index name Enclave 1 uses exists in Enclave 2, and the token may write to it. | The SIEM refuses those events with HTTP 400. They go to a folder for a person to review. | A site task. |
| S3 | Two tokens exist: one for events and health, and one only for the audit index. | The receiver won't start with an audit directory and the SIEM, unless it has an audit token. | A site task. |
| S4 | SIEM outages are shorter than the receiver's 10 GiB spool: about 2 to 3 hours at the planned peak. | Longer outages turn into reported gaps. A replay of the archive fills them within its 7 days. | Sizing assumption. |

## Terms used in this set

| Term | Meaning |
|---|---|
| Enclave 1, Enclave 2 | The sending and receiving networks. Data moves only from 1 to 2. |
| One-way link | The single fiber strand from the tap's monitor port to the receiver. It is the one-way guarantee. |
| Black hole | The address `10.255.255.2`, its made-up MAC `02:00:00:00:00:02`, and the switch port that drops everything sent there. |
| Egress NIC | The log server's dedicated network card for the link (`ens224` in the examples). |
| Capture NIC | The receiver host's card on the fiber (`ens256` in the examples). No IP address, receive only. |
| Log aggregator | The Enclave 1 service that collects logs and hands them to the sender (for example, Cribl Stream or rsyslog). |
| Log retention server | The Enclave 1 host that keeps a 1-year copy of every event. It is the source for re-sending. |
| Event | One log record: its text (`_raw`) and its metadata. |
| Frame | One UDP payload in the WD2L format. Page [03](03-wire-format.md) has every byte. |
| Piece | Part of an event that is too big for one frame. The code and the interface description call it a chunk. |
| Stream | One sender run. It has a random 64-bit `stream_id`. |
| Sequence number (`seq`) | 1, 2, 3 and on, for each event in a stream. The pair of stream and `seq` names one event. |
| Heartbeat | A status frame the sender sends every second. It carries the last `seq` sent. |
| Final heartbeat | The last heartbeat of a clean stop, sent three times. It tells Enclave 2 the run ended on purpose. |
| Records stream | A second stream from the sender, carrying its own audit and health records. |
| Gap | A range of numbers declared lost, with a reason. |
| Replay | Feeding the Enclave 2 pcap archive back through the receiver to fill gaps under the old numbers. |
| Re-send | Feeding a window from the Enclave 1 retention server back through the sender. The events get new numbers. |
| Delivered | The SIEM answered HTTP 200, or the event is in the receiver's on-disk spool. |
| Spool | Files on the receiver host that hold batches while the SIEM is unreachable. |
| Capture archive | Hourly pcap files written by tcpdump on the receiver host, kept 7 days. |
| Set hash | A sum of per-event hashes that both sides keep. Equal values prove the same events arrived. |
| Cut | The sequence number a set hash is compared at. |
| Balanced | The two set hashes agree at a cut, and no gap at or below it is open. |
| State file | A small file on each side that survives restarts: `sender.json` and `state.json`. |
| Segment | One of six parts of the path a fault can sit in, from `e1-input` to `e2-siem`. |
| Level 1 admin team | The people who run the daily checks and the runbooks. |
| Level 2 engineering team | The people who own the design and handle what the runbooks don't cover. |

## Design principles

The rules below shape every later page. [architecture.md](../architecture.md#design-rules-and-why) lists the as-built rules too.

| # | Principle | Why | What it costs |
|---|---|---|---|
| 1 | **Physics enforces one way.** Configuration is only extra layers. | Settings can be changed by mistake. A missing strand can't. | Optics and taps must work with light in one direction only. |
| 2 | **Detect and report, never silently lose.** | A gap someone knows about can be replayed. A silent loss can't be found later. | Every loss needs a person to replay or re-send. |
| 3 | **Number before sending.** | Only numbered events can be accounted for. | Input the sender has accepted but not yet numbered is outside the promise. |
| 4 | **Delivered means durable.** | A crash must turn in-flight events into reported gaps, not silent loss. | A crash can cause duplicates. They carry the same numbers, so a search can remove them. |
| 5 | **Duplicates over loss.** | A copy is harmless and searchable. A loss isn't. | Searches after a crash need `dedup wd2l_stream wd2l_seq`. |
| 6 | **Keep the raw packets.** | A receiver restart or SIEM outage then loses nothing that reached Enclave 2. | Disk: about 600 GB a week at full rate. |
| 7 | **Keep a full copy in Enclave 1.** | It is the only way back for events that never reached Enclave 2. | A second host, and a manual re-send. |
| 8 | **Hostile input is the normal case.** | The receiver faces the wire. Anything can arrive. | Caps that a real event could hit, such as 256 KB per event. |
| 9 | **Standard library only.** | No third-party code to review, patch or trust. | Some things take more code, such as the HEC client. |
| 10 | **Product-neutral roles.** | Sites already own an aggregator, a tap and a SIEM. | Examples, not turnkey parts, for anything but Splunk. |

## Limits and open points

- **The physical layer is unproven.** No real tap, switch port or fiber has carried the link yet. The checks are in [network.md](../deployment/network.md).
- **No log retention server has been built.** Re-sending is designed and documented, not run.
- **No authenticity on the wire.** An HMAC per event is the suggested option ([accreditation notes](../accreditation-notes.md#integrity-and-authenticity)). Page [14](14-encrypting-the-payload.md) covers encryption.
- **The sensitivity rule is the site's call.** wd2l can't check it. It is an input to the design, not a feature.
- **Seven owner decisions are open,** from the audit event list to permanent gaps. They are listed in the [accreditation notes](../accreditation-notes.md#open-items-for-the-security-and-system-owners).

## What the lab proved

- The whole path runs in network namespaces on one Linux host (`lab/run-lab.sh`). Real system logs were rebuilt byte for byte, with matching SHA-256.
- With 1% injected packet loss, every lost event was reported by its exact number, with no false reports.
- No frame ever travelled from Enclave 2 back toward Enclave 1. The lab counts any attempt.
- Signed releases ran on test hosts with rsyslog as the aggregator and Splunk as the SIEM. One was an arm64 host in container mode, with a virtual cable in place of the tap. Two were FIPS-mode virtual machines on a port-mirrored virtual switch, on the native packages.
- Not tested: a physical tap, switch port and fiber, a retention server, and any aggregator besides rsyslog and the lab's stand-in.

## Where the detail lives

- [README](../../README.md): the problem, the direction rule and the status.
- [architecture.md](../architecture.md): the pieces, the design rules and the failure table.
- [interface-description.md](../interface-description.md): every byte that crosses.
- [accreditation-notes.md](../accreditation-notes.md): the one-way argument, residual risks and open items.
- [Decision records](../decisions/): why each larger choice was made. Page [13](13-decisions.md) summarises them.
