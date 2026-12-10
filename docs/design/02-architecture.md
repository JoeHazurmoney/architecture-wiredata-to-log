---
type: Design
title: Architecture
description: The whole wd2l path end to end, each component and its job, the trust boundary, one event's trip, and the two copies kept for recovery.
tags: [wd2l, design, architecture, trust-boundary, data-flow]
status: stable
---

# 02. Architecture

This page shows the whole path, from a host writing a log in Enclave 1 to the SIEM in Enclave 2. It is for designers and reviewers who need to see each part, where trust starts and ends, and why two copies are kept. [01](01-scope-and-assumptions.md) set the scope. [03](03-wire-format.md) to [06](06-loss-detection-and-reconciliation.md) go into the wire, the sender, the receiver and loss detection.

## The whole path in one picture

```mermaid
flowchart TB
  subgraph E1["Enclave 1"]
    H["Hosts<br/>firewalls, switches, servers"]
    A["Log aggregator"]
    RS[("Log retention server<br/>1-year copy")]
    S["wd2l-sender<br/>numbers, splits, checks"]
    EN["Egress NIC ens224<br/>10.255.255.1, static ARP,<br/>one-flow firewall"]
    T{{"Network tap"}}
    B["Black-hole switch port<br/>own VLAN, drops all"]
    H -->|"agents, syslog"| A
    A -->|"copy of every event"| RS
    RS -.->|"re-send a window"| A
    A -->|"JSON lines, TCP<br/>127.0.0.1:10070"| S
    S --> EN
    EN -->|"UDP 5514 to 10.255.255.2"| T
    T --> B
  end
  T ==>|"one fiber strand, transmit only"| CN
  subgraph E2["Enclave 2"]
    CN["Capture NIC ens256<br/>no IP, no ARP, egress dropped"]
    P[("pcap archive<br/>hourly, 7 days")]
    R["wd2l-receiver<br/>checks, rebuilds, reports gaps"]
    SP[("Spool<br/>10 GiB")]
    SIEM["SIEM<br/>events, health, audit"]
    CN --> P
    CN --> R
    P -.->|"replay"| R
    R -->|"HTTPS event collector"| SIEM
    R <-->|"SIEM unreachable"| SP
  end
  classDef oneway stroke-width:3px
  class T,CN oneway
```

Solid lines run all the time. Dotted lines are recovery paths a person starts.

## The components and their jobs

| Component | Where | Job | Built from |
|---|---|---|---|
| Forwarding agents, syslog | Every Enclave 1 host | Send logs to the aggregator, as the site does today. | Site tools |
| Log aggregator | Central log server | Parse logs into events, set host, source, source type, index and time. Hand every event to the sender, and a copy to the retention server. | Site product (e.g. Cribl Stream, rsyslog) |
| Log retention server | Enclave 1, its own host | Keep every event for 1 year. It is the source for re-sends, and the proposed home of Enclave 1's audit files. | Site storage ([retention-server.md](../deployment/retention-server.md)) |
| `wd2l-sender` | Central log server | Number each event, flag opaque blobs, split big events, add checks, send UDP, send a heartbeat each second. | `wd2l/sender.py`, `wd2l/wire.py` |
| Egress NIC | Central log server | Carry the one flow and nothing else: a /30 address, static ARP, IPv6 off, a firewall for one flow. | `deploy/log-server/egress-nic.sh` |
| Black-hole switch port | Enclave 1 switch | Give the log server a link partner, and drop every frame. | Switch config ([network.md](../deployment/network.md)) |
| Network tap | Inline on that cable | Copy the log server's direction out a monitor port, ideally filtered to the log flow. | Site hardware |
| One fiber strand | Tap monitor port to Enclave 2 | The one-way guarantee. Enclave 2 has no transmit path back. | Site cabling |
| Capture NIC | Receiver host | Receive only: no IP, no ARP, promiscuous, egress dropped. | `deploy/receiver/capture-nic.sh` |
| tcpdump | Receiver host | Write every frame that arrives to an hourly pcap file, kept 7 days. | `wd2l-capture.service` |
| `wd2l-receiver` | Receiver host | Check and rebuild each event, track numbers, report gaps, send to the SIEM, locate faults. | `wd2l/receiver.py` and its helpers |
| SIEM | Enclave 2 | Store events with their original metadata. Hold health and audit records. Run the alerts and the dashboard. | Site product (e.g. Splunk) |

Both wd2l programs ship as RPMs and as one container image run by Quadlet under systemd. Page [10](10-deployment-and-packaging.md) covers how they are packaged and installed.

## Three kinds of data on the link

Everything that crosses is one of three things. All three use the same frame format.

| What | Stream | Why it crosses |
|---|---|---|
| Log events | The data stream, `flags` 0 | The point of the system. |
| Heartbeats | One per stream, every second | They prove the sender is alive and say the last number sent. They also carry a snapshot of Enclave 1's health. |
| The sender's audit and health records | The records stream, `flags` bit 0 set | Enclave 1 has no SIEM. Its records reach a person only by crossing with the logs. |

## The trust boundary

The boundary is the fiber strand. Nothing in Enclave 1 trusts anything from Enclave 2, because nothing can arrive from there. Enclave 2 trusts nothing that arrives on the wire.

```mermaid
flowchart LR
  subgraph TRUST1["Enclave 1: trusted for what it sends"]
    S["wd2l-sender"]
  end
  subgraph WIRE["The cable and tap: Enclave 1 controls"]
    W["Frames on the wire"]
  end
  subgraph TRUST2["Enclave 2: trusts nothing from the wire"]
    R["wd2l-receiver<br/>checks every byte"]
  end
  S --> W
  W ==>|"one strand"| R
```

**What makes it one way.** Only the tap monitor port's transmit strand reaches Enclave 2. That is a physical fact, not a setting. The rest are extra layers that keep each host from trying to send:

- The capture NIC has no IP address, ARP is off, and a kernel egress filter drops anything the host tries to send on it.
- The receiver process opens a raw socket and only reads from it.
- The black-hole switch port drops everything arriving, and sends no CDP, LLDP or STP.
- Even a connected second strand would reach the tap's monitor port, which isn't bridged to the inline ports. Confirm that for each tap model.

The [accreditation notes](accreditation-notes.md#why-data-cant-flow-from-enclave-2-to-enclave-1) give the full argument and a light-meter check.

**What Enclave 2 checks.** Every frame must be IPv4 UDP to the black-hole address and port, from the sender's address and port. Every frame carries a CRC-32. Every rebuilt event must match its length and SHA-256. Its body must be one fixed JSON shape. Records on the records stream must name the Enclave 1 sender, so Enclave 1 can't write records about Enclave 2.

**What the checks don't prove.** They catch accidents, not forgery. Nobody signs the frames, so anyone who can put frames on the Enclave 1 cable could inject events. Enclave 1's physical and administrative controls cover that today. Page [11](11-security-and-hardening.md) covers the hardening, and page [14](14-encrypting-the-payload.md) a possible next step.

**Why the receiver's view is enough.** The receiver sees its own NIC, the capture, its output and, through each heartbeat, Enclave 1's state. So it is the one place that can say which segment has a fault. Page [07](07-audit-and-health.md) covers the rules.

## One event, end to end

```mermaid
sequenceDiagram
    autonumber
    participant H as Host in Enclave 1
    participant A as Log aggregator
    participant RS as Retention server
    participant S as wd2l-sender
    participant T as Tap and fiber
    participant P as pcap archive
    participant R as wd2l-receiver
    participant SIEM as SIEM
    H->>A: log line, by agent or syslog
    A->>RS: copy of the event
    A->>S: one JSON line over TCP
    S->>S: number it, stamp wd2l_tx_time, check for blobs
    S->>T: one or more UDP frames, each with a CRC-32
    T->>P: tcpdump writes the frames
    T->>R: the same frames, live
    R->>R: check, rebuild, verify SHA-256, track the number
    R->>SIEM: post with wd2l_stream, wd2l_seq, wd2l_rx_time
    SIEM-->>R: HTTP 200, so the event counts as delivered
```

In words:

1. A host writes a log line. Its agent or syslog sends it to the aggregator.
2. The aggregator turns it into an event and sets `_time`, `host`, `source`, `sourcetype` and `index`. It sends a copy to the retention server, before any filter.
3. The aggregator writes the event as one JSON line to the sender on `127.0.0.1:10070`.
4. The sender keeps six keys and drops the rest. It stamps its send time, checks the text for opaque blobs and takes the next sequence number.
5. It turns the event into compact JSON, splits it into pieces of up to 1,404 bytes at MTU 1500, and sends each piece as one UDP frame.
6. The tap copies each frame down the fiber. tcpdump writes it to the archive, and the receiver reads it live. The two don't depend on each other.
7. The receiver checks the frame, joins the pieces and verifies the SHA-256 of the whole event. It parses the JSON and marks the number as seen.
8. It adds `wd2l_rx_time` and hands the event to its SIEM output. A background thread posts batches of up to 500 events or 1 MB.
9. The SIEM answers HTTP 200. Only now does the event count as delivered. If the SIEM is down, the batch goes to the spool, and that also counts.
10. Each heartbeat carries a hash of all events numbered so far. The receiver keeps the same hash of what it delivered. When they agree, the run is balanced.

Under 1,000 events a second, the link adds a few milliseconds. The lab measured a median under 1 ms and a 99th percentile of about 4 ms.

## The two copies, and why both

Nothing can be asked for again across a one-way link. So the design keeps two copies, one on each side of the boundary. Each covers a different kind of loss.

| | Enclave 1 retention copy | Enclave 2 capture archive |
|---|---|---|
| What it holds | Every event the aggregator collects, before any filter that decides what crosses | Every frame that reached the capture NIC, as raw packets |
| Kept for | 1 year | 7 days (hourly files, pruned by `wd2l-pcap-prune.timer`) |
| Size at full rate | Roughly 3 to 6 TB a year, compressed | About 3.6 GB an hour, 600 GB a week |
| Recovers | Events that never reached Enclave 2: wire loss, a link outage, the receiver host down, a run that never arrived | Events that reached Enclave 2 but weren't delivered: a receiver restart or crash, a full queue or spool |
| How | The aggregator reads a window back and routes it to the sender only | `wd2l-receiver --pcap` reads the files with the live receiver's state |
| Numbers | The events cross again as new events, with new numbers | The events keep their old numbers and fill the old gaps |
| Duplicates | Events that had already arrived land twice | Events already delivered are skipped |
| Effect on balance | The old stream stays unbalanced for good | The old stream balances again |

The gap's `reason` says which copy to use. `not_received` means the packets never reached the capture NIC, so only Enclave 1 has them, unless the receiver was down while tcpdump kept capturing. `receiver_restart` and `output_dropped` mean the archive has them. Page [06](06-loss-detection-and-reconciliation.md) explains the reasons, and the [operations guide](../operations/operations.md#gap-reasons) says what to do for each.

**Why not one copy.** The retention copy alone would turn every receiver restart into a re-send, with new numbers and a stream that never balances. The archive alone can't recover anything lost before the capture NIC. Each copy is cheap compared with losing logs that are evidence.

**Why the retention copy is off the transfer path.** It has its own persistent queue in the aggregator. A retention server outage never slows the sender. The cost is that a window missed there has no copy to re-send from.

**Why the archive is raw packets.** tcpdump records everything that arrives, not only the log flow. So unexpected traffic can be examined later, and the archive doesn't depend on the receiver working.

## Where state lives

| What | Host | Path | Why it matters |
|---|---|---|---|
| Sender state | Log server | `/var/lib/wd2l/sender.json` | The restart count and the previous run. Without it, Enclave 2 can't link runs. |
| Receiver state | Receiver host | `/var/lib/wd2l/state.json` | Every stream's numbers, open gaps and unconfirmed events. Without it, a restart reports history as missing. |
| Spool | Receiver host | `/var/lib/wd2l/spool/` | Batches waiting for the SIEM. Refused events go to `rejected/` for a person. |
| Capture archive | Receiver host | `/var/lib/wd2l/pcap/` | The replay source. |
| Audit files | Both | `/var/log/wd2l/audit-*.jsonl` | The official audit trail, kept 1 year. |

Page [12](12-failure-modes-and-recovery.md) covers what happens when any of these is lost.

## Limits and open points

- **One sender, one receiver.** The deployed design has one log server and one link. The receiver accepts only that sender's address and port (`--src-ip`, `--src-port`).
- **The SIEM is the only consumer.** A second consumer in Enclave 2 would reopen [ADR-0001](../decisions/0001-enclave-2-message-queue.md).
- **The spool size is fixed in code** at 10 GiB. A `--spool-max` option is an open action item in ADR-0001.
- **Re-sent events never rebalance the old stream.** How to close such a permanent gap is open item 7 in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners).
- **The retention server is designed, not built.**

## What the lab proved

- `lab/run-lab.sh` builds the whole path in three network namespaces: Enclave 1, the black-hole port and Enclave 2. A `tc` mirror stands in for the tap. A drop rule stands in for the missing transmit strand, and its counter proves Enclave 2 sent nothing.
- 5,001 events, including multi-KB Windows XML, non-ASCII and multi-line text, arrived byte for byte. A 300 KB event arrived cut down and flagged.
- A receiver stopped for 2 seconds: the archive replay delivered exactly the missing events, with no duplicates. A receiver killed mid-run: nothing lost, and some duplicates, as designed.
- The planned-downtime order gave two linked sender runs, no unread input, no gaps and nothing to replay.
- CI runs these on every change, and again from the container image. The test hosts ran signed releases with rsyslog and Splunk. Events from a Linux host and a Windows host also crossed by way of an aggregator and rsyslog, and kept their own host names.
- Not tested: a physical tap, switch and fiber, and a retention server.

## Where the detail lives

- [architecture.md](architecture.md): the pieces, the design rules and the full failure table.
- [interface-description.md](interface-description.md): the protocol stack and every field.
- [accreditation-notes.md](accreditation-notes.md): the one-way argument and residual risks.
- [Deployment guides](../deployment/network.md): network, [log server](../deployment/log-server.md), [retention server](../deployment/retention-server.md), [receiver](../deployment/receiver.md) and [containers](../deployment/containers.md).
- [operations.md](../operations/operations.md): replay, re-send and the alerts.
- [ADR-0001](../decisions/0001-enclave-2-message-queue.md) and [ADR-0003](../decisions/0003-receiver-to-siem-delivery.md): why there is no queue and no event file in Enclave 2.
