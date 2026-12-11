---
type: Design
title: The receiver
description: How wd2l-receiver captures frames, checks and rebuilds events, tracks numbers and state, replays the archive, and delivers to the SIEM through a spool.
tags: [wd2l, design, receiver, enclave-2, capture, siem]
status: stable
---

# 05. The receiver

This page explains `wd2l-receiver` and the capture beside it, the Enclave 2 half of wd2l. It is for engineers who run, tune or review the receiver host. [03](03-wire-format.md) showed the frames, and [04](04-sender.md) who writes them. [06](06-loss-detection-and-reconciliation.md) explains the number tracking that this page only outlines. [08](08-siem-delivery.md) goes deeper into the SIEM side.

## Its job in one paragraph

The receiver reads every frame that reaches the capture NIC. It throws away anything that isn't the log flow, checks each WD2L frame, joins the pieces of each event and verifies them. It tracks every number of every sender run, so it can name what is missing. It sends each good event to the SIEM's HTTP event collector, with its original metadata and three `wd2l_` fields. While the SIEM is away it spools to disk. It writes health records about itself and the whole path, and decides where a fault is.

## Two readers on one NIC

Two separate programs read the capture NIC, and neither depends on the other.

| Reader | What it keeps | Why |
|---|---|---|
| tcpdump (`wd2l-capture.service`) | Every frame, written to an hourly pcap file in `/var/lib/wd2l/pcap/`, kept 7 days | The replay source. It runs even while the receiver is stopped, so a receiver restart loses nothing. |
| `wd2l-receiver --live ens256` | Nothing raw. It rebuilds events and sends them on. | The live path to the SIEM. |

tcpdump writes each packet as it arrives (`-U`), so a replay can read the current hour's file. It keeps everything, not only the log flow, so unexpected traffic can be examined. `wd2l-pcap-prune.timer` deletes files older than 7 days.

**The capture NIC.** `wd2l-capture-nic.service` runs `capture-nic.sh` at boot. It sets no IP address, turns ARP and IPv6 off, sets promiscuous mode and turns GRO and LRO off, so the capture matches the wire. It sets the largest receive ring the NIC allows. On kernel 5.16 or newer it loads `table netdev wd2l_notx`, which drops anything the host tries to send on that NIC.

**The live socket.** The receiver opens a raw `AF_PACKET` socket on the NIC and only ever reads it. It ignores frames the host itself sends. It asks for a 64 MiB receive buffer (`--capture-rcvbuf`). It runs without `CAP_NET_ADMIN`, so the kernel caps that at `net.core.rmem_max`. The package's `90-wd2l.conf` raises the cap to 64 MiB. Without it, bursts are dropped by the kernel (`kernel_drops`), and the receiver warns at start.

**If the NIC goes away.** While the link is down, reads fail with "network down". The receiver counts that (`capture_down_errors`) and keeps waiting, and frames flow again when the link returns. If the NIC was replaced or its driver reloaded, the old socket would never receive again. So the receiver exits, and systemd starts it again after 2 s.

## From frame to event

```mermaid
flowchart TB
  F["Frame from the capture NIC"] --> U{"IPv4 UDP, no fragment,<br/>expected addresses and ports?"}
  U -->|"no"| OP["other_packets, with a reason"]
  U -->|"yes"| D{"WD2L frame valid?<br/>length, CRC-32, magic,<br/>version, type, pieces"}
  D -->|"no"| BF["bad_frames, with a reason"]
  D -->|"yes"| ST["Find or create the stream<br/>by stream_id and flags"]
  ST --> HB{"Heartbeat?"}
  HB -->|"yes"| H["Read counters, link runs,<br/>clock offset, set hash cut"]
  HB -->|"no"| N{"Number still needed?"}
  N -->|"no"| DUP["duplicates"]
  N -->|"yes"| RA["Reassembly<br/>size and memory caps"]
  RA -->|"incomplete"| W["Wait for more pieces"]
  RA -->|"length or SHA-256 wrong"| DM["digest_mismatch"]
  RA -->|"complete"| JS{"JSON with a _raw string?"}
  JS -->|"no"| BE["bad_events"]
  JS -->|"yes"| TR["Mark the number seen"]
  TR --> REC{"Records stream?"}
  REC -->|"yes"| RR["Route to the audit<br/>or health index"]
  REC -->|"no"| OUT["Add wd2l_rx_time,<br/>hand to the SIEM output"]
```

Each step that drops something counts it, by name and reason. Counters only ever grow. The health record carries them every minute, and a sudden rise points to the segment at fault.

**Filtering the flow.** The receiver accepts up to two VLAN tags, then IPv4 UDP only. IP fragments are dropped. It accepts only destination `10.255.255.2:5514` and, as deployed, source `10.255.255.1:5514`. Everything else counts as `other_packets`, with a reason such as `ip fragment` or `udp 10.0.0.9:53`. Up to 32 distinct reasons are kept, and the rest share one called `other`.

**Checking the frame.** `wd2l/wire.py` checks the length, the CRC-32, the magic, version and type, the piece numbers, and the payload length. A heartbeat must also be one piece whose SHA-256 matches. Any failure counts as `bad_frames` with its reason. Page [03](03-wire-format.md) lists them in order.

**Finding the stream.** A frame's `stream_id` and its records flag pick a stream tracker. A new id starts one and writes a `stream_start` health record. Each tracker remembers which numbers it has seen, which it has declared lost, and the sender's latest heartbeat.

**Reassembly.** A one-piece event is checked at once. A split event waits in a buffer keyed by stream and number until all its pieces are in.

| Rule | Value | Why |
|---|---|---|
| Biggest event accepted | `event_len` up to 262,144 (`--max-event`) | Refused before buffering, as `event_too_big`. |
| Memory for part-built events | 64 MB in total (`--max-buffer`) | Past it, the oldest part-built event is dropped (`reasm_evicted`). Hostile input can't exhaust memory. |
| Pieces that disagree | Different count, length or digest under one number | The part-built event is dropped (`reasm_inconsistent`). |
| A missing piece | Given up 5 s after its stream sends anything else (`--reasm-timeout`) | Pieces come back to back. Once the stream moves on, the piece isn't coming (`reasm_expired`). |
| A stream that goes silent mid-event | The event waits up to 60 s (`--stream-lost-after`) | A frozen sender isn't losing pieces. Giving up early would make a false gap. |
| The joined event | Length must equal `event_len`, SHA-256 must equal `digest` | Any change is caught (`digest_mismatch`). |

An event dropped at any of these steps is never marked seen. So its number stays missing and becomes a gap in the usual way. Nothing is lost silently.

**Parsing the body.** The joined bytes must be UTF-8 JSON, one object, with a `_raw` string. Nesting too deep to read, `NaN` and `Infinity` are refused as `bad_events`. The receiver keeps only typed values: a finite `_time`, metadata strings up to 1,024 characters, and `fields` entries that are strings or finite numbers. Unknown top-level keys are ignored, so a newer sender's extra keys do no harm.

## Ordering and duplicates

The receiver doesn't reorder events. It delivers each one as soon as it is complete. Each event keeps its own `_time`, and the SIEM sorts by that. Out-of-order arrival only matters for the bookkeeping, which handles it.

**How a number is tracked.** For each stream the receiver keeps the lowest number not yet settled, the numbers above it already seen, and the highest number known to exist. Page [06](06-loss-detection-and-reconciliation.md) walks through it.

**De-duplication.** A number already delivered is a duplicate. The receiver drops it and counts it in `duplicates`. A number inside a declared gap isn't a duplicate. It fills the gap, counts in `late_fills`, and is delivered. That is how a replay works.

**Why duplicates are checked before reassembly.** A replay may feed millions of frames already delivered. Checking the number first skips them before they cost any memory.

**Duplicates that do reach the SIEM.** After a crash, a replay can re-send events the SIEM had already accepted but the receiver hadn't yet recorded. Each copy carries the same `wd2l_stream` and `wd2l_seq`, so `| dedup wd2l_stream wd2l_seq` removes them in searches. The design prefers a duplicate to a loss.

## The records stream

Frames with `flags` bit 0 belong to the sender's records stream. The receiver handles them apart from logs:

- It passes on only records that name the Enclave 1 sender: `enclave` 1 and `component` `sender`. Anything else counts as `records_bad`. So Enclave 1 can't write records that claim to come from Enclave 2.
- It re-serializes each record as canonical JSON, so a line can't be smuggled into a file.
- It routes by the flag, never by the source type. Audit records go to `wd2l_audit` on the audit token. Health records go to the health index.
- With no audit token and no file output, Enclave 1's audit records have nowhere to go. They are counted in `records_unrouted`, and the receiver warns at start.

## Delivery to the SIEM

The receiver posts straight to the SIEM's HTTP event collector, with no forwarder, queue or event file in between ([ADR-0003](../decisions/0003-receiver-to-siem-delivery.md)).

```mermaid
flowchart LR
  CAP["Capture loop"] -->|"non-blocking put"| Q["Memory queue<br/>100,000 events"]
  Q --> T["HEC thread<br/>batches of 500 events or 1 MB"]
  T -->|"HTTP 200"| OK["Delivered"]
  T -->|"no answer, or any error but 400"| SP[("Spool<br/>/var/lib/wd2l/spool<br/>10 GiB")]
  SP -->|"retried oldest first,<br/>every 10 s"| T
  T -->|"HTTP 400"| ONE["Post one at a time"]
  ONE -->|"refused"| RJ[("spool/rejected/<br/>for a person")]
  Q -->|"queue full"| GAP1["Gap, output_dropped"]
  SP -->|"spool full"| GAP2["Gap, output_dropped"]
```

**Two threads, never blocking capture.** The capture loop only puts events on a memory queue. It never waits on the disk or the network. A background thread takes batches of up to 500 events or 1 MB, or whatever arrived within 1 s, and posts them.

**What each event looks like to the SIEM.** The event's `_raw` becomes the collector's `event`. Its `_time`, `host`, `source`, `sourcetype` and `index` are passed as they crossed. Its `fields` gain `wd2l_stream` (16 hex digits), `wd2l_seq`, and `wd2l_rx_time`, the receiver's clock at arrival. `--default-index` fills in a missing index. `--force-index` overrides every index.

**What "delivered" means.** The SIEM answered HTTP 200, or the batch is safely in the on-disk spool. Until then the event is "pending". The receiver saves pending events in its state file. A crash then turns them into reported gaps, not silent loss.

**When the SIEM is unreachable.** A batch that fails is written to the spool: one file per batch, written to a temporary name, flushed to disk and renamed. For the next 10 s, new batches go straight to the spool too. Then the thread tries again: new batches first, then the spool, oldest file first. The spool is capped at 10 GiB, about 2 to 3 hours at the planned peak.

**When the SIEM refuses a batch.** HTTP 400 usually means an index that doesn't exist in Enclave 2. Retrying the whole batch would fail forever. So the receiver posts the batch one event at a time and moves only the refused events to `spool/rejected/` for a person to review. The SIEM may already have taken some events of that batch, so the re-post can create duplicates.

**When it gives up.** If the memory queue or the spool is full, the event is given up. The receiver reports it as a gap with reason `output_dropped`. The archive still has it, so a replay fills it once the SIEM or disk is healthy.

**Health and audit records are never dropped quietly.** They are few, and they are how loss gets reported. If the queue is full, such a record goes straight to the spool. If even the spool is full, the loss is counted in `hec_records_lost` and logged.

**Audit records have their own output.** With `--hec-audit-token-file`, a second HEC output posts to `wd2l_audit` on its own token, with its own spool in `spool/audit/` and a 10,000-event queue. An event from Enclave 1 that names the audit index is moved to the default index (`hec_audit_index_refused`). Only wd2l writes audit records.

**If the HEC thread hits an unexpected error,** it counts it (`hec_thread_errors`), logs it at most once a minute and backs off. It keeps the batch's events: spooled, or given up as a gap if even the spool can't take them. A thread that ended would leave the process looking healthy while nothing reached the SIEM.

Page [08](08-siem-delivery.md) covers indexes, tokens and the SIEM's side in full.

## State

With `--state` (deployed: `/var/lib/wd2l/state.json`), the receiver keeps everything it knows about every stream:

| Part | What it holds | Why |
|---|---|---|
| Per stream | The settled point, numbers seen above it, the highest known number, open gap ranges, [accepted ranges](06-loss-detection-and-reconciliation.md#accepting-a-permanent-gap), the latest heartbeat, the restart count, reconciliation progress | So a restart picks up where it left off, with no false gaps. |
| Per stream, `uncommitted` | Numbers handed to the output but not yet confirmed | So a crash reports them as gaps, and a replay can fill them. |
| Retired streams | Up to 10,000 finished streams: the id, the last number, whether it ended cleanly | So an old archive replay drops their copies as duplicates. |
| `last_boot` | The sender's latest restart count | So a missed run or a reset count shows. |
| `config_sha256` | A hash of the live receiver's settings | So a settings change is recorded as `config_changed`. |

**How it is saved.** At most once a second, when something changed. It is written to a temporary file, flushed to disk and renamed, so a crash never leaves half a file.

**If it can't be saved,** for example on a full disk, the receiver keeps receiving. Stopping would lose live traffic, and a restart would reload stale state and report delivered events as gaps again. It retries each second and sets `state_save_failed` in the health record.

**If it can't be read at start,** the receiver refuses to start, and says to move the file aside. It records `state_reset`. Starting over silently would forget open gaps and report history as missing.

**At start with good state,** everything the last run left open is reported now, before any new input: unconfirmed events and holes still open. Their reason is `receiver_restart`. The log warns how many events were "handed to the output but not confirmed before the last stop".

## Operator requests

`wd2l-receiver accept-loss` records that a gap is permanent. The command can't reach the running receiver over the network, and there is no control socket. It writes one small file into `requests/` beside the state file.

- **Who may ask.** The directory is 0700. Only the receiver's user and root can write there, so asking takes the same rights as stopping the service.
- **How it is applied.** The receiver looks about once a second. It checks the owner and the content, saves the state, then answers in a result file and removes the request.
- **A bad request** is refused, recorded as a failed `loss_accepted`, and removed. It doesn't stop the receiver.
- **A replay** doesn't read requests.

## Replay from the archive

A replay runs the same receiver code over pcap files instead of the live NIC: `wd2l-receiver --pcap FILES`, with the live receiver's `--state`.

- **Same state, so only gaps fill.** Numbers already delivered are dropped as duplicates. Numbers inside open gaps fill them under their old numbers. Replaying more files than needed is safe.
- **Stop the live receiver first.** Both write the same state file and audit directory. With `--audit-dir`, a lock on that directory makes a replay refuse to start beside a live receiver.
- **Packet times drive the clock.** Timers such as the gap window run on capture times, not the wall clock. Each replayed event's `wd2l_rx_time` is its capture time, so a replay doesn't inflate the link delay.
- **Retired streams come back.** A stream retired after its 7 days is restored as fully delivered, so its frames are skipped.
- **At the end,** every hole still open is declared a gap, and a summary prints: `late_fills` for what it recovered, `open_gap_events` for what is still missing.
- **It is audited.** A `replay_run` record notes the files at the start. At the finish it notes each file's SHA-256, the events filled and the duplicates skipped. A replay doesn't change the saved settings hash.
- **It reads classic pcap only,** as `tcpdump -w` writes it, oldest file first by modification time. A record cut off at the end of a file still being written is skipped.

Page [06](06-loss-detection-and-reconciliation.md) explains how a replay closes a gap, and the [operations guide](../operations/operations.md#replay-from-the-capture-archive) has the command.

## Timers

| Timer | Default | What it does |
|---|---|---|
| Main loop | every 0.2 s | Read kernel drop counts, run the timers, flush outputs |
| `--gap-window` | 2 s | How long a missing number may be late before it becomes a gap |
| `--reasm-timeout` | 5 s | How long a part-built event waits once its stream moves on |
| `--hb-timeout` | 5 s | No heartbeat for this long gives `heartbeat_stale` |
| `--stream-lost-after` | 60 s | No frame from a run with no clean stop gives `stream_lost` |
| `--health-interval` | 60 s | The summary health record |
| `--fault-interval`, `--fault-window` | 5 s, 60 s | Fault location, and the window for "new" counter growth (live only) |
| Probes | every 5 s | Read the capture NIC, the archive and the process |
| Reconciliation | every 1 s | Compare set hashes at ready cuts. Records go out hourly and at stream end. |
| `--stream-retention` | 7 days | Finished, fully settled streams then retire. Accepted gaps count as settled. A stream that doesn't balance and has no gap never retires. Keep it at least as long as the archive. |

Live timers use a steady clock: wall time at start plus monotonic time since. A clock step from NTP or a person can't make a timer fire early or stall. Records still carry wall-clock times.

## Signals

| Signal | What the receiver does |
|---|---|
| `SIGTERM`, `SIGINT` | Clean stop. It stops capturing, writes the `stop` audit record and a final health record, and settles reconciliation. It gives queued events up to 15 s to reach the SIEM and spools the rest. Then it saves state. systemd allows 60 s. |
| `SIGUSR1` | Switch logging between INFO and DEBUG without a restart. A thread waiting in `sigwaitinfo` learns who sent it, and the `debug_toggled` audit record names them. A replay doesn't listen for it. |
| `SIGKILL`, a crash, power loss | Nothing runs. At the next start, the state file's unconfirmed events and open holes are reported as `receiver_restart` gaps. A replay fills them. |

Signal the process from your own session, not with `systemctl kill`, or systemd becomes the sender and the record can't name you. In a container, the signal comes from pid 0. Then the host's auditd records who ran `podman`.

## What it reports about itself

Every minute the receiver writes a `health` record with all its counters, a map of every stream, the probes, the fault verdict, time quality and the audit trail's state. It writes a record of its own `type` for each gap, stale heartbeat, stream change, fault change, time change and reconciliation. All of these go to the health index as `sourcetype=wd2l:health`. It also keeps hash-chained audit files in `/var/log/wd2l` and sends them to `wd2l_audit`. Page [07](07-audit-and-health.md) covers the records, the six segments and the eleven fault rules.

## The service itself

`wd2l-receiver.service` runs as the `wd2l` user with only `CAP_NET_RAW`, the one capability a raw socket needs. It may write only `/var/lib/wd2l` and `/var/log/wd2l`. It needs the capture NIC unit, restarts after 2 s if it dies, and waits up to about 3 minutes for chrony. The capture itself doesn't wait. Page [11](11-security-and-hardening.md) covers the hardening.

## Limits and open points

- **The spool size is fixed in code** at 10 GiB. A `--spool-max` option is an open action item in [ADR-0001](../decisions/0001-enclave-2-message-queue.md).
- **"Delivered" means the SIEM answered 200, not "indexed".** HEC indexer acknowledgement would close that, and needs receiver support (ADR-0001).
- **The file output isn't for production.** `--out-dir` writes `events.jsonl`, which can't be rotated without loss today ([ADR-0003](../decisions/0003-receiver-to-siem-delivery.md)).
- **Tracking is bounded.** Past 1,000 tracked streams, the quietest is dropped. Past 100,000 open gap ranges in one stream, the oldest are forgotten. Both are reported. Page [06](06-loss-detection-and-reconciliation.md) explains the cost.
- **A replay needs the receiver stopped.** The archive can't be replayed while the live receiver runs.

## What the lab proved

- Unit tests (`tests/test_receiver.py` and others) cover reassembly, expiry, the memory cap and deeply nested JSON. They also cover state across a restart, a crash with unconfirmed events, the run links, eviction and the health probes.
- The lab's `--receiver-outage` run stops the receiver for about 2 s. The archive replay then fills exactly the missing events, with no duplicates.
- The lab's `--receiver-crash` run kills the receiver. Nothing is lost, and some events arrive twice, as designed.
- The `siem-down` fault run takes the stand-in SIEM away for 12 s. The receiver places the fault at `e2-siem`, then clears it.
- The `receiver-slow` fault run gives the capture a small buffer and freezes the receiver. Kernel drops follow, and the fault lands at `e2-capture`.
- The test hosts ran the receiver from the RPMs and the container image, posting to Splunk, with tcpdump writing the archive.
- Not tested: a real fiber NIC with receive light only, and a SIEM outage longer than the spool.

## Where the detail lives

- `wd2l/receiver.py`: capture, stream tracking, reassembly, state, replay and signals.
- `wd2l/packets.py`: Ethernet, VLAN, IPv4 and UDP parsing, pcap files, the live socket.
- `wd2l/outputs.py`: the HEC output, the spool and the file output.
- [receiver.md](../deployment/receiver.md): install, the capture NIC, the archive, every option, and the SIEM's needs.
- [operations.md](../operations/operations.md): health records, gap reasons, alerts and replay.
- [ADR-0001](../decisions/0001-enclave-2-message-queue.md) and [ADR-0003](../decisions/0003-receiver-to-siem-delivery.md): no queue, no forwarder, no event file.
