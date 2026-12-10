---
type: Design
title: Wire format
description: The WD2L frame that crosses the one-way link, field by field, with its types, pieces, checks, size limits and versioning, and why each part exists.
tags: [wd2l, design, wire-format, protocol, icd]
status: stable
---

# 03. Wire format

This page explains the packet that crosses the link: what each field holds, why it is there, and what it costs. It is for engineers and reviewers who need to read a capture or judge the protocol. The [interface description](../interface-description.md) is the byte-level reference for the interface control document, and the code is the source of truth. [02](02-architecture.md) showed where the packets travel. [04](04-sender.md) and [05](05-receiver.md) show who writes and reads them.

## The stack

Each packet on the cable is an ordinary Ethernet frame carrying IPv4 and UDP. Inside the UDP payload is exactly one WD2L frame.

| Layer | What wd2l sets | What the receiver checks | Why |
|---|---|---|---|
| Fiber | Nothing. One strand, tap monitor port to receiver. | Nothing. | The physical one-way guarantee. |
| Ethernet II | Nothing. A static ARP entry fixes the destination MAC `02:00:00:00:00:02`. | Up to two VLAN tags (`0x8100`, `0x88A8`, `0x9100`), then EtherType IPv4. The NIC checks the FCS. | Nothing answers ARP, so the MAC is pinned. A tap or broker may add a tag. |
| IPv4 | Only the "don't fragment" bit (`IP_PMTUDISC_DO`). The kernel fills the rest. | Version 4, not a fragment, protocol UDP, the expected addresses. | Fragments are dropped, because one lost fragment loses the packet and fragments are hard to filter on a tap. |
| UDP | Source and destination port `5514`, from `--bind` and `--dst`. | The expected ports and a sane length. Not the checksum. | A fixed flow lets the firewall, the tap filter and the receiver all match one 5-tuple. |
| WD2L frame | Everything below. | Everything below. | The format wd2l owns. |

The receiver doesn't check the IPv4 header checksum or the UDP checksum. The WD2L CRC-32 covers the payload instead. Captures from virtual NICs show a wrong UDP checksum, because no hardware fills it in.

## The frame, field by field

All integers are unsigned and big-endian (network order). Offsets count from the start of the UDP payload. In the Ethernet frame, add 42 with no VLAN tag, 46 with one tag, or 50 with two. The header is 64 bytes, and the CRC adds 4, so every frame carries 68 bytes of overhead.

| Offset | Size | Field | Type | Value | Why it exists |
|---:|---:|---|---|---|---|
| 0 | 4 | `magic` | ASCII | `WD2L` (`57 44 32 4C`) | Tells a WD2L frame from any other UDP payload at a glance. |
| 4 | 1 | `version` | uint8 | `1` | Lets a later format change be refused cleanly, not misread. |
| 5 | 1 | `type` | uint8 | `1` DATA, `2` HEARTBEAT | Two messages share one header, so one parser reads both. |
| 6 | 2 | `flags` | uint16 | `0` data stream, `1` records stream | Bit 0 marks the sender's own records. The other 15 bits are reserved. |
| 8 | 8 | `stream_id` | uint64 | Random, never 0, new at each sender start | Names one sender run. Numbers restart per run, so the pair (`stream_id`, `seq`) names one event. |
| 16 | 8 | `seq` | uint64 | DATA: 1, 2, 3 and on. HEARTBEAT: the last DATA `seq` sent, 0 before the first. | The basis of loss detection. 64 bits never wrap: at 1,000 events a second they last about 584 million years. |
| 24 | 2 | `chunk_idx` | uint16 | 0 to `chunk_count` − 1 | Which piece this is, so pieces can be joined in order. |
| 26 | 2 | `chunk_count` | uint16 | 1 or more. HEARTBEAT: always 1. | How many pieces make the event, so the receiver knows when it has them all. |
| 28 | 4 | `event_len` | uint32 | DATA: 11 to 262,144 with the default limit. HEARTBEAT: the body's length. | Lets the receiver refuse an oversized event before it buffers anything, and check the joined length. |
| 32 | 32 | `digest` | bytes | SHA-256 of the whole event, or of the heartbeat body | Proves the joined event is exactly what was sent. It is also each event's term in the set hash. |
| 64 | n | `payload` | bytes | DATA: 1 to `max_datagram` − 68 bytes. HEARTBEAT: the whole body. | The data. |
| 64 + n | 4 | `crc32` | uint32 | CRC-32 over bytes 0 to 63 + n | Catches a damaged packet before it enters reassembly. |

The CRC is the common Ethernet and zlib variant (CRC-32/ISO-HDLC, as `zlib.crc32` computes it), sent big-endian. It covers the header and the payload, not itself.

**The same strip, as bytes.** In the worked DATA frame in the interface description, the WD2L frame starts at Ethernet offset `0x2A`. So `magic` is at `0x2A`, `version` at `0x2E`, `type` at `0x2F` and `flags` at `0x30`. Then `stream_id` is at `0x32`, `seq` at `0x3A`, `chunk_idx` at `0x42` and `chunk_count` at `0x44`. Last come `event_len` at `0x46`, `digest` at `0x4A` and the payload at `0x6A`.

To pick frames out of an archive with tcpdump, add the 8-byte UDP header to the WD2L offset. `udp[13]` is the `type` byte. `udp[24:4]` and `udp[28:4]` are the high and low halves of `seq`. The [interface description](../interface-description.md#13-worked-example-two-captured-packets) has the commands.

## The two message types

### DATA: one log event

The sender turns each event into one byte string, the **event body**. It is compact UTF-8 JSON, one object, with no spaces. Characters outside ASCII go as UTF-8, not as `\u` escapes. Keys come in a fixed order, each only if present:

```json
{"_time":1727265600.0,"host":"fw01","source":"udp:514","sourcetype":"pan:traffic","index":"enclave1","_raw":"<14>Sep 25 12:00:00 fw01 1,2026/09/25 12:00:00,TRAFFIC,end,0,10.1.0.0,10.2.0.5,allow,tcp,443","fields":{"wd2l_tx_time":1791130193.968}}
```

| Key | Type | Required | Set by | What the receiver keeps |
|---|---|---|---|---|
| `_time` | number | no | Aggregator | A finite number only |
| `host`, `source`, `sourcetype`, `index` | string | no | Aggregator | Strings of up to 1,024 characters |
| `_raw` | string | **yes** | The log source, through the aggregator | Always. An event without it is refused (`bad_events`). |
| `fields` | object | no | Sender | Entries whose values are strings or finite numbers |

`fields` holds what the sender adds: `wd2l_tx_time` on every event, `wd2l_opaque` and `wd2l_opaque_bytes` on events with a blob, `wd2l_truncated` on cut events, and `wd2l_src_seq` with `--source-seq`. Page [04](04-sender.md) explains each one.

**Why JSON.** The SIEM already speaks it, and a person can read a capture. The receiver accepts only this one shape, so the parser stays small. It also refuses `NaN` and `Infinity`, which Python's parser would otherwise allow.

**Why the sender drops other keys.** Only these six values reach the SIEM. Anything else the aggregator attaches would cross for nothing, or leak something nobody chose to send. A site can name more with `--extra-field`.

### HEARTBEAT: the sender's status

A heartbeat is one frame, never split. Its `seq` is the last DATA number sent. Its body is compact JSON with the keys sorted: counters, the restart chain, a snapshot of Enclave 1, and `events_hash`.

| Key group | Examples | Why it crosses |
|---|---|---|
| Liveness and progress | `uptime`, `sender_time`, `events_sent`, `datagrams_sent` | Tells "quiet" from "broken", and dates the clock offset. |
| Restart chain | `boot`, `prev_stream`, `prev_last_seq` | Links this run to the one before, so a lost tail or a missed run shows. |
| Trouble counters | `sender_drops`, `send_errors`, `bad_input`, `truncated`, `shutdown_unread_bytes` | Enclave 1 problems Enclave 2 can see and alert on. |
| Enclave 1 snapshot | `input_backlog_bytes`, `nic_carrier`, `time_synced`, `audit_ok` | Lets the receiver place a fault in Enclave 1 without a return path. |
| Reconciliation | `events_hash` | The set hash of events 1 to `seq`. Never left out. |
| End of run | `final: true` | Says the run stopped on purpose. Sent three times, 50 ms apart. |

The body is about 600 to 800 bytes with the deployed settings, so the frame is about 670 to 870 bytes. If the snapshot would make it too big for one frame, the snapshot keys are left out and `heartbeat_trimmed` counts it. The full key list is in the [interface description](../interface-description.md#8-heartbeat-message).

**Why the heartbeat carries the last number.** Without it, events lost at the end of a burst would leave no trace. Nothing newer would arrive to show they were missing.

**Why the final heartbeat goes three times.** Nothing acknowledges it. One lost copy would make a clean stop look like a crash. The receiver acts on the first copy and ignores the others.

### The records stream

With `--audit-dir`, each sender run opens a second stream with its own `stream_id`, its own numbers from 1 and its own heartbeat. Every frame of it has `flags` bit 0 set. Its DATA bodies are the sender's audit and health records, as canonical JSON in `_raw`. Its heartbeat carries only `events_sent`, `records_too_big`, `outbox_dropped`, `sender_time`, `uptime` and `final`.

**Why a separate stream.** The data stream's numbers then keep meaning "the aggregator's events" and nothing else. A records loss shows up as its own gap, marked `records: true`. The receiver routes by the flag, never by the source type, so a log event can't pose as a record.

## Pieces: splitting big events

No IP fragmentation is used. The sender splits big events itself, and the receiver joins them.

```mermaid
flowchart LR
  E["Event body<br/>3,000 bytes"] --> P0["Frame 1<br/>chunk_idx 0 of 3<br/>1,404 bytes"]
  E --> P1["Frame 2<br/>chunk_idx 1 of 3<br/>1,404 bytes"]
  E --> P2["Frame 3<br/>chunk_idx 2 of 3<br/>192 bytes"]
  P0 --> R["Receiver joins by<br/>stream_id, seq, chunk_idx"]
  P1 --> R
  P2 --> R
  R --> V{"length = event_len<br/>and SHA-256 = digest?"}
  V -->|"yes"| OK["One event"]
  V -->|"no"| BAD["digest_mismatch,<br/>a gap"]
```

- Each piece is `max_datagram` − 68 bytes, except the last. With the default `--max-datagram` of 1472 that is 1,404 bytes.
- Every piece of one event carries the same `stream_id`, `seq`, `chunk_count`, `event_len` and `digest`.
- The sender sends all pieces of an event back to back, in order. No other frame goes between them, not even a heartbeat.
- The receiver joins pieces by (`stream_id`, `seq`, `chunk_idx`), so it would accept them out of order too.
- A part-built event waits 5 s (`--reasm-timeout`) after its stream sends any other frame. Because pieces come back to back, by then a missing piece isn't coming. While the stream sends nothing at all, the event waits up to 60 s (`--stream-lost-after`).

**Why pieces and not IP fragments.** With IP fragments, one lost fragment loses the whole datagram, and the kernel would hide which. Fragments also lack the UDP ports, so a tap can't filter them by flow. wd2l's own pieces each carry the full header, so the receiver can count and report exactly what went wrong.

**What it costs.** One lost piece still loses the whole event. An event split into *n* pieces survives only if all *n* arrive. At 1% packet loss, a 9 KB Windows event (7 pieces at MTU 1500) survives about 93% of the time. At MTU 9000 it needs 2 pieces and survives about 98%. So use MTU 9000 end to end if every device on the path allows it, with `--max-datagram 8972`.

## The checks

Every check sits where it can catch its fault earliest. Each failure is counted under its own name, so a person can tell damage from misconfiguration.

| Order | Check | Catches | If it fails |
|---:|---|---|---|
| 1 | Ethernet FCS, in the receiver NIC | A damaged frame on the fiber | The NIC drops it. The event becomes a gap. |
| 2 | IPv4 and UDP shape, addresses and ports | Traffic that isn't the log flow | `other_packets`, with a reason such as `ip fragment` |
| 3 | Datagram at least 68 bytes | A runt | `bad_frames`, `short datagram` |
| 4 | CRC-32 | A damaged packet that passed the FCS | `bad_frames`, `bad crc` |
| 5 | `magic`, then `version`, then `type` | Not WD2L, a newer format, an unknown message | `bad_frames`: `bad magic`, `unsupported version N`, `unknown type N` |
| 6 | `chunk_count` ≥ 1 and `chunk_idx` < `chunk_count` | A nonsense piece number | `bad_frames`, `bad chunk index` |
| 7 | Payload no longer than `event_len` | A piece bigger than its event | `bad_frames`, `chunk longer than event` |
| 8 | Heartbeat: one piece, whole body, SHA-256 matches | A damaged heartbeat | `bad_frames`, `bad heartbeat` |
| 9 | `event_len` ≤ the receiver's `--max-event` | An event too big to hold | `event_too_big`. The event becomes a gap. |
| 10 | Pieces agree on count, length and digest | Pieces from two different events under one number | `reasm_inconsistent` |
| 11 | Joined length = `event_len`, SHA-256 = `digest` | Any change to the event | `digest_mismatch`. The event becomes a gap. |
| 12 | Body is JSON with a `_raw` string | A well-formed frame with a bad body | `bad_events` |

**Why both a CRC and a SHA-256.** They do different jobs. The CRC-32 is per packet and cheap. It rejects a damaged piece on arrival and counts it as `bad_frames`, at the boundary. The SHA-256 is per event. It proves that the joined pieces form exactly the event the sender numbered, and it feeds reconciliation.

**What the checks can't do.** Neither uses a key, so they catch accidents, not forgery. Anyone who can write frames on the Enclave 1 cable can compute both. The [accreditation notes](../accreditation-notes.md#integrity-and-authenticity) discuss an HMAC per event. Page [14](14-encrypting-the-payload.md) discusses encryption.

## Sizes and limits

| Item | Value | Set by | Why |
|---|---|---|---|
| Overhead per frame | 68 bytes | `wd2l/wire.py` | 64-byte header plus 4-byte CRC |
| UDP payload, MTU 1500 | Up to 1,472 bytes (1,404 of event) | `--max-datagram 1472`, the default | 1500 less 20 for IPv4 and 8 for UDP |
| UDP payload, MTU 9000 | Up to 8,972 bytes (8,904 of event) | `--max-datagram 8972` | Fewer pieces per event, so fewer chances to lose one |
| `--max-datagram` range | 69 to 65,507 | Sender, checked at start | At least one byte of payload. At most the largest UDP payload over IPv4. |
| Event body | Up to 262,144 bytes | `--max-event`, on both sides | Bounds memory per event. At least 1,024. |
| Pieces per event | Up to 187 at MTU 1500, 30 at MTU 9000 | Follows from the two above | The field allows 65,535. The sender refuses a setting that would need more. |
| Ethernet frame, no FCS | 111 to 1,514 bytes at MTU 1500 | Follows | |
| Part-built events held | 64 MB in total | Receiver `--max-buffer` | Hostile input can't exhaust memory. The oldest is dropped first (`reasm_evicted`). |
| Rate | 20,000 packets a second, bursts of 2,000 | Sender `--rate-pps` | Smooths bursts. About 245 Mbit/s with full frames. |

**Too big for one event.** The sender cuts `_raw` from the end, on a UTF-8 character boundary, until the body fits. It adds `wd2l_truncated` with the original size of `_raw` and counts it. If the metadata alone is too big, the body keeps only a numeric `_time`, an empty `_raw` and `wd2l_truncated`. The event still gets its number, so it is never silently lost.

**Why the sender checks limits at start.** An impossible setting fails before any event gets a number. Failing at the first big event would waste a number and leave a false gap.

## Versioning

- `version` is 1. It changes only for a change the current receiver can't read: a different header layout, or a new meaning for a field.
- A receiver drops frames of a version it doesn't know, as `bad_frames` with `unsupported version`. So **update the receiver first**, then the sender.
- `flags` bit 0 marks the records stream. The other bits are reserved, sent as 0 and ignored by the receiver. A new flag can be added without a new version.
- New optional keys in the event body or the heartbeat don't need a new version. The receiver ignores top-level keys it doesn't know. New string or number `fields` pass through to the SIEM.
- Receivers older than wd2l 0.2.0 ignore `flags` and would treat the records stream as data. That is why the receiver goes first.
- Any change to this format is an interface change. A change to `wd2l/wire.py`, or to what `wd2l/sender.py` puts in the body, updates the [interface description](../interface-description.md) in the same change.

**Why a version byte and not a negotiation.** Nothing can travel back to agree on a version. So the receiver must recognise every frame on its own, and refuse what it can't read.

## Limits and open points

- **No authenticity and no encryption.** See [14](14-encrypting-the-payload.md) and the [accreditation notes](../accreditation-notes.md#integrity-and-authenticity).
- **One lost piece loses the whole event.** There is no error-correcting code. A healthy fiber makes this rare. MTU 9000 halves the exposure for big events.
- **Heartbeat size.** A very large snapshot would be dropped from the heartbeat, not split. `heartbeat_trimmed` shows it. `events_hash` always stays.

## What the lab proved

- `tests/test_icd_frames.py` decodes two frames captured in the lab, taken byte for byte from the interface description. It checks every field against the description's tables. Then it encodes the same content and gets the same bytes. So a change on both sides at once, such as byte order, still fails.
- The DATA frame is event 1 in one piece: 354 bytes on the wire, an `event_len` of 244. The heartbeat is 308 bytes with `seq` 2025.
- `tests/test_wire.py` fuzzes the decoder with 5,000 rounds of mutated, cut and random datagrams. The decoder never fails in any way but its one expected error.
- The namespace lab sends 5,001 events of many sizes, including one of 300 KB that arrives cut and flagged. Every other event arrives byte for byte.
- Not tested: frames through a real tap that adds a VLAN tag, and MTU 9000 on real hardware.

## Where the detail lives

- [interface-description.md](../interface-description.md): every layer and field, the heartbeat keys, and two annotated captures. Section 6 is [the frame](../interface-description.md#6-application-layer-wd2l-frame), section 17 [changing the format](../interface-description.md#17-changing-the-format).
- `wd2l/wire.py`: the frame, the body, and the decoder's checks.
- `wd2l/packets.py`: Ethernet, VLAN, IPv4 and UDP parsing.
- `tests/test_icd_frames.py` and `tests/test_wire.py`: the worked frames and the fuzz test.
- [architecture.md](../architecture.md#capacity): sizes, loss and MTU.
