---
type: Design
title: SIEM delivery
description: How rebuilt events reach the SIEM with their identity intact, and how delivery behaves when the SIEM is slow, down or refuses events.
tags: [wd2l, design, siem, hec, spool]
status: stable
---

# 08. SIEM delivery

This page explains the last hop: the receiver in Enclave 2 sending events to the SIEM. It is for designers, SIEM owners and the level 2 engineering team. Page 05 describes how the receiver rebuilds events. Page 07 covers the audit and health records that travel the same way. Page 09 covers the time fields used here.

Two goals shape this hop. An event must look in the SIEM as it looked in Enclave 1, so analysts and the parsing add-ons need no changes. And "delivered" must mean something the receiver can prove, because nothing can be asked for again across a one-way link.

## The path

```mermaid
flowchart LR
  FR["rebuilt event<br/>from the receiver"] --> Q["memory queue<br/>100,000 events"]
  Q --> TH["HEC thread<br/>batch of up to 500 events or 1 MiB"]
  TH -->|"HTTPS POST /services/collector/event"| SIEM[("SIEM<br/>HTTP event collector")]
  TH -->|"SIEM unreachable or HTTP error"| SP[("spool<br/>10 GiB cap")]
  SP -->|"retry oldest first,<br/>every 10 s"| TH
  TH -->|"HTTP 400, one event at a time"| RJ[("spool/rejected/<br/>for a person")]
  Q -->|"queue full"| GAP["reported as a gap<br/>reason output_dropped"]
```

The capture thread only ever does a non-blocking put into the memory queue. It never waits for disk or network. That is deliberate: a slow SIEM must not make the receiver drop packets at the capture NIC. If the queue is full, the event is given up and reported as a gap. The pcap archive still has it, so a replay recovers it.

## What keeps its identity

The sender carries six keys end to end: `_time`, `host`, `source`, `sourcetype`, `index` and `_raw`. Everything else the aggregator attached is dropped, unless you name it with `--extra-field`. The receiver then builds one HEC record per event.

| HEC key | Comes from | Notes |
|---|---|---|
| `event` | `_raw` | Unchanged, byte for byte |
| `time` | `_time` | The source's time, so the SIEM sorts by when the event happened, not when it arrived |
| `host`, `source`, `sourcetype` | The same keys from Enclave 1 | Parsing add-ons keyed on sourcetype work as they did |
| `index` | The event's `index` | `--force-index` replaces it. `--default-index` fills it when it is missing |
| `fields` | The sender's extra fields, plus the `wd2l_*` fields below | Stored as indexed fields |

The receiver checks each key when it parses an event. `host`, `source`, `sourcetype` and `index` must be strings of at most 1,024 characters. `_time` must be a finite number. Field values must be strings or finite numbers. Anything else is left out. Rebuilt events therefore always have one fixed shape, whatever arrived.

The SIEM's `props.conf` example does not break lines or find timestamps again. The aggregator already did both. Re-parsing in Enclave 2 could only change what Enclave 1 decided.

### The `wd2l_*` indexed fields

| Field | Added by | Meaning | Why it is indexed |
|---|---|---|---|
| `wd2l_stream` | Receiver | The sender run, as 16 hex characters. New on every sender start | Find an exact event with `wd2l_seq`; remove duplicates |
| `wd2l_seq` | Receiver | The event's number in that run | Same |
| `wd2l_tx_time` | Sender | When the sender sent it (Enclave 1 clock, epoch seconds) | Delay in Enclave 1 and on the link |
| `wd2l_rx_time` | Receiver | When the receiver got it (Enclave 2 clock). For a replay, the capture time | Delay on the link and in the SIEM |
| `wd2l_truncated` | Sender | Only on a cut event: the original `_raw` size in bytes | A cut event is visible in a search |
| `wd2l_src_seq` | Sender, with `--source-seq` | The line number per host and source in that run | Rebuilding several files; naming lost lines |
| `wd2l_opaque`, `wd2l_opaque_bytes` | Sender | A flagged blob: `encrypted`, `compressed` or `high-entropy`, and its decoded size | The opaque-content alert |

Indexed fields cost disk, so the set is small. `deploy/receiver/splunk/fields.conf` marks all eight as indexed. A test (`test_fields_conf_marks_every_wd2l_field_indexed` in `tests/test_hec.py`) fails if code adds a field that the example does not mark. Another test (`test_every_field_the_siem_reads_is_emitted` in `tests/test_siem_fields.py`) fails if a saved search or a dashboard panel reads a health field that no record carries. Together they stop a rename from silently emptying an alert.

Two choices come from the one-way link:

- **The time fields are separate from `_time`.** `_time` stays the source's time. `wd2l_tx_time` and `wd2l_rx_time` are extra. With the SIEM's own index time, the three split a delay by segment. Page 09 shows how.
- **A replay keeps the capture time.** `wd2l_rx_time` for a replayed event is the packet's capture time. A replay therefore does not look like a slow link.

## Health and audit records

The same output sends the receiver's own records. They use their own sourcetypes, so the SIEM can tell them from the logs.

| Record | `sourcetype` | `source` | Index |
|---|---|---|---|
| Receiver health | `wd2l:health` | `wd2l-receiver` | `--health-index`, else `--force-index`, else `--default-index` |
| Receiver audit | `wd2l:audit` | `wd2l-<component>` (`receiver` or `replay`) | `--audit-index` (`wd2l_audit`) |
| Enclave 1 health, in-band | `wd2l:sender:health` | The sender's own | The health index |
| Enclave 1 audit, in-band | `wd2l:sender:audit` | The sender's own | `--audit-index` |

Audit records use their own HEC token and their own output, with a separate spool. The receiver's audit text goes in exactly as chained, so a SIEM export can be checked against the hash chain. `--force-index` never moves an audit record. With `--audit-dir` and `--hec-url`, the receiver refuses to start without `--hec-audit-token-file`. The data token cannot write `wd2l_audit`, and a refused audit record would be lost.

A data event that names the audit index is moved to the default index and counted as `hec_audit_index_refused`. Only wd2l writes audit records.

Health and audit records are few, and they are how loss is reported. They are never dropped quietly. If the queue is full, they go straight to the spool. Only if the spool is full too are they lost, and then `hec_records_lost` counts them.

## Batching, retries and the spool

| Setting | Value | Reason |
|---|---|---|
| Batch size | Up to 500 events or 1 MiB, whichever comes first | One POST for many events keeps the SIEM's load low |
| Batch wait | Up to 1 s to fill a batch | Bounds the delay at low volume |
| Memory queue | 100,000 events (`--hec-queue`) | Rides out a short stall without touching disk |
| POST timeout | 10 s | A stuck SIEM does not freeze the thread for long |
| Retry interval | 10 s after a failed post | Avoids hammering a SIEM that is down |
| Spool cap | 10 GiB, in `--spool-dir`; the audit spool is `<spool-dir>/audit`, capped at 10 GiB too | Bounds the disk the receiver can use |
| Order | Oldest spool file first | Keeps arrival order as far as possible |

How each result is treated:

| Result | Treatment |
|---|---|
| HTTP 200 | Delivered. Counted in `hec_events_sent` |
| Network error, timeout, HTTP error other than 400, unreadable reply | Retry later. The batch goes to the spool, written to a temporary file, flushed, then renamed. `hec_posts_failed` counts the failure |
| HTTP 400 (bad index, bad data) | Not retried as a batch. The receiver re-posts the batch one event at a time and moves only the refused events to `spool/rejected/`. `hec_rejected_events` counts them |
| Spool full | The events are given up and reported as gaps with `reason=output_dropped`. `hec_spool_overflow_events` counts them |
| Unexpected error in the thread | Counted in `hec_thread_errors`, logged with a traceback at most once a minute. The batch is spooled, and delivery goes on |

An event is **delivered** once the SIEM answered 200 or the event is in the spool. Until then it is *pending*, and the receiver writes pending events to its state file as uncommitted. After a crash they become reported gaps that a replay fills. The cost is occasional duplicates. That is preferred over loss.

The same preference shows in the 400 path. The SIEM may have indexed some of a refused batch already, so the one-by-one re-post can create duplicates. They carry the same `wd2l_stream` and `wd2l_seq`, and a search removes them with `| dedup wd2l_stream wd2l_seq`.

On a clean stop the output waits up to 15 seconds for queued events to reach the SIEM. It writes the rest to the spool for the next start. If the thread is still stuck on a post, its batch stays uncommitted, so a crash at that moment costs duplicates and never silent loss.

The example collector token sets `useACK = false`. "Delivered" therefore means the collector accepted the request, not that the event is indexed. ADR-0001 names HEC indexer acknowledgment as a possible later fix. It needs receiver support.

## The SIEM side

The files in [`deploy/receiver/splunk/`](../../deploy/receiver/splunk/) are an example. The receiver package installs them in `/usr/share/wd2l/splunk/`.

| File | What it sets |
|---|---|
| `indexes.conf` | `enclave1`, `wd2l`, and `wd2l_audit` with a 366-day freeze time |
| `inputs.conf` | HEC on port 8088 with TLS. Two tokens: `wd2l` (indexes `enclave1` and `wd2l`, never `wd2l_audit`) and `wd2l_audit` (that index only) |
| `authorize.conf` | The `wd2l_auditor` role, the only one that can search `wd2l_audit`. It also lists the indexes of the built-in user and power roles, so they stay out of the audit index |
| `fields.conf` | Marks the eight `wd2l_*` fields as indexed |
| `props.conf` | JSON field extraction for the four wd2l sourcetypes |
| `savedsearches.conf` | The ten alerts and the daily audit review. Alert actions are yours to add |
| `wd2l-health-dashboard.json` | The state-of-health dashboard (Dashboard Studio) |

Two rules matter most to a SIEM owner. **Every index name that Enclave 1 uses must exist here**, and the token must be allowed to write to it. Otherwise the collector rejects the batch with HTTP 400. Or run the receiver with `--force-index` and put everything in one index. And **the data token must not be able to write `wd2l_audit`**. Otherwise anyone holding it could add to the audit trail.

Another SIEM works if it accepts the HEC format, or has a pipeline in front of it that does (for example Vector, Fluent Bit or Cribl). The receiver does not change.

## Why HEC straight to the SIEM, and no message queue

Two decision records settle this. [ADR-0003](../decisions/0003-receiver-to-siem-delivery.md) chose direct HEC with no event files. [ADR-0001](../decisions/0001-enclave-2-message-queue.md) chose not to add a queue between the receiver and the SIEM.

| Option | What it would add | Why it was not chosen |
|---|---|---|
| Write files, and a forwarder ships them | A forwarder, log rotation, two copies on disk | Rotation can drop lines after the receiver counted them delivered. That is loss with no gap record, which breaks "detect and report" |
| An aggregator in Enclave 2 | One more service to run, harden and patch | Gap tracking would stop at the aggregator. The aggregator-to-SIEM leg would need its own check |
| Kafka or a compatible broker | A cluster, a Java runtime (or a replacement), storage | A large cost for one consumer at under 1,000 events a second. It also duplicates what the pcap archive does |
| HEC straight to the SIEM (chosen) | Nothing | The fewest hops. "Delivered" keeps meaning "in the SIEM" or "on the receiver's disk" |

The strongest reason is the pcap archive. It already is the replayable log for Enclave 2, so a queue would duplicate it. Another reason is the standard library: the receiver imports no third-party package, and a Kafka client would end that property. The accreditation notes count it as a security property.

The cost is also clear. The spool is the only buffer for a SIEM outage. At the planned peak it holds about 2 to 3 hours. A longer outage turns events into `output_dropped` gaps, and someone must replay the archive within its 7 days. The SIEM must also accept the HEC format. ADR-0003 lists when to revisit: a SIEM that cannot take HEC, a second consumer in Enclave 2, or a policy that requires a local file copy.

The file output (`--out-dir`, writing `events.jsonl` and `health.jsonl`) exists for the lab and the tests. It is not for production, because it cannot be rotated without losing events.

## Limits and open points

- **Delivery means accepted, not indexed.** HEC acknowledgment is not used.
- **The spool is the only buffer.** There is no `--spool-max` option yet. The cap is a default in `wd2l/outputs.py`.
- **Rejected events need a person.** Fix the index, then move the files from `spool/rejected/` back into `spool/`. This can duplicate events the SIEM already took.
- **TLS needs a CA file in the container.** The FIPS image has no CA bundle, so `--hec-ca` is required there. `--hec-insecure` is for labs only.
- **One consumer.** Nothing else in Enclave 2 can read the events. ADR-0001 lists the triggers for revisiting that.

## What the lab proved

The lab runs the receiver against a stand-in HEC server (`lab/fake_siem.py`). The `--fault siem-down` run stops it mid-transfer and checks that the receiver names rule 10, segment `e2-siem`, amber. The unit tests in `tests/test_hec.py` cover the event shape and the indexed fields. They also cover an outage that spools and then drains, and a 400 that rejects only the bad events. Further tests cover queue overflow, the audit index rules, a malformed reply and an unexpected thread error. The release notes for 1.4.0 record that 1.4.0rc1 ran on the test hosts with a clean soak.

On the test hosts, a marked line from a Linux host and an event from a Windows host crossed through an aggregator, rsyslog and wd2l. Each reached the SIEM with its own `host`, `source`, `sourcetype` and time, and matched its direct copy exactly.

Not tested: HEC acknowledgment, a SIEM other than Splunk, and a pipeline in front of the SIEM.

## Where the detail lives

- [receiver.md](../deployment/receiver.md#5-siem): the SIEM's needs and the example Splunk files.
- [operations.md](../operations/operations.md#measuring-delays): delay searches. [Runbook: SIEM unreachable or spool growing](../runbooks/siem-unreachable-or-spool-growing.md) and [Runbook: rotate the SIEM token and trust keys](../runbooks/rotate-the-siem-token-and-trust-keys.md).
- [ADR-0001](../decisions/0001-enclave-2-message-queue.md) and [ADR-0003](../decisions/0003-receiver-to-siem-delivery.md).
- Code: `wd2l/outputs.py` (`HecOutput`, `Spool`), `wd2l/wire.py`, `wd2l/receiver.py`.
- Tests: `tests/test_hec.py`, `tests/test_siem_fields.py`.
- Neighbouring pages: [07. Audit and health](07-audit-and-health.md), [09. Time](09-time.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md).
