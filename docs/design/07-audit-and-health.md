---
type: Design
title: Audit records and health
description: How wd2l records what it does, how Enclave 1's records reach Enclave 2, and how the audit trail is protected.
tags: [wd2l, design, audit, health, hash-chain]
status: stable
---

# 07. Audit records and health

This page explains how wd2l keeps evidence of what it did and shows where a fault is. It is for designers, reviewers, assessors and the level 2 engineering team. Pages 04 to 06 describe the sender, the receiver and loss detection, which produce the records. Page 08 covers how the records reach the SIEM. Page 09 covers time. The full field lists and the audit event catalog stay in [audit-and-health.md](audit-and-health.md). This page gives the reasons behind them.

## The problem

A one-way link has two awkward facts. Enclave 1 has no SIEM, so nobody can watch the sender live. And Enclave 2 cannot ask Enclave 1 anything. The design has to answer three questions anyway:

- What did each side do, and who did it? (audit)
- Where is the fault right now? (health)
- Can an assessor trust that these records were not changed? (protection)

Three kinds of record answer them. Each has a different reader and a different life, so they are kept apart.

## The three kinds of records

| Kind | Reader | Purpose | Where it lives | Kept |
|---|---|---|---|---|
| Operational log | The admin on the host | Troubleshooting | `journald`, one JSON object per line (`--log-format json`) | Per journald settings |
| Health (`wd2l:health`, `wd2l:sender:health`) | Operators, on-call, alerts | Dashboard and fault location | `journald` and, for Enclave 1, in-band to the SIEM index `wd2l` | Per SIEM index |
| Audit (`wd2l:audit`, `wd2l:sender:audit`) | Auditors, the security owner | Evidence, review, reconciliation | Append-only files on each host, and the SIEM index `wd2l_audit` | 1 year |

None of them ever holds log content (`_raw`). They hold metadata, counts and hashes. That rule means an audit record can be read by an auditor who is not cleared to read the logs themselves.

Health is split from audit on purpose. Alerts and the dashboard read only health, so their owners do not need the restricted auditor role. Health records are also allowed to be noisy and short-lived. Audit records are fewer, chained, and kept for a year.

## The common record format

Every audit record, on both sides, has the same shape. One format means one verifier and one report tool for both enclaves.

| Field | What it says | Why it is there |
|---|---|---|
| `ts` | UTC time, microseconds | One time base for both sides |
| `host`, `enclave`, `component` | Who wrote it: `sender`, `receiver` or `replay` | A reader can tell the sides apart without context |
| `segment` | `e1-input` to `e2-siem` | Ties the record to the fault view |
| `version`, `build` | The release and the commit it was built from | Proves which code ran |
| `event`, `outcome` | The catalog name, and `success`, `failure` or `info` | A fixed vocabulary that searches can rely on |
| `actor` | The unit, or the login user and how they got privilege | Answers "who caused it" |
| `stream`, `seq_first`, `seq_last` | The data the record is about | Joins audit to events by number |
| `time_quality` | Stratum, offset and sync state of the writer's clock | Shows how far the `ts` can be trusted |
| `n`, `prev_hash`, `hash` | The chain | Detects edits, removals and reordering |

Two choices in the format are worth explaining.

- **The record hash is over canonical JSON.** Keys are sorted, there are no spaces, the text is UTF-8, and NaN and Infinity are refused. A SIEM can store the exact text, and an export can still be checked against the chain. The first `prev_hash` is 64 zeros.
- **A write never fails because of a value.** Values JSON cannot hold (bytes, sets, paths) are turned into text or null before the record is chained. Audit trouble must never stop the transfer.

A record the file could not hold is still forwarded, with `n`, `prev_hash` and `hash` set to null. Verification counts these "unchained" records apart, so a gap in the file is visible.

## The audit event catalog, in summary

The catalog lists what is worth recording. It falls into six groups. Section 4 of [audit-and-health.md](audit-and-health.md#4-audit-event-catalog) has every event and its fields.

| Group | Events | Why these |
|---|---|---|
| Life of the process | `start`, `stop`, `config`, `config_changed`, `state_loaded`, `state_reset` | Together they record every planned-downtime window and every change of setting |
| Input at the edge | `auth_failure`, `input_rejected`, `truncated`, `opaque_content`, `send_failure` | What the sender refused, cut or flagged, by host and source, never by content |
| Boundary evidence | `boundary_anomaly`, `output_failure` | Counter growth, written once a minute |
| Completeness | `gap`, `gap_filled`, `stream_start`, `stream_end`, `stream_lost`, `stream_missing`, `sender_boot_reset`, `stream_evicted`, `gaps_forgotten`, `reconcile`, `loss_accepted` | The evidence for "every event delivered or reported" |
| People | `replay_run`, `debug_toggled`, `loss_accepted` | Who did something by hand |
| The trail itself | `audit_failure`, `audit_verify`, `time_quality` | The system watching its own evidence |

**Summaries.** Seven events (`auth_failure`, `input_rejected`, `truncated`, `opaque_content`, `send_failure`, `gap_filled`, `gap`) are written as one record per key and minute, with a `count`. Without this, a client retrying a bad token every second writes 86,400 records a day. Chronic loss of ten gaps a second would be as bad. Past 100 keys in a minute, the rest share one `overflow` record. The cost is that the audit record is a summary. The health index still gets one `gap` record per gap, with its range.

## How Enclave 1's records reach Enclave 2

Enclave 1 has no SIEM, so the sender sends its own records over the same one-way link. The records ride in a second stream next to the data.

```mermaid
flowchart LR
  subgraph E1["Enclave 1: log server"]
    SA["wd2l-sender"]
    AF[("audit files<br/>official copy")]
    SA -->|"write + fsync"| AF
    AF -->|"aggregator copies<br/>each line unchanged"| RS[("log retention server")]
  end
  SA ==>|"data stream"| RX
  SA ==>|"records stream<br/>flags bit 0 set"| RX
  subgraph E2["Enclave 2: receiver host"]
    RX["wd2l-receiver"]
    RAF[("audit files<br/>Enclave 2 official copy")]
    RX -->|"own records"| RAF
  end
  RX -->|"audit token"| IA[("SIEM index wd2l_audit")]
  RX -->|"data token"| IH[("SIEM index wd2l")]
  RX -->|"data token"| IE[("SIEM index enclave1")]
```

The records stream is a normal stream of DATA frames with bit 0 of `flags` set. It has its own stream id, its own sequence numbers and its own heartbeat. The reasons for this shape:

- **The data stream's `seq` keeps one meaning.** It counts only the aggregator's events, so reconciliation of the data stream is not disturbed by records.
- **Loss is found the same way.** A lost record is a gap marked `records: true`. The local files and the retention copy hold what the link missed.
- **The receiver routes by the flag, never by sourcetype.** It then picks the index: `wd2l:sender:audit` to `wd2l_audit`, `wd2l:sender:health` to `wd2l`.
- **Enclave 1 cannot speak for Enclave 2.** The receiver passes on only a record that names the Enclave 1 sender (`enclave` 1, `component` `sender`), and it re-serializes it canonically. Anything else is dropped and counted in `records_bad`. That counter feeds the alert "WD2L - Unexpected traffic or damage on the tap".
- **A data event cannot reach the audit index.** An event that claims `sourcetype=wd2l:sender:audit` stays with the logs. One that names `wd2l_audit` goes to the default index and is counted (`hec_audit_index_refused`). The data token's index list leaves `wd2l_audit` out as well.

The cost is that the records stream is not reconciled and is not linked across sender runs. Its completeness rests on gap detection and the local files.

The data stream's heartbeat also carries a snapshot of Enclave 1 every second. It holds the input state (`events_in`, `clients`, `input_backlog_bytes`), the sender's own load (`stall_s`, `cpu_pct`, `rss_mb`), the egress NIC counters, the time keys and the audit state. The body stays about 600 to 800 bytes, so it fits one packet. If a snapshot would be too big, its keys are left out and `heartbeat_trimmed` counts it. `events_hash` is never left out, because reconciliation needs it.

## Health signals by segment

The receiver sees nearly every signal: its own NIC, its capture, its SIEM output and, through the heartbeat, Enclave 1. So the receiver decides where a fault is. It reads its own probes every 5 seconds and puts them in every summary.

| Segment | Seen from | Main signals |
|---|---|---|
| `e1-input` | Heartbeat | `events_in`, `clients`, `input_backlog_bytes`, `bad_input` |
| `e1-sender` | Heartbeat | `send_errors`, `sender_drops`, `boot`, `stall_s`, `cpu_pct`, `rss_mb`, egress NIC keys |
| `boundary` | Capture NIC | `nic_carrier`, `nic_carrier_changes`, `nic_rx_crc_errors`, `nic_rx_frame_errors`, `other_packets` |
| `e2-capture` | Receiver host | `nic_rx_packets`, `kernel_drops`, `archive_file`, `archive_age_s`, `archive_bytes` |
| `e2-receiver` | Receiver | `gap` records by reason, `reasm_expired`, `packet_age_s`, `frame_age_s` |
| `e2-siem` | Receiver | `hec_spool_files`, `hec_spool_bytes`, `hec_queue`, `hec_posts_failed`, `hec_rejected_events`, `output_dropped` |

The decision rules that turn these signals into a verdict are in [audit-and-health.md](audit-and-health.md#10-where-is-the-fault-the-rules). The dashboard that draws them is in [state-of-health.md](../operations/state-of-health.md). Page 12 uses the rules to describe each failure.

One honest limit comes from the one-way link. While nothing reaches Enclave 2, it cannot tell "sender down" from "fiber cut". Rule 3 names that pair. After the link returns, an unchanged `boot` in the heartbeat shows that the sender stayed up.

## The hash chain and how the audit trail is protected

An auditor needs to know that nobody changed the trail after the fact. The design uses layers, so that no single failure removes the evidence.

| Layer | What it does | What it stops |
|---|---|---|
| Hash chain | `hash` covers the record and `prev_hash`; `n` counts records | An edited, removed or reordered record breaks the chain |
| Latest `n` and hash in every health summary | The SIEM also holds the chain head | Records cut from the end of a file show up |
| One `write` and one `fsync` per record | Nothing is buffered | A crash loses at most the record in flight |
| Append-only files, mode 0640, group `wd2l-audit` | `chattr +a` set hourly by `wd2l-audit-seal.timer`, run as root | The `wd2l` user cannot rewrite history. The wd2l units have no `CAP_LINUX_IMMUTABLE` |
| A `.lock` file (`flock`) | One writer per directory | An archive replay cannot write beside the live receiver |
| Daily self-check | Each process runs `python3 -m wd2l.audit verify DIR --upto N --upto-hash H` in a child | Quiet damage. The result is an `audit_verify` record |
| Copies off the host | The aggregator copies Enclave 1's files to the retention server. The SIEM holds both trails | Loss of the host |
| Host auditd rules | Watch wd2l's code, settings and units, and state changes from a login session | Changes by a person that wd2l cannot see itself |
| Restricted SIEM index | `wd2l_audit` on its own token, readable by an auditor role only | Casual reading and writing |

Files are named `audit-<UTC start>.jsonl` in `/var/log/wd2l`. A new file starts past 64 MiB, after a short write, and when space returns. Nothing is renamed or truncated, so no rotation tool is involved. That matters: a rotation tool is another thing that can lose records. The seal timer also deletes files last written more than 366 days ago, which gives the one-year retention.

**Failure response.** If the audit file cannot be written, the process keeps transferring. Stopping would lose data that cannot be sent again. The record is still forwarded, unchained. Health shows `audit_ok=false`. When writing works again, an `audit_failure` record with `reason=recovered` says how many records were `missed`. Below `--audit-min-free-mb` (256 MB), every write counts as failed, so audit files never take the room that the state file, the spool and the archive need. The security owner confirms this choice (open item 2 in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners)).

**What the chain does not do.** It is not a keyed hash. Someone with root on the host could rebuild a whole chain. The copies off the host, the chain head in the SIEM and the auditd rules are what make that visible. A keyed hash (HMAC) per record and a separate backup copy are not built. The design leaves room for them.

## Reconciliation, as the strongest record

The `reconcile` event deserves a note because it is the audit record that proves completeness. Each side keeps a set hash per data stream: the sum, modulo 2^256, of SHA-256 over each event's number and digest. The sender sends its running value in every heartbeat. The receiver compares at the highest cut where every event is delivered or declared a gap. Equal values prove that the receiver delivered exactly what the sender numbered, unchanged. Page 06 covers loss detection and reconciliation in full. The sum does not depend on order, so a late or replayed event adds its term. It detects accidental loss, duplication, change and misnumbering. It does not defend against someone who controls the sender.

## Storage

Audit and health records do not grow with the event rate. They are written per minute, per hour, per day or on a change. Measured in the lab and scaled to a day at up to 1,000 events a second:

| What | Size |
|---|---|
| Audit files per side, a quiet day | About 16 KB (24 hourly `reconcile` records and one `audit_verify`) |
| Audit files per side, a busy day | About 2.8 MB, which is about 1 GB a year |
| Audit files, heavy loss | At most about 1 MB a day more |
| Health in the SIEM | About 5.4 MB a day, plus one `gap` record per gap, about 2 GB a year |

Audit files stay under 2 GB a year per side even with heavy loss, which is why they can sit on a small filesystem of their own. Giving `/var/log/wd2l` its own filesystem is advised: audit files then cannot fill the disk that holds the capture archive, the spool and the state file. The receiver's audit spool, `<spool-dir>/audit`, fills only while the SIEM is unreachable. It is capped at 10 GiB, like the data spool.

## Limits and open points

- The audit trail is tamper-evident, not tamper-proof. See "What the chain does not do" above.
- Time stamps are only as good as the clocks. Page 09 covers this.
- A permanent gap (events lost before the capture NIC) can only be re-sent from Enclave 1 under new numbers. The old stream then never balances. An operator can [accept the loss](06-loss-detection-and-reconciliation.md#accepting-a-permanent-gap). A changed event past that gap still can't be shown.
- Several settings are decisions for the security and system owners. They are the list of audited events, the failure response, the time thresholds and the auditor role. They also include the 1-year home for Enclave 1's files and the retention period. The accreditation notes list them with the default each takes until decided.
- Some frameworks ask for more than is built, such as a keyed hash or a separate backup copy. Section 11 of [audit-and-health.md](audit-and-health.md) maps the built controls to two example frameworks.

## What the lab proved

The lab (`lab/run-lab.sh`, run in CI) builds the whole one-way path in network namespaces. The audit sizes in the storage table were measured there (`sudo lab/run-lab.sh --events 25000 --eps 5000`). The fault runs check that the receiver names the right segment for each injected fault (page 12 lists them). The unit tests in `tests/` cover the rules, the time check and the SIEM output.

The lab did not test the restricted SIEM role or the retention-server copy against real SIEM and aggregator products. The deployment guides carry checks for those.

## Where the detail lives

- [audit-and-health.md](audit-and-health.md): the full design, field lists, catalog, rules and sizes.
- [state-of-health.md](../operations/state-of-health.md): the dashboard and how to read it.
- [operations.md](../operations/operations.md): health record tables, alerts and the audit trail alert.
- [accreditation-notes.md](accreditation-notes.md): the open items.
- [Daily health check](../runbooks/daily-health-check.md): what the level 1 admin team looks at each day.
- Code: `wd2l/audit.py`, `wd2l/audit_report.py`, `wd2l/reconcile.py`, `wd2l/hostinfo.py`, `deploy/common/wd2l-audit-seal.sh`, `deploy/common/wd2l-audit-seal.service`, `deploy/common/wd2l-audit-seal.timer`.
- Neighbouring pages: [08. SIEM delivery](08-siem-delivery.md), [09. Time](09-time.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md).
