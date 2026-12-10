---
type: Design
title: Decisions
description: The decisions behind the wd2l design in one place, with the reason and the cost of each, including the choices that have no decision record.
tags: [wd2l, design, decisions, adr]
status: stable
---

# 13. Decisions

This page collects the decisions behind the design. It is for reviewers, new engineers and anyone who asks "why is it built this way?". Pages 01 to 12 explain each part. This page gives the choice, the main reason and the cost, in one table, so that the trade-offs can be read side by side.

There are two groups. Eleven choices have a decision record in `docs/decisions/`. Other choices are visible in the docs and the code but have no record. For those, this page states the reason, so that it is written down once.

## How decisions are recorded

Each decision record (an ADR) states the question, the options, the choice and the consequences. It carries a status and a date. A record is not rewritten when things change. A dated "Update" or "Amendment" is added, and a "Revisit when" list names what would reopen the choice. When a design page and a record disagree, the record's latest update wins, and the page should be corrected.

## The eleven decision records

| # | The question | The choice | The main reason | The cost |
|---|---|---|---|---|
| [0001](../decisions/0001-enclave-2-message-queue.md) | Should Enclave 2 put a message queue between the receiver and the SIEM? | No. The pcap archive stays the replayable log | Nothing new to harden, patch or accredit. The receiver stays standard-library only. Gap tracking runs all the way to the SIEM | A SIEM outage longer than the spool (about 2 to 3 hours at peak) turns events into `output_dropped` gaps. Someone must replay within 7 days. Only one consumer |
| [0002](../decisions/0002-opaque-content.md) | What if encrypted data appears in the logs? | Flag it with `wd2l_opaque` and let it cross unchanged | Visibility with no loss. The security operations team needs the blobs. A wrong flag costs a glance | Detects but does not prevent. Benign sources fire the alert until reviewed. Data hidden in normal text is not found |
| [0003](../decisions/0003-receiver-to-siem-delivery.md) | How do rebuilt events reach the SIEM, and do they need log rotation? | Straight to the SIEM's HTTP event collector. No event files, no forwarder | The fewest hops keep "delivered" meaning "in the SIEM". Rotation of event files can lose events with no gap record | The SIEM must accept the HEC format, or have a pipeline in front. The spool is the only outage buffer |
| [0004](../decisions/0004-container-base-image.md) | Which base image for the container? | The FIPS variant of Red Hat Hardened Images, pinned by digest, with pip removed | The smallest runtime to patch and scan. FIPS cryptography with no extra work. Provenance and sources come with it | No `chronyc` or `tcpdump` in the image. No CA bundle. Tags float. Packages are Fedora-derived, not RHEL errata |
| [0005](../decisions/0005-quadlet.md) | How should containers run on the hosts? | Quadlet `.container` units under systemd | Native to systemd. No root daemon. The hardening is declared in one short file. The same unit names as the native install | Podman 4.4 or later. Signals show as pid 0 inside the container. Audit records need the host's `/etc/passwd`. SELinux labels need care |
| [0006](../decisions/0006-release-artifacts-and-signing.md) | What does a release contain, and how is it signed? | One wheel feeds the RPMs and the image. A cosign key signs the image and `SHA256SUMS`. No transparency log. A person publishes the draft | It must verify in an enclave with no internet: one key, one command per artifact, the same online and offline | The key is ours to protect. The RPMs are not GPG-signed. No public log entry to check |
| [0007](../decisions/0007-slsa-build-l3.md) | Should releases also carry SLSA Build L3 provenance? | Yes, from a reusable workflow, alongside the key | A consumer can check who built a file, from which tag, on which runner, without trusting our key | Sigstore's public instance is in the trust chain for that path. An offline check needs a trusted root carried with the release |
| [0008](../decisions/0008-release-manifest.md) | What single document ties a release's evidence together? | A release manifest, in JSON validated against a schema, with a markdown and an HTML view | A customer gets one list of what was delivered and why, usable years later without the forge | Every change needs an issue and a conventional title. A forge outage fails the job that reads its API |
| [0009](../decisions/0009-sbom-content.md) | What must the SBOMs say, and who can read them? | Syft output completed by `sbom_enrich.py`. Any gap fails the run. A page a person can read offline | Syft alone leaves no suppliers, unlinked wd2l files and a random namespace | A new base or package kind needs a supplier rule before the run passes. A Syft update that changes its shape fails the build |
| [0010](../decisions/0010-sbom-generator.md) | Which tool makes the image SBOMs? | Syft, run by digest | It reads an OCI archive offline, reads the RPM database on the Hardened base, lists every file with its SHA-256, and writes both formats | Syft's gaps are wd2l's to fill, and its tests must follow Syft's output |
| [0011](../decisions/0011-vulnerability-scanners.md) | How many vulnerability scanners, and what does each cover? | Two, Grype and upstream Trivy, with coverage judged by each scanner's data. A scan that no scanner covers needs a security review | A scanner that does not know the base's OS finds nothing and looks clean. Coverage must be shown | Each new OS needs evidence before it counts as covered. Known warnings are reviewed again every 90 days |

The first three decisions shape the running system. Decisions 0004 and 0005 shape how it is installed. Decisions 0006 to 0011 shape what a release proves. Pages 08, 10 and 11 draw on them in that order.

## Choices without a decision record

These choices are visible in the docs or the code. Each has a reason that should not be lost.

| Choice | The reason | The cost | Where it shows |
|---|---|---|---|
| **UDP on the tapped cable, with no return path** | A port that drops everything never completes a TCP handshake, so TCP would never put a byte on the wire. A one-way cable has no way to carry an acknowledgment anyway | There is no retransmission, so loss must be detected and reported, then repaired by a replay or a re-send | `docs/design/architecture.md` design rule 1; `wd2l/sender.py` |
| **Capture, then parse** | The receiver reads raw frames, from a live capture or from a pcap archive, and parses them itself. A replay then goes through the same code as live traffic. The archive is also raw evidence, and tcpdump keeps capturing while the receiver is down | A raw socket needs `CAP_NET_RAW`. The archive needs disk, about 600 GB a week at full rate | `wd2l/packets.py`; `wd2l/receiver.py`; `deploy/receiver/wd2l-capture.service` |
| **Sequence numbers per stream** | UDP loses packets silently. A number per event lets the receiver prove it saw everything or name what is missing. A stream id, random for each sender start, plus a `boot` count and the previous stream id, chain the runs, so a whole missed run also shows | A stream's numbers mean nothing across restarts. A re-sent event comes back under a new number, so an old stream with a permanent gap never balances | `wd2l/wire.py`; `wd2l/sender.py`; `docs/design/interface-description.md` |
| **A heartbeat every second** | The receiver can tell "quiet" from "broken". The heartbeat carries the last sequence number, the set hash, a snapshot of Enclave 1 and the sender's clock | About 8 kbit/s of extra traffic. A heartbeat that is too big drops optional keys (`heartbeat_trimmed`) | `wd2l/sender.py`; page 07 |
| **No IP fragmentation** | The sender splits big events into frames that fit the datagram size, and the receiver rebuilds them against a whole-event SHA-256. Fragments are awkward to filter on a tap | Loss hits big events hardest. One lost piece loses the whole event | `wd2l/wire.py` (`encode_event`) |
| **In-band audit and health** | Enclave 1 has no SIEM and no way to talk back. So the sender sends its own audit and health records over the same link, as a second stream marked by a flag | The records stream is not reconciled and not linked across runs. Its integrity rests on gap detection and the local files | `wd2l/wire.py` (`FLAG_RECORDS`); `wd2l/receiver.py`; page 07 |
| **The receiver decides where a fault is** | It sees nearly every signal: its own NIC, capture and output, plus Enclave 1 through the heartbeat. Rules in code work with any SIEM | While nothing arrives, "sender down" and "fiber cut" look the same. The receiver cannot report its own absence | `wd2l/fault.py` |
| **A set hash for reconciliation** | A sum of hashes does not depend on order, so late, replayed and duplicate events fit. It proves the receiver delivered what the sender numbered | It does not defend against someone who controls the sender. It cannot show a changed event past a permanent gap | `wd2l/reconcile.py` |
| **"Delivered" means the SIEM said 200, or the event is on disk** | Anything only in memory at a crash is reported as a gap, never assumed delivered | A crash can produce duplicates. Duplicates were chosen over loss | `wd2l/outputs.py` |
| **Audit never stops the transfer** | Stopping would lose data that cannot be sent again. A failed audit write is reported, and the record is still forwarded | The audit file can have a hole, which `audit_failure` and `missed` record. The security owner confirms the choice | `wd2l/audit.py`; page 07 |
| **A copy of every event in Enclave 1** | Loss is detected, not recovered, across a one-way link. A year of copies on the retention server lets a lost window be sent again | An extra server and its own queue. A window with no copy cannot be repaired | `docs/design/architecture.md` design rule 11 |
| **Python standard library only** | No third-party packages to review, patch or accredit. The accreditation notes count it as a security property | Everything (HEC, chrony protocol, parsing) is written in the project | `pyproject.toml` (`dependencies = []`) |
| **Summaries for chatty audit events** | A client retrying a bad token every second would write 86,400 records a day. Summaries are one record per key and minute | The audit record is a count, not each case. The health index keeps one `gap` record per gap | `wd2l/audit.py` (`Summarizer`) |

## Limits and open points

- **Decision records stop at 0011.** The choices in the second table have no ADR. A reviewer who wants one for any of them should open an issue.
- **Several records name later work.** Each has a "Revisit when" list. Examples are the SIEM losing HEC support (0003), a second consumer in Enclave 2 (0001) and a security-owner decision to enforce flow control of encrypted content (0002).
- **Open items for the owners** (the event list, the time thresholds, the auditor role, the retention period, permanent gaps) are in the [accreditation notes](accreditation-notes.md#open-items-for-the-security-and-system-owners). They are decisions that wait for people, and they have no record yet.
- **One design page covers encryption.** [14. Encrypting the payload](14-encrypting-the-payload.md) is a design note, and it is not built.

## What the lab proved

Decisions 0001 and 0003 are exercised by the lab's SIEM faults and the HEC tests (page 08). Decision 0002 is exercised by the planted-blob runs. Decisions 0004 and 0005 are exercised by `lab/run-lab.sh --image` and by the Quadlet checks on AlmaLinux 10 (page 10). Decisions 0006 to 0011 are checked by the release workflow on every tag, and each ADR records the release candidate that proved it. The choices without records are covered by the loss, outage, crash and maintenance runs (page 12).

## Where the detail lives

- [docs/decisions/](../decisions/0001-enclave-2-message-queue.md): all eleven records, from [0001](../decisions/0001-enclave-2-message-queue.md) to [0011](../decisions/0011-vulnerability-scanners.md).
- [architecture.md](architecture.md): the design rules and the reasons behind them.
- [interface-description.md](interface-description.md): the wire format and stream rules.
- [accreditation-notes.md](accreditation-notes.md): trust, risks and open items.
- Neighbouring pages: [11. Security and hardening](11-security-and-hardening.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md), [14. Encrypting the payload](14-encrypting-the-payload.md).
