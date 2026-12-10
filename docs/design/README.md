# Design

These fourteen pages describe how wd2l is designed and why. They are for designers, reviewers, the level 2 engineering team and anyone planning a deployment. Read them in order the first time. After that, each page stands on its own.

## What this set is

wd2l's design used to be spread across several long pages, each written for one job: the interface control document, the audit design, the deployment guides, the decision records. This set tells the whole story once, in one place, in reading order. Each page explains a part of the system, the reasons for each choice, and what each choice costs.

## How it relates to the other docs

The design pages explain. The existing pages hold the full detail, and the design pages link out to them rather than copy them.

| For | Read |
|---|---|
| Every byte that crosses the link | [interface-description.md](interface-description.md) |
| Every audit event, health field and fault rule | [audit-and-health.md](audit-and-health.md) |
| Every option, path and install step | The [deployment guides](../deployment/log-server.md) |
| What to do when an alert fires | [operations.md](../operations/operations.md) and the [runbooks](../runbooks/README.md) |
| The reasoning behind a larger choice | The [decision records](../decisions/) |

**When they disagree, the code and the interface description win.** The code in `wd2l/` is the source of truth, and the [interface description](interface-description.md) is checked against real captured frames by the tests. A design page that says otherwise is wrong, and should be fixed.

## The pages

| Page | What it covers |
|---|---|
| [01. Scope and assumptions](01-scope-and-assumptions.md) | The problem, the goals and non-goals, what is assumed about the enclaves, the link, the aggregator and the SIEM, and the terms used in the set. |
| [02. Architecture](02-architecture.md) | The whole path end to end, each component and its job, the trust boundary, one event's trip, and the two copies kept for recovery. |
| [03. Wire format](03-wire-format.md) | The packet field by field, with its types, pieces, checks, size limits and versioning, and why each part exists. |
| [04. The sender](04-sender.md) | How `wd2l-sender` takes input, numbers and stamps events, keeps state across restarts, stops cleanly, and guards its egress NIC. |
| [05. The receiver](05-receiver.md) | How `wd2l-receiver` captures, checks and rebuilds events, keeps state, replays the archive and delivers to the SIEM. |
| [06. Loss detection and reconciliation](06-loss-detection-and-reconciliation.md) | The core promise: every event is delivered or reported lost by number. Gaps, heartbeats, linked runs, reconciliation, and what can never be detected. |
| [07. Audit records and health](07-audit-and-health.md) | What wd2l records, how Enclave 1's records reach Enclave 2, how the audit trail is protected, and how faults are located. |
| [08. SIEM delivery](08-siem-delivery.md) | How rebuilt events reach the SIEM with their identity intact, and what happens when the SIEM is slow, down or refuses events. |
| [09. Time](09-time.md) | Why time matters on a one-way link, how delay is measured by segment, and how both clocks are checked. |
| [10. Deployment and packaging](10-deployment-and-packaging.md) | How wd2l is installed, as native RPM units or as a container under Quadlet, and how a release is verified offline. |
| [11. Security and hardening](11-security-and-hardening.md) | The threat model, what enforces one way at each layer, least privilege, opaque content, and the supply chain in summary. |
| [12. Failure modes and recovery](12-failure-modes-and-recovery.md) | Each way wd2l can fail, what the operator sees, whether data is lost, and how to recover. |
| [13. Decisions](13-decisions.md) | The decisions behind the design in one place, with the reason and the cost of each. |
| [14. Encrypting the payload](14-encrypting-the-payload.md) | A design note: how the link could carry encrypted data, with certificates moved by hand. Not built. |

## The full-detail pages in this folder

Five pages sit beside the numbered set. They hold the full detail and are not part of its reading order.

| Page | What it holds |
|---|---|
| [architecture.md](architecture.md) | The pieces, the design rules, the data path and what happens when something breaks. |
| [interface-description.md](interface-description.md) | What crosses the link, packet by packet. |
| [audit-and-health.md](audit-and-health.md) | The audit records, health signals, reconciliation and fault rules. |
| [multiple-files.md](multiple-files.md) | Tracking several live log files in one stream, and rebuilding them. |
| [accreditation-notes.md](accreditation-notes.md) | Material for a security review. |

## How each numbered page is laid out

Each numbered page opens with what it covers and who it is for. The body explains the design, with tables for fields, states and failures, and diagrams where a picture helps. Every numbered page then ends with the same three sections:

- **Limits and open points:** what the design doesn't do, known weak spots, and open items.
- **What the lab proved:** what was built and tested, and how. It also says plainly what wasn't tested.
- **Where the detail lives:** links to the existing docs, decision records and code.

The direction rule, which says which enclave may be the more sensitive one, is stated only in the repository [README](../../README.md). The pages link to it rather than restate it.
