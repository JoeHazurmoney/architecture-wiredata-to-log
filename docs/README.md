# Documentation

This is the front page for all of wd2l's documentation. Start here, pick the reading path that fits your job, and follow the links.

## The project in five lines

- Some sites must move security logs between two enclaves over a link that can carry data one way only.
- wd2l numbers every log event and sends it as UDP down a single fiber strand, so nothing can ever come back.
- The receiver rebuilds each event, checks it, and sends it to the SIEM with its original host, source and time.
- Every event is delivered or reported lost by its exact number, and a copy kept on each side lets a person recover what was lost.
- It ships as signed RPMs and a container image, proven in a namespace lab and on test hosts. The physical tap, switch, fiber and retention server are not yet verified.

## The whole path

```mermaid
flowchart LR
  A["Log aggregator<br/>Enclave 1"] -->|"JSON lines"| S["wd2l-sender<br/>numbers, splits, checks"]
  A --> RS[("Retention server<br/>1-year copy")]
  S -->|"UDP, no reply"| T{{"Network tap"}}
  T ==>|"one fiber strand<br/>transmit only"| C["Capture NIC<br/>Enclave 2"]
  C --> P[("pcap archive<br/>7 days")]
  C --> R["wd2l-receiver<br/>checks, rebuilds,<br/>reports gaps"]
  R -->|"HTTPS event collector"| SIEM["SIEM"]
```

*The one-way guarantee is physical: only the tap's transmit strand reaches Enclave 2. [02. Architecture](design/02-architecture.md) has the full picture, with every part and both copies.*

Which enclave may be the more sensitive one is set by the direction rule in the repository [README](../README.md).

## Reading paths

### A new teammate

1. [README](../README.md): the problem, the approach and the status.
2. [01. Scope and assumptions](design/01-scope-and-assumptions.md): what wd2l is for, and the terms used everywhere.
3. [02. Architecture](design/02-architecture.md): one event's trip from a log server to the SIEM.
4. [06. Loss detection and reconciliation](design/06-loss-detection-and-reconciliation.md): the promise that makes wd2l worth having.
5. [The show-and-tell deck](presentation/README.md): the same story as slides.
6. [Runbooks](runbooks/README.md): the jobs people do with it.

### A level 1 admin

1. [Runbooks](runbooks/README.md): pick the job you need.
2. [Daily health check](runbooks/daily-health-check.md): what good looks like each morning.
3. [State-of-health dashboard](operations/state-of-health.md): what each panel means.
4. [Stop, start and restart](runbooks/stop-start-and-restart.md): the order that loses nothing.
5. [Recover from an unplanned outage](runbooks/recover-from-an-unplanned-outage.md): after a crash, a reboot or a cut link.
6. [SIEM unreachable or spool growing](runbooks/siem-unreachable-or-spool-growing.md): when events can't reach the SIEM.
7. [Operations](operations/operations.md): every health record, gap reason and alert.

### A level 2 engineer

1. [Design](design/README.md): the whole design, page by page.
2. [05. The receiver](design/05-receiver.md) and [04. The sender](design/04-sender.md): how each program really works.
3. [06. Loss detection and reconciliation](design/06-loss-detection-and-reconciliation.md): gaps, linked runs and the set hash.
4. [12. Failure modes and recovery](design/12-failure-modes-and-recovery.md): each failure and its runbook.
5. [Audit and health](design/audit-and-health.md): every audit event, health field and fault rule.
6. [Interface description](design/interface-description.md): every byte on the wire.
7. [Replay a time window](runbooks/replay-a-time-window.md): recovering lost events from either copy.

### Someone installing it

1. [10. Deployment and packaging](design/10-deployment-and-packaging.md): the install choices and why.
2. [Bringing a release into an enclave](supply-chain/releasing.md#bringing-a-release-into-an-enclave): verify the files offline first.
3. [Network](deployment/network.md): the black-hole port, the tap and the fiber.
4. [Log server](deployment/log-server.md): the egress NIC, the firewall, the sender and the aggregator.
5. [Log retention server](deployment/retention-server.md): the 1-year copy in Enclave 1.
6. [Receiver](deployment/receiver.md): the capture NIC, the archive, the receiver and the SIEM.
7. [Containers](deployment/containers.md): the same, as containers under Quadlet.
8. [Planned downtime](operations/planned-downtime.md): how to start everything in the right order.

### A reviewer of the design

1. [Design](design/README.md): what the set is and how it relates to the other docs.
2. [01. Scope and assumptions](design/01-scope-and-assumptions.md): goals, non-goals and assumptions.
3. [02. Architecture](design/02-architecture.md) and [03. Wire format](design/03-wire-format.md): the path and the packet.
4. [06. Loss detection and reconciliation](design/06-loss-detection-and-reconciliation.md): the core promise and its limits.
5. [13. Decisions](design/13-decisions.md): every choice, its reason and its cost.
6. [Decision records](decisions/): the full reasoning behind the larger choices.
7. [14. Encrypting the payload](design/14-encrypting-the-payload.md): a design note for a possible next step. Not built.

### A security or compliance reviewer

1. [Accreditation notes](design/accreditation-notes.md): the one-way argument, what each side trusts, residual risks and open items.
2. [11. Security and hardening](design/11-security-and-hardening.md): the threat model and what enforces each control.
3. [Audit and health](design/audit-and-health.md): the audit records, their protection, and an example control mapping.
4. [Interface description](design/interface-description.md#12-security-characteristics): what crosses, and its security characteristics.
5. [Supply-chain security](supply-chain/supply-chain-security.md): how a release meets SLSA Build Level 3, and the gaps.
6. [Supply-chain controls](supply-chain/supply-chain-controls.md): the same controls mapped to one widely used control catalog.

### A release manager

1. [Releasing](supply-chain/releasing.md): how a release is built, cut, checked and brought into an enclave.
2. [Release notes](releases/): one page per release. The latest is [1.4.1](releases/1.4.1.md).
3. [Supply-chain security](supply-chain/supply-chain-security.md): what each release proves, and how to check it.
4. [Upgrade the sender and receiver](runbooks/upgrade-the-sender-and-receiver.md) and [Roll back an upgrade](runbooks/roll-back-an-upgrade.md): what sites do with a release.
5. [Decision records](decisions/): ADR-0004 to ADR-0011 cover the image, Quadlet, signing, provenance, the manifest, SBOMs and scanners.

### Someone running the lab

1. [Running the lab](lab/running-the-lab.md): the whole path in network namespaces on one Linux machine, step by step.
2. [Try it](../README.md#try-it): the short version of the commands.
3. [Several live log files at once](design/multiple-files.md): how real files are rebuilt byte for byte.
4. [02. Architecture](design/02-architecture.md): what the lab stands in for.
5. The "What the lab proved" section at the end of each [design page](design/README.md).

## The sections

| Section | What it holds |
|---|---|
| [Design](design/README.md) | Fourteen pages that tell the whole design once, in reading order, with the reason and cost of each choice. The full-detail design pages sit beside them. |
| [Runbooks](runbooks/README.md) | The steps for each job, written for the level 1 admin team. |
| [Deployment](deployment/) | How to build each host: [network](deployment/network.md), [log server](deployment/log-server.md), [retention server](deployment/retention-server.md), [receiver](deployment/receiver.md) and [containers](deployment/containers.md). |
| [Operations](operations/) | Running wd2l day to day: alerts, planned downtime and the health dashboard. |
| [Supply chain](supply-chain/) | How a release is built, signed and checked, and how that maps to controls. |
| [Lab](lab/) | Trying wd2l yourself on one Linux machine. |
| [Decisions](decisions/) | The architecture decision records, ADR-0001 to ADR-0011, with the options weighed for each. |
| [Releases](releases/) | The notes for each release. How releases are built and checked is in [releasing.md](supply-chain/releasing.md). |

## The single pages

These pages hold the full detail. They are sorted into the folders above. The design set explains and links to them. When a design page and these disagree, the code and the interface description win.

| Page | What it holds |
|---|---|
| [architecture.md](design/architecture.md) | The pieces, the design rules and why, the data path, and what happens when something breaks. |
| [interface-description.md](design/interface-description.md) | What crosses the link, packet by packet, for the interface control document, with two annotated captures. |
| [audit-and-health.md](design/audit-and-health.md) | The audit records, the health signals by segment, reconciliation, time, the fault rules and storage. |
| [operations.md](operations/operations.md) | Health records, gap reasons, every alert and what to do, replay and re-send, and measuring delays. |
| [planned-downtime.md](operations/planned-downtime.md) | Stopping and starting wd2l cleanly, so nothing is lost. |
| [state-of-health.md](operations/state-of-health.md) | The state-of-health dashboard: its panels, and how to read it. |
| [multiple-files.md](design/multiple-files.md) | Tracking several live log files in one stream, and rebuilding them. |
| [accreditation-notes.md](design/accreditation-notes.md) | Material for a security review: the one-way argument, trust, residual risks and open items. |
| [supply-chain-security.md](supply-chain/supply-chain-security.md) | SLSA Build Level 3, requirement by requirement, and the gaps. |
| [supply-chain-controls.md](supply-chain/supply-chain-controls.md) | The supply-chain controls, mapped to one widely used control catalog. |
| [releasing.md](supply-chain/releasing.md) | How a release is built, cut and verified offline, and the keys. |
| [running-the-lab.md](lab/running-the-lab.md) | Running the proof of concept yourself, with what each run proves. |
| [presentation/](presentation/README.md) | The show-and-tell slide deck, and how to rebuild it. |
