---
type: Design
title: Security and hardening
description: The threat model in plain words, what enforces the one-way property at each layer, least privilege, opaque content flagging and the supply-chain controls in summary.
tags: [wd2l, design, security, hardening, one-way]
status: stable
---

# 11. Security and hardening

This page explains what wd2l defends against, how, and what it leaves to other controls. It is for the security owner, assessors, designers and the level 2 engineering team. Page 02 gives the architecture, and page 10 shows how the hosts are installed. The write-up for a formal review is in [accreditation-notes.md](accreditation-notes.md), and this page explains the reasoning behind it. The direction rule, which says which enclave may be more sensitive, is stated once, in the [README](../../README.md).

wd2l is a tool for a narrow job. It carries logs one way across a boundary, and it proves that it carried all of them. It does not decide what is allowed to cross, and it does not make a log trustworthy.

## The threat model in plain words

| Who or what | What they might try | What wd2l does about it |
|---|---|---|
| A compromised or curious Enclave 2 host | Send something back into Enclave 1 | There is no path back. The cable has no transmit strand from Enclave 2. Each layer below adds a second reason it would fail |
| Someone with a foot on the Enclave 1 cable or log server | Inject fake log events, or fake records about Enclave 2 | Not stopped on the wire: there is no authentication. Enclave 1's physical and administrative controls cover it. The receiver does refuse any record that claims to speak for Enclave 2 |
| A hostile packet or event arriving at the receiver | Crash it, fill its memory, or confuse its parser | The receiver treats all input as hostile. Sizes, memory and counts are capped, and one fixed shape is accepted |
| Hostile text inside a log line | Attack an analyst's tool, or smuggle data | Handled like any log ingest: the SIEM stores it as data. Long hidden blobs are flagged, not stopped |
| Data hidden in a log on purpose | Move information that should not move | Long encrypted, compressed or random-looking blobs are flagged and alerted. Data hidden in ordinary text is not found |
| Someone editing the audit trail | Hide what they did | Hash chain, append-only files, copies off the host, daily self-check. See page 07 |
| Someone tampering with a release | Put a bad build in an enclave | Signing, provenance, SBOMs and scans, checked offline before install |
| Someone misconfiguring the tap | Forward other Enclave 1 traffic | Enclave 2 accepts only the log flow and counts everything else as `other_packets`, which raises an alert |

**What wd2l does not claim.**

- **Confidentiality on the wire.** The cable and the tap are under Enclave 1's physical and administrative controls. The payload is not encrypted. [14. Encrypting the payload](14-encrypting-the-payload.md) is a design note on this, and it is not built.
- **Authenticity.** The CRC-32 per packet and the SHA-256 per event catch accidents. They use no key, so they do not prove who sent the data. An HMAC per event is the option if reviewers want more. It is a small change to `wd2l/wire.py`, but it needs a managed, one-way way to share the key.
- **Content filtering.** The aggregator in Enclave 1 chooses what crosses. wd2l does not drop events for what they say.

These limits are stated openly because a reviewer will ask. A design that claims less and proves it is easier to approve than one that claims more.

## The one-way property

The property is that nothing can flow from Enclave 2 to Enclave 1. It is enforced by physics first. Everything else is a further layer.

```mermaid
flowchart LR
  subgraph E1["Enclave 1"]
    SND["wd2l-sender<br/>egress NIC firewall<br/>static ARP"]
    TAP["network tap<br/>inline, with a monitor port"]
    SW["switch port<br/>black hole"]
    SND --- TAP
    TAP --- SW
  end
  subgraph E2["Enclave 2"]
    CAP["capture NIC<br/>no IP, no ARP<br/>egress dropped"]
    RCV["wd2l-receiver<br/>raw socket, read only"]
    CAP --> RCV
  end
  TAP == "monitor port TX strand only" ==> CAP
  CAP -. "no transmit path back" .- TAP
```

### What enforces it at each layer

| Layer | What it does | What it stops | Cost |
|---|---|---|---|
| **Cabling and the tap** | Only the tap monitor port's transmit strand is connected to the receiver NIC's receive side. The other strand is not connected | Any transmission from Enclave 2. This is the control that matters | A tap whose monitor port keeps transmitting with no light on its receive side. Some products need a forced link or a one-way setting. 1000BASE optics may need autonegotiation off on both ends |
| **The tap's monitor port** | A monitor port is an output. It is not bridged to the inline ports. Confirm this for your model | A frame sent from Enclave 2, even if a strand were connected | A check for each tap model |
| **The tap's filter** | Passes only the log server to switch direction, IPv4 from `10.255.255.1` to `10.255.255.2`, UDP port 5514. Drops everything else | Stray Enclave 1 traffic reaching Enclave 2 | A tap that cannot filter is still acceptable: the switch port keeps the cable nearly silent, and the receiver counts strays |
| **Switch port** | Own VLAN with no other members and no SVI, pruned from every trunk. `deny ip any any` and `deny any any` on IP and MAC. No CDP, LLDP, BPDU, DTP or UDLD. The port stays up | Unknown-unicast flooding to other ports. The switch adding its own chatter to the logs-only cable | The port must stay up because the log server's NIC will not transmit without link |
| **Egress NIC script and nftables, log server** | An `inet` table drops all input on the NIC and lets only the `wd2l` user send UDP from `10.255.255.1:5514` to `10.255.255.2:5514`. An `arp` table drops ARP both ways. A `netdev` egress table, on kernel 5.16 and later, drops any other frame. Static ARP for the black hole. IPv6 off. The firewall loads before the link comes up, and if it fails to load the NIC stays down | Anything else leaving the log server on that NIC, such as LLDP or IPv6 chatter. A process other than the sender using the NIC | The script is a one-shot unit, and the sender `Requires=` it |
| **Capture NIC script, receiver host** | No IP address, ARP off, IPv6 off, promiscuous, and on kernel 5.16 and later an egress table that drops everything | The host's own stack putting anything on the strand. A mistake in a later change | The NIC is promiscuous, because frames carry the black hole's MAC |
| **The receiver process** | Opens a raw `AF_PACKET` socket and only reads from it | A bug in the receiver turning into a transmission | None |

The accreditation notes say it plainly: the last four rows are extra layers, and the one-way property does not depend on them. The cabling is the same method already accepted for another enclave. A suggested physical check is to disconnect the fiber at the tap end and put a light meter on the strand from the receiver. There should be no light, or better, no strand.

Why not point the log server's fiber straight at Enclave 2, with no switch? Most NICs will not transmit without link, and link needs light coming back. The black-hole switch gives the NIC a real partner in Enclave 1, where it does no harm.

Why UDP only? A port that drops everything never completes a TCP handshake, so a TCP-based forwarder would never put a byte of data on the wire.

A **lab proof** exists for the Enclave 2 side. The lab counts frames that Enclave 2 tried to send and frames that came back, and fails if either is above zero.

The checks to run on a live system are in [network.md](../deployment/network.md#checks). The summary:

- On the switch, the deny counter climbs at the log rate, and the log server is not listed as an LLDP neighbour.
- On the receiver, `tcpdump -i ens256 -nn -c 20` shows only `10.255.255.1.5514 > 10.255.255.2.5514`.
- In the SIEM, `other_packets` stays 0.

If approvers require an evaluated one-way product for this flow, the accreditation notes say a commercial data diode with a syslog proxy can replace the tap-to-receiver segment. The sender's wire format and the receiver's gap reporting still work over it.

## Least privilege

| Control | Sender | Receiver | Why |
|---|---|---|---|
| User | `wd2l`, a system user with no shell | `wd2l` | Not root, and with no login |
| Capabilities | None. `CapabilityBoundingSet=` is empty | `CAP_NET_RAW` only, for the raw socket | The sender needs no privilege to send UDP. The receiver needs one to capture |
| `NoNewPrivileges` | yes | yes | A compromised process cannot gain privilege through a setuid file |
| Filesystem | `ProtectSystem=strict`; writes to `/var/lib/wd2l` and `/var/log/wd2l` only | The same, with `ReadWritePaths` for both | A bug cannot change code or settings |
| Address families | `AF_INET AF_UNIX` | `AF_PACKET AF_INET AF_INET6 AF_UNIX` | The sender cannot open a raw socket. Neither can use netlink |
| Other sandboxing | `PrivateTmp`, `PrivateDevices`, `ProtectHome`, `ProtectKernel*`, `ProtectControlGroups`, `MemoryDenyWriteExecute`, `LockPersonality` | The same, except `MemoryDenyWriteExecute` | Less for an attacker to use |
| Listening | TCP on `127.0.0.1:10070` only, with an optional token | None | The sender's one input is local to the host |
| Container | `DropCapability=all`, `NoNewPrivileges`, `ReadOnly`, `User=wd2l` | The same, with `AddCapability=NET_RAW` | The same limits in container form |

Three helpers run with other privilege, and each does one thing:

- **`wd2l-egress-nic.service`** is a one-shot that sets up the NIC and loads the firewall. It runs as root, and only at boot.
- **`wd2l-egress-arp.service`** keeps the static ARP entry. It has `CAP_NET_ADMIN` and nothing else, and its address families are netlink and Unix sockets.
- **`wd2l-audit-seal.timer`** runs as root, hourly, to set `chattr +a`. This is the only place that flag is set. The wd2l units have no `CAP_LINUX_IMMUTABLE`, so a compromised wd2l process cannot unseal its own history.

tcpdump starts as root to open the NIC, then drops to `wd2l` (`-Z wd2l`).

**Operator requests.** `wd2l-receiver accept-loss` opens no socket. It leaves a file in
`/var/lib/wd2l/requests`, which only the `wd2l` user and root can write. A process that already
runs as `wd2l` could ask too. Each acceptance is audited, with the file's owner.

**SELinux.** The RPMs ship two small modules. They give the archive directory the one type tcpdump may write, and label `/var/lib/wd2l` for containers while letting containers read the archive and never write it. They add no new permission to any domain beyond that. Native wd2l runs unconfined and the modules do not change that.

**FIPS mode.** The container image is built on the FIPS variant of Red Hat Hardened Images. It always uses OpenSSL's FIPS provider, and MD5 is refused. It is validated only on a RHEL host installed in FIPS mode. On other hosts it is FIPS-configured. The security owner asked for FIPS wherever the platform can provide it, and this is where it costs nothing. SHA-256 is the hash for frames, the audit chain and reconciliation. HTTPS to the SIEM uses the platform's OpenSSL.

**The receiver treats everything as hostile.**

- It accepts only IPv4 UDP frames to the configured address and port. It checks the source address and port too, when set.
- It checks every packet (length, CRC-32, magic, version, type, chunk fields) and every rebuilt event (length and SHA-256).
- It parses one fixed JSON shape. NaN and Infinity are refused, and nesting that is too deep is refused.
- It caps event size (256 KB), memory for part-built events (64 MB), the number of tracked streams (1,000) and the gap ranges per stream (100,000).
- It has been fuzz-tested with thousands of random and mutated packets.
- It imports only the Python standard library, so there are no third-party packages to review or patch.

Page 05 and the interface description give the exact checks and what each counter means.

## Opaque content

The question is what happens if encrypted data appears in the log stream. [ADR-0002](../decisions/0002-opaque-content.md) records the answer.

The sender inspects each event's `_raw` for long blobs: base64, base64url or hex of 256 decoded bytes or more, or a PGP or age armor block (at any size). A found blob is classed by marker or randomness:

| Class | Basis |
|---|---|
| `encrypted` | PGP or age armor, OpenSSL's `Salted__`, the age header |
| `compressed` | gzip, zlib, zip, bzip2, xz or zstd header |
| `high-entropy` | No marker, about 8 bits of entropy a byte. Encrypted data, compressed data and random keys look alike here |

The event crosses unchanged, with two indexed fields, `wd2l_opaque` and `wd2l_opaque_bytes`. The sender counts them in `opaque_events`, writes a summarised `opaque_content` audit record by host and source, and an alert in the SIEM lists them. The check is on by default. `--no-opaque-check` turns it off.

Why flag and let it cross? The options were to do nothing, flag, redact the blob, or hold the event in Enclave 1.

- Flagging keeps every event. Under the direction rule, the main value is visibility, and flagging gives most of it at the least cost.
- The security operations team needs the blobs. Encrypted command-and-control traffic in a proxy log is evidence, and redacting or holding takes it away from them.
- A wrong flag costs a glance. A wrong redaction changes a legitimate event, and a wrong hold withholds one.
- Completeness stays whole. The tool's promise is that every event is delivered or reported lost.

The cost is that flagging detects and does not prevent. Benign sources, such as an application that logs compressed state, will fire the alert until someone reviews them. And no option catches data hidden in normal text through word choice, spacing, splitting across events or timing. The detector is a tripwire for blobs, not proof that nothing is hidden. It found no flags in 17,624 real log lines and flagged all three planted blobs in the lab. If the security owner decides that flow control of encrypted information must be enforced, the ADR's next step is to redact the blob or hold the event.

## Protecting the audit trail

Page 07 explains this in full. The security view in one table:

| Threat | Control |
|---|---|
| A record edited, removed or reordered | Hash chain, with the latest `n` and hash in every health summary |
| History rewritten by the `wd2l` user | Append-only files set by a root timer. No `CAP_LINUX_IMMUTABLE` in the units |
| Loss of the host | A copy on the retention server, and in the SIEM index |
| Enclave 1 writing records about Enclave 2 | The receiver passes only records that name the Enclave 1 sender |
| A data event reaching the audit index | A separate token, a refused index name, and a routing rule by flag, not by sourcetype |
| Reading by the wrong people | Restricted `wd2l_audit` role |
| A change that wd2l cannot see itself | Host auditd rules on code, settings and units |

When the audit file cannot be written, the process keeps transferring and flags the failure. The security owner confirms this choice.

## Supply-chain controls in summary

A one-way link is only as trustworthy as the code on each end. The release carries evidence that a person can check offline.

| Control | What it gives | Where to read more |
|---|---|---|
| **A signing key** | The image and `SHA256SUMS` are signed. `SHA256SUMS` covers every file. The private key is only in the build's secrets. There is no transparency log, so verification works offline | [ADR-0006](../decisions/0006-release-artifacts-and-signing.md) |
| **Build provenance, SLSA Build L3** | A signed record of who built each file, from which tag, on which runner. The only job with an identity token is a reusable workflow, and it runs only for a release tag | [ADR-0007](../decisions/0007-slsa-build-l3.md), [supply-chain-security.md](../supply-chain/supply-chain-security.md) |
| **The release manifest** | One list, covered by the signed `SHA256SUMS`, of the commit, every merged change, the issues each closes, the deliverables with digests, the pinned build environment and how to verify | [ADR-0008](../decisions/0008-release-manifest.md) |
| **SBOMs** | A bill of materials in two formats for each image, with every file and its hash. The release fails if a component has no supplier or a file's hash is wrong | [ADR-0009](../decisions/0009-sbom-content.md), [ADR-0010](../decisions/0010-sbom-generator.md) |
| **Vulnerability scans** | Two scanners read the image. A fixable High or Critical, a secret, or no scanner covering the OS packages needs a security review. Every warning from a tool is raised | [ADR-0011](../decisions/0011-vulnerability-scanners.md) |
| **A pinned, verified base** | The base image is pinned by digest. Its Red Hat signature and provenance are checked before every build. Each release keeps a copy with its records | [ADR-0004](../decisions/0004-container-base-image.md) |
| **A person publishes** | The workflow ends at a draft release. A maintainer reviews and publishes | [ADR-0006](../decisions/0006-release-artifacts-and-signing.md) |
| **Offline verification** | The host checks all of it with `cosign.pub` and no network | [releasing.md](../supply-chain/releasing.md#bringing-a-release-into-an-enclave) |

The control mapping against your control catalog is in [supply-chain-controls.md](../supply-chain/supply-chain-controls.md). It names a catalog as an example and is not a claim of compliance.

The design claims SLSA Build L3 for every file in `SHA256SUMS` and for each published image. It does not claim any Source-track level, hermetic builds, or compliance with any framework. The security owner decides what applies.

## Residual risks

| Risk | Note |
|---|---|
| Enclave 1 compromise injects fake events | Covered by Enclave 1 controls today. Optional HMAC |
| Data hidden in normal-looking log text | Not detected. Enclave 1 controls on who writes logs, and volume monitoring per source |
| Malicious content inside log text | As for any log ingest. Keep the SIEM patched |
| Log retention server down, full or lost | The transfer is unaffected. A window missing there cannot be replayed later |
| Receiver host compromise | It has no path back. Treat it as any Enclave 2 server |
| Input handed to a crashed sender, not yet numbered | Up to one receive buffer (256 KB) can be lost with no record. The retention server still has it |
| The audit trail rebuilt by someone with root | The off-host copies and the chain head in the SIEM make it visible. No keyed hash yet |

## Limits and open points

- **No authentication on the wire.** See the HMAC option above.
- **No encryption on the wire.** See [14. Encrypting the payload](14-encrypting-the-payload.md). Not built.
- **Opaque content crosses.** The owner may require redaction or a hold. That is a decision for the security owner.
- **Tap behaviour is hardware-specific.** The monitor-port checks must be repeated for each tap model.
- **The open items** for the security and system owners are listed in the accreditation notes. They include the event list, the failure response, the time thresholds, the auditor role, the 1-year home of Enclave 1's audit files, the framework and retention, and permanent gaps.

## What the lab proved

The namespace lab (`lab/run-lab.sh`) builds a mirrored tap and a black-hole port. Every run checks that Enclave 2 tried to send no frames and transmitted none, and that no non-log packet reached it. Runs with planted blobs show the opaque flag. The `foreign-only` fault shows that strays raise rule 4. `lab/check-nic-scripts.sh` and `tests/test_nic_scripts.py` check the NIC scripts. `tests/test_deploy.py` checks the units and rules, including that the audit rules load silently. The receiver's input handling is covered by fuzz-style tests in `tests/`.

Not tested in the lab: the physical tap, switch, fiber and NICs. [network.md](../deployment/network.md#checks) has the checks for those, to run on the real hardware.

## Where the detail lives

- [accreditation-notes.md](accreditation-notes.md): the one-way argument, trust, residual risks and open items.
- [network.md](../deployment/network.md): the switch port, the tap and the checks.
- [interface-description.md](interface-description.md): the wire format and the error checks.
- [ADR-0002](../decisions/0002-opaque-content.md): opaque content. [ADR-0004](../decisions/0004-container-base-image.md) to [ADR-0011](../decisions/0011-vulnerability-scanners.md): the base image, Quadlet and the release evidence.
- Files: `deploy/log-server/egress-nic.sh`, `deploy/receiver/capture-nic.sh`, `deploy/switch/blackhole-port.ios.txt`, `deploy/log-server/wd2l-sender.service`, `deploy/receiver/wd2l-receiver.service`, `deploy/common/wd2l_container.cil`, `deploy/receiver/wd2l_pcap.cil`, `wd2l/opaque.py`.
- Neighbouring pages: [07. Audit and health](07-audit-and-health.md), [10. Deployment and packaging](10-deployment-and-packaging.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md).
