---
type: Design
title: Deployment and packaging
description: How wd2l is installed on the log server and the receiver host, as native RPM units or as a container under Quadlet, and how a release is verified offline before install.
tags: [wd2l, design, deployment, rpm, container, quadlet]
status: stable
---

# 10. Deployment and packaging

This page explains how wd2l reaches a host and how it runs there. It is for designers, the level 1 admin team who run the hosts and the level 2 engineering team who package the release. Pages 04 and 05 describe what the sender and receiver do. Page 11 explains the hardening in the units. This page explains the choices in how they are delivered.

Two facts shape everything here. Both enclaves are cut off from the internet, so a release must arrive as files and be checked without a network. And the hosts are RHEL, so the design uses the tools RHEL already has: RPM, systemd, Podman, SELinux, auditd and chrony.

## Two install types

A host runs wd2l one of two ways. Never both on one host.

| | Native RPM units | Container under Quadlet |
|---|---|---|
| What runs | `python3 -m wd2l.sender` or `wd2l.receiver` from the host's Python, as the `wd2l` user | The release image, run by Podman, as the host's `wd2l` user |
| Unit | `wd2l-sender.service`, `wd2l-receiver.service` in `/usr/lib/systemd/system` | `wd2l-sender.container`, `wd2l-receiver.container` in `/etc/containers/systemd/`. A systemd generator makes the service of the same name |
| Options | `/etc/wd2l/sender.env`, `/etc/wd2l/receiver.env` | The same files |
| Hardening | Set in the unit: `ProtectSystem=strict`, `NoNewPrivileges=yes` and more | Set in the `.container` file: `DropCapability=all`, `ReadOnly=true`, `NoNewPrivileges=true` and more |
| Python | The host's own `python3`, at least 3.9 | Python 3.12 in the image |
| Update | `dnf install` of the new RPMs, then a planned restart | Change `Image=`, `daemon-reload`, then a planned restart |
| Rollback | Install the previous RPMs | Name the previous image and restart |

Both types read the same env files and run the same code. An admin who knows one can run the other, and a host can move from one to the other. See [Move a native host to containers](../runbooks/move-a-native-host-to-containers.md).

Why have two? Native RPMs need nothing but the host. Containers give a runtime that is the same on every host, pinned by digest, and with no shell or package manager. The choice is the site's, and the design does not force one. The cost is that every change has to work both ways, which the tests and the lab check.

## What ships

One wheel is built once, from a commit. Every other artifact is made from it. The wheel has no dependencies. wd2l imports only the Python standard library, which the accreditation notes count as a security property.

| Artifact | What it is |
|---|---|
| Wheel and sdist | The Python package, with three commands: `wd2l-sender`, `wd2l-receiver`, `wd2l-audit-report` |
| `wd2l` RPM | The code and commands, the `wd2l` user and `wd2l-audit` group, the directories, the audit seal timer, and the SELinux label for container mode |
| `wd2l-sender` RPM | For the Enclave 1 log server: the sender unit, the egress NIC units and scripts, the env files, auditd rules and the Quadlet example |
| `wd2l-receiver` RPM | For the Enclave 2 receiver host: the receiver, capture and prune units, the capture NIC script, the env files, the kernel buffer setting, auditd rules, the Quadlet example, the SELinux label for the archive, and the example SIEM files |
| Container image | `wd2l-sender` and `wd2l-receiver` on one image, for linux/amd64 and linux/arm64 |
| Source RPMs, SBOMs, manifest, `SHA256SUMS` | The evidence that goes with a release |

The three RPMs are `noarch`, built for EL9 and EL10. The sender and receiver packages require `wd2l` at the same version. The receiver package also requires `tcpdump`, `nftables`, `ethtool`, `iproute` and `findutils`. The sender package requires `nftables` and `iproute`.

Why split into three? A log server should not carry `tcpdump` and a capture script. A receiver host should not carry an egress NIC script that loads a firewall for the sender's flow. Each host gets only what its role needs, which also shortens the list a reviewer must approve.

**The install does as little as it can.**

- Nothing is enabled. The admin starts each unit when the host is ready.
- `dnf upgrade` does not restart wd2l. A restart is a planned event, done in the order in [planned-downtime.md](../operations/planned-downtime.md). A package manager restarting a log link without warning could lose events.
- `dnf remove` stops the units and removes the code, units and SELinux modules. It leaves what wd2l wrote or the site added: the audit trail, the state, the spool, the archive, the token files, an edited env file (as `.rpmsave`) and the user and group. Removing a package must never delete evidence.
- Env files are `%config(noreplace)`, so an upgrade keeps edits and puts the new default beside them as `.rpmnew`.

A build step, `packaging/rpm/rpmify.py`, rewrites the `deploy/` tree for the RPM: scripts move from `/opt/wd2l/deploy/...` to `/usr/libexec/wd2l`, the `PYTHONPATH` line goes, and each auditd rule is also written for where the RPM puts the file. This is why one set of unit files in the repo serves both a manual install under `/opt/wd2l` and the RPMs.

## What runs on each host

```mermaid
flowchart TB
  subgraph LS["Enclave 1: log server"]
    EN["wd2l-egress-nic.service<br/>NIC address, static ARP, firewall"]
    EA["wd2l-egress-arp.service<br/>keeps the ARP entry"]
    SN["wd2l-sender.service<br/>or .container"]
    SEAL1["wd2l-audit-seal.timer"]
    EN --> SN
    EN --> EA
  end
  subgraph RH["Enclave 2: receiver host"]
    CN["wd2l-capture-nic.service<br/>no IP, no ARP, egress drop"]
    CP["wd2l-capture.service<br/>tcpdump, hourly files"]
    RC["wd2l-receiver.service<br/>or .container"]
    PR["wd2l-pcap-prune.timer"]
    SEAL2["wd2l-audit-seal.timer"]
    CN --> CP
    CN --> RC
  end
  CH["chronyd on the host<br/>chrony-wait.service"] -.-> SN
  CH -.-> RC
```

| Unit | Host | What it does | Notes |
|---|---|---|---|
| `wd2l-egress-nic.service` | Log server | One-shot. Runs `egress-nic.sh`: the /30 address, static ARP for the black hole, IPv6 off, NetworkManager and LLDP kept away, and the egress firewall | The sender `Requires=` it, so the sender never starts with an unfiltered NIC. If the firewall fails to load, the NIC stays down |
| `wd2l-egress-arp.service` | Log server | Runs `egress-arp-watch.sh`. Puts the static ARP entry back after a link flap | Has only `CAP_NET_ADMIN`. A flap flushes even permanent entries, and the sender cannot resolve the black hole itself |
| `wd2l-sender.service` | Log server | The sender | `Restart=always`, `RestartSec=2`, `TimeoutStopSec=30`. Waits for the clock |
| `wd2l-capture-nic.service` | Receiver | One-shot. Runs `capture-nic.sh`: no IP, ARP off, IPv6 off, promiscuous, GRO and LRO off, the largest RX ring, the egress drop | Before the capture and the receiver |
| `wd2l-capture.service` | Receiver | `tcpdump`, writing hourly pcap files | Runs on the host even in container mode |
| `wd2l-receiver.service` | Receiver | The receiver | `Restart=always`, `RestartSec=2`, `TimeoutStopSec=60`. Waits for the clock |
| `wd2l-pcap-prune.timer` | Receiver | Hourly. Deletes `cap-*.pcap` files older than 10,080 minutes, which is 7 days | `Persistent=true`, so a missed run happens at the next boot |
| `wd2l-audit-seal.timer` | Both | Hourly. Runs `wd2l-audit-seal.sh` as root: `chattr +a` on audit files, delete those past 366 days | `Persistent=true`. See page 07 |

The ordering follows one rule from the planned-downtime guide: stop from the source end, start from the far end. The units encode the host part of that rule. A receiver cannot start before its capture NIC is set, and a sender cannot start before its egress firewall is loaded.

### The capture service

`wd2l-capture.service` runs `tcpdump -i ${IFACE} -p -n -U -s 0 -G 3600 -Z wd2l -w /var/lib/wd2l/pcap/cap-%Y%m%d%H%M%S.pcap`. Each flag has a reason:

- `-p` leaves the NIC's promiscuous setting to the NIC script, `-n` skips name lookups, and `-s 0` keeps whole packets.
- `-U` writes each packet as it arrives, so a replay can read the file for the current hour.
- `-G 3600` starts a new file every hour. It rotates but does not delete, which is why the prune timer exists.
- `-Z wd2l` drops tcpdump's privileges to the `wd2l` user after it opens the NIC.

It archives everything that arrives, not only the log flow, so unexpected traffic can be examined later. At 1,000 events a second of about 1 KB each, that is about 3.6 GB an hour and about 600 GB a week. Size the disk for it, or shorten the retention with a drop-in for `wd2l-pcap-prune.service`.

tcpdump is not in the container image, so the capture stays on the host. That also means the archive exists even if the receiver is down, which is what makes a replay possible.

## Users, groups, directories and files

| What | Owner and mode | Purpose |
|---|---|---|
| User `wd2l` (system, `/sbin/nologin`) | | Runs the sender, receiver and tcpdump (after it opens the NIC) |
| Group `wd2l-audit` | | May read the audit files. The aggregator's service account joins it on the log server, so it can copy them |
| `/etc/wd2l` | `root:wd2l`, 0750 | Env files and token files |
| `/etc/wd2l/*.env` | `root:wd2l`, 0640 | `sender.env`, `egress.env`, `receiver.env`, `capture.env` |
| `/var/lib/wd2l` | `wd2l:wd2l`, 0750 | State files: `sender.json` on the log server, `state.json` on the receiver |
| `/var/lib/wd2l/spool`, `/var/lib/wd2l/pcap` | `wd2l:wd2l`, 0750 | Receiver only: the SIEM spool and the capture archive |
| `/var/log/wd2l` | `wd2l:wd2l-audit`, 2750 (setgid) | The audit files. The setgid bit gives new files the group |
| `/usr/libexec/wd2l` | root | The NIC and seal scripts |
| `/usr/share/wd2l` | root | Templates: auditd rules, Quadlet files, SELinux modules, Splunk examples |

The env files hold the options (`WD2L_SENDER_ARGS`, `WD2L_RECEIVER_ARGS`) and are shared by the native and container units. One place for options means one place to review and one place to audit. Token files (`aggregator.token`, `hec.token`, `hec-audit.token`) and the SIEM CA bundle are added by the admin and are not in the package.

## The container image

The image is built on `registry.access.redhat.com/hi/python:3.12-fips`, the FIPS variant of Red Hat Hardened Images, with its `-builder` variant used only to install the wheel. Both are pinned by digest in `packaging/container/Containerfile`. [ADR-0004](../decisions/0004-container-base-image.md) records the choice.

The requirements that led there were few. The runtime needs Python 3.9 or newer, its standard library and OpenSSL, for HTTPS to the SIEM and for SHA-256. It needs nothing else at run time. The base had to be RPM-based so that the same scanners cover it. It had to offer FIPS cryptography where the platform can. And it had to be free to carry into the enclaves.

What the image adds is wd2l and nothing else. The build removes pip, because pip vendors libraries that scanners flag and wd2l never installs anything at run time. The pipeline fails if the image's RPM database differs from the base's by one byte.

The costs, in the ADR's words, are:

- `chronyc` is not in the image, so the containers ask chronyd over UDP (`--chrony-addr 127.0.0.1:323`). Page 09 explains this.
- `tcpdump` is not in the image, so the capture stays on the host.
- The FIPS variant has no CA bundle, so `--hec-ca` is required.
- Tags float, so the build pins digests and rescans them.
- The image is validated for FIPS only on a RHEL host installed in FIPS mode. On other hosts it is FIPS-configured.

A second image, `wd2l-ubi9`, is the same wd2l on UBI 9 for comparing bases. It is not hardened and not for these hosts.

### Quadlet

The `.container` files describe the container in systemd's own terms. [ADR-0005](../decisions/0005-quadlet.md) records why Quadlet won over a hand-written `podman run` unit, `podman generate systemd`, Docker with restart policies, and Kubernetes.

| Setting | Value | Reason |
|---|---|---|
| `Image=` | A tag such as `ghcr.io/joehazurmoney/wd2l:1.4.0`, or a digest | Nothing updates it automatically. For strict change control, name the digest |
| `Pull=never` | | Runs only an image already loaded and verified. The enclaves have no registry |
| `Network=host` | | The sender needs the egress NIC. The receiver needs the capture NIC and the SIEM |
| `User=wd2l`, `Group=wd2l` | | The host's user, so file ownership matches the native install |
| `Volume=/etc/passwd` and `/etc/group`, read-only | | Podman finds `wd2l` by name. Audit records may still show only its number |
| `Volume=/etc/wd2l:/etc/wd2l:ro,z` | | Options and tokens, read-only |
| `Volume=/var/lib/wd2l` | No `:z` | Podman's relabel would also relabel the capture archive and stop host tcpdump writing it. The RPM labels the directory instead |
| `Volume=/var/log/wd2l:z` | | The audit seal timer on the host shares it |
| `DropCapability=all` | `AddCapability=NET_RAW` on the receiver only | Raw socket for capture, nothing else |
| `NoNewPrivileges=true`, `ReadOnly=true` | | No privilege gain, no writes outside the volumes |
| `PodmanArgs=--umask=0027` | | Same file modes as the native unit |
| `StopTimeout=30` (sender), `60` (receiver) | `TimeoutStopSec` is 40 and 70 | Matches the native stop times, plus time for Podman |

This shape needs Podman 4.4 or later, which is RHEL 9.2 and RHEL 10. Quadlet units are not "enabled". The `[Install]` section takes effect at `daemon-reload`, so the unit then starts at every boot. Use `mask` and `unmask` where a native unit would use `disable` and `enable`.

**What stays on the host in container mode:** the NIC scripts, nftables, the tcpdump archive and its prune timer, the audit seal timer, the auditd rules and chrony. The firewall and the one-way properties are therefore the same in both modes.

**SELinux.** Two small policy modules ship in the RPMs. `wd2l_pcap.cil` labels the archive `netutils_tmp_t`, the one type tcpdump started by systemd may write. Without it, every write is denied and no archive is kept. `wd2l_container.cil` labels `/var/lib/wd2l` for containers (`container_file_t`). It sits in an optional block, so a policy without that type skips it, and it adds no permission to any domain. Where containers need to read the archive, the pcap module lets them read it and never write it.

## How a release is verified offline

A release arrives in an enclave as files. The design assumes the media, not the network, is the channel, and that the person installing does not trust the media. So every release is checked against a key that came by a separate route.

**What to carry in.** The release assets. `cosign.pub`, from a trusted channel such as the repository at the release tag or the security owner, and not only the copy attached to the release. And cosign itself, either as a saved image or as the binary from the site's approved source.

```mermaid
flowchart LR
  A["release files<br/>and cosign.pub"] --> B["verify the signature<br/>on SHA256SUMS"]
  B --> C["check every checksum"]
  C --> D["verify the image signature<br/>and its attestations"]
  D --> E["load the image<br/>or install the RPMs"]
  E --> F["rpm -V, then planned start"]
```

The release ships a script, `wd2l-<version>-verify-release.py`, that does the whole check in one step. It uses only the Python standard library, plus `cosign` and `git`. It checks five things and prints one line for each:

1. The signature on `SHA256SUMS`.
2. Every checksum in it.
3. That the release manifest agrees with both.
4. That the source bundle's tag is the manifest's commit.
5. The image tar's signature.

The same checks can be run by hand with `cosign verify-blob`, `sha256sum -c`, `cosign verify` and `cosign verify-attestation`. [releasing.md](../supply-chain/releasing.md#bringing-a-release-into-an-enclave) has the commands.

Three design points are worth knowing:

- **The signature covers `SHA256SUMS`, and `SHA256SUMS` covers every file.** One signature therefore protects the RPMs, the wheel, the image tar, the SBOMs and the manifest. That is why the RPMs themselves are not GPG-signed. A host that sets `localpkg_gpgcheck=1` will refuse them. After the checks pass, install with `--nogpgcheck`, with the security owner's approval.
- **There is no transparency log.** Signing uses a key pair with no log and no timestamp service, because an enclave cannot reach one. Every verification passes `--insecure-ignore-tlog`, which only means "do not look in the public log". What counts is the key check and exit status 0.
- **The provenance names the base images.** The signed attestation lists the commit and the exact Red Hat base digests the image was built on, so the person installing can see what is inside.

Page 11 and [supply-chain-security.md](../supply-chain/supply-chain-security.md) cover why these controls exist. This page needs only the order: verify, then load or install, then check with `rpm -V`, then start in the planned order.

## Limits and open points

- **Two install types double the surface to test.** The lab runs both, and the RPM install tests cover fresh, over-a-manual-install, upgrade and remove.
- **A native install needs a host Python of 3.9 or newer.** A host with an older Python cannot run the native units.
- **Container mode needs Podman 4.4 or later.** Older hosts must use the native units.
- **A host that ran wd2l natively first has append-only audit files.** SELinux cannot relabel those, so the first container start needs a planned `chattr -a`. [containers.md](../deployment/containers.md#install-the-unit) has the steps.
- **`dnf upgrade` leaves the old code running.** It runs until the planned restart. That is intended, and it needs the admin to remember.
- **The RPMs are not GPG-signed.** The signed `SHA256SUMS` is the control. Hosts with `localpkg_gpgcheck=1` need `--nogpgcheck`.

## What the lab proved

- `lab/run-lab.sh --image IMAGE` runs the sender and receiver from the container image under Podman, with UID 65532, no capabilities but `NET_RAW` for the receiver, and a read-only root. It checks the same end-to-end results as a native run.
- `lab/check-nic-scripts.sh` and `tests/test_nic_scripts.py` exercise the NIC scripts.
- `packaging/rpm/install-test.sh` runs in CI in a fresh UBI container, for EL9 and EL10. Its legs are `fresh`, `over-manual`, `upgrade` and `remove`.
- The release workflow runs `import-check`, which verifies the image's signature policy on both platforms.
- On AlmaLinux 10 with SELinux enforcing and Podman 5.8, the Quadlet checks passed: the user name resolves, the env file options reach wd2l, host tcpdump keeps writing the archive, and a start over sealed audit files works with the documented steps.
- The 1.4.0 release notes record that 1.4.0rc1 was verified offline and run on the test hosts.

Not tested: a real tap and switch, and any host other than the test hosts.

## Where the detail lives

- [log-server.md](../deployment/log-server.md), [receiver.md](../deployment/receiver.md), [containers.md](../deployment/containers.md), [retention-server.md](../deployment/retention-server.md): the install guides.
- [releasing.md](../supply-chain/releasing.md): how a release is built and how to bring one into an enclave.
- [ADR-0004](../decisions/0004-container-base-image.md), [ADR-0005](../decisions/0005-quadlet.md), [ADR-0006](../decisions/0006-release-artifacts-and-signing.md).
- Runbooks: [Upgrade the sender and receiver](../runbooks/upgrade-the-sender-and-receiver.md), [Roll back an upgrade](../runbooks/roll-back-an-upgrade.md), [Back up and rebuild a host](../runbooks/back-up-and-rebuild-a-host.md), [Move a native host to containers](../runbooks/move-a-native-host-to-containers.md).
- Files: `packaging/rpm/wd2l.spec`, `packaging/rpm/rpmify.py`, `packaging/container/Containerfile`, `deploy/log-server/`, `deploy/receiver/`, `deploy/common/`.
- Neighbouring pages: [09. Time](09-time.md), [11. Security and hardening](11-security-and-hardening.md), [12. Failure modes and recovery](12-failure-modes-and-recovery.md).
