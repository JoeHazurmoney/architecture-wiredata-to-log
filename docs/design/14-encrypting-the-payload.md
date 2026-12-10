---
type: Design
title: Encrypting the payload
description: A design note on how wd2l could send its data encrypted and signed, with certificates carried between the enclaves by hand. Not built.
tags: [wd2l, design, encryption, certificates, option]
status: draft
---
# 14. Encrypting the payload

This page is a design note. It explains how wd2l could send its data encrypted, using certificates that people carry between the enclaves on media. **None of it is built.** It is for designers and security reviewers who must decide whether a site needs it. Read [03. Wire format](03-wire-format.md) first, because this page changes that format.

## Where wd2l stands today

wd2l sends every event in the clear. The [interface description](../interface-description.md#12-security-characteristics) says so plainly.

| Property | Today | Why that was accepted |
|---|---|---|
| Confidentiality | None. The payload is readable JSON. | The log server, the cable and the tap sit inside controlled space. |
| Integrity | CRC-32 for each packet and SHA-256 for each event. | They catch accidental damage. They use no key. |
| Authenticity | None on the wire. | Anyone who can put frames on the cable could inject events. Physical controls cover that today. |

The direction of the flow also matters. The [README](../../README.md) states how sensitive each enclave is, compared with the other. Read with that rule, encryption on this link is not about hiding Enclave 1's logs from Enclave 2. It protects three other things:

- **The cable and the tap.** A second tap, or a mirror port set up by mistake, would read every log.
- **The capture archive.** The archive is a week of raw packets on disk. Encrypted packets make that disk less valuable to steal.
- **The sender's identity.** A signed key lets the receiver prove that each packet came from the real sender.

The third gain is often the one reviewers ask for first. It closes the "authenticity: none" row above.

## Why the usual answers don't fit

TLS, SSH and IPsec all start with a handshake. Each side sends, and each side answers. This link has one strand of fiber, so nothing can come back. The design below needs no answer from Enclave 2.

Three more facts shape it:

- **Packets can be lost, and nothing can be resent.** No packet may depend on an earlier one to be decrypted.
- **The capture archive must stay useful.** A replay next week must still decrypt, so keys must outlive the packets.
- **Loss accounting must not need a key.** The receiver must count, order and reconcile packets it cannot read.

## The idea in short

1. Each side makes its own key pair and gets a certificate for it. The private keys never leave their hosts.
2. People carry each certificate to the other enclave on media, and check its fingerprint by eye.
3. At the start of each run, the sender makes a fresh random **content key**.
4. The sender locks that content key with the receiver's public key, signs the result, and sends it in a new **key frame**.
5. The sender repeats the key frame every second, so a lost one costs at most a second.
6. Every data packet is encrypted and sealed with the content key. The header stays readable.
7. The receiver checks the signature, unlocks the content key with its private key, and decrypts.

```mermaid
sequenceDiagram
  participant S as wd2l-sender (Enclave 1)
  participant T as Tap and capture archive
  participant R as wd2l-receiver (Enclave 2)
  Note over S: Start of a run: make a random content key
  S->>T: KEY frame: content key locked to the receiver's certificate, signed by the sender
  T->>R: copy
  R->>R: Check the signature against the pinned sender certificate
  R->>R: Unlock the content key with the receiver's private key
  loop every event
    S->>T: DATA frame: clear header, encrypted and sealed payload
    T->>R: copy
    R->>R: Count and order by the clear header, then decrypt
  end
  loop every second
    S->>T: KEY frame again, then HEARTBEAT
    T->>R: copy
  end
```

Nothing in this picture travels from Enclave 2 to Enclave 1. The only things that cross backwards are certificates, and people carry those.

## The keys

| Key | Made where | Kept where | Used for | Lifetime |
|---|---|---|---|---|
| Sender signing key (private) | The log server | The log server only | Signs each key frame | The certificate's life, for example one year |
| Sender certificate (public) | Issued for the key above | Both enclaves | The receiver pins it and checks signatures with it | The same |
| Receiver decryption key (private) | The receiver host, or a hardware token | The receiver host only | Unlocks content keys | The certificate's life, plus the life of the archive |
| Receiver certificate (public) | Issued for the key above | Both enclaves | The sender locks content keys to it | The certificate's life |
| Content key | The sender, at random | Memory only, on both sides | Encrypts and seals packets | One run, or less (see below) |

Suggested algorithms, all in common use and all available on a host in FIPS mode:

- **Certificates:** X.509 with ECDSA on the P-384 curve.
- **Locking the content key:** an ephemeral ECDH exchange on P-384, then HKDF with SHA-384, then AES-256 key wrap. This is the pattern that HPKE (RFC 9180) and CMS both describe.
- **Packets:** AES-256-GCM, which encrypts and seals in one step.

The code should call the operating system's validated crypto module through a reviewed library. It must not build these pieces by hand.

## Carrying the certificates by hand

A certificate is public data. It can be shown to anyone without harm. What must be protected is the *link between a certificate and its owner*. That is why people check fingerprints.

```mermaid
sequenceDiagram
  participant E1 as Enclave 1 log server
  participant CA as Site certificate authority
  participant M as Media, carried by two people
  participant E2 as Enclave 2 receiver host
  E1->>E1: Make the sender key pair and a signing request
  E2->>E2: Make the receiver key pair and a signing request
  E1->>CA: Sender's request
  E2->>CA: Receiver's request
  CA->>E1: Sender certificate
  CA->>E2: Receiver certificate
  E1->>M: Sender certificate, with its fingerprint on paper
  M->>E2: Install as the trusted sender
  E2->>M: Receiver certificate, with its fingerprint on paper
  M->>E1: Install as the recipient
  Note over E1,E2: Both sides read the fingerprint aloud against the paper before they install
```

The steps, with the reason for each:

| Step | Who | What | Why |
|---|---|---|---|
| 1 | An admin on each host | Make the key pair on the host that will use it. | A private key that never moves can't be copied on the way. |
| 2 | The same admin | Make a certificate signing request. | The request holds only the public half. |
| 3 | The site's certificate authority | Sign each request. | The certificate gains a name, an expiry date and an issuer. |
| 4 | Two people | Write the certificate to write-once media. Print its SHA-256 fingerprint. | Two people and a paper record stop a silent swap. |
| 5 | Two people | Carry the media through the site's normal media process. | The site already has rules for media that enters or leaves an enclave. |
| 6 | An admin on the far host | Compare the fingerprint on screen with the paper, then install. | This is the moment trust is set. |
| 7 | Both sides | Record the fingerprint, the dates and the names in the change log. | An auditor can later prove which key was trusted, and when. |

**Which way each certificate travels.** The sender's certificate goes from Enclave 1 to Enclave 2. That is the same direction as the logs, so the site's normal inbound process covers it. The receiver's certificate must go the other way. It is public data, but it still leaves Enclave 2, so it needs that enclave's release review.

**A way to avoid the backward trip.** Make the receiver's key pair on a hardware token before the token ever enters Enclave 2. Record its certificate then. The token goes in, and nothing has to come out. A new token replaces it at rotation.

**Without a certificate authority.** Self-signed certificates, pinned by fingerprint, would also work. The link has exactly two parties, and each pins the other. A certificate authority adds names, expiry dates and a known issuing process. It does not add online checks, because neither host can reach it.

**Revocation.** Neither side can fetch a revocation list. To stop trusting a certificate, an admin removes it from the trust folder on the host. A site that needs revocation lists must carry them on media, on a schedule.

## What changes in the packet

Today's frame is described in [03. Wire format](03-wire-format.md). An encrypted frame would be a new **version 2**. A version 1 receiver drops frames it can't read, so the receiver must be upgraded first.

| Part | Version 1 today | Version 2, encrypted |
|---|---|---|
| Header fields (magic, version, type, flags, stream, number, piece, length) | Clear | Clear, and covered by the seal, so they can't be changed |
| Key number | None | New, 4 bytes, clear. Says which content key sealed this packet |
| Digest (32 bytes) | SHA-256 of the event | SHA-256 of the event's **encrypted** bytes |
| Payload | The event, clear | The event, encrypted with AES-256-GCM |
| Seal | None | New, 16 bytes. The GCM tag for this packet |
| CRC-32 | Last 4 bytes | Kept. It rejects damaged or stray packets before any crypto work |
| Overhead for each packet | 68 bytes | 88 bytes |

Four choices in that table deserve a reason:

- **The header stays clear.** The receiver finds gaps, orders pieces and reconciles counts from the header alone. So loss is still reported by number, even when a key is missing.
- **The digest covers the encrypted bytes.** A hash of a readable log line would let an observer test a guess against it. The end-to-end reconciliation still works, because both sides hash the same bytes.
- **Each packet is sealed on its own.** A lost packet never stops the next one from being decrypted.
- **The nonce is never sent and never repeats.** It is built from the frame's type, number and piece. Heartbeats get their own counter, because several heartbeats can carry the same number.

Heartbeat bodies would be encrypted the same way. Their header still shows the last number sent, so the receiver can judge silence and loss without a key.

### The key frame

A new frame, **type 3 (KEY)**, carries one content key. It holds:

| Field | What it is for |
|---|---|
| Key number | Matches the key number in each sealed packet. |
| Receiver certificate fingerprint | Says which receiver key can unlock this. It matters during a rotation. |
| Sender's one-time public key | The sender's half of the ECDH exchange. A new one for every content key. |
| Wrapped content key | The content key, locked. Only the receiver's private key can unlock it. |
| Sender certificate fingerprint | Says which pinned sender certificate should check the signature. |
| Signature | The sender's ECDSA signature over everything above, plus the stream. |

The frame is about 350 bytes, so it fits in one packet. The certificates themselves are never sent on the wire. They were carried by hand, and the frame names them by fingerprint only.

The sender sends the key frame at the start of a run and at each key change. It then repeats it every second, beside the heartbeat. That costs about 3 kbit/s.

**Changing the content key during a run.** One AES-GCM key should seal only a limited number of packets. At the rate cap of 20,000 packets a second, a long run would pass a safe limit within days. So the sender makes a new content key on a timer (for example, every hour) and sends a new key frame with the next key number.

**How the signature gives authenticity to every packet.** Only the sender's private key can sign a key frame. Only someone holding the content key can make a valid seal. So a valid seal on a packet proves the packet came from the holder of the sender's key.

### When the receiver has no key yet

The receiver might start late, or the first key frame might be lost.

- The receiver holds sealed packets for a few seconds, the way it already holds out-of-order pieces.
- The repeated key frame arrives within about a second, and the held packets are decrypted.
- If no key arrives in time, those events become a gap with a new reason, such as `undecryptable`.
- The capture archive still holds the packets **and** the key frames. A replay from the archive fills the gap.

So a missing key is one more kind of loss. It is reported by number and repaired by a replay, like every other loss.

## Rotating certificates

Rotation needs no timed cut-over, because each side can hold two certificates at once.

| Rotating | Steps |
|---|---|
| The receiver's certificate | 1. Make the new key and certificate in Enclave 2. 2. Carry the new certificate to Enclave 1. 3. The sender now locks each content key to **both** certificates, in two key frames. 4. Once the receiver uses the new key, remove the old certificate from the sender. |
| The sender's certificate | 1. Make the new key and certificate in Enclave 1. 2. Carry the new certificate to Enclave 2. 3. The receiver trusts both. 4. Switch the sender to the new key. 5. Remove the old certificate from the receiver. |

**Keep old receiver keys for as long as the archive needs them.** The capture archive keeps packets for 7 days by default. A replay of last week's packets needs last week's private key. Destroy an old receiver key only after every archive file sealed to it has aged out.

**Expiry.** A sender that stops at the moment a certificate expires would stop the logs. A safer default is to keep sending and raise an alarm. Both sides would report the days left on each certificate in their health records. A SIEM alert would fire 30 days ahead. Each site decides whether an expired certificate should stop the flow.

## What goes wrong, and what the operator sees

| Fault | What the system would do | Is data lost? | Recovery |
|---|---|---|---|
| A key frame is lost | Hold packets, and use the repeat a second later. | No | None needed |
| The receiver lacks the right private key | Count the packets, report gaps as `undecryptable`. | Not yet. The archive holds them. | Install the key, then replay the archive. |
| The sender locked keys to the wrong certificate | The same as above. | Not yet | Fix the sender's recipient. Re-send the window from Enclave 1. |
| A signature fails | Drop the key frame, write an audit record, raise an alert. | Possibly | Treat it as a security event. Call level 2. |
| A seal fails on a packet | Drop the packet and count it. The event becomes a gap. | That event, until replayed | Replay. A steady stream of bad seals is a security event. |
| The receiver's private key is destroyed | Every packet sealed to it is unreadable for good. | Yes, in Enclave 2 | Issue new certificates. Re-send from the Enclave 1 retention copy. |
| The receiver's private key is stolen | Nothing is detected on the wire. | No, but past traffic is exposed | Rotate at once. Treat recorded traffic as read. |

The second-to-last row shows why the Enclave 1 retention copy matters even more with encryption. It is the only way back from a lost key.

## What it would cost

| Cost | Detail |
|---|---|
| A crypto library | Today the sender uses only Python's standard library. Encryption needs a crypto package from the operating system's repositories. The image, the RPM dependencies and the SBOM all grow. |
| A harder archive to read | `tcpdump` would show headers only. Troubleshooting would need a small tool that decrypts with the receiver's key. That tool is one more place the key is used. |
| No inspection on the link | Nothing between the sender and the receiver could read the content. A site that inspects content on the link could no longer do so. The sender's own opaque-content check ([ADR-0002](../decisions/0002-opaque-content.md)) still runs, because it runs before encryption. |
| Key care | Two key pairs, their certificates, their expiry dates and their backups become things the site must manage. A lost receiver key means lost data in Enclave 2. |
| No forward secrecy | The receiver's key is long-lived, because no handshake is possible. Whoever steals it can read every recorded packet sealed to it. A hardware token, regular rotation and a short archive limit the harm. |
| A new interface version | The interface description, the receiver, the sender, the dashboard and the runbooks all change. The receiver must be upgraded first. |
| Size and speed | 20 more bytes in each packet, and about 3 kbit/s of key frames. AES-GCM costs little at this link's rates. |

## Options a site should weigh first

| Option | Confidentiality | Authenticity | Change to wd2l | Good fit when |
|---|---|---|---|---|
| A. Stay as it is | No | No | None | Physical controls on the cable and tap are accepted. |
| B. Sign only | No | Yes | Medium. Key frames and a seal, with a clear payload | The worry is injected events, and the link must stay inspectable. |
| C. Encrypt and sign (this page) | Yes | Yes | Large | The cable, the tap or the archive is exposed to people who should not read logs. |
| D. Encrypt below wd2l | Yes | Depends on the device | None | The site already runs link encryptors that work one-way with pre-placed keys. |
| E. A shared secret key in place of certificates | Yes | Yes, but both sides hold the same secret | Medium | The site has a process to carry secret keys, and moves media in one direction only. |

Option B is the smallest step that closes the authenticity gap. The [accreditation notes](../accreditation-notes.md#integrity-and-authenticity) already name a keyed hash as the route to it. Option D keeps wd2l unchanged, and a product team would have to confirm that the device needs no return path. Option E trades certificates for one secret, which can travel in the same direction as the logs. It means a secret key sits on media, and either side could forge the other.

## Limits and open points

- **Nothing here is built or tested.** Every field size and name on this page is a proposal.
- **The frame layout needs a full design.** That includes the exact nonce layout, the key-change interval and how heartbeat counters are carried.
- **Quantum-safe algorithms.** Recorded traffic could be decrypted years later by a machine that breaks ECDH. Newer key-exchange and signature algorithms resist that, but their keys and signatures are much larger. A key frame would then need to be split into pieces, as large events are today.
- **The failure policy is a site choice.** Whether to stop or keep sending on an expired certificate must be decided before any build.
- **Where the receiver's key lives.** A file on disk, the host's TPM or a hardware token each change the install, the backup and the rebuild steps.
- **The records stream.** The sender's own audit records cross in their own stream. They would use the same content key scheme, with their own stream in the key derivation.

## What the lab proved

Nothing. The lab, the test suite and the test hosts all run version 1 frames in the clear. No prototype of this design exists.

## Where the detail lives

- [Interface description](../interface-description.md): today's frame, its security characteristics and the rules for changing the format.
- [Accreditation notes](../accreditation-notes.md): what the integrity checks do and don't prove today.
- [ADR-0002](../decisions/0002-opaque-content.md): how encrypted content *inside* a log line is flagged. That is a different question from encrypting the link.
- [11. Security and hardening](11-security-and-hardening.md): the controls that protect the link today.
- [06. Loss detection and reconciliation](06-loss-detection-and-reconciliation.md): the accounting that must keep working without a key.
- `wd2l/wire.py`: the frame format in code.
