---
type: Design
title: The sender
description: How wd2l-sender takes events from the log aggregator, numbers and stamps them, sends them one way, keeps its state across restarts, stops cleanly, and reports on itself.
tags: [wd2l, design, sender, enclave-1]
status: stable
---

# 04. The sender

This page explains `wd2l-sender`, the Enclave 1 half of wd2l. It is for engineers who run, tune or review the log server. [03](03-wire-format.md) showed the frames it writes. [05](05-receiver.md) shows how they are read, and [06](06-loss-detection-and-reconciliation.md) how its numbers prove completeness.

## Its job in one paragraph

The sender runs on the central log server, beside the log aggregator. It listens on `127.0.0.1:10070` for JSON lines. For each event it keeps six keys, stamps a few fields, takes the next sequence number and sends the event as one or more UDP frames to the black hole. Every second it sends a heartbeat with its counters and the last number sent. It never waits for a reply, because none can come.

```mermaid
flowchart LR
  A["Log aggregator"] -->|"JSON lines<br/>127.0.0.1:10070"| IN["Input threads<br/>one per connection"]
  IN --> L["Under one lock:<br/>stamp, number,<br/>hash, split, send"]
  L --> P["Pacing<br/>20,000 packets/s"]
  P --> NIC["Egress NIC ens224"]
  HB["Heartbeat thread<br/>every second"] --> L
  HB --> ST[("sender.json<br/>saved each second")]
  HB --> AU[("Audit files<br/>/var/log/wd2l")]
```

## Input from the aggregator

**Transport.** Plain TCP on localhost, one JSON object per line. This is the format of Cribl Stream's TCP JSON destination. Any aggregator that writes JSON lines to a socket works. Each connection gets its own thread.

**Why TCP here, when the link is UDP.** This hop is inside one host, so TCP's handshake works. TCP gives backpressure for free. If the sender falls behind, the kernel's window fills and the aggregator blocks or queues.

**Why localhost and no TLS.** The aggregator and the sender share a host. Nothing on the network can reach the port. TLS would add keys to manage for no gain.

**The optional header line.** The first line may be `{"authToken": "...", "fields": {...}}`. A line counts as a header only if it has `authToken`, or if `fields` is its only key, so a real event is never swallowed. Values in the header's `fields` fill in any key an event lacks.

**The auth token.** With `--auth-token-file` (deployed: `/etc/wd2l/aggregator.token`), the first line must be a header with that token. A wrong or missing token closes the connection. The log says `bad auth token from …` or `no auth header from …`, and an `auth_failure` audit record names the client. The token keeps another local process from feeding events in by mistake.

**What it refuses.**

| Input | What happens | Counted as |
|---|---|---|
| gzip data (first bytes `1f 8b`) | The connection closes. The log asks to turn off compression on the aggregator. | `input_rejected`, reason `gzip` |
| A line that isn't JSON | Skipped | `bad_input` (`bad_json`) |
| JSON that isn't an object | Skipped | `bad_input` (`not_object`) |
| A line over 16 MiB | Dropped up to its newline | `bad_input` (`line_too_long`) |

A rejected line never gets a sequence number. It is counted in `events_in` and `bad_input`, so Enclave 2 sees the count in every heartbeat.

**Bounding what is in flight.** Each connection's TCP receive buffer is 256 KiB (`--input-rcvbuf`). That caps how much input the kernel acknowledges to the aggregator before the sender reads it. This matters at a crash: acknowledged but unread input is lost with no record. A smaller buffer means a smaller blind spot.

## What it keeps, drops and adds

The sender keeps `_time`, `host`, `source`, `sourcetype`, `index` and `_raw`, and drops every other key the aggregator sends. An event with no `_raw` keeps its whole self as JSON in `_raw`. A site can carry more keys with `--extra-field`.

It adds these fields, in the event's `fields` object:

| Field | When | What it is | Why |
|---|---|---|---|
| `wd2l_tx_time` | Every event (unless `--no-tx-time`) | The sender's clock at numbering, in seconds, 3 decimals | With `_time` and the receiver's `wd2l_rx_time`, it splits delay into Enclave 1, the link and the SIEM. |
| `wd2l_opaque` | Events with a long blob (unless `--no-opaque-check`) | `encrypted`, `compressed` or `high-entropy` | Encrypted data in a log is a visibility question. A flag makes it searchable ([ADR-0002](../decisions/0002-opaque-content.md)). |
| `wd2l_opaque_bytes` | With `wd2l_opaque` | The blob's decoded size | Tells a short token from a large dump. |
| `wd2l_truncated` | Events cut to fit `--max-event` | The original size of `_raw` in bytes | The event still crosses, and the SIEM shows it was cut. |
| `wd2l_src_seq` | Only with `--source-seq` (off when deployed) | A line counter per (`host`, `source`) | Lets Enclave 2 rebuild interleaved files and name lost lines ([multiple-files.md](multiple-files.md)). |

The sender always sets both opaque fields when the check is on, even to nothing. So a value the aggregator supplied can never stand. Only the sender can say a blob was found.

**The opaque check.** `wd2l/opaque.py` looks in `_raw` for base64, base64url or hex runs of at least 256 decoded bytes, and for PGP and age armor blocks of any size. It decodes them and classes the bytes by marker or by randomness. Flagged events cross unchanged. The check runs before the lock is taken, because it depends only on the event. Only its result is stamped under the lock.

## Numbering: one lock, one order

All the stamping and numbering for an event happens under one lock:

1. Count the line in `events_in`.
2. Stamp `wd2l_tx_time`, `wd2l_src_seq` and the opaque fields.
3. Turn the event into the compact JSON body, cutting it to fit if needed.
4. Take the SHA-256 of the body.
5. Add 1 to `seq`, and add the event to this run's set hash (`events_hash`).
6. Split the body into pieces and send each one.
7. Count it in `events_sent`.

**Why one lock.** Several aggregator connections may feed the sender at once. The lock makes every order agree: `seq`, `wd2l_src_seq`, `wd2l_tx_time` and the order of frames on the wire. It also keeps an event's pieces together, with no other frame between them, which the receiver relies on.

**What it costs.** Sending is one event at a time. In the lab that ran 5,000 events a second through the whole path, five times the planned load.

**The number comes before the send.** If a packet can't be sent, its number is already used. Enclave 2 then reports it as a gap. The sender never hides its own drops.

## Sending

| Setting | Value | Why |
|---|---|---|
| Source | `--bind 10.255.255.1:5514` | A fixed source port keeps the flow the same after every restart, for the firewall, the tap filter and the receiver. |
| Destination | `--dst 10.255.255.2:5514` | The black hole: an address no host has, pinned by static ARP. |
| Don't fragment | Always (`IP_PMTUDISC_DO`) | A frame too big for the MTU fails to send and is counted, rather than silently split by the kernel. |
| Socket send buffer | 4 MiB | Absorbs short bursts. |
| Frame size | `--max-datagram 1472` | Fits MTU 1500. Use 8972 for MTU 9000 end to end. |

**When a send fails.** A full buffer (`ENOBUFS`, `EAGAIN`) is retried up to 100 times, 1 ms apart. After that, or on any other error, the sender gives up on that frame and counts it in `sender_drops`. A failure other than a full buffer, such as a frame too big for the MTU, also counts in `send_errors`. The log reports each kind of error at most once every 10 s, with a count of the ones it held back. A link that is down can fail thousands of sends a second, and the journal would drown otherwise.

**Rate limiting.** A token bucket caps the sender at 20,000 packets a second (`--rate-pps`), with bursts of up to 2,000. It covers data and heartbeats alike. Time spent waiting is added to `stall_s`, which crosses in every heartbeat. The cap smooths bursts that a tap, a NIC or the receiver might drop. At full-size frames it allows about 245 Mbit/s, far above the planned 8 Mbit/s. `--rate-pps 0` turns it off.

## Heartbeats

A separate thread wakes every second (`--heartbeat`). Each time it:

1. reads a snapshot of Enclave 1: the input backlog, the process's CPU and memory, the egress NIC's carrier and counters, chrony's time quality, and the audit trail's state;
2. builds a heartbeat with the counters, the restart chain, the snapshot and `events_hash`, and sends it;
3. saves the state file;
4. sends any queued audit and health records on the records stream, then that stream's heartbeat.

Once a minute it also writes the audit summaries, checks time and free space, runs the daily audit self-check when due, and queues a `health` record. Once an hour it writes a `reconcile` audit record. Every `--stats-interval` (60 s) it logs a line that starts `stream=… last_seq=…`. The per-minute work has its own timer, so a quieter journal never slows the health records.

**Why the snapshot rides in the heartbeat.** Enclave 1 has no SIEM and can't receive anything. The heartbeat is the only way Enclave 2 learns that the aggregator stopped, or the egress NIC lost carrier. The receiver uses it to locate faults ([07](07-audit-and-health.md)).

**If the thread hits an error,** it logs it, with the traceback at most once a minute, and goes on. If it stopped, data would keep flowing with no heartbeats, and Enclave 2 would think the link was down.

## Streams and state across restarts

Each start draws a new random 64-bit `stream_id`. Numbers restart at 1. A new run never reuses an old run's numbers, so the pair (`stream_id`, `seq`) names one event forever.

With `--state` (deployed: `/var/lib/wd2l/sender.json`), the sender also keeps a small file:

| Key | What it holds |
|---|---|
| `boot` | This run's restart count, from 1 |
| `stream` | This run's `stream_id`, in hex |
| `last_seq` | The last number this run sent, as of the last save |
| `config_sha256` | A hash of this run's settings |

At start the sender reads the file, then claims the next `boot` number and saves the file again. From then on every heartbeat carries `boot`, and from the second run on, `prev_stream` and `prev_last_seq`. The file is saved at each heartbeat: written to a temporary file, flushed to disk, then renamed over the old one, so a crash never leaves half a file.

**Why link runs.** Enclave 2 can then tell three things it couldn't otherwise. Events lost at the end of the last run show as a gap. A whole run it never saw shows as `stream_missing`. A restart count that went back shows as `sender_boot_reset`. Page [06](06-loss-detection-and-reconciliation.md) covers how the receiver uses them.

**When the file is missing or unreadable.** The sender starts over at boot 1. It records `state_reset` with reason `missing` or `unreadable`. A missing file is normal only at the first start. Otherwise Enclave 2 sees `sender_boot_reset`. The sender still starts, because refusing would stop the transfer.

**A settings change.** If the settings hash differs from the one in the file, the sender records `config_changed` with both hashes.

The log line at start reads `boot <B> after stream <old id> (last seq <N>)`. The planned-downtime steps check for it.

## Clean shutdown and drain

The order of a clean stop matters. Each step makes the next one honest.

```mermaid
sequenceDiagram
    participant SD as systemd
    participant IN as Input threads
    participant S as Sender
    participant R as Enclave 2
    SD->>S: SIGTERM
    S->>IN: stop accepting, take on queued connections
    IN->>IN: read what is already arriving, up to 2 s
    IN->>S: count anything left as shutdown_unread_bytes
    S->>S: stop the heartbeat thread
    S->>R: final heartbeat, three copies 50 ms apart
    S->>S: log the final line, write reconcile and stop records
    S->>R: records stream final heartbeat, three copies
```

1. **Stop accepting.** The listener closes. Connections still waiting in the kernel's accept queue are taken on first, because the kernel has already acknowledged their data.
2. **Drain.** Each connection keeps reading until it has been quiet for 0.2 s, or until `--drain-timeout` (2 s) runs out. The aggregator thinks those bytes were delivered, so the sender tries to send them.
3. **Count what is left.** Anything still unread is counted in `shutdown_unread_bytes`, and the log says `shutdown: N bytes from … left unread`. No gap can point to those bytes, because they never got numbers.
4. **Final heartbeat.** Only now, so its `seq` really is the last one. It goes out three times. After it, the sender sends nothing more on the data stream.
5. **Records.** The last summaries, a `reconcile` record and a `stop` record are written, then sent on the records stream with its own final heartbeat.

systemd sends `SIGTERM` and allows 30 s (`TimeoutStopSec=30`). `SIGINT` does the same.

**Why drain rather than stop at once.** Stopping at once would lose every acknowledged byte in flight, with no record. The drain loses nothing if the aggregator was held first. That is why the planned-downtime order holds the aggregator before stopping the sender ([planned-downtime.md](../operations/planned-downtime.md#the-rule)).

## The records stream

With `--audit-dir`, the sender writes its audit records to local files and also sends them to Enclave 2. It sends them on a second stream with its own `stream_id`, numbers and heartbeat, marked by `flags` bit 0. Its per-minute health record goes the same way.

- The local files are the official copy. The in-band copy exists so the Enclave 2 SIEM holds both trails.
- Up to 10,000 audit records wait to be sent. Past that, the oldest are dropped and counted in `outbox_dropped`.
- A record too big for one event stays in the local file only, counted in `records_too_big`.
- The records stream isn't linked across runs and isn't reconciled. Its losses show as gaps marked `records: true`.

## The egress NIC and its firewall

`wd2l-egress-nic.service` runs `egress-nic.sh` at boot, before the sender. It makes the dedicated NIC carry the one flow and nothing else.

| Setting | Why |
|---|---|
| One /30 address, `10.255.255.1`, no gateway, no DHCP | The /30 route is all the flow needs. DHCP would send frames. |
| Static ARP: `10.255.255.2` is `02:00:00:00:00:02` | Nothing answers ARP for the black hole. Without a pinned entry the host would only ever ask. |
| IPv6 off on that NIC | No router solicitations or neighbour discovery on the tapped cable. |
| NetworkManager and lldpd told to leave it alone | They would add DHCP, IPv6 or LLDP later. |
| `table inet wd2l` | Drops everything arriving on the NIC. Lets only processes running as `wd2l` send UDP from `10.255.255.1:5514` to `10.255.255.2:5514`. Drops all else. |
| `table arp wd2l_arp` | Drops ARP in and out on that NIC. |
| `table netdev wd2l_egress` (kernel 5.16+) | Drops any other frame at the NIC itself, such as LLDP or IPv6. |

**It fails closed.** The firewall loads before the link comes up. If the `inet` or `arp` table won't load, the NIC stays down. If only the kernel 5.16 egress table won't load, the log says why, and the rest still stands.

**The ARP watch.** Taking the NIC down and up, or a driver reset, flushes even permanent ARP entries. `wd2l-egress-arp` puts the entry back and logs each time.

**Why so strict.** The tap copies everything on that cable to Enclave 2. Anything else the log server sent there would cross too. These settings keep the cable carrying log frames only. The physical one-way guarantee doesn't depend on them.

## The service itself

The native unit, `wd2l-sender.service`, runs as the `wd2l` user with no capabilities at all. It may open only IPv4 and local sockets, sees the file system read-only except its state and audit directories, and has the usual systemd sandboxing. It requires the egress NIC unit, restarts after 2 s if it dies, and waits up to about 3 minutes for chrony to sync before it starts. The container unit runs the same code with the same options from `/etc/wd2l/sender.env`. Page [10](10-deployment-and-packaging.md) covers packaging, and page [11](11-security-and-hardening.md) the hardening.

## What it reports about itself

| Output | Where | What |
|---|---|---|
| Operational log | journald, one JSON object per line when deployed | Start, the `boot` line, the stats line each minute, errors, the `final:` line at stop |
| Heartbeat | Enclave 2, every second | Counters and the Enclave 1 snapshot |
| Health record | Enclave 2, each minute, on the records stream | The counters, the latest snapshot, the audit trail's state, time quality |
| Audit records | `/var/log/wd2l/audit-*.jsonl`, and Enclave 2 | `start`, `config`, `stop`, state and config changes, input rejections, truncations, opaque content, send failures, `reconcile`, time and audit-trail events |

Frequent events, such as a client retrying a bad token, become one audit record per kind, key and minute, with a count. Page [07](07-audit-and-health.md) covers the records and the fault rules that read them.

## Limits and open points

- **A crash can lose unnumbered input.** Up to one 256 KiB receive buffer per connection can be acknowledged to the aggregator and never numbered. No gap points to it. The aggregator's persistent queue narrows this, and the retention server still holds the events ([accreditation notes](accreditation-notes.md#completeness)).
- **The state file lags by up to one heartbeat.** `last_seq` is saved each second. After a crash, numbers sent after the last save are known to Enclave 2 only if they arrived. A tail lost on the wire in that last second leaves no trace.
- **The auth token is a shared secret on localhost.** It stops mistakes, not a local attacker with read access to `/etc/wd2l`.
- **`--source-seq` is off when deployed.** Turn it on only if someone needs files rebuilt from the SIEM ([multiple-files.md](multiple-files.md)).
- **The opaque check is a tripwire.** It misses short blobs, other encodings and data hidden in ordinary text ([ADR-0002](../decisions/0002-opaque-content.md)).

## What the lab proved

- Unit tests (`tests/test_sender.py`) cover pacing, the state file linking runs and the triple final heartbeat. They cover the drain reading what had arrived, and giving up on a connection that never goes quiet. They also check that nothing is sent after the final heartbeat.
- `tests/test_runbook_texts.py` runs the sender and matches the log lines that [planned-downtime.md](../operations/planned-downtime.md) tells operators to look for.
- The lab's `--maintenance` run stops and starts the sender in the planned order: two linked runs, 0 bytes unread, no gaps.
- The lab's fault runs freeze the sender (`sender-hang`) and stop it cleanly (`sender-stop`), and the receiver places each correctly.
- The test hosts ran the sender from the RPMs and from the container image, with rsyslog feeding it.
- On the test hosts, an aggregator on another host fed rsyslog, and rsyslog fed the sender. The [log server guide](../deployment/log-server.md#an-aggregator-in-front-of-rsyslog) has the worked example. This setup can't send the auth token, so the sender ran without one.
- Not tested: Cribl Stream or another aggregator on real hosts, a crash with a persistent queue in place, and the egress firewall against a real tap.

## Where the detail lives

- `wd2l/sender.py`: the input server, numbering, sending, heartbeats, state and shutdown.
- [log-server.md](../deployment/log-server.md): install, the egress NIC, the firewall, every option, and the aggregator's settings.
- [interface-description.md](interface-description.md#8-heartbeat-message): every heartbeat key.
- [multiple-files.md](multiple-files.md): `--source-seq` and rebuilding files.
- [ADR-0002](../decisions/0002-opaque-content.md): why opaque content is flagged and still crosses.
- [planned-downtime.md](../operations/planned-downtime.md): the stop and start order, and why.
