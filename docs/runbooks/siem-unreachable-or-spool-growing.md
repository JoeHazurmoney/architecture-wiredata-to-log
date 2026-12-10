---
type: Runbook
title: SIEM unreachable or spool growing
description: Find out why the receiver cannot deliver events to the SIEM, keep the spool from filling, and send the events once the SIEM works again.
tags: [wd2l, runbook, receiver, siem, hec, spool]
status: stable
---

# SIEM unreachable or spool growing

**Run by:** the level 1 admin team. **Applies to:** receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None while the spool has room. When the spool is full, or the in-memory queue overflows, the receiver gives events up. It reports a `gap` with `reason=output_dropped`. A replay of the capture archive recovers them.

The receiver posts events to the SIEM's HTTP event collector (HEC). If the SIEM does not answer, it writes the events to a spool on disk and retries, oldest first. This protects the events, but the spool is the only buffer. It is capped at 10 GiB, and the audit records have their own 10 GiB spool.

## When to use it

Use it when:

- `hec_spool_files` or `hec_spool_bytes` is above 0 and rising, or "WD2L - Fault segment" names `e2-siem` (rule 10).
- `hec_posts_failed`, `hec_rejected_events`, `output_dropped` or `hec_thread_errors` is above 0. "WD2L - Unexpected traffic or damage on the tap" also fires for SIEM rejections and dropped output.
- The dashboard is frozen because the SIEM is down. Panel 2, "Receiver last heard", goes amber after 90 seconds. Check the receiver host first. It may be fine.
- `type=gap` records arrive with `reason=output_dropped`.

Don't use it when the receiver or its host is down. Use [Recover from an unplanned outage](recover-from-an-unplanned-outage.md). Don't use it when the disk is filling for another reason. Use [Free disk space](free-disk-space.md).

## Before you start

- You need `sudo` on the Enclave 2 receiver host.
- You need the SIEM owner's contact. The collector, its indexes and its tokens belong to them.
- Know the names in `/etc/wd2l/receiver.env`: `--hec-url`, `--hec-token-file`, `--hec-ca`, `--spool-dir`, `--default-index` and `--health-index`.
- Do not delete files in `/var/lib/wd2l/spool/`. They hold events the SIEM has not accepted. The receiver deletes each file once it is sent.

**Stop if** `df -h /var/lib/wd2l` shows the disk is almost full. Do step 1, then call level 2 before the spool fills.

## Steps

### 1. Measure the spool and find the error
The receiver's own counters go to the SIEM, so they are hidden while it is down. Read the host instead.

```bash
sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l
sudo du -sh /var/lib/wd2l/spool
df -h /var/lib/wd2l
journalctl -u wd2l-receiver --since "-30 min" --no-pager | grep -E 'HEC|spool|gave up|lost'
```

Run the first three commands again after a few minutes to see how fast the spool grows. The cap is 10 GiB. The design notes about 2 to 3 hours of buffer at the planned peak.

**You should see:** spool files named `spool-<number>.ndjson`. The log lines tell you the cause. They are written like this:

| Log line | What it says |
|---|---|
| `HEC unreachable: <error>` | No answer: the network, DNS, TLS, or the collector is down. The error text says which |
| `HEC HTTP <code>: <detail>` | The collector answered. Code 400 means it refused the data (step 4). Any other code is retried and spooled |
| `HEC reply unreadable: <error>` | The reply was malformed or cut off. It is retried |
| `spool write failed: <error>` | The spool disk can't be written: full, or a permissions problem |
| `output gave up on <N> events of stream <id>` | The queue or spool was full. Those events are now gaps |
| `health or audit record lost: queue and spool both full` | A health or audit record was lost. Both buffers are full |
| `HEC thread error, delivery goes on after 10 s: <error>` | An unexpected error in the delivery thread. Delivery goes on. The journal has the traceback |

The receiver retries about every 10 seconds. A reply of 400 is not retried as a batch.
**Stop if** you see `output gave up`, `health or audit record lost` or `spool write failed`. Events are already being dropped. Go to step 5.

### 2. Check the receiver host can reach the SIEM
Match the cause from step 1. Use the values from `/etc/wd2l/receiver.env`.

```bash
grep -o -- '--hec-[a-z-]* [^ ]*' /etc/wd2l/receiver.env
ls -l /etc/wd2l/hec.token /etc/wd2l/hec-audit.token /etc/wd2l/siem-ca.pem
```

**You should see:** the token files owned by `root:wd2l` with mode `0640` (`-rw-r-----`), and the CA file present. These are the modes the install sets.

If the log says `HEC unreachable`, tell the SIEM owner and the network team. Give them the collector URL from `--hec-url` and the exact error text. The fix is usually theirs: the collector, the port, the certificate or a firewall.

If a token or CA file is wrong, ask the level 2 engineering team to change it. A change to `/etc/wd2l/receiver.env` or a token needs a receiver restart. See [Stop, start and restart the sender and receiver](stop-start-and-restart.md).

**Stop if** the receiver host has no route to the SIEM. Stop too if the SIEM owner can't fix it before the spool fills. Go to [Call level 2](#call-level-2).

### 3. Wait for the spool to drain
When the SIEM answers again, the receiver sends the spool by itself, oldest first. You do nothing. Watch it fall.

```bash
sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l
```

**You should see:** the count falling to 0. Searches in the SIEM show a high ingest delay while it drains (`_indextime − wd2l_rx_time`). It falls back after.
**Stop if** the count does not fall after the SIEM owner says it works. Read the journal again for `HEC HTTP` lines.

### 4. Handle events the SIEM refused
Do this when `hec_rejected_events` is above 0, or the log shows `HEC HTTP 400`. The collector refuses events for an index that does not exist, or one the token may not write. The receiver then re-posts the batch one event at a time. It moves only the refused events to `/var/lib/wd2l/spool/rejected/`.

```bash
sudo ls -l /var/lib/wd2l/spool/rejected/
sudo sh -c 'grep -oh "\"index\":\"[^\"]*\"" /var/lib/wd2l/spool/rejected/*.ndjson | sort | uniq -c'
```

**You should see:** a count per index name. The names that the SIEM lacks are the cause. Ask the SIEM owner to create each index and let the token write to it. Every index name Enclave 1 uses must exist. Audit events refused by the SIEM go to `/var/lib/wd2l/spool/audit/rejected/`. Move those back into `/var/lib/wd2l/spool/audit/` the same way.

After the SIEM owner fixes it, move the files back into the spool. The receiver sends them again.

```bash
sudo sh -c 'mv /var/lib/wd2l/spool/rejected/rejected-*.ndjson /var/lib/wd2l/spool/'
```

This can duplicate events the SIEM already took from the same batch. Remove them in searches with `| dedup wd2l_stream wd2l_seq`. Do not move the files back before the SIEM is fixed. They would be refused again.

If an imported event names the `wd2l_audit` index, the receiver sends it to the default index and counts `hec_audit_index_refused`. This is by design. It is not an outage.

### 5. Recover events that were given up
Do this only if you saw `output gave up`, or `type=gap` records with `reason=output_dropped`. The events are in the capture archive. First fix the cause: the SIEM, or the disk. Free space with [Free disk space](free-disk-space.md). Then replay the window with [Replay a time window](replay-a-time-window.md). The gap record gives the stream and the sequence range.

**You should see:** `late_fills` in the replay summary equals the gap count. `open_gap_events` returns to 0.
**Stop if** `hec_records_lost` is above 0. Health or audit records were lost. Call level 2, because the audit trail is incomplete in the SIEM.

## Check it worked

- `sudo find /var/lib/wd2l/spool -maxdepth 1 -name '*.ndjson' | wc -l` prints 0, and `hec_spool_files` is 0 in the latest health record.
- `hec_posts_failed` stops rising. `hec_rejected_events`, `output_dropped` and `hec_thread_errors` are 0, or each one is explained and handled.
- Fault rule 10 clears. The latest `type=health` record has `fault_status` `ok`.
- Events arrive: `index=enclave1 earliest=-15m | stats count by host`.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time hec_spool_files hec_spool_bytes hec_posts_failed hec_rejected_events output_dropped open_gap_events fault_status
```

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| Spool keeps growing, log says `HEC unreachable` | Network, TLS or the collector | SIEM owner and network team. Keep watching the spool size |
| `HEC HTTP` with a code other than 400, repeating | The collector answers but refuses, for example for the token | Ask the SIEM owner to check the token and its index list. These batches are spooled, not lost |
| `hec_rejected_events` above 0 | An index is missing, or the token can't write it | Step 4 |
| Log shows `spool write failed` | The disk is full or not writable | [Free disk space](free-disk-space.md) |
| `output gave up` and `output_dropped` gaps | Queue or spool was full | Step 5 |
| Moved files returned to `rejected/` | The index is still not fixed | Fix the SIEM first, then move them again |
| Spool drains slowly | The SIEM is slow, not down | Ask the SIEM owner. Watch panel 9 for ingest delay |
| `hec_thread_errors` above 0 | An unexpected error in delivery | Read the journal for the traceback. Call level 2 if it repeats |

## Call level 2

Call the level 2 engineering team if:

- the spool is over about two thirds of its 10 GiB cap;
- the SIEM owner has no time to fix the cause;
- `hec_records_lost` is above 0, or `hec_thread_errors` keeps rising;
- the receiver needs a token, a CA file or an option changed;
- the spool does not drain after the SIEM works.

Send them:

- this runbook name and the step you reached;
- the spool file count and size from step 1, at two times a few minutes apart;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"`, with the `HEC` lines;
- the SIEM owner's answer about the collector and the indexes;
- the host name, the wd2l version, and whether it is a container or native install.

## Related

- Design: [SIEM delivery](../design/08-siem-delivery.md).
- Detail: [Operations](../operations/operations.md#routine) (spool and rejected events), [Receiver guide, SIEM](../deployment/receiver.md#5-siem), [Receiver guide, options](../deployment/receiver.md#4-receiver), [ADR-0003](../decisions/0003-receiver-to-siem-delivery.md).
- Neighbours: [Replay a time window](replay-a-time-window.md), [Free disk space](free-disk-space.md), [Rotate the SIEM token and trust keys](rotate-the-siem-token-and-trust-keys.md), [Daily health check](daily-health-check.md).
