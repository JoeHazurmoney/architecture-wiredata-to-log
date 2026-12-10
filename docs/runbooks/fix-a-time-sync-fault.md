---
type: Runbook
title: Fix a time sync fault
description: Find which clock is wrong when the time alarm fires, check chrony on that host, and bring it back in limits.
tags: [wd2l, runbook, sender, receiver, time, chrony]
status: stable
---

# Fix a time sync fault

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None. Bad time does not lose events. It makes the time stamps and the delay figures wrong.

wd2l time stamps every event and record in UTC. The receiver judges the clock on both sides, and the gap between them. When one is out of limits, the time tile goes red and "WD2L - Time quality" fires. The first job is to find which side is wrong. Then you fix chrony on that host.

## When to use it

Use it when:

- "WD2L - Time quality" fires, or panel 6 (Time) or panel 10 (Clock skew) is red.
- A `type=time_status` record shows `time_status=alarm`.
- The Enclave 1 or link delay looks odd or negative. Check `clock_offset_s` first. The link delay is wrong by the same amount.

The alarm fires when any one of these is true:

| `time_reason` text | Meaning |
|---|---|
| `receiver: unsynced` or `sender: unsynced` | chrony on that side is not synchronised |
| `receiver: stratum <N> > <limit>` or `sender: stratum …` | The stratum is above `--max-stratum`. The default limit is 3 |
| `receiver: offset <X> ms > 100 ms` or `sender: offset …` | The clock is more than 100 ms from true time |
| `receiver: unavailable` or `sender: unavailable` | chrony could not be read |
| `clock skew <X> s > 0.05 s` | The two clocks differ by more than 50 ms |

Don't use it when a stop or start is the reason. After a boot with no sync, each start waits about 3 minutes for chrony. It then starts anyway, and the alarm shows. See [Stop, start and restart the sender and receiver](stop-start-and-restart.md).

## Before you start

- You need `sudo` on the receiver host. For the log server, you need the Enclave 1 team. You can't reach it from Enclave 2.
- Hosts are expected at stratum 3. The design chain is a GPS receiver in each enclave. A switch serves time at stratum 2. Hosts run chrony. Know who owns the GPS receiver and the switch. Level 1 does not repair them.
- Do not step or set the clock by hand without the level 2 engineering team. The audit trail uses these time stamps.

**Stop if** both sides are off, or the GPS receiver or time switch is down. Tell the time owner and go to [Call level 2](#call-level-2).

## Steps

### 1. Read which side is wrong
Run this in the SIEM.

```
index=wd2l sourcetype=wd2l:health type=health | head 1
| table _time time_status time_reason clock_offset_s time_quality.stratum time_quality.offset_ms time_quality.synced time_quality.source
```

**You should see:** `time_status` `ok` when healthy, with `clock_offset_s` within a few milliseconds of 0 and stratum 3. In an alarm, `time_reason` names the side. `receiver:` is Enclave 2. `sender:` is Enclave 1. A `clock skew` reason means the offset between the two. `clock_offset_s` is the receiver clock minus the sender clock. It is the lowest of the last 10 heartbeat readings.

To see the history of changes:

```
index=wd2l sourcetype=wd2l:health type=time_status
| table _time time_status time_reason
```

### 2. Check chrony on the receiver host (Enclave 2)
Do this when the reason names the receiver, or when you see skew and are not sure.

```bash
systemctl status chronyd --no-pager
chronyc tracking
chronyc sources
```

On Ubuntu the service is `chrony`. Container (Quadlet) installs: the container has no `chronyc`. It asks chronyd over UDP at `127.0.0.1:323`. Check the same way as a normal user, not root.

```bash
chronyc -h 127.0.0.1 tracking
```

**You should see:** `Leap status : Normal`, `Stratum` at or below the limit (3 by default), and a small `System time` offset. `chronyc sources` lists a source marked with `*`.
**Stop if** chronyd is not running, or has no source. Go to step 4.

### 3. Check chrony on the log server (Enclave 1)
Do this when the reason names the sender, or when the receiver is fine. Ask the Enclave 1 team to run the same commands as step 2 on the log server. Use the container form there too if the sender runs in a container. They can also read the sender's own view from the journal.

```bash
journalctl -u wd2l-sender --since "-10 min" --no-pager | tail
```

In the SIEM, the sender's snapshot arrives in its health record.

```
index=wd2l sourcetype=wd2l:sender:health | head 1
| table _time time_quality.*
```

**You should see:** `synced` true and a stratum at or below the limit. If chrony could not be read, the sender sends `time_unavailable: true` in place of its time keys.

### 4. Fix chrony on the wrong host
Match the cause. Restart only chrony. Do not restart wd2l for a time fault.

| Cause | What to do |
|---|---|
| `chronyd` is not running | `sudo systemctl start chronyd`, then `chronyc tracking` after a minute |
| No `*` source, or all sources unreachable | The GPS receiver or time switch on that side may be down. Tell the time owner. Check the network path to the time source |
| Stratum above the limit | The source is further from a reference clock than the design. Tell the time owner. For a public NTP pool the stratum may be 4 or 5. See step 5 |
| Offset above 100 ms, synced | Wait a few minutes and check again. chrony corrects the clock slowly. If it does not fall, call level 2 |
| `unavailable` in a container | chronyd must answer on `127.0.0.1:323`. Check `cmdport` in `/etc/chrony.conf`. `cmdport 0` turns it off |
| `unavailable` on a native host | Check `--chrony-addr` or `--chronyc` in the env file |

Restart chrony only if the time owner or the level 2 engineering team asks.

```bash
sudo systemctl restart chronyd
```

**You should see:** `chronyc tracking` shows `Leap status : Normal` after a short while.

### 5. Raise the stratum limit (only if your site agreed)
The default limit of 3 suits a site with its own GPS time. A host on a public NTP pool may need 4 or 5. The limit is `--max-stratum` in `/etc/wd2l/receiver.env`. It applies to both sides' readings, so one setting covers the sender too. The sender has its own `--max-stratum` in `/etc/wd2l/sender.env`. That one only affects the `time_quality` audit records the sender writes.

This needs a change in the env file and a restart of the receiver. Get the level 2 engineering team's agreement first. A restart is a planned change. A receiver-only restart shows as a gap, which a replay fills. Follow [Stop, start and restart the sender and receiver](stop-start-and-restart.md).

**Stop if** nobody agreed to a higher limit. Leave it, and call level 2.

### 6. Wait for the alarm to clear
The receiver reads chrony at most every 60 seconds and records each change as a `type=time_status` record. "WD2L - Time quality" runs every 15 minutes, so the alert can take that long to clear. For clock skew, the judge needs at least 3 heartbeat readings after a restart.

```
index=wd2l sourcetype=wd2l:health type=time_status
| table _time time_status time_reason
```

**You should see:** a record with `time_status=ok`.

## Check it worked

- The latest `type=health` record has `time_status` `ok` and `clock_offset_s` within a few milliseconds of 0. Panels 6 and 10 are green.
- `chronyc tracking` on both hosts shows `Leap status : Normal` and stratum 3 (or your agreed limit).
- The delay search shows sensible link figures, a few milliseconds. It is in [Operations, measuring delays](../operations/operations.md#measuring-delays).

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| Alarm stays after chrony is fine | The alert runs every 15 minutes, or the skew judge is waiting for readings | Wait 15 minutes. Check the latest `time_status` record |
| Skew alarm, both sides look synced | The two clocks differ by more than 50 ms though each is in limits | With both sides GPS-disciplined, this points at time sync, not the network. Call level 2 |
| Delay figures negative or odd | The source's clock, or the aggregator's time parsing. `_time` often has whole seconds | Not a pipeline fault. Check `clock_offset_s` first |
| Alarm returns after a restart | chrony never synced since boot | Fix chrony. The start waits about 3 minutes, then goes on anyway |
| Alarm only on the sender, and Enclave 1 cannot reach the time source | The time source in Enclave 1 is down | Enclave 1 team and the time owner |
| `unavailable` stays in a container | `chronyd` does not answer at `127.0.0.1:323` | Check `cmdport` and the answer as a normal user. See step 4 |

## Call level 2

Call the level 2 engineering team if:

- both sides are in alarm, or the skew is above 50 ms with both sides synced;
- chrony cannot be fixed with the steps above;
- the site wants a higher `--max-stratum`;
- the time source (GPS receiver or switch) is down and the time owner is not reachable.

Send them:

- this runbook name and the step you reached;
- the output of the step 1 search, and of `chronyc tracking` and `chronyc sources` on each host;
- `journalctl -u wd2l-receiver --since "<time>" --until "<time>"` and the same for `wd2l-sender`;
- the host, the wd2l version, and whether it is a container or native install.

## Related

- Design: [Time](../design/09-time.md).
- Detail: [Audit and health, time](../design/audit-and-health.md#9-time), [State of health](../operations/state-of-health.md#reading-it), [Operations, measuring delays](../operations/operations.md#measuring-delays), [Receiver guide, options](../deployment/receiver.md#4-receiver), [Log server, sender options](../deployment/log-server.md#4-sender-service).
- Neighbours: [Stop, start and restart the sender and receiver](stop-start-and-restart.md), [Daily health check](daily-health-check.md).
