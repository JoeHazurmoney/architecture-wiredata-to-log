---
type: Runbook
title: Stop, start and restart the sender and receiver
description: Stop and start wd2l on both hosts, the log server and the receiver, in the order that loses no events.
tags: [wd2l, runbook, sender, receiver, downtime]
status: stable
---

# Stop, start and restart the sender and receiver

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** None if you follow the order. Out of order, events can be lost, and some can't be asked for again.
**Proven:** on 2026-12-10, during an upgrade on container hosts: a pair and a single box. The stop and start order worked.
So did the linked-run check, the packet-rate check and the aggregator queue. Native RPM hosts were not run.
That run was an upgrade, so it doesn't prove the reboot or link work cases.

This runbook stops and starts wd2l cleanly. It covers the whole system, the sender alone, the receiver alone and a host reboot. The rule is to stop from the source end and start from the far end. The log aggregator's queue holds events while anything downstream is down. Two mistakes lose events. One is stopping the sender while the aggregator still writes to it. The other is sending while Enclave 2 isn't capturing.

## When to use it

Use it when you know in advance that the sender, the receiver or the link will be down. Examples are patching, a reboot, new hardware, a changed setting or link work. Use it after a `dnf upgrade` too, because package upgrades don't restart wd2l.

Pick your case, then run the listed steps from the numbered steps below.

| Case | Steps to run | Notes |
|---|---|---|
| Both sides, or link work on the whole system | 1 to 10 | The full procedure |
| Log server only (patch or reboot in Enclave 1) | 1, 2, 3, the work, 7, 8, 9, 10 | The receiver keeps running. `heartbeat_stale` while the sender is down is expected |
| Receiver host only (patch or reboot in Enclave 2) | 1 to 10 | Enclave 1 still holds and stops the sender, because the capture is down too |
| Receiver host only, with no Enclave 1 team to help | 4, the work, 6 | Events sent while the capture is down are lost to Enclave 2. See "If something goes wrong" |
| Receiver process only (a setting change or update; the host stays up) | `sudo systemctl restart wd2l-receiver` | The capture and the sender keep running. The restart shows as a gap. A replay fills it |
| Link work (tap, fiber, black-hole port, optics) | 1, 2, the work, 7, 8, 9, 10 | The receiver can stay up. Step 8 is the link test |
| Before a host reboot | The steps for that host's case, plus the boot note in step 2 | See step 2 |

Don't use it when the SIEM alone is down. The receiver spools up to 10 GB and sends it when the SIEM is back. See [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md). Don't use it after an unplanned stop. See [Recover from an unplanned outage](recover-from-an-unplanned-outage.md).

## Before you start

You need `sudo` on the Enclave 1 log server and on the Enclave 2 receiver host. You also need a contact in the other enclave. Enclave 2 can't send anything to Enclave 1, so several steps are "tell the other side".

1. **Agree the window with the other enclave's team,** by phone or ticket.
2. **Mute three alerts for the window.** They are "WD2L - Heartbeat stale", "WD2L - Receiver silent" and "WD2L - Fault segment". While the sender is stopped cleanly, the dashboard shows amber, `e1-sender`, rule 2. In Splunk, use Settings, then Searches, reports, and alerts, then disable. You can also use REST, once for each alert:
   ```bash
   curl --cacert <SIEM CA file> -u admin https://<splunk>:8089/servicesNS/nobody/<app>/saved/searches/WD2L%20-%20Heartbeat%20stale -d disabled=1
   ```
   Run it again with `Receiver%20silent` and `Fault%20segment` in place of `Heartbeat%20stale`. `<app>` is the app that holds the wd2l alerts.
   Send `disabled=0` afterwards to turn each alert back on.

   If you can't change alerts, you may go on without muting. Muting protects no events. Tell whoever receives the alerts to expect them.
3. **Check the aggregator's queue can hold the window.** At 1,000 events a second and about 1 KB each, that is about 3.6 GB an hour. wd2l has no time limit of its own.
4. **Leave the state files alone.** They are `/var/lib/wd2l/sender.json` on the log server and `/var/lib/wd2l/state.json` on the receiver. They link the two runs and record what was delivered. If the work could wipe `/var/lib`, back them up first. See [Back up and rebuild a host](back-up-and-rebuild-a-host.md).

The commands below use `ens224` on the log server and `ens256` on the receiver. NIC names differ by site, so check yours. Read the `IFACE=` line in `/etc/wd2l/egress.env` on the log server. On the receiver, read it in `/etc/wd2l/capture.env`.

**Stop if** you can't reach the other enclave's team for a full stop. Use the "no Enclave 1 team" row of the table, or wait.

## Steps

The commands are the same on RHEL and Ubuntu, and for the container units. `systemctl stop` stops a container cleanly. Only keeping a unit from starting at boot differs, as step 2 shows.

### 1. Hold the aggregator's output to the sender (Enclave 1)

Events must wait in the aggregator's queue and not be dropped. Run this on the Enclave 1 log server.

* If the log server itself is being patched, stop the aggregator service. Forwarding agents buffer meanwhile. Plain UDP syslog sources (firewalls, switches) usually don't.
* Otherwise, pause or disable the aggregator's output to the sender, so events wait in its persistent queue. Check in its documentation that this queues and doesn't drop. Try it once when things are quiet.
* For rsyslog, use `sudo systemctl stop rsyslog`. Its disk queue and journal position are kept.
* A log aggregator (e.g. Cribl) may send to rsyslog on this host. Stopping rsyslog also closes its listening port, so the aggregator queues. Check that its queue holds events and doesn't drop them. See [An aggregator in front of rsyslog](../deployment/log-server.md#an-aggregator-in-front-of-rsyslog).

Then check that the sender's input is quiet:

```bash
ss -tn state established '( sport = :10070 )'   # Recv-Q 0, or no line
sudo tcpdump -i ens224 -nn -c 5                 # about two packets a second: one heartbeat per stream
```

**You should see:** `Recv-Q` of 0 or no line, and about two packets a second.
**Stop if:** the input is not quiet. Check the aggregator's hold, then go to [If something goes wrong](#if-something-goes-wrong).

### 2. Stop the sender and read its final counters (Enclave 1)

The sender drains its input and sends a final heartbeat when it stops. That is how Enclave 2 knows the stop was clean.

```bash
sudo systemctl stop wd2l-sender
journalctl -u wd2l-sender -n 50 -o cat | grep -o 'final: last_seq=[0-9]*'
journalctl -u wd2l-sender -n 50 -o cat | grep -o 'shutdown_unread_bytes[^,]*' | tail -1   # must end in 0
```

**You should see:** one `final: last_seq=<N>` line, and one `shutdown_unread_bytes` line ending in 0. If you see two `final:` lines, the last one is from this stop.
Note `last_seq` and tell Enclave 2.
**Stop if:** `shutdown_unread_bytes` is not 0. Input was still arriving. Go to [If something goes wrong](#if-something-goes-wrong).

**If the log server will reboot while Enclave 2 is still down,** keep the sender from starting at boot. A sender that starts then sends while nothing captures.

* Native RPM unit: `sudo systemctl disable wd2l-sender`
* Container (Quadlet) unit: `sudo systemctl mask wd2l-sender`

Quadlet generates the container unit, so `disable` changes nothing and `enable` fails. Use `mask` and `unmask` for a container unit.

### 3. Confirm the clean end (Enclave 2)

This proves Enclave 2 saw the sender stop cleanly. Run this search in the SIEM:

```
index=wd2l sourcetype=wd2l:health earliest=-15m type IN (stream_end, gap)
| table _time type stream last_seq first_seq count reason sender.shutdown_unread_bytes
```

**You should see:** one `stream_end` for each stream, and no `gap`. With the shipped settings there are two streams. One carries your events. The other carries the sender's own audit and health records. One of the `stream_end` rows has the `last_seq` from step 2.
**Stop if:** there is a `gap`, or no `stream_end` has that `last_seq`. Go to [If something goes wrong](#if-something-goes-wrong).

### 4. Stop the receiver, and the capture if the host goes down (Enclave 2)

The receiver writes a final health record and saves its state. It can take up to 15 seconds for the SIEM.

```bash
sudo systemctl stop wd2l-receiver      # final health record, up to 15 s for the SIEM, state saved
sudo systemctl stop wd2l-capture       # only if the host goes down
```

**You should see:** both commands return with no error.
Events the SIEM didn't take in those 15 seconds wait in the spool. They go at the next start.

### 5. Do the work

Patch, reboot, replace the optic, change a setting, or whatever the window is for.

### 6. Start the capture and the receiver (Enclave 2 first)

The receiver must be capturing before the sender sends, because nothing can ask for those packets again. After a reboot, the capture and the receiver start on their own. Otherwise run:

```bash
sudo systemctl start wd2l-capture wd2l-receiver     # wd2l-capture-nic starts with them
ip -d link show ens256                  # UP, PROMISC, NOARP, no address
sudo nft list table netdev wd2l_notx    # the capture NIC's egress drop (kernel 5.16+)
sudo ls -lt /var/lib/wd2l/pcap | head -3  # the capture file
journalctl -u wd2l-receiver -b --no-pager | tail -5
systemctl show -p NRestarts wd2l-receiver    # NRestarts=0
```

**You should see:** the log shows `loaded state for … streams` and `capturing on ens256`. `NRestarts` is 0. A `heartbeat_stale` record is expected, because the sender is still stopped.

A new capture file appears only if you stopped the capture. If it kept running, the restart makes no new file.

An `NRestarts` above 0 means a start failed and systemd tried again. `tail -5` can hide that, so read the whole log: `journalctl -u wd2l-receiver -b --no-pager`. One known fault is a `lsetxattr … operation not permitted` line on an audit file (issue #314). Run `systemctl is-active wd2l-receiver`. If it says `active` and the log shows `capturing on`, go on, and tell level 2.

**Stop if:** the log warns that events "were handed to the output but not confirmed before the last stop". That means the receiver stopped uncleanly. Also stop if the receiver doesn't stay `active`. Go to [If something goes wrong](#if-something-goes-wrong).

If the log server rebooted, an aggregator that starts at boot is no longer held. Hold it again before step 7. Tell Enclave 1 the receiver is up.

**Waiting for the clock.** The receiver and the sender start only once chrony has synced (`chrony-wait`, at most about 3 minutes). If chrony never synced since boot, each start waits that long and then starts anyway. The time tile then shows the alarm.

### 7. Check the egress NIC, then start the sender (Enclave 1)

The sender starts second, and only when Enclave 2 is capturing.

```bash
systemctl is-active wd2l-egress-nic
ip neigh show dev ens224                # 10.255.255.2 lladdr 02:00:00:00:00:02 PERMANENT
sudo nft list table inet wd2l | head    # the egress firewall is loaded
```

Then start the sender.

* Native RPM unit, if you disabled it in step 2: `sudo systemctl enable --now wd2l-sender`. If you did not, `sudo systemctl start wd2l-sender`.
* Container (Quadlet) unit, if you masked it in step 2: `sudo systemctl unmask wd2l-sender`, then `sudo systemctl start wd2l-sender`. If you did not mask it, only start it.

```bash
journalctl -u wd2l-sender -n 50 -o cat | grep 'boot '
```

**You should see:** `boot <B> after stream <old id> (last seq <N>)` as the last line. Its `<N>` matches step 2, so the new run names the old one. Only heartbeats flow so far. Podman's own log lines can crowd this line out, so `grep` picks it out.
**Stop if:** `is-active` is not `active`, or the neighbor entry is missing. Go to [If something goes wrong](#if-something-goes-wrong).

### 8. Confirm heartbeats arrive (Enclave 2)

This is the link test. In the SIEM, look for a `stream_start` for each stream of the new run, then `heartbeat_restored`. With the shipped settings there are two `stream_start` rows. Tell Enclave 1.

**Stop if:** no heartbeat arrives. Do not release the aggregator. Check the link and the sender.

### 9. Release the aggregator's output (Enclave 1)

Release what you held in step 1. If you stopped rsyslog, start the `rsyslog` service again.

The queue drains through the sender. Every minute, `journalctl -u wd2l-sender` shows `last_seq` climbing.

```bash
journalctl -u wd2l-sender --since -5min | grep last_seq
```

The output can also show lines from the old run. Look only at lines after the sender's new start. That is the time of the `boot` line from step 7.

**You should see:** `last_seq` rising on each of those lines. It can be lower than the old run's last number.

With an aggregator in front of rsyslog, check that the aggregator's queue drains too. Events keep their own time, so they arrive late, not lost.

### 10. Check, then unmute the alerts (Enclave 2)

```
index=wd2l sourcetype=wd2l:health earliest=-1h type!=health
| table _time type stream last_seq first_seq count reason balanced time_status time_reason fault_status fault_rule fault_detail
index=enclave1 earliest=-15m | stats count by host
```

**You should see:** `stream_end` for the old run and `stream_start` for the new run, one for each stream. You also see `heartbeat_stale` and `heartbeat_restored`.

`reconcile`, `time_status` and `fault` rows are normal here. `reconcile` shows `balanced` true for the old run. The newest `time_status` and `fault` rows show `ok`. A rule 11 `fault` row needs a check: see [If something goes wrong](#if-something-goes-wrong).

**Stop if:** you see `gap`, `stream_lost`, `stream_missing` or `sender_boot_reset`. Leave the alerts muted and go to [If something goes wrong](#if-something-goes-wrong).

Queued events keep their original `_time`. The Enclave 1 delay is high for the backlog and then falls back. Then turn the three alerts back on.

## Check it worked

* Both sides show `active`: `systemctl is-active wd2l-sender wd2l-receiver` on their own hosts.
* The SIEM shows the expected records from step 10, and none of the unexpected ones.
* `index=enclave1 earliest=-15m | stats count by host` shows every expected host.
* The receiver's journal has no `not confirmed` warning.
* The sender's `last_seq` climbs and the backlog falls.

For auditors, who need the `wd2l_auditor` role:

```
index=wd2l_audit earliest=-2h event IN (stop, start, state_loaded, config_changed) | table _time host component event actor
```

Expect a `stop` and a `start` on each side you restarted, and `state_loaded`. A `state_reset` is expected only on the first start after install. Otherwise the state file was lost. A `config_changed` is expected only if you changed something.

## If something goes wrong

| You see | It means | Do |
|---|---|---|
| `shutdown_unread_bytes` above 0 (the sender's last line, or `sender.shutdown_unread_bytes` in `stream_end`) | The aggregator was still writing when the sender stopped. That input was never sent, and no gap points to it | Ask Enclave 1 to re-send the window around the stop from the log retention server |
| `gap`, `reason=not_received` | Events were sent while Enclave 2 wasn't capturing, or the link was down | Ask Enclave 1 to re-send that window |
| `gap`, `reason=receiver_restart`; `uncommitted_at_start` above 0; or the "not confirmed" warning | The receiver didn't stop cleanly (killed, power loss or a stop that timed out) | Replay the capture archive. See [Replay a time window](replay-a-time-window.md) |
| `stream_lost` instead of `stream_end` | The sender didn't stop cleanly | Look for `gap` records and ask Enclave 1 to re-send any |
| `stream_missing` | A sender run started and ended while Enclave 2 wasn't capturing. Example: the log server rebooted with the sender enabled while the receiver was down | Ask Enclave 1 to re-send that window |
| `sender_boot_reset` | The sender's state file was lost or replaced | Nothing is lost by itself. Find out why `/var/lib/wd2l/sender.json` didn't survive, and protect it |
| `NRestarts` above 0 on the receiver | A start failed and systemd tried again. With `lsetxattr … operation not permitted` on an audit file, it is issue #314 | Read `journalctl -u wd2l-receiver -b`. If it is now `active` and capturing, go on and tell level 2 |
| A `fault` row with rule 11, "the capture archive isn't being written" | A known false alarm (issue #313), or the capture really isn't writing | Apply the three tests below this table. If one fails, stop, check `wd2l-capture` and call level 2 |

A restart of the receiver alone also shows as a gap. The capture kept running, so a replay fills it.

A rule 11 row is the known false alarm only if all three are true:

* it was raised within a few seconds of the first heartbeat after the receiver's start. In a full stop and start, the new `stream_start` shows when;
* it cleared by itself within about a minute, so a later `fault` row shows `ok`;
* the archive then stays current, as this search shows.

```
index=wd2l sourcetype=wd2l:health type=health component=receiver earliest=-5m | table _time archive_age_s
```

`archive_age_s` should be under 15 on every row. Run the search again a few minutes later.

## Call level 2

Call the level 2 engineering team when:

* a `gap` stays open after a replay or a re-send;
* `sender_boot_reset` appears and you don't know why;
* a unit won't start, or the receiver never logs `capturing on`;
* the sender or the receiver stop times out and you can't tell why.

Send them:

* this runbook's name and the step you reached;
* the exact commands you ran and their output;
* `journalctl -u wd2l-sender` and `journalctl -u wd2l-receiver` lines for the time range of the window;
* the stream ids and `last_seq` values from steps 2 and 3;
* the host names and the wd2l version on each side.

## Related

* [Planned downtime: stopping and starting wd2l cleanly](../operations/planned-downtime.md): the full text, with the diagram and the lab proof.
* [Containers: the sender and receiver under systemd](../deployment/containers.md): the Quadlet units and their stop times. The sender gets 30 s and the receiver 60 s.
* [The state of health dashboard](../operations/state-of-health.md#reading-it): what each tile means during a stop.
* [Operations: replay](../operations/operations.md#replay-from-the-capture-archive) and [re-sending from Enclave 1](../operations/operations.md#re-sending-from-enclave-1).
* [Design: failure modes and recovery](../design/12-failure-modes-and-recovery.md).
* [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md) and [Recover from an unplanned outage](recover-from-an-unplanned-outage.md).
