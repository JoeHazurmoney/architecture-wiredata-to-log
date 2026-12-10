---
type: Runbook
title: Roll back an upgrade
description: Go back to the previous wd2l version on container hosts by naming the previous image, and what is not yet proven for native RPM hosts.
tags: [wd2l, runbook, sender, receiver, upgrade, rollback]
status: draft
---

# Roll back an upgrade

**Run by:** the level 1 admin team. **Applies to:** sender and receiver, container (Quadlet) only. Native RPM hosts are not yet proven.
**Events at risk:** None if you follow the order. A rollback restarts both sides, so use the clean stop and start.

A rollback goes back to the version you ran before. On a container host the project's way is to name the previous image in the unit and restart. It is the same job as an upgrade, in reverse. The order of the stop and start matters as much, and so do the state files.

## When to use it

Use it when an upgrade went wrong and the change record says to go back. Examples: a unit won't start on the new version, or the [soak check in the upgrade runbook](upgrade-the-sender-and-receiver.md#8-run-the-soak-check) fails. Ask the level 2 engineering team first when you can. They may fix it faster than a rollback.

Don't use it for a fault that began before the upgrade. See [Recover from an unplanned outage](recover-from-an-unplanned-outage.md). Don't use it on a native RPM host without level 2. See the "Not yet proven" block under step 5.

## Before you start

You need `sudo` on the log server in Enclave 1 and on the receiver host in Enclave 2. Have these in hand:

* the old version number and the digest of its image, from the old release's `wd2l-<old version>-release-manifest.json`;
* a window agreed with the other enclave's team. A rollback restarts both sides, as in [Stop, start and restart](stop-start-and-restart.md);
* the `journalctl` lines that show why you are rolling back. Level 2 will ask for them.

Check that the old image is still on each container host:

```bash
sudo podman image inspect --format '{{.Digest}}' ghcr.io/joehazurmoney/wd2l:<old version>
jq -r '.image.platforms.<arch>' wd2l-<old version>-release-manifest.json     # the same digest
```

**Stop if** the image is gone, or the digests differ. Bring the old image in again. Verify it first, as steps 2 and 3 of [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md) say. Use the old release's files.

**Leave the state files alone.** They are `/var/lib/wd2l/sender.json` on the log server and `/var/lib/wd2l/state.json` on the receiver. Do not delete them, and do not put an older copy back. Without `sender.json`, the restart count starts over and you get `sender_boot_reset`. Without `state.json`, everything before the first event seen is reported missing.

The receiver's state file is version 2, and this has held since before the first 1.x release. The receiver stops at start with `state file <path> has unknown version <n>` if a release doesn't know the file's version. No release notes mention a change to either state file.

## Steps

### 1. Name the previous image in the unit (both container hosts)

Run this on each container host. The `Image=` line is the only thing that changes.

```bash
for f in /etc/containers/systemd/wd2l-*.container; do
  sudo sed -i 's|^Image=.*|Image=ghcr.io/joehazurmoney/wd2l@<digest of the old image>|' "$f"
  grep '^Image=' "$f"
done
sudo systemctl daemon-reload
systemctl is-active wd2l-sender wd2l-receiver
```

**You should see:** the old digest in each `Image=` line. The units are still `active`, on the new image. Nothing has restarted yet.
**Stop if:** a `.container` file is missing. Go to [If something goes wrong](#if-something-goes-wrong).

### 2. Check the settings against the old release's notes

Releases have added settings and start-time checks. For example, 1.1.0 added checks on the sender's size limits. Read the notes of the release you came from and of the one you go back to. Look for any setting added in between.

```bash
sudo cat /etc/wd2l/sender.env      # on the log server
sudo cat /etc/wd2l/receiver.env    # on the receiver host
```

**You should see:** only options that the old release's notes or `--help` list.
**Stop if:** you see an option you can't match to the old release. Ask level 2 before you restart.

### 3. Stop and start each side, in order (both hosts)

Follow [Stop, start and restart the sender and receiver](stop-start-and-restart.md), steps 1 to 10. Hold the aggregator, stop the sender, stop the receiver, start the receiver, start the sender, release the aggregator.

**You should see:** the checks in that runbook pass. The sender logs `boot <B> after stream <old id> (last seq <N>)`. The restart count goes up and never down.
**Stop if:** that runbook says to stop.

### 4. Check that the old version runs (both hosts)

```bash
sudo podman ps --format '{{.Names}} {{.Image}}'
journalctl -u wd2l-receiver --since -10min -o cat | grep -iE 'loaded state|capturing|not confirmed|error|version'
journalctl -u wd2l-sender --since -10min -o cat | grep -iE 'boot |error|version'
```

**You should see:** the old image on each side. The receiver logs `loaded state for … streams` and `capturing on <NIC>`. There is no `not confirmed` warning and no `error`.

### 5. Hand a native RPM host to level 2

> **Not yet proven.** No document describes a rollback of the RPMs, and nothing shows one was run. The RPM install tests cover a fresh install, an install over a manual one and an upgrade (`packaging/rpm/install-test.sh`). They do not cover a downgrade. The unknown is whether `dnf downgrade` works with the old release's local RPM files. It is also unknown what it does to `/etc/wd2l` and the SELinux labels. Do not try it on your own. Call the level 2 engineering team. Until it is tested, a native host that can't run the new version has no tested way back.

## Check it worked

* Both sides are `active`: `systemctl is-active wd2l-sender wd2l-receiver` on their own hosts.
* `sudo podman ps --format '{{.Names}} {{.Image}}'` shows the old image on each container host.
* In the SIEM, every record carries `version`. The old version appears on both sides:

  ```
  index=wd2l (sourcetype=wd2l:health OR sourcetype=wd2l:sender:health) earliest=-5m | stats latest(version) by host component
  ```

* The soak check from [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md#8-run-the-soak-check) is clean. It shows no `gap`, `stream_lost`, `stream_missing` or `sender_boot_reset`.

> **Not yet proven.** On a container host, the project rolls back by naming the previous image. That is all `containers.md` says, under "Upgrade and roll back". The RPMs stay at the new version in that procedure. No document says whether the new units, scripts and auditd rules work with the old image. Suppose the notes said to copy a new `.container` file or new auditd rules. Nothing says how to undo that. Ask level 2 before a rollback that crosses such a release.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| The old image is not on the host | It was removed after the upgrade | Bring it in again from the old release's tar, and verify it first. Check its digest against the old manifest |
| The unit won't start, and the journal shows an option error | The settings file holds an option the old release doesn't know | Compare `/etc/wd2l/*.env` with the old release's notes. Call level 2 before you edit settings |
| The receiver stops with `state file <path> has unknown version <n>` | The state file is a version the old release can't read | Don't delete it or restore a copy. Call level 2 |
| `sender_boot_reset` | `sender.json` was lost or replaced | Find out why the file didn't survive. Call level 2 |
| `gap`, `stream_lost` or `stream_missing` | The clean stop and start went wrong | Use the table in [Stop, start and restart](stop-start-and-restart.md#if-something-goes-wrong) |

## Call level 2

Call the level 2 engineering team when:

* a native RPM host needs a rollback;
* a unit won't start on the old image;
* the state file or the settings don't match the old release;
* any record in the table above stays after you restart.

Send them:

* this runbook's name and the step you reached;
* the version you left and the version you went back to, with the image digests;
* the exact commands and their output;
* `journalctl` lines for `wd2l-sender` or `wd2l-receiver` with a time range around the restart;
* the stream ids from the `stream_end` and `stream_start` records;
* the host's role and install type.

## Related

* [Containers: upgrade and roll back](../deployment/containers.md#upgrade-and-roll-back).
* [ADR-0005: Quadlet](../decisions/0005-quadlet.md): why rolling back means naming the previous image.
* [Operations: routine](../operations/operations.md#routine): why the state files stay.
* [Design: deployment and packaging](../design/10-deployment-and-packaging.md) and [failure modes and recovery](../design/12-failure-modes-and-recovery.md).
* [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md) and [Back up and rebuild a host](back-up-and-rebuild-a-host.md).
