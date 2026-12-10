---
type: Runbook
title: Rotate the SIEM token and trust keys
description: Replace the SIEM collector tokens on the receiver, the aggregator token on the sender, and the public key used to verify releases.
tags: [wd2l, runbook, sender, receiver, tokens, keys, security]
status: draft
---

# Rotate the SIEM token and trust keys

**Run by:** the level 1 admin team, with the SIEM administrator and the security owner. **Applies to:** sender and receiver, on container (Quadlet) and native RPM hosts.
**Events at risk:** The SIEM tokens, none: events wait in the spool. A restart of the receiver alone shows as a gap that a replay fills. The aggregator token, none if you hold the aggregator first.

Three secrets or keys can need a change. They are the SIEM collector tokens on the receiver and the aggregator token on the sender. The third is the public key that verifies releases. Each is a file, and each is read once, when the process starts or when you run the check. wd2l has no reload for any of them, so a change takes effect at the next restart.

## When to use it

Use it when:

* the change record schedules a rotation;
* a token may have leaked, or someone who knew it has left;
* the security owner announces a new release signing key.

Don't use it when the SIEM is down or refusing the current token and nobody rotated anything. See [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md).

## Before you start

You need `sudo` on the host you change. Have a way to reach the SIEM administrator, and for a key, the security owner. Know where each value lives:

| Value | Where it lives | Read when |
|---|---|---|
| SIEM token for events and health | `/etc/wd2l/hec.token` on the receiver, named by `--hec-token-file` in `receiver.env` | At receiver start |
| SIEM token for audit records | `/etc/wd2l/hec-audit.token`, named by `--hec-audit-token-file` | At receiver start |
| Aggregator token | `/etc/wd2l/aggregator.token` on the log server, named by `--auth-token-file` in `sender.env`. The aggregator sends the same value as its first line | At sender start |
| Release signing public key | `cosign.pub`, kept with the release files and given to `verify-release` or `cosign` with `--key` | Each time you verify |
| Podman's signature policy key | `/etc/pki/wd2l/cosign.pub`, named by `keyPath` in `/etc/containers/policy.json`. Only hosts that pull from a registry have it | At each pull |

The SIEM tokens have rules. The main token must not write `wd2l_audit`. It must write every index Enclave 1 uses. The audit token writes `wd2l_audit` only. If your site uses one token for both, name the same file twice.

Values are secrets. Don't put one in a ticket, a chat or the shell history. Write them to the file directly, as the steps show.

**Stop if** you can't reach the SIEM administrator for a token change. A mismatch between the SIEM and the file makes the receiver spool, and the spool is capped at 10 GB.

## Steps

### 1. Make the new SIEM tokens (SIEM administrator)

Make the tokens in the SIEM, by its own documentation. Keep the same index rules as the old ones. In the Splunk example, the token is the `token =` line of its input in `inputs.conf`. The example makes one with `uuidgen`. Hand the value to the Enclave 2 admin by your site's secret channel.

**You should see:** the SIEM shows the new token enabled, with the same indexes as before.
**Stop if:** the main token can write `wd2l_audit`. Fix that first.

### 2. Write the new token file on the receiver (Enclave 2)

Writing the file changes nothing yet, because the running receiver keeps the old value in memory.

```bash
echo '<new HEC token>' | sudo tee /etc/wd2l/hec.token >/dev/null
sudo chown root:wd2l /etc/wd2l/hec.token && sudo chmod 640 /etc/wd2l/hec.token
echo '<new HEC audit token>' | sudo tee /etc/wd2l/hec-audit.token >/dev/null
sudo chown root:wd2l /etc/wd2l/hec-audit.token && sudo chmod 640 /etc/wd2l/hec-audit.token
```

**You should see:** `ls -l /etc/wd2l/hec*.token` shows `root wd2l` and mode `-rw-r-----`.

### 3. Switch the SIEM, then restart the receiver at once (Enclave 2)

Do the next two actions back to back. Between them, the SIEM refuses the old token. The receiver then keeps the events in its spool, so nothing is lost. The delivery code treats every HTTP error except 400 as a retry.

First, the SIEM administrator turns off the old tokens. Then restart only the receiver. This is the "receiver process only" case of [Stop, start and restart](stop-start-and-restart.md).

```bash
sudo systemctl restart wd2l-receiver
journalctl -u wd2l-receiver -n 20 --no-pager
```

**You should see:** `loaded state for … streams` and `capturing on ens256`. The restart shows as a gap, and the capture kept running. Fill it by a replay. See [Replay a time window](replay-a-time-window.md).
If you can't accept a gap, use the whole clean stop and start instead. See [Stop, start and restart](stop-start-and-restart.md). This step is "the work".
**Stop if:** the log shows `HEC HTTP` followed by an error code, or `HEC unreachable`. Go to [If something goes wrong](#if-something-goes-wrong).

### 4. Check delivery to the SIEM (Enclave 2)

```
index=wd2l sourcetype=wd2l:health type=health | head 1
    | table _time events_delivered hec_posts_failed hec_spool_files hec_rejected_events audit_hec_posts_failed audit_hec_spool_files
```

**You should see:** a health record from the last minute. `events_delivered` grows. `hec_spool_files` and `audit_hec_spool_files` return to 0. The failed-post counts stop rising.

### 5. Change the aggregator token (Enclave 1)

> **Not yet proven.** No record shows an aggregator token rotation on a real host. The order below follows from the code: the sender reads the token once at start, and it closes any connection whose first line has the wrong token. It also follows the clean stop and start. The aggregator side differs by product, and no document says where each product keeps its token. Ask level 2 to confirm before the first rotation.

The sender and the aggregator must hold the same value. So change both while the aggregator is held and the sender is stopped. This is the "log server only" case of [Stop, start and restart](stop-start-and-restart.md): steps 1, 2 and 3, the work, then steps 7 to 10.

1. Do steps 1 to 3 of that runbook. The aggregator is held and the sender is stopped cleanly.
2. Write the new token on the log server:

   ```bash
   uuidgen | sudo tee /etc/wd2l/aggregator.token >/dev/null
   sudo chown root:wd2l /etc/wd2l/aggregator.token && sudo chmod 640 /etc/wd2l/aggregator.token
   ```

3. Put the same value in the aggregator's output to the sender, as its own documentation says. The value is the file's contents. In the Cribl example it is the destination's auth token. Read it with `sudo cat /etc/wd2l/aggregator.token`.
4. Do steps 7 to 10 of that runbook. Start the sender, check heartbeats, release the aggregator.

**You should see:** the sender logs `boot <B> after stream <old id> (last seq <N>)`. After the release, `last_seq` climbs.
**Stop if:** the sender logs `bad auth token from` or `no auth header from`. The two values differ, or the aggregator sends no header. Compare them. The sender counts these as `auth_failure`, on the `e1-input` segment.

### 6. Get the new release signing key (security owner)

The release signing key is made and held by the security owner. You don't rotate it. You change the copy your hosts verify with. A new key arrives with a notice from the security owner.

Take `cosign.pub` from a trusted channel: the repository at the release tag, or the security owner. Don't rely only on the copy attached to the release.

**You should see:** the security owner confirms the key by a second channel.
**Stop if:** you can't confirm it. Keep using the old key.

### 7. Keep the old key and test the new one (every host that verifies)

Releases signed with the old key stay verifiable with it. Keep the old file under a new name beside the new one. The project does the same in its repository, in `keys/retired/`.

Verify the new release with the new key:

```bash
python3 wd2l-<version>-verify-release.py --key cosign.pub --image-tar wd2l-<version>-image-<arch>-oci.tar
```

**You should see:** one `ok` line per check, and exit status 0. The cosign warning about skipping the tlog is expected.
**Stop if:** it fails. Don't install. See [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md).

### 8. Change Podman's signature policy (registry-pull hosts only)

> **Not yet proven.** No document describes changing the key in Podman's policy, and none says whether one `keyPath` can hold two keys. The policy checks every pull against the file at `/etc/pki/wd2l/cosign.pub`. After you replace it, a pull of a release signed with the old key would fail. Most enclave hosts load the image from a tar and never pull. Ask level 2 before you change a host that does.

## Check it worked

* The receiver's health record shows `events_delivered` growing, and the spool counts at 0.
* The SIEM holds new `wd2l:audit` records:

  ```
  index=wd2l_audit earliest=-15m | stats count by sourcetype
  ```

  This needs the `wd2l_auditor` role. You should see `wd2l:audit` and `wd2l:sender:audit`.
* The sender's `last_seq` climbs after an aggregator token change, and the journal has no `bad auth token`.
* The old tokens no longer work in the SIEM, and no wd2l file holds them.
* `verify-release` passes with the new key on the next release.

## If something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `HEC HTTP <code>` in the receiver's journal, and `hec_spool_files` rising | The SIEM doesn't accept the token in the file | Check the file against the SIEM's value, with no trailing text. Fix the file. Restart the receiver. The spool drains by itself |
| `HEC HTTP 400` for some events | A refused index, not a token problem | Events are in `/var/lib/wd2l/spool/rejected/`. Check that the new token may write every index |
| Enclave 1's audit records stop reaching `wd2l_audit` | The audit token is wrong, or the file is missing | Check `hec-audit.token`. `records_unrouted` above 0 means no audit token is set |
| `bad auth token from <addr>` in the sender's journal | The sender and the aggregator hold different values | Make them the same, then restart the sender. The aggregator's queue holds events meanwhile, if its queue is on |
| `no auth header from <addr>` | The aggregator sends no `authToken` first line | Set the token in the aggregator's output |
| `verify-release` fails with the new key | A wrong key, or the release was signed with the old one | Try the old key. If that passes, the release predates the rotation. Ask the security owner |

## Call level 2

Call the level 2 engineering team when:

* a step marked "Not yet proven" is needed;
* the spool keeps growing after the receiver restart and the file matches the SIEM;
* `auth_failure` keeps rising after both values match;
* a key can't be confirmed, or a verify fails with the right key.

Send them:

* this runbook's name and the step you reached;
* the exact commands and their output, with the token values removed;
* `journalctl -u wd2l-receiver` or `-u wd2l-sender` lines for the time range;
* the health record fields from step 4;
* the host, its role, its install type and the wd2l version.

## Related

* [Receiver guide: SIEM](../deployment/receiver.md#5-siem) and [log server guide: log aggregator](../deployment/log-server.md#5-log-aggregator): the token rules and the aggregator header.
* [Containers: signature policy](../deployment/containers.md#signature-policy-registry-pulls) and [Releasing wd2l: bringing a release into an enclave](../supply-chain/releasing.md#bringing-a-release-into-an-enclave).
* [ADR-0006: key management](../decisions/0006-release-artifacts-and-signing.md#key-management): generation, rotation and compromise of the signing key.
* [Design: security and hardening](../design/11-security-and-hardening.md) and [SIEM delivery](../design/08-siem-delivery.md).
* [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md), [Stop, start and restart](stop-start-and-restart.md) and [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md).
