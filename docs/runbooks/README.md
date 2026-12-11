# Runbooks

A runbook is a page of steps for one job. Pick the job you need and follow its page from top to bottom. Each page is meant to stand on its own, so you can run it without opening another one. Where a page needs background, it links to it under "Related".

## Who runs them

The level 1 admin team runs these runbooks. You are a system admin who knows Linux, systemd and Podman. You may not know wd2l's code. The pages explain why a step matters, so you can tell when something looks wrong.

Call the level 2 engineering team when a runbook says to. Call them too when:

* a "Stop if" line fires and the page's table of causes doesn't explain it;
* a step is marked "Not yet proven" and you need it;
* a record points to damage or tampering, such as a broken audit chain, `digest_mismatch` or a `boundary_anomaly`. Tell the security owner as well, and follow the incident process;
* you are not sure that going on is safe.

Each page ends with a "Call level 2" section. It lists what to send. That is the runbook name and step, and the exact commands and output. Add `journalctl` lines for the unit with a time range. Add the stream id, the host and the version.

## The shape of every page

Every runbook has the same headings, in the same order:

| Heading | What it gives you |
|---|---|
| The top lines | Who runs it, which side and install type it applies to, and which events are at risk |
| When to use it | The trigger, and the page to use instead when this is the wrong one |
| Before you start | Access, values to have in hand, and checks to run first |
| Steps | Numbered steps. Each has the command, what you should see, and when to stop |
| Check it worked | Commands and results that prove the job is done |
| If something goes wrong | Symptom, likely cause and what to do |
| Call level 2 | When to stop, and what to send |
| Related | The design page, the deeper doc and the neighbouring runbooks |

Each page also has a short block of front matter. Its `status` is `stable` when every step has been run. It is `draft` when the page holds a block that starts "Not yet proven". That block says what is unknown. Never run an unproven step on your own: call level 2 first.

A step that differs by install type shows the container (Quadlet) command first and the native RPM command second. A step that differs by side says which host it runs on: the Enclave 1 log server, which runs the sender, or the Enclave 2 receiver host.

## Planned work

| Runbook | Applies to | When you'd use it |
|---|---|---|
| [Stop, start and restart the sender and receiver](stop-start-and-restart.md) | both | Patching, a reboot, new hardware, link work or a settings change. The order that loses no events |
| [Upgrade the sender and receiver](upgrade-the-sender-and-receiver.md) | both | A new release is to be installed, on container or native RPM hosts |
| [Roll back an upgrade](roll-back-an-upgrade.md) | both | An upgrade went wrong and the change record says to go back |
| [Rotate the SIEM token and trust keys](rotate-the-siem-token-and-trust-keys.md) | both | A scheduled or urgent change of the SIEM tokens, the aggregator token or the release verification key |
| [Move a native host to containers](move-a-native-host-to-containers.md) | both | A host changes from the native RPM units to the container (Quadlet) units |

## When something breaks

| Runbook | Applies to | When you'd use it |
|---|---|---|
| [Recover from an unplanned outage](recover-from-an-unplanned-outage.md) | both | A host, a service or the link stopped without a planned window |
| [SIEM unreachable or spool growing](siem-unreachable-or-spool-growing.md) | receiver | The SIEM is down or refusing events, or `hec_spool_files` is above 0 |
| [Free disk space](free-disk-space.md) | both | A disk is filling or full: the capture archive, the spool or the audit files |
| [Replay a time window](replay-a-time-window.md) | both | Gaps are open. Replay the capture archive, or re-send from Enclave 1 |
| [Accept a loss](accept-a-loss.md) | receiver | A gap can never be filled, and the loss is accepted. The tiles then show only new loss |
| [Fix a time sync fault](fix-a-time-sync-fault.md) | both | The time tile is red, or the "WD2L - Time quality" alert fires |

## Routine

| Runbook | Applies to | When you'd use it |
|---|---|---|
| [Daily health check](daily-health-check.md) | both | Every day, to read the dashboard and the health records |
| [Back up and rebuild a host](back-up-and-rebuild-a-host.md) | both | On a schedule, to back up the settings, tokens and state. After a host is lost, to rebuild it |

## Where the detail lives

The runbooks give the steps. The reasons and the full detail are in the other docs.

* [The docs front page](../README.md) and [the design set](../design/README.md): how wd2l works and why.
* [Planned downtime](../operations/planned-downtime.md): the stop and start order, with a diagram.
* [Operations](../operations/operations.md): the health records, the alerts, replay and re-send.
* [State of health](../operations/state-of-health.md): what each dashboard tile means.
* [Deployment guides](../deployment/containers.md): the install of each side, as RPMs or containers.
* [Releasing wd2l](../supply-chain/releasing.md): what a release holds and how to verify it offline.
