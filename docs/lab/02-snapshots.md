# 02 Snapshots

Every run must start from the same state, and only the agent of the SIEM under test may run
(PLAN.md D12). Snapshots make both true. Take and revert them in VMware Workstation (VM ->
Snapshot -> Take Snapshot / Snapshot Manager).

## Names

| VM | Snapshot | Contents | Taken in |
|---|---|---|---|
| victim | `S00-clean-os` | renamed host, lab accounts, original account removed, updates done, 6 GB RAM, UTC time zone, no ISO attached | runbook 03 |
| victim | `S10-telemetry` | audit policy, PowerShell logging, firewall rule, lockout policy, Sysmon, three agents installed and set to Manual, all stopped | runbook 06 |
| victim | `S20-atomic-ready` | Invoke-AtomicRedTeam, pinned atomics, Defender lab mode, NAT disconnected | runbook 09 |
| Kali | `K10-ready` | host name and account `kali`, netexec, the word list without the lab password | runbook 10 |
| Wazuh, Splunk, Elastic | `SIEM-ready` | ingestion from the victim works (Phase 2); retaken in Phase 3 after the project's rules are installed | runbooks 05, 07, 08 |

Write each snapshot's date in [versions.md](versions.md) (paste it in chat). In VMware the SIEM
snapshots are named `siem-ready`, in lower case; the runbooks write `SIEM-ready` for them.

Pre-project baselines (amendment A13): `before-soc-home-lab` exists on Kali, the victim and the
Wazuh VM (it no longer exists on the Splunk VM); `splunk-free-ready` on the Splunk VM; `base-os-installed` on the Elastic
VM. They are recorded in `versions.md` as baselines. They are not part of the scheme
above, and no runbook reverts to them or builds on them.

## Rules

1. Take snapshots with the VM powered off. A powered-off snapshot is smaller, and a revert then
   boots the VM, so VMware Tools sets the clock from the host at boot. A snapshot with memory
   restores the clock of the moment it was taken, and the first minutes after a revert would
   carry wrong timestamps (PLAN.md D26).
2. Every run starts by reverting the victim to `S20-atomic-ready`. Real-time protection comes back
   at every boot, so lab mode is applied again after the revert (runbook 11, section 2).
3. Never take a snapshot of the victim after an attack has run in it.
4. Export before revert: a SIEM VM is reverted only after the run's events, alerts and
   screenshots are on the host in `inbox/`. Reverting first destroys the evidence.
5. Revert a SIEM VM to `SIEM-ready` only when a previous batch left data you do not want in the
   next one; otherwise keep it running across a batch.
6. When a runbook step changes a VM that already has a later snapshot (for example a fix to the
   victim after `S20-atomic-ready` exists), go back to the earliest snapshot the change belongs
   to, apply it, and retake every later snapshot in order. Delete the old ones only after the new
   ones work. Record the new dates.
7. Kali is reverted to `K10-ready` after every T1110.001 run, which also removes the lab password
   that was appended to its copy of the word list (runbook 10).

## Sources to check

- VMware Workstation Pro, taking and reverting snapshots: https://techdocs.broadcom.com/
