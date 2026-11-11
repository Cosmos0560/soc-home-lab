# 00 Lab overview

These runbooks are instructions for the owner. Claude Code wrote them but has no access to any VM
and never runs a command from them. Every command block is preceded by a `Runs on:` line that
names where it runs: `host` (the Windows 11 laptop with VMware Workstation), `victim`, `Kali`,
`Wazuh VM`, `Splunk VM` or `Elastic VM`. A note in brackets after the place says how (for example
"elevated PowerShell").

## How to read these runbooks

- `VERIFY:` marks a command or setting whose exact syntax depends on a product version. Claude
  cannot read vendor documentation (its network access is limited to PyPI), so each marker says
  what to compare against. If the documentation differs, follow the documentation and report the
  difference (see "Reporting a wrong step" below).
- Every runbook ends with "Sources to check": the official pages to compare with.
- Secrets are never written here. Templates use the placeholder `CHANGE_ME`; real values live in
  the VM's local `.env` or in your password manager. Vendor default credentials are not written
  either; the runbooks say "the documented default credentials".
- No file leaves the victim directly (PLAN.md A5, A17): no shared folders, no drag-and-drop, no
  SMB share and no SSH server on the victim, which is only ever an SSH client. Victim telemetry
  reaches the host only through SIEM exports. The few files that must cross (scripts, agent
  configurations, the lab CA, `showdetails.txt`) travel through the SIEM VM that is powered on, in
  a per-transfer `~/xfer/` folder that is deleted afterwards (runbook 03, section B2).
- Every SIEM UI is set to UTC (PLAN.md A10), and every time in `run.yaml` is UTC with `Z`.

## Topology

| VM | Hostname | VMnet10 address | RAM | vCPU | Notes |
|---|---|---|---|---|---|
| host adapter | - | 10.10.56.1 | - | - | Public firewall profile; browser and `scp` |
| Windows 10 victim | `win10-victim` | 10.10.56.10 | 4 GB | 2 | Sysmon, three agents, one running at a time |
| Wazuh (OVA) | `wazuh` | 10.10.56.20 | 8 GB | 4 | manager, indexer, dashboard |
| Splunk | `splunk` | 10.10.56.30 | 8 GB | 4 | existing Ubuntu Server 24.04.4 VM, renamed; Splunk Enterprise is installed by runbook 07 |
| Elastic | `elastic` | 10.10.56.40 | 8 GB | 4 | full clone of the Splunk VM's base OS (runbook 05 verifies it); Elasticsearch and Kibana in Docker |
| Kali | `kali` | 10.10.56.50 | 2 GB | 2 | powered on only for T1110.001 |

The VMware display names of the five VMs are the same neutral names as the hostnames (amendment
A15). The lab Linux user on the Splunk and Elastic VMs is `hasker`. The VMware NAT network
(192.168.35.0/24) is used only in update windows; it is not the home LAN.

Network: VMnet10 is a custom host-only network, 10.10.56.0/24, VMware DHCP off, with the host
adapter on. Every VM has NIC 1 on VMnet10 with a static address (always connected) and NIC 2 on
VMware NAT, disconnected except during an update window. One scenario is the victim plus one SIEM
(plus Kali for T1110.001): 12-14 GB of RAM in total.

## Order of work

Do the runbooks in this order. Each one says which snapshot to take at its end.

1. [01 Network](01-network.md): VMware display names, VMnet10, the second NIC and static
   addresses on the four existing VMs (the Elastic VM's NIC is done in 05), checks.
2. [02 Snapshots](02-snapshots.md): snapshot names and the revert rules used by every runbook.
3. [03 Victim baseline](03-victim-baseline.md): rename, lab accounts, updates, RAM, UTC, then
   (part B) the OpenSSH client check and file transfers, audit policy, PowerShell logging, the SMB
   firewall rule, account lockout; snapshot `S00-clean-os` ends part A.
4. [04 Sysmon](04-sysmon.md): Sysmon with the pinned sysmon-modular configuration.
5. [05 Elastic VM](05-elastic-vm.md): verify the clone, hostname, VMnet10 NIC, disk, Docker
   Engine, Elasticsearch and Kibana with TLS.
6. [07 Splunk](07-splunk.md): install Splunk Enterprise (trial licence), names, index `soclab`,
   receiving, add-ons, licence record.
7. [08 Wazuh](08-wazuh.md): new passwords, UTC, `logall_json`, where custom rules go.
8. [06 Agents](06-agents.md): Wazuh agent, Splunk Universal Forwarder and Elastic Agent on the
   victim, all set to Manual; snapshot `S10-telemetry`. (Done after 07 and 08 because each agent
   needs its SIEM to be ready.)
9. [09 Atomic Red Team](09-atomic.md): Invoke-AtomicRedTeam and pinned atomics, Defender lab
   mode, NAT off; snapshot `S20-atomic-ready`.
10. [10 Kali](10-kali.md): RAM, netexec, the word list, installer ISOs disconnected on every VM;
    snapshot `K10-ready`.
11. [11 Run and export](11-run-and-export.md): the per-run checklist, exports, screenshots,
    `run.yaml`, and the Phase 2 field check.

Record every version, commit, digest and snapshot date in [versions.md](versions.md) (paste the
values in chat; Claude writes them in).

## The scenario loop (Phases 3-5)

Per SIEM batch, so each SIEM boots once:

1. Power on the SIEM VM.
2. For each technique: revert the victim to `S20-atomic-ready`; power it on; start only this
   SIEM's agent; confirm the agent is connected; confirm NAT is disconnected; run the procedure;
   wait for ingestion; check the rule; export events and alerts from the SIEM; take screenshots;
   write `run.yaml` on the host; power the victim off.
3. Power the SIEM off. Next SIEM.

Export before revert: a SIEM VM is reverted only after its evidence is on the host.

## Reporting a wrong step

When a step fails or the documentation says something else, report in chat:

- the runbook number and the step (for example "05, step 6");
- what you ran, and the exact error text with any secret, user name or private value removed;
- what you did instead, if something worked.

Claude then fixes the runbook in the same phase and records the change. Never paste a password,
API key, enrollment password, licence key or `.env` content into chat.

## Sources to check

- VMware Workstation Pro documentation (virtual networking, snapshots, VMware Tools time
  synchronisation): https://techdocs.broadcom.com/
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
