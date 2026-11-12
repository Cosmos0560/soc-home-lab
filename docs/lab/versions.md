# Lab versions

Filled in by Claude from the values the owner pastes in chat during Phase 2 (PLAN.md section 4).
Every version quoted elsewhere in the documentation comes from this table or from
`pyproject.toml`. Empty cells are not yet reported. The runbook named in the last column says
which command prints the value.

| Component | Version / identifier | Recorded on | Runbook |
|---|---|---|---|
| VMware Workstation | | | 01 |
| Windows 10 victim (build) | | | 03 |
| Sysmon | | | 04 |
| sysmon-modular commit | | | 04 |
| `sysmonconfig.xml` sha256 | | | 04 |
| sysmon-modular licence (as read by the owner) | | | 04 |
| Wazuh manager (OVA) | 4.14.7 | | 08 |
| Wazuh agent | | | 06 |
| Splunk Enterprise (as found, removed by runbook 07, section 2) | 9.3.0 | 2026-11-12 | 07 |
| Splunk Enterprise (reinstalled, current release) | | | 07 |
| Splunk licence type (recorded once, A14) | Free, for the whole project | 2026-11-12 | 07 |
| Splunk VM firewall check (victim cannot reach 8000 or 8089, A15) | | | 07 |
| Splunk Universal Forwarder | | | 06 |
| Splunk Universal Forwarder: reason for this version (A16) | | | 06 |
| Splunk Add-on for Microsoft Windows | | | 07 |
| Splunk Add-on for Sysmon | | | 07 |
| Elastic `STACK_VERSION` | | | 05 |
| Elasticsearch image digest | | | 05 |
| Kibana image digest | | | 05 |
| Elastic Agent | | | 06 |
| Docker Engine (Elastic VM) | | | 05 |
| Ubuntu Server (Elastic VM) | 24.04.5 (full clone of the Splunk VM, Splunk removed, A17) | 2026-11-12 | 05 |
| Splunk VM operating system | Ubuntu Server 24.04.5 | 2026-11-12 | 01 |
| Wazuh VM operating system (`/etc/os-release`) | | | 01 |
| Kali | | | 10 |
| netexec | | | 10 |
| Invoke-AtomicRedTeam | | | 09 |
| powershell-yaml | | | 09 |
| atomic-red-team commit | | | 09 |
| Defender platform / engine (victim, `AMProductVersion` / `AMEngineVersion`) | | | 09 |

## Lab facts reported by the owner (pre-lab inspection, amendment A13)

Recorded on 2026-11-12 from the owner's report before sitting 1; nothing here was checked by
Claude. This replaces the report of 2026-11-11. NAT addresses are not recorded: they change and
are not lab addresses.

| VM | Role | OS | Hostname | RAM | vCPU | Disk | Hardware compatibility | Pre-project snapshots |
|---|---|---|---|---|---|---|---|---|
| Kali | attacker, T1110.001 only | Kali (release not yet reported) | not yet reported (sitting 1) | 8 GB as found; 3 GB for the runs (A20) | 4 as found; 2 for the runs | 150 GB | not reported | `before-soc-home-lab` |
| Windows 10 victim | victim | Windows 10 (build not yet reported) | renamed to `win10-victim` in runbook 03 | 6.1 GB as found; exactly 6 GB (A20) | 4 as found; 2-4 | 60 GB | not reported | `before-soc-home-lab` |
| Wazuh | SIEM | Wazuh 4.14.7 OVA (`/etc/os-release` not yet reported) | not yet reported (sitting 1) | 8 GB | 4 | 50 GB | 6.5-7.x, kept as is (A20) | `before-soc-home-lab` |
| Splunk | SIEM | Ubuntu Server 24.04.5 | `splunk-server` (kept, A18) | 8 GB | 4 | 80 GB; root LV extended to about 77 GB | not reported | `before-soc-home-lab`, `splunk-free-ready` |
| Elastic | SIEM | Ubuntu Server 24.04.5 | `elastic-siem` (kept, A18) | 8 GB | 4 | 80 GB; root LV about 77 GB, 66 GB free; 4 GB swap | not reported | `base-os-installed` |

| Fact | Value | Source |
|---|---|---|
| Network as found | all VMs on VMware NAT only, DHCP; VMnet10 does not exist yet | owner report |
| VMware NAT subnet | 192.168.35.0/24 (VMware's NAT, not the home LAN; not denylisted; the sanitizer redacts it as a non-lab address) | owner report |
| Splunk VM as found | Splunk Enterprise 9.3.0 in `/opt/splunk`, boot-start, Free licence group, instrumentation off, no indexed data | owner report |
| Splunk 9.3 support | end of support 2026-07-24; 9.3.0 is the first, unpatched release of the line (the reason for the reinstall, A14) | owner report |
| Elastic VM | full clone of the Splunk VM; Splunk fully removed (`/opt` empty, no `splunk` user or group); new machine-id, SSH host keys and MAC; UTC with NTP synchronised; Docker and Elastic not installed; verified in runbook 05, step 1a | owner report |
| Lab Linux user, Splunk and Elastic VMs | `hasker` (lab-only account) | owner report |
| Login users of the Wazuh VM and Kali | not yet reported (sitting 1; added to the sanitizer allowlist in Phase 2b, A19) | |
| Ubuntu release policy | both Ubuntu VMs stay on 24.04.x; no `do-release-upgrade` to 26.04 (A22) | owner decision |
| VMware display names contain no earlier course name | not yet confirmed (sitting 1, A18) | |

## Victim account policy (amendment A3)

The victim's `net accounts` output after `net accounts /lockoutthreshold:0` (runbook 03, B6):
not yet reported. The README Limitations section states that account lockout is off on the
victim.

## Snapshots

Pre-project baselines (not PLAN.md D12 snapshots; no runbook reverts to them). The dates are not
yet reported.

| VMs | Snapshot | Taken on |
|---|---|---|
| Kali, victim, Wazuh, Splunk | `before-soc-home-lab` | |
| Splunk | `splunk-free-ready` | |
| Elastic | `base-os-installed` | |

Project snapshots (PLAN.md D12):

| VM | Snapshot | Taken on |
|---|---|---|
| victim | S00-clean-os | |
| victim | S10-telemetry | |
| victim | S20-atomic-ready | |
| Kali | K10-ready | |
| Wazuh | SIEM-ready | |
| Splunk | SIEM-ready | |
| Elastic | SIEM-ready | |
