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
| Splunk Enterprise | | | 07 |
| Splunk licence type and expiry (never the key) | | | 07 |
| Splunk Universal Forwarder | | | 06 |
| Splunk Add-on for Microsoft Windows | | | 07 |
| Splunk Add-on for Sysmon | | | 07 |
| Elastic `STACK_VERSION` | | | 05 |
| Elasticsearch image digest | | | 05 |
| Kibana image digest | | | 05 |
| Elastic Agent | | | 06 |
| Docker Engine (Elastic VM) | | | 05 |
| Ubuntu Server (Elastic VM) | 24.04 | | 05 |
| Splunk VM operating system | | | 01 |
| Kali | | | 10 |
| netexec | | | 10 |
| Invoke-AtomicRedTeam | | | 09 |
| powershell-yaml | | | 09 |
| atomic-red-team commit | | | 09 |
| Defender platform / engine (victim, `AMProductVersion` / `AMEngineVersion`) | | | 09 |

## Victim account policy (amendment A3)

The victim's `net accounts` output after `net accounts /lockoutthreshold:0` (runbook 03, B5):
not yet reported. The README Limitations section states that account lockout is off on the
victim.

## Snapshots

| VM | Snapshot | Taken on |
|---|---|---|
| victim | S00-clean-os | |
| victim | S10-telemetry | |
| victim | S20-atomic-ready | |
| Kali | K10-ready | |
| Wazuh | SIEM-ready | |
| Splunk | SIEM-ready | |
| Elastic | SIEM-ready | |
