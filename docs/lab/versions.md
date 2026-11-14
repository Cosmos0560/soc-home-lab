# Lab versions

Filled in by Claude from the values the owner pastes in chat during Phase 2 (PLAN.md section 4).
Every version quoted elsewhere in the documentation comes from this table or from
`pyproject.toml`. Empty cells are not yet reported. The runbook named in the last column says
which command prints the value.

| Component | Version / identifier | Recorded on | Runbook |
|---|---|---|---|
| VMware Workstation | Pro 26H1, version 26.0.0.25388281 | 2026-11-14 | 01 |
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
| Wazuh VM operating system (`/etc/os-release`) | Amazon Linux 2023 (`PRETTY_NAME` "Amazon Linux 2023.12.20260706") | 2026-11-14 | 01 |
| Kali | 2026.2 (rolling) | 2026-11-14 | 10 |
| netexec | 1.5.1, installed with apt (`/usr/bin/nxc`) | 2026-11-14 | 10 |
| Invoke-AtomicRedTeam | | | 09 |
| powershell-yaml | | | 09 |
| atomic-red-team commit | | | 09 |
| Defender platform / engine (victim, `AMProductVersion` / `AMEngineVersion`) | | | 09 |

## Lab facts reported by the owner (pre-lab inspection, amendment A13)

Recorded on 2026-11-12 from the owner's report before sitting 1 and updated on 2026-11-14 from
the sitting 1 report; nothing here was checked by Claude. NAT addresses are not recorded: they
change and are not lab addresses.

| VM | Role | OS | Hostname | RAM | vCPU | Disk | Hardware compatibility | Pre-project snapshots |
|---|---|---|---|---|---|---|---|---|
| Kali | attacker, T1110.001 only | Kali 2026.2 (rolling) | `kali` (renamed by the owner in sitting 1) | 8 GB as found; 6 GB kept (S1-5) | 4 as found; not reported since | 150 GB | not reported | `before-soc-home-lab` |
| Windows 10 victim | victim | Windows 10 (build not yet reported) | renamed to `win10-victim` in runbook 03 (sitting 2) | 6144 MB (sitting 1) | 4 | 60 GB NVMe | not reported | `before-soc-home-lab` |
| Wazuh | SIEM | Wazuh 4.14.7 OVA on Amazon Linux 2023 | `wazuh-server` | 8 GB | 4 | 50 GB | 6.5-7.x, kept as is (A20) | `before-soc-home-lab` |
| Splunk | SIEM | Ubuntu Server 24.04.5 | `splunk-server` (kept, A18) | 8 GB | 4 | 80 GB; root LV extended to about 77 GB | not reported | `before-soc-home-lab`, `splunk-free-ready` |
| Elastic | SIEM | Ubuntu Server 24.04.5 | `elastic-siem` (kept, A18) | 8 GB | 4 | 80 GB; root LV about 77 GB, 66 GB free; 4 GB swap | not reported | `base-os-installed` |

| Fact | Value | Source |
|---|---|---|
| Network as found (before sitting 1) | all VMs on VMware NAT only, DHCP; VMnet10 did not exist | owner report |
| VMware NAT subnet | 192.168.35.0/24 (VMware's NAT, not the home LAN; not denylisted; the sanitizer redacts it as a non-lab address) | owner report |
| Splunk VM as found | Splunk Enterprise 9.3.0 in `/opt/splunk`, boot-start, Free licence group, instrumentation off, no indexed data | owner report |
| Splunk 9.3 support | end of support 2026-07-24; 9.3.0 is the first, unpatched release of the line (the reason for the reinstall, A14) | owner report |
| Elastic VM | full clone of the Splunk VM; Splunk fully removed (`/opt` empty, no `splunk` user or group); new machine-id, SSH host keys and MAC; UTC with NTP synchronised; Docker and Elastic not installed; verified in runbook 05, step 1a | owner report |
| Lab Linux user, Splunk and Elastic VMs | `hasker` (lab-only account) | owner report |
| Login user of the Wazuh VM | `wazuh-user` (the owner replaced its default password in sitting 1; on the sanitizer allowlist, S1-3) | owner report, sitting 1 |
| Lab account on Kali | `kali`, a separate lab-only account with the same groups as the owner's personal account, which is never recorded (S1-4; on the sanitizer allowlist, S1-3) | owner decision |
| Ubuntu release policy | both Ubuntu VMs stay on 24.04.x; no `do-release-upgrade` to 26.04 (A22) | owner decision |
| VMware display names contain no earlier course name | not yet confirmed (not in the sitting 1 report, A18) | |

## Sitting 1: lab network as built (2026-11-14)

From the owner's report of sitting 1 (run step by step with an advisor); nothing here was checked
by Claude. The working commands are in runbooks 01, 07 (section 1) and 10.

| Fact | Value |
|---|---|
| Host | ThinkPad T14s Gen 5, 32 GB |
| VMnet10 | host-only, local DHCP off, subnet 10.10.56.0/24, host virtual adapter connected (10.10.56.1) |
| Adapter order on every configured VM | first adapter NAT (DHCP), second adapter VMnet10 (static, no gateway) |
| Victim interfaces | `Ethernet0` NAT, `Ethernet1` VMnet10 with 10.10.56.10; a PersistentStore copy with `AddressState : Invalid` is normal |
| Wazuh VM interfaces | systemd-networkd (NetworkManager inactive); `eth0` NAT through `/etc/systemd/network/20-eth0.network`; `eth1` VMnet10 with 10.10.56.20 through `10-eth1.network` |
| Wazuh VM TTL | `net.ipv4.ip_default_ttl = 127`: its ping replies show TTL 127; the owner checked the MAC address with `arp -a` |
| Splunk VM interfaces | `ens33` NAT (cloud-init's `/etc/netplan/50-cloud-init.yaml`, untouched); `ens37` VMnet10 with 10.10.56.30 through `/etc/netplan/60-vmnet10.yaml` |
| Kali interfaces | NetworkManager; `eth0` NAT; `eth1` VMnet10 with 10.10.56.50 (connection `vmnet10`) |
| Elastic VM | unchanged, NAT adapter only; its VMnet10 adapter is sitting 4 (runbook 05, step 1b) |
| Host network profile | `Get-NetConnectionProfile` on the host lists only the Wi-Fi adapter; the VMnet10 adapter has no profile (S1-1) |
| Host reachable from the lab? | no: from the victim, `Test-NetConnection 10.10.56.1` on ports 445 and 135 gave `TcpTestSucceeded : False`, and a ping timed out; no host rule was needed |
| Isolation check | victim with its NAT adapter disconnected: `ping 1.1.1.1` gave "General failure", `ping 10.10.56.30` answered |
| Ping results | host to .20 and .30: reply; Kali to .20 and .30: reply; victim to .30: reply. Not tested yet: inbound to the victim, and every row with .40 (sitting 4) |
| Splunk VM `ufw` | was inactive with no rules; now default deny incoming, allow outgoing, and five rules: 9997/tcp from 10.10.56.10; 8000/tcp and 8089/tcp from 10.10.56.1; 22/tcp from 10.10.56.1 and 10.10.56.10 |
| Splunk Web from the host | port 8000 on 10.10.56.30: `True`; port 8000 on the VM's NAT address: `False` |
| Splunk Web and management port from the victim | not reported (runbook 07, section 7) |
| Splunk | still 9.3.0, Free; the reinstall (A14) stays in sitting 6 |
| Installer ISOs (A25) | disconnected on the victim and Kali; Splunk and Elastic still to do; Wazuh not reported |
| Hardware compatibility of the victim, Splunk and Elastic VMs | not reported |
| Boot check for `optional: true` on the Splunk VM | not reported |
| Snapshots after sitting 1 (`K10-ready`, working snapshots) | to be confirmed by the owner in sitting 2 |
| Time taken | about 4.5 h including troubleshooting (2-2.5 h planned) |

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
