# Lab versions

Filled in by Claude from the values the owner pastes in chat during Phase 2 (PLAN.md section 4).
Every version quoted elsewhere in the documentation comes from this table or from
`pyproject.toml`. "Not reported" means the owner gave no value; the owner accepted that for closing
Phase 2 (2026-12-26). Values recorded on 2026-12-26 are the owner's report of sittings 2-9 or the
output files the owner put in `inbox/_facts/`; dates are the owner's local dates. Nothing here was
checked by Claude inside a VM. The runbook named in the last column says which command prints the
value.

| Component | Version / identifier | Recorded on | Runbook |
|---|---|---|---|
| VMware Workstation | Pro 26H1, version 26.0.0.25388281 | 2026-11-14 | 01 |
| Windows 10 victim (build) | Windows 10 Pro, build 19045.6466 | 2026-12-26 | 03 |
| Sysmon | 15.22 (an older 15.21 with an unknown configuration was found and removed first) | 2026-12-26 | 04 |
| sysmon-modular commit | `16b1ca42cfb194cddcc2179085298428e432a29d`; `lsass` is in a ProcessAccess include | 2026-12-26 | 04 |
| `sysmonconfig.xml` sha256 | `C83396E5FE99DE62FB9CFD95E914F187B04294B83345895E81216C07250EA49E` | 2026-12-26 | 04 |
| sysmon-modular licence (as read by the owner) | MIT (file `license.md`) | 2026-12-26 | 04 |
| Wazuh manager (OVA) | 4.14.7 (rc1); jq 1.8.1 | 2026-12-26 | 08 |
| Wazuh agent | 4.14.7; MSI 5935104 bytes, sha256 `E967F36B75589D6210244FD58239C7021FA53A77C38D92315C3B3BD115002EDE` | 2026-12-26 | 06 |
| Splunk Enterprise (as found, removed by runbook 07, section 2) | 9.3.0 | 2026-11-12 | 07 |
| Splunk Enterprise (reinstalled) | 10.6.2.5, build b07ce3b48d58; runs as `splunk`; whether it was the newest release on that day: not reported | 2026-12-26 | 07 |
| Splunk licence type (recorded once, A14) | Free, for the whole project; active on the reinstalled version | 2026-12-26 | 07 |
| Splunk VM firewall check (victim cannot reach 8000 or 8089, A15) | from the victim: 8000 False, 8089 False, 9997 True, 22 True; from the host: 8000 True, 8089 True | 2026-12-26 | 07 |
| Splunk Universal Forwarder | 10.6.2.5; MSI 398303232 bytes, sha256 `711F56B2DEDBC7EF3E517FCA25FB29DF1390EFD8C0CFC17A40592414881B268D` | 2026-12-26 | 06 |
| Splunk Universal Forwarder: reason for this version (A16) | its requirements list Windows 10 x64 and it equals the indexer version (the download page offered 10.9.0.3) | 2026-12-26 | 06 |
| Splunk Add-on for Microsoft Windows | 12.0.0 | 2026-12-26 | 07 |
| Splunk Add-on for Sysmon | 5.0.2 | 2026-12-26 | 07 |
| Elastic `STACK_VERSION` | 9.5.6 | 2026-12-26 | 05 |
| Elasticsearch image digest | `sha256:79b4f1de4c15e6eca824723086a51e5934406d614d410cc11be77748cafac537` | 2026-12-26 | 05 |
| Kibana image digest | `sha256:c7ed45da5c3cfea020fc6c99ce027f4d21d19dab330379c5115d5eb95f6ecebc` | 2026-12-26 | 05 |
| Elastic Agent | 9.5.6, standalone; zip 241103182 bytes, sha256 `557DA4391B0766F9E7F7213F06AF01E43F327007D2DB7B483E4894113E65B9EC` | 2026-12-26 | 06 |
| Docker Engine (Elastic VM) | 29.9.3; Compose v5.7.1; containerd 2.4.2 | 2026-12-26 | 05 |
| Elastic integrations | Windows 3.13.1, System 3.5.0, Synthetics 1.8.0, Elastic Defend 9.5.0 (assets only) | 2026-12-26 | 05 |
| Elastic prebuilt rules | 9.5.10: 2191 rules, all disabled (two were enabled by default and were disabled) | 2026-12-26 | 05 |
| `open-vm-tools` (Elastic VM) | 13.0.10 | 2026-12-26 | 05 |
| Ubuntu Server (Elastic VM) | 24.04.5 (full clone of the Splunk VM, Splunk removed, A17) | 2026-11-12 | 05 |
| Splunk VM operating system | Ubuntu Server 24.04.5 | 2026-12-26 | 01 |
| Wazuh VM operating system (`/etc/os-release`) | Amazon Linux 2023 (`PRETTY_NAME` "Amazon Linux 2023.12.20260706") | 2026-11-14 | 01 |
| Kali | 2026.2 (rolling) | 2026-11-14 | 10 |
| netexec | 1.5.1, installed with apt (`/usr/bin/nxc`) | 2026-11-14 | 10 |
| Invoke-AtomicRedTeam | 2.3.0 | 2026-12-26 | 09 |
| powershell-yaml | 0.4.12 | 2026-12-26 | 09 |
| atomic-red-team commit | `145712bc6e89d567245eb3219459e09f7cd8db16` (the newest commit with a verified signature on that day; a newer one was an unsigned docs-generator commit); zip sha256 `C7AB3829DD3A7E2567248EB72128E15E4C16442BD022B88CE11E43DD53DF6AEE`; 354 technique folders | 2026-12-26 | 09 |
| Defender platform / engine (victim, `AMProductVersion` / `AMEngineVersion`) | 4.18.26100.4 / 1.1.26110.10; the same at `S20-atomic-ready` and in the Splunk and Elastic field checks | 2026-12-26 | 09 |

## Lab facts reported by the owner (pre-lab inspection, amendment A13)

Recorded on 2026-11-12 from the owner's report before sitting 1, updated on 2026-11-14 from the
sitting 1 report and on 2026-12-26 from the VMware settings files the owner read on the
host; nothing here was checked by Claude. NAT addresses are not recorded: they change and are not
lab addresses.

| VM | Role | OS | Hostname | RAM | vCPU | Disk | Hardware compatibility | Pre-project snapshots |
|---|---|---|---|---|---|---|---|---|
| Kali | attacker, T1110.001 only | Kali 2026.2 (rolling) | `kali` (renamed by the owner in sitting 1) | 8 GB as found; 6144 MB (S1-5) | 4 | 150 GB | 22 | `before-soc-home-lab` |
| Windows 10 victim | victim | Windows 10 Pro, build 19045.6466 | `win10-victim` (renamed in sitting 2) | 6144 MB | 4 | 60 GB NVMe | 22 | `before-soc-home-lab` |
| Wazuh | SIEM | Wazuh 4.14.7 OVA on Amazon Linux 2023 | `wazuh-server` | 8 GB | 4 | 50 GB | 7, kept as is (A20) | `before-soc-home-lab` |
| Splunk | SIEM | Ubuntu Server 24.04.5 | `splunk-server` (kept, A18) | 8 GB | 4 | 80 GB; root LV extended to about 77 GB | 22 | `splunk-free-ready` (`before-soc-home-lab` no longer exists here) |
| Elastic | SIEM | Ubuntu Server 24.04.5 | `elastic-siem` (kept, A18) | 8 GB | 4 | 80 GB; root LV about 77 GB, 66 GB free; 4 GB swap | 22 | `base-os-installed` |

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
| VMware display names contain no earlier course name | confirmed: none contains one (A18) | owner report, 2026-12-26 |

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
| Ping results | host to .20 and .30: reply; Kali to .20 and .30: reply; victim to .30: reply. Tested later: see "Sittings 2-9" below |
| Splunk VM `ufw` | was inactive with no rules; now default deny incoming, allow outgoing, and five rules: 9997/tcp from 10.10.56.10; 8000/tcp and 8089/tcp from 10.10.56.1; 22/tcp from 10.10.56.1 and 10.10.56.10 |
| Splunk Web from the host | port 8000 on 10.10.56.30: `True`; port 8000 on the VM's NAT address: `False` |
| Splunk Web and management port from the victim | not reported in sitting 1; both closed when checked later (first table) |
| Splunk | still 9.3.0, Free; reinstalled in sitting 6 (first table) |
| Installer ISOs (A25) | disconnected on the victim and Kali; the other VMs: see "Sittings 2-9" below |
| Snapshots after sitting 1 | working snapshot `tmp-sitting1-net` (see "Snapshots") |
| Time taken | about 4.5 h including troubleshooting (2-2.5 h planned) |

## Sittings 2-9: the lab as built (2026-11-14 to 2026-12-26)

From the owner's reports and the files in `inbox/_facts/`; nothing here was checked by Claude.

| Fact | Value |
|---|---|
| SMB from Kali to the victim (A1) | Kali to victim, TCP 445: open; Splunk VM to victim, TCP 445: timed out |
| Inbound to the victim | allowed only from Kali on TCP 445 |
| Ping rows with .40 | Elastic to Splunk: reply; host to .40: reply, TTL 64 |
| No default route with NAT disconnected | Splunk, Wazuh and Kali: `ip route` showed no default route; Elastic, Splunk and Wazuh: `ping 1.1.1.1` gave "Network is unreachable" |
| `optional: true` | the Splunk and Elastic VMs booted with NAT disconnected and were reachable over SSH on VMnet10; the boot time was not measured |
| Elastic stack | `mlockall` true; heap 2147483648 bytes; cluster green, 1 node; ports bound only to 10.10.56.40 |
| Elastic compose file on the VM | sha256 `e9fac14f1bcdc0dc0b9d7f015eb679959ba7e17b855530c49cad241bd3918f23`, equal to `lab/elastic/docker-compose.yml` |
| Time source, all four Linux VMs (Kali, Elastic, Splunk, Wazuh) | NTP off, VMware time sync on |
| Kali access | SSH enabled at boot; the 20-line word list is in the home of `kali` |
| CD/DVD drives, "Connect at power on" | off on all five VMs. Device type: physical drive on Kali, `atapi-cdrom` on Wazuh, still an ISO image (not connected) on the victim, Splunk and Elastic VMs |

### Values reported after the Phase 2 report (2026-12-26)

Owner report, from the owner's notes; nothing here was checked by Claude.

| Fact | Value |
|---|---|
| Elastic VM clone check (runbook 05, step 1a) | machine-id, SSH host key fingerprint and MAC address all differ from the Splunk VM; host name `elastic-siem`; no "splunk" in `/etc/hosts`; `/opt` empty; no `splunk` user |
| Elastic VM disk | root file system 77 GB; volume group free space (`VFree`) 0 |
| Victim OpenSSH (runbook 03, B1) | client `Installed`, server `NotPresent`, no `sshd` service |
| Transfer of `audit-policy.ps1` and `powershell-logging.ps1` | SHA-256 equal on host and victim |
| Splunk VM SSH fingerprint | the same on the host, the victim and the VM |
| Splunk download | SHA-512 check matched |
| Splunk first start | `user-seed.conf` gone afterwards; `splunkd` runs as `splunk` |
| Defender during the atomics download | nothing quarantined (`Get-MpThreatDetection` count 0) |

Known state, recorded and not fixed in Phase 2:

- `S00-clean-os` and the earlier victim snapshots still contain an old Wazuh agent from an earlier
  course. It was found and removed in runbook 06.
- The Wazuh field check ran in an elevated PowerShell; the other two did not (each `run.yaml` says
  so).
- The victim had a third adapter (VMnet2, another lab). It is not part of this project and was
  removed before the field checks; all three field checks started from the same `S20-atomic-ready`.
- Real-time protection comes back after every boot of the victim, so lab mode is applied again at
  the start of every run (runbooks 09 and 11).
- Account lockout is off on the victim, so event 4740 never occurs.

## Victim account policy (amendment A3)

The victim's `net accounts` output after `net accounts /lockoutthreshold:0` (runbook 03, B6), as
reported on 2026-12-26. The README Limitations section states that account lockout is off on the
victim.

| Setting | Value |
|---|---|
| Force user logoff how long after time expires? | Never |
| Minimum password age (days) | 0 |
| Maximum password age (days) | 42 |
| Minimum password length | 0 |
| Length of password history maintained | None |
| Lockout threshold | Never |
| Lockout duration (minutes) | 10 |
| Lockout observation window (minutes) | 10 |
| Computer role | WORKSTATION |

## Snapshots

Pre-project baselines (not PLAN.md D12 snapshots; no runbook reverts to them):

| VMs | Snapshot | Taken on |
|---|---|---|
| Kali, victim, Wazuh | `before-soc-home-lab` | 2026-11-11 |
| Splunk | `before-soc-home-lab` | no longer exists |
| Splunk | `splunk-free-ready` | 2026-11-12 |
| Elastic | `base-os-installed` | 2026-11-12 |

Project snapshots (PLAN.md D12). The SIEM snapshots are named `siem-ready`, in lower case, in
VMware:

| VM | Snapshot | Taken on |
|---|---|---|
| victim | S00-clean-os | 2026-11-14 |
| victim | S10-telemetry | 2026-12-26 |
| victim | S20-atomic-ready | 2026-12-26 |
| Kali | K10-ready | 2026-12-26 |
| Wazuh | SIEM-ready | 2026-12-26 (retaken with the project's rules installed) |
| Splunk | SIEM-ready | 2026-12-26 (retaken with the project's rules installed) |
| Elastic | SIEM-ready | 2026-12-26 (retaken with the project's rules installed) |

The SIEM snapshots that these three replace are named `siem-ready-old`. Each new one has booted since.

The working snapshot `tmp-sitting1-net` (2026-11-14) was kept on Kali, the victim, Splunk and
Wazuh, although working snapshots are normally deleted (D12).
