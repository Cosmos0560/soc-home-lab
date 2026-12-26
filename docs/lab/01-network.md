# 01 Network: VMnet10 and two NICs per VM

Goal (PLAN.md D10): a host-only network `VMnet10`, 10.10.56.0/24, no VMware DHCP, with the host
adapter on 10.10.56.1. Every lab VM has two NICs (amendment A21): one on VMnet10 with a static
address and no gateway, always connected; one on VMware NAT with DHCP (192.168.35.0/24),
connected only in update windows. Attack runs then never have a route to the internet or the home
LAN. 192.168.35.0/24 is VMware's NAT network, not the home LAN; NAT addresses change and are not
recorded anywhere.

Status: the owner ran this runbook in sitting 1 on 2026-11-14 for the victim, Wazuh, Splunk and
Kali. The commands below are the ones that worked there; where a step is still open, it says so.

| VM | Hostname | VMnet10 address | NAT interface | VMnet10 interface |
|---|---|---|---|---|
| host adapter | - | 10.10.56.1 | - | `VMware Network Adapter VMnet10` |
| victim | `win10-victim` (set in runbook 03) | 10.10.56.10 | `Ethernet0` | `Ethernet1` |
| Wazuh | `wazuh-server` | 10.10.56.20 | `eth0` | `eth1` |
| Splunk | `splunk-server` (kept, amendment A18) | 10.10.56.30 | `ens33` | `ens37` |
| Elastic | `elastic-siem` (kept, amendment A18) | 10.10.56.40 | read in runbook 05 | read in runbook 05 |
| Kali | `kali` | 10.10.56.50 | `eth0` | `eth1` |

No VMnet10 address has a gateway or a DNS server. As built, the first adapter of each VM (the one
it already had) stays on NAT and the added second adapter is the VMnet10 one. In VMware's menus
the NAT adapter is therefore "Network Adapter" and the VMnet10 adapter is "Network Adapter 2".

This runbook covers the four VMs other than Elastic: the victim, Wazuh, Splunk and Kali
(amendment A24). The Elastic VM's VMnet10 NIC and static address 10.10.56.40 are configured in
runbook [05](05-elastic-vm.md), step 1b, which also runs the ping-matrix rows for 10.10.56.40.
Until then the matrix below shows no reply from .40.

Rule for every small configuration file in these runbooks (owner decision S1-6): write it with
`printf '%s\n' 'line' 'line' ...` (one argument per line, no escapes inside the lines) or as
one-line flow-style YAML. Typed heredocs, `\n` escapes inside a string and multi-line indented
YAML all produced broken files in sitting 1 (a missing line, a mistyped escape, lost
indentation).

## 0. As found (amendments A18, A19, A21)

As the owner found the lab: all VMs on VMware NAT only (192.168.35.0/24, DHCP), no VMnet10. These
commands read the values that decided the recipes below:

Runs on: Wazuh VM
```bash
hostname
whoami
cat /etc/os-release
systemctl is-active NetworkManager systemd-networkd
```

Runs on: Kali
```bash
hostname
whoami
cat /etc/os-release
systemctl is-active NetworkManager systemd-networkd
```

Reported in sitting 1: the Wazuh VM is Amazon Linux 2023, host name `wazuh-server`, login user
`wazuh-user`, with systemd-networkd active and NetworkManager inactive; Kali uses NetworkManager.
Both host names and the lab users are on the sanitizer allowlist (owner decision S1-3). A host
name or user that is a private word is never pasted in chat or written here.

## 1. Create VMnet10 (host)

In VMware Workstation: Edit -> Virtual Network Editor -> Change Settings (needs administrator
rights) -> Add Network -> `VMnet10`. Then set:

- Host-only;
- "Connect a host virtual adapter to this network": on;
- "Use local DHCP service to distribute IP address to VMs": off;
- Subnet IP `10.10.56.0`, subnet mask `255.255.255.0`.

VMware gives the host adapter the `.1` address of the subnet. Check it:

Runs on: host (PowerShell)
```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like "10.10.56.*" | Format-Table InterfaceAlias, IPAddress, PrefixLength
```

Expected: one line, `VMware Network Adapter VMnet10`, `10.10.56.1`, prefix 24.

## 2. The host is not reachable from the lab (owner decision S1-1)

VMware host-only adapters get no Windows network profile:

Runs on: host (PowerShell)
```powershell
Get-NetConnectionProfile
```

In sitting 1 this listed only the Wi-Fi adapter, so the VMnet10 adapter cannot be set to the
Public profile. The control is instead that lab VMs cannot open connections to the host, and it
is checked directly, from the victim, once the victim has its address (section 4):

Runs on: victim (PowerShell)
```powershell
Test-NetConnection 10.10.56.1 -Port 445
Test-NetConnection 10.10.56.1 -Port 135
ping 10.10.56.1
```

Expected, and seen in sitting 1: `TcpTestSucceeded : False` twice, and the ping times out. The
browser and `scp` from the host are outbound and keep working. No host rule was needed.

Only if one of the two port checks returns `True`: add this rule on the host, then repeat the
checks.

Runs on: host (Administrator PowerShell)
```powershell
New-NetFirewallRule -DisplayName "soc-home-lab: block VMnet10 inbound" -Direction Inbound -RemoteAddress 10.10.56.0/24 -Action Block
```

Repeat the three checks after a Windows feature update or a VMware Workstation upgrade on the
host.

## 3. VMware display names, then two NICs on each of the four VMs (host, VM powered off)

Look at the VMware display name of all five VMs (the library list and each VM's tab). None may
contain an earlier course name (amendment A18). If one does, change it: right-click the VM in the
library -> Settings -> Options -> General -> Virtual machine name; write the old display name
into `.local/denylist.txt` on the host (never in the repository or in chat). Confirmed by the
owner on 2026-12-26: no display name contains one. The host names inside the VMs:
`splunk-server` and `elastic-siem` are kept, the Wazuh VM is `wazuh-server` as shipped, Kali was
renamed to `kali` in sitting 1 (runbook 10), and the victim is renamed in runbook 03.

VERIFY: the place of "Virtual machine name" against the VMware Workstation Pro documentation for
your Workstation version.

For each of the four VMs (victim, Wazuh, Splunk, Kali), in VM -> Settings:

- Network Adapter (the existing one): stays on NAT.
- Network Adapter 2 (Add -> Network Adapter): Custom: `VMnet10`; "Connect at power on" on.

The Wazuh OVA keeps its hardware compatibility (6.5-7.x, amendment A20): do not accept an offer
to upgrade the virtual hardware when you add the adapter. Note each adapter's MAC address
(Network Adapter -> Advanced) to tell the interfaces apart inside the guest. Never write a MAC
address into the repository.

NAT is connected only in an update window. To close the window while the VM runs: VM -> Removable
Devices -> Network Adapter -> Disconnect; to open it: the same menu -> Connect. For the powered-off
state, untick "Connect at power on" on Network Adapter (the NAT one) in VM -> Settings, so the VM
boots without NAT.

## 4. Static addresses

### Victim (Windows 10)

Find the interface whose MAC matches the VMnet10 adapter (in sitting 1: `Ethernet0` is NAT with
DHCP, `Ethernet1` is VMnet10):

Runs on: victim (PowerShell)
```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, MacAddress, Status
```

Then set the address on the VMnet10 interface:

Runs on: victim (Administrator PowerShell)
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet1" -IPAddress 10.10.56.10 -PrefixLength 24
Get-NetIPAddress -InterfaceAlias "Ethernet1" -AddressFamily IPv4
```

No `-DefaultGateway`: VMnet10 has none. `Get-NetIPAddress` shows the address twice, once from the
ActiveStore and once as a PersistentStore copy with `AddressState : Invalid`; that is normal.

### Splunk VM (Ubuntu), and the same pattern for the Elastic VM

The Splunk VM runs Ubuntu Server 24.04.5. Its NAT interface `ens33` is configured by cloud-init's
`/etc/netplan/50-cloud-init.yaml` (`dhcp4`), which is left untouched; `ens37` is VMnet10. Read
the names first:

Runs on: Splunk VM
```bash
ip -br link
```

Write a separate netplan file, as one line of flow-style YAML (an indented multi-line version
lost its indentation when typed and failed `netplan generate`). It gives `ens37` its static
address and marks the NAT interface `optional`:

Runs on: Splunk VM
```bash
echo 'network: {version: 2, ethernets: {ens33: {optional: true}, ens37: {dhcp4: false, addresses: [10.10.56.30/24]}}}' | sudo tee /etc/netplan/60-vmnet10.yaml
sudo chmod 600 /etc/netplan/60-vmnet10.yaml
sudo netplan generate
sudo netplan apply
ip -br addr
```

Expected: `ens37` has `10.10.56.30/24`. The VMnet10 interface has no `routes` and no
`nameservers` entry: no gateway, no DNS.

The Elastic VM uses the same pattern in runbook 05, step 1b, with `10.10.56.40/24` and its own
interface names read with `ip -br link`.

The NAT interface is `optional: true` (amendment A21) so that a disconnected NAT NIC does not
delay the boot: without it, `systemd-networkd-wait-online` waits for an address that never comes.
To measure the boot, with NAT disconnected:

Runs on: Splunk VM
```bash
systemd-analyze blame | head -n 5
networkctl status --no-pager
```

Runs on: Elastic VM
```bash
systemd-analyze blame | head -n 5
networkctl status --no-pager
```

Expected: no `systemd-networkd-wait-online.service` line of a minute or more at the top; the NAT
interface is listed without an address. In an update window (NAT connected) it gets a DHCP
address in 192.168.35.0/24 and `ip route` shows a default route through it.

Reported on 2026-12-26: the Splunk and Elastic VMs booted with NAT disconnected and were reachable
over SSH on VMnet10. The boot time was not measured.

### Kali (NetworkManager)

Kali 2026.2 uses NetworkManager; `eth0` is NAT and `eth1` is VMnet10 (check with `ip -br link`).
Add a static connection on the VMnet10 interface:

Runs on: Kali
```bash
sudo nmcli con add type ethernet ifname eth1 con-name vmnet10 ipv4.method manual ipv4.addresses 10.10.56.50/24 ipv6.method disabled
sudo nmcli con up vmnet10
ip -br addr
```

No `ipv4.gateway`: VMnet10 has none.

### Wazuh VM (OVA, Amazon Linux 2023, systemd-networkd; owner decision S1-2)

The Wazuh 4.14.7 OVA runs Amazon Linux 2023 with systemd-networkd (NetworkManager is inactive).
`eth0` is NAT, configured by `/etc/systemd/network/20-eth0.network`, which has `[Match]
Type=ether` and `DHCP=ipv4`, so it matches every ethernet link. `eth1` is VMnet10. A new file
whose name sorts before `20-` matches `eth1` by name first:

Runs on: Wazuh VM
```bash
printf '%s\n' '[Match]' 'Name=eth1' '' '[Network]' 'Address=10.10.56.20/24' | sudo tee /etc/systemd/network/10-eth1.network
```

Then append two lines to `/etc/systemd/network/20-eth0.network`, so that a disconnected NAT
interface does not hold up the boot: a `[Link]` section header and, under it,
`RequiredForOnline=no`. The owner's report gives the resulting lines, not the command; in the
form of rule S1-6 it is:

Runs on: Wazuh VM
```bash
printf '%s\n' '' '[Link]' 'RequiredForOnline=no' | sudo tee -a /etc/systemd/network/20-eth0.network
cat /etc/systemd/network/10-eth1.network /etc/systemd/network/20-eth0.network
```

Read the `cat` output line by line before going on: in sitting 1 two typed versions of these
files were broken (a missing line, a mistyped escape). Then:

Runs on: Wazuh VM
```bash
sudo systemctl restart systemd-networkd
ip -br addr
```

Expected: `eth1` has `10.10.56.20/24`; `eth0` has a 192.168.35.0/24 address only while NAT is
connected.

TTL note: the OVA sets `net.ipv4.ip_default_ttl = 127`, so replies from 10.10.56.20 show
`TTL=127`, where a Linux host normally shows 64. That is this VM, not another host answering; the
owner confirmed it by comparing the MAC address in `arp -a` with the VM's VMnet10 adapter.

## 5. Verification

### Nothing reaches the internet with NAT disconnected

Disconnect the victim's NAT adapter (VM -> Removable Devices -> Network Adapter -> Disconnect),
with the Splunk VM powered on:

Runs on: victim (PowerShell)
```powershell
ping 1.1.1.1
ping 10.10.56.30
```

Expected, and seen in sitting 1: the first ping fails with "General failure" (there is no route,
so no packet leaves the VM); the second is answered.

The same check on each of the four Linux VMs, with its NAT adapter disconnected:

Runs on: Wazuh VM
```bash
ip route
ip route get 1.1.1.1
```

Runs on: Splunk VM
```bash
ip route
ip route get 1.1.1.1
```

Runs on: Elastic VM
```bash
ip route
ip route get 1.1.1.1
```

Runs on: Kali
```bash
ip route
ip route get 1.1.1.1
```

Expected: `ip route` shows only `10.10.56.0/24`; `ip route get` says `Network is unreachable`.
Reported on 2026-12-26: `ip route` showed no default route on Splunk, Wazuh and Kali, and
`ping 1.1.1.1` gave "Network is unreachable" on Elastic, Splunk and Wazuh.

### Ping matrix inside the lab

Runs on: host (PowerShell)
```powershell
ping 10.10.56.20
ping 10.10.56.30
```

Runs on: victim (PowerShell)
```powershell
ping 10.10.56.1
ping 10.10.56.30
```

Runs on: Kali
```bash
ping -c 3 10.10.56.20
ping -c 3 10.10.56.30
```

| From | To | Expected | Reported |
|---|---|---|---|
| host | 10.10.56.20 (Wazuh) | reply, TTL 127 (see the TTL note) | reply |
| host | 10.10.56.30 (Splunk) | reply | reply |
| Kali | 10.10.56.20, 10.10.56.30 | reply | reply |
| victim | 10.10.56.30 (Splunk) | reply | reply |
| victim | 10.10.56.1 (host) | no reply (section 2) | timed out |
| any | 10.10.56.10 (victim) | no reply: the victim's firewall blocks inbound ping (A1 opens only TCP 445 from Kali) | ping not reported; TCP 445 below |
| host | 10.10.56.40 (Elastic, after runbook 05, step 1b) | reply | reply, TTL 64 |
| 10.10.56.40 (Elastic) | 10.10.56.30 (Splunk) | reply | reply |
| any | a VM that is powered off | no reply | - |

Report any other result. "No reply" from the victim is expected and is not fixed with another
firewall rule: the victim baseline adds exactly one inbound rule (A1). For the Splunk VM the port
checks of runbook 07 are what counts, not ping.

### SMB from Kali to the victim (after runbook 03)

After runbook 03 has added the firewall rule for TCP 445 from 10.10.56.50 (amendment A1), check
from Kali that the port accepts a TCP connection. This only opens and closes one connection:

Runs on: Kali
```bash
timeout 3 bash -c '</dev/tcp/10.10.56.10/445' && echo "445 open" || echo "445 closed or filtered"
```

Expected, and reported: `445 open`; from the Splunk VM the same connection timed out, so only Kali
reaches the port. Without this rule the victim's firewall blocks inbound SMB on VMnet10, and
the brute-force run would produce no 4625 events at all.

## Sources to check

- VMware Workstation Pro, virtual networking and the Virtual Network Editor:
  https://techdocs.broadcom.com/
- Windows `NetTCPIP` and `NetConnection` PowerShell modules:
  https://learn.microsoft.com/powershell/module/nettcpip/
- Netplan reference: https://netplan.readthedocs.io/
- systemd-networkd `.network` files (`[Match]`, `[Link] RequiredForOnline`):
  https://www.freedesktop.org/software/systemd/man/latest/systemd.network.html
- NetworkManager `nmcli`: https://networkmanager.dev/docs/
- Wazuh virtual machine (OVA): https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html
- Kali network configuration: https://www.kali.org/docs/
