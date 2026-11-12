# 01 Network: VMnet10 and two NICs per VM

Goal (PLAN.md D10): a host-only network `VMnet10`, 10.10.56.0/24, no VMware DHCP, with the host
adapter on 10.10.56.1. NIC rules for every lab VM (amendment A21): NIC 1 on VMnet10 with a static
address and no gateway, always connected; NIC 2 on VMware NAT with DHCP (192.168.35.0/24),
connected only in update windows. Attack runs then never have a route to the internet or the home
LAN. 192.168.35.0/24 is VMware's NAT network, not the home LAN; NAT addresses change and are not
recorded anywhere.

| VM | Hostname | VMnet10 address |
|---|---|---|
| host adapter | - | 10.10.56.1 |
| victim | `win10-victim` (set in runbook 03) | 10.10.56.10 |
| Wazuh | as found; reported in section 0 | 10.10.56.20 |
| Splunk | `splunk-server` (kept, amendment A18) | 10.10.56.30 |
| Elastic | `elastic-siem` (kept, amendment A18) | 10.10.56.40 |
| Kali | as found; reported in section 0 | 10.10.56.50 |

No VMnet10 address has a gateway or a DNS server. Only the victim is renamed (runbook 03); the
other host names stay as they are.

This runbook covers the four VMs other than Elastic: the victim, Wazuh, Splunk and Kali
(amendment A24). The Elastic VM's VMnet10 NIC and static address 10.10.56.40 are configured in
runbook [05](05-elastic-vm.md), step 1b, which also runs the ping-matrix rows for 10.10.56.40.
Until then the matrix below shows no reply from .40.

## 0. As found, and what to bring back (amendments A18, A19, A21)

As the owner found the lab: all VMs are on VMware NAT only (192.168.35.0/24, DHCP) and VMnet10
does not exist yet. Before changing anything, read these values on the Wazuh VM and on Kali:

Runs on: Wazuh VM, Kali
```bash
hostname
whoami
cat /etc/os-release
systemctl is-active NetworkManager systemd-networkd
```

Paste in chat, for each of the two VMs: the host name, the login user name, the `/etc/os-release`
lines `NAME` and `VERSION`, and the two `is-active` answers. Claude adds the host names and login
users to the sanitizer allowlist in Phase 2b, and chooses the Wazuh OVA's static-address method
from its `/etc/os-release` (section 4). If a host name or login user is a private word (a real
name, an earlier course name), do not paste it: say so, and the VM is renamed instead.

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
VERIFY: the adapter name is the one VMware Workstation shows in the Virtual Network Editor for
VMnet10.

## 2. Host firewall profile for VMnet10 (host)

The host treats VMnet10 as a Public network, which blocks unsolicited inbound connections. The
browser and `scp` from the host are outbound and keep working.

Runs on: host (PowerShell)
```powershell
Get-NetConnectionProfile -InterfaceAlias "VMware Network Adapter VMnet10" | Format-Table InterfaceAlias, NetworkCategory
```

Expected: `Public`. If it shows `Private`, change it in an elevated PowerShell:

Runs on: host (elevated PowerShell)
```powershell
Set-NetConnectionProfile -InterfaceAlias "VMware Network Adapter VMnet10" -NetworkCategory Public
```

If Windows lists no connection profile for the adapter, report it (an adapter without a profile
is not classified at all).

## 3. VMware display names, then two NICs on each of the four VMs (host, VM powered off)

Look at the VMware display name of all five VMs (the library list and each VM's tab). None may
contain an earlier course name (amendment A18). If one does, change it: right-click the VM in the
library -> Settings -> Options -> General -> Virtual machine name; write the old display name
into `.local/denylist.txt` on the host (never in the repository or in chat). Then say in chat
"display names confirmed". The host names inside the VMs are not changed here: `splunk-server`
and `elastic-siem` are kept, the victim is renamed in runbook 03, and the Wazuh VM's and Kali's
are reported in section 0.

VERIFY: the place of "Virtual machine name" against the VMware Workstation Pro documentation for
your Workstation version.

For each of the four VMs (victim, Wazuh, Splunk, Kali), in VM -> Settings (amendment A21):

- Network Adapter (the first one): Custom: `VMnet10`; "Connect at power on" on.
- Network Adapter 2 (Add -> Network Adapter if it does not exist): NAT; "Connected" off and
  "Connect at power on" off.

Today every VM has one adapter, on NAT: switch it to VMnet10 and add a new second adapter for NAT.
The Wazuh OVA keeps its hardware compatibility (6.5-7.x, amendment A20): do not accept an offer
to upgrade the virtual hardware when you add the adapter.
Note each adapter's MAC address (Network Adapter -> Advanced) to tell the interfaces apart inside
the guest. Never write a MAC address into the repository.

To open an update window later: tick "Connected" on Network Adapter 2 while the VM runs; untick it
when the update is done.

## 4. Static addresses

### Victim (Windows 10)

Find the interface whose MAC matches the VMnet10 adapter:

Runs on: victim (PowerShell)
```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, MacAddress, Status
```

Then set the address on that interface (the example assumes it is called `Ethernet0`):

Runs on: victim (elevated PowerShell)
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.10.56.10 -PrefixLength 24
Set-NetIPInterface -InterfaceAlias "Ethernet0" -Dhcp Disabled
```

No `-DefaultGateway`: VMnet10 has none.

### Splunk VM (Ubuntu), and the same recipe for the Elastic VM

The Splunk VM runs Ubuntu Server 24.04.5. The Elastic VM follows this recipe too, but in runbook
05, step 1b, after its clone has been verified.

Find the interface names and MACs:

Runs on: Splunk VM, Elastic VM
```bash
ip -br link
```

Create `/etc/netplan/60-vmnet10.yaml` with the VMnet10 interface static and the NAT interface on
DHCP but optional (the example assumes `ens33` is VMnet10 and `ens34` is NAT; use the names from
`ip -br link`). Use `10.10.56.30/24` on the Splunk VM and `10.10.56.40/24` on the Elastic VM
(the example shows the Elastic VM):

Runs on: Splunk VM, Elastic VM (file /etc/netplan/60-vmnet10.yaml)
```yaml
network:
  version: 2
  ethernets:
    ens33:
      dhcp4: false
      dhcp6: false
      addresses: [10.10.56.40/24]
    ens34:
      dhcp4: true
      optional: true
```

If another file in `/etc/netplan/` (for example one written by the installer) also configures
`ens33`, remove `ens33` from that file so only one file defines it. Then:

Runs on: Elastic VM, Splunk VM
```bash
sudo chmod 600 /etc/netplan/60-vmnet10.yaml
sudo netplan try
sudo netplan apply
ip -br addr
```

VERIFY: compare with the netplan documentation for your Ubuntu release (24.04 for both VMs).

The NAT interface is `optional: true` (amendment A21) so that a disconnected NAT NIC does not
delay the boot: without it, `systemd-networkd-wait-online` waits for an address that never comes.
The VMnet10 interface has no `routes` and no `nameservers` entry: no gateway, no DNS. Check after
the next reboot with NAT disconnected:

Runs on: Splunk VM, Elastic VM
```bash
systemd-analyze blame | head -n 5
networkctl status --no-pager
```

Expected: no `systemd-networkd-wait-online.service` line of a minute or more at the top; the NAT
interface is listed without an address. In an update window (NAT connected) it gets a DHCP
address in 192.168.35.0/24 and `ip route` shows a default route through it.

VERIFY: the `optional: true` key and its effect on `systemd-networkd-wait-online` against the
netplan reference for the netplan version of Ubuntu 24.04.

### Kali (NetworkManager)

Check which network service is active first:

Runs on: Kali
```bash
systemctl is-active NetworkManager systemd-networkd
ip -br link
```

If NetworkManager is active, add a static connection on the VMnet10 interface (the example
assumes `eth0`; use the name from `ip -br link`):

Runs on: Kali (with sudo)
```bash
sudo nmcli connection add type ethernet ifname eth0 con-name vmnet10 ipv4.method manual ipv4.addresses 10.10.56.50/24 ipv6.method disabled
sudo nmcli connection up vmnet10
ip -br addr
```

No `ipv4.gateway`: VMnet10 has none. If NetworkManager is not active on Kali, stop and report
what `systemctl is-active` printed.

### Wazuh VM (OVA): not yet (amendment A21)

The Wazuh OVA's static-address method is not chosen yet: it depends on the operating system
inside the OVA. In sitting 1 only add the two adapters (section 3) and report the values of
section 0. Claude writes the recipe for 10.10.56.20 here in Phase 2b, from the `/etc/os-release`
you report; the address is then set at the start of the Wazuh sitting (runbook 08). Until then
10.10.56.20 gives no reply in the ping matrix, and the Wazuh VM is not used.

VERIFY: the Wazuh OVA's operating system and network service against the Wazuh virtual machine
documentation for the OVA version in `versions.md` (4.14.7), once the recipe exists.

## 5. Verification

Do these checks with the VMs that are powered on, NAT disconnected everywhere.

### No route out

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
Find-NetRoute -RemoteIPAddress 1.1.1.1
```

Expected: the first command prints nothing, the second fails with an error (no route). Neither
sends a packet.

Runs on: Wazuh VM, Splunk VM, Elastic VM, Kali
```bash
ip route
ip route get 1.1.1.1
```

Expected: `ip route` shows only `10.10.56.0/24`; `ip route get` says `Network is unreachable`.

### Ping matrix inside the lab

Runs on: victim (PowerShell)
```powershell
foreach ($ip in "10.10.56.1", "10.10.56.20", "10.10.56.30", "10.10.56.40", "10.10.56.50") { "{0} {1}" -f $ip, (Test-Connection -ComputerName $ip -Count 1 -Quiet) }
```

Runs on: Wazuh VM, Splunk VM, Elastic VM, Kali
```bash
for ip in 10.10.56.1 10.10.56.10 10.10.56.20 10.10.56.30 10.10.56.40 10.10.56.50; do ping -c 1 -W 2 "$ip" > /dev/null && echo "$ip up" || echo "$ip no reply"; done
```

Expected:

| Target | Expected answer |
|---|---|
| 10.10.56.1 (host) | no reply: the Public profile blocks inbound ping |
| 10.10.56.10 (victim) | no reply: the victim's Public profile blocks inbound ping (A1 opens only TCP 445 from Kali) |
| Linux VMs that are powered on | reply |
| VMs that are powered off | no reply |
| 10.10.56.40 (Elastic) before runbook 05, step 1b | no reply: its VMnet10 NIC is not configured yet; the ping rows for .40 are run there (amendment A24) |
| 10.10.56.20 (Wazuh) before its static address is set | no reply: the method is chosen in Phase 2b (amendment A21) |
| 10.10.56.30 (Splunk) after runbook 07, section 1 | reply to ping only if `ufw` allows it; the port checks of runbook 07, section 7, are what counts |

Report any other result. "No reply" from the victim is expected and is not fixed with another
firewall rule: the victim baseline adds exactly one inbound rule (A1).

### SMB from Kali to the victim (after runbook 03)

After runbook 03 has added the firewall rule for TCP 445 from 10.10.56.50 (amendment A1), check
from Kali that the port accepts a TCP connection. This only opens and closes one connection:

Runs on: Kali
```bash
timeout 3 bash -c '</dev/tcp/10.10.56.10/445' && echo "445 open" || echo "445 closed or filtered"
```

Expected: `445 open`. Without this rule Windows treats VMnet10 as an unidentified Public network,
blocks inbound SMB, and the brute-force run would produce no 4625 events at all.

## Sources to check

- VMware Workstation Pro, virtual networking and the Virtual Network Editor:
  https://techdocs.broadcom.com/
- Windows `NetTCPIP` and `NetConnection` PowerShell modules:
  https://learn.microsoft.com/powershell/module/nettcpip/
- Netplan reference: https://netplan.readthedocs.io/
- NetworkManager `nmcli`: https://networkmanager.dev/docs/
- Wazuh virtual machine (OVA): https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html
- Kali network configuration: https://www.kali.org/docs/
