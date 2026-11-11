# 01 Network: VMnet10 and two NICs per VM

Goal (PLAN.md D10): a host-only network `VMnet10`, 10.10.56.0/24, no VMware DHCP, with the host
adapter on 10.10.56.1. Every lab VM has NIC 1 on VMnet10 with a static address and NIC 2 on NAT,
disconnected except during an update window. Attack runs then never have a route to the internet
or the home LAN.

| VM | Hostname | VMnet10 address |
|---|---|---|
| host adapter | - | 10.10.56.1 |
| victim | `win10-victim` | 10.10.56.10 |
| Wazuh | `wazuh` | 10.10.56.20 |
| Splunk | `splunk` | 10.10.56.30 |
| Elastic | `elastic` | 10.10.56.40 |
| Kali | `kali` | 10.10.56.50 |

No VMnet10 address has a gateway or a DNS server. Host names are set in the runbook of each VM
(victim: 03, Elastic: 05, Splunk: 07, Wazuh: 08, Kali: 10).

This runbook covers the four VMs that existed before the project: the victim, Wazuh, Splunk and
Kali (amendment A18). The Elastic VM is a clone made for the project; its VMnet10 NIC and static
address 10.10.56.40 are configured in runbook [05](05-elastic-vm.md), step 1c, which also runs
the ping-matrix rows for 10.10.56.40. Until then the matrix below shows no reply from .40.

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

## 3. Neutral VMware names, then two NICs on each existing VM (host, VM powered off)

Rename the VMware display name of all five VMs to `win10-victim`, `wazuh`, `splunk`, `elastic` and
`kali` (amendment A15): right-click the VM in the library -> Settings -> Options -> General ->
Virtual machine name. No earlier course name may appear in a window you later crop a screenshot
from. Write each old display name into `.local/denylist.txt` on the host (never in the repository
or in chat). The hostnames inside the VMs are renamed in their own runbooks: Splunk `splunk-server`
to `splunk` (07, section 2), Elastic `elastic-siem` to `elastic` (05, step 1b), victim (03, A2),
Kali (10, section 1), Wazuh (08).

VERIFY: the place of "Virtual machine name" against the VMware Workstation Pro documentation for
your Workstation version.

For each of the four existing VMs (victim, Wazuh, Splunk, Kali), in VM -> Settings:

- Network Adapter (the first one): Custom: `VMnet10`; "Connect at power on" on.
- Network Adapter 2 (Add -> Network Adapter if it does not exist): NAT; "Connected" off and
  "Connect at power on" off.

If the existing first adapter is NAT, switch it to VMnet10 and add a new second adapter for NAT.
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

The Splunk VM runs Ubuntu Server 24.04.4. The Elastic VM follows this recipe too, but in runbook
05, step 1c, after its clone has been verified.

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

### Wazuh VM (OVA) and Kali (NetworkManager)

Check which network service is active first:

Runs on: Wazuh VM, Kali
```bash
systemctl is-active NetworkManager systemd-networkd
ip -br link
```

If NetworkManager is active, add a static connection on the VMnet10 interface (the example
assumes `eth0`; use the name from `ip -br link`; `10.10.56.20/24` on Wazuh, `10.10.56.50/24` on
Kali):

Runs on: Wazuh VM, Kali (with sudo)
```bash
sudo nmcli connection add type ethernet ifname eth0 con-name vmnet10 ipv4.method manual ipv4.addresses 10.10.56.20/24 ipv6.method disabled
sudo nmcli connection up vmnet10
ip -br addr
```

VERIFY: the Wazuh OVA's operating system and network service are those described in the Wazuh
virtual machine documentation for the OVA version in `versions.md`. If NetworkManager is not
active on the OVA, stop and report what `systemctl is-active` printed.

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
| 10.10.56.40 (Elastic) before runbook 05, step 1c | no reply: its VMnet10 NIC is not configured yet; the ping rows for .40 are run there |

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
