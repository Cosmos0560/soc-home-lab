# 03 Victim baseline

The Windows 10 victim gets a neutral name, lab accounts, the audit and PowerShell logging the
detections need, one inbound firewall rule for the brute-force run, and an explicit account
lockout setting. Part A ends with snapshot `S00-clean-os`; part B continues towards
`S10-telemetry`, which is taken at the end of runbook 06.

Before you start: runbook 01 is done for the victim (`Ethernet1` on VMnet10 with 10.10.56.10,
`Ethernet0` on NAT, disconnected).

## Part A: before `S00-clean-os`

### A1. Time sync (host, VM powered off)

In VM -> Settings -> Options -> VMware Tools: "Synchronize guest time with host" on (PLAN.md D26,
A10). The memory and processor change comes later, in A6, after the updates (amendment A24).

VERIFY: the name and place of the time synchronisation option match the VMware Workstation Pro
documentation for your Workstation version.

### A2. Rename the computer

Note the current computer name and the name of the account you normally log in with. If either is
private (your name, a nickname, the host account name), add both to `.local/denylist.txt` on the
host now, so the checks catch them if they ever appear in an export.

Runs on: victim (elevated PowerShell)
```powershell
Rename-Computer -NewName "win10-victim" -Restart
```

### A3. Lab accounts, then sign in as `labadmin`

Create `labadmin` (administrator) and `labuser` (standard user, the target of T1110.001). Choose
two different passwords and keep them in your password manager. `Read-Host -AsSecureString` keeps
them out of the console history.

Runs on: victim (elevated PowerShell)
```powershell
$pw = Read-Host -AsSecureString "Password for labadmin"
New-LocalUser -Name "labadmin" -Password $pw -PasswordNeverExpires -FullName "labadmin"
Add-LocalGroupMember -Group "Administrators" -Member "labadmin"
$pw = Read-Host -AsSecureString "Password for labuser"
New-LocalUser -Name "labuser" -Password $pw -PasswordNeverExpires -FullName "labuser"
Add-LocalGroupMember -Group "Users" -Member "labuser"
Remove-Variable pw
```

Sign out and sign in as `labadmin` (amendment A24). Do not continue until this prints
`win10-victim\labadmin` and the second line lists `Administrators`:

Runs on: victim (PowerShell, signed in as labadmin)
```powershell
whoami
whoami /groups | Select-String "Administrators"
```

### A4. Remove the original account (only after A3)

Every event names the logged-on user, and profile paths name the account. With `labadmin` working
and signed in, remove the original account and its profile, so no event can carry it. Do the same
for every old practice account from an earlier course: always sign in as `labadmin` first, then
remove the account and its profile.

1. Settings -> Accounts -> Family & other users (or `netplwiz`): remove the original account.
2. System Properties -> Advanced -> User Profiles -> Settings: delete the original account's
   profile if it is still listed.

Runs on: victim (PowerShell)
```powershell
Get-LocalUser | Format-Table Name, Enabled
Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } | Format-Table LocalPath
```

Expected: enabled accounts `labadmin` and `labuser` (plus the built-in disabled ones); profiles
only for `labadmin` (and `labuser` once it has logged on).

### A5. Updates (NAT window, before the RAM is set)

Connect the NAT adapter (VM -> Removable Devices -> Network Adapter -> Connect), run Windows
Update until nothing is left, reboot, then disconnect the NAT adapter again and check that there
is no default route. The VM still has its original RAM here, because updating is the slow,
memory-hungry part (amendment A24).

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
```

Expected: no output. A stale default route can stay behind after NAT is disconnected. If the command
still prints one, remove it and check again:

Runs on: victim (elevated PowerShell)
```powershell
Remove-NetRoute -DestinationPrefix "0.0.0.0/0" -InterfaceAlias Ethernet0 -Confirm:$false
```

The same applies after every later NAT window (runbooks 04, 06 and 09).

### A6. Memory and processors (host, VM powered off)

Shut the victim down. In VM -> Settings: Memory 6144 MB, which is exactly 6 GB (it is about 6.1 GB
today; amendment A20); Processors 2 to 4 (it has 4 today: keep them unless the host gets slow
during a run). Boot it again.

### A7. Victim time zone UTC (required, amendment A24)

The Windows time zone does not change event timestamps (they are stored in UTC), but setting it
to UTC makes Event Viewer and the Atomic execution log read the same as the SIEMs, so the run
times you copy by hand are UTC without any conversion:

Runs on: victim (elevated PowerShell)
```powershell
Set-TimeZone -Id "UTC"
Get-TimeZone | Format-Table Id, DisplayName
```

Expected: `UTC`.

### A8. Snapshot `S00-clean-os`

Shut the victim down and take `S00-clean-os` (runbook [02](02-snapshots.md)). Paste the Windows
build in chat for `versions.md`:

Runs on: victim (PowerShell)
```powershell
Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber, WindowsVersion
```

## Part B: logging, firewall rule, lockout

### B1. The OpenSSH client, and no server (amendment A23)

The victim never runs a server. Its only tool for moving files is the Windows built-in OpenSSH
client (`scp`), used outbound towards a SIEM VM (B2). Check that the client is present and that
no OpenSSH server is:

Runs on: victim (PowerShell)
```powershell
Get-Command ssh.exe, scp.exe | Format-Table Name, Source
Get-WindowsCapability -Online -Name "OpenSSH.*" | Format-Table Name, State
Get-Service -Name sshd -ErrorAction SilentlyContinue
```

Expected: `ssh.exe` and `scp.exe` under `C:\Windows\System32\OpenSSH`; `OpenSSH.Client` Installed and
`OpenSSH.Server` NotPresent; the last command prints nothing. If the client is missing, install
only the client, during a NAT window (Settings -> Apps -> Optional features -> Add a feature ->
OpenSSH Client), never the server.

VERIFY: the capability names and the client's install location against Microsoft's "Get started
with OpenSSH for Windows" page for the victim's Windows build.

### B2. Moving files into and out of the victim (amendment A23)

No shared folders, drag-and-drop, SMB share or SSH server exist on the victim (A5). Every file
that has to cross goes through the SIEM VM that is powered on, in a per-transfer folder `~/xfer/`
of its lab user, and `~/xfer/` is deleted afterwards:

- host -> victim: host `scp` to the SIEM VM, then victim `scp` from the SIEM VM;
- victim -> host: victim `scp` to the SIEM VM, then host `scp` from the SIEM VM.

In this runbook the transfer goes through the Splunk VM (`hasker@10.10.56.30`). Runbooks 06, 09 and
11 use the SIEM VM that is powered on at that moment and write its address into their commands:
the Wazuh VM is `wazuh-user@10.10.56.20`, the Elastic VM is `hasker@10.10.56.40`. SSH is allowed
from the host and the victim only: on the Splunk VM by the rules of runbook 07, section 1 (never add
a wider rule there, amendment A15), on the Elastic VM by those of runbook 05, step 1f.

The scripts for this runbook are [lab/victim/audit-policy.ps1](../../lab/victim/audit-policy.ps1)
and [lab/victim/powershell-logging.ps1](../../lab/victim/powershell-logging.ps1). Step by step:

Runs on: Splunk VM
```bash
mkdir -p ~/xfer
ls -ld ~/xfer
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Keep the fingerprint in view before you connect from the victim: the login prompt times out after
about 2 minutes.

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/victim/audit-policy.ps1 lab/victim/powershell-logging.ps1 hasker@10.10.56.30:xfer/
Get-FileHash -Algorithm SHA256 lab\victim\audit-policy.ps1, lab\victim\powershell-logging.ps1 | Format-Table Hash, Path
```

Runs on: victim (PowerShell)
```powershell
New-Item -ItemType Directory -Force C:\soclab | Out-Null
scp "hasker@10.10.56.30:xfer/*.ps1" C:\soclab\
Get-FileHash -Algorithm SHA256 C:\soclab\audit-policy.ps1, C:\soclab\powershell-logging.ps1 | Format-Table Hash, Path
```

The first `scp` from the victim asks whether to trust the SIEM VM's host key: compare the
fingerprint it shows with the one printed on the SIEM VM above, and answer `yes` only if they are
equal. The SHA-256 hash of each file must be equal on the host and on the victim. Only when both
sides are equal, delete the transfer folder and check that it is gone:

Runs on: Splunk VM
```bash
rm -rf ~/xfer
ls -ld ~/xfer
```

Expected: `ls` reports that `~/xfer` does not exist. The same route in the other direction brings
a file out of the victim (for example `showdetails.txt` in Phase 3): victim `scp` of the file to
the `xfer/` folder of the SIEM VM, then host `scp` from there into the `inbox/` folder, then, once
the hashes are equal, `rm -rf ~/xfer`. Runbooks 06, 09 and 11 use this section and name only the
files.

VERIFY: `scp` accepts the quoted wildcard `xfer/*.ps1` in the victim's OpenSSH client (`ssh -V`
prints its version); if it refuses, copy the files one by one.

Checking a TCP port from the victim: `Test-NetConnection` can pick the wrong interface there. The
check that worked is a direct connection with a 3 second limit (described by the owner; the loop is
in runbook [07](07-splunk.md), section 7).

### B3. Audit policy

Runs on: victim (elevated PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\audit-policy.ps1
```

Expected: the five subcategories print `Success and Failure`.

### B4. PowerShell script block logging

Runs on: victim (elevated PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\powershell-logging.ps1
```

Expected: `EnableScriptBlockLogging : 1`. Check that 4104 events appear:

Runs on: victim (PowerShell)
```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 20 | Where-Object Id -eq 4104 | Select-Object -First 3 TimeCreated, Id
```

### B5. Inbound SMB from Kali only (amendment A1)

Windows classifies VMnet10 (no gateway) as an unidentified network on the Public profile, where
inbound SMB is blocked, so the brute-force run would get no connection and no 4625 would ever be
written. Add exactly one inbound rule: TCP 445, only from Kali, only on the Public profile.

Runs on: victim (elevated PowerShell)
```powershell
New-NetFirewallRule -DisplayName "soclab: SMB from Kali" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.10.56.50 -Profile Public -Action Allow
Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory
Get-NetFirewallRule -DisplayName "soclab: SMB from Kali" | Get-NetFirewallAddressFilter
```

Expected: the VMnet10 interface shows `Public`; the rule's remote address is `10.10.56.50`. Then,
when Kali is on (runbook 10), run the TCP connect check in runbook [01](01-network.md), section 5.

### B6. Account lockout off (amendment A3)

Repeated brute-force runs must never lock `labuser`. Set the lockout threshold explicitly:

Runs on: victim (elevated PowerShell)
```powershell
net accounts /lockoutthreshold:0
net accounts
```

The reported output is in `versions.md` (lockout threshold: Never), and the README Limitations
section will state that account lockout is off on the victim.

### B7. Next

Continue with runbook 04 (Sysmon). `S10-telemetry` is taken at the end of runbook 06.

## Sources to check

- `Rename-Computer`, `New-LocalUser`, `Add-LocalGroupMember`:
  https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/
- Advanced audit policy and `auditpol`:
  https://learn.microsoft.com/windows-server/administration/windows-commands/auditpol
- Command line in process creation events:
  https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing
- PowerShell logging on Windows:
  https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows
- `New-NetFirewallRule`: https://learn.microsoft.com/powershell/module/netsecurity/new-netfirewallrule
- `net accounts`: https://learn.microsoft.com/windows-server/administration/windows-commands/net-accounts
- `Set-TimeZone`: https://learn.microsoft.com/powershell/module/microsoft.powershell.management/set-timezone
- OpenSSH for Windows (client, `scp`): https://learn.microsoft.com/windows-server/administration/openssh/openssh-overview
- OpenSSH `scp`: https://man.openbsd.org/scp
- VMware Tools time synchronisation: https://techdocs.broadcom.com/
