# 03 Victim baseline

The Windows 10 victim gets a neutral name, lab accounts, the audit and PowerShell logging the
detections need, one inbound firewall rule for the brute-force run, and an explicit account
lockout setting. Part A ends with snapshot `S00-clean-os`; part B continues towards
`S10-telemetry`, which is taken at the end of runbook 06.

Before you start: runbook 01 is done for the victim (NIC 1 on VMnet10 with 10.10.56.10, NIC 2 on
NAT, disconnected).

## Part A: before `S00-clean-os`

### A1. Hardware and time (host, VM powered off)

In VM -> Settings:

- Memory: 4096 MB; Processors: 2.
- Options -> VMware Tools -> "Synchronize guest time with host": on (PLAN.md D26, A10).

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

### A3. Lab accounts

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

Log out, log in as `labadmin`, and check that it works.

### A4. Remove the original account

Every event names the logged-on user, and profile paths name the account. With `labadmin`
working, remove the original account and its profile, so no event can carry it:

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

### A5. Updates (NAT window)

Connect Network Adapter 2 (NAT), run Windows Update until nothing is left, reboot, then
disconnect Network Adapter 2 again and check that there is no default route:

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
```

Expected: no output.

### A6. Optional: victim time zone UTC

The Windows time zone does not change event timestamps (they are stored in UTC), but setting it
to UTC makes Event Viewer and the Atomic execution log read the same as the SIEMs:

Runs on: victim (elevated PowerShell)
```powershell
Set-TimeZone -Id "UTC"
```

### A7. Snapshot `S00-clean-os`

Shut the victim down and take `S00-clean-os` (runbook [02](02-snapshots.md)). Paste the Windows
build in chat for `versions.md`:

Runs on: victim (PowerShell)
```powershell
Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber, WindowsVersion
```

## Part B: logging, firewall rule, lockout

### B1. Copy the two scripts into the victim

The scripts are [lab/victim/audit-policy.ps1](../../lab/victim/audit-policy.ps1) and
[lab/victim/powershell-logging.ps1](../../lab/victim/powershell-logging.ps1). Files never travel
between host and victim through shared folders or drag-and-drop (A5). Open each file on the host,
copy its text, and paste it into Notepad inside the victim; save under `C:\soclab\` with the same
name (create the folder first). Check that the pasted text is complete (the last line of each
script is a `Get-...` or `auditpol` line).

### B2. Audit policy

Runs on: victim (elevated PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\audit-policy.ps1
```

Expected: the five subcategories print `Success and Failure`.

### B3. PowerShell script block logging

Runs on: victim (elevated PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\powershell-logging.ps1
```

Expected: `EnableScriptBlockLogging : 1`. Check that 4104 events appear:

Runs on: victim (PowerShell)
```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 20 | Where-Object Id -eq 4104 | Select-Object -First 3 TimeCreated, Id
```

### B4. Inbound SMB from Kali only (amendment A1)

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

### B5. Account lockout off (amendment A3)

Repeated brute-force runs must never lock `labuser`. Set the lockout threshold explicitly:

Runs on: victim (elevated PowerShell)
```powershell
net accounts /lockoutthreshold:0
net accounts
```

Paste the full `net accounts` output in chat: it goes into `versions.md`, and the README
Limitations section will state that account lockout is off on the victim.

### B6. Next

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
- VMware Tools time synchronisation: https://techdocs.broadcom.com/
