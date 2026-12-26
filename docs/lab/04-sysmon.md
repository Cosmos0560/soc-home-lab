# 04 Sysmon

Sysinternals Sysmon with sysmon-modular's default `sysmonconfig.xml` at a pinned commit (PLAN.md
D13). Nothing is vendored: the repository only records the URL, commit, sha256 and licence in
[lab/sysmon/README.md](../../lab/sysmon/README.md) and `versions.md`.

Before you start: runbook 03 part A is done (`S00-clean-os` exists).

## 1. Pick the sysmon-modular commit (host)

The pin is commit `16b1ca42cfb194cddcc2179085298428e432a29d` of
https://github.com/olafhartong/sysmon-modular, chosen by the owner. The licence file at that commit
is `license.md` (MIT). To move the pin later, note the full 40-character hash of the new commit, read
`license.md` again, and record both in `versions.md`.

## 2. Remove an older Sysmon, then download (victim, NAT window)

First check whether a Sysmon is already installed. The owner found 15.21 with an unknown
configuration:

Runs on: victim (elevated PowerShell)
```powershell
Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue | Format-Table Name, Status
Get-Item C:\Windows\Sysmon*.exe -ErrorAction SilentlyContinue | Select-Object FullName, @{ n = "Version"; e = { $_.VersionInfo.FileVersion } }
```

Expected: no output. If one is listed, remove it with its own `-u` switch (use the file name the
command printed) and run the check again:

Runs on: victim (elevated PowerShell)
```powershell
C:\Windows\Sysmon64.exe -u
```

Then connect the NAT adapter (Network Adapter, the first one) and download:

Runs on: victim (elevated PowerShell)
```powershell
New-Item -ItemType Directory -Force C:\soclab\sysmon | Out-Null
Set-Location C:\soclab\sysmon
Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile Sysmon.zip
Expand-Archive -Path Sysmon.zip -DestinationPath . -Force
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/olafhartong/sysmon-modular/16b1ca42cfb194cddcc2179085298428e432a29d/sysmonconfig.xml" -OutFile sysmonconfig.xml
Get-AuthenticodeSignature .\Sysmon64.exe | Format-List Status, SignerCertificate
Get-FileHash -Algorithm SHA256 .\sysmonconfig.xml
```

VERIFY: the Sysmon download link is the one on the Sysinternals Sysmon page.

Expected: signature `Valid`, signed by Microsoft, and the sha256 of `sysmonconfig.xml` recorded in
`versions.md`.

Disconnect the NAT adapter afterwards and check for a stale default route (runbook 03, step A5).

## 3. Check that the configuration logs what the detections need

Runs on: victim (PowerShell)
```powershell
Select-String -Path C:\soclab\sysmon\sysmonconfig.xml -Pattern "<ProcessAccess", "lsass", "<RegistryEvent", "<ProcessCreate" | Select-Object -First 20 LineNumber, Line
```

Expected: a `ProcessAccess` section that mentions `lsass.exe`, and `RegistryEvent` and
`ProcessCreate` sections. The pinned configuration has `lsass` in a ProcessAccess include. If
`lsass` does not appear in a ProcessAccess include, report it: the T1003.001 detection needs Sysmon
event 10 for access to `lsass.exe`, and PLAN.md D13 then calls for a small override file of your
own.

## 4. Install

Runs on: victim (elevated PowerShell)
```powershell
C:\soclab\sysmon\Sysmon64.exe -accepteula -i C:\soclab\sysmon\sysmonconfig.xml
Get-Service Sysmon64 | Format-Table Name, Status, StartType
(Get-Item C:\Windows\Sysmon64.exe).VersionInfo.FileVersion
```

Expected: service `Sysmon64` running, start type Automatic. Sysmon keeps running in every
snapshot; it is not one of the agents that are switched per SIEM.

`Sysmon64.exe -c` prints the active configuration directly to the console: it cannot be piped or
redirected, so read it on the screen.

## 5. Check events

Run something harmless, set a value under the Run key, read the newest Sysmon events, then delete
the value. The configuration does not log event 13 for an arbitrary key under `HKCU\Software`, so
the test has to use the Run key (the data is only the text `1`, which starts nothing):

Runs on: victim (PowerShell)
```powershell
whoami
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v soclab-sysmoncheck /d 1 /f
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 30 | Group-Object Id | Format-Table Name, Count
Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 13 } -MaxEvents 10 | Where-Object Message -Match "soclab-sysmoncheck" | Format-List TimeCreated, Message
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v soclab-sysmoncheck /f
```

Expected: at least event IDs 1 and 13 in the list, and one event 13 that names
`soclab-sysmoncheck`. In sitting 3 the owner saw event 13 in the local log after a Run key write but
did not check that event's content, so the last point is open for T1547.001 in Phase 3.

## 6. Bring back

Paste in chat (Claude writes them into `versions.md` and `lab/sysmon/README.md`):

- the Sysmon file version from step 4;
- the sysmon-modular commit hash, the sha256 of `sysmonconfig.xml`, and the licence name;
- whether step 3 found `lsass` in a ProcessAccess include.

Continue with runbook 05 (Elastic VM), 07 (Splunk) and 08 (Wazuh), then 06 (agents).

## Sources to check

- Sysmon (download, switches, event IDs): https://learn.microsoft.com/sysinternals/downloads/sysmon
- sysmon-modular: https://github.com/olafhartong/sysmon-modular
- `Get-AuthenticodeSignature`:
  https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature
