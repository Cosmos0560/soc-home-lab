# 04 Sysmon

Sysinternals Sysmon with sysmon-modular's default `sysmonconfig.xml` at a pinned commit (PLAN.md
D13). Nothing is vendored: the repository only records the URL, commit, sha256 and licence in
[lab/sysmon/README.md](../../lab/sysmon/README.md) and `versions.md`.

Before you start: runbook 03 part A is done (`S00-clean-os` exists).

## 1. Pick the sysmon-modular commit (host)

In the host browser, open https://github.com/olafhartong/sysmon-modular, and note the full
40-character hash of the newest commit on the default branch. That commit is the pin. Open the
`LICENSE` file at that commit and note the licence name (expected MIT).

## 2. Download Sysmon and the configuration (victim, NAT window)

Connect the NAT adapter (Network Adapter, the first one). In an elevated PowerShell on the victim, with `<commit>` replaced
by the hash from step 1:

Runs on: victim (elevated PowerShell)
```powershell
New-Item -ItemType Directory -Force C:\soclab\sysmon | Out-Null
Set-Location C:\soclab\sysmon
Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile Sysmon.zip
Expand-Archive -Path Sysmon.zip -DestinationPath . -Force
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/olafhartong/sysmon-modular/<commit>/sysmonconfig.xml" -OutFile sysmonconfig.xml
Get-AuthenticodeSignature .\Sysmon64.exe | Format-List Status, SignerCertificate
Get-FileHash -Algorithm SHA256 .\sysmonconfig.xml
```

VERIFY: the Sysmon download link is the one on the Sysinternals Sysmon page.

Expected: signature `Valid`, signed by Microsoft. Write down the sha256 of `sysmonconfig.xml`.

Disconnect the NAT adapter afterwards.

## 3. Check that the configuration logs what the detections need

Runs on: victim (PowerShell)
```powershell
Select-String -Path C:\soclab\sysmon\sysmonconfig.xml -Pattern "<ProcessAccess", "lsass", "<RegistryEvent", "<ProcessCreate" | Select-Object -First 20 LineNumber, Line
```

Expected: a `ProcessAccess` section that mentions `lsass.exe`, and `RegistryEvent` and
`ProcessCreate` sections. If `lsass` does not appear in a ProcessAccess include, report it: the
T1003.001 detection needs Sysmon event 10 for access to `lsass.exe`, and PLAN.md D13 then calls
for a small override file of your own.

## 4. Install

Runs on: victim (elevated PowerShell)
```powershell
C:\soclab\sysmon\Sysmon64.exe -accepteula -i C:\soclab\sysmon\sysmonconfig.xml
Get-Service Sysmon64 | Format-Table Name, Status, StartType
(Get-Item C:\Windows\Sysmon64.exe).VersionInfo.FileVersion
```

VERIFY: install switches and the service name match the Sysinternals Sysmon page for the version
you downloaded.

Expected: service `Sysmon64` running, start type Automatic. Sysmon keeps running in every
snapshot; it is not one of the agents that are switched per SIEM.

## 5. Check events

Run something harmless, set a registry value, then read the newest Sysmon events:

Runs on: victim (PowerShell)
```powershell
whoami
reg add HKCU\Software\soclab-sysmoncheck /v x /d 1 /f
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 30 | Group-Object Id | Format-Table Name, Count
reg delete HKCU\Software\soclab-sysmoncheck /f
```

Expected: at least event IDs 1 and 13 in the list.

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
