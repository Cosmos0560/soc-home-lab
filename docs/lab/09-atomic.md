# 09 Atomic Red Team and Defender lab mode

Invoke-AtomicRedTeam and the atomics folder at a pinned commit are installed in the victim during
a NAT window; then NAT is disconnected, Defender is put into lab mode, and the snapshot
`S20-atomic-ready` is taken (PLAN.md D16, D17). Only the owner runs these commands, and only
inside the victim. Claude never runs them, on the host or anywhere else.

Script: [lab/victim/defender-lab-mode.ps1](../../lab/victim/defender-lab-mode.ps1).

Before you start: revert the victim to `S10-telemetry` (runbook [02](02-snapshots.md)), boot it,
and check that all three agent services are stopped (runbook 06, section 4).

## 1. Pick the atomics commit (host)

In the host browser, open https://github.com/redcanaryco/atomic-red-team and note the full
40-character hash of the newest commit on the default branch. That commit is the pin; paste it in
chat (it goes into `versions.md` and, in Phase 3, into `mapping/mapping.yaml`).

## 2. Install the modules (victim, NAT window)

Connect Network Adapter 2 (NAT), then:

Runs on: victim (elevated PowerShell)
```powershell
Install-Module -Name invoke-atomicredteam, powershell-yaml -Scope AllUsers -Repository PSGallery
Get-InstalledModule -Name invoke-atomicredteam, powershell-yaml | Format-Table Name, Version
```

Accept the NuGet provider prompt and the untrusted-repository prompt for PSGallery if they
appear. VERIFY: module names and the install command against the Invoke-AtomicRedTeam wiki page
"Installing Invoke-AtomicRedTeam".

## 3. Download the atomics at the pinned commit (victim, NAT window)

With `<commit>` replaced by the hash from step 1:

Runs on: victim (elevated PowerShell)
```powershell
$commit = "<commit>"
New-Item -ItemType Directory -Force C:\AtomicRedTeam | Out-Null
Set-Location C:\soclab
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/redcanaryco/atomic-red-team/archive/$commit.zip" -OutFile "atomic-red-team-$commit.zip"
Expand-Archive -Path "atomic-red-team-$commit.zip" -DestinationPath C:\soclab\art -Force
Move-Item -Path "C:\soclab\art\atomic-red-team-$commit\atomics" -Destination C:\AtomicRedTeam\atomics
Remove-Item -Recurse -Force C:\soclab\art, "C:\soclab\atomic-red-team-$commit.zip"
Get-ChildItem C:\AtomicRedTeam\atomics -Directory | Measure-Object
```

Expected: several hundred technique folders. Defender is still fully on at this point (PLAN.md
D16 turns lab mode on only after NAT is disconnected). If Defender quarantines files under
`C:\AtomicRedTeam` during the download or extraction (Windows Security -> Protection history),
stop and report which technique folders were affected: the order of steps may then need to
change, which would be a recorded deviation.

VERIFY: the archive URL form for a commit (`/archive/<commit>.zip`) and the top-level folder name
inside the zip.

## 4. Load the module and set the atomics path

Runs on: victim (elevated PowerShell)
```powershell
Import-Module invoke-atomicredteam
$PSDefaultParameterValues = @{ "Invoke-AtomicTest:PathToAtomicsFolder" = "C:\AtomicRedTeam\atomics" }
Get-Command Invoke-AtomicTest | Format-Table Name, Version, Source
```

Phase 3 continues here: the procedures then add `Invoke-AtomicTest <technique> -ShowDetailsBrief`
for the six victim techniques and `-GetPrereqs` for the chosen test GUIDs, still in the NAT
window. Open point for Phase 3: amendment A5 says no file leaves the victim, while PLAN.md Phase 3
asks for the `-ShowDetailsBrief` output in `inbox/atomics/showdetails.txt`. How that output
reaches the host (for example: read on the victim's screen, or read the same YAML files at the
pinned commit in the host browser) is decided with the owner at the start of Phase 3.

## 5. Disconnect NAT

Untick "Connected" on Network Adapter 2, then check:

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
```

Expected: no output.

## 6. Tamper Protection off (Windows Security, GUI only)

Windows Security -> Virus & threat protection -> Virus & threat protection settings -> Manage
settings -> Tamper Protection -> Off. It cannot be turned off from PowerShell (risk R9).

VERIFY: the menu path against Microsoft's "Protect security settings with tamper protection" page.

## 7. Defender lab mode

Paste [lab/victim/defender-lab-mode.ps1](../../lab/victim/defender-lab-mode.ps1) into Notepad in
the victim and save it as `C:\soclab\defender-lab-mode.ps1` (host -> victim by copy and paste).
The script refuses to run outside `win10-victim`, while a default route exists, or while Tamper
Protection is on.

Runs on: victim (elevated PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1
```

Expected: `DisableRealtimeMonitoring : True`, `ExclusionPath` contains `C:\AtomicRedTeam`,
`RealTimeProtectionEnabled : False`, `IsTamperProtected : False`. Paste the
`AMProductVersion` and `AMEngineVersion` values in chat for `versions.md`.

## 8. Snapshot `S20-atomic-ready`

Shut the victim down and take `S20-atomic-ready` (powered off, runbook 02).

## 9. Check that lab mode survives a revert

Revert to `S20-atomic-ready`, boot, and check:

Runs on: victim (PowerShell)
```powershell
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, IsTamperProtected
Get-MpPreference | Format-List DisableRealtimeMonitoring, ExclusionPath
Get-Service -Name WazuhSvc, SplunkForwarder, "Elastic Agent", Sysmon64 | Format-Table Name, Status, StartType
```

Expected: real-time protection still off, Tamper Protection off, the three agents stopped
(Manual), Sysmon running. If Windows turned real-time protection back on after the boot, report
it: the run checklist (runbook 11) then re-runs the lab-mode script at the start of every run.

Paste in chat for `versions.md`: the atomics commit, the Invoke-AtomicRedTeam and powershell-yaml
versions, and the snapshot date.

## Sources to check

- Invoke-AtomicRedTeam wiki (install, `Invoke-AtomicTest`, execution logs): https://github.com/redcanaryco/invoke-atomicredteam/wiki
- Atomic Red Team atomics: https://github.com/redcanaryco/atomic-red-team
- Defender PowerShell module (`Set-MpPreference`, `Get-MpComputerStatus`): https://learn.microsoft.com/powershell/module/defender/
- Tamper protection: https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection
- PowerShell Gallery: https://www.powershellgallery.com/packages/invoke-atomicredteam
