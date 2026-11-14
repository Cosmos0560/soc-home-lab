# 09 Atomic Red Team and Defender lab mode

Invoke-AtomicRedTeam and the atomics folder at a pinned commit are installed in the victim during
a NAT window; then NAT is disconnected, Defender is put into lab mode, and the snapshot
`S20-atomic-ready` is taken (PLAN.md D16, D17). Only the owner runs these commands, and only
inside the victim. Claude never runs them, on the host or anywhere else.

Script: [lab/victim/defender-lab-mode.ps1](../../lab/victim/defender-lab-mode.ps1).

The order matters (amendment A24). Defender quarantines parts of the atomics folder if it is
downloaded while Defender is still scanning it, so: Tamper Protection off, then the path exclusion
for `C:\AtomicRedTeam`, then the NAT window with the downloads, then NAT disconnected, and only
then real-time protection off.

Before you start: revert the victim to `S10-telemetry` (runbook [02](02-snapshots.md)), boot it,
and check that all three agent services are stopped (runbook 06, section 4).

## 1. Pick the atomics commit (host)

In the host browser, open https://github.com/redcanaryco/atomic-red-team and note the full
40-character hash of the newest commit on the default branch. That commit is the pin; paste it in
chat (it goes into `versions.md` and, in Phase 3, into `mapping/mapping.yaml`).

## 2. Tamper Protection off (Windows Security, GUI only)

Windows Security -> Virus & threat protection -> Virus & threat protection settings -> Manage
settings -> Tamper Protection -> Off. It cannot be turned off from PowerShell (risk R9).

VERIFY: the menu path against Microsoft's "Protect security settings with tamper protection" page.

## 3. Path exclusion for `C:\AtomicRedTeam` (before any download)

Real-time protection stays on for now; only the atomics folder is excluded. The folder is created
first so that the zip file and the unpacked files below all live inside the excluded path.

Runs on: victim (elevated PowerShell)
```powershell
New-Item -ItemType Directory -Force C:\AtomicRedTeam | Out-Null
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
(Get-MpPreference).ExclusionPath
```

Expected: the list contains `C:\AtomicRedTeam`. The lab-mode script of step 7 adds the same
exclusion again, which is harmless.

VERIFY: `Add-MpPreference -ExclusionPath` and the `ExclusionPath` property against Microsoft's
Defender PowerShell module reference.

## 4. NAT window: modules and atomics

Connect the NAT adapter (Network Adapter, the first one), then install the modules:

Runs on: victim (elevated PowerShell)
```powershell
Install-Module -Name invoke-atomicredteam, powershell-yaml -Scope AllUsers -Repository PSGallery
Get-InstalledModule -Name invoke-atomicredteam, powershell-yaml | Format-Table Name, Version
```

Accept the NuGet provider prompt and the untrusted-repository prompt for PSGallery if they
appear. VERIFY: module names and the install command against the Invoke-AtomicRedTeam wiki page
"Installing Invoke-AtomicRedTeam".

Download the atomics at the pinned commit, with `<commit>` replaced by the hash from step 1. The
zip file is saved and unpacked inside `C:\AtomicRedTeam`, which is excluded:

Runs on: victim (elevated PowerShell)
```powershell
$commit = "<commit>"
$work = "C:\AtomicRedTeam\download"
New-Item -ItemType Directory -Force $work | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/redcanaryco/atomic-red-team/archive/$commit.zip" -OutFile "$work\atomic-red-team-$commit.zip"
Expand-Archive -Path "$work\atomic-red-team-$commit.zip" -DestinationPath "$work\art" -Force
Move-Item -Path "$work\art\atomic-red-team-$commit\atomics" -Destination C:\AtomicRedTeam\atomics
Remove-Item -Recurse -Force $work
Get-ChildItem C:\AtomicRedTeam\atomics -Directory | Measure-Object
```

Expected: several hundred technique folders. If Defender still quarantines files under
`C:\AtomicRedTeam` (Windows Security -> Protection history), stop and report which technique
folders were affected and whether step 3's exclusion listed the path: the order of steps may then
need another change, which would be a recorded deviation.

VERIFY: the archive URL form for a commit (`/archive/<commit>.zip`) and the top-level folder name
inside the zip.

Load the module and set the atomics path (still in the NAT window):

Runs on: victim (elevated PowerShell)
```powershell
Import-Module invoke-atomicredteam
$PSDefaultParameterValues = @{ "Invoke-AtomicTest:PathToAtomicsFolder" = "C:\AtomicRedTeam\atomics" }
Get-Command Invoke-AtomicTest | Format-Table Name, Version, Source
```

Phase 3 continues here: the procedures then add `Invoke-AtomicTest <technique> -ShowDetailsBrief`
for the six victim techniques and `-GetPrereqs` for the chosen test GUIDs, still in the NAT
window. The `-ShowDetailsBrief` output is saved on the victim as `C:\soclab\showdetails.txt` and
reaches the host as `inbox/atomics/showdetails.txt` through the SIEM-VM route of runbook 03,
section B2, in the victim -> host direction (amendment A23); the transfer folder is deleted
afterwards.

## 5. Disconnect NAT

Disconnect the NAT adapter (VM -> Removable Devices -> Network Adapter -> Disconnect), then check:

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
```

Expected: no output.

## 6. Bring the lab-mode script into the victim

Transfer [lab/victim/defender-lab-mode.ps1](../../lab/victim/defender-lab-mode.ps1) to
`C:\soclab\defender-lab-mode.ps1` with the host -> victim route of runbook 03, section B2 (host
`scp` to the SIEM VM, victim `scp` from it, compare the SHA-256 hashes, delete `~/xfer/`). The
script refuses to run outside `win10-victim`, while a default route exists, or while Tamper
Protection is on.

## 7. Defender lab mode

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
- Defender PowerShell module (`Set-MpPreference`, `Add-MpPreference`, `Get-MpComputerStatus`): https://learn.microsoft.com/powershell/module/defender/
- Tamper protection: https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection
- Defender exclusions: https://learn.microsoft.com/defender-endpoint/configure-exclusions-microsoft-defender-antivirus
- PowerShell Gallery: https://www.powershellgallery.com/packages/invoke-atomicredteam
