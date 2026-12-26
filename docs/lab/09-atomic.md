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

The pin is commit `145712bc6e89d567245eb3219459e09f7cd8db16` of
https://github.com/redcanaryco/atomic-red-team: the newest commit with a verified signature on the day
the owner chose it (a newer one was an unsigned docs-generator commit). It is recorded in `versions.md`
and, in Phase 3, in `mapping/mapping.yaml`.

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
appear. The installed versions are in `versions.md`.

Download the atomics at the pinned commit. The zip file is saved and unpacked inside
`C:\AtomicRedTeam`, which is excluded:

Runs on: victim (elevated PowerShell)
```powershell
$commit = "145712bc6e89d567245eb3219459e09f7cd8db16"
$work = "C:\AtomicRedTeam\download"
New-Item -ItemType Directory -Force $work | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/redcanaryco/atomic-red-team/archive/$commit.zip" -OutFile "$work\atomic-red-team-$commit.zip"
Get-FileHash -Algorithm SHA256 "$work\atomic-red-team-$commit.zip"
Expand-Archive -Path "$work\atomic-red-team-$commit.zip" -DestinationPath "$work\art" -Force
Move-Item -Path "$work\art\atomic-red-team-$commit\atomics" -Destination C:\AtomicRedTeam\atomics
Remove-Item -Recurse -Force $work
Get-ChildItem C:\AtomicRedTeam\atomics -Directory | Measure-Object
```

Expected: the zip's sha256 as in `versions.md`, and 354 technique folders. If Defender still
quarantines files under `C:\AtomicRedTeam` (Windows Security -> Protection history), stop and report
which technique folders were affected and whether step 3's exclusion listed the path: the order of
steps may then need another change, which would be a recorded deviation.

Load the module and set the atomics path (still in the NAT window):

Runs on: victim (elevated PowerShell)
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Import-Module invoke-atomicredteam
$PSDefaultParameterValues = @{ "Invoke-AtomicTest:PathToAtomicsFolder" = "C:\AtomicRedTeam\atomics" }
Get-Command Invoke-AtomicTest | Format-Table Name, Version, Source
```

The tests chosen in Phase 3 have no prerequisites, so `-GetPrereqs` is not used and Phase 3 needs no
NAT window and no new `S20-atomic-ready` (PLAN.md P3-3). The owner ran `Invoke-AtomicTest <technique>
-ShowDetailsBrief` for the six victim techniques later, from `S20-atomic-ready` with NAT
disconnected. The output was saved on the victim as `C:\soclab\showdetails.txt` and reached the host as
`inbox/atomics/showdetails.txt` through the SIEM-VM route of runbook 03, section B2, in the victim ->
host direction (amendment A23); the transfer folder was deleted afterwards. The complete command
of each run is in its procedure under `docs/lab/procedures/`.

## 5. Disconnect NAT

Disconnect the NAT adapter (VM -> Removable Devices -> Network Adapter -> Disconnect), then check:

Runs on: victim (PowerShell)
```powershell
Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
```

Expected: no output. If a stale route is printed, remove it as in runbook 03, step A5: the lab-mode
script refuses to run while a default route exists.

## 6. Bring the lab-mode script into the victim

Transfer [lab/victim/defender-lab-mode.ps1](../../lab/victim/defender-lab-mode.ps1) to
`C:\soclab\defender-lab-mode.ps1` with the host -> victim route of runbook 03, section B2 (host
`scp` to the SIEM VM, victim `scp` from it, compare the SHA-256 hashes, delete `~/xfer/`). The
script refuses to run outside `win10-victim`, while a default route exists, or while Tamper
Protection is on.

## 7. Defender lab mode

Runs on: victim (elevated PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1
```

Expected: `DisableRealtimeMonitoring : True`, `ExclusionPath` contains `C:\AtomicRedTeam`,
`RealTimeProtectionEnabled : False`, `IsTamperProtected : False`. The `AMProductVersion` and
`AMEngineVersion` values are in `versions.md`.

## 8. Snapshot `S20-atomic-ready`

Shut the victim down and take `S20-atomic-ready` (powered off, runbook 02).

## 9. After every revert: apply lab mode again

Windows turns real-time protection back on at every boot, so the snapshot does not keep that part of
lab mode (the exclusion and Tamper Protection stay as they were). Run the script again at the start
of every run, then check:

Runs on: victim (elevated PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, IsTamperProtected
Get-MpPreference | Format-List DisableRealtimeMonitoring, ExclusionPath
Get-Service -Name WazuhSvc, SplunkForwarder, "Elastic Agent", Sysmon64 | Format-Table Name, Status, StartType
```

Expected: real-time protection off, Tamper Protection off, the three agents stopped (Manual), Sysmon
running. The run checklist (runbook 11, section 2) has the same step.

## Sources to check

- Invoke-AtomicRedTeam wiki (install, `Invoke-AtomicTest`, execution logs): https://github.com/redcanaryco/invoke-atomicredteam/wiki
- Atomic Red Team atomics: https://github.com/redcanaryco/atomic-red-team
- Defender PowerShell module (`Set-MpPreference`, `Add-MpPreference`, `Get-MpComputerStatus`): https://learn.microsoft.com/powershell/module/defender/
- Tamper protection: https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection
- Defender exclusions: https://learn.microsoft.com/defender-endpoint/configure-exclusions-microsoft-defender-antivirus
- PowerShell Gallery: https://www.powershellgallery.com/packages/invoke-atomicredteam
