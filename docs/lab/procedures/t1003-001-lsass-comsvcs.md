# T1003.001 OS Credential Dumping: LSASS Memory

PowerShell starts rundll32.exe with `comsvcs.dll`, the export `MiniDump`, the process ID of
lsass.exe and the file `lsass-comsvcs.dmp` in the temporary folder. The dump holds credentials
of the lab accounts: **it never leaves the victim** (PLAN.md T7). Do not copy, open or export
it; the cleanup deletes it.

| | |
|---|---|
| Mapping key | `t1003-001-lsass-comsvcs` |
| Atomic test | T1003.001 test 2, "Dump LSASS.exe Memory using comsvcs.dll" |
| GUID | `2536dee2-12fb-459a-8c37-971844fa73be` |
| Atomics commit | `145712bc6e89d567245eb3219459e09f7cd8db16` |
| Runs | elevated; no download; cleanup command |
| Sigma rules | `t1003_001_lsass_access`, `t1003_001_comsvcs_minidump` |
| Wazuh rules | 100160, 100161 |
| Stock Wazuh rules they take over | 92900; 92066, 92076 and 92032 |

Everything below is run by the owner on the victim, once per SIEM.

## 1. Before the run

Follow runbook [11](../11-run-and-export.md), sections 1 and 2, up to step 5: victim reverted to
`S20-atomic-ready`, NAT disconnected, only this SIEM's agent running. Then open one elevated
PowerShell window and keep it for the whole run. It turns lab mode on and loads the module:

Runs on: victim (elevated PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, IsTamperProtected
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Import-Module invoke-atomicredteam
New-Item -ItemType Directory -Force C:\soclab\runs | Out-Null
```

Expected: `RealTimeProtectionEnabled : False`. Wait until about 5 minutes after the boot.

## 2. Run the test

Paste the block as a whole. It prints the UTC time before and after, and then the execution log:

Runs on: victim (elevated PowerShell)
```powershell
$log = "C:\soclab\runs\T1003.001-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmZ") + ".csv"
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Invoke-AtomicTest T1003.001 -TestGuids 2536dee2-12fb-459a-8c37-971844fa73be -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Import-Csv $log | Format-List
```

Write down the UTC time of the log and the second printed time. They are `start_utc` and `end_utc`
in `run.yaml`; the time of the log must lie between the two printed ones.

VERIFY: the parameters `-TestGuids`, `-PathToAtomicsFolder` and `-ExecutionLogPath`, and the name of
the UTC column in the log, against the Invoke-AtomicRedTeam wiki for the installed module version.

## 3. Export

Wait 1-3 minutes, then export events and alerts for the window with runbook
[11](../11-run-and-export.md), sections 4 and 5, into `inbox/t1003-001-lsass-comsvcs/<siem>/`. These values of
`run.yaml` are the same for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1003-001-lsass-comsvcs
technique: T1003.001
procedure:
  kind: atomic
  atomic_guid: 2536dee2-12fb-459a-8c37-971844fa73be
  runs_on: victim
time_source: atomic-execution-log
failed_attempts: null
```

## 4. Clean up

Run this after the export: it deletes the dump. Then check that it is gone; the second command
must print `False`.

Runs on: victim (elevated PowerShell)
```powershell
Invoke-AtomicTest T1003.001 -TestGuids 2536dee2-12fb-459a-8c37-971844fa73be -PathToAtomicsFolder C:\AtomicRedTeam\atomics -Cleanup
Test-Path "$env:TEMP\lsass-comsvcs.dmp"
```

## 5. The extra run with Defender on (Phase 5, one SIEM)

One more run on any one SIEM records whether Defender prevents the technique (PLAN.md D16). Start
from `S20-atomic-ready` as in section 1, but restore Defender instead of turning lab mode on:

Runs on: victim (elevated PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1 -Restore
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, IsTamperProtected
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Import-Module invoke-atomicredteam
New-Item -ItemType Directory -Force C:\soclab\runs | Out-Null
```

Expected: `RealTimeProtectionEnabled : True`. Then run sections 2, 3 and 4 unchanged, with
`defender_lab_mode: false` in `run.yaml`, and export the events of the Defender Operational log for
the window too. The exports go to `evidence/t1003-001-lsass-comsvcs/<siem>-defender-on/`. Result of
2026-12-27: `prevented`; the framework printed "Access is denied" and there was no dump file.

Power the victim off. The next run starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1003.001: https://attack.mitre.org/techniques/T1003/001/
- The test at the pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/145712bc6e89d567245eb3219459e09f7cd8db16/atomics/T1003.001/T1003.001.md
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
- Defender PowerShell module: https://learn.microsoft.com/powershell/module/defender/
