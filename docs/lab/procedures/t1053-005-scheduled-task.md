# T1053.005 Scheduled Task

`SCHTASKS /Create` registers the task `spawn`, which would start cmd.exe once at 20:10 local
time.

| | |
|---|---|
| Mapping key | `t1053-005-scheduled-task` |
| Atomic test | T1053.005 test 2, "Scheduled task Local" |
| GUID | `42f53695-ad4a-4546-abb6-7d837f644a71` |
| Atomics commit | `145712bc6e89d567245eb3219459e09f7cd8db16` |
| Runs | as any user; no download; cleanup command |
| Sigma rules | `t1053_005_schtasks_create`, `t1053_005_task_registered` |
| Wazuh rules | 100150, 100151 |
| Stock Wazuh rules they take over | 92032 and 92004; 60228 |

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
$log = "C:\soclab\runs\T1053.005-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmZ") + ".csv"
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Invoke-AtomicTest T1053.005 -TestGuids 42f53695-ad4a-4546-abb6-7d837f644a71 -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Import-Csv $log | Format-List
```

If 20:10 local time has already passed, schtasks prints a warning that the task may not run. It is
still registered, which is what the rules look for. Do not start a run a few minutes before 20:10
local time: the task would then really start cmd.exe inside the window.

Write down the UTC time of the log and the second printed time. They are `start_utc` and `end_utc`
in `run.yaml`; the time of the log must lie between the two printed ones.

VERIFY: the parameters `-TestGuids`, `-PathToAtomicsFolder` and `-ExecutionLogPath`, and the name of
the UTC column in the log, against the Invoke-AtomicRedTeam wiki for the installed module version.

## 3. Export

Wait 1-3 minutes, then export events and alerts for the window with runbook
[11](../11-run-and-export.md), sections 4 and 5, into `inbox/t1053-005-scheduled-task/<siem>/`. These values of
`run.yaml` are the same for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1053-005-scheduled-task
technique: T1053.005
procedure:
  kind: atomic
  atomic_guid: 42f53695-ad4a-4546-abb6-7d837f644a71
  runs_on: victim
time_source: atomic-execution-log
failed_attempts: null
```

## 4. Clean up

Run this after the export: it deletes the task.

Runs on: victim (elevated PowerShell)
```powershell
Invoke-AtomicTest T1053.005 -TestGuids 42f53695-ad4a-4546-abb6-7d837f644a71 -PathToAtomicsFolder C:\AtomicRedTeam\atomics -Cleanup
```

Power the victim off. The next run starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1053.005: https://attack.mitre.org/techniques/T1053/005/
- The test at the pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/145712bc6e89d567245eb3219459e09f7cd8db16/atomics/T1053.005/T1053.005.md
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
