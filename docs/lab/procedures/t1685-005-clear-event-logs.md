# T1685.005 Disable or Modify Tools: Clear Windows Event Logs

`wevtutil cl` empties an event log. The technique was T1070.001 in older ATT&CK versions
(PLAN.md P3-1). The test clears one log, so one run calls it twice: first for `Security`, then
for `System` (PLAN.md A6). Windows reports the first as Security 1102 and the second as System
104.

| | |
|---|---|
| Mapping key | `t1685-005-clear-event-logs` |
| Atomic test | T1685.005 test 1, "Clear Logs" |
| GUID | `e6abb60e-26b8-41da-8aae-0c35174b0967` |
| Atomics commit | `145712bc6e89d567245eb3219459e09f7cd8db16` |
| Runs | elevated; no download; no cleanup command |
| Sigma rules | `t1685_005_security_log_cleared`, `t1685_005_system_log_cleared`, `t1685_005_wevtutil_clear` |
| Wazuh rules | 100170, 100171, 100172 |
| Stock Wazuh rules they take over | 60117 and 63103; 63104; 92032 |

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
$log = "C:\soclab\runs\T1685.005-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmZ") + ".csv"
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Invoke-AtomicTest T1685.005 -TestGuids e6abb60e-26b8-41da-8aae-0c35174b0967 -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log -InputArgs @{ log_name = "Security" }
Invoke-AtomicTest T1685.005 -TestGuids e6abb60e-26b8-41da-8aae-0c35174b0967 -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log -InputArgs @{ log_name = "System" }
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Import-Csv $log | Format-List
```

Expected: two entries in the execution log. `start_utc` is the time of the first one.

VERIFY: `-InputArgs` against the Invoke-AtomicRedTeam wiki for the installed module version.

What was in the two logs before the clear and had already been sent is still in the SIEM. Export the
events of the 5 minutes before the window as well, as `events-before.json`: the write-up shows what
the SIEM still knows after the log is gone.

Write down the UTC time of the log and the second printed time. They are `start_utc` and `end_utc`
in `run.yaml`; the time of the log must lie between the two printed ones.

VERIFY: the parameters `-TestGuids`, `-PathToAtomicsFolder` and `-ExecutionLogPath`, and the name of
the UTC column in the log, against the Invoke-AtomicRedTeam wiki for the installed module version.

## 3. Export

Wait 1-3 minutes, then export events and alerts for the window with runbook
[11](../11-run-and-export.md), sections 4 and 5, into `inbox/t1685-005-clear-event-logs/<siem>/`. These values of
`run.yaml` are the same for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1685-005-clear-event-logs
technique: T1685.005
procedure:
  kind: atomic
  atomic_guid: e6abb60e-26b8-41da-8aae-0c35174b0967
  runs_on: victim
time_source: atomic-execution-log
failed_attempts: null
```

## 4. Clean up

The test has no cleanup command. The revert to `S20-atomic-ready` undoes everything.

Power the victim off. The next run starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1685.005: https://attack.mitre.org/techniques/T1685/005/
- The test at the pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/145712bc6e89d567245eb3219459e09f7cd8db16/atomics/T1685.005/T1685.005.md
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
