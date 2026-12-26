# T1136.001 Create Account: Local Account

`net user /add` creates the local account `T1136.001_CMD`. Name and password are the public
default values of the Atomic test (PLAN.md A7). The password is visible in the command line of
the events, and is not repeated in this repository.

This is also the smoke run of Phase 3 on all three SIEMs (runbook
[12](../12-detections.md)).

| | |
|---|---|
| Mapping key | `t1136-001-local-account` |
| Atomic test | T1136.001 test 4, "Create a new user in a command prompt" |
| GUID | `6657864e-0323-4206-9344-ac9cd7265a4f` |
| Atomics commit | `145712bc6e89d567245eb3219459e09f7cd8db16` |
| Runs | elevated; no download; cleanup command |
| Sigma rules | `t1136_001_local_account_created`, `t1136_001_net_user_add` |
| Wazuh rules | 100130, 100131 |
| Stock Wazuh rules they take over | 60109; 92031, 92032, 92033, 92036, 92039 and 92040 |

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
$log = "C:\soclab\runs\T1136.001-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmZ") + ".csv"
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Invoke-AtomicTest T1136.001 -TestGuids 6657864e-0323-4206-9344-ac9cd7265a4f -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Import-Csv $log | Format-List
```

Expected: one account creation (Security 4720) and two process events, because `net.exe` starts
`net1.exe` with the same arguments.

Write down the UTC time of the log and the second printed time. They are `start_utc` and `end_utc`
in `run.yaml`; the time of the log must lie between the two printed ones.

VERIFY: the parameters `-TestGuids`, `-PathToAtomicsFolder` and `-ExecutionLogPath`, and the name of
the UTC column in the log, against the Invoke-AtomicRedTeam wiki for the installed module version.

## 3. Export

Wait 1-3 minutes, then export events and alerts for the window with runbook
[11](../11-run-and-export.md), sections 4 and 5, into `inbox/t1136-001-local-account/<siem>/`. These values of
`run.yaml` are the same for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1136-001-local-account
technique: T1136.001
procedure:
  kind: atomic
  atomic_guid: 6657864e-0323-4206-9344-ac9cd7265a4f
  runs_on: victim
time_source: atomic-execution-log
failed_attempts: null
```

## 4. Clean up

Run this after the export: it deletes the account, and that is activity of its own.

Runs on: victim (elevated PowerShell)
```powershell
Invoke-AtomicTest T1136.001 -TestGuids 6657864e-0323-4206-9344-ac9cd7265a4f -PathToAtomicsFolder C:\AtomicRedTeam\atomics -Cleanup
```

Power the victim off. The next run starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1136.001: https://attack.mitre.org/techniques/T1136/001/
- The test at the pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/145712bc6e89d567245eb3219459e09f7cd8db16/atomics/T1136.001/T1136.001.md
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
