# T1059.001 PowerShell: encoded command

cmd.exe starts PowerShell with a Base64 command: `powershell.exe -e  <base64>`, with the short
parameter `-e` and two spaces. The command only prints text.

| | |
|---|---|
| Mapping key | `t1059-001-powershell-encoded-command` |
| Atomic test | T1059.001 test 17, "PowerShell Command Execution" |
| GUID | `a538de64-1c74-46ed-aa60-b995ed302598` |
| Atomics commit | `145712bc6e89d567245eb3219459e09f7cd8db16` |
| Runs | as any user; no download; no cleanup command |
| Sigma rules | `t1059_001_powershell_encoded_command` |
| Wazuh rules | 100120 |
| Stock Wazuh rules they take over | 92032 (child of cmd /c); 92057 when PowerShell is the parent |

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
$log = "C:\soclab\runs\T1059.001-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmZ") + ".csv"
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Invoke-AtomicTest T1059.001 -TestGuids a538de64-1c74-46ed-aa60-b995ed302598 -PathToAtomicsFolder C:\AtomicRedTeam\atomics -ExecutionLogPath $log
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
Import-Csv $log | Format-List
```

Write down the UTC time of the log and the second printed time. They are `start_utc` and `end_utc`
in `run.yaml`; the time of the log must lie between the two printed ones.

VERIFY: the parameters `-TestGuids`, `-PathToAtomicsFolder` and `-ExecutionLogPath`, and the name of
the UTC column in the log, against the Invoke-AtomicRedTeam wiki for the installed module version.

## 3. Export

Wait 1-3 minutes, then export events and alerts for the window with runbook
[11](../11-run-and-export.md), sections 4 and 5, into `inbox/t1059-001-powershell-encoded-command/<siem>/`. These values of
`run.yaml` are the same for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1059-001-powershell-encoded-command
technique: T1059.001
procedure:
  kind: atomic
  atomic_guid: a538de64-1c74-46ed-aa60-b995ed302598
  runs_on: victim
time_source: atomic-execution-log
failed_attempts: null
```

## 4. Clean up

The test has no cleanup command. The revert to `S20-atomic-ready` undoes everything.

Power the victim off. The next run starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
- The test at the pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/145712bc6e89d567245eb3219459e09f7cd8db16/atomics/T1059.001/T1059.001.md
- Invoke-AtomicRedTeam wiki: https://github.com/redcanaryco/invoke-atomicredteam/wiki
