# T1547.001 Registry Run Keys / Startup Folder: incident write-up

## Summary

On `win10-victim`, the account `labadmin` used `reg.exe` to write a value under its own Run key. Windows
starts every program that is named there at the next logon, so this is a simple way to survive a restart.
All three SIEMs reported the registry change. The program that the value names does not exist.

- Technique: T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder, tactics:
  persistence, privilege escalation
- Procedure: [t1547-001-registry-run-key](../lab/procedures/t1547-001-registry-run-key.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-26T21:23:18Z | Wazuh | `powershell.exe` starts `cmd.exe`, which starts `reg.exe` with `REG ADD` | Sysmon 1, `events.jsonl` |
| 2026-12-26T21:23:18Z | Wazuh | the value `Atomic Red Team` is written; rule 100140 fires | Sysmon 13, `alerts.jsonl` |
| 2026-12-26T22:55:01Z | Splunk | `cmd.exe`, then `reg.exe` with `REG ADD` | Sysmon 1, `events.jsonl` |
| 2026-12-26T22:55:01Z | Splunk | the value is written | Sysmon 13, `alerts.jsonl` |
| 2026-12-27T09:14:41Z | Elastic | the value is written; the alert follows at 09:15:24, when the rule ran next | Sysmon 13, `events.jsonl` and `alerts.jsonl` |

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100140 (once) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1547-001-registry-run-key/wazuh) |
| Splunk | Value Set Under a Registry Run Key (1 event) | `conversions/splunk/t1547_001_run_key_set.spl` | detected | [evidence](../../evidence/t1547-001-registry-run-key/splunk) |
| Elastic | SIGMA - Value Set Under a Registry Run Key (1 alert) | `conversions/elastic/t1547_001_run_key_set.lucene` | detected | [evidence](../../evidence/t1547-001-registry-run-key/elastic) |

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92041 (level 10, on the `reg.exe` command), 92052 (`cmd.exe` started by an unusual parent), 67027 (a process was created) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rule 100140 stands in front of stock rule 92302, which reports a Run key written by `reg.exe`. Wazuh would
therefore have noticed this change without the project.

## Triage

1. Read the value: which program does it start (`Details`)? Here `C:\Path\AtomicRedTeam.exe`.
2. Check that file: does it exist, is it signed, where does it lie? A path that a normal user can write to
   is a bad sign. Here there is no such file.
3. Look at the process that wrote the value. An installer writes its own Run value; `reg.exe` under `cmd.exe`
   and `powershell.exe` is a script or a person.
4. See whose key it is. A value under `HKU` with a SID starts for that user only; one under `HKLM` starts for
   everybody.
5. Look for a logon after the change: the program may have run already.

- False positive: an installer or a program with the setting "start with Windows", from a signed file.
- True positive: an unknown file, a script or a temporary folder in the value, or `reg.exe` started by an
  Office program or a browser.
- Escalate to L2 if the file exists and nobody knows it, if it has already run, or if the same value is on
  more than one host.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Registry value | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, value `Atomic Red Team` | Sysmon 13; the event shows the key under `HKU` and the user's SID |
| File path | `C:\Path\AtomicRedTeam.exe` | content of the value; the file does not exist |
| Process chain | `powershell.exe` > `cmd.exe` > `reg.exe` | Sysmon 1 |

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Persistence | T1547.001 Registry Run Keys / Startup Folder | Sysmon 13: a value under a Run key |
| Privilege escalation | T1547.001 Registry Run Keys / Startup Folder | named by ATT&CK for this technique; not shown here, because the value starts a program with the rights of the same user |

## Containment and response

- In production: save the value and the file it names, then remove both; look for other places that start
  programs (services, scheduled tasks, startup folders); find out how the writer got onto the host; search the
  other hosts for the same value.
- In the lab: the victim is set back to its snapshot before the next session, which removes the value.

## Detection gaps

- None of the three SIEMs missed this procedure. One run per SIEM shows that the rule works here, not how
  often it is wrong on a busy network. Installers use these keys every day.
- The rule needs Sysmon event 13 and a Sysmon configuration that records these keys. The startup folder, which
  belongs to the same technique, is not covered.
- The rule reports the write, not its danger: it does not judge the program in the value.
- In Wazuh the higher level went to a wrong reason. 92041 (level 10) says that the value looks like Base64;
  it is a plain file path.

## Lessons learned

- For persistence, the value matters more than the key: the path in `Details` decides the case.
- `HKCU` in a command becomes `HKU` with a SID in the event. A rule or a search for `HKCU` would find nothing.
- An alert text is a hint, not a finding. Read the event before repeating what the rule says.
