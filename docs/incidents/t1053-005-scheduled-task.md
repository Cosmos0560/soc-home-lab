# T1053.005 Scheduled Task: incident write-up

## Summary

On `win10-victim`, the account `labadmin` used `schtasks.exe` to register a task with the name `spawn` that
starts `cmd.exe` once at 20:10. Attackers use tasks to run a program later, again and again, or as another
user. All three SIEMs reported both signs: the command, and the Security event of the new task.

- Technique: T1053.005 Scheduled Task/Job: Scheduled Task, tactics: execution, persistence, privilege
  escalation
- Procedure: [t1053-005-scheduled-task](../lab/procedures/t1053-005-scheduled-task.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-26T21:24:15Z | Wazuh | `powershell.exe` starts `cmd.exe`, which starts `schtasks.exe /Create`; rule 100150 fires | Sysmon 1, `alerts.jsonl` |
| 2026-12-26T21:24:15Z | Wazuh | the task `\spawn` is registered; rule 100151 fires | Security 4698, `alerts.jsonl` |
| 2026-12-26T22:55:13Z | Splunk | `cmd.exe`, then `schtasks.exe /Create` | Sysmon 1, `events.jsonl` and `alerts.jsonl` |
| 2026-12-26T22:55:13Z | Splunk | the task `\spawn` is registered | Security 4698, `alerts.jsonl` |
| 2026-12-27T09:16:12Z | Elastic | `schtasks.exe /Create`, and the task is registered; the two alerts follow at 09:20:29 and 09:20:32, when the rules ran next | Sysmon 1 and Security 4698, `events.jsonl` and `alerts.jsonl` |

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100150 (once), 100151 (once) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1053-005-scheduled-task/wazuh) |
| Splunk | Scheduled Task Created with schtasks.exe (1 event), Scheduled Task Registered (1 event) | `conversions/splunk/t1053_005_schtasks_create.spl`, `conversions/splunk/t1053_005_task_registered.spl` | detected | [evidence](../../evidence/t1053-005-scheduled-task/splunk) |
| Elastic | SIGMA - Scheduled Task Created with schtasks.exe (1 alert), SIGMA - Scheduled Task Registered (1 alert) | `conversions/elastic/t1053_005_schtasks_create.lucene`, `conversions/elastic/t1053_005_task_registered.lucene` | detected | [evidence](../../evidence/t1053-005-scheduled-task/elastic) |

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92004 (PowerShell started a command shell), 92154 (`schtasks.exe` loaded `taskschd.dll`), 67027 (a process was created) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rule 100151 stands in front of stock rule 60228, which reports event 4698 too.

## Triage

1. Open event 4698. It names the task, the account, and holds the whole task as XML: what it runs, when, and
   as whom.
2. Judge the action. `cmd.exe` without a script is odd; a script in a temporary folder or an encoded
   PowerShell command is worse.
3. Look at the process that made it. `schtasks.exe` under `cmd.exe` and `powershell.exe` is a script or a
   person; Windows and most installers register tasks without it.
4. Look at the trigger. "Once, today" fits an attacker who wants to run something as a different process;
   "at every logon" fits persistence.
5. Check whether it has run: a process whose parent is the task scheduler service, near the start time.

- False positive: an installer, an update service or an administrator's script, with a name that says so.
- True positive: a meaningless name such as `spawn`, a shell as action, and nobody who claims it.
- Escalate to L2 if the task runs as `SYSTEM`, has already started something, or was made from another host.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Scheduled task | `\spawn` | Security 4698 |
| Command line | `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` | Sysmon 1 |
| Process chain | `powershell.exe` > `cmd.exe` > `schtasks.exe` | Sysmon 1 |

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Persistence | T1053.005 Scheduled Task | Security 4698: a new task |
| Execution | T1053.005 Scheduled Task | the task would start `cmd.exe`; the evidence does not show it running |
| Privilege escalation | T1053.005 Scheduled Task | named by ATT&CK for this technique; not shown here |

## Containment and response

- In production: export the task as XML, then disable it; stop what it started; check the other tasks and
  autostart places of the host; reset the account if it was misused; search the other hosts for the same name
  and action.
- In the lab: the victim is set back to its snapshot before the next session, which removes the task.

## Detection gaps

- None of the three SIEMs missed this procedure. One run per SIEM shows that the rules work here, not how often
  they are wrong on a busy network. Event 4698 in particular also comes from Windows itself, which is why its
  rule has a low level.
- A task made with PowerShell (`Register-ScheduledTask`) or through the COM interface has no `schtasks.exe`. Only
  the 4698 rule is left then.
- Event 4698 exists only if the audit policy for "Other Object Access Events" is on. It is on in this lab.
- A change to an existing task (event 4702) is not covered.
- Time to alert differs: Elastic runs its rules every five minutes and reported after a little more than four
  minutes. The Splunk searches were started by hand.

## Lessons learned

- 4698 is the better event to work with, because it holds the whole task. The process event is the better one
  to be alerted by, because it is rarer.
- Two weak signals within one second are one strong one. A rule that joins them would allow a higher level.
- The start time in the command is local time, while the SIEMs show UTC. In this lab both are the same; on a
  real host this is an easy mistake in a timeline.
