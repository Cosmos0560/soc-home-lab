# T1685.005 Disable or Modify Tools: Clear Windows Event Logs: incident write-up

## Summary

On `win10-victim`, the account `labadmin` used `wevtutil.exe` to clear the Security log and then the System
log. Attackers do this to remove their traces. All three SIEMs reported it, by the command and by the event
that Windows writes about the clearing itself. The SIEMs still hold what the two logs had sent before.

- Technique: T1685.005 Disable or Modify Tools: Clear Windows Event Logs, tactic: defense impairment (it was
  T1070.001 Clear Windows Event Logs in older ATT&CK versions)
- Procedure: [t1685-005-clear-event-logs](../lab/procedures/t1685-005-clear-event-logs.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-27T11:34:09Z | Wazuh | the Security log was cleared; rule 100170 fires | Security 1102, `alerts.jsonl` |
| 2026-12-27T11:34:10Z | Wazuh | the System log was cleared; rule 100171 fires | System 104, `alerts.jsonl` |
| 2026-12-27T11:34:10Z | Wazuh | `wevtutil cl Security`; rule 100172 fires | Sysmon 1, `alerts.jsonl` |
| 2026-12-27T11:34:11Z | Wazuh | `wevtutil cl System`; rule 100172 fires | Sysmon 1, `alerts.jsonl` |
| 2026-12-27T12:42:12Z | Splunk | `wevtutil cl Security`, the Security log is cleared, `wevtutil cl System`, the System log is cleared | Sysmon 1, Security 1102, System 104, `alerts.jsonl` |
| 2026-12-27T14:08:11Z | Elastic | `wevtutil cl Security`, and the Security log is cleared | Sysmon 1 and Security 1102, `events.jsonl` |
| 2026-12-27T14:08:12Z | Elastic | `wevtutil cl System`, and the System log is cleared; the four alerts follow between 14:12:33 and 14:12:38, when the rules ran next | Sysmon 1 and System 104, `events.jsonl` and `alerts.jsonl` |

In Wazuh the effect seems to come before the cause. Wazuh stamps an event when it arrives, and the logs
arrive separately. The victim's own time in the same events (`systemTime`) gives the right order: the first
`wevtutil.exe` at 11:34:11.058, the cleared Security log at 11:34:11.076.

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100170 (once), 100171 (once), 100172 (twice) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1685-005-clear-event-logs/wazuh) |
| Splunk | Security Event Log Cleared (1 event), Event Log Cleared as Reported in the System Log (1 event), Event Log Cleared with wevtutil.exe (2 events) | `conversions/splunk/t1685_005_security_log_cleared.spl`, `conversions/splunk/t1685_005_system_log_cleared.spl`, `conversions/splunk/t1685_005_wevtutil_clear.spl` | detected | [evidence](../../evidence/t1685-005-clear-event-logs/splunk) |
| Elastic | SIGMA - Security Event Log Cleared (1 alert), SIGMA - Event Log Cleared as Reported in the System Log (1 alert), SIGMA - Event Log Cleared with wevtutil.exe (2 alerts) | `conversions/elastic/t1685_005_security_log_cleared.lucene`, `conversions/elastic/t1685_005_system_log_cleared.lucene`, `conversions/elastic/t1685_005_wevtutil_clear.lucene` | detected | [evidence](../../evidence/t1685-005-clear-event-logs/elastic) |

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92052 (`cmd.exe` started by an unusual parent), 92154, 61104 and 67027 (Windows background activity) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rules 100170 and 100171 stand in front of stock rules 60117, 63103 and 63104, which report the same two
events. Wazuh would have noticed the clearing without this project.

### What the SIEM still knew after the clear

The file `events-before.jsonl` of each run holds Security events from before the clear, exported from the
SIEM after it. On the victim these events were gone.

| SIEM | Window before the run | Events from before the clear |
|---|---|---|
| Wazuh | about two minutes | 25 |
| Splunk | 32 seconds | 16 |
| Elastic | about two minutes | 19 |

The numbers cannot be compared with each other: the windows differ, and each run is another session.

## Triage

1. Open event 1102 or 104. It names the account that cleared the log. Event 104 also names the log.
2. Find the process: `wevtutil.exe` with `cl`, and its parents. `cmd.exe` under `powershell.exe` is a script
   or a person at a shell.
3. Ask why now. Read the SIEM for the same host in the hour before the clear. The answer is usually there.
4. Look for the other ways to blind a host: stopped services, a changed audit policy, a stopped agent.
5. Ask the account's owner, or look for a change ticket.

- False positive: preparing a machine image, or an administrator with a ticket.
- True positive: a clear of the Security log on a host in normal use, without an owner.
- Escalate to L2 in every case without a ticket. Clearing is rarely the first step of an attack.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Command line | `wevtutil cl Security`, `wevtutil cl System` | Sysmon 1 |
| Event | Security 1102, System 104 | written by Windows into the emptied log |
| Process chain | `powershell.exe` > `cmd.exe` > `wevtutil.exe` | Sysmon 1 |

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Defense impairment | T1685.005 Clear Windows Event Logs | Security 1102 and System 104, and the commands before them |

## Containment and response

- In production: isolate the host; keep the SIEM data of the host from the hours before, and extend its
  retention; collect what is still there (Sysmon and PowerShell logs were not cleared here); check the account
  and its other sessions.
- In the lab: the victim was set back to its snapshot.

## Detection gaps

- None of the three SIEMs missed this procedure.
- The process rule sees only `wevtutil.exe`. `Clear-EventLog` in PowerShell or the button in Event Viewer is
  left to the events 1102 and 104, which come in every case.
- An attacker who stops the agent first, or the event log service, is not seen by these rules.
- What was written between the last transfer and the clear would be lost. The runs did not measure it.
- Defender uses `wevtutil.exe` for its own work: 12 times in the Splunk session, visible on the screenshot. The
  converted search asks for `cl` or `clear-log` and leaves them out.

## Lessons learned

- This attack works against the host, not against the SIEM. Sending logs away at once is the defence.
- Clearing a log is loud: Windows reports it as the first event of the empty log.
- When the order of events matters, compare the host's own time, not the time of arrival.
