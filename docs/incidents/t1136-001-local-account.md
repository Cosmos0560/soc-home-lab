# T1136.001 Create Account: Local Account: incident write-up

## Summary

On `win10-victim`, the account `labadmin` started `cmd.exe` from PowerShell and created a new local
account, `T1136.001_CMD`, with `net user /add`. All three SIEMs reported both signs of it: the process
that asked for the account and the Security event that confirms it. On a real host this would be a way
to keep access after the first one is closed.

- Technique: T1136.001 Create Account: Local Account, tactic: persistence
- Procedure: [t1136-001-local-account](../lab/procedures/t1136-001-local-account.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

The password in the command line of the events is the public default value of the Atomic test, not a real
one. It is not repeated here.

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-26T14:55:48Z | Wazuh | `powershell.exe` starts `cmd.exe /c net user /add` | Sysmon 1, `events.jsonl` |
| 2026-12-26T14:55:48Z | Wazuh | `net.exe`, then its child `net1.exe`, with the same arguments; rule 100131 fires on both | Sysmon 1, `alerts.jsonl` |
| 2026-12-26T14:55:48Z | Wazuh | the account is created; rule 100130 fires | Security 4720, `alerts.jsonl` |
| 2026-12-26T14:55:48Z | Wazuh | the account is enabled, gets a password and joins the local group `Users` | Security 4722, 4724, 4732, `events.jsonl` |
| 2026-12-26T17:50:47Z | Splunk | `cmd.exe`, `net.exe` and `net1.exe` start one after the other | Sysmon 1, `events.jsonl` |
| 2026-12-26T17:50:47Z | Splunk | the account is created | Security 4720, `alerts.jsonl` |
| 2026-12-26T19:23:20Z | Elastic | `net.exe` and `net1.exe` start | Sysmon 1, `events.jsonl` |
| 2026-12-26T19:23:20Z | Elastic | the account is created; the three alerts follow at 19:25:30, when the rules ran next | Security 4720, `events.jsonl` and `alerts.jsonl` |

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100130 (once), 100131 (twice) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1136-001-local-account/wazuh) |
| Splunk | Local Account Created (1 event), User Account Added with net.exe (2 events) | `conversions/splunk/t1136_001_local_account_created.spl`, `conversions/splunk/t1136_001_net_user_add.spl` | detected | [evidence](../../evidence/t1136-001-local-account/splunk) |
| Elastic | SIGMA - Local Account Created (1 alert), SIGMA - User Account Added with net.exe (2 alerts) | `conversions/elastic/t1136_001_local_account_created.lucene`, `conversions/elastic/t1136_001_net_user_add.lucene` | detected | [evidence](../../evidence/t1136-001-local-account/elastic) |

One command gives two process hits because `net.exe` passes a `user` command on to `net1.exe`.

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 60109 (4722, account enabled), 60110 (4738, account changed), 60160 and 60170 (group membership), 92052 (`cmd.exe` started by an unusual parent), 67027 (a process was created) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rule 100130 stands in front of stock rule 60109, which would otherwise have reported event 4720 too. So
Wazuh notices a new account without this project; the project's rules add the command that made it.

## Triage

1. Open the 4720 event: who created the account (`SubjectUserName`), its name and its RID.
2. Look for the process around the same second. `net.exe` under `cmd.exe` under `powershell.exe` is a
   script or a person at a shell, not the Settings app or a management tool.
3. Check what the account got: 4732 shows the group. Here it is `Users`; the group `Administrators`
   would raise the severity at once.
4. Look for a logon of the new account (4624), and for what `labadmin` did in the minutes before.
5. Ask the owner of `labadmin`, or look for a change ticket.

- False positive: a known administrator or setup script, with a ticket and a name that follows the local
  convention.
- True positive: nobody claims it, the name is odd, or the parent process makes no sense for the host.
- Escalate to L2 at once if the account is in `Administrators`, has logged on, or if the creating account
  itself looks stolen.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Account | `T1136.001_CMD` | the new local account, on `win10-victim` |
| Command line | `net user /add "T1136.001_CMD"`, followed by a password | `net.exe` and `net1.exe` |
| Process chain | `powershell.exe` > `cmd.exe` > `net.exe` > `net1.exe` | Sysmon 1 |

The name is specific to this test. The process chain together with event 4720 is the part that carries over
to a real case.

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Persistence | T1136.001 Create Account: Local Account | Security 4720 for a new local account, created by `net user /add` |

## Containment and response

- In production: disable the new account rather than delete it, so that its SID can still be followed;
  end its sessions; reset the credentials of the account that created it; isolate the host if that account
  is not trusted any more; search the other hosts for the same name and command.
- In the lab: the cleanup command of the test removed the account after the Wazuh run, and the victim was
  later set back to its snapshot.

## Detection gaps

- None of the three SIEMs missed this procedure. One run per SIEM shows that the rule works here, not how
  often it is wrong on a busy network.
- The process rules only see `net.exe` and `net1.exe`. An account made with PowerShell
  (`New-LocalUser`) or through the Windows API is left to the 4720 rule.
- The Wazuh rule compares only the original file name of the program, while the Sigma rule also compares
  its path (see the comments in `wazuh/rules/soc_lab_rules.xml`).
- Time to alert differs: Elastic runs its rules every five minutes and reported about two minutes after
  the event. The Splunk searches were started by hand.
- The victim was not set back to its snapshot between the Wazuh and the Splunk run (`run.yaml` says so). It
  shows in the evidence: the new account has RID 1008 in Splunk and 1007 in Elastic.

## Lessons learned

- The two rules answer different questions: 4720 says that an account exists, the process event says how
  it was made. An analyst wants both in one view.
- One attack gives three hits. Grouping them by host and minute would save the analyst two of them.
- A password on a command line ends up in every SIEM that collects process events. That holds for real
  administrators as well.
