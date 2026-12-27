# T1059.001 PowerShell: encoded command: incident write-up

## Summary

On `win10-victim`, the account `labadmin` started PowerShell with a Base64 command: `powershell.exe -e`
followed by a long string. Attackers use this form to hide what a script does and to avoid trouble with
quotes. All three SIEMs reported the process. Decoded, the command only prints a line of text.

- Technique: T1059.001 Command and Scripting Interpreter: PowerShell, tactic: execution
- Procedure: [t1059-001-powershell-encoded-command](../lab/procedures/t1059-001-powershell-encoded-command.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-26T21:22:17Z | Wazuh | `powershell.exe` starts `cmd.exe /c powershell.exe -e` with the encoded command | Sysmon 1, `events.jsonl` |
| 2026-12-26T21:22:17Z | Wazuh | `cmd.exe` starts `powershell.exe -e`; rule 100120 fires | Sysmon 1, `alerts.jsonl` |
| 2026-12-26T21:22:17Z | Wazuh | PowerShell logs the decoded script | PowerShell 4104, `events.jsonl` |
| 2026-12-26T22:54:26Z | Splunk | `cmd.exe`, then `powershell.exe -e` | Sysmon 1, `events.jsonl` and `alerts.jsonl` |
| 2026-12-26T22:54:26Z | Splunk | PowerShell logs the decoded script | PowerShell 4104, `events.jsonl` |
| 2026-12-27T09:13:10Z | Elastic | `cmd.exe` starts `powershell.exe -e`; the alert follows at 09:15:24, when the rule ran next | Sysmon 1, `events.jsonl` and `alerts.jsonl` |

The times are those of the victim. Wazuh received the first events a little earlier by its own clock
(21:22:16), so the export window of that run starts there (`run.yaml`).

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100120 (once) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1059-001-powershell-encoded-command/wazuh) |
| Splunk | PowerShell Started with an Encoded Command (1 event) | `conversions/splunk/t1059_001_powershell_encoded_command.spl` | detected | [evidence](../../evidence/t1059-001-powershell-encoded-command/splunk) |
| Elastic | SIGMA - PowerShell Started with an Encoded Command (1 alert) | `conversions/elastic/t1059_001_powershell_encoded_command.lucene` | detected | [evidence](../../evidence/t1059-001-powershell-encoded-command/elastic) |

The rule looks at the PowerShell process itself. The `cmd.exe` before it carries the same text, and is left
out on purpose, so one attack gives one hit.

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92057 (level 12, on `cmd.exe` with the encoded command), 92213 (level 15, a script file in a temporary folder), 92154 and 67027 (Windows background activity) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Wazuh sees this attack without the project's rule: 92057 fired on the parent process.

## Triage

1. Decode the Base64 string (it is UTF-16LE text). Do it in an analysis tool, never by running it.
2. Compare with PowerShell event 4104 on the same host and second: it holds the script after decoding.
   Here it is `iex`, built from parts, with a `Write-Host` command that is also cut into parts.
3. Look at the parent process. A management agent as parent is a common harmless case; `winword.exe`,
   `wscript.exe` or a web server process is not.
4. Follow the PowerShell process: child processes, network connections, files it wrote.
5. Check the account and whether it was elevated. Here: `labadmin`, high integrity.

- False positive: a deployment or monitoring tool that always sends the same encoded script.
- True positive: the decoded text downloads something, hides its own words, or has no owner. Splitting
  `Write-Host` into pieces has no honest purpose, even when the result is harmless.
- Escalate to L2 if the decoded script contacts another host, touches credentials or security tools, or if
  the string cannot be decoded.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Command line | `powershell.exe -e` followed by a Base64 string that starts with `JgAgACgAZwBjAG0A` | Sysmon 1 |
| Decoded text | `& (gcm ('ie{0}' -f 'x'))` and a `Write-Host` call in pieces | PowerShell 4104 |
| Process chain | `powershell.exe` > `cmd.exe` > `powershell.exe` | Sysmon 1 |

The string belongs to this test. What carries over is the parameter, the chain, and a script that builds
`iex` from parts.

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell | Sysmon 1: `powershell.exe` with an encoded command |

## Containment and response

- In production: isolate the host if the decoded script is hostile; stop the process tree; collect the
  4104 events before the log rolls over; reset the credentials of the account; search the other hosts for the
  same string and the same decoded text.
- In the lab: nothing had to be undone, because the command only prints text. The victim is set back to
  its snapshot before the next session.

## Detection gaps

- None of the three SIEMs missed this procedure. One run per SIEM shows that the rule works here, not how
  often it is wrong on a busy network.
- The rule knows the short and long forms of `-EncodedCommand`. The same script passed with `-Command`, from
  a file or through a pipe is not found.
- No rule of this project reads event 4104, although the decoded script was there in Wazuh and in Splunk.
  The Elastic export holds only the events that the rule matched, so it says nothing about 4104.
- In Wazuh the loudest alert was not the attack. 92213 has level 15 and fired on
  `__PSScriptPolicyTest_*.ps1`, a file that PowerShell writes itself when it starts.

## Lessons learned

- Start with the decoded text, not with the string. Event 4104 gives it without any decoding.
- The level of an alert is not its importance: level 15 was noise here, level 12 was the attack.
- A rule on event 4104 would be the next one worth writing. It would also cover the forms that this rule
  cannot see.
