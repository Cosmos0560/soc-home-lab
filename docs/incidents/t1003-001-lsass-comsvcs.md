# T1003.001 OS Credential Dumping: LSASS Memory: incident write-up

## Summary

On `win10-victim`, the account `labadmin` used `rundll32.exe` and the Windows library `comsvcs.dll` to write
the memory of `lsass.exe` to a file. That file holds the credentials of the users who are logged on. All
three SIEMs reported both signs: the command, and the access to `lsass.exe`. In one more run with Microsoft
Defender switched on, Defender stopped the command and no dump was written.

- Technique: T1003.001 OS Credential Dumping: LSASS Memory, tactic: credential access
- Procedure: [t1003-001-lsass-comsvcs](../lab/procedures/t1003-001-lsass-comsvcs.md)
- Host and account: `win10-victim`, `labadmin` (local administrator, elevated)
- Verdict: true positive (lab simulation)

The dump file was never opened or copied. It is not part of the evidence.

## Timeline (UTC)

The test was run once per SIEM with Defender's real-time protection off, so there are three short timelines
of the same attack. The run with Defender on follows below.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-27T11:24:03Z | Wazuh | `powershell.exe` starts a second `powershell.exe` with the whole command | Sysmon 1, `events.jsonl` |
| 2026-12-27T11:24:04Z | Wazuh | `rundll32.exe` starts with `comsvcs.dll MiniDump`; rule 100161 fires | Sysmon 1, `alerts.jsonl` |
| 2026-12-27T11:24:04Z | Wazuh | `rundll32.exe` opens `lsass.exe` with 0x1fffff; rule 100160 fires | Sysmon 10, `alerts.jsonl` |
| 2026-12-27T12:38:19Z | Splunk | `rundll32.exe` starts and opens `lsass.exe` 62 milliseconds later | Sysmon 1 and 10, `alerts.jsonl` |
| 2026-12-27T13:55:22Z | Elastic | `rundll32.exe` starts and opens `lsass.exe`; the two alerts follow at 13:57:32 and 13:57:36, when the rules ran next | Sysmon 1 and 10, `events.jsonl` and `alerts.jsonl` |

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100160 (once), 100161 (once) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1003-001-lsass-comsvcs/wazuh) |
| Splunk | LSASS Process Opened with Memory Read Rights (1 event), Memory Dump with comsvcs.dll (1 event) | `conversions/splunk/t1003_001_lsass_access.spl`, `conversions/splunk/t1003_001_comsvcs_minidump.spl` | detected | [evidence](../../evidence/t1003-001-lsass-comsvcs/splunk) |
| Elastic | SIGMA - LSASS Process Opened with Memory Read Rights (1 alert), SIGMA - Memory Dump with comsvcs.dll (1 alert) | `conversions/elastic/t1003_001_lsass_access.lucene`, `conversions/elastic/t1003_001_comsvcs_minidump.lucene` | detected | [evidence](../../evidence/t1003-001-lsass-comsvcs/elastic) |

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92213 (a file dropped in a temporary folder), 92027 (PowerShell started PowerShell), 91815 (process discovery), 91822 (script block of the test framework), 67027 (a process was created) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rule 100160 stands in front of stock rule 92900, and 100161 in front of 92066, 92076 and 92032.

### The rule was tuned before these runs

The first version of the access rule also matched the Wazuh agent, which opens `lsass.exe` with the same
rights when its service starts. That was seen in the smoke run of Phase 3. The agent's exact path was added
as a filter in the Sigma rule and in rule 100160, and installed in all three SIEMs before the runs above.
In the Wazuh run the only alert of rule 100160 is the attack.

### The same attack with Defender on

One extra run, against Elastic, from a fresh snapshot, with real-time protection on:

| Time (UTC) | What happened | Source |
|---|---|---|
| 2026-12-27T15:02:02Z | the second `powershell.exe` with the whole command is created | Security 4688, `events.jsonl` |
| 2026-12-27T15:02:02Z | Defender reports `Trojan:Win32/RundllLolBin.AF`, severity "Severe", and names the command line | Defender 1116, `defender.jsonl` |
| 2026-12-27T15:02:18Z | Defender reports the action "Remove" as completed | Defender 1117, `defender.jsonl` |

Outcome: `prevented`. The test framework got "Access is denied", no dump file was found, and none of the
project's rules gave an alert ([evidence](../../evidence/t1003-001-lsass-comsvcs/elastic-defender-on)). That
is correct behaviour: `rundll32.exe` never started, so there was nothing for them to match.

## Triage

1. Read the command line. `comsvcs.dll` together with `MiniDump` (or the ordinal `#24`) and a process ID has
   hardly any honest use. Check that the process ID belongs to `lsass.exe`.
2. Look for the Sysmon 10 event of the same process. Access 0x1fffff to `lsass.exe` shows that the command
   did not only start but got the handle.
3. Look for the dump file: Sysmon 11 near the same second, and the path in the command line. If it exists,
   treat the credentials as stolen.
4. Go up the process chain and see who started it, and whether the session is remote.
5. List the accounts that were logged on to the host. These are the ones to reset.

- False positive: a security product or a debugger opens `lsass.exe`. It does that from its own folder and
  without `comsvcs.dll`.
- True positive: `rundll32.exe`, a script host or an unknown program as the source.
- Escalate to L2 at once, even if Defender stopped it: somebody already had administrator rights.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Command line | `rundll32.exe C:\windows\System32\comsvcs.dll MiniDump`, then the process ID of `lsass.exe`, a file and `full` | Sysmon 1 |
| File | `lsass-comsvcs.dmp` in the temporary folder of the user | Sysmon 11, and in the command line |
| Process access | `rundll32.exe` to `lsass.exe`, 0x1fffff | Sysmon 10 |
| Defender detection | `Trojan:Win32/RundllLolBin.AF` | Defender 1116, only with Defender on |

The file name belongs to this test. The library, the word `MiniDump` and the access carry over.

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Credential access | T1003.001 OS Credential Dumping: LSASS Memory | Sysmon 10: `lsass.exe` opened with full access by `rundll32.exe` |

The use of `rundll32.exe` as a trusted program is a technique of its own (T1218.011 Rundll32). It is not part
of the coverage of this project.

## Containment and response

- In production: isolate the host; find and secure the dump file and see whether it was copied away; reset
  the passwords of every account that was logged on, service accounts first; search the other hosts for
  logons with these accounts; turn on LSA protection and Credential Guard.
- In the lab: the victim was set back to its snapshot, which removes the dump.

## Detection gaps

- None of the three SIEMs missed this procedure with Defender off.
- With Defender on, no rule of this project gives an alert, although events 1116 and 1117 reach Elastic. An
  analyst who watches only these rules would not learn that somebody tried to dump `lsass.exe`. A rule for
  Defender's own detections is missing.
- The access rule knows a list of usual access masks. An unusual combination that contains the right to read
  memory is missed.
- The filters are exact paths. A program that can write to one of these folders is not seen, but whoever can
  do that is administrator already.
- Tools that read `lsass.exe` without a normal handle, or from the kernel, leave no Sysmon 10 event.
- One run per SIEM on one host says little about false positives. One was found before the runs, and it came from
  the lab's own agent.

## Lessons learned

- A rule on `lsass.exe` must be tried on a host with all its agents before it is trusted. Security tools
  behave like attackers here.
- A process rule and an access rule fail in different ways: another tool avoids the first, another access
  mask avoids the second. Together they are hard to avoid.
- "Prevented" is not "nothing happened". The attempt is worth an alert, because the attacker is still there.
