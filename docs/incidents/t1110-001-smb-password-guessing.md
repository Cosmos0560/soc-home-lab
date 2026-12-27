# T1110.001 Brute Force: Password Guessing: incident write-up

## Summary

From Kali (`10.10.56[.]50`) somebody tried 20 wrong passwords for the local account `labuser` on
`win10-victim` over SMB, within about a second, and then logged on with the right one. All three SIEMs
reported the burst. In Elastic that took a rule made by hand, so its outcome is `partial`. No rule of this
project reports the most important part, the successful logon after the burst.

- Technique: T1110.001 Brute Force: Password Guessing, tactic: credential access
- Procedure: [t1110-001-smb-password-guessing](../lab/procedures/t1110-001-smb-password-guessing.md)
- Host and account: `win10-victim`, `labuser` (local account, not an administrator)
- Verdict: true positive (lab simulation)

## Timeline (UTC)

The test was run once per SIEM, so there are three short timelines of the same attack.

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| 2026-12-27T11:17:00Z | Wazuh | first failed logon, without a user name | Security 4625, `events.jsonl` |
| 2026-12-27T11:17:05Z | Wazuh | the failed logons of `labuser` begin; rule 100111 fires twice within this second | Security 4625, `alerts.jsonl` |
| 2026-12-27T11:17:06Z | Wazuh | `labuser` logs on from the same address and logs off | Security 4624 and 4634, `events.jsonl` |
| 2026-12-27T12:33:12Z | Splunk | first failed logon, without a user name | Security 4625, `events.jsonl` |
| 2026-12-27T12:33:17Z | Splunk | the 20 failed logons of `labuser`, then the successful one | Security 4625 and 4624, `events.jsonl` |
| 2026-12-27T13:52:23Z | Elastic | first failed logon, without a user name | Security 4625, `events.jsonl` |
| 2026-12-27T13:52:28Z | Elastic | the 20 failed logons of `labuser`, then the successful one | Security 4625 and 4624, `events.jsonl` |
| 2026-12-27T13:52:36Z | Elastic | the threshold rule reports the burst with a count of 21 | `alerts.jsonl` |

Each SIEM holds 21 failed logons, not 20. The first one has no user name and another status (0x80090308),
about five seconds before the guesses. It comes from the same address and is part of what the rules count.

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | 100110 (19 times), 100111 (twice) | `wazuh/rules/soc_lab_rules.xml` | detected | [evidence](../../evidence/t1110-001-smb-password-guessing/wazuh) |
| Splunk | Burst of Failed Network Logons from One Address (1 row, 21 events) | `conversions/splunk/t1110_001_failed_network_logon_burst.spl` | detected | [evidence](../../evidence/t1110-001-smb-password-guessing/splunk) |
| Elastic | SIGMA - Failed Network Logon (21 alerts), soc-home-lab: Burst of Failed Network Logons from One Address (1 alert, made by hand) | `conversions/elastic/t1110_001_failed_network_logon.lucene` | partial | [evidence](../../evidence/t1110-001-smb-password-guessing/elastic) |

The Sigma rule says "at least 10 failures from one address in 5 minutes". The three SIEMs do not count in
the same way:

| SIEM | Where the threshold comes from | How it counts |
|---|---|---|
| Wazuh | written by hand (`frequency`, `timeframe`) | sliding window of 300 seconds over the matches of 100110 |
| Splunk | converted from Sigma | fixed slots of 5 minutes; a burst across two slots is split |
| Elastic | made by hand in Kibana; pySigma cannot convert the correlation to Lucene | the last 10 minutes at each run of the rule |

`partial` for Elastic is about how the rule came to be, not about what it saw: the single failures were
found by the converted rule, the burst only by the manual step (PLAN.md D9).

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | 92652 (successful remote logon with NTLM, "possible pass-the-hash"), 60137 (logoff) |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

Rules 100110 and 100111 stand in front of stock rules 60122 and 60204, which count failed logons too. Rule
92652 is the only alert in any SIEM that points at the successful logon.

## Triage

1. Look for a 4624 of the same address after the failures. Here there is one, for `labuser`, less than a
   second after the last failure. That turns "somebody tries" into "somebody is in".
2. Count the accounts. One account and many passwords is guessing; many accounts and one or two passwords
   each is spraying (T1110.003).
3. Read the sub status of the 4625 events. `0xc000006a` means that the account exists and the password is
   wrong; `0xc0000064` would mean that the account does not exist.
4. Look at the speed. Twenty attempts within a second are a tool, not a person who forgot a password.
5. Find out what the source is, and what the account did after the logon.

- False positive: a service or script with an old password. It repeats at a steady pace, for days, and
  never succeeds.
- True positive: a short burst, from a host that has no reason to use this account.
- Escalate to L2 at once if a logon succeeded, as here.

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| Address | `10.10.56[.]50` | source of all failures and of the success |
| Account | `labuser` | target account |
| Logon pattern | logon type 3, NTLM, 20 times sub status `0xc000006a`, then a 4624 | Security 4625 and 4624 |

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Credential access | T1110.001 Brute Force: Password Guessing | Security 4625, many times, one account, one source |

The logon at the end would be the use of a valid account (T1078.003 Local Accounts). It is not part of the
coverage of this project.

## Containment and response

- In production: block the source address or isolate the host; reset the password of the account and end its
  sessions; check what it did after the logon; search for the same source on other hosts; turn on account
  lockout and limit SMB between workstations.
- In the lab: Kali was set back to its snapshot, which removes the word list with the real password.

## Detection gaps

- No rule of this project reports a success after a burst. The events are in all three SIEMs, so this is
  missing logic, not missing telemetry.
- Elastic: the threshold rule exists only in Kibana. It is documented in the procedure, but it is not
  generated and not checked for drift.
- Splunk: a burst of 10 to 18 failures across the border of two slots can be missed.
- Wazuh: an earlier attempt with 21 failures ended four minutes before this run, inside the 300 seconds of
  the rule, and may have helped the first of the two alerts, which came at the eighth failure. The second
  alert came ten failures later.
- Slow guessing, for example one attempt per minute, stays under the threshold in all three.
- Account lockout is off on the victim, so that the test can run to its end. With a normal policy the account
  would have been locked before the right password was tried.
- Splunk Free runs no searches on a schedule. The search was started by hand.

## Lessons learned

- The threshold is the part of a rule that travels worst between SIEMs. The single event converts without
  help; the counting had to be thought about three times.
- A count alone is a medium signal. "Many failures, then a success from the same address" is the rule to
  write next.
- 21 instead of 20 events was found only because the evidence was counted. Numbers in a report should come
  from the events, not from the plan of the test.
