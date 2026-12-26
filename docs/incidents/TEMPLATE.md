# <Technique ID> <Name>: incident write-up

Template (PLAN.md D20). One write-up per technique, for all three SIEMs, written only after its runs.
Copy it to `docs/incidents/<technique-key>.md`, keep the nine headings and their order, and replace
every `<...>`. Every statement comes from the evidence under `evidence/<technique-key>/`; nothing is
filled in from expectation. Remove this paragraph and every line that starts with "Note:".

## Summary

<Three or four sentences: what happened, on which host, how it was detected, and what it means.>

- Technique: <Txxxx.yyy name>, tactics: <tactics>
- Procedure: [<technique-key>](../lab/procedures/<technique-key>.md)
- Host and account: `win10-victim`, <account>
- Verdict: true positive (lab simulation)

Note: T1685.005 was T1070.001 in older ATT&CK versions; say so once, here, in that write-up.

Note: T1136.001: the password that is visible in the command line is the public default value of the
Atomic test, not a real one. Say so here, in that write-up.

## Timeline (UTC)

| Time (UTC) | SIEM | Event | Source |
|---|---|---|---|
| <YYYY-MM-DDTHH:MM:SSZ> | <wazuh, splunk or elastic> | <what the event shows> | <event ID and file in evidence/> |

## Detection

| SIEM | Rule | Query or rule file | Outcome | Evidence |
|---|---|---|---|---|
| Wazuh | <rule IDs> | `wazuh/rules/soc_lab_rules.xml` | <outcome> | <link> |
| Splunk | <saved search> | `conversions/splunk/<rule>.spl` | <outcome> | <link> |
| Elastic | <rule name> | `conversions/elastic/<rule>.lucene` | <outcome> | <link> |

Built-in alerts of the same runs:

| SIEM | Built-in alerts (`builtin_alerts` in the mapping) |
|---|---|
| Wazuh | <rule IDs and descriptions, or "none recorded"> |
| Splunk | none: Splunk Free has no alerting |
| Elastic | none: no prebuilt rule was enabled (runbook 12, section 4) |

An empty `builtin_alerts` for Wazuh must never be read as "Wazuh has no built-in detection": the
project's rules are placed in front of stock rules that would otherwise have alerted on the same event
(their IDs are in the comments of `wazuh/rules/soc_lab_rules.xml`), and Wazuh reports only one rule per
event.

## Triage

<What the L1 analyst checks, in order. What would make it a true or a false positive. When to
escalate, and to whom.>

## Indicators of compromise

| Type | Value (defanged) | Context |
|---|---|---|
| <file, account, address, command line, registry value> | <for example 10.10.56[.]50> | <where it was seen> |

## ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| <tactic> | <Txxxx.yyy name> | <which event shows it> |

## Containment and response

- In production: <what would be done, in order>
- In the lab: <what was done: the VM was reverted to its snapshot>

## Detection gaps

<What was not detected, or only in part, and why: telemetry missing, or rule logic wrong. Differences
between the three SIEMs. If a rule was changed after a run, both runs with their run IDs.>

## Lessons learned

<Two or three points that would change a rule, a setting or the triage steps.>
