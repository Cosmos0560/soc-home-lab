# Changelog

## Unreleased

- Phase 1: repository skeleton, the gate (seven steps), the PreToolUse hook with this project's
  additions, `soclab check` (hygiene, local denylist, mapping structure), CI workflow.
- Phase 2: lab runbooks 00-11 with the owner's corrections, configuration templates, `versions.md`, the
  evidence sanitizer, and sanitized field checks from Wazuh, Splunk and Elastic with a field-name table;
  `soclab check` also lints the runbooks and templates and compares evidence with its manifest.
- Phase 3: 13 Sigma rules; `python -m soclab convert` with committed Splunk and Elastic
  conversions, a manifest and a drift check; a list of the event fields that no evidence proves yet;
  13 hand-written Wazuh rules; the mapping of all seven techniques (every outcome `not-run`), one
  procedure per technique, the write-up template, and runbook 12 (install the rules, smoke run).
  The rules are installed in all three SIEMs, and the T1136.001 smoke run was detected in each; its
  evidence follows in Phase 4.
- Phase 4 (in progress): the sanitizer handles PNG screenshots; `soclab check` also reads the write-ups
  and the parity matrix (`python -m soclab report` writes `docs/parity.md`); `docs/evidence-handling.md`;
  evidence and incident write-ups of T1136.001, T1059.001, T1547.001 and T1053.005, each detected in all
  three SIEMs. The field proof also reads the evidence of technique runs. The LSASS rules leave out the Wazuh agent.
