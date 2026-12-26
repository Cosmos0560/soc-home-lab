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
