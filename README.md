# soc-home-lab

**Work in progress (Phase 1 of 6).** Nothing here is a result yet.

A detection-as-code lab: one attack (Atomic Red Team or a documented Kali procedure), one Sigma
rule, converted with pySigma to Splunk SPL and Elastic Lucene, plus a hand-written Wazuh rule;
the same attack run against each SIEM; one SOC-style incident write-up per technique with real,
sanitized evidence, including the cases where a SIEM did not detect it.

The plan is in [PLAN.md](PLAN.md). Progress is logged in
[docs/phase-reports.md](docs/phase-reports.md).
