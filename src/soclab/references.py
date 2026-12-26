"""Nothing stands outside the mapping (CLAUDE.md 6.3, 6.4): every Sigma rule, Wazuh rule, procedure
and write-up belongs to one mapping entry. `soclab.mapping` checks the other direction for files:
that each referenced path exists and is used once."""

from __future__ import annotations

from pathlib import Path

from soclab.findings import Finding
from soclab.mapping import MAPPING_PATH, parse_mapping
from soclab.sigma_rules import rule_files
from soclab.wazuh import RULES_DIR, read_rules

CHECK = "reference"
PROCEDURES_DIR = "docs/lab/procedures"
WRITEUPS_DIR = "docs/incidents"
WRITEUP_TEMPLATE = f"{WRITEUPS_DIR}/TEMPLATE.md"


def check_references(root: Path) -> list[Finding]:
    file = root / MAPPING_PATH
    mapping = parse_mapping(file.read_text(encoding="utf-8"))[0] if file.is_file() else None
    if mapping is None:
        return []  # the mapping check reports why
    entries = mapping.techniques
    used = {path for entry in entries for path in entry.sigma}
    used |= {entry.procedure.runbook for entry in entries}
    used |= {entry.writeup for entry in entries if entry.writeup is not None}
    present = [
        *rule_files(root),
        *(root / PROCEDURES_DIR).glob("*.md"),
        *(root / WRITEUPS_DIR).glob("*.md"),
    ]
    paths = {path.relative_to(root).as_posix() for path in present} - {WRITEUP_TEMPLATE}
    findings = [
        Finding(path, 0, CHECK, "no mapping entry refers to this file")
        for path in sorted(paths - used)
    ]
    owners = {number: entry for entry in entries for number in entry.wazuh}
    rules, _ = read_rules(root)
    for number in sorted(rules.keys() - owners.keys()):
        findings.append(Finding(RULES_DIR, 0, CHECK, f"rule {number} is in no mapping entry"))
    for number, entry in sorted(owners.items()):
        if number not in rules:
            message = f"{entry.key}: Wazuh rule {number} does not exist"
            findings.append(Finding(MAPPING_PATH, 0, CHECK, message))
        elif rules[number].techniques != (entry.technique,):
            message = f"rule {number}: <mitre> must name exactly {entry.technique}"
            findings.append(Finding(RULES_DIR, 0, CHECK, message))
    return findings
