"""Checks of the Sigma rules beyond `sigma check` (PLAN.md Phase 3, D21, D24; CLAUDE.md 6.1):
metadata, file names, licence notice of derived rules, and `attack.*` tags that agree with the
mapping entry that owns the rule. The tag check replaces the pySigma validator that downloads
ATT&CK data."""

from __future__ import annotations

import datetime
import re
import uuid
from collections.abc import Mapping as AnyMapping
from pathlib import Path
from typing import Any

import yaml

from soclab.findings import Finding
from soclab.ids import ENTERPRISE_TACTICS, is_technique_id
from soclab.mapping import MAPPING_PATH, Technique, parse_mapping

CHECK = "sigma-rule"
RULES_DIR = "rules/sigma"
DRL_NOTICE = "LICENSES/DRL-1.1-NOTICE.md"
FILE_NAME = re.compile(r"(?P<technique>t\d{4}(?:_\d{3})?)_[a-z0-9]+(?:_[a-z0-9]+)*\.yml")
STATUSES = frozenset({"experimental", "test", "stable"})
LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
ATTACK = "attack."


def rule_files(root: Path) -> list[Path]:
    return sorted((root / RULES_DIR).glob("*.yml"))


def attack_tags(rule: AnyMapping[str, Any]) -> tuple[set[str], set[str], list[str]]:
    """(technique IDs, tactics, everything else) of the rule's `attack.*` tags."""
    techniques: set[str] = set()
    tactics: set[str] = set()
    unknown: list[str] = []
    tags = rule.get("tags")
    for tag in tags if isinstance(tags, list) else []:
        if not isinstance(tag, str) or not tag.startswith(ATTACK):
            continue
        name = tag.removeprefix(ATTACK)
        if name in ENTERPRISE_TACTICS:
            tactics.add(name)
        elif name == name.lower() and is_technique_id(name.upper()):
            techniques.add(name.upper())
        else:
            unknown.append(tag)
    return techniques, tactics, unknown


def _is_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _is_date(value: object) -> bool:
    if isinstance(value, datetime.date):  # YAML reads an unquoted ISO date as a date
        return True
    try:
        datetime.date.fromisoformat(str(value))
    except ValueError:
        return False
    return True


def _metadata_problems(rule: AnyMapping[str, Any]) -> list[str]:
    problems: list[str] = []
    for name in ("title", "description", "author"):
        value = rule.get(name)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"`{name}` must be a non-empty string")
    if "@" in str(rule.get("author", "")):
        problems.append("`author` holds an address")
    if not _is_uuid(rule.get("id")):
        problems.append("`id` must be a lower-case UUID")
    if rule.get("status") not in STATUSES:
        problems.append(f"`status` must be one of: {', '.join(sorted(STATUSES))}")
    if rule.get("level") not in LEVELS:
        problems.append(f"`level` must be one of: {', '.join(sorted(LEVELS))}")
    if not _is_date(rule.get("date")):
        problems.append("`date` must be an ISO 8601 date")
    if not isinstance(rule.get("falsepositives"), list) or not rule["falsepositives"]:
        problems.append("`falsepositives` must be a non-empty list")
    if "correlation" not in rule and not isinstance(rule.get("logsource"), dict):
        problems.append("`logsource` is missing")
    return problems


def _tag_problems(rule: AnyMapping[str, Any], owner: Technique | None) -> list[str]:
    techniques, tactics, unknown = attack_tags(rule)
    problems = [
        "an `attack.*` tag is neither a known tactic nor a technique ID in lower case"
        for _ in unknown
    ]
    if not techniques:
        problems.append("needs at least one `attack.t*` tag")
    if owner is not None:
        if techniques and techniques != {owner.technique}:
            problems.append(f"technique tags differ from the mapping entry `{owner.key}`")
        if tactics != set(owner.tactics):
            problems.append(f"tactic tags differ from the mapping entry `{owner.key}`")
    return problems


def _is_derived(rule: AnyMapping[str, Any]) -> bool:
    related = rule.get("related")
    return any(
        isinstance(item, dict) and item.get("type") == "derived"
        for item in (related if isinstance(related, list) else [])
    )


def check_rule(path: str, rule: object, owner: Technique | None, notice: str) -> list[Finding]:
    """Every problem of one parsed rule. `notice` is the text of the DRL notice file."""
    if not isinstance(rule, dict):
        return [Finding(path, 0, CHECK, "must be one YAML mapping")]
    problems = _metadata_problems(rule) + _tag_problems(rule, owner)
    name = FILE_NAME.fullmatch(path.rsplit("/", 1)[-1])
    if name is None:
        problems.append("file name must look like t1234_567_<what>.yml")
    else:
        technique = name.group("technique").replace("_", ".").upper()
        if technique not in attack_tags(rule)[0]:
            problems.append("file name and `attack.t*` tag name different techniques")
    if _is_derived(rule) and path not in notice:
        problems.append(f"derived rule is not listed in {DRL_NOTICE}")
    return [Finding(path, 0, CHECK, problem) for problem in problems]


def _owners(root: Path) -> dict[str, Technique]:
    """Rule path -> the mapping entry that lists it. A broken mapping has its own findings."""
    file = root / MAPPING_PATH
    mapping = parse_mapping(file.read_text(encoding="utf-8"))[0] if file.is_file() else None
    if mapping is None:
        return {}
    return {rule: entry for entry in mapping.techniques for rule in entry.sigma}


def check_sigma_rules(root: Path) -> list[Finding]:
    owners = _owners(root)
    notice_file = root / DRL_NOTICE
    notice = notice_file.read_text(encoding="utf-8") if notice_file.is_file() else ""
    findings: list[Finding] = []
    seen: dict[str, str] = {}
    for file in rule_files(root):
        path = file.relative_to(root).as_posix()
        try:
            rule = yaml.safe_load(file.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            findings.append(Finding(path, 0, CHECK, "not valid YAML with one document"))
            continue
        findings.extend(check_rule(path, rule, owners.get(path), notice))
        rule_id = rule.get("id") if isinstance(rule, dict) else None
        if isinstance(rule_id, str):
            if rule_id in seen:
                findings.append(Finding(path, 0, CHECK, f"same `id` as {seen[rule_id]}"))
            seen[rule_id] = path
    return findings
