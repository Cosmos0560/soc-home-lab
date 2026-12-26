"""The project's Wazuh rules (CLAUDE.md 6.3): structure of `wazuh/rules/*.xml`, and the reader that
other checks use. Whether the manager accepts the file is tested in the lab with
`wazuh-analysisd -t`; what the rules match is tested by the lab runs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

from soclab.findings import Finding
from soclab.ids import WAZUH_ID_MAX, WAZUH_ID_MIN, is_technique_id, is_wazuh_custom_id
from soclab.labtemplates import parse_wazuh_xml

CHECK = "wazuh-rule"
RULES_DIR = "wazuh/rules"
MAX_LEVEL = 16

# Stock parents that stand for one Sysmon event ID; the project's Security and System rules name
# their event ID themselves.
PARENT_EVENTS = {61603: "1", 61612: "10", 61615: "13"}
EVENT_ID_FIELD = "win.system.eventID"


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    pattern: str
    pcre2: bool
    negate: bool


@dataclass(frozen=True, slots=True)
class WazuhRule:
    id: int
    level: int
    description: str
    techniques: tuple[str, ...]
    fields: tuple[Field, ...]
    parents: tuple[int, ...]
    counted: int | None  # if_matched_sid: the rule whose matches a frequency rule counts
    same_fields: tuple[str, ...]


def _number(text: str | None) -> int | None:
    return int(text) if text is not None and re.fullmatch(r"\d{1,6}", text) else None


def _text(element: ElementTree.Element, tag: str) -> str:
    return (element.findtext(tag) or "").strip()


def _read(element: ElementTree.Element) -> tuple[WazuhRule | None, list[str]]:
    number, level = _number(element.get("id")), _number(element.get("level"))
    if number is None or not is_wazuh_custom_id(number):
        return None, [f"a rule needs an ID in {WAZUH_ID_MIN}-{WAZUH_ID_MAX}"]
    problems = []
    if level is None or level > MAX_LEVEL:
        problems.append(f"rule {number}: the level must be 0-{MAX_LEVEL}")
    description = _text(element, "description")
    if not description:
        problems.append(f"rule {number}: no description")
    if "$(" in description:
        problems.append(f"rule {number}: the description must not contain event data")
    techniques = tuple((item.text or "").strip() for item in element.findall("mitre/id"))
    if not techniques or not all(is_technique_id(item) for item in techniques):
        problems.append(f"rule {number}: needs a <mitre><id> with a technique ID")
    parents = re.split(r"[,\s]+", _text(element, "if_sid"))
    counted = _number(_text(element, "if_matched_sid"))
    if not any(parents) and counted is None:
        problems.append(f"rule {number}: needs if_sid or if_matched_sid")
    if problems or level is None:
        return None, problems
    fields = tuple(
        Field(
            item.get("name", ""),
            item.text or "",
            item.get("type") == "pcre2",
            item.get("negate") == "yes",
        )
        for item in element.findall("field")
    )
    same = tuple((item.text or "").strip() for item in element.findall("same_field"))
    ids = tuple(int(item) for item in parents if item.isdigit())
    return WazuhRule(number, level, description, techniques, fields, ids, counted, same), []


def read_rules(root: Path) -> tuple[dict[int, WazuhRule], list[Finding]]:
    """The rules by ID, and every problem with their structure."""
    rules: dict[int, WazuhRule] = {}
    findings: list[Finding] = []
    for file in sorted((root / RULES_DIR).glob("*.xml")):
        path = file.relative_to(root).as_posix()
        tree = parse_wazuh_xml(file.read_text(encoding="utf-8"))
        if tree is None:
            message = "not well-formed XML, or it declares a DOCTYPE or ENTITY"
            findings.append(Finding(path, 0, CHECK, message))
            continue
        inside = tree.findall("group/rule")
        if len(inside) != len(list(tree.iter("rule"))):
            findings.append(Finding(path, 0, CHECK, "every rule must stand directly in a <group>"))
        for element in inside:
            rule, problems = _read(element)
            findings.extend(Finding(path, 0, CHECK, problem) for problem in problems)
            if rule is None:
                continue
            if rule.id in rules:
                findings.append(Finding(path, 0, CHECK, f"rule {rule.id} is defined twice"))
            rules[rule.id] = rule
    return rules, findings


def event_id(rule: WazuhRule, rules: dict[int, WazuhRule]) -> str:
    """The Windows event ID a rule is about, or an empty string."""
    if rule.counted is not None:
        counted = rules.get(rule.counted)
        return "" if counted is None else event_id(counted, rules)
    for field in rule.fields:
        if field.name == EVENT_ID_FIELD:
            return field.pattern.strip("^$")
    return next((PARENT_EVENTS[parent] for parent in rule.parents if parent in PARENT_EVENTS), "")


def check_wazuh_rules(root: Path) -> list[Finding]:
    rules, findings = read_rules(root)
    for rule in rules.values():
        if not event_id(rule, rules):
            message = f"rule {rule.id}: no event ID, neither as a field nor through a Sysmon parent"
            findings.append(Finding(RULES_DIR, 0, CHECK, message))
    return findings
