"""The incident write-ups (PLAN.md D20): the nine sections in order, a UTC timeline inside the run
windows, a detection table that agrees with the mapping, defanged indicators and working links.

A write-up is the page a reader trusts, so what can be compared with the evidence is compared."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from soclab.findings import Finding
from soclab.ids import Siem
from soclab.mapping import MAPPING_PATH, Technique, parse_mapping
from soclab.runs import RunRecord, RunSchemaError, parse_run

CHECK = "write-up"
SECTIONS = (
    "Summary",
    "Timeline (UTC)",
    "Detection",
    "Triage",
    "Indicators of compromise",
    "ATT&CK mapping",
    "Containment and response",
    "Detection gaps",
    "Lessons learned",
)
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# Wazuh stamps an event when it arrives; that clock was up to a second behind the victim's
# (runbook 11, section 4).
CLOCK_TOLERANCE = timedelta(seconds=2)

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_LINK = re.compile(r"\]\(([^)\s]+)\)")
_LIVE_INDICATOR = re.compile(r"(?i)https?://|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_PLACEHOLDER = re.compile(r"^Note:|<[^<>`|]+>")


def _rows(lines: list[tuple[int, str]]) -> Iterator[tuple[int, list[str]]]:
    """The body rows of the first table: (line number, cells)."""
    table: list[tuple[int, str]] = []
    for number, line in lines:
        if line.startswith("|"):
            table.append((number, line))
        elif table:
            break
    for number, line in table[2:]:  # after the header and the rule below it
        yield number, [cell.strip() for cell in line.strip().strip("|").split("|")]


def _windows(root: Path, entry: Technique) -> dict[Siem, RunRecord]:
    """The runs that have evidence. A broken `run.yaml` is left out: other checks report it."""
    found: dict[Siem, RunRecord] = {}
    for siem, run in entry.runs.items():
        if run.evidence is None:
            continue
        try:
            found[siem] = parse_run((root / run.evidence / "run.yaml").read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, RunSchemaError):
            continue
    return found


def _in_window(time: datetime, run: RunRecord) -> bool:
    """The export window: from the start to the next full minute after the end."""
    start = run.start_utc.replace(tzinfo=None) - CLOCK_TOLERANCE
    end = run.end_utc.replace(tzinfo=None, second=0, microsecond=0) + timedelta(minutes=1)
    return start <= time <= end


def writeup_findings(root: Path, entry: Technique, path: str) -> list[Finding]:
    text = (root / path).read_text(encoding="utf-8")
    findings: list[Finding] = []

    def problem(line: int, message: str) -> None:
        findings.append(Finding(path, line, CHECK, message))

    sections: dict[str, list[tuple[int, str]]] = {}
    current: list[tuple[int, str]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if line.startswith("## "):
            current = sections.setdefault(line[3:].strip(), [])
        else:
            current.append((number, line))
        if _PLACEHOLDER.search(line):
            problem(number, "a note or placeholder of the template is left")
        for target in _LINK.findall(line):
            relative = target.partition("#")[0]
            local = relative and "://" not in relative
            if local and not ((root / path).parent / relative).exists():
                problem(number, "a relative link does not resolve")
    if tuple(sections) != SECTIONS:
        problem(0, "the level-2 headings are not the nine of the template, in their order")
        return findings

    runs = _windows(root, entry)
    by_name = {siem.value: siem for siem in Siem}
    timeline = list(_rows(sections["Timeline (UTC)"]))
    if not timeline:
        problem(0, "the timeline has no rows")
    for number, cells in timeline:
        siem = by_name.get(cells[1].casefold()) if len(cells) > 1 else None
        if not _TIME.fullmatch(cells[0]):
            problem(number, "a timeline time must look like YYYY-MM-DDTHH:MM:SSZ")
        elif siem is None or siem not in runs:
            problem(number, "a timeline row needs a SIEM that has a run with evidence")
        elif not _in_window(datetime.strptime(cells[0], TIME_FORMAT), runs[siem]):
            problem(number, "the time is outside the run window of its SIEM")

    detection = {
        cells[0].casefold(): (number, cells) for number, cells in _rows(sections["Detection"])
    }
    if set(detection) != set(by_name):
        problem(0, "the detection table needs exactly one row for Wazuh, Splunk and Elastic")
    else:
        for name, siem in by_name.items():
            number, cells = detection[name]
            run = entry.runs[siem]
            if len(cells) != 5 or cells[3].strip("`") != run.outcome.value:
                problem(number, "the outcome differs from the mapping")
            elif run.evidence is not None and f"../../{run.evidence}" not in cells[4]:
                problem(number, "the evidence link differs from the mapping")
    for number, line in sections["Indicators of compromise"]:
        if _LIVE_INDICATOR.search(line):
            problem(number, "an address or URL is not defanged")
    return findings


def check_writeups(root: Path) -> list[Finding]:
    file = root / MAPPING_PATH
    mapping = parse_mapping(file.read_text(encoding="utf-8"))[0] if file.is_file() else None
    if mapping is None:
        return []  # the mapping check reports why
    return [
        finding
        for entry in mapping.techniques
        if entry.writeup is not None and (root / entry.writeup).is_file()
        for finding in writeup_findings(root, entry, entry.writeup)
    ]
