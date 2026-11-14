"""Runbook lint (PLAN.md Phase 2 and amendment A11; CLAUDE.md section 11).

The runbooks in `docs/lab/` are instructions for the owner, never commands for Claude. The lint
makes sure each command says where it runs, each runbook names the vendor pages to check it
against, version-dependent syntax is flagged with `VERIFY:` plus what to compare it with, every
runbook is reachable from the overview, every `lab/` template is used by a runbook, and every
relative link resolves."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from soclab.findings import Finding
from soclab.repo import checked_files

CHECK = "runbook"
OVERVIEW = "docs/lab/00-overview.md"
# Numbered runbooks (`docs/lab/NN-topic.md`) and, from Phase 3, technique procedures.
NUMBERED = re.compile(r"docs/lab/\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.md")
PROCEDURE = re.compile(r"docs/lab/procedures/[a-z0-9]+(?:-[a-z0-9]+)*\.md")
LAB_PREFIX = "lab/"

PLACES = frozenset({"host", "victim", "Kali", "Wazuh VM", "Splunk VM", "Elastic VM"})
# `Runs on: victim` or `Runs on: Splunk VM, Elastic VM (as root)`: places, then an optional note.
LABEL = re.compile(r"Runs on: (?P<places>[^()]+?)(?: \((?P<note>[^()]+)\))?")
FENCE = re.compile(r" {0,3}(?P<marker>`{3,}|~{3,})")
HEADING2 = re.compile(r"## (?P<title>\S.*)")
SOURCES_TITLE = "Sources to check"
VERIFY = "VERIFY:"
VERIFY_MIN_TEXT = 10  # characters after the marker that say what to compare against
LINK = re.compile(r"\[[^\]]*\]\((?P<target>[^)\s]+)\)")
EXTERNAL = ("https://", "http://", "mailto:", "#")

# Threat T13 (amendment A15): Splunk Free has no login, so the `ufw` rules in section 1 of the
# Splunk runbook are the access control. The lint pins them: exactly these (source, TCP port)
# pairs, so an edit can neither drop one nor widen the set.
SPLUNK_RUNBOOK = "docs/lab/07-splunk.md"
SPLUNK_FIREWALL_RULES = (
    ("10.10.56.10", "9997"),
    ("10.10.56.1", "8000"),
    ("10.10.56.1", "8089"),
    ("10.10.56.1", "22"),
    ("10.10.56.10", "22"),
)
UFW_ALLOW = "sudo ufw allow"
UFW_DENY = "sudo ufw default deny incoming"
UFW_RULE = re.compile(r"from (?P<source>\S+) to any port (?P<port>\d+) proto tcp")


def _label_problem(line: str | None) -> str | None:
    if line is None:
        return "fenced block without a `Runs on:` label on the line before it"
    match = LABEL.fullmatch(line.strip())
    if match is None:
        return "fenced block without a `Runs on:` label on the line before it"
    places = [place.strip() for place in match.group("places").split(",")]
    unknown = [place for place in places if place not in PLACES]
    if unknown:
        allowed = ", ".join(sorted(PLACES))
        return f"`Runs on:` names an unknown place (allowed: {allowed})"
    return None


def lint_runbook(path: str, text: str) -> list[Finding]:
    """Checks that need only the runbook's own text."""
    findings: list[Finding] = []
    lines = text.split("\n")
    open_fence: tuple[str, int] | None = None
    previous: str | None = None  # last non-blank line outside a fence
    headings: list[tuple[int, str]] = []
    for number, line in enumerate(lines, start=1):
        fence = FENCE.match(line)
        if open_fence is not None:
            marker = fence.group("marker") if fence else ""
            closes = marker[:1] == open_fence[0][:1] and len(marker) >= len(open_fence[0])
            if closes and line.strip() == marker:
                open_fence = None
                previous = line  # the next block needs its own label
            continue
        if fence is not None:
            problem = _label_problem(previous)
            if problem is not None:
                findings.append(Finding(path, number, CHECK, problem))
            open_fence = (fence.group("marker"), number)
            continue
        heading = HEADING2.fullmatch(line.rstrip())
        if heading is not None:
            headings.append((number, heading.group("title").strip()))
        marker = _verify_text(line)
        if marker is not None and len(marker) < VERIFY_MIN_TEXT:
            findings.append(
                Finding(path, number, CHECK, "`VERIFY:` without what to compare against")
            )
        if line.strip():
            previous = line
    if open_fence is not None:
        findings.append(Finding(path, open_fence[1], CHECK, "fenced block is never closed"))
    findings.extend(_sources_findings(path, lines, headings))
    return findings


def _sources_findings(
    path: str, lines: list[str], headings: list[tuple[int, str]]
) -> list[Finding]:
    if not headings or headings[-1][1] != SOURCES_TITLE:
        return [Finding(path, 0, CHECK, f"the last section must be `## {SOURCES_TITLE}`")]
    start = headings[-1][0]
    urls = [line for line in lines[start:] if line.lstrip().startswith("- ") and "https://" in line]
    if not urls:
        return [Finding(path, start, CHECK, "`Sources to check` lists no https:// documentation")]
    return []


def splunk_firewall_findings(path: str, text: str) -> list[Finding]:
    """Section 1 of the Splunk runbook sets default deny and allows exactly the five T13 rules."""
    lines = text.split("\n")
    starts = [index for index, line in enumerate(lines) if line.startswith("## 1. ")]
    if not starts:
        return [Finding(path, 0, CHECK, "section 1 (the firewall) is missing")]
    start = starts[0] + 1
    length = next((n for n, line in enumerate(lines[start:]) if line.startswith("## ")), None)
    section = lines[start:] if length is None else lines[start : start + length]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for number, line in enumerate(section, start=start + 1):
        command = line.strip()
        if not command.startswith(UFW_ALLOW):
            continue
        match = UFW_RULE.fullmatch(command.removeprefix(UFW_ALLOW).strip())
        rule = (match.group("source"), match.group("port")) if match else None
        if rule is None or rule not in SPLUNK_FIREWALL_RULES:
            message = "section 1 has a `ufw allow` rule that is not one of the five T13 rules"
            findings.append(Finding(path, number, CHECK, message))
        else:
            seen.add(rule)
    if not any(line.strip() == UFW_DENY for line in section):
        findings.append(Finding(path, start, CHECK, f"section 1 lacks `{UFW_DENY}`"))
    for source, port in SPLUNK_FIREWALL_RULES:
        if (source, port) not in seen:
            message = f"section 1 lacks the T13 rule {port}/tcp from {source}"
            findings.append(Finding(path, start, CHECK, message))
    return findings


def _verify_text(line: str) -> str | None:
    """The text after a `VERIFY:` marker, or None when the line is not one. A marker starts its
    line (optionally as a list item), so prose that mentions the convention is not counted."""
    stripped = line.strip()
    stripped = stripped.removeprefix("- ")
    if not stripped.startswith(VERIFY):
        return None
    return stripped[len(VERIFY) :].strip()


def verify_count(text: str) -> int:
    """How many `VERIFY:` markers a runbook has outside code blocks (reported per runbook in the
    phase report)."""
    count = 0
    in_fence = False
    for line in text.split("\n"):
        if FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence and _verify_text(line) is not None:
            count += 1
    return count


def relative_links(text: str) -> list[tuple[int, str]]:
    """(line, target) of every link that points into the repository."""
    links: list[tuple[int, str]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        for match in LINK.finditer(line):
            target = match.group("target")
            if not target.startswith(EXTERNAL):
                links.append((number, target.split("#", 1)[0]))
    return links


def _resolve(source: str, target: str) -> str | None:
    """Repository-relative POSIX path of `target` as linked from `source`, or None when the link
    leaves the repository."""
    parts: list[str] = []
    for part in (*PurePosixPath(source).parent.parts, *PurePosixPath(target).parts):
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:  # PurePosixPath has already dropped "." segments
            parts.append(part)
    return "/".join(parts)


def check_runbook_set(texts: dict[str, str], files: set[str]) -> list[Finding]:
    """Checks across runbooks: links resolve, every numbered runbook is linked from the overview,
    every `lab/` file is named by some runbook. `texts` maps runbook paths to their text;
    `files` is every checked file in the repository."""
    findings: list[Finding] = []
    linked_from_overview: set[str] = set()
    for path, text in sorted(texts.items()):
        findings.extend(lint_runbook(path, text))
        if path == SPLUNK_RUNBOOK:
            findings.extend(splunk_firewall_findings(path, text))
        for line, target in relative_links(text):
            resolved = _resolve(path, target)
            directory = resolved is not None and any(f.startswith(resolved + "/") for f in files)
            if resolved is None or (resolved not in files and not directory):
                findings.append(Finding(path, line, CHECK, "relative link does not resolve"))
            elif path == OVERVIEW:
                linked_from_overview.add(resolved)
    if OVERVIEW not in texts:
        findings.append(Finding(OVERVIEW, 0, CHECK, "the runbook overview is missing"))
    else:
        for path in sorted(texts):
            if NUMBERED.fullmatch(path) and path != OVERVIEW and path not in linked_from_overview:
                findings.append(Finding(path, 0, CHECK, "runbook is not linked from 00-overview"))
    everything = "\n".join(texts.values())
    for path in sorted(files):
        if path.startswith(LAB_PREFIX) and path not in everything:
            findings.append(Finding(path, 0, CHECK, "lab/ file is not referenced by any runbook"))
    return findings


def is_runbook(path: str) -> bool:
    return NUMBERED.fullmatch(path) is not None or PROCEDURE.fullmatch(path) is not None


def check_runbooks(root: Path) -> list[Finding]:
    files = set(checked_files(root))
    texts = {
        path: (root / path).read_text(encoding="utf-8")
        for path in sorted(files)
        if is_runbook(path)
    }
    return check_runbook_set(texts, files)
