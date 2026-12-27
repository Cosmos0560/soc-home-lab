"""The README's claims (PLAN.md Phase 6): every row of the table "Claims and evidence" names
something in this repository that exists, a linked file or a test, and every relative link
resolves."""

from __future__ import annotations

import re
from pathlib import Path

from soclab.findings import Finding

CHECK = "readme"
README_PATH = "README.md"
CLAIMS = "## Claims and evidence"

_LINK = re.compile(r"\]\(([^)\s]+)\)")
_TEST = re.compile(r"`(tests/[\w/]+\.py)::(\w+)`")


def _test_exists(root: Path, file: str, name: str) -> bool:
    path = root / file
    return path.is_file() and f"def {name}(" in path.read_text(encoding="utf-8")


def check_readme(root: Path) -> list[Finding]:
    file = root / README_PATH
    if not file.is_file():
        return [Finding(README_PATH, 0, CHECK, "missing")]
    lines = file.read_text(encoding="utf-8").split("\n")
    findings: list[Finding] = []
    claims = 0
    in_claims = False
    for number, line in enumerate(lines, start=1):
        if line.startswith("## "):
            in_claims = line == CLAIMS
        links = [target for target in _LINK.findall(line) if "://" not in target]
        tests = _TEST.findall(line)
        for target in links:
            path = target.partition("#")[0]
            if path and not (root / path).exists():
                findings.append(Finding(README_PATH, number, CHECK, "a link does not resolve"))
        for name in tests:
            if not _test_exists(root, *name):
                findings.append(Finding(README_PATH, number, CHECK, "a named test does not exist"))
        if in_claims and line.startswith("| ") and not line.startswith("| Claim |"):
            claims += 1
            if not links and not tests:
                message = "a claim names no file and no test of this repository"
                findings.append(Finding(README_PATH, number, CHECK, message))
    if not claims:
        findings.append(Finding(README_PATH, 0, CHECK, f"no claims below `{CLAIMS}`"))
    return findings
