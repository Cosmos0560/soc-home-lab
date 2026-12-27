"""The evidence manifest check (PLAN.md D18, CLAUDE.md section 6.7): every file under `evidence/`
is listed in `evidence/MANIFEST.yaml` with its sha256 and stays within the size limits, so nothing
can be added or edited there except by the sanitizer. Only the sanitizer's file types are allowed,
and a PNG holds nothing but the picture (`soclab.png`)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from soclab.findings import Finding
from soclab.png import problem
from soclab.repo import checked_files
from soclab.sanitize import (
    EVIDENCE_DIR,
    MANIFEST_PATH,
    MANIFEST_SCHEMA,
    MAX_EVENTS,
    MAX_JSONL_BYTES,
)

CHECK = "evidence"
MAX_EVIDENCE_BYTES = 12 * 1024 * 1024


def _listed(root: Path) -> dict[str, Any] | None:
    """The manifest's `files` mapping, or None when it is missing or not a manifest."""
    try:
        data = yaml.safe_load((root / MANIFEST_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    if not isinstance(data, dict) or data.get("schema") != MANIFEST_SCHEMA:
        return None
    files = data.get("files")
    return files if isinstance(files, dict) else None


def evidence_findings(root: Path, files: Iterable[str]) -> list[Finding]:
    """Problems with the evidence among `files` (repository-relative POSIX paths)."""
    evidence = [path for path in files if path.startswith(EVIDENCE_DIR + "/")]
    if not evidence:
        return []
    listed = _listed(root)
    if listed is None:
        return [Finding(MANIFEST_PATH, 0, CHECK, "missing, or not a manifest of this version")]
    present = set(evidence) - {MANIFEST_PATH}
    findings = [
        Finding(MANIFEST_PATH, 0, CHECK, f"lists `{path}`, which does not exist")
        for path in listed
        if path not in present
    ]
    total = 0
    for path in sorted(present):
        data = (root / path).read_bytes()
        total += len(data)
        entry = listed.get(path)
        if not isinstance(entry, dict):
            findings.append(Finding(path, 0, CHECK, "not listed in the evidence manifest"))
        elif entry.get("sha256") != hashlib.sha256(data).hexdigest():
            findings.append(Finding(path, 0, CHECK, "sha256 differs from the evidence manifest"))
        if path.endswith(".jsonl"):
            if len(data) > MAX_JSONL_BYTES:
                findings.append(Finding(path, 0, CHECK, "larger than 256 KiB"))
            if data.count(b"\n") > MAX_EVENTS:
                findings.append(Finding(path, 0, CHECK, f"more than {MAX_EVENTS} events"))
        elif path.endswith(".png"):
            if (message := problem(data)) is not None:
                findings.append(Finding(path, 0, CHECK, message))
        elif not path.endswith("/run.yaml"):
            findings.append(Finding(path, 0, CHECK, "not a file type that the sanitizer writes"))
    if total > MAX_EVIDENCE_BYTES:
        findings.append(Finding(EVIDENCE_DIR, 0, CHECK, "larger than 12 MiB in total"))
    return findings


def check_evidence(root: Path) -> list[Finding]:
    return evidence_findings(root, checked_files(root))
