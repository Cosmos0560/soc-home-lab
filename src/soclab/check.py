"""`python -m soclab check`: every content, drift and hygiene check in one readable report
(PLAN.md D21 step 6). Later phases add their checks to `CHECKS`."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from soclab.convert import check_conversions
from soclab.denylist import check_denylisted, load_denylist
from soclab.evidence import check_evidence
from soclab.fields import check_fields
from soclab.findings import Finding
from soclab.hygiene import BINARY_PROBE_BYTES, check_file, is_binary
from soclab.labtemplates import check_lab_templates
from soclab.mapping import check_mapping
from soclab.navigator import check_layer
from soclab.parity import check_parity
from soclab.policy import check_policy
from soclab.readme import check_readme
from soclab.references import check_references
from soclab.repo import checked_files
from soclab.runbooks import check_runbooks
from soclab.sigma_rules import check_sigma_rules
from soclab.wazuh import check_wazuh_rules
from soclab.writeups import check_writeups

MAX_FILE_BYTES = 16 * 1024 * 1024


def check_hygiene(root: Path) -> list[Finding]:
    """Hygiene and (when the file exists) denylist checks over every checked file."""
    denylist = load_denylist(root)
    findings: list[Finding] = []
    for path in checked_files(root):
        file = root / path
        if file.stat().st_size > MAX_FILE_BYTES:
            findings.append(Finding(path, 0, "size", "file larger than 16 MiB"))
            continue
        data = file.read_bytes()
        findings.extend(check_file(path, data))
        if denylist is not None:
            text = None
            if not is_binary(path, data[:BINARY_PROBE_BYTES]):
                text = data.decode("utf-8", errors="replace")
            findings.extend(check_denylisted(denylist, path, text))
    return findings


CHECKS: tuple[tuple[str, Callable[[Path], list[Finding]]], ...] = (
    ("hygiene", check_hygiene),
    ("mapping", check_mapping),
    ("references", check_references),
    ("sigma rules", check_sigma_rules),
    ("conversions", check_conversions),
    ("wazuh rules", check_wazuh_rules),
    ("fields", check_fields),
    ("runbooks", check_runbooks),
    ("lab templates", check_lab_templates),
    ("sanitize policy", check_policy),
    ("evidence", check_evidence),
    ("write-ups", check_writeups),
    ("parity", check_parity),
    ("navigator", check_layer),
    ("readme", check_readme),
)


def run_checks(root: Path) -> list[tuple[str, list[Finding]]]:
    return [(name, sorted(check(root))) for name, check in CHECKS]
