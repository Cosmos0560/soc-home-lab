"""The mapping file (PLAN.md D8, D9): structure, vocabularies, cross-references, paths."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from soclab.ids import Siem
from soclab.mapping import (
    MAPPING_PATH,
    Outcome,
    ProcedureKind,
    check_mapping,
    cross_check,
    parse_mapping,
)
from tests.helpers import PROJECT_ROOT

GUID = "0123abcd-0123-4567-89ab-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _run(outcome: str = "not-run", **extra: Any) -> dict[str, Any]:
    return {"outcome": outcome, "evidence": None, "run_id": None, "builtin_alerts": [], **extra}


def _entry(**changes: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "key": "t1059-001-encoded-command",
        "technique": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactics": ["execution"],
        "procedure": {
            "kind": "atomic",
            "runs_on": "victim",
            "runbook": "docs/lab/procedures/t1059-001-encoded-command.md",
            "atomic": {"test_number": 1, "test_name": "Encoded command", "guid": GUID},
        },
        "sigma": ["rules/sigma/t1059_001_powershell_encoded_command.yml"],
        "wazuh": [100120],
        "runs": {siem.value: _run() for siem in Siem},
        "writeup": "docs/incidents/t1059-001-encoded-command.md",
    }
    entry.update(changes)
    return entry


def _document(*entries: object, **changes: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema": 1,
        "attack": {"domain": "enterprise-attack", "version": None},
        "atomics": {"commit": COMMIT},
        "techniques": list(entries),
    }
    document.update(changes)
    return document


def _messages(document: object) -> list[str]:
    mapping, findings = parse_mapping(yaml.safe_dump(document))
    assert (mapping is None) == bool(findings)
    return [finding.message for finding in findings]


def _materialise(root: Path, document: dict[str, Any]) -> None:
    """Write the mapping and create every file it references."""
    (root / "mapping").mkdir(parents=True, exist_ok=True)
    (root / MAPPING_PATH).write_text(yaml.safe_dump(document), encoding="utf-8")
    for entry in document["techniques"]:
        paths = [entry["procedure"]["runbook"], *entry["sigma"]]
        paths += [entry["writeup"]] if entry["writeup"] else []
        paths += [run["evidence"] for run in entry["runs"].values() if run["evidence"]]
        for relative in paths:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x\n", encoding="utf-8")


def test_a_complete_entry_parses_into_typed_values() -> None:
    manual = _entry(
        key="t1110-001-smb-password-guessing",
        technique="T1110.001",
        tactics=["credential-access"],
        procedure={
            "kind": "manual",
            "runs_on": "kali",
            "runbook": "docs/lab/procedures/t1110-001.md",
            "atomic": None,
        },
        sigma=["rules/sigma/a.yml", "rules/sigma/b.yml"],
        wazuh=[100110, 100111],
        runs={
            "wazuh": _run(
                "detected",
                evidence="evidence/t1110-001/wazuh/",
                run_id="R-T1110.001-wazuh-20261201T1430Z",
                builtin_alerts=["60204"],
            ),
            "splunk": _run("unsupported"),
            "elastic": _run("not-run"),
        },
        writeup="docs/incidents/t1110-001.md",
    )
    mapping, findings = parse_mapping(yaml.safe_dump(_document(_entry(), manual)))
    assert findings == []
    assert mapping is not None
    assert mapping.atomics_commit == COMMIT
    first, second = mapping.techniques
    assert first.procedure.kind is ProcedureKind.ATOMIC
    assert first.procedure.atomic is not None
    assert first.procedure.atomic.guid == GUID
    assert second.procedure.atomic is None
    assert second.wazuh == (100110, 100111)
    assert second.runs[Siem.WAZUH].outcome is Outcome.DETECTED
    assert second.runs[Siem.WAZUH].builtin_alerts == ("60204",)
    assert second.runs[Siem.SPLUNK].outcome is Outcome.UNSUPPORTED


def test_the_empty_phase_one_mapping_is_valid() -> None:
    mapping, findings = parse_mapping(yaml.safe_dump(_document(atomics={"commit": None})))
    assert findings == []
    assert mapping is not None
    assert mapping.techniques == ()
    assert mapping.atomics_commit is None


@pytest.mark.parametrize(
    ("document", "fragment"),
    [
        ([], "document: must be a mapping"),
        ({"schema": 1}, "missing key `attack`"),
        (_document(extra=1), "unknown key `extra`"),
        (_document(schema=2), "schema: must be 1"),
        (_document(attack={"domain": "mobile-attack", "version": None}), "enterprise-attack"),
        (_document(attack={"domain": "", "version": None}), "attack.domain: must be a non-empty"),
        (_document(attack={"domain": "enterprise-attack"}), "missing key `version`"),
        (_document(attack="x"), "attack: must be a mapping"),
        (_document(atomics={"commit": "abc"}), "40-character"),
        (_document(atomics="x"), "atomics: must be a mapping"),
        (_document(techniques={}), "techniques: must be a list"),
        (_document("x"), "techniques[0]: must be a mapping"),
        (_document(_entry(technique="T159")), "must look like T1234"),
        (_document(_entry(key="t1110-001-other")), "must start with t1059-001-"),
        (_document(_entry(name="")), "name: must be a non-empty string"),
        (_document(_entry(tactics=[])), "needs at least one tactic"),
        (_document(_entry(tactics=["Execution"])), "unknown tactic"),
        (_document(_entry(tactics="execution")), "tactics: must be a list"),
        (_document(_entry(sigma=[""])), "sigma[0]: must be a non-empty string"),
        (_document(_entry(wazuh=[1])), "100100-100199"),
        (_document(_entry(wazuh=[True])), "100100-100199"),
        (_document(_entry(wazuh=100120)), "wazuh: must be a list"),
        (_document(_entry(writeup="")), "writeup: must be a non-empty string"),
        (_document(_entry(runs={"wazuh": _run(), "splunk": _run()})), "missing key `elastic`"),
        (_document(_entry(runs="x")), "runs: must be a mapping"),
    ],
)
def test_structural_problems_are_reported_with_their_location(
    document: object, fragment: str
) -> None:
    messages = _messages(document)
    assert any(fragment in message for message in messages), messages


def _procedure(**changes: Any) -> dict[str, Any]:
    procedure: dict[str, Any] = copy.deepcopy(_entry()["procedure"])
    procedure.update(changes)
    return procedure


@pytest.mark.parametrize(
    ("procedure", "fragment"),
    [
        (_procedure(kind="script"), "kind: must be one of: atomic, manual"),
        (_procedure(runs_on="host"), "runs_on: must be one of: victim, kali"),
        (_procedure(runs_on="kali"), "Atomic tests run on the victim"),
        (_procedure(kind="manual"), "must be null for a manual procedure"),
        (_procedure(atomic=None), "atomic: must be a mapping"),
        (_procedure(atomic={"test_number": 1, "guid": GUID}), "missing key `test_name`"),
        (_procedure(atomic={"test_number": 0, "test_name": "x", "guid": GUID}), "positive integer"),
        (
            _procedure(atomic={"test_number": True, "test_name": "x", "guid": GUID}),
            "positive integer",
        ),
        (
            _procedure(atomic={"test_number": 1, "test_name": "x", "guid": "nope"}),
            "lower-case UUID",
        ),
        (_procedure(atomic={"test_number": 1, "test_name": "", "guid": GUID}), "test_name"),
        (_procedure(runbook=""), "runbook: must be a non-empty string"),
        ("x", "procedure: must be a mapping"),
    ],
)
def test_procedure_rules(procedure: object, fragment: str) -> None:
    messages = _messages(_document(_entry(procedure=procedure)))
    assert any(fragment in message for message in messages), messages


def _runs(**wazuh: Any) -> dict[str, Any]:
    return {"wazuh": _run(**wazuh), "splunk": _run(), "elastic": _run()}


@pytest.mark.parametrize(
    ("runs", "fragment"),
    [
        (_runs(outcome="caught"), "outcome: must be one of"),
        (_runs(outcome="detected"), "evidence: required when the outcome is detected"),
        (_runs(outcome="partial", evidence="e/"), "run_id: required when the outcome is partial"),
        (_runs(evidence="e/"), "an outcome of not-run has no evidence and no run ID"),
        (_runs(outcome="unsupported", run_id="x"), "an outcome of unsupported has no evidence"),
        (
            _runs(outcome="detected", evidence="e/", run_id="R-T1059.001-splunk-20261201T1430Z"),
            "must look like R-T1059.001-wazuh-YYYYMMDDTHHMMZ",
        ),
        (_runs(builtin_alerts="60204"), "builtin_alerts: must be a list"),
        ({"wazuh": "x", "splunk": _run(), "elastic": _run()}, "runs.wazuh: must be a mapping"),
        (
            {"wazuh": {"outcome": "not-run"}, "splunk": _run(), "elastic": _run()},
            "missing key `evidence`",
        ),
    ],
)
def test_outcome_rules(runs: dict[str, Any], fragment: str) -> None:
    messages = _messages(_document(_entry(runs=runs)))
    assert any(fragment in message for message in messages), messages


def test_the_writeup_may_be_missing_only_while_nothing_has_run(tmp_path: Path) -> None:
    document = _document(_entry(writeup=None))
    mapping, findings = parse_mapping(yaml.safe_dump(document))
    assert findings == []
    assert mapping is not None
    assert mapping.techniques[0].writeup is None
    _materialise(tmp_path, document)
    assert check_mapping(tmp_path) == []
    for outcome in ("detected", "unsupported"):
        extra = (
            {"evidence": "e/", "run_id": "R-T1059.001-wazuh-20261201T1430Z"}
            if outcome == "detected"
            else {}
        )
        messages = _messages(_document(_entry(writeup=None, runs=_runs(outcome=outcome, **extra))))
        assert messages == [
            "techniques[0].writeup: required as soon as one outcome is not `not-run`"
        ]


def test_invalid_yaml_is_one_finding_with_a_line() -> None:
    mapping, findings = parse_mapping("schema: 1\nattack: [unclosed\n")
    assert mapping is None
    assert len(findings) == 1
    assert findings[0].message == "not valid YAML"
    assert findings[0].line > 0


def test_cross_check_accepts_a_consistent_mapping(tmp_path: Path) -> None:
    document = _document(_entry())
    _materialise(tmp_path, document)
    assert check_mapping(tmp_path) == []


def test_missing_files_are_reported(tmp_path: Path) -> None:
    document = _document(_entry())
    _materialise(tmp_path, document)
    (tmp_path / "docs/incidents/t1059-001-encoded-command.md").unlink()
    messages = [finding.message for finding in check_mapping(tmp_path)]
    assert messages == [
        "t1059-001-encoded-command: referenced path "
        "`docs/incidents/t1059-001-encoded-command.md` does not exist"
    ]


@pytest.mark.parametrize("path", ["../outside.md", "/etc/passwd"])
def test_paths_never_resolve_outside_the_repository(tmp_path: Path, path: str) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "outside.md").write_text("x\n", encoding="utf-8")
    document = _document(_entry())
    _materialise(root, document)
    mapping, _ = parse_mapping(yaml.safe_dump(_document(_entry(writeup=path))))
    assert mapping is not None
    messages = [finding.message for finding in cross_check(mapping, root)]
    assert any("does not exist" in message and path in message for message in messages)


def test_duplicates_across_entries_are_reported(tmp_path: Path) -> None:
    first = _entry()
    second = _entry()
    document = _document(first, second)
    _materialise(tmp_path, document)
    messages = " ".join(finding.message for finding in check_mapping(tmp_path))
    for kind in ("key", "technique", "sigma", "writeup"):
        assert f"{kind} `" in messages
    assert "Wazuh rule 100120 is used by more than one entry" in messages


def test_a_missing_mapping_file_is_a_finding(tmp_path: Path) -> None:
    assert [finding.message for finding in check_mapping(tmp_path)] == ["missing"]


def test_an_invalid_mapping_file_stops_before_the_cross_check(tmp_path: Path) -> None:
    (tmp_path / "mapping").mkdir()
    (tmp_path / MAPPING_PATH).write_text("schema: 2\n", encoding="utf-8")
    messages = [finding.message for finding in check_mapping(tmp_path)]
    assert "missing key `attack`" in " ".join(messages)


@pytest.mark.reads_repository
def test_the_repository_mapping_is_valid() -> None:
    assert check_mapping(PROJECT_ROOT) == []


def test_a_vocabulary_value_that_is_not_a_string_is_refused() -> None:
    messages = _messages(_document(_entry(runs=_runs(outcome=5))))
    assert any("outcome: must be one of" in message for message in messages)
