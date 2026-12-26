"""`mapping/mapping.yaml`: the single source of truth that links each technique to its procedure,
rules, evidence, outcomes and write-up (PLAN.md D8, D9)."""

from __future__ import annotations

from collections.abc import Mapping as AnyMapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeVar

import yaml

from soclab.findings import Finding
from soclab.ids import (
    ENTERPRISE_TACTICS,
    Siem,
    is_atomic_guid,
    is_git_commit,
    is_technique_id,
    is_wazuh_custom_id,
    key_matches_technique,
    run_id_matches,
)

MAPPING_PATH = "mapping/mapping.yaml"
SCHEMA_VERSION = 1
CHECK = "mapping"

_E = TypeVar("_E", bound=StrEnum)


class Outcome(StrEnum):
    DETECTED = "detected"
    PARTIAL = "partial"
    NOT_DETECTED = "not-detected"
    PREVENTED = "prevented"
    UNSUPPORTED = "unsupported"
    NOT_RUN = "not-run"


# Outcomes that come from a real run and therefore need evidence and a run ID.
RUN_OUTCOMES = frozenset(
    {Outcome.DETECTED, Outcome.PARTIAL, Outcome.NOT_DETECTED, Outcome.PREVENTED}
)


class ProcedureKind(StrEnum):
    ATOMIC = "atomic"
    MANUAL = "manual"


class RunsOn(StrEnum):
    VICTIM = "victim"
    KALI = "kali"


@dataclass(frozen=True, slots=True)
class AtomicRef:
    test_number: int
    test_name: str
    guid: str


@dataclass(frozen=True, slots=True)
class Procedure:
    kind: ProcedureKind
    runs_on: RunsOn
    runbook: str
    atomic: AtomicRef | None


@dataclass(frozen=True, slots=True)
class SiemRun:
    outcome: Outcome
    evidence: str | None
    run_id: str | None
    builtin_alerts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Technique:
    key: str
    technique: str
    name: str
    tactics: tuple[str, ...]
    procedure: Procedure
    sigma: tuple[str, ...]
    wazuh: tuple[int, ...]
    runs: dict[Siem, SiemRun]
    writeup: str | None  # None as long as every outcome is `not-run` (PLAN.md D8, P3-5)


@dataclass(frozen=True, slots=True)
class LabMapping:
    schema: int
    attack_domain: str
    attack_version: str | None
    atomics_commit: str | None
    techniques: tuple[Technique, ...]


class _Reader:
    """Reads plain YAML data into the dataclasses, collecting every problem with its location
    instead of stopping at the first one."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.findings: list[Finding] = []

    def problem(self, where: str, message: str) -> None:
        self.findings.append(Finding(self.path, 0, CHECK, f"{where}: {message}"))

    def table(self, value: object, where: str) -> AnyMapping[str, Any] | None:
        if not isinstance(value, dict):
            self.problem(where, "must be a mapping")
            return None
        return value

    def keys(self, table: AnyMapping[str, Any], where: str, required: set[str]) -> bool:
        missing = sorted(required - table.keys())
        unknown = sorted(table.keys() - required)
        for name in missing:
            self.problem(where, f"missing key `{name}`")
        for name in unknown:
            self.problem(where, f"unknown key `{name}`")
        return not missing

    def text(self, value: object, where: str) -> str | None:
        if not isinstance(value, str) or not value.strip():
            self.problem(where, "must be a non-empty string")
            return None
        return value

    def optional_text(self, value: object, where: str) -> str | None:
        return None if value is None else self.text(value, where)

    def enum(self, kind: type[_E], value: object, where: str) -> _E | None:
        if isinstance(value, str):
            for member in kind:
                if member.value == value:
                    return member
        allowed = ", ".join(member.value for member in kind)
        self.problem(where, f"must be one of: {allowed}")
        return None

    def text_list(self, value: object, where: str) -> tuple[str, ...]:
        if not isinstance(value, list):
            self.problem(where, "must be a list")
            return ()
        items = [self.text(item, f"{where}[{index}]") for index, item in enumerate(value)]
        return tuple(item for item in items if item is not None)

    # -- sections ------------------------------------------------------------------------------
    def atomic(self, value: object, where: str) -> AtomicRef | None:
        table = self.table(value, where)
        if table is None or not self.keys(table, where, {"test_number", "test_name", "guid"}):
            return None
        number = table["test_number"]
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            self.problem(f"{where}.test_number", "must be a positive integer")
        name = self.text(table["test_name"], f"{where}.test_name")
        guid = table["guid"]
        if not isinstance(guid, str) or not is_atomic_guid(guid):
            self.problem(f"{where}.guid", "must be a lower-case UUID")
            return None
        if name is None or not isinstance(number, int):
            return None
        return AtomicRef(number, name, guid)

    def procedure(self, value: object, where: str) -> Procedure | None:
        table = self.table(value, where)
        if table is None or not self.keys(table, where, {"kind", "runs_on", "runbook", "atomic"}):
            return None
        kind = self.enum(ProcedureKind, table["kind"], f"{where}.kind")
        runs_on = self.enum(RunsOn, table["runs_on"], f"{where}.runs_on")
        runbook = self.text(table["runbook"], f"{where}.runbook")
        atomic: AtomicRef | None = None
        if kind is ProcedureKind.ATOMIC:
            atomic = self.atomic(table["atomic"], f"{where}.atomic")
            if runs_on is RunsOn.KALI:
                self.problem(f"{where}.runs_on", "Atomic tests run on the victim")
        elif kind is ProcedureKind.MANUAL and table["atomic"] is not None:
            self.problem(f"{where}.atomic", "must be null for a manual procedure")
        if kind is None or runs_on is None or runbook is None:
            return None
        if kind is ProcedureKind.ATOMIC and atomic is None:
            return None
        return Procedure(kind, runs_on, runbook, atomic)

    def run(self, value: object, where: str, technique: str | None, siem: Siem) -> SiemRun | None:
        table = self.table(value, where)
        required = {"outcome", "evidence", "run_id", "builtin_alerts"}
        if table is None or not self.keys(table, where, required):
            return None
        outcome = self.enum(Outcome, table["outcome"], f"{where}.outcome")
        evidence = self.optional_text(table["evidence"], f"{where}.evidence")
        run_id = self.optional_text(table["run_id"], f"{where}.run_id")
        alerts = self.text_list(table["builtin_alerts"], f"{where}.builtin_alerts")
        if outcome in RUN_OUTCOMES:
            if evidence is None:
                self.problem(f"{where}.evidence", f"required when the outcome is {outcome}")
            if run_id is None:
                self.problem(f"{where}.run_id", f"required when the outcome is {outcome}")
        elif outcome is not None and (evidence is not None or run_id is not None):
            self.problem(where, f"an outcome of {outcome} has no evidence and no run ID")
        if (
            run_id is not None
            and technique is not None
            and not run_id_matches(run_id, technique, siem)
        ):
            self.problem(f"{where}.run_id", f"must look like R-{technique}-{siem}-YYYYMMDDTHHMMZ")
        if outcome is None:
            return None
        return SiemRun(outcome, evidence, run_id, alerts)

    def technique(self, value: object, where: str) -> Technique | None:
        table = self.table(value, where)
        required = {
            "key",
            "technique",
            "name",
            "tactics",
            "procedure",
            "sigma",
            "wazuh",
            "runs",
            "writeup",
        }
        if table is None or not self.keys(table, where, required):
            return None
        key = self.text(table["key"], f"{where}.key")
        technique = self.text(table["technique"], f"{where}.technique")
        if technique is not None and not is_technique_id(technique):
            self.problem(f"{where}.technique", "must look like T1234 or T1234.567")
            technique = None
        if key is not None and technique is not None and not key_matches_technique(key, technique):
            self.problem(f"{where}.key", f"must start with {technique.lower().replace('.', '-')}-")
        name = self.text(table["name"], f"{where}.name")
        tactics = self.text_list(table["tactics"], f"{where}.tactics")
        if not tactics:
            self.problem(f"{where}.tactics", "needs at least one tactic")
        for tactic in tactics:
            if tactic not in ENTERPRISE_TACTICS:
                self.problem(f"{where}.tactics", f"unknown tactic `{tactic}`")
        procedure = self.procedure(table["procedure"], f"{where}.procedure")
        sigma = self.text_list(table["sigma"], f"{where}.sigma")
        wazuh = self.wazuh_ids(table["wazuh"], f"{where}.wazuh")
        runs = self.runs(table["runs"], f"{where}.runs", technique)
        writeup = self.optional_text(table["writeup"], f"{where}.writeup")
        if (
            table["writeup"] is None
            and runs is not None
            and any(run.outcome is not Outcome.NOT_RUN for run in runs.values())
        ):
            self.problem(f"{where}.writeup", "required as soon as one outcome is not `not-run`")
        if key is None or technique is None or name is None or procedure is None or runs is None:
            return None
        return Technique(key, technique, name, tactics, procedure, sigma, wazuh, runs, writeup)

    def wazuh_ids(self, value: object, where: str) -> tuple[int, ...]:
        if not isinstance(value, list):
            self.problem(where, "must be a list")
            return ()
        ids: list[int] = []
        for index, item in enumerate(value):
            if not isinstance(item, int) or isinstance(item, bool) or not is_wazuh_custom_id(item):
                self.problem(f"{where}[{index}]", "must be a rule ID in 100100-100199")
            else:
                ids.append(item)
        return tuple(ids)

    def runs(self, value: object, where: str, technique: str | None) -> dict[Siem, SiemRun] | None:
        table = self.table(value, where)
        if table is None or not self.keys(table, where, {siem.value for siem in Siem}):
            return None
        runs: dict[Siem, SiemRun] = {}
        for siem in Siem:
            run = self.run(table[siem.value], f"{where}.{siem}", technique, siem)
            if run is not None:
                runs[siem] = run
        return runs if len(runs) == len(Siem) else None

    def mapping(self, value: object) -> LabMapping | None:
        table = self.table(value, "document")
        if table is None or not self.keys(
            table, "document", {"schema", "attack", "atomics", "techniques"}
        ):
            return None
        if table["schema"] != SCHEMA_VERSION:
            self.problem("schema", f"must be {SCHEMA_VERSION}")
        attack = self.table(table["attack"], "attack")
        domain: str | None = None
        version: str | None = None
        if attack is not None and self.keys(attack, "attack", {"domain", "version"}):
            domain = self.text(attack["domain"], "attack.domain")
            if domain is not None and domain != "enterprise-attack":
                self.problem("attack.domain", "must be enterprise-attack")
            version = self.optional_text(attack["version"], "attack.version")
        atomics = self.table(table["atomics"], "atomics")
        commit: str | None = None
        if atomics is not None and self.keys(atomics, "atomics", {"commit"}):
            commit = self.optional_text(atomics["commit"], "atomics.commit")
            if commit is not None and not is_git_commit(commit):
                self.problem("atomics.commit", "must be a 40-character lower-case commit ID")
        raw_techniques = table["techniques"]
        if not isinstance(raw_techniques, list):
            self.problem("techniques", "must be a list")
            return None
        techniques = [
            self.technique(item, f"techniques[{index}]")
            for index, item in enumerate(raw_techniques)
        ]
        if domain is None or None in techniques:
            return None
        return LabMapping(
            SCHEMA_VERSION,
            domain,
            version,
            commit,
            tuple(item for item in techniques if item is not None),
        )


def parse_mapping(text: str, path: str = MAPPING_PATH) -> tuple[LabMapping | None, list[Finding]]:
    """Parse and validate the mapping's own structure. Returns the mapping (None if any part
    could not be read) and every problem found."""
    reader = _Reader(path)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        line = mark.line + 1 if mark is not None else 0
        return None, [Finding(path, line, CHECK, "not valid YAML")]
    mapping = reader.mapping(data)
    if reader.findings:
        return None, reader.findings
    return mapping, []


def cross_check(mapping: LabMapping, root: Path, path: str = MAPPING_PATH) -> list[Finding]:
    """Uniqueness across entries and existence of every referenced file (CLAUDE.md 6.4)."""
    findings: list[Finding] = []

    def problem(message: str) -> None:
        findings.append(Finding(path, 0, CHECK, message))

    seen: dict[str, set[str]] = {"key": set(), "technique": set(), "sigma": set(), "writeup": set()}
    seen_wazuh: set[int] = set()
    for entry in mapping.techniques:
        writeup = () if entry.writeup is None else (entry.writeup,)
        for kind, values in (
            ("key", (entry.key,)),
            ("technique", (entry.technique,)),
            ("sigma", entry.sigma),
            ("writeup", writeup),
        ):
            for value in values:
                if value in seen[kind]:
                    problem(f"{entry.key}: {kind} `{value}` is used by more than one entry")
                seen[kind].add(value)
        for rule_id in entry.wazuh:
            if rule_id in seen_wazuh:
                problem(f"{entry.key}: Wazuh rule {rule_id} is used by more than one entry")
            seen_wazuh.add(rule_id)
        referenced = [entry.procedure.runbook, *entry.sigma, *writeup]
        referenced += [run.evidence for run in entry.runs.values() if run.evidence is not None]
        for relative in referenced:
            if not _inside(root, relative).exists():
                problem(f"{entry.key}: referenced path `{relative}` does not exist")
    return findings


def _inside(root: Path, relative: str) -> Path:
    """A repository-relative path; absolute paths and `..` never resolve outside the root."""
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        return root / "<outside the repository>"
    return root / candidate


def check_mapping(root: Path) -> list[Finding]:
    file = root / MAPPING_PATH
    if not file.is_file():
        return [Finding(MAPPING_PATH, 0, CHECK, "missing")]
    mapping, findings = parse_mapping(file.read_text(encoding="utf-8"))
    if mapping is None:
        return findings
    return cross_check(mapping, root)
