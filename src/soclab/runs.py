"""`run.yaml`: the owner's record of one lab run (PLAN.md D18, D26, A2, A5, A10, A13).

The owner writes it on the host from `lab/run.yaml.example`. It says which technique ran against
which SIEM, when (UTC, read from the Atomic execution log on the victim's screen, from Kali's
clock, or from the victim's clock for the field check), what the owner observed, and that the
run checklist held (NAT disconnected, only this SIEM's agent running, UIs in UTC, time sync
checked). A Splunk run also says which Splunk licence it had (A13). Error messages name fields
and expectations, never the values found: run records pass through the sanitizer, whose output
may end up in public CI logs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, TypeVar

import yaml

from soclab.ids import Siem, is_atomic_guid, is_technique_id, key_matches_technique, run_id_matches
from soclab.mapping import Outcome, RunsOn

SCHEMA_VERSION = 1
FIELDCHECK_KEY = "_fieldcheck"
FIELDCHECK_RUN_ID = re.compile(r"R-FIELDCHECK-(wazuh|splunk|elastic)-(\d{8}T\d{4}Z)")
UTC_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
STAMP_FORMAT = "%Y%m%dT%H%MZ"
BRUTE_FORCE = "T1110.001"

AGENTS = {Siem.WAZUH: "wazuh-agent", Siem.SPLUNK: "splunk-uf", Siem.ELASTIC: "elastic-agent"}
# Checklist items that must be true for every run (D12, A10, threat model T8).
REQUIRED_TRUE = ("nat_disconnected", "only_this_agent_running", "ui_timezone_utc", "time_synced")
CHECKLIST_KEYS = (*REQUIRED_TRUE, "defender_lab_mode")
RUN_OUTCOMES = (Outcome.DETECTED, Outcome.PARTIAL, Outcome.NOT_DETECTED, Outcome.PREVENTED)
# Optional in the file (a Wazuh or Elastic run may leave it out); required when siem is splunk.
LICENCE_KEY = "siem_licence"
KEYS = frozenset(
    {
        "schema",
        "run_id",
        "technique_key",
        "technique",
        "siem",
        "agent",
        LICENCE_KEY,
        "procedure",
        "start_utc",
        "end_utc",
        "time_source",
        "failed_attempts",
        "checklist",
        "outcome_observed",
        "notes",
    }
)
PROCEDURE_KEYS = frozenset({"kind", "atomic_guid", "runs_on"})

_E = TypeVar("_E", bound=StrEnum)


class RunKind(StrEnum):
    ATOMIC = "atomic"
    MANUAL = "manual"
    FIELDCHECK = "fieldcheck"


class SplunkLicence(StrEnum):
    """The Splunk licence a run had (A13, D5): the trial has alerts, Free does not."""

    ENTERPRISE_TRIAL = "enterprise-trial"
    FREE = "free"


class TimeSource(StrEnum):
    ATOMIC_LOG = "atomic-execution-log"
    KALI_CLOCK = "kali-clock"
    VICTIM_CLOCK = "victim-clock"


@dataclass(frozen=True, slots=True)
class RunRecord:
    run_id: str
    technique_key: str
    technique: str | None
    siem: Siem
    agent: str
    siem_licence: SplunkLicence | None
    kind: RunKind
    atomic_guid: str | None
    runs_on: RunsOn
    start_utc: datetime
    end_utc: datetime
    time_source: TimeSource
    failed_attempts: int | None
    checklist: tuple[tuple[str, bool], ...]
    outcome_observed: Outcome | None
    notes: str

    @property
    def is_fieldcheck(self) -> bool:
        return self.technique_key == FIELDCHECK_KEY


class RunSchemaError(ValueError):
    """The record does not follow the schema; `problems` lists every problem found."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = tuple(problems)


def _enum(kind: type[_E], value: object, where: str, problems: list[str]) -> _E | None:
    for member in kind:
        if member.value == value:
            return member
    problems.append(f"`{where}` must be one of: {', '.join(m.value for m in kind)}")
    return None


def _time(value: object, where: str, problems: list[str]) -> datetime | None:
    if isinstance(value, datetime):
        problems.append(f'`{where}` must be a quoted UTC time like "2026-11-11T12:00:00Z"')
        return None
    if not isinstance(value, str) or UTC_TIME.fullmatch(value) is None:
        problems.append(f'`{where}` must be a UTC time like "2026-11-11T12:00:00Z"')
        return None
    try:
        return datetime.strptime(value, UTC_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        problems.append(f"`{where}` is not a real date and time")
        return None


def _load(text: str) -> Mapping[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        line = f" (line {mark.line + 1})" if mark is not None else ""
        raise RunSchemaError([f"not valid YAML{line}"]) from None
    if not isinstance(data, dict):
        raise RunSchemaError(["must be a YAML mapping"])
    missing = sorted(KEYS - {LICENCE_KEY} - data.keys())
    unknown = sorted(str(key) for key in data.keys() - KEYS)
    if missing or unknown:
        raise RunSchemaError(
            [f"missing key `{key}`" for key in missing] + [f"unknown key `{k}`" for k in unknown]
        )
    return data


def _identity(data: Mapping[str, Any], problems: list[str]) -> tuple[str, str | None, Siem | None]:
    key, technique = data["technique_key"], data["technique"]
    if data["schema"] != SCHEMA_VERSION:
        problems.append(f"`schema` must be {SCHEMA_VERSION}")
    siem = _enum(Siem, data["siem"], "siem", problems)
    if siem is not None and data["agent"] != AGENTS[siem]:
        problems.append(f"`agent` must be `{AGENTS[siem]}` for this SIEM")
    if key == FIELDCHECK_KEY:
        if technique is not None:
            problems.append("`technique` must be null for the field check")
        return key, None, siem
    if not isinstance(technique, str) or not is_technique_id(technique):
        problems.append("`technique` must be an ATT&CK ID like T1059.001")
        technique = None
    if not isinstance(key, str) or (technique and not key_matches_technique(key, technique)):
        problems.append("`technique_key` must be `_fieldcheck` or the mapping key of `technique`")
        key = ""
    return key, technique, siem


def _licence(
    data: Mapping[str, Any], siem: Siem | None, problems: list[str]
) -> SplunkLicence | None:
    value = data.get(LICENCE_KEY)
    if siem is Siem.SPLUNK:
        licence = _enum(SplunkLicence, value, LICENCE_KEY, problems)
        if licence is None:
            problems[-1] += " (required for a Splunk run, A13)"
        return licence
    if value is not None:
        problems.append(f"`{LICENCE_KEY}` must be null or left out unless `siem` is splunk")
    return None


def _procedure(
    value: object, fieldcheck: bool, problems: list[str]
) -> tuple[RunKind | None, str | None, RunsOn | None]:
    if not isinstance(value, dict) or set(value) != PROCEDURE_KEYS:
        problems.append("`procedure` must have exactly `kind`, `atomic_guid` and `runs_on`")
        return None, None, None
    kind = _enum(RunKind, value["kind"], "procedure.kind", problems)
    runs_on = _enum(RunsOn, value["runs_on"], "procedure.runs_on", problems)
    guid = value["atomic_guid"]
    if (kind is RunKind.FIELDCHECK) != fieldcheck:
        problems.append("`procedure.kind` is `fieldcheck` exactly when `technique_key` is too")
    if kind is RunKind.ATOMIC:
        if not isinstance(guid, str) or not is_atomic_guid(guid):
            problems.append("`procedure.atomic_guid` must be a lower-case UUID for an Atomic run")
            guid = None
        if runs_on is RunsOn.KALI:
            problems.append("`procedure.runs_on` must be `victim` for an Atomic run")
    elif guid is not None:
        problems.append("`procedure.atomic_guid` must be null unless the run is an Atomic test")
        guid = None
    if kind is RunKind.FIELDCHECK and runs_on is RunsOn.KALI:
        problems.append("`procedure.runs_on` must be `victim` for the field check")
    return kind, guid, runs_on


def _checklist(value: object, problems: list[str]) -> tuple[tuple[str, bool], ...]:
    if not isinstance(value, dict) or set(value) != set(CHECKLIST_KEYS):
        problems.append(f"`checklist` must have exactly: {', '.join(CHECKLIST_KEYS)}")
        return ()
    items: list[tuple[str, bool]] = []
    for name in CHECKLIST_KEYS:
        tick = value[name]
        if not isinstance(tick, bool):
            problems.append(f"`checklist.{name}` must be true or false")
            continue
        if name in REQUIRED_TRUE and not tick:
            problems.append(f"`checklist.{name}` must be true: the run is not valid otherwise")
        items.append((name, tick))
    return tuple(items)


def parse_run(text: str) -> RunRecord:
    """Load and validate one `run.yaml`; raises `RunSchemaError` listing every problem."""
    data = _load(text)
    problems: list[str] = []
    key, technique, siem = _identity(data, problems)
    fieldcheck = key == FIELDCHECK_KEY
    licence = _licence(data, siem, problems)
    kind, guid, runs_on = _procedure(data["procedure"], fieldcheck, problems)
    start = _time(data["start_utc"], "start_utc", problems)
    end = _time(data["end_utc"], "end_utc", problems)
    if start is not None and end is not None and end <= start:
        problems.append("`end_utc` must be after `start_utc`")
    _check_run_id(data["run_id"], technique, siem, start, fieldcheck, problems)
    source = _enum(TimeSource, data["time_source"], "time_source", problems)
    if kind is RunKind.ATOMIC and source not in (None, TimeSource.ATOMIC_LOG):
        problems.append("`time_source` must be `atomic-execution-log` for an Atomic run (A5)")
    attempts = data["failed_attempts"]
    if technique == BRUTE_FORCE:
        if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 0:
            problems.append("`failed_attempts` must be a whole number for T1110.001 (A2)")
            attempts = None
    elif attempts is not None:
        problems.append("`failed_attempts` must be null except for T1110.001")
        attempts = None
    checklist = _checklist(data["checklist"], problems)
    outcome = _outcome(data["outcome_observed"], fieldcheck, dict(checklist), problems)
    notes = data["notes"]
    if not isinstance(notes, str):
        problems.append("`notes` must be a string (it may be empty)")
    if problems:
        raise RunSchemaError(problems)
    # No problems means every part was read; the asserts only narrow the types for mypy.
    assert siem is not None
    assert kind is not None
    assert runs_on is not None
    assert start is not None
    assert end is not None
    assert source is not None
    return RunRecord(
        run_id=str(data["run_id"]),
        technique_key=key,
        technique=technique,
        siem=siem,
        agent=str(data["agent"]),
        siem_licence=licence,
        kind=kind,
        atomic_guid=guid,
        runs_on=runs_on,
        start_utc=start,
        end_utc=end,
        time_source=source,
        failed_attempts=attempts,
        checklist=checklist,
        outcome_observed=outcome,
        notes=str(notes),
    )


def _check_run_id(
    run_id: object,
    technique: str | None,
    siem: Siem | None,
    start: datetime | None,
    fieldcheck: bool,
    problems: list[str],
) -> None:
    form = "R-FIELDCHECK-<siem>-<YYYYMMDDTHHMMZ>" if fieldcheck else "R-<technique>-<siem>-<stamp>"
    if not isinstance(run_id, str):
        problems.append(f"`run_id` must look like {form}")
        return
    if fieldcheck:
        match = FIELDCHECK_RUN_ID.fullmatch(run_id)
        valid = match is not None and siem is not None and match.group(1) == siem.value
    else:
        valid = (
            technique is not None and siem is not None and run_id_matches(run_id, technique, siem)
        )
    if not valid:
        problems.append(f"`run_id` must look like {form} for this technique and SIEM")
    elif start is not None and not run_id.endswith("-" + start.strftime(STAMP_FORMAT)):
        problems.append("`run_id` must end with the minute of `start_utc` (YYYYMMDDTHHMMZ)")


def _outcome(
    value: object, fieldcheck: bool, checklist: Mapping[str, bool], problems: list[str]
) -> Outcome | None:
    if fieldcheck:
        if value is not None:
            problems.append("`outcome_observed` must be null for the field check")
        return None
    for outcome in RUN_OUTCOMES:
        if outcome.value == value:
            if outcome is Outcome.PREVENTED and checklist.get("defender_lab_mode") is not False:
                problems.append("`prevented` needs `checklist.defender_lab_mode: false`")
            return outcome
    allowed = ", ".join(outcome.value for outcome in RUN_OUTCOMES)
    problems.append(f"`outcome_observed` must be one of: {allowed}")
    return None


def dump_run(data: Mapping[str, Any]) -> str:
    """Deterministic YAML for a run record mapping: sorted keys, LF, quoted times."""
    return yaml.safe_dump(dict(data), sort_keys=True, allow_unicode=False, default_flow_style=False)
