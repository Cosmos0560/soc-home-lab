"""The run schema (PLAN.md D18, A2, A5, A10, A13): `lab/run.yaml.example` loads, every rule
refuses a broken record, and no message repeats a value from the record."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
import yaml

from soclab.ids import Siem
from soclab.mapping import Outcome, RunsOn
from soclab.runs import (
    CHECKLIST_KEYS,
    RunKind,
    RunSchemaError,
    SplunkLicence,
    TimeSource,
    dump_run,
    parse_run,
)
from tests.helpers import PROJECT_ROOT

EXAMPLE = (PROJECT_ROOT / "lab" / "run.yaml.example").read_text(encoding="utf-8")
GUID = "0123abcd-0123-4567-89ab-0123456789ab"


def fieldcheck() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(EXAMPLE)
    return data


def atomic_run() -> dict[str, Any]:
    data = fieldcheck()
    data.update(
        run_id="R-T1059.001-splunk-20261112T0930Z",
        technique_key="t1059-001-powershell-encoded-command",
        technique="T1059.001",
        siem="splunk",
        agent="splunk-uf",
        siem_licence="enterprise-trial",
        procedure={"kind": "atomic", "atomic_guid": GUID, "runs_on": "victim"},
        start_utc="2026-11-12T09:30:15Z",
        end_utc="2026-11-12T09:41:00Z",
        time_source="atomic-execution-log",
        outcome_observed="detected",
        notes="ingestion took about two minutes",
    )
    return data


def brute_force_run() -> dict[str, Any]:
    data = atomic_run()
    data.update(
        run_id="R-T1110.001-wazuh-20261113T1000Z",
        technique_key="t1110-001-smb-password-guessing",
        technique="T1110.001",
        siem="wazuh",
        agent="wazuh-agent",
        siem_licence=None,
        procedure={"kind": "manual", "atomic_guid": None, "runs_on": "kali"},
        start_utc="2026-11-13T10:00:00Z",
        end_utc="2026-11-13T10:02:00Z",
        time_source="kali-clock",
        failed_attempts=20,
        outcome_observed="partial",
    )
    return data


def problems(data: dict[str, Any]) -> tuple[str, ...]:
    with pytest.raises(RunSchemaError) as caught:
        parse_run(yaml.safe_dump(data))
    return caught.value.problems


# -- valid records --------------------------------------------------------------------------------
@pytest.mark.reads_repository
def test_the_example_is_a_valid_field_check() -> None:
    record = parse_run(EXAMPLE)
    assert record.is_fieldcheck
    assert record.siem is Siem.WAZUH
    assert record.kind is RunKind.FIELDCHECK
    assert record.technique is None
    assert record.outcome_observed is None
    assert record.start_utc == datetime(2026, 11, 11, 12, 0, tzinfo=UTC)
    assert dict(record.checklist) == dict.fromkeys(CHECKLIST_KEYS, True)


def test_an_atomic_run_is_valid() -> None:
    record = parse_run(yaml.safe_dump(atomic_run()))
    assert not record.is_fieldcheck
    assert (record.kind, record.atomic_guid, record.runs_on) == (
        RunKind.ATOMIC,
        GUID,
        RunsOn.VICTIM,
    )
    assert record.time_source is TimeSource.ATOMIC_LOG
    assert record.outcome_observed is Outcome.DETECTED
    assert record.failed_attempts is None


def test_a_brute_force_run_records_the_failed_attempts() -> None:
    record = parse_run(yaml.safe_dump(brute_force_run()))
    assert record.failed_attempts == 20
    assert record.runs_on is RunsOn.KALI


def test_a_defender_on_run_may_be_prevented() -> None:
    data = atomic_run()
    data["checklist"]["defender_lab_mode"] = False
    data["outcome_observed"] = "prevented"
    assert parse_run(yaml.safe_dump(data)).outcome_observed is Outcome.PREVENTED


@pytest.mark.parametrize("licence", list(SplunkLicence))
def test_a_splunk_run_records_its_licence(licence: SplunkLicence) -> None:
    data = change(atomic_run(), siem_licence=licence.value)
    assert parse_run(yaml.safe_dump(data)).siem_licence is licence


@pytest.mark.parametrize("leave_out", [False, True])
def test_the_licence_is_optional_outside_splunk(leave_out: bool) -> None:
    data = brute_force_run()
    if leave_out:
        del data["siem_licence"]
    assert parse_run(yaml.safe_dump(data)).siem_licence is None


@pytest.mark.reads_repository
def test_the_example_shows_the_licence_field() -> None:
    assert "siem_licence: null" in EXAMPLE


def test_dump_is_deterministic_and_round_trips() -> None:
    data = atomic_run()
    text = dump_run(data)
    assert text == dump_run(dict(reversed(list(data.items()))))
    assert "\r" not in text
    assert parse_run(text) == parse_run(yaml.safe_dump(data))


# -- broken records -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a: [", "not valid YAML (line 1)"),
        ("a: 1\nb: [c\n", "not valid YAML (line 3)"),
        ("- a list\n", "must be a YAML mapping"),
        ("", "must be a YAML mapping"),
    ],
)
def test_unusable_text_is_refused(text: str, expected: str) -> None:
    with pytest.raises(RunSchemaError) as caught:
        parse_run(text)
    assert caught.value.problems == (expected,)


def test_missing_and_unknown_keys_are_listed() -> None:
    data = fieldcheck()
    del data["notes"]
    data["password"] = "s3cr3t-planted"
    found = problems(data)
    assert found == ("missing key `notes`", "unknown key `password`")
    assert "s3cr3t-planted" not in str(found)


def change(base: dict[str, Any], **values: Any) -> dict[str, Any]:
    data = dict(base)
    data.update(values)
    return data


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"schema": 2}, "`schema` must be 1"),
        ({"siem": "qradar"}, "`siem` must be one of: wazuh, splunk, elastic"),
        ({"agent": "elastic-agent"}, "`agent` must be `wazuh-agent` for this SIEM"),
        ({"technique": "T1059.001"}, "`technique` must be null for the field check"),
        ({"time_source": "wall-clock"}, "`time_source` must be one of:"),
        ({"notes": None}, "`notes` must be a string (it may be empty)"),
        ({"outcome_observed": "detected"}, "`outcome_observed` must be null for the field check"),
        ({"failed_attempts": 3}, "`failed_attempts` must be null except for T1110.001"),
        ({"run_id": "R-FIELDCHECK-splunk-20261111T1200Z"}, "`run_id` must look like"),
        ({"run_id": 7}, "`run_id` must look like"),
        (
            {"run_id": "R-FIELDCHECK-wazuh-20261111T1300Z"},
            "`run_id` must end with the minute of `start_utc` (YYYYMMDDTHHMMZ)",
        ),
    ],
)
def test_field_check_rules(values: dict[str, Any], expected: str) -> None:
    found = problems(change(fieldcheck(), **values))
    assert found[0].startswith(expected), found


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"technique": "T59"}, "`technique` must be an ATT&CK ID like T1059.001"),
        (
            {"technique_key": "t1136-001-local-account"},
            "`technique_key` must be `_fieldcheck` or the mapping key of `technique`",
        ),
        ({"time_source": "victim-clock"}, "`time_source` must be `atomic-execution-log`"),
        ({"outcome_observed": "not-run"}, "`outcome_observed` must be one of:"),
        (
            {"outcome_observed": "prevented"},
            "`prevented` needs `checklist.defender_lab_mode: false`",
        ),
        ({"run_id": "R-T1059.001-wazuh-20261112T0930Z"}, "`run_id` must look like"),
        ({"run_id": "R-T1059.001-splunk-20261112T0931Z"}, "`run_id` must end with the minute"),
        ({"end_utc": "2026-11-12T09:30:15Z"}, "`end_utc` must be after `start_utc`"),
        ({"start_utc": "2026-11-12 09:30:15"}, "`start_utc` must be a UTC time like"),
        ({"start_utc": "2026-11-12T09:30:15+01:00"}, "`start_utc` must be a UTC time like"),
        ({"end_utc": "2026-02-30T09:40:00Z"}, "`end_utc` is not a real date and time"),
        (
            {"procedure": {"kind": "atomic", "atomic_guid": GUID.upper(), "runs_on": "victim"}},
            "`procedure.atomic_guid` must be a lower-case UUID for an Atomic run",
        ),
        (
            {"procedure": {"kind": "atomic", "atomic_guid": GUID, "runs_on": "kali"}},
            "`procedure.runs_on` must be `victim` for an Atomic run",
        ),
        (
            {"procedure": {"kind": "fieldcheck", "atomic_guid": None, "runs_on": "victim"}},
            "`procedure.kind` is `fieldcheck` exactly when `technique_key` is too",
        ),
        (
            {"procedure": {"kind": "atomic", "runs_on": "victim"}},
            "`procedure` must have exactly `kind`, `atomic_guid` and `runs_on`",
        ),
        ({"procedure": "atomic"}, "`procedure` must have exactly"),
        (
            {"procedure": {"kind": "scripted", "atomic_guid": None, "runs_on": "host"}},
            "`procedure.kind` must be one of: atomic, manual, fieldcheck",
        ),
    ],
)
def test_technique_run_rules(values: dict[str, Any], expected: str) -> None:
    found = problems(change(atomic_run(), **values))
    assert found[0].startswith(expected), found


@pytest.mark.parametrize("licence", [None, "developer", "Free", 3])
@pytest.mark.parametrize("leave_out", [False, True])
def test_a_splunk_run_needs_a_known_licence(licence: object, leave_out: bool) -> None:
    data = change(atomic_run(), siem_licence=licence)
    if leave_out:
        del data["siem_licence"]
    expected = (
        "`siem_licence` must be one of: enterprise-trial, free (required for a Splunk run, A13)",
    )
    assert problems(data) == expected


@pytest.mark.parametrize("siem", ["wazuh", "elastic"])
def test_a_licence_outside_splunk_is_refused(siem: str) -> None:
    agent = {"wazuh": "wazuh-agent", "elastic": "elastic-agent"}[siem]
    data = change(brute_force_run(), siem=siem, agent=agent, siem_licence="free")
    data["run_id"] = f"R-T1110.001-{siem}-20261113T1000Z"
    assert problems(data) == ("`siem_licence` must be null or left out unless `siem` is splunk",)


def test_an_unquoted_time_is_refused_with_a_hint() -> None:
    text = yaml.safe_dump(atomic_run()).replace("'2026-11-12T09:30:15Z'", "2026-11-12T09:30:15Z")
    with pytest.raises(RunSchemaError) as caught:
        parse_run(text)
    assert caught.value.problems[0].startswith("`start_utc` must be a quoted UTC time")


@pytest.mark.parametrize("attempts", [None, -1, "twenty", True])
def test_brute_force_needs_a_count_of_failed_attempts(attempts: object) -> None:
    found = problems(change(brute_force_run(), failed_attempts=attempts))
    assert found == ("`failed_attempts` must be a whole number for T1110.001 (A2)",)


def test_a_manual_run_must_not_carry_an_atomic_guid() -> None:
    procedure = {"kind": "manual", "atomic_guid": GUID, "runs_on": "kali"}
    found = problems(change(brute_force_run(), procedure=procedure))
    assert found == ("`procedure.atomic_guid` must be null unless the run is an Atomic test",)


def test_the_field_check_runs_on_the_victim() -> None:
    procedure = {"kind": "fieldcheck", "atomic_guid": None, "runs_on": "kali"}
    found = problems(change(fieldcheck(), procedure=procedure))
    assert found == ("`procedure.runs_on` must be `victim` for the field check",)


@pytest.mark.parametrize("name", ["nat_disconnected", "only_this_agent_running", "ui_timezone_utc"])
def test_required_checklist_items_must_be_true(name: str) -> None:
    data = atomic_run()
    data["checklist"] = {**data["checklist"], name: False}
    assert problems(data) == (f"`checklist.{name}` must be true: the run is not valid otherwise",)


def test_checklist_items_must_be_booleans_and_complete() -> None:
    data = atomic_run()
    data["checklist"] = {**data["checklist"], "time_synced": "yes"}
    assert problems(data) == ("`checklist.time_synced` must be true or false",)
    data["checklist"] = {"nat_disconnected": True}
    assert problems(data)[0].startswith("`checklist` must have exactly:")


def test_every_problem_is_reported_at_once() -> None:
    found = problems(change(atomic_run(), schema=0, siem="x", notes=3, time_source="?"))
    assert len(found) >= 4


def test_messages_never_contain_planted_values() -> None:
    planted = "planted-secret-value-1234"
    data = change(
        atomic_run(),
        run_id=planted,
        technique=planted,
        technique_key=planted,
        siem=planted,
        siem_licence=planted,
        agent=planted,
        time_source=planted,
        start_utc=planted,
        outcome_observed=planted,
        notes=7,
    )
    found = problems(data)
    assert found
    assert all(planted not in problem for problem in found)
