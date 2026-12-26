"""The committed field-check evidence (PLAN.md D6, D18): every export is complete, holds the events
the field check produced, and has the field names `docs/lab/field-check.md` lists."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from tests.helpers import PROJECT_ROOT

pytestmark = pytest.mark.reads_repository

DOC = PROJECT_ROOT / "docs" / "lab" / "field-check.md"
# Events in the owner's raw exports; the sanitizer never adds or trims an event.
EVENTS = {"wazuh": 17, "splunk": 13, "elastic": 18}
EVENT_ID = {"wazuh": "data.win.system.eventID", "splunk": "EventCode", "elastic": "event.code"}
COMMAND = {
    "wazuh": "data.win.eventdata.commandLine",
    "splunk": "CommandLine",
    "elastic": "process.command_line",
}
TARGET_USER = {
    "wazuh": "data.win.eventdata.targetUserName",
    "splunk": "TargetUserName",
    "elastic": "winlog.event_data.TargetUserName",
}


def flatten(value: dict[str, Any], prefix: str = "") -> Iterator[tuple[str, Any]]:
    for key, item in value.items():
        if isinstance(item, dict):
            yield from flatten(item, f"{prefix}{key}.")
        else:
            yield prefix + key, item


def events(siem: str) -> list[dict[str, Any]]:
    file = PROJECT_ROOT / "evidence" / "_fieldcheck" / siem / "events.jsonl"
    return [
        dict(flatten(json.loads(line))) for line in file.read_text(encoding="ascii").splitlines()
    ]


def table() -> list[tuple[str, dict[str, str]]]:
    """(events cell, field per SIEM) for every row of the document's one table."""
    rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in DOC.read_text(encoding="utf-8").splitlines()
        if line.startswith("|")
    ]
    assert rows[0] == ["Concept", "Events", "Wazuh", "Splunk", "Elastic"]
    return [(row[1], dict(zip(EVENTS, row[2:], strict=True))) for row in rows[2:]]


@pytest.mark.parametrize("siem", EVENTS)
def test_no_event_is_missing(siem: str) -> None:
    assert len(events(siem)) == EVENTS[siem]


@pytest.mark.parametrize("siem", EVENTS)
def test_the_field_check_actions_are_there(siem: str) -> None:
    found = events(siem)
    commands = [
        event[COMMAND[siem]].casefold() for event in found if str(event[EVENT_ID[siem]]) == "1"
    ]
    for program, argument in (
        ("whoami.exe", ""),
        ("reg.exe", " add "),
        ("runas.exe", "/user:labuser"),
    ):
        assert any(program in command and argument in command for command in commands), program
    failures = [event for event in found if str(event[EVENT_ID[siem]]) == "4625"]
    assert [event[TARGET_USER[siem]] for event in failures] == ["labuser"]


@pytest.mark.parametrize("siem", EVENTS)
def test_every_documented_field_exists(siem: str) -> None:
    found = events(siem)
    rows = table()
    assert len(rows) == 14
    for wanted, names in rows:
        if names[siem] == "none":
            continue
        field = names[siem].strip("`")
        ids = None if wanted == "all" else set(wanted.split(", "))
        relevant = [event for event in found if ids is None or str(event[EVENT_ID[siem]]) in ids]
        assert relevant, wanted
        assert all(event.get(field) not in (None, "", []) for event in relevant), field


def test_the_elastic_failed_logon_keeps_the_fields_read_later() -> None:
    (failure,) = (event for event in events("elastic") if event["event.code"] == "4625")
    for field in (
        "winlog.event_id",
        "winlog.event_data.TargetUserName",
        "winlog.event_data.LogonType",
        "winlog.event_data.Status",
        "winlog.event_data.SubStatus",
        "source.ip",
    ):
        assert failure[field], field
