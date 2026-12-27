"""Field presence (PLAN.md D6): a field of a converted query is proved by the field-check evidence
or listed in pipelines/unproven-fields.yaml, and never both."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soclab.fields import (
    UNPROVEN,
    Use,
    check_fields,
    lucene_fields,
    query_uses,
    spl_fields,
    unproven_uses,
)
from tests.helpers import PROJECT_ROOT


def write(root: Path, path: str, text: str) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8", newline="\n")


def splunk_root(base: Path, search: str, *events: dict[str, str]) -> Path:
    write(base, "conversions/splunk/sample.spl", search + "\n")
    lines = "".join(json.dumps({"result": event}) + "\n" for event in events)
    write(base, "evidence/_fieldcheck/splunk/events.jsonl", lines)
    return base


SEEN = {
    "index": "soclab",
    "source": "XmlWinEventLog:A",
    "EventCode": "1",
    "Name": "p",
    "Image": "x",
}


def test_the_fields_of_a_search() -> None:
    text = (
        'index="soclab" source="XmlWinEventLog:A" EventCode=1 Image IN ("a (b) c=1", "d") '
        'NOT (User="x=y" OR Other=2)\n\n| bin _time span=5m\n'
        "| stats count as event_count by _time IpAddress\n\n| search event_count >= 10"
    )
    assert spl_fields(text) == {
        "index": "soclab",
        "source": "XmlWinEventLog:A",
        "EventCode": "1",
        "Image": "",
        "User": "x=y",
        "Other": "2",
        "IpAddress": "",
    }


def test_the_fields_of_a_lucene_query() -> None:
    text = r"a.b:x.y AND (c:1 AND (NOT d.E:/.*x:y \/ z:1.*/)) OR winlog.channel:A\-B\/C"
    assert lucene_fields(text) == {
        "a.b": "x.y",
        "c": "1",
        "d.E": "",
        "winlog.channel": "A-B/C",
    }


@pytest.mark.reads_repository
def test_the_repository_list_is_exact() -> None:
    assert check_fields(PROJECT_ROOT) == []
    uses = list(query_uses(PROJECT_ROOT))
    assert {use.siem for use in uses} == {"splunk", "elastic"}
    assert all(use.event.isdigit() for use in uses)
    # Only the events without a field check are open.
    assert {use.event for use in unproven_uses(PROJECT_ROOT)} == {"10", "104"}


def test_a_proved_field_needs_no_entry(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, 'source="XmlWinEventLog:A" EventCode=1 Image="x"', SEEN)
    assert check_fields(root) == []


def test_a_technique_run_proves_fields_too(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, "EventCode=10 SourceImage=x", SEEN)
    assert {use.field for use in unproven_uses(root)} == {"SourceImage"}
    # A plain field with the name of the export's wrapper is not a wrapper.
    event = {"EventCode": "10", "SourceImage": "x", "result": "success"}
    write(root, "evidence/t1003-001-sample/splunk/events.jsonl", json.dumps(event) + "\n")
    assert unproven_uses(root) == set()


def test_an_unproven_field_is_found(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, "EventCode=1 Imagge=x", SEEN)
    assert [finding.message for finding in check_fields(root)] == [
        "missing, or not a list of unproven fields"
    ]
    write(root, UNPROVEN, "schema: 1\nunproven: {}\n")
    assert [finding.message for finding in check_fields(root)] == [
        "splunk field `Imagge` in event 1 (sample) is neither in the evidence nor listed"
    ]


def test_event_data_is_proved_per_event_and_the_envelope_for_all(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, "index=soclab Name=p EventCode=10 Image=x", SEEN)
    assert unproven_uses(root) == {Use("splunk", "Image", "10", "sample")}


def test_a_log_is_proved_by_its_value(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, 'source="XmlWinEventLog:B" EventCode=1', SEEN)
    assert unproven_uses(root) == {Use("splunk", "source=XmlWinEventLog:B", "1", "sample")}


def test_an_entry_that_is_proved_or_unused_is_found(tmp_path: Path) -> None:
    root = splunk_root(tmp_path, "EventCode=1 Image=x", SEEN)
    write(
        root,
        UNPROVEN,
        "unproven:\n  splunk:\n"
        "    - {field: Image, event: 1, rules: [sample]}\n"
        "    - {field: Gone, event: 1, rules: [sample]}\n",
    )
    assert [finding.message for finding in check_fields(root)] == [
        "splunk field `Gone` in event 1 (sample) is listed but proved, or not used any more",
        "splunk field `Image` in event 1 (sample) is listed but proved, or not used any more",
    ]


def test_without_evidence_everything_is_unproven(tmp_path: Path) -> None:
    write(tmp_path, "conversions/elastic/sample.lucene", "event.code:1 AND a.b:x\n")
    assert {use.field for use in unproven_uses(tmp_path)} == {"event.code", "a.b"}


@pytest.mark.parametrize("text", ["a: [", "- a\n", "unproven: {splunk: [{field: a}]}\n"])
def test_a_broken_list_is_refused(tmp_path: Path, text: str) -> None:
    write(tmp_path, UNPROVEN, text)
    assert [finding.message for finding in check_fields(tmp_path)] == [
        "missing, or not a list of unproven fields"
    ]
