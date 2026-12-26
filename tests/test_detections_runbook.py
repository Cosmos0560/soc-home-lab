"""Runbook 12 says what the generated files hold (docs/lab/12-detections.md)."""

from __future__ import annotations

import re

import pytest

from soclab import convert
from soclab.sigma_rules import rule_files
from soclab.wazuh import read_rules
from tests.helpers import PROJECT_ROOT
from tests.queryeval import spl
from tests.samples import SAMPLES, splunk_event

RUNBOOK = PROJECT_ROOT / "docs" / "lab" / "12-detections.md"


def text() -> str:
    return " ".join(RUNBOOK.read_text(encoding="utf-8").split())


@pytest.mark.reads_repository
def test_the_numbers_in_the_runbook_are_right() -> None:
    rules, _ = read_rules(PROJECT_ROOT)
    files = rule_files(PROJECT_ROOT)
    queries = list((PROJECT_ROOT / "conversions" / "elastic").glob("*.lucene"))
    assert f"{len(rules)} rules, IDs {min(rules)}-{max(rules)}" in text()
    assert f"with {len(files)} saved searches" in text()
    assert f"the count is `{len(files) + 1}`" in text()
    assert f"{len(queries)} detection rules, imported disabled" in text()
    assert f"Expected: {len(queries)} rules imported" in text()


@pytest.mark.reads_repository
def test_the_interval_and_look_back_are_the_exported_ones() -> None:
    interval, lookback = convert.ELASTIC_INTERVAL_MINUTES, convert.ELASTIC_LOOKBACK_MINUTES
    assert f"runs every {interval} minutes and searches the last {lookback} minutes" in text()
    assert f"look-back time of {lookback - interval} minutes" in text()
    assert "must not create duplicate alerts" in text()


@pytest.mark.reads_repository
def test_the_smoke_search_is_the_union_of_the_two_rules() -> None:
    block = re.search(r"```text\n(\(index=.*?)\n```", RUNBOOK.read_text(encoding="utf-8"))
    assert block is not None
    match = spl(block[1])
    for rule, (channel, event_id, provider, data), expected in SAMPLES:
        if rule.startswith("t1136_001_"):
            assert match(splunk_event(channel, event_id, provider, **data)) is expected
