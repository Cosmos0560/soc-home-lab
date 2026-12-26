"""lab/elastic/build_query.py: the search bodies for the Elastic export (PLAN.md P3-6)."""

from __future__ import annotations

import ast
import json
import runpy
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.helpers import PROJECT_ROOT

SCRIPT = PROJECT_ROOT / "lab" / "elastic" / "build_query.py"
START, END = "2026-11-11T12:00:00Z", "2026-11-11T12:02:00Z"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., int]:
    monkeypatch.chdir(tmp_path)
    main = runpy.run_path(str(SCRIPT))["main"]

    def call(*arguments: str) -> int:
        code = main(list(arguments))
        assert isinstance(code, int)
        return code

    return call


def filters(name: str) -> Any:
    return json.loads(Path(name).read_text(encoding="utf-8"))["query"]["bool"]["filter"]


@pytest.mark.reads_repository
def test_a_rule_file_survives_the_json_escaping(
    run: Callable[..., int], capsys: pytest.CaptureFixture[str]
) -> None:
    folder = PROJECT_ROOT / "conversions" / "elastic"
    rules = sorted(folder.glob("t1136_001_*.lucene"))
    assert run(START, END, *map(str, rules)) == 0
    texts = [rule.read_text(encoding="utf-8").strip() for rule in rules]
    assert filters("query.json") == [
        {"range": {"@timestamp": {"gte": START, "lt": END}}},
        {"term": {"host.name": "win10-victim"}},
        {"query_string": {"query": f"({texts[0]}) OR ({texts[1]})"}},
    ]
    printed = capsys.readouterr().out
    for name in ("query.json", "query-alerts.json"):
        assert f"== {name}\n{Path(name).read_text(encoding='utf-8')}" in printed


@pytest.mark.reads_repository
def test_without_a_rule_every_event_of_the_window_is_asked_for(run: Callable[..., int]) -> None:
    assert run(START, END) == 0
    assert len(filters("query.json")) == 2
    assert json.loads(Path("query.json").read_text(encoding="utf-8"))["size"] == 100


@pytest.mark.reads_repository
def test_alerts_are_searched_after_the_window_too(run: Callable[..., int]) -> None:
    """An alert has the time of the rule run, which is later than the event."""
    assert run(START, "2026-11-11T23:50:00Z") == 0
    assert filters("query-alerts.json") == [
        {"range": {"@timestamp": {"gte": START, "lt": "2026-11-12T00:10:00Z"}}}
    ]


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        ((START,), 2),
        ((END, START), 1),
        (("2026-11-11 12:00", END), 1),
        ((START, END, "missing.lucene"), 1),
        ((START, END, "empty.lucene"), 1),
    ],
)
def test_wrong_arguments_write_nothing(
    run: Callable[..., int], arguments: tuple[str, ...], code: int
) -> None:
    Path("empty.lucene").write_text("\n", encoding="utf-8")
    assert run(*arguments) == code
    assert not Path("query.json").exists()


@pytest.mark.reads_repository
def test_the_script_needs_only_the_standard_library() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    modules = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert {str(module).partition(".")[0] for module in modules} <= sys.stdlib_module_names
    assert not modules & {"getpass", "subprocess", "socket", "urllib"}
