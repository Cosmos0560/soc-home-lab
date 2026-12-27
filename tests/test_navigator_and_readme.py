"""The generated ATT&CK Navigator layer (PLAN.md D25) and the check of the README's claims."""

from __future__ import annotations

import io
import json
import shutil
from pathlib import Path

import pytest

from soclab import cli
from soclab.mapping import MAPPING_PATH, parse_mapping
from soclab.navigator import COLOURS, LAYER_PATH, check_layer, layer
from soclab.readme import CLAIMS, README_PATH, check_readme
from tests.helpers import PROJECT_ROOT


@pytest.mark.reads_repository
def test_this_repository_passes() -> None:
    assert check_layer(PROJECT_ROOT) == []
    assert check_readme(PROJECT_ROOT) == []


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "mapping").mkdir()
    shutil.copyfile(PROJECT_ROOT / MAPPING_PATH, tmp_path / MAPPING_PATH)
    return tmp_path


def navigator(root: Path) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["navigator", "--root", str(root)], out=out, err=err)
    return code, out.getvalue() + err.getvalue()


@pytest.mark.reads_repository
def test_the_layer_follows_the_mapping(root: Path) -> None:
    assert [item.message for item in check_layer(root)] == [
        "missing: run `python -m soclab navigator`"
    ]
    assert navigator(root) == (cli.EXIT_OK, f"wrote {LAYER_PATH}\n")
    assert check_layer(root) == []
    text = (root / MAPPING_PATH).read_text(encoding="utf-8")
    (root / MAPPING_PATH).write_text(
        text.replace("outcome: detected", "outcome: not-detected", 1), encoding="utf-8"
    )
    assert [item.message for item in check_layer(root)] == [
        "out of date: run `python -m soclab navigator`"
    ]


@pytest.mark.reads_repository
def test_the_score_counts_detected_only(root: Path) -> None:
    text = (root / MAPPING_PATH).read_text(encoding="utf-8")
    mapping, _ = parse_mapping(text)
    assert mapping is not None
    data = json.loads(layer(mapping))
    assert data["versions"] == {"attack": "20", "layer": "4.5", "navigator": "5.3.2"}
    assert data["domain"] == "enterprise-attack"
    assert data["gradient"] == {"colors": list(COLOURS), "minValue": 0, "maxValue": 3}
    items = {item["techniqueID"]: item for item in data["techniques"]}
    assert items["T1110"] == {"techniqueID": "T1110", "showSubtechniques": True}
    guessing = items["T1110.001"]
    assert guessing["score"] == 2
    assert guessing["comment"] == "wazuh: detected, splunk: detected, elastic: partial"
    assert guessing["links"][0]["url"].endswith(
        "/docs/incidents/t1110-001-smb-password-guessing.md"
    )
    assert items["T1003.001"]["score"] == 3


@pytest.mark.reads_repository
def test_a_technique_without_a_write_up_and_an_open_version(root: Path) -> None:
    text = (root / MAPPING_PATH).read_text(encoding="utf-8")
    text = text.replace('version: "20"', "version: null", 1)
    text = text.replace(
        "writeup: docs/incidents/t1110-001-smb-password-guessing.md", "writeup: null"
    )
    for siem in ("wazuh", "splunk", "elastic"):
        start = text.index(f"      {siem}:\n", text.index("- key: t1110-001"))
        end = min(
            position
            for mark in ("      splunk:\n", "      elastic:\n", "    writeup:")
            if (position := text.find(mark, start + 1)) > 0
        )
        run = "{outcome: not-run, evidence: null, run_id: null, builtin_alerts: []}"
        text = f"{text[:start]}      {siem}: {run}\n{text[end:]}"
    mapping, findings = parse_mapping(text)
    assert findings == []
    assert mapping is not None
    data = json.loads(layer(mapping))
    assert "attack" not in data["versions"]
    item = next(item for item in data["techniques"] if item["techniqueID"] == "T1110.001")
    assert item["score"] == 0
    assert "links" not in item


def test_no_mapping_gives_no_layer(tmp_path: Path) -> None:
    assert check_layer(tmp_path) == []
    code, text = navigator(tmp_path)
    assert code == cli.EXIT_FINDINGS
    assert text == f"soclab navigator: {MAPPING_PATH} is missing or not valid\n"


def readme_problems(root: Path, *rows: str) -> list[str]:
    text = "\n".join(["# x", CLAIMS, "| Claim | Where |", "|---|---|", *rows, "## End", ""])
    (root / README_PATH).write_text(text, encoding="utf-8")
    return [finding.message for finding in check_readme(root)]


def test_the_claims_must_name_something_that_exists(tmp_path: Path) -> None:
    assert [finding.message for finding in check_readme(tmp_path)] == ["missing"]
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_a() -> None: ...\n", encoding="utf-8")
    good = ("| a | [x](tests/test_x.py#top) |", "| b | `tests/test_x.py::test_a` |")
    assert readme_problems(tmp_path, *good) == []
    assert readme_problems(tmp_path, "| a | [x](no.md) |") == ["a link does not resolve"]
    gone = "a named test does not exist"
    assert readme_problems(tmp_path, "| a | `tests/test_x.py::test_b` |") == [gone]
    assert readme_problems(tmp_path, "| a | `tests/test_y.py::test_a` |") == [gone]
    nothing = "a claim names no file and no test of this repository"
    assert readme_problems(tmp_path, "| a | trust me, [see](https://a.example) |") == [nothing]
    assert readme_problems(tmp_path) == [f"no claims below `{CLAIMS}`"]
