"""The write-up check (PLAN.md D20) and the generated parity matrix: this repository passes, and
each kind of mistake is found."""

from __future__ import annotations

import io
import shutil
from pathlib import Path

import pytest

from soclab import cli
from soclab.mapping import MAPPING_PATH
from soclab.parity import BEGIN, END, PARITY_PATH, README_PATH, check_parity
from soclab.writeups import check_writeups
from tests.helpers import PROJECT_ROOT, joined

KEY = "t1136-001-local-account"
WRITEUP = f"docs/incidents/{KEY}.md"

pytestmark = pytest.mark.reads_repository


def test_this_repository_passes() -> None:
    assert check_writeups(PROJECT_ROOT) == []
    assert check_parity(PROJECT_ROOT) == []


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """The files that the two checks read, from the technique that was run first."""
    for name in (MAPPING_PATH, PARITY_PATH, README_PATH, WRITEUP, f"docs/lab/procedures/{KEY}.md"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT_ROOT / name, tmp_path / name)
    shutil.copytree(PROJECT_ROOT / "evidence" / KEY, tmp_path / "evidence" / KEY)
    return tmp_path


def problems(root: Path) -> set[str]:
    return {finding.message for finding in check_writeups(root) if finding.path == WRITEUP}


def edit(root: Path, name: str, old: str, new: str) -> None:
    text = (root / name).read_text(encoding="utf-8")
    assert old in text
    (root / name).write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")


HEADINGS = "the level-2 headings are not the nine of the template, in their order"
OUTSIDE = "the time is outside the run window of its SIEM"
NO_RUN = "a timeline row needs a SIEM that has a run with evidence"
NOT_UTC = "a timeline time must look like YYYY-MM-DDTHH:MM:SSZ"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("## Triage\n", "", HEADINGS),
        ("## Triage\n", "## Lessons learned\n", HEADINGS),
        ("| 2026-12-26T14:55:48Z |", "| 2026-12-26T14:55:40Z |", OUTSIDE),
        ("| 2026-12-26T14:55:48Z |", "| 2026-12-26T17:50:47Z |", OUTSIDE),
        ("| 2026-12-26T14:55:48Z |", "| 2026-12-26 19:55:48 |", NOT_UTC),
        ("14:55:48Z | Wazuh |", "14:55:48Z | QRadar |", NO_RUN),
        ("| detected |", "| partial |", "the outcome differs from the mapping"),
        ("evidence/t1136-001-local-account/wazuh)", "evidence)", "the evidence link differs"),
        ("| Splunk | Local", "| Splnk | Local", "the detection table needs exactly one row"),
        ("| `T1136.001_CMD` |", "| 10.10.56.50 |", "an address or URL is not defanged"),
        ("| `T1136.001_CMD` |", joined("| ht", "tp://a.example |"), "an address or URL"),
        ("../lab/procedures/", "../procedures/", "a relative link does not resolve"),
        ("On `win10-victim`,", "On <host>,", "a note or placeholder of the template is left"),
        ("The password in", "Note: the password in", "a note or placeholder"),
    ],
)
def test_a_mistake_in_a_write_up_is_found(root: Path, old: str, new: str, message: str) -> None:
    assert problems(root) == set()
    edit(root, WRITEUP, old, new)
    assert any(found.startswith(message) for found in problems(root))


def test_an_empty_timeline_is_found(root: Path) -> None:
    text = (root / WRITEUP).read_text(encoding="utf-8")
    kept = [line for line in text.split("\n") if not line.startswith("| 2026-")]
    (root / WRITEUP).write_text("\n".join(kept), encoding="utf-8", newline="\n")
    assert problems(root) == {"the timeline has no rows"}


def test_a_broken_run_file_gives_no_window(root: Path) -> None:
    (root / "evidence" / KEY / "elastic" / "run.yaml").write_text("a: [", encoding="utf-8")
    assert problems(root) == {NO_RUN}


def report(root: Path) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["report", "--root", str(root)], out=out, err=err)
    return code, out.getvalue() + err.getvalue()


def test_the_matrix_follows_the_mapping(root: Path) -> None:
    edit(root, MAPPING_PATH, "outcome: detected", "outcome: partial")
    stale = [finding.message for finding in check_parity(root)]
    assert stale == ["out of date: run `python -m soclab report`"] * 2
    assert report(root) == (cli.EXIT_OK, f"wrote {PARITY_PATH} and {README_PATH}\n")
    assert check_parity(root) == []
    text = (root / PARITY_PATH).read_text(encoding="utf-8")
    assert "21 cells: " in text
    assert text.count("[partial](../evidence/") == 2  # the changed one and T1110.001 in Elastic
    assert " 2 partial" in text
    assert "[partial](evidence/" in (root / README_PATH).read_text(encoding="utf-8")
    assert text.startswith("# Detection parity\n")


@pytest.mark.parametrize("marker", [BEGIN, END])
def test_a_missing_marker_is_refused(root: Path, marker: str) -> None:
    edit(root, PARITY_PATH, marker, "")
    assert [item.message for item in check_parity(root)] == ["the parity markers are missing"]
    assert report(root)[0] == cli.EXIT_FINDINGS


def test_missing_files_are_reported(root: Path) -> None:
    (root / PARITY_PATH).unlink()
    assert [item.message for item in check_parity(root)] == ["missing"]
    assert report(root) == (cli.EXIT_FINDINGS, f"soclab report: {PARITY_PATH} is missing\n")
    (root / README_PATH).unlink()
    assert [item.path for item in check_parity(root)] == [PARITY_PATH, README_PATH]
    (root / MAPPING_PATH).unlink()
    assert check_parity(root) == check_writeups(root) == []
    assert report(root)[0] == cli.EXIT_FINDINGS
