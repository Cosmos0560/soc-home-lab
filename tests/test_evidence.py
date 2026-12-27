"""The evidence manifest check: a manifest written by the sanitizer passes; an added, edited,
missing or oversized file does not."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yaml

from soclab import evidence
from soclab.evidence import check_evidence, evidence_findings
from soclab.sanitize import MANIFEST_PATH, MAX_EVENTS, MAX_JSONL_BYTES
from tests.gitrepo import make_repo
from tests.helpers import PROJECT_ROOT

EVENTS = "evidence/_fieldcheck/wazuh/events.jsonl"
RUN = "evidence/_fieldcheck/wazuh/run.yaml"


def manifest(files: dict[str, bytes]) -> bytes:
    entries = {path: {"sha256": hashlib.sha256(data).hexdigest()} for path, data in files.items()}
    return yaml.safe_dump({"schema": 1, "files": entries}).encode()


def write(root: Path, files: dict[str, bytes]) -> list[str]:
    for path, data in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    return list(files)


def findings(root: Path, files: list[str]) -> list[str]:
    return [finding.render() for finding in evidence_findings(root, files)]


@pytest.mark.requires_git
@pytest.mark.reads_repository
def test_this_repository_passes() -> None:
    assert check_evidence(PROJECT_ROOT) == []


@pytest.mark.requires_git
def test_untracked_evidence_is_checked_too(tmp_path: Path) -> None:
    root = make_repo(tmp_path / "repo", {MANIFEST_PATH: manifest({}), EVENTS: b"{}\n"})
    assert [finding.path for finding in check_evidence(root)] == [EVENTS]


def test_no_evidence_needs_no_manifest(tmp_path: Path) -> None:
    assert findings(tmp_path, ["README.md", "evidence.md"]) == []


def test_listed_files_with_the_right_hash_pass(tmp_path: Path) -> None:
    content = {EVENTS: b"{}\n" * MAX_EVENTS, RUN: b"schema: 1\n"}
    assert findings(tmp_path, write(tmp_path, {**content, MANIFEST_PATH: manifest(content)})) == []


@pytest.mark.parametrize(
    "text", [None, b"files: {}\n", b"schema: 1\nfiles: []\n", b"- x\n", b"a: [\n", b"\xff\xfe"]
)
def test_a_missing_or_unknown_manifest_is_refused(tmp_path: Path, text: bytes | None) -> None:
    files = {EVENTS: b"{}\n"} if text is None else {EVENTS: b"{}\n", MANIFEST_PATH: text}
    assert findings(tmp_path, write(tmp_path, files)) == [
        f"{MANIFEST_PATH}: [evidence] missing, or not a manifest of this version"
    ]


def test_an_edited_an_added_and_a_missing_file_are_found(tmp_path: Path) -> None:
    gone = "evidence/_fieldcheck/splunk/events.jsonl"
    text = manifest({EVENTS: b'{"a":1}\n', gone: b"{}\n"})
    files = write(tmp_path, {EVENTS: b'{"a":2}\n', RUN: b"schema: 1\n", MANIFEST_PATH: text})
    assert findings(tmp_path, files) == [
        f"{MANIFEST_PATH}: [evidence] lists `{gone}`, which does not exist",
        f"{EVENTS}: [evidence] sha256 differs from the evidence manifest",
        f"{RUN}: [evidence] not listed in the evidence manifest",
    ]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{}\n" * (MAX_EVENTS + 1), "more than 100 events"),
        (b"x" * (MAX_JSONL_BYTES + 1), "larger than 256 KiB"),
    ],
)
def test_oversized_exports_are_found(tmp_path: Path, data: bytes, message: str) -> None:
    files = write(tmp_path, {EVENTS: data, MANIFEST_PATH: manifest({EVENTS: data})})
    assert findings(tmp_path, files) == [f"{EVENTS}: [evidence] {message}"]


def test_the_total_size_is_limited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evidence, "MAX_EVIDENCE_BYTES", 5)
    content = {EVENTS: b"{}\n", RUN: b"a: 1\n"}
    files = write(tmp_path, {**content, MANIFEST_PATH: manifest(content)})
    assert findings(tmp_path, files) == ["evidence: [evidence] larger than 12 MiB in total"]
