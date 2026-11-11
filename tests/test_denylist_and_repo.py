"""The local denylist (PLAN.md D19) and the file listing the checks run over."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from soclab import repo
from soclab.check import check_hygiene
from soclab.denylist import check_denylisted, load_denylist, parse_denylist
from tests.gitrepo import git, make_repo
from tests.helpers import PROJECT_ROOT, joined

PRIVATE = joined("Zor", "ro")  # stands in for a real private word


def test_terms_are_case_folded_and_comments_ignored() -> None:
    denylist = parse_denylist(f"# host names\n\n  {PRIVATE}  \nother\n{PRIVATE.upper()}\n")
    assert denylist.terms == (PRIVATE.casefold(), "other")
    assert denylist.first_term(f"x {PRIVATE.lower()} y") == 1
    assert denylist.first_term("ANOTHER") == 2
    assert denylist.first_term("nothing") is None


def test_findings_name_the_term_number_never_the_term() -> None:
    denylist = parse_denylist(f"first\n{PRIVATE}\n")
    findings = check_denylisted(denylist, f"docs/{PRIVATE}.md", f"ok\nhost {PRIVATE}\n")
    rendered = [finding.render() for finding in findings]
    assert rendered == [
        f"docs/{PRIVATE}.md: [denylist] file path contains denylist term #2",
        f"docs/{PRIVATE}.md:2: [denylist] denylist term #2",
    ]
    message_parts = [finding.message for finding in findings]
    assert all(PRIVATE.casefold() not in part.casefold() for part in message_parts)


def test_binary_files_are_checked_by_path_only() -> None:
    denylist = parse_denylist(PRIVATE)
    assert check_denylisted(denylist, "a.png", None) == []


def test_no_file_means_no_denylist(tmp_path: Path) -> None:
    assert load_denylist(tmp_path) is None


def test_the_file_is_read_with_or_without_a_bom(tmp_path: Path) -> None:
    (tmp_path / ".local").mkdir()
    (tmp_path / ".local" / "denylist.txt").write_bytes(b"\xef\xbb\xbf" + PRIVATE.encode())
    denylist = load_denylist(tmp_path)
    assert denylist is not None
    assert denylist.terms == (PRIVATE.casefold(),)


@pytest.mark.requires_git
def test_the_listing_has_tracked_and_untracked_files_but_not_ignored_ones(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path / "r",
        {
            ".gitignore": "ignored.txt\n.local/\n",
            "tracked.md": "t\n",
            "new.md": "n\n",
            "ignored.txt": "i\n",
            ".local/denylist.txt": PRIVATE,
            "sub/dir/file.md": "f\n",
        },
    )
    git(root, "add", "--", "tracked.md")
    assert repo.checked_files(root) == [".gitignore", "new.md", "sub/dir/file.md", "tracked.md"]
    assert repo.tracked_files(root) == ["tracked.md"]


@pytest.mark.requires_git
def test_a_file_deleted_from_the_work_tree_is_not_listed(tmp_path: Path) -> None:
    root = make_repo(tmp_path / "r", {"gone.md": "g\n", "kept.md": "k\n"})
    git(root, "add", "--", "gone.md", "kept.md")
    (root / "gone.md").unlink()
    assert repo.checked_files(root) == ["kept.md"]


@pytest.mark.requires_git
def test_outside_a_work_tree_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(repo.RepositoryError, match="failed with exit code"):
        repo.checked_files(tmp_path)


def test_a_missing_git_is_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(repo.RepositoryError, match="not on PATH"):
        repo.checked_files(tmp_path)


def test_git_that_cannot_start_is_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(*args: object, **kwargs: object) -> object:
        raise OSError("no")

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(repo.RepositoryError, match="could not run"):
        repo.checked_files(tmp_path)


@pytest.mark.requires_git
def test_the_denylist_applies_when_present_and_only_then(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path / "r",
        {".gitignore": ".local/\n", "notes.md": f"the host is {PRIVATE}\n", "img.png": b"\0x"},
    )
    assert check_hygiene(root) == []
    (root / ".local").mkdir()
    (root / ".local" / "denylist.txt").write_text(PRIVATE + "\n", encoding="utf-8")
    assert [finding.render() for finding in check_hygiene(root)] == [
        "notes.md:1: [denylist] denylist term #1"
    ]


@pytest.mark.requires_git
def test_a_tracked_denylist_or_inbox_file_fails(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path / "r",
        {
            ".gitignore": ".local/\ninbox/\n",
            ".local/denylist.txt": PRIVATE + "\n",
            "inbox/t1059/raw.json": "{}\n",
        },
    )
    assert check_hygiene(root) == []
    git(root, "add", "-f", "--", ".local/denylist.txt", "inbox/t1059/raw.json")
    checks = sorted((finding.path, finding.check) for finding in check_hygiene(root))
    assert checks == [
        (".local/denylist.txt", "denylist"),
        (".local/denylist.txt", "private-dir"),
        ("inbox/t1059/raw.json", "private-dir"),
    ]


@pytest.mark.requires_git
def test_oversized_files_are_reported_without_being_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_repo(tmp_path / "r", {"big.md": "x" * 64})
    monkeypatch.setattr("soclab.check.MAX_FILE_BYTES", 10)
    assert [finding.check for finding in check_hygiene(root)] == ["size"]


@pytest.mark.requires_git
@pytest.mark.reads_repository
def test_local_and_inbox_are_ignored_by_this_repository() -> None:
    for path in (".local/denylist.txt", "inbox/t1059-001/splunk/events.json"):
        assert path not in repo.checked_files(PROJECT_ROOT)
    ignore = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".local/" in ignore
    assert "inbox/" in ignore
    assert not repo.tracked_files(PROJECT_ROOT, ".local", "inbox")


@pytest.mark.requires_git
@pytest.mark.reads_repository
def test_this_repository_passes_hygiene() -> None:
    assert [finding.render() for finding in check_hygiene(PROJECT_ROOT)] == []
