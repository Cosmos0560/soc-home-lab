"""`python -m soclab`: the check report, exit codes, and the subcommands of later phases."""

from __future__ import annotations

import io
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from soclab import __version__, cli
from soclab.check import CHECKS
from tests.gitrepo import make_repo
from tests.helpers import PROJECT_ROOT, joined

MAPPING = (
    "schema: 1\n"
    "attack: {domain: enterprise-attack, version: null}\n"
    "atomics: {commit: null}\n"
    "techniques: []\n"
)


OVERVIEW = "# Overview\n\n## Sources to check\n\n- Docs: https://docs.example.org/\n"


def clean_files() -> dict[str, str | bytes]:
    """The smallest repository that passes every check: this repository's lab/ templates and an
    overview runbook that names each of them."""
    lab: dict[str, str | bytes] = {
        path.relative_to(PROJECT_ROOT).as_posix(): path.read_bytes()
        for path in sorted((PROJECT_ROOT / "lab").rglob("*"))
        if path.is_file()
    }
    overview = OVERVIEW.replace("\n\n## Sources", "\n\n" + " ".join(lab) + "\n\n## Sources")
    return {
        "mapping/mapping.yaml": MAPPING,
        "docs/lab/00-overview.md": overview,
        "sanitize/policy.yaml": (PROJECT_ROOT / "sanitize" / "policy.yaml").read_bytes(),
        "README.md": "hi\n",
        **lab,
    }


def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


@pytest.mark.requires_git
def test_a_clean_repository_passes(tmp_path: Path) -> None:
    root = make_repo(tmp_path / "r", clean_files())
    code, out, _ = _run("check", "--root", str(root))
    assert code == cli.EXIT_OK
    assert out.splitlines() == [f"== {name}: ok" for name, _ in CHECKS] + ["soclab check: PASSED"]


@pytest.mark.requires_git
def test_findings_are_listed_and_fail_the_check(tmp_path: Path) -> None:
    address = joined("a", "@", "example", ".org")
    files = clean_files()
    del files["mapping/mapping.yaml"]
    root = make_repo(tmp_path / "r", {**files, "notes.md": f"x\n{address}\n"})
    code, out, _ = _run("check", "--root", str(root))
    assert code == cli.EXIT_FINDINGS
    lines = out.splitlines()
    assert lines[:4] == [
        "notes.md:2: [email] email address",
        "== hygiene: 1 finding(s)",
        "mapping/mapping.yaml: [mapping] missing",
        "== mapping: 1 finding(s)",
    ]
    assert lines[4:] == [f"== {name}: ok" for name, _ in CHECKS[2:]] + [
        "soclab check: FAILED (2 findings)"
    ]
    assert address not in out


@pytest.mark.requires_git
def test_outside_a_repository_is_a_usage_error(tmp_path: Path) -> None:
    code, out, err = _run("check", "--root", str(tmp_path))
    assert code == cli.EXIT_USAGE
    assert out == ""
    assert err.startswith("soclab check: `git ls-files` failed")


@pytest.mark.parametrize("command", sorted(cli.LATER))
def test_later_subcommands_refuse_until_their_phase(command: str) -> None:
    code, _, err = _run(command)
    assert code == cli.EXIT_USAGE
    assert err == f"soclab {command}: not implemented yet ({cli.LATER[command]})\n"


def test_usage_errors_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run()[0] == cli.EXIT_USAGE
    assert _run("frobnicate")[0] == cli.EXIT_USAGE
    assert _run("--version")[0] == 0
    assert capsys.readouterr().out.strip() == f"soclab {__version__}"


@pytest.mark.slow
@pytest.mark.requires_git
@pytest.mark.reads_repository
def test_module_entry_point_checks_this_repository() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "soclab", "check"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip().endswith("soclab check: PASSED")


def test_the_module_entry_point_imports_without_running() -> None:
    namespace = runpy.run_module("soclab", run_name="soclab_imported")
    assert namespace["main"] is cli.main
