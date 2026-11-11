"""The CI workflow and the project metadata agree with PLAN.md D2, D3 and D23."""

from __future__ import annotations

import re
import tomllib
from typing import Any

import pytest
import yaml

from tests.helpers import PROJECT_ROOT

pytestmark = pytest.mark.reads_repository

WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
SIGMA_PINS = {
    "pySigma": "1.5.1",
    "sigma-cli": "3.1.0",
    "pySigma-backend-splunk": "2.1.0",
    "pySigma-backend-elasticsearch": "2.1.1",
    "pySigma-pipeline-sysmon": "2.0.0",
    "pySigma-pipeline-windows": "2.0.1",
}


def _workflow() -> dict[str, Any]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job["steps"]
    assert isinstance(steps, list)
    return steps


def test_the_gate_matrix_is_both_oses_and_every_claimed_python() -> None:
    gate = _workflow()["jobs"]["gate"]
    matrix = gate["strategy"]["matrix"]
    assert gate["strategy"]["fail-fast"] is False
    assert matrix["os"] == ["ubuntu-24.04", "windows-2025"]
    classifiers = _pyproject()["project"]["classifiers"]
    claimed = sorted(
        c.rsplit(" ", 1)[1] for c in classifiers if re.fullmatch(r".*Python :: 3\.\d+", c)
    )
    assert matrix["python-version"] == claimed == ["3.11", "3.12", "3.13", "3.14"]
    assert _pyproject()["project"]["requires-python"] == ">=3.11"
    assert any(step.get("run") == "python scripts/gate.py --full" for step in _steps(gate))


def test_actions_are_the_planned_versions_and_never_keep_credentials() -> None:
    for name, job in _workflow()["jobs"].items():
        uses = [step["uses"] for step in _steps(job) if "uses" in step]
        assert uses == ["actions/checkout@v5", "actions/setup-python@v6"], name
        checkout = _steps(job)[0]
        assert checkout["with"]["persist-credentials"] is False, name


def test_permissions_are_read_only() -> None:
    assert _workflow()["permissions"] == {"contents": "read"}


def test_the_secrets_job_installs_the_scanner_from_its_tag_and_scans_tree_and_history() -> None:
    job = _workflow()["jobs"]["secrets"]
    steps = _steps(job)
    assert steps[0]["with"]["fetch-depth"] == 0
    runs = [step.get("run", "") for step in steps]
    assert 'python -m pip install "git+https://github.com/Cosmos0560/secret-scanner@v1.0.0"' in runs
    assert any("secret-scanner --version" in run and '" 1.0.0"' in run for run in runs)
    assert "secret-scanner scan ." in runs
    assert "secret-scanner scan-git ." in runs


def test_sigma_toolchain_is_pinned_exactly() -> None:
    dependencies = _pyproject()["project"]["dependencies"]
    pins = dict(item.split("==", 1) for item in dependencies)
    for name, version in SIGMA_PINS.items():
        assert pins[name] == version, name
    dev = _pyproject()["project"]["optional-dependencies"]["dev"]
    assert all("==" in item for item in dev)


def test_no_email_in_the_project_metadata() -> None:
    for author in _pyproject()["project"]["authors"]:
        assert set(author) == {"name"}
