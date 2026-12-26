"""Sigma rule metadata and tags (CLAUDE.md 6.1), and the proof that the gate's `sigma check` step
needs no network (PLAN.md D21)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import sigma.data.mitre_attack
import sigma.data.mitre_d3fend
import yaml
from click.testing import CliRunner
from sigma.cli.check import check as sigma_check_command

from scripts import gate
from soclab.mapping import MAPPING_PATH
from soclab.sigma_rules import DRL_NOTICE, check_sigma_rules, rule_files
from tests.helpers import PROJECT_ROOT, joined

NAME = "t1059_001_sample_rule.yml"
RULE_ID = "0123abcd-0123-4567-89ab-0123456789ab"


def _rule(**changes: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "title": "Sample process creation",
        "id": RULE_ID,
        "status": "experimental",
        "description": "Sample.",
        "author": "Otabek Yakubov",
        "date": "2026-12-26",
        "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": "\\sample.exe"}, "condition": "selection"},
        "falsepositives": ["Administrators"],
        "level": "medium",
    }
    rule.update(changes)
    return {key: value for key, value in rule.items() if value is not None}


def _write(root: Path, rules: dict[str, object], entry: dict[str, Any] | None = None) -> Path:
    folder = root / "rules" / "sigma"
    folder.mkdir(parents=True)
    for name, rule in rules.items():
        text = rule if isinstance(rule, str) else yaml.safe_dump(rule, sort_keys=False)
        (folder / name).write_text(text, encoding="utf-8")
    if entry is not None:
        run: dict[str, Any] = {
            "outcome": "not-run",
            "evidence": None,
            "run_id": None,
            "builtin_alerts": [],
        }
        technique = {
            "key": "t1059-001-sample",
            "technique": "T1059.001",
            "name": "PowerShell",
            "tactics": ["execution"],
            "procedure": {
                "kind": "manual",
                "runs_on": "victim",
                "runbook": "x.md",
                "atomic": None,
            },
            "sigma": [f"rules/sigma/{NAME}"],
            "wazuh": [],
            "runs": {"wazuh": run, "splunk": run, "elastic": run},
            "writeup": None,
            **entry,
        }
        document = {
            "schema": 1,
            "attack": {"domain": "enterprise-attack", "version": None},
            "atomics": {"commit": None},
            "techniques": [technique],
        }
        (root / "mapping").mkdir()
        (root / MAPPING_PATH).write_text(yaml.safe_dump(document), encoding="utf-8")
    return root


def _messages(root: Path) -> list[str]:
    return [finding.message for finding in check_sigma_rules(root)]


def test_a_good_rule_passes_with_and_without_an_owner(tmp_path: Path) -> None:
    assert _messages(_write(tmp_path / "a", {NAME: _rule()})) == []
    assert _messages(_write(tmp_path / "b", {NAME: _rule()}, {})) == []


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"author": None}, "`author` must be"),
        ({"author": joined("a", "@", "b")}, "`author` holds an address"),
        ({"title": " "}, "`title` must be"),
        ({"description": 5}, "`description` must be"),
        ({"id": RULE_ID.upper()}, "`id` must be"),
        ({"id": "x"}, "`id` must be"),
        ({"id": 5}, "`id` must be"),
        ({"status": "draft"}, "`status` must be"),
        ({"level": "severe"}, "`level` must be"),
        ({"date": "26/12/2026"}, "`date` must be"),
        ({"falsepositives": []}, "`falsepositives` must be"),
        ({"logsource": None}, "`logsource` is missing"),
        ({"tags": None}, "needs at least one `attack.t*` tag"),
        ({"tags": ["attack.execution", 5]}, "needs at least one `attack.t*` tag"),
        ({"tags": ["attack.t1059.001", "attack.defense-evasion"]}, "neither a known tactic"),
        ({"tags": ["attack.T1059.001"]}, "neither a known tactic"),
        ({"tags": ["attack.t1053.005"]}, "different techniques"),
        ({"related": [{"type": "derived", "id": RULE_ID}]}, "not listed in"),
    ],
)
def test_metadata_problems(tmp_path: Path, changes: dict[str, Any], fragment: str) -> None:
    messages = _messages(_write(tmp_path, {NAME: _rule(**changes)}))
    assert any(fragment in message for message in messages), messages


def test_an_unquoted_date_and_a_correlation_rule_are_fine(tmp_path: Path) -> None:
    correlation = _rule(logsource=None, detection=None, correlation={"type": "event_count"})
    text = yaml.safe_dump(correlation).replace("'2026-12-26'", "2026-12-26")
    assert _messages(_write(tmp_path, {NAME: text})) == []


def test_a_derived_rule_listed_in_the_notice_passes(tmp_path: Path) -> None:
    root = _write(tmp_path, {NAME: _rule(related=[{"type": "derived", "id": RULE_ID}])})
    (root / DRL_NOTICE).parent.mkdir()
    (root / DRL_NOTICE).write_text(f"- rules/sigma/{NAME}\n", encoding="utf-8")
    assert _messages(root) == []


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (
            {"key": "t1053-005-sample", "technique": "T1053.005"},
            "technique tags differ from the mapping entry `t1053-005-sample`",
        ),
        (
            {"tactics": ["execution", "persistence"]},
            "tactic tags differ from the mapping entry `t1059-001-sample`",
        ),
    ],
)
def test_tags_must_agree_with_the_owning_entry(
    tmp_path: Path, entry: dict[str, Any], expected: str
) -> None:
    assert _messages(_write(tmp_path, {NAME: _rule()}, entry)) == [expected]


def test_files_that_are_no_rule_or_share_an_id(tmp_path: Path) -> None:
    rules: dict[str, object] = {
        "bad-name.yml": _rule(),
        "t1059_001_broken.yml": "a: [",
        "t1059_001_list.yml": "- a\n",
        "t1059_001_two.yml": _rule(),
    }
    assert _messages(_write(tmp_path, rules)) == [
        "file name must look like t1234_567_<what>.yml",
        "not valid YAML with one document",
        "must be one YAML mapping",
        "same `id` as rules/sigma/bad-name.yml",
    ]


def test_a_broken_mapping_does_not_hide_the_rule_checks(tmp_path: Path) -> None:
    root = _write(tmp_path, {NAME: _rule(level="x")}, {"tactics": []})
    assert len(_messages(root)) == 1


# -- the gate's `sigma check` step ---------------------------------------------------------------


@pytest.fixture
def _empty_sigma_caches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No cached ATT&CK or D3FEND data: a cache in the home folder would hide a download."""
    modules = (sigma.data.mitre_attack, sigma.data.mitre_d3fend)
    for module in modules:
        monkeypatch.setattr(module, "_cache", None)
        monkeypatch.setattr(module, "_custom_cache_dir", tmp_path / module.__name__)
    yield
    for module in modules:
        if module._cache is not None:
            module._cache.close()


def _sigma_check(rules: Path, *, config: bool) -> Any:
    """Run the gate's own arguments in this process, where every socket call fails."""
    step = next(s for s in gate.build_steps("py", full=False) if s.name == "sigma check")
    arguments = list(step.argv[step.argv.index("check") + 1 : -1])
    where = arguments.index("--validation-config") + 1
    arguments[where] = str(PROJECT_ROOT / arguments[where])
    if not config:
        del arguments[where - 1 : where + 1]
    return CliRunner().invoke(sigma_check_command, [*arguments, str(rules)])


@pytest.mark.usefixtures("_empty_sigma_caches")
def test_the_sigma_step_does_not_touch_the_network(tmp_path: Path) -> None:
    rules = _write(tmp_path / "r", {NAME: _rule()}) / "rules" / "sigma"
    done = _sigma_check(rules, config=True)
    assert done.exit_code == 0, done.output
    assert "No validation issues found" in done.output
    # The same rule without the validation config does try to download: the test can fail.
    broken = _sigma_check(rules, config=False)
    assert broken.exit_code != 0
    assert broken.exception is not None
    assert "network access is blocked" in f"{broken.exception!r} {broken.exception.__cause__!r}"


@pytest.mark.usefixtures("_empty_sigma_caches")
def test_the_sigma_step_still_fails_on_an_issue(tmp_path: Path) -> None:
    rule = _rule(detection={"selection": {"Image": "*\\sample.exe"}, "condition": "selection"})
    rules = _write(tmp_path / "r", {NAME: rule}) / "rules" / "sigma"
    done = _sigma_check(rules, config=True)
    assert done.exit_code != 0
    assert "WildcardInsteadOfEndswithIssue" in done.output


@pytest.mark.usefixtures("_empty_sigma_caches")
@pytest.mark.reads_repository
def test_the_repository_rules_pass_both_checks_offline() -> None:
    assert check_sigma_rules(PROJECT_ROOT) == []
    done = _sigma_check(PROJECT_ROOT / "rules" / "sigma", config=True)
    assert done.exit_code == 0, done.output


@pytest.mark.reads_repository
def test_the_repository_has_the_planned_rules_by_the_owner() -> None:
    """PLAN.md Phase 3. No rule claims to come from SigmaHQ (D24), so none has `related`."""
    rules = {
        file.stem: yaml.safe_load(file.read_text(encoding="utf-8"))
        for file in rule_files(PROJECT_ROOT)
    }
    assert set(rules) == {
        "t1003_001_comsvcs_minidump",
        "t1003_001_lsass_access",
        "t1053_005_schtasks_create",
        "t1053_005_task_registered",
        "t1059_001_powershell_encoded_command",
        "t1110_001_failed_network_logon",
        "t1110_001_failed_network_logon_burst",
        "t1136_001_local_account_created",
        "t1136_001_net_user_add",
        "t1547_001_run_key_set",
        "t1685_005_security_log_cleared",
        "t1685_005_system_log_cleared",
        "t1685_005_wevtutil_clear",
    }
    for name, rule in rules.items():
        assert rule["author"] == "Otabek Yakubov", name
        assert rule["status"] == "experimental", name
        assert rule["license"] == "MIT", name
        assert "related" not in rule, name
    burst = rules["t1110_001_failed_network_logon_burst"]["correlation"]
    assert burst["rules"] == [rules["t1110_001_failed_network_logon"]["name"]]
    assert (burst["group-by"], burst["timespan"]) == (["IpAddress"], "5m")
    assert burst["condition"] == {"gte": 10}
