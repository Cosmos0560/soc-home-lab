"""Conversions (PLAN.md D4-D6, D9; CLAUDE.md 6.2): drift, versions, the fixes of the lab pipelines,
and every converted query run against synthetic events by the small evaluators in queryeval.py.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from sigma.exceptions import SigmaError

from soclab import cli, convert
from soclab.sigma_rules import rule_files
from tests.helpers import PROJECT_ROOT
from tests.queryeval import lucene, spl
from tests.samples import SAMPLES, elastic_event, splunk_event


def query(siem: str, rule: str) -> str:
    suffix = {"splunk": "spl", "elastic": "lucene"}[siem]
    path = PROJECT_ROOT / "conversions" / siem / f"{rule}.{suffix}"
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def built() -> dict[str, str]:
    return convert.build(PROJECT_ROOT)


@pytest.fixture(scope="module")
def exported(built: dict[str, str]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in built[convert.ELASTIC_RULES].splitlines()]


# -- the queries say what the rules mean ----------------------------------------------------------
@pytest.mark.reads_repository
@pytest.mark.parametrize(("rule", "sample", "expected"), SAMPLES)
def test_splunk_queries_on_synthetic_events(rule: str, sample: Any, expected: bool) -> None:
    channel, event_id, provider, data = sample
    match = spl(query("splunk", rule))
    assert match(splunk_event(channel, event_id, provider, **data)) is expected


@pytest.mark.reads_repository
@pytest.mark.parametrize(("rule", "sample", "expected"), SAMPLES)
def test_elastic_queries_on_synthetic_events(rule: str, sample: Any, expected: bool) -> None:
    channel, event_id, provider, data = sample
    match = lucene(query("elastic", rule))
    assert match(elastic_event(channel, event_id, provider, **data)) is expected


@pytest.mark.reads_repository
def test_every_rule_has_a_matching_and_a_refused_sample(built: dict[str, str]) -> None:
    queries = {Path(path).stem for path in built if path.endswith((".spl", ".lucene"))}
    base = queries - {"t1110_001_failed_network_logon_burst"}
    for expected in (True, False):
        assert {rule for rule, _, result in SAMPLES if result is expected} == base


@pytest.mark.reads_repository
def test_the_burst_counts_the_base_rule_by_address() -> None:
    base = query("splunk", "t1110_001_failed_network_logon").strip()
    burst = query("splunk", "t1110_001_failed_network_logon_burst")
    assert burst.startswith(base + "\n")
    assert burst.split("\n\n", 1)[1].split("\n") == [
        "| bin _time span=5m",
        "| stats count as event_count by _time IpAddress",
        "",
        "| search event_count >= 10",
        "",
    ]


# -- Lucene regular expressions -------------------------------------------------------------------
def regexes(text: str) -> list[tuple[str, str]]:
    return re.findall(r"([\w.]+):/((?:\\.|[^/\\])*)/", text)


def lucene_queries() -> dict[str, str]:
    folder = PROJECT_ROOT / "conversions" / "elastic"
    return {file.stem: file.read_text(encoding="utf-8") for file in folder.glob("*.lucene")}


@pytest.mark.reads_repository
def test_lucene_regexes_stay_far_below_the_length_limit() -> None:
    """`index.max_regex_length` is 1000 by default; a longer pattern makes the query fail."""
    lengths = [len(regex) for text in lucene_queries().values() for _, regex in regexes(text)]
    assert lengths
    assert max(lengths) <= 400


@pytest.mark.reads_repository
def test_lucene_regexes_have_no_unescaped_operator() -> None:
    """`# @ & < > ~ "` are operators in Lucene's syntax but not in Python's, so the evaluator would
    not notice them."""
    for rule, text in lucene_queries().items():
        for _, regex in regexes(text):
            assert not re.search(r'[#@&<>~"]', re.sub(r"\\.", "", regex)), rule


def _literals(rule: dict[str, Any]) -> set[tuple[str, str, str]]:
    """(start, lower-case text, end) that a rule's case-insensitive values must become."""
    affixes = {"contains": (".*", ".*"), "startswith": ("", ".*"), "endswith": (".*", "")}
    found = set()
    for name, selection in rule["detection"].items():
        if name == "condition":
            continue
        for item in selection if isinstance(selection, list) else [selection]:
            for key, values in item.items():
                field, *modifiers = key.split("|")
                if field in {"EventID", "LogonType"}:
                    continue
                start, end = affixes[modifiers[0]] if modifiers else ("", "")
                for value in values if isinstance(values, list) else [values]:
                    found.add((start, value.lower(), end))
    return found


@pytest.mark.reads_repository
def test_lucene_regexes_keep_the_open_ends_of_the_rule() -> None:
    """A Lucene regular expression matches the whole value: `contains`, `startswith` and `endswith`
    need their `.*`, and an exact value must not have one."""
    for name, text in lucene_queries().items():
        file = PROJECT_ROOT / "rules" / "sigma" / f"{name}.yml"
        found = set()
        for _, regex in regexes(text):
            start = ".*" if regex.startswith(".*") else ""
            end = ".*" if regex.endswith(".*") else ""
            body = regex[len(start) : len(regex) - len(end)]
            plain = re.sub(r"\[(\w)\w\]", r"\1", body)
            found.add((start, re.sub(r"\\(.)", r"\1", plain), end))
        assert found == _literals(yaml.safe_load(file.read_text(encoding="utf-8"))), name


# -- the fixes of the lab pipelines ---------------------------------------------------------------
@pytest.mark.reads_repository
def test_every_query_names_its_log_and_index(built: dict[str, str]) -> None:
    for path, text in built.items():
        if path.endswith(".spl"):
            assert text.startswith('index="soclab" source="XmlWinEventLog:'), path
            assert "EventCode=" in text, path
        if path.endswith(".lucene"):
            assert text.startswith("data_stream.dataset:"), path
            assert "event.code:" in text, path
            assert ".caseless" not in text, path


def sample_root(base: Path, **rules: dict[str, Any]) -> Path:
    """A repository with this project's pipelines and the given rules."""
    shutil.copytree(PROJECT_ROOT / "pipelines", base / "pipelines")
    folder = base / "rules" / "sigma"
    folder.mkdir(parents=True)
    for name, rule in rules.items():
        text = yaml.safe_dump(rule, sort_keys=False)
        (folder / f"{name}.yml").write_text(text, encoding="utf-8", newline="\n")
    return base


def sample_rule(**changes: Any) -> dict[str, Any]:
    return {
        "title": "Sample registry value",
        "id": "0123abcd-0123-4567-89ab-0123456789ab",
        "status": "experimental",
        "tags": ["attack.persistence", "attack.t1547.001"],
        "logsource": {"product": "windows", "category": "registry_set"},
        "detection": {"selection": {"Details|contains": "sample"}, "condition": "selection"},
        "level": "medium",
        **changes,
    }


def test_registry_data_uses_the_ecs_field(tmp_path: Path) -> None:
    """No rule of the project uses Details yet; the mapping is ready for one that does."""
    files = convert.build(sample_root(tmp_path, sample=sample_rule()))
    assert "registry.data.strings:/.*[sS]" in files["conversions/elastic/sample.lucene"]
    assert 'Details="*sample*"' in files["conversions/splunk/sample.spl"]


# -- the files that install all rules -------------------------------------------------------------
@pytest.mark.reads_repository
def test_the_elastic_export_follows_p3_4(
    built: dict[str, str], exported: list[dict[str, Any]]
) -> None:
    """Built in this process, where every socket call fails: the export needs no ATT&CK data."""
    lookback = convert.ELASTIC_LOOKBACK_MINUTES
    interval = convert.ELASTIC_INTERVAL_MINUTES
    assert lookback > interval
    queries = {text.strip() for path, text in built.items() if path.endswith(".lucene")}
    assert {rule["query"] for rule in exported} == queries
    assert len({rule["rule_id"] for rule in exported}) == len(exported) == 12
    for rule in exported:
        assert rule["enabled"] is False
        assert rule["license"] == "MIT"
        assert rule["index"] == ["logs-*"]
        assert (rule["interval"], rule["from"]) == (f"{interval}m", f"now-{lookback}m")
        assert rule["threat"] == []
        assert rule["language"] == "lucene"
        assert rule["tags"][0] == "soc-home-lab"
        assert any(re.fullmatch(r"attack\.t\d{4}\.\d{3}", tag) for tag in rule["tags"])


@pytest.mark.reads_repository
def test_the_splunk_app_has_one_saved_search_per_rule(built: dict[str, str]) -> None:
    text = built[convert.SAVED_SEARCHES]
    titles = re.findall(r"^\[(.+)\]$", text, re.MULTILINE)
    rules = [
        yaml.safe_load(file.read_text(encoding="utf-8"))["title"]
        for file in rule_files(PROJECT_ROOT)
    ]
    assert titles == ["default", *rules]
    for path, query_text in built.items():
        if path.endswith(".spl"):
            assert "\nsearch = " + query_text.splitlines()[0] in text, path
    assert "enableSched" not in text  # Splunk Free runs no scheduled alerts (PLAN.md A14)


# -- drift, versions and unsupported rules --------------------------------------------------------
@pytest.mark.reads_repository
def test_the_committed_conversions_are_fresh() -> None:
    assert convert.check_conversions(PROJECT_ROOT) == []


@pytest.mark.reads_repository
def test_only_the_correlation_is_unsupported(built: dict[str, str]) -> None:
    manifest = yaml.safe_load(built[convert.MANIFEST])
    unsupported = {
        (rule, siem, status)
        for rule, targets in manifest["rules"].items()
        for siem, status in targets.items()
        if status != "converted"
    }
    burst = "t1110_001_failed_network_logon_burst"
    reason = "unsupported: Backend does not support correlation rules."
    assert unsupported == {(burst, "elastic", reason)}
    assert f"conversions/elastic/{burst}.lucene" not in built


def messages(root: Path) -> list[tuple[str, str]]:
    return [(finding.path, finding.message) for finding in convert.check_conversions(root)]


def test_drift_is_found(tmp_path: Path) -> None:
    root = sample_root(tmp_path, sample=sample_rule())
    missing = ("conversions/splunk/sample.spl", "missing: run `python -m soclab convert`")
    assert missing in messages(root)
    convert.convert(root)
    assert messages(root) == []
    changed = root / "conversions" / "splunk" / "sample.spl"
    changed.write_text(changed.read_text(encoding="utf-8") + " ", encoding="utf-8")
    (root / "conversions" / "old.txt").write_text("x", encoding="utf-8")
    assert messages(root) == [
        ("conversions/splunk/sample.spl", "differs from a fresh conversion"),
        ("conversions/old.txt", "no rule produces this file"),
    ]
    _, removed = convert.convert(root)
    assert removed == ["conversions/old.txt"]
    assert messages(root) == []


@pytest.mark.parametrize("text", [None, "- a\n", "a: [\n"])
def test_a_missing_or_broken_manifest_is_found(tmp_path: Path, text: str | None) -> None:
    root = sample_root(tmp_path, sample=sample_rule())
    convert.convert(root)
    manifest = root / convert.MANIFEST
    if text is None:
        manifest.unlink()
    else:
        manifest.write_text(text, encoding="utf-8")
    assert messages(root)[0][1].startswith("the manifest names other package versions")


def test_another_package_version_is_named(tmp_path: Path) -> None:
    root = sample_root(tmp_path, sample=sample_rule())
    convert.convert(root)
    manifest = root / convert.MANIFEST
    data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    data["versions"]["pySigma"] = "0.0.1"
    manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    message = "the manifest names other package versions than the installed ones"
    assert messages(root)[0] == (convert.MANIFEST, message)


def test_a_removed_rule_leaves_a_finding(tmp_path: Path) -> None:
    root = sample_root(tmp_path, sample=sample_rule())
    convert.convert(root)
    (root / "rules" / "sigma" / "sample.yml").unlink()
    assert ("conversions/splunk/sample.spl", "no rule produces this file") in messages(root)


@pytest.mark.parametrize("rule", ["- a\n", "a: [\n", "title: x\n"])
def test_a_broken_rule_is_one_finding(tmp_path: Path, rule: str) -> None:
    root = sample_root(tmp_path)
    (root / "rules" / "sigma" / "bad.yml").write_text(rule, encoding="utf-8")
    assert len(messages(root)) == 1
    assert messages(root)[0][1].startswith("cannot convert the rules")


def test_a_rule_with_two_conditions_is_refused(tmp_path: Path) -> None:
    rule = sample_rule()
    rule["detection"]["condition"] = ["selection", "not selection"]
    with pytest.raises((convert.ConversionError, SigmaError)):
        convert.build(sample_root(tmp_path, sample=rule))


# -- the command ----------------------------------------------------------------------------------
def test_the_command_writes_and_reports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = sample_root(tmp_path, sample=sample_rule())
    (root / "conversions").mkdir()
    (root / "conversions" / "old.txt").write_text("x", encoding="utf-8")
    assert cli.main(["convert", "--root", str(root)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert out == "removed conversions/old.txt\nwrote 6 files under conversions/\n"
    (root / "rules" / "sigma" / "sample.yml").write_text("- a\n", encoding="utf-8")
    assert cli.main(["convert", "--root", str(root)]) == cli.EXIT_FINDINGS
    assert capsys.readouterr().err.startswith("soclab convert: ConversionError: sample.yml")
