"""Every rule, procedure and write-up belongs to one mapping entry, and the procedures use exactly
the tests that the mapping names (PLAN.md D7, D8, D17, D20)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from soclab.mapping import MAPPING_PATH, LabMapping, Outcome, Technique, parse_mapping
from soclab.references import WRITEUP_TEMPLATE, check_references
from soclab.runs import parse_run
from tests.helpers import PROJECT_ROOT

COMMIT = "145712bc6e89d567245eb3219459e09f7cd8db16"
# Technique -> (test number, GUID, has a cleanup command), from inbox/atomics/showdetails.txt.
TESTS = {
    "T1059.001": (17, "a538de64-1c74-46ed-aa60-b995ed302598", False),
    "T1136.001": (4, "6657864e-0323-4206-9344-ac9cd7265a4f", True),
    "T1547.001": (1, "e55be3fd-3521-4610-9d1a-e210e42dcf05", True),
    "T1053.005": (2, "42f53695-ad4a-4546-abb6-7d837f644a71", True),
    "T1003.001": (2, "2536dee2-12fb-459a-8c37-971844fa73be", True),
    "T1685.005": (1, "e6abb60e-26b8-41da-8aae-0c35174b0967", False),
}
WAZUH = """<group name="a,">
  <rule id="{id}" level="3">
    <if_sid>61603</if_sid>
    <description>Sample</description>
    <mitre><id>{technique}</id></mitre>
  </rule>
</group>
"""


def repository_mapping() -> LabMapping:
    mapping, findings = parse_mapping((PROJECT_ROOT / MAPPING_PATH).read_text(encoding="utf-8"))
    assert findings == []
    assert mapping is not None
    return mapping


def procedure(entry: Technique) -> str:
    return (PROJECT_ROOT / entry.procedure.runbook).read_text(encoding="utf-8")


@pytest.mark.reads_repository
def test_the_mapping_has_the_seven_techniques_and_the_outcomes_of_their_runs() -> None:
    mapping = repository_mapping()
    assert check_references(PROJECT_ROOT) == []
    assert mapping.atomics_commit == COMMIT
    assert {entry.technique for entry in mapping.techniques} == {"T1110.001", *TESTS}
    for entry in mapping.techniques:
        for run in entry.runs.values():
            if run.evidence is None:
                assert run.outcome is Outcome.NOT_RUN
                continue
            # The outcome and the run ID are those that the owner wrote down for that run.
            record = parse_run(
                (PROJECT_ROOT / run.evidence / "run.yaml").read_text(encoding="utf-8")
            )
            assert (run.outcome, run.run_id) == (record.outcome_observed, record.run_id)


@pytest.mark.reads_repository
def test_each_atomic_procedure_has_the_complete_commands() -> None:
    for entry in repository_mapping().techniques:
        if entry.procedure.atomic is None:
            assert entry.technique == "T1110.001"
            continue
        number, guid, cleanup = TESTS[entry.technique]
        assert (entry.procedure.atomic.test_number, entry.procedure.atomic.guid) == (number, guid)
        text = procedure(entry)
        calls = re.findall(r"^Invoke-AtomicTest .*$", text, re.MULTILINE)
        runs = [call for call in calls if not call.endswith("-Cleanup")]
        assert len(runs) == (2 if entry.technique == "T1685.005" else 1)
        assert len(calls) - len(runs) == cleanup
        base = f"Invoke-AtomicTest {entry.technique} -TestGuids {guid} "
        base += "-PathToAtomicsFolder C:\\AtomicRedTeam\\atomics"
        assert all(call.startswith(base) for call in calls)
        assert all("-ExecutionLogPath $log" in call for call in runs)
        # Lab mode first, then the execution policy, then the module, then the test.
        order = [
            text.index("defender-lab-mode.ps1"),
            text.index("Set-ExecutionPolicy -Scope Process"),
            text.index("Import-Module invoke-atomicredteam"),
            text.index(runs[0]),
        ]
        assert order == sorted(order)
        # Nothing to fill in inside a block except the times of run.yaml.
        for block in re.findall(r"```\w+\n(.*?)```", text, re.DOTALL):
            assert "<" not in block, entry.key


@pytest.mark.reads_repository
def test_the_log_clearing_procedure_clears_security_then_system() -> None:
    text = (PROJECT_ROOT / "docs/lab/procedures/t1685-005-clear-event-logs.md").read_text("utf-8")
    assert re.findall(r'-InputArgs @\{ log_name = "(\w+)" \}', text) == ["Security", "System"]


@pytest.mark.reads_repository
def test_each_procedure_names_its_rules_and_run_values() -> None:
    for entry in repository_mapping().techniques:
        text = procedure(entry)
        assert f"`{entry.key}`" in text
        for path in entry.sigma:
            assert f"`{Path(path).stem}`" in text
        for number in entry.wazuh:
            assert str(number) in text
        block = re.search(r"```yaml\n(.*?)```", text, re.DOTALL)
        assert block is not None
        values = yaml.safe_load(block[1])
        assert values["technique_key"] == entry.key
        assert values["technique"] == entry.technique
        atomic = entry.procedure.atomic
        assert values["procedure"] == {
            "kind": entry.procedure.kind.value,
            "atomic_guid": None if atomic is None else atomic.guid,
            "runs_on": entry.procedure.runs_on.value,
        }


@pytest.mark.reads_repository
def test_the_template_has_the_headings_and_the_warning() -> None:
    text = (PROJECT_ROOT / WRITEUP_TEMPLATE).read_text(encoding="utf-8")
    assert re.findall(r"^## (.+)$", text, re.MULTILINE) == [
        "Summary",
        "Timeline (UTC)",
        "Detection",
        "Triage",
        "Indicators of compromise",
        "ATT&CK mapping",
        "Containment and response",
        "Detection gaps",
        "Lessons learned",
    ]
    plain = " ".join(text.split())
    warning = 'must never be read as "Wazuh has no built-in detection"'
    assert f"An empty `builtin_alerts` for Wazuh {warning}" in plain
    assert plain.count("T1070.001") == 1
    assert "public default value of the Atomic test" in plain


# -- what the check refuses -----------------------------------------------------------------------
def repository(base: Path, *, wazuh: str = "100120", technique: str = "T1059.001") -> Path:
    runs = "{outcome: not-run, evidence: null, run_id: null, builtin_alerts: []}"
    files = {
        MAPPING_PATH: f"""schema: 1
attack: {{domain: enterprise-attack, version: null}}
atomics: {{commit: null}}
techniques:
  - key: t1059-001-sample
    technique: T1059.001
    name: PowerShell
    tactics: [execution]
    procedure:
      {{kind: manual, runs_on: victim, runbook: docs/lab/procedures/a.md, atomic: null}}
    sigma: [rules/sigma/t1059_001_a.yml]
    wazuh: [{wazuh}]
    runs: {{wazuh: {runs}, splunk: {runs}, elastic: {runs}}}
    writeup: null
""",
        "docs/lab/procedures/a.md": "a\n",
        "docs/incidents/TEMPLATE.md": "a\n",
        "rules/sigma/t1059_001_a.yml": "a: 1\n",
        "wazuh/rules/a.xml": WAZUH.format(id=100120, technique=technique),
    }
    for path, text in files.items():
        (base / path).parent.mkdir(parents=True, exist_ok=True)
        (base / path).write_text(text, encoding="utf-8")
    return base


def messages(root: Path) -> list[tuple[str, str]]:
    return [(finding.path, finding.message) for finding in check_references(root)]


def test_a_complete_repository_passes(tmp_path: Path) -> None:
    assert messages(repository(tmp_path)) == []


@pytest.mark.parametrize(
    "path", ["rules/sigma/t1059_001_b.yml", "docs/lab/procedures/b.md", "docs/incidents/b.md"]
)
def test_a_file_outside_the_mapping_is_found(tmp_path: Path, path: str) -> None:
    root = repository(tmp_path)
    (root / path).write_text("a: 1\n", encoding="utf-8")
    assert messages(root) == [(path, "no mapping entry refers to this file")]


def test_wazuh_rules_are_compared_both_ways(tmp_path: Path) -> None:
    assert messages(repository(tmp_path, wazuh="100121")) == [
        ("wazuh/rules", "rule 100120 is in no mapping entry"),
        (MAPPING_PATH, "t1059-001-sample: Wazuh rule 100121 does not exist"),
    ]


def test_a_wazuh_rule_of_another_technique_is_found(tmp_path: Path) -> None:
    assert messages(repository(tmp_path, technique="T1059.003")) == [
        ("wazuh/rules", "rule 100120: <mitre> must name exactly T1059.001")
    ]


def test_a_broken_or_missing_mapping_is_left_to_its_own_check(tmp_path: Path) -> None:
    assert messages(tmp_path) == []
    root = repository(tmp_path)
    (root / MAPPING_PATH).write_text("a: [\n", encoding="utf-8")
    assert messages(root) == []
