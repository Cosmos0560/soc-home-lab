"""The project's Wazuh rules (CLAUDE.md 6.3): structure, parents, and their conditions on the same
synthetic events as the conversions. The order of the stock rules is not modelled here: which rule
wins on the manager is shown only by a lab run."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from soclab.sigma_rules import rule_files
from soclab.wazuh import WazuhRule, check_wazuh_rules, event_id, read_rules
from tests.helpers import PROJECT_ROOT
from tests.samples import SAMPLES, wazuh_event

FILE = PROJECT_ROOT / "wazuh" / "rules" / "soc_lab_rules.xml"
BURST = "t1110_001_failed_network_logon_burst"
# Rules that only hold the general parents, which alert on nothing themselves.
GENERAL = {60017, 61603, 61612, 61615}
# The stock parents of the System 104 rule check the channel and the provider, the rule itself does
# not: samples that differ only there say nothing about it.
WAZUH_SAMPLES = [
    (sigma, sample, expected)
    for sigma, sample, expected in SAMPLES
    if expected or sigma != "t1685_005_system_log_cleared"
]


def comments() -> dict[int, tuple[str, str]]:
    """Rule ID -> (Sigma rule named in its comment, the whole comment)."""
    found = {}
    pattern = r'<!-- (Sigma: (\w+)\.(?:(?!-->).)*)-->\s*<rule id="(\d+)"'
    for text, sigma, number in re.findall(pattern, FILE.read_text(encoding="utf-8"), re.DOTALL):
        found[int(number)] = (sigma, text)
    return found


def matches(rule: WazuhRule, event: dict[str, str]) -> bool:
    """The `field` conditions of a rule: all must hold. Patterns without a type are plain here."""
    for field in rule.fields:
        value = event.get(field.name)
        if value is None or (re.search(field.pattern, value) is None) is not field.negate:
            return False
    return True


@pytest.fixture(scope="module")
def rules() -> dict[int, WazuhRule]:
    found, findings = read_rules(PROJECT_ROOT)
    assert findings == []
    return found


@pytest.mark.reads_repository
def test_the_repository_rules_pass() -> None:
    assert check_wazuh_rules(PROJECT_ROOT) == []


@pytest.mark.reads_repository
def test_every_sigma_rule_has_one_wazuh_rule(rules: dict[int, WazuhRule]) -> None:
    named = {number: sigma for number, (sigma, _) in comments().items()}
    assert set(named) == set(rules)
    assert sorted(named.values()) == [file.stem for file in rule_files(PROJECT_ROOT)]
    for number, sigma in named.items():
        technique = ".".join(sigma.upper().split("_")[:2])
        assert rules[number].techniques == (technique,)


@pytest.mark.reads_repository
@pytest.mark.parametrize(("sigma", "sample", "expected"), WAZUH_SAMPLES)
def test_rule_conditions_on_synthetic_events(
    rules: dict[int, WazuhRule], sigma: str, sample: Any, expected: bool
) -> None:
    number = next(number for number, (name, _) in comments().items() if name == sigma)
    channel, event, provider, data = sample
    rule = rules[number]
    same_event = event_id(rule, rules) == str(event)
    assert (same_event and matches(rule, wazuh_event(channel, event, provider, **data))) is expected


@pytest.mark.reads_repository
def test_each_comment_names_the_stock_rules_it_takes_over(rules: dict[int, WazuhRule]) -> None:
    head = FILE.read_text(encoding="utf-8").partition("-->")[0]
    for number, (_, text) in comments().items():
        assert "Takes over" in text, number
        for parent in set(rules[number].parents) - GENERAL:
            assert str(parent) in text or str(parent) in head, (number, parent)


@pytest.mark.reads_repository
def test_no_field_is_named_twice_and_text_patterns_are_pcre2(rules: dict[int, WazuhRule]) -> None:
    for rule in rules.values():
        names = [field.name for field in rule.fields]
        assert len(names) == len(set(names)), rule.id
        for field in rule.fields:
            assert field.pcre2 or re.fullmatch(r"\^\d+\$", field.pattern), rule.id
            # A single path separator is two backslashes in the event, four in the pattern.
            for run in re.findall(r"\\+(?=[A-Z(])", field.pattern):
                assert len(run) == 4, (rule.id, field.name)


@pytest.mark.reads_repository
def test_the_burst_counts_the_network_logon_rule(rules: dict[int, WazuhRule]) -> None:
    number = next(number for number, (name, _) in comments().items() if name == BURST)
    burst = rules[number]
    assert burst.counted == 100110
    assert burst.same_fields == ("win.eventdata.ipAddress",)
    assert event_id(burst, rules) == "4625"
    text = FILE.read_text(encoding="utf-8")
    assert f'<rule id="{number}" level="12" frequency="10" timeframe="300">' in text


# -- a broken file is refused ---------------------------------------------------------------------
GOOD = """<group name="a,">
  <rule id="100100" level="3">
    <if_sid>61603, 92032</if_sid>
    <field name="win.eventdata.image" type="pcre2">x</field>
    <description>Sample</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>
"""


def problems(base: Path, text: str) -> list[str]:
    folder = base / "wazuh" / "rules"
    folder.mkdir(parents=True)
    (folder / "sample.xml").write_text(text, encoding="utf-8")
    return [finding.message for finding in check_wazuh_rules(base)]


def test_a_good_file_passes(tmp_path: Path) -> None:
    assert problems(tmp_path, GOOD + GOOD.replace("100100", "100101")) == []


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("</group>", "", "not well-formed XML"),
        ("<group", "<!DOCTYPE a>\n<group", "not well-formed XML"),
        ("<group", '<!ENTITY a "b">\n<group', "not well-formed XML"),
        ('"100100"', '"100200"', "a rule needs an ID in 100100-100199"),
        ('"100100"', '"x"', "a rule needs an ID in 100100-100199"),
        ('level="3"', 'level="17"', "rule 100100: the level must be 0-16"),
        ('level="3"', "", "rule 100100: the level must be 0-16"),
        ("Sample", " ", "rule 100100: no description"),
        ("Sample", "by $(win.eventdata.user)", "rule 100100: the description must not contain"),
        ("<mitre><id>T1059.001</id></mitre>", "", "rule 100100: needs a <mitre><id>"),
        ("T1059.001", "TA0002", "rule 100100: needs a <mitre><id>"),
        ("<if_sid>61603, 92032</if_sid>", "", "rule 100100: needs if_sid or if_matched_sid"),
        ("61603, ", "", "rule 100100: no event ID"),
        ('<group name="a,">', '<group name="a,"><b>', "not well-formed XML"),
    ],
)
def test_a_broken_file_is_refused(tmp_path: Path, old: str, new: str, message: str) -> None:
    assert GOOD.count(old) == 1
    found = problems(tmp_path, GOOD.replace(old, new))
    assert len(found) == 1
    assert found[0].startswith(message)


def test_a_duplicate_id_is_refused(tmp_path: Path) -> None:
    assert problems(tmp_path, GOOD + GOOD) == ["rule 100100 is defined twice"]


def test_a_rule_outside_a_group_is_refused(tmp_path: Path) -> None:
    text = GOOD.replace('<group name="a,">', "").replace("</group>", "")
    assert problems(tmp_path, text) == ["every rule must stand directly in a <group>"]


def test_a_burst_of_an_unknown_rule_has_no_event(tmp_path: Path) -> None:
    text = GOOD.replace("<if_sid>61603, 92032</if_sid>", "<if_matched_sid>100150</if_matched_sid>")
    assert problems(tmp_path, text)[0].startswith("rule 100100: no event ID")
