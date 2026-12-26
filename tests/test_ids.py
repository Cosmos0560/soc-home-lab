"""Identifier forms (CLAUDE.md section 6.4)."""

from __future__ import annotations

import pytest

from soclab import ids
from soclab.ids import Siem


@pytest.mark.parametrize("value", ["T1059", "T1059.001", "T0001.999"])
def test_technique_ids_that_are_well_formed(value: str) -> None:
    assert ids.is_technique_id(value)


@pytest.mark.parametrize(
    "value", ["t1059", "T159", "T1059.1", "T1059.0001", "T1059-001", " T1059", "TA0001", ""]
)
def test_technique_ids_that_are_not(value: str) -> None:
    assert not ids.is_technique_id(value)


def test_atomic_guids_are_lower_case_uuids() -> None:
    good = "0123abcd-0123-4567-89ab-0123456789ab"
    assert ids.is_atomic_guid(good)
    assert not ids.is_atomic_guid(good.upper())
    assert not ids.is_atomic_guid(good[:-1])
    assert not ids.is_atomic_guid(good.replace("-", ""))


def test_git_commits_are_forty_lower_case_hex_characters() -> None:
    assert ids.is_git_commit("0123456789abcdef0123456789abcdef01234567")
    assert not ids.is_git_commit("0123456789ABCDEF0123456789abcdef01234567")
    assert not ids.is_git_commit("0123456")


@pytest.mark.parametrize(
    ("value", "expected"),
    [(100099, False), (100100, True), (100150, True), (100199, True), (100200, False)],
)
def test_wazuh_custom_id_range(value: int, expected: bool) -> None:
    assert ids.is_wazuh_custom_id(value) is expected


@pytest.mark.parametrize(
    ("key", "technique", "expected"),
    [
        ("t1110-001-smb-password-guessing", "T1110.001", True),
        ("t1059-001-powershell", "T1059.001", True),
        ("t1046-network-scan", "T1046", True),
        ("t1110-001-smb", "T1059.001", False),
        ("t1110-001", "T1110.001", False),  # needs a descriptive part
        ("T1110-001-smb", "T1110.001", False),
        ("t1110-001-SMB", "T1110.001", False),
        ("t1110-001--smb", "T1110.001", False),
    ],
)
def test_technique_keys_start_with_their_technique(
    key: str, technique: str, expected: bool
) -> None:
    assert ids.key_matches_technique(key, technique) is expected


def test_run_ids_name_their_technique_and_siem() -> None:
    run_id = "R-T1110.001-splunk-20261201T1430Z"
    assert ids.run_id_matches(run_id, "T1110.001", Siem.SPLUNK)
    assert not ids.run_id_matches(run_id, "T1110.001", Siem.ELASTIC)
    assert not ids.run_id_matches(run_id, "T1059.001", Siem.SPLUNK)
    assert not ids.run_id_matches("R-T1110.001-splunk-20261201T1430", "T1110.001", Siem.SPLUNK)


def test_tactics_are_the_enterprise_short_names() -> None:
    assert "credential-access" in ids.ENTERPRISE_TACTICS
    assert "Credential Access" not in ids.ENTERPRISE_TACTICS
    assert len(ids.ENTERPRISE_TACTICS) == 15


def test_the_tactic_list_follows_the_newer_attack_version() -> None:
    """PLAN.md D25, P3-2: two names replace `defense-evasion`."""
    assert {"stealth", "defense-impairment"} <= ids.ENTERPRISE_TACTICS
    assert "defense-evasion" not in ids.ENTERPRISE_TACTICS
