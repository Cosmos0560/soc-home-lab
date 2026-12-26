"""`sanitize/policy.yaml` (PLAN.md D18, A8): the committed policy loads and keeps exactly the
addresses A8 names; every schema rule refuses a broken copy."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import pytest
import yaml

from soclab.ids import Siem
from soclab.policy import (
    POLICY_PATH,
    FieldSet,
    PolicyError,
    check_policy,
    load_policy,
    parse_policy,
)
from tests.helpers import PROJECT_ROOT

TEXT = (PROJECT_ROOT / POLICY_PATH).read_text(encoding="utf-8")


def data() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(TEXT)
    return loaded


def problems(value: object) -> tuple[str, ...]:
    with pytest.raises(PolicyError) as caught:
        parse_policy(yaml.safe_dump(value))
    return caught.value.problems


@pytest.mark.reads_repository
def test_the_committed_policy_loads() -> None:
    assert check_policy(PROJECT_ROOT) == []


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("address", "kept"),
    [
        ("10.10.56.10", True),
        ("10.10.56.255", True),
        ("127.0.0.1", True),
        ("127.255.0.9", True),
        ("0.0.0.0", True),
        ("::1", True),
        ("::", True),
        ("::ffff:10.10.56.50", True),
        ("fe80::1", False),
        ("fe80::1c2d:3e4f:5a6b:7c8d", False),
        ("febf::1", False),
        ("10.10.57.1", False),
        ("192.168.1.1", False),
        ("8.8.8.8", False),
        ("::ffff:192.168.1.1", False),
        ("2001:db8::1", False),
    ],
)
def test_a8_address_policy(address: str, kept: bool) -> None:
    policy = load_policy(PROJECT_ROOT)
    assert policy.keeps_address(ipaddress.ip_address(address)) is kept


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("name", "allowed"),
    [
        ("WIN10-VICTIM", True),
        ("kali", True),
        ("Kali", True),
        ("wazuh-server", True),
        ("Wazuh-Server", True),
        ("wazuh-user", True),
        ("WAZUH-USER", True),
        ("splunk-server", True),
        ("Elastic-SIEM", True),
        ("labuser", True),
        ("hasker", True),
        ("Hasker", True),
        ("LabAdmin", True),
        ("T1136.001_CMD", True),
        ("t1136.001_cmd", True),
        ("SYSTEM", True),
        ("NT AUTHORITY", True),
        ("-", True),
        ("DWM-3", True),
        ("UMFD-0", True),
        ("REDACTED_HOST_1", True),
        ("DWM-x", False),
        ("labtemp", False),
        ("T1136.001_CMD2", False),
        ("T1136.001", False),
        ("hasker2", False),
        ("wazuh", False),
        ("wazuh-server2", False),
        ("wazuh-users", False),
        ("kali2", False),
        ("kali-user", False),
        ("splunk", False),
        ("elastic", False),
        ("splunk-server2", False),
        ("DESKTOP-ABC123", False),
        ("Administrator", False),
    ],
)
def test_the_lab_allowlist(name: str, allowed: bool) -> None:
    assert load_policy(PROJECT_ROOT).allows_name(name) is allowed


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("kind", "path"),
    [
        ("process_guid", "process_guid"),
        ("process_guid", "parent_process_guid"),
        ("process_guid", "data.win.eventdata.parentProcessGuid"),
        ("host", "dest"),
        ("host", "dvc"),
        ("host", "dvc_nt_host"),
        ("host", "src"),
        ("host", "src_nt_host"),
        ("host", "dest_nt_domain"),
        ("host", "src_nt_domain"),
        ("host", "Source_Workstation"),
        ("host", "Caller_Domain"),
        ("host", "Target_Domain"),
        ("host", "manager.name"),
        ("host", "source.domain"),
        ("user", "user"),
        ("user", "src_user"),
        ("user", "Caller_User_Name"),
        ("user", "Target_User_Name"),
        ("user", "ParentUser"),
        ("user", "data.win.eventdata.parentUser"),
    ],
)
def test_field_check_names_are_in_the_policy(kind: str, path: str) -> None:
    assert load_policy(PROJECT_ROOT).fields[kind].matches(tuple(path.split(".")))


@pytest.mark.reads_repository
@pytest.mark.parametrize("name", ["user_group", "user_id", "SecurityID", "subject", "Name"])
def test_fields_that_hold_no_account_name_stay_out(name: str) -> None:
    """Registering a group such as `Users` as a private name would rewrite every profile path."""
    fields = load_policy(PROJECT_ROOT).fields
    assert not fields["user"].matches((name,))
    assert not fields["host"].matches((name,))


def test_field_sets_match_last_keys_and_dotted_suffixes() -> None:
    fields = FieldSet.of(("Computer", "host.name"))
    assert fields.matches(("win", "system", "computer"))
    assert fields.matches(("host", "name"))
    assert fields.matches(("observer", "host", "name"))
    assert fields.matches(("host.name",))
    assert not fields.matches(("hostname",))
    assert not fields.matches(("ghost", "name"))


@pytest.mark.reads_repository
def test_drop_fields_combine_common_and_siem_lists() -> None:
    policy = load_policy(PROJECT_ROOT)
    assert policy.drop_fields(Siem.ELASTIC).matches(("host", "mac"))
    assert not policy.drop_fields(Siem.WAZUH).matches(("host", "mac"))
    assert policy.drop_fields(Siem.SPLUNK).matches(("_bkt",))


def test_the_hash_identifies_the_policy_text() -> None:
    assert parse_policy(TEXT).sha256 != parse_policy(TEXT + "\n# changed\n").sha256


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda d: d.update(schema=2), "`schema` must be 1"),
        (
            lambda d: d.pop("drop"),
            "`policy` must have exactly: schema, addresses, allow, fields, drop",
        ),
        (
            lambda d: d["addresses"].update(keep=["10.10.56.0/24", "not-a-net"]),
            "`addresses.keep` has an entry that is not a network",
        ),
        (lambda d: d["addresses"].update(extra=1), "`addresses` must have exactly: keep"),
        (
            lambda d: d["allow"].update(hosts="kali"),
            "`allow.hosts` must be a list of non-empty strings",
        ),
        (
            lambda d: d["allow"].update(users=["labuser", ""]),
            "`allow.users` must be a list of non-empty strings",
        ),
        (
            lambda d: d["allow"].update(principal_patterns=["DWM-("]),
            "`allow.principal_patterns` has an invalid regular expression",
        ),
        (
            lambda d: d["fields"].pop("host"),
            "`fields` must have exactly: host, user, machine_guid, process_guid",
        ),
        (
            lambda d: d["fields"].update(user=None),
            "`fields.user` must be a list of non-empty strings",
        ),
        (
            lambda d: d["drop"].update(splunk=[3]),
            "`drop.splunk` must be a list of non-empty strings",
        ),
        (
            lambda d: d["drop"].pop("common"),
            "`drop` must have exactly: common, wazuh, splunk, elastic",
        ),
    ],
)
def test_broken_policies_are_refused(change: Any, expected: str) -> None:
    value = data()
    change(value)
    assert expected in problems(value)


@pytest.mark.parametrize(
    ("text", "expected"), [("a: [", "not valid YAML"), ("- a\n", "`policy` must")]
)
def test_unusable_policy_text_is_refused(text: str, expected: str) -> None:
    with pytest.raises(PolicyError) as caught:
        parse_policy(text)
    assert caught.value.problems[0].startswith(expected)


def test_a_missing_policy_is_a_finding(tmp_path: Path) -> None:
    assert [finding.render() for finding in check_policy(tmp_path)] == [
        "sanitize/policy.yaml: [policy] sanitize/policy.yaml is missing"
    ]


def test_a_broken_policy_is_a_finding(tmp_path: Path) -> None:
    (tmp_path / "sanitize").mkdir()
    (tmp_path / POLICY_PATH).write_text("schema: 1\n", encoding="utf-8")
    findings = check_policy(tmp_path)
    assert [finding.check for finding in findings] == ["policy"]
