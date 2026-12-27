"""The sanitizer's minimal slice (PLAN.md D18, A8): synthetic exports generated at runtime plant
SIDs, MACs, machine GUIDs, Sysmon process GUID machine parts, profile paths, non-lab, loopback and
link-local addresses, private host and user names and denylist terms. The output must not contain
any planted value, kept values must survive, output must be deterministic and idempotent, and no
error message may repeat a planted value."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from soclab import cli
from soclab.denylist import load_denylist
from soclab.ids import Siem
from soclab.png import MAX_PNG_BYTES
from soclab.policy import load_policy
from soclab.sanitize import (
    MANIFEST_PATH,
    MAX_EVENTS,
    Redactor,
    SanitizeError,
    read_events,
    sanitize,
)
from tests.helpers import PROJECT_ROOT, joined
from tests.test_png import CLEAN, chunk

RUN_EXAMPLE = (PROJECT_ROOT / "lab" / "run.yaml.example").read_text(encoding="utf-8")

# -- planted values (fragments keep the hygiene check from flagging this test file) ---------------
DOMAIN_SID_PART = "1111111111-2222222222-3333333333"
SID = f"S-1-5-21-{DOMAIN_SID_PART}-1001"
MAC_COLON = "00:0c:29:ab:cd:ef"
MAC_DASH = "00-50-56-C0-00-08"
MACHINE_GUID = "4c4c4544-0042-4410-8035-b2c04f4a4d31"
MACHINE_PART = "a1b2c3d4"
PROCESS_GUID = "{" + MACHINE_PART + "-6f2e-6740-0b00-000000002400}"
PARENT_GUID = "{" + MACHINE_PART + "-6f2e-6740-0a00-000000002300}"
PROFILE_USER = "alicezed"
PROFILE = joined("C:", "\\", "Users", "\\", PROFILE_USER, "\\", "AppData\\Local\\Temp")
PROFILE_JSON = joined("C:", "\\\\", "Users", "\\\\", PROFILE_USER, "\\\\", "Desktop")
PROFILE_SLASH = joined("C:/", "Users/", PROFILE_USER, "/Downloads")
HOME_IP = "192.168.178.23"
PUBLIC_IP = "8.8.4.4"
GLOBAL_V6 = "2001:db8:85a3::8a2e:370:7334"
LINK_LOCAL = "fe80::1c2d:3e4f:5a6b:7c8d"
MAPPED_HOME = "::ffff:" + HOME_IP
PRIVATE_HOST = "DESKTOP-Q7XK2LM"
PRIVATE_USER = "jdoezed"
DENIED = "otterbrook"
ADDRESS = joined("jdoe", "@", "example", ".org")
PLANTED = (
    DOMAIN_SID_PART,
    MAC_COLON,
    MAC_DASH,
    MACHINE_GUID,
    MACHINE_PART,
    PROFILE_USER,
    HOME_IP,
    PUBLIC_IP,
    GLOBAL_V6,
    LINK_LOCAL,
    "1c2d:3e4f",
    PRIVATE_HOST,
    PRIVATE_USER,
    DENIED,
    ADDRESS,
)
KEPT = ("10.10.56.50", "127.0.0.1", "::1", "0.0.0.0", "S-1-5-18", "labadmin", "WIN10-VICTIM")


def events() -> list[dict[str, Any]]:
    raw_xml = (
        f"<Event><System><Computer>{PRIVATE_HOST}</Computer></System><EventData>"
        f"<Data Name='ProcessGuid'>{PROCESS_GUID}</Data>"
        f"<Data Name='User'>WIN10-VICTIM\\{PRIVATE_USER}</Data>"
        f"<Data Name='SourceIp'>{HOME_IP}</Data></EventData></Event>"
    )
    return [
        {
            "@timestamp": "2026-11-11T12:01:02.345Z",
            "host": {"name": PRIVATE_HOST, "mac": [MAC_COLON], "id": MACHINE_GUID},
            "agent": {"id": "c0ffee00-1111-2222-3333-444455556666", "name": "win10-victim"},
            "winlog": {
                "computer_name": PRIVATE_HOST,
                "event_data": {
                    "ProcessGuid": PROCESS_GUID,
                    "ParentProcessGuid": PARENT_GUID,
                    "User": f"WIN10-VICTIM\\{PRIVATE_USER}",
                    "CommandLine": f"cmd.exe /c dir {PROFILE} && ping {HOME_IP}",
                    "TargetUserSid": SID,
                    "SubjectUserSid": "S-1-5-18",
                    "MachineGuid": "{" + MACHINE_GUID + "}",
                },
            },
            "message": f"Note for {DENIED.upper()} from {ADDRESS} on {PRIVATE_HOST}.",
            "related": {"user": ["labadmin", PRIVATE_USER, "NT AUTHORITY\\SYSTEM", "DWM-1"]},
            f"x_{DENIED}_key": "value",
            "event": {"original": raw_xml},
        },
        {
            "@timestamp": "2026-11-11T12:01:03.000Z",
            "source": {
                "ip": LINK_LOCAL + "%12",
                "mapped": MAPPED_HOME,
                "lab": "::ffff:10.10.56.50",
            },
            "destination": {"ip": GLOBAL_V6, "public": PUBLIC_IP, "kali": "10.10.56.50"},
            "network": {
                "mac_dash": MAC_DASH,
                "loop": "127.0.0.1",
                "loop6": "::1",
                "any": "0.0.0.0",
            },
            "text": f"MachineGuid: {MACHINE_GUID}; path {PROFILE_JSON} and {PROFILE_SLASH}.",
            "logon": {"WorkstationName": "WIN10-VICTIM$", "IpAddress": "-", "unspecified": "::"},
            "winlog": {
                "event_data": {"SubjectUserName": "labadmin", "TargetDomainName": "WORKGROUP"}
            },
            "time": "12:30:45",
            "version": "10.0.19045.1234",
        },
    ]


def make_root(base: Path, *, denylist: bool = True) -> Path:
    root = base / "repo"
    (root / "sanitize").mkdir(parents=True)
    shutil.copy(PROJECT_ROOT / "sanitize" / "policy.yaml", root / "sanitize" / "policy.yaml")
    if denylist:
        (root / ".local").mkdir()
        (root / ".local" / "denylist.txt").write_text(f"# private\n{DENIED}\n", encoding="utf-8")
    return root


def write_inbox(
    root: Path,
    files: dict[str, str | bytes],
    *,
    key: str = "_fieldcheck",
    siem: str = "wazuh",
    run: str | None = RUN_EXAMPLE,
) -> Path:
    source = root / "inbox" / key / siem
    source.mkdir(parents=True)
    if run is not None:
        (source / "run.yaml").write_text(run, encoding="utf-8", newline="\n")
    for name, content in files.items():
        if isinstance(content, bytes):
            (source / name).write_bytes(content)
        else:
            (source / name).write_text(content, encoding="utf-8", newline="\n")
    return source


def out_dir(root: Path, key: str = "_fieldcheck", siem: str = "wazuh") -> Path:
    return root / "evidence" / key / siem


def run_default(base: Path) -> Path:
    root = make_root(base)
    source = write_inbox(root, {"events.json": json.dumps(events(), indent=2)})
    sanitize(root, source, out_dir(root))
    return root


def output_text(root: Path) -> str:
    return (out_dir(root) / "events.jsonl").read_text(encoding="ascii")


# -- redaction ------------------------------------------------------------------------------------
def test_no_planted_value_survives(tmp_path: Path) -> None:
    root = run_default(tmp_path)
    for path in (out_dir(root) / "events.jsonl", out_dir(root) / "run.yaml", root / MANIFEST_PATH):
        text = path.read_text(encoding="utf-8").casefold()
        decoded = text.replace("\\\\", "\\")
        for value in PLANTED:
            assert value.casefold() not in decoded, (path.name, PLANTED.index(value))


def test_kept_values_survive(tmp_path: Path) -> None:
    text = output_text(run_default(tmp_path))
    for value in KEPT:
        assert value in text, value
    for line in text.splitlines():
        record = json.loads(line)
        if "source" in record:
            assert record["source"]["lab"] == "::ffff:10.10.56.50"
            assert record["network"]["loop6"] == "::1"
            assert record["logon"] == {
                "IpAddress": "-",
                "WorkstationName": "WIN10-VICTIM$",
                "unspecified": "::",
            }
            assert record["time"] == "12:30:45"
            assert record["version"] == "10.0.19045.1234"


def test_each_redaction_has_its_placeholder(tmp_path: Path) -> None:
    first, second = (json.loads(line) for line in output_text(run_default(tmp_path)).splitlines())
    data = first["winlog"]["event_data"]
    assert data["TargetUserSid"] == "S-1-5-21-REDACTED-1001"
    assert data["SubjectUserSid"] == "S-1-5-18"
    assert data["MachineGuid"] == "{REDACTED_GUID}"
    assert data["ProcessGuid"] == "{REDACTED_M_1-6f2e-6740-0b00-000000002400}"
    assert data["ParentProcessGuid"] == "{REDACTED_M_1-6f2e-6740-0a00-000000002300}"
    assert data["User"] == "WIN10-VICTIM\\REDACTED_USER_1"
    assert "REDACTED_USER\\AppData" in data["CommandLine"]
    assert first["winlog"]["computer_name"] == "REDACTED_HOST_1"
    # A Wazuh run keeps these fields (Elastic drops them) but redacts their values.
    assert first["host"] == {
        "id": "REDACTED_GUID",
        "mac": ["REDACTED_MAC"],
        "name": "REDACTED_HOST_1",
    }
    assert first["agent"] == {"name": "win10-victim"}  # agent.id is dropped for every SIEM
    assert first["message"] == "Note for REDACTED_TERM from REDACTED_EMAIL on REDACTED_HOST_1."
    assert "x_REDACTED_TERM_key" in first
    assert first["related"]["user"] == [
        "labadmin",
        "REDACTED_USER_1",
        "NT AUTHORITY\\SYSTEM",
        "DWM-1",
    ]
    original = first["event"]["original"]
    assert "<Computer>REDACTED_HOST_1</Computer>" in original
    assert "{REDACTED_M_1-6f2e-6740-0b00-000000002400}" in original
    assert second["source"]["ip"].startswith("REDACTED_IP_")
    assert second["source"]["ip"].endswith("%12")
    assert second["source"]["mapped"] == data["CommandLine"].split("ping ")[1]
    assert second["network"]["mac_dash"] == "REDACTED_MAC"
    assert second["text"].startswith("MachineGuid: REDACTED_GUID;")
    assert "REDACTED_USER/Downloads" in second["text"]


def test_the_wazuh_policy_does_not_drop_elastic_fields(tmp_path: Path) -> None:
    root = run_default(tmp_path)
    first = json.loads(output_text(root).splitlines()[0])
    assert first["host"]["mac"] == ["REDACTED_MAC"]
    manifest = yaml.safe_load((root / MANIFEST_PATH).read_text(encoding="utf-8"))
    counts = manifest["files"]["evidence/_fieldcheck/wazuh/events.jsonl"]["redactions"]
    assert counts["dropped_field"] == 1  # wazuh drops agent.id only


def test_pseudonyms_are_consistent_within_a_run(tmp_path: Path) -> None:
    text = output_text(run_default(tmp_path))
    first, second = (json.loads(line) for line in text.splitlines())
    assert first["winlog"]["event_data"]["CommandLine"].endswith("ping REDACTED_IP_1")
    assert second["source"]["mapped"] == "REDACTED_IP_1"  # IPv4-mapped form of the same address
    assert text.count("REDACTED_HOST_1") >= 4
    assert "REDACTED_HOST_2" not in text


def test_the_output_is_deterministic_sorted_and_lf(tmp_path: Path) -> None:
    first = run_default(tmp_path / "a")
    second = run_default(tmp_path / "b")
    for name in ("events.jsonl", "run.yaml"):
        data = (out_dir(first) / name).read_bytes()
        assert data == (out_dir(second) / name).read_bytes()
        assert b"\r" not in data
    for line in output_text(first).splitlines():
        assert line == json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"))
    assert (first / MANIFEST_PATH).read_bytes() == (second / MANIFEST_PATH).read_bytes()


def test_sanitizing_the_output_again_changes_nothing(tmp_path: Path) -> None:
    root = run_default(tmp_path / "a")
    again = make_root(tmp_path / "b")
    source = write_inbox(
        again,
        {"events.jsonl": (out_dir(root) / "events.jsonl").read_bytes()},
        run=(out_dir(root) / "run.yaml").read_text(encoding="utf-8"),
    )
    sanitize(again, source, out_dir(again))
    for name in ("events.jsonl", "run.yaml"):
        assert (out_dir(again) / name).read_bytes() == (out_dir(root) / name).read_bytes()


def test_the_manifest_lists_hashes_and_counts(tmp_path: Path) -> None:
    root = run_default(tmp_path)
    manifest = yaml.safe_load((root / MANIFEST_PATH).read_text(encoding="utf-8"))
    assert manifest["schema"] == 1
    files = manifest["files"]
    assert sorted(files) == [
        "evidence/_fieldcheck/wazuh/events.jsonl",
        "evidence/_fieldcheck/wazuh/run.yaml",
    ]
    entry = files["evidence/_fieldcheck/wazuh/events.jsonl"]
    data = (out_dir(root) / "events.jsonl").read_bytes()
    assert entry["sha256"] == hashlib.sha256(data).hexdigest()
    source = (root / "inbox" / "_fieldcheck" / "wazuh" / "events.json").read_bytes()
    assert entry["source_sha256"] == hashlib.sha256(source).hexdigest()
    assert entry["policy_sha256"] == load_policy(root).sha256
    for kind in ("sid", "mac", "ip", "machine_guid", "process_guid", "profile_path", "denylist"):
        assert entry["redactions"][kind] >= 1, kind
    assert entry["redactions"]["name"] >= 1
    assert files["evidence/_fieldcheck/wazuh/run.yaml"]["redactions"] == {}


def test_a_rerun_replaces_its_own_files_and_keeps_other_entries(tmp_path: Path) -> None:
    root = run_default(tmp_path)
    other = write_inbox(root, {"events.json": "[]"}, siem="splunk", run=run_for("splunk"))
    sanitize(root, other, out_dir(root, siem="splunk"))
    source = root / "inbox" / "_fieldcheck" / "wazuh"
    (source / "events.json").rename(source / "renamed.json")
    sanitize(root, source, out_dir(root))
    assert sorted(p.name for p in out_dir(root).iterdir()) == ["renamed.jsonl", "run.yaml"]
    files = yaml.safe_load((root / MANIFEST_PATH).read_text(encoding="utf-8"))["files"]
    assert "evidence/_fieldcheck/wazuh/events.jsonl" not in files
    assert "evidence/_fieldcheck/splunk/run.yaml" in files


def run_for(siem: str) -> str:
    agents = {"wazuh": "wazuh-agent", "splunk": "splunk-uf", "elastic": "elastic-agent"}
    return (
        RUN_EXAMPLE.replace("R-FIELDCHECK-wazuh-", f"R-FIELDCHECK-{siem}-")
        .replace("siem: wazuh", f"siem: {siem}")
        .replace("agent: wazuh-agent", f"agent: {agents[siem]}")
    )


def test_elastic_runs_drop_agent_and_host_ids(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(
        root, {"events.json": json.dumps(events())}, siem="elastic", run=run_for("elastic")
    )
    sanitize(root, source, out_dir(root, siem="elastic"))
    first = json.loads((out_dir(root, siem="elastic") / "events.jsonl").read_text().splitlines()[0])
    assert first["host"] == {"name": "REDACTED_HOST_1"}
    assert first["agent"] == {"name": "win10-victim"}


def test_run_notes_are_redacted_too(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    run = RUN_EXAMPLE.replace('notes: ""', f'notes: "seen from {HOME_IP} by {DENIED}"')
    source = write_inbox(root, {"events.json": "[]"}, run=run)
    sanitize(root, source, out_dir(root))
    text = (out_dir(root) / "run.yaml").read_text(encoding="utf-8")
    assert HOME_IP not in text
    assert DENIED not in text.casefold()
    assert "REDACTED_IP_1" in text


def test_works_without_a_denylist(tmp_path: Path) -> None:
    root = make_root(tmp_path, denylist=False)
    source = write_inbox(root, {"events.json": json.dumps(events())})
    sanitize(root, source, out_dir(root))
    assert DENIED in output_text(root).casefold()  # nothing to say it is private
    assert HOME_IP not in output_text(root)


# -- input formats --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        '[{"a": 1}, {"a": 2}]',
        '{"a": 1}\n{"a": 2}\n',
        '{"a": 1}\n\n{"a": 2}',
        '{"took": 3, "hits": {"total": 2, "hits": [{"_source": {"a": 1}}, {"_source": {"a": 2}}]}}',
        '{"preview": false, "result": {"a": 1}}\n{"preview": false, "result": {"a": 2}}\n',
        '\ufeff[{"a": 1}, {"a": 2}]',
    ],
)
def test_supported_export_shapes(text: str) -> None:
    assert read_events("x.json", text.encode("utf-8")) == [{"a": 1}, {"a": 2}]


def test_a_single_object_and_an_empty_file() -> None:
    assert read_events("x.json", b'{"a": 1}') == [{"a": 1}]
    assert read_events("x.json", b"  \n") == []


def test_an_elastic_hit_without_source_is_kept_whole() -> None:
    assert read_events("x.json", b'{"hits": {"hits": [{"_id": "1"}]}}') == [{"_id": "1"}]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b'{"a": 1}\n{"a": ' + HOME_IP.encode() + b"}\n", "x.json: line 2 is not JSON"),
        (b'["' + HOME_IP.encode() + b'"]', "x.json: item 1 is not a JSON object"),
        (
            b'{"hits": {"hits": ["' + HOME_IP.encode() + b'"]}}',
            "x.json: item 1 is not a JSON object",
        ),
        (b"\xff\xfe" + HOME_IP.encode("utf-16-le"), "x.json: not UTF-8"),
    ],
)
def test_unreadable_exports_are_refused_without_their_content(data: bytes, message: str) -> None:
    with pytest.raises(SanitizeError) as caught:
        read_events("x.json", data)
    assert str(caught.value) == message
    assert HOME_IP not in str(caught.value)


# -- refusals -------------------------------------------------------------------------------------
def refusal(root: Path, source: Path, out: Path | None = None) -> str:
    with pytest.raises(SanitizeError) as caught:
        sanitize(root, source, out or out_dir(root))
    message = str(caught.value)
    for value in PLANTED:
        assert value.casefold() not in message.casefold()
    return message


def test_too_many_events_are_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    many = [{"n": number} for number in range(MAX_EVENTS + 1)]
    source = write_inbox(root, {"events.json": json.dumps(many)})
    assert refusal(root, source) == "events.json: more than 100 events; narrow the export"


def test_an_oversized_output_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    big = [{"n": number, "pad": "x" * 3000} for number in range(MAX_EVENTS)]
    source = write_inbox(root, {"events.json": json.dumps(big)})
    assert "larger than 256 KiB" in refusal(root, source)


def test_a_missing_run_yaml_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"}, run=None)
    assert refusal(root, source) == "run.yaml is missing from the source"


def test_an_invalid_run_yaml_is_refused_without_its_values(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    run = RUN_EXAMPLE.replace("agent: wazuh-agent", f"agent: {PRIVATE_HOST}")
    source = write_inbox(root, {"events.json": "[]"}, run=run)
    assert refusal(root, source) == "run.yaml: `agent` must be `wazuh-agent` for this SIEM"


def test_a_run_yaml_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"run.yaml": b"\xff\xfe\x00"}, run=None)
    assert refusal(root, source) == "run.yaml: not UTF-8"


def test_a_run_yaml_for_another_siem_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"}, siem="splunk")
    assert refusal(root, source, out_dir(root, siem="splunk")) == (
        "run.yaml: `technique_key` and `siem` must match the source folder"
    )


def test_the_output_folder_must_match_the_source(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"})
    message = refusal(root, source, root / "evidence" / "elsewhere")
    assert message == "--out must be evidence/<technique-key>/wazuh for this source"


def test_the_source_must_be_a_run_folder(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    assert refusal(root, root / "missing") == "the source is not a folder"
    odd = root / "inbox" / "_fieldcheck" / "qradar"
    odd.mkdir(parents=True)
    assert refusal(root, odd).startswith("the source folder must be <technique-key>/<siem>")


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("01-alert.png", "01-alert.png: not a PNG file"),
        ("Alert 1.png", "Alert 1.png: a screenshot is named NN-<slug>.png"),
        ("notes.txt", "a file of type '.txt' is not supported"),
        ("README", "a file of type 'none' is not supported"),
    ],
)
def test_unsupported_files_are_refused(tmp_path: Path, name: str, message: str) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {name: b"data"})
    assert refusal(root, source) == message


def test_two_exports_with_the_same_stem_are_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]", "events.jsonl": ""})
    assert refusal(root, source) == "events.jsonl: two exports would both become events.jsonl"


def test_a_denylisted_file_name_is_refused_without_naming_it(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {f"{DENIED}.json": "[]"})
    assert refusal(root, source) == "a file name in the source contains a denylist term; rename it"


def test_a_missing_or_broken_policy_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"})
    (root / "sanitize" / "policy.yaml").write_text("schema: 2\n", encoding="utf-8")
    assert refusal(root, source).startswith("sanitize/policy.yaml: ")
    (root / "sanitize" / "policy.yaml").unlink()
    assert refusal(root, source) == "sanitize/policy.yaml: sanitize/policy.yaml is missing"


@pytest.mark.parametrize("text", ["schema: 1\nfiles: []\n", "- a\n", "files: {}\n", "a: ["])
def test_an_unknown_manifest_is_not_overwritten(tmp_path: Path, text: str) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"})
    (root / "evidence").mkdir()
    (root / MANIFEST_PATH).write_text(text, encoding="utf-8")
    assert (
        refusal(root, source) == "evidence/MANIFEST.yaml is not a manifest this version can update"
    )


def test_unlisted_files_in_the_output_folder_are_not_deleted(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"})
    out_dir(root).mkdir(parents=True)
    (out_dir(root) / "handmade.jsonl").write_text("{}\n", encoding="utf-8")
    assert "has files the manifest does not list" in refusal(root, source)
    assert (out_dir(root) / "handmade.jsonl").exists()


def test_a_secret_the_policy_cannot_redact_stops_the_write(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    token = joined("AKIA", "ABCDEFGHIJKLMNOP")
    source = write_inbox(root, {"events.json": json.dumps([{"command": f"aws {token}"}])})
    message = refusal(root, source)
    assert message == (
        "evidence/_fieldcheck/wazuh/events.jsonl: identifying data left after redaction "
        "(hygiene check `secret`)"
    )
    assert token not in message
    assert not out_dir(root).exists()


# -- the final check on its own -----
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (f"sid {SID}", "domain SID"),
        (f"mac {MAC_COLON}", "MAC address"),
        (f"ip {HOME_IP}", "address"),
        (f"ip6 {LINK_LOCAL}.", "address"),
        (f"term {DENIED.upper()}", "denylist term"),
        (f"host {PRIVATE_HOST}", "host or user name"),
    ],
)
def test_the_final_check_finds_each_kind(tmp_path: Path, value: str, kind: str) -> None:
    root = make_root(tmp_path)
    redactor = Redactor(load_policy(root), load_denylist(root), Siem.WAZUH)
    redactor.discover([{"Computer": PRIVATE_HOST}])
    assert redactor.residue([{"a": value}]) == [kind]
    assert redactor.residue([{"a": "10.10.56.10 ::1 12:30:45 fe80:x"}]) == []


# -- the CLI --------------------------------------------------------------------------------------
def cli_run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_the_cli_reports_counts_only(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": json.dumps(events())})
    code, out, err = cli_run(
        "sanitize", str(source), "--out", str(out_dir(root)), "--root", str(root)
    )
    assert (code, err) == (cli.EXIT_OK, "")
    lines = out.splitlines()
    assert lines[0].startswith(
        "wrote evidence/_fieldcheck/wazuh/events.jsonl: 2 events; redactions: "
    )
    assert lines[1] == "wrote evidence/_fieldcheck/wazuh/run.yaml: 0 events; redactions: none"
    assert lines[2] == "updated evidence/MANIFEST.yaml (2 files)"
    for value in PLANTED:
        assert value.casefold() not in out.casefold()


def test_the_cli_reports_a_refusal(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[]"}, run=None)
    code, out, err = cli_run(
        "sanitize", str(source), "--out", str(out_dir(root)), "--root", str(root)
    )
    assert (code, out) == (cli.EXIT_FINDINGS, "")
    assert err == "soclab sanitize: run.yaml is missing from the source\n"


# -- more shapes of names and addresses -----
def test_fqdn_hosts_ip_values_and_xml_host_fields(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    raw = "<Data Name='WorkstationName'>LAPTOP-HOMEZED</Data><Data Name='IpPort'>445</Data>"
    sample = [
        {
            "hostname": "desktop-zed9.home.lan",
            "Computer": "10.10.56.10",
            "original": raw,
            "note": "seen desktop-zed9 and LAPTOP-HOMEZED; build 999.10.10.10",
        }
    ]
    source = write_inbox(root, {"events.json": json.dumps(sample)})
    sanitize(root, source, out_dir(root))
    (record,) = (json.loads(line) for line in output_text(root).splitlines())
    assert record["hostname"] == "REDACTED_HOST_1"
    assert record["Computer"] == "10.10.56.10"
    assert record["original"].startswith("<Data Name='WorkstationName'>REDACTED_HOST_")
    assert record["note"] == (
        "seen REDACTED_HOST_2 and REDACTED_HOST_3; build 999.10.10.10"
    )  # 999 is not an address octet, so it stays


def test_a_run_yaml_broken_by_the_denylist_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / ".local" / "denylist.txt").write_text("wazuh-agent\n", encoding="utf-8")
    source = write_inbox(root, {"events.json": "[]"})
    with pytest.raises(SanitizeError) as caught:
        sanitize(root, source, out_dir(root))
    assert str(caught.value) == "run.yaml: no longer passes the run schema after redaction"


# -- shapes found in the Phase 2 field checks -----
ESCAPES = ("\\n", "\\r\\n", "\\t", "\\b", "\\f", "\\u000a")  # literal text, as in JSON in a string


def test_the_tests_use_literal_escapes() -> None:
    assert all(escape.startswith("\\") and escape.isprintable() for escape in ESCAPES)


@pytest.mark.parametrize("escape", ESCAPES)
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ProcessGuid: " + PROCESS_GUID, "ProcessGuid: {REDACTED_M_1-6f2e-6740-0b00-000000002400}"),
        (
            "parent_process_guid=" + PARENT_GUID,
            "parent_process_guid={REDACTED_M_1-6f2e-6740-0a00-000000002300}",
        ),
        ("MachineGuid: " + MACHINE_GUID, "MachineGuid: REDACTED_GUID"),
        (SID, "S-1-5-21-REDACTED-1001"),
        (MAC_COLON, "REDACTED_MAC"),
        (MAC_DASH, "REDACTED_MAC"),
        (HOME_IP, "REDACTED_IP_1"),
        (LINK_LOCAL, "REDACTED_IP_1"),
        (PROFILE_SLASH, joined("C:/", "Users/", "REDACTED_USER", "/Downloads")),
        (joined("/c/", "Users/", PROFILE_USER, "/x"), joined("/c/", "Users/", "REDACTED_USER/x")),
        (PRIVATE_HOST, "REDACTED_HOST_1"),
    ],
)
def test_values_after_a_literal_escape_are_redacted(
    tmp_path: Path, escape: str, value: str, expected: str
) -> None:
    redactor = Redactor(load_policy(make_root(tmp_path)), None, Siem.WAZUH)
    redactor.discover([{"Computer": PRIVATE_HOST}])
    text = f"Information:{escape}{value}{escape}UtcTime: x"
    assert (
        redactor.redact(text, ("full_log",)) == f"Information:{escape}{expected}{escape}UtcTime: x"
    )


def test_an_address_after_a_literal_escape_leaves_no_part_of_the_name(tmp_path: Path) -> None:
    redactor = Redactor(load_policy(make_root(tmp_path)), None, Siem.WAZUH)
    text = redactor.redact(f"to\\n{ADDRESS} sent", ("full_log",))
    assert "jdoe" not in text
    assert "REDACTED_EMAIL sent" in text


def test_json_text_inside_a_string_is_redacted(tmp_path: Path) -> None:
    """The shape of Wazuh's `full_log`: the event again, as JSON text."""
    root = make_root(tmp_path)
    message = f"Process Create:\r\nProcessGuid: {PROCESS_GUID}\r\n\tSecurity ID:\t{SID}\r\n"
    inner = {
        "win": {
            "system": {"message": message, "computer": PRIVATE_HOST},
            "eventdata": {"processGuid": PROCESS_GUID, "user": f"{PRIVATE_HOST}\\{PRIVATE_USER}"},
        }
    }
    event = {"data": inner, "full_log": json.dumps(inner)}
    source = write_inbox(root, {"events.json": json.dumps([event])})
    sanitize(root, source, out_dir(root))
    text = output_text(root)
    for value in (MACHINE_PART, DOMAIN_SID_PART, PRIVATE_HOST, PRIVATE_USER):
        assert value not in text
    record = json.loads(text)
    assert json.loads(record["full_log"]) == record["data"]  # still JSON, still the same event


@pytest.mark.parametrize("separator", ["\\", "\\\\", "\\\\\\\\"])
def test_a_doubled_domain_separator_keeps_allowed_names(tmp_path: Path, separator: str) -> None:
    redactor = Redactor(load_policy(make_root(tmp_path)), None, Siem.WAZUH)
    allowed = f"WIN10-VICTIM{separator}labadmin"
    event = {
        "win": {
            "eventdata": {
                "user": allowed,
                "parentUser": f"NT AUTHORITY{separator}SYSTEM",
                "targetUserName": f"{PRIVATE_HOST}{separator}{PRIVATE_USER}",
            }
        }
    }
    redactor.discover([event])
    data = redactor.clean(event)["win"]["eventdata"]
    assert data["user"] == allowed
    assert data["parentUser"] == f"NT AUTHORITY{separator}SYSTEM"
    assert data["targetUserName"] == f"REDACTED_HOST_1{separator}REDACTED_USER_1"


@pytest.mark.parametrize(
    ("event", "kind"),
    [
        ({"ProcessGuid": PROCESS_GUID, "note": f"id {MACHINE_PART}"}, "machine part"),
        ({"ProcessGuid": PROCESS_GUID, "note": f"x{MACHINE_PART.upper()}x"}, "machine part"),
        ({"process_guid": PROCESS_GUID, f"k_{MACHINE_PART}": 1}, "machine part"),
        ({"process": {"entity_id": PROCESS_GUID}, "note": MACHINE_PART}, "machine part"),
        ({"TargetUserSid": SID, "note": f"base {DOMAIN_SID_PART}"}, "domain SID base"),
        ({"UserID": SID, "note": f"x_{DOMAIN_SID_PART}_x"}, "domain SID base"),
    ],
)
def test_the_independent_check_refuses_known_identifiers(
    tmp_path: Path, event: dict[str, Any], kind: str
) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": json.dumps([event])})
    message = refusal(root, source)
    assert "identifying data left after redaction" in message
    assert kind in message
    assert MACHINE_PART not in message.casefold()
    assert DOMAIN_SID_PART not in message
    assert not out_dir(root).exists()


def test_the_independent_check_does_not_need_the_policy(tmp_path: Path) -> None:
    """A GUID field the policy forgot is exactly what the check is for."""
    root = make_root(tmp_path)
    policy = root / "sanitize" / "policy.yaml"
    text = policy.read_text(encoding="utf-8")
    assert "    - process_guid\n" in text
    policy.write_text(text.replace("    - process_guid\n", ""), encoding="utf-8", newline="\n")
    source = write_inbox(root, {"events.json": json.dumps([{"process_guid": PROCESS_GUID}])})
    assert "machine part" in refusal(root, source)


def test_the_independent_check_covers_run_notes(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    run = yaml.safe_load(RUN_EXAMPLE)
    run["notes"] = f"seen {MACHINE_PART}"
    source = write_inbox(
        root,
        {"events.json": json.dumps([{"ProcessGuid": PROCESS_GUID}])},
        run=yaml.safe_dump(run),
    )
    message = refusal(root, source)
    assert message.startswith("evidence/_fieldcheck/wazuh/run.yaml: ")
    assert "machine part" in message


def test_an_all_zero_guid_is_not_a_machine_part(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    zero = "{00000000-0000-0000-0000-000000000000}"
    source = write_inbox(
        root, {"events.json": json.dumps([{"LogonGuid": zero, "Keywords": "0x8000000000000000"}])}
    )
    sanitize(root, source, out_dir(root))
    assert "0x8000000000000000" in output_text(root)


def test_the_atomic_test_account_survives_and_a_similar_name_does_not(tmp_path: Path) -> None:
    """A7: the account of the T1136.001 test is public; everything around it is still redacted."""
    account = "T1136.001_CMD"
    root = make_root(tmp_path)
    event = {
        "data": {
            "win": {
                "eventdata": {
                    "targetUserName": account,
                    "subjectUserName": PRIVATE_USER,
                    "samAccountName": account,
                },
                "system": {"computer": "win10-victim"},
            }
        },
        "text": f'net user /add \\"{account}\\" by {PRIVATE_USER}',
    }
    other = {"data": {"win": {"eventdata": {"targetUserName": account + "2"}}}}
    source = write_inbox(root, {"events.json": json.dumps([event, other])})
    sanitize(root, source, out_dir(root))
    first, second = (json.loads(line) for line in output_text(root).splitlines())
    assert first["data"]["win"]["eventdata"]["targetUserName"] == account
    assert account in first["text"]
    assert PRIVATE_USER not in output_text(root)
    assert second["data"]["win"]["eventdata"]["targetUserName"].startswith("REDACTED_USER_")


def test_a_screenshot_loses_everything_but_the_picture(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    dirty = CLEAN[:-12] + chunk(b"tEXt", b"Author\0" + PRIVATE_USER.encode()) + CLEAN[-12:]
    source = write_inbox(root, {"01-alert.png": dirty})
    out = root / "evidence" / "_fieldcheck" / source.name
    results = {Path(item.path).name: item for item in sanitize(root, source, out)}
    assert (out / "01-alert.png").read_bytes() == CLEAN
    assert results["01-alert.png"].redactions == {"png_chunk": 1}


def test_a_large_screenshot_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    large = CLEAN[:-12] + chunk(b"IDAT", bytes(MAX_PNG_BYTES)) + CLEAN[-12:]
    source = write_inbox(root, {"01-alert.png": large})
    assert refusal(root, source) == "01-alert.png: larger than 400 KiB; crop the screenshot"


RUN_DEFENDER_ON = RUN_EXAMPLE.replace("defender_lab_mode: true", "defender_lab_mode: false")


def test_the_defender_on_run_has_its_own_folder(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    folder = "wazuh-defender-on"
    source = write_inbox(root, {"events.json": "[{}]"}, siem=folder, run=RUN_DEFENDER_ON)
    written = {item.path for item in sanitize(root, source, out_dir(root, siem=folder))}
    base = f"evidence/_fieldcheck/{folder}"
    assert written == {f"{base}/events.jsonl", f"{base}/run.yaml"}


@pytest.mark.parametrize(
    ("folder", "run"), [("wazuh", RUN_DEFENDER_ON), ("wazuh-defender-on", RUN_EXAMPLE)]
)
def test_the_folder_must_agree_with_the_defender_mode(
    tmp_path: Path, folder: str, run: str
) -> None:
    root = make_root(tmp_path)
    source = write_inbox(root, {"events.json": "[{}]"}, siem=folder, run=run)
    assert "`defender_lab_mode` is false exactly in a folder" in refusal(
        root, source, out_dir(root, siem=folder)
    )


def test_a_built_in_group_is_not_a_user_name() -> None:
    redactor = Redactor(load_policy(PROJECT_ROOT), None, Siem.WAZUH)
    path = joined("C:", "\\", "Users", "\\", "Public")
    event = {"TargetUserName": "Users", "other": {"TargetUserName": "None"}, "path": path}
    redactor.discover([event])
    assert redactor.clean(event) == event
