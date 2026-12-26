"""The lab/ configuration templates (PLAN.md Phase 2 tests, D14, A12): every rule is shown to
refuse a broken copy, and the real templates pass."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from soclab.labtemplates import (
    CHANNELS,
    COMPOSE,
    DEFENDER_SCRIPT,
    ELASTIC_AGENT,
    ENV_EXAMPLE,
    RUN_EXAMPLE,
    SINGLE_CHECKS,
    SPLUNK_INDEXES,
    SPLUNK_INPUTS,
    SPLUNK_OUTPUTS,
    VICTIM_SCRIPTS,
    WAZUH_LOCALFILE,
    WAZUH_LOGALL,
    WORDLIST,
    check_lab_templates,
    compose_problems,
    defender_script_problems,
    elastic_agent_problems,
    env_example_problems,
    parse_env,
    parse_wazuh_xml,
    run_example_problems,
    splunk_indexes_problems,
    splunk_inputs_problems,
    splunk_outputs_problems,
    victim_script_problems,
    wazuh_localfile_problems,
    wazuh_logall_problems,
    wordlist_problems,
)
from tests.helpers import PROJECT_ROOT

COMPOSE_TEXT = (PROJECT_ROOT / COMPOSE).read_text(encoding="utf-8")
ENV_TEXT = (PROJECT_ROOT / ENV_EXAMPLE).read_text(encoding="utf-8")


def compose_with(change: Callable[[dict[str, Any]], None]) -> list[str]:
    data = yaml.safe_load(COMPOSE_TEXT)
    change(data)
    return compose_problems(yaml.safe_dump(data))


def set_env(service: str, key: str, value: str | None) -> Callable[[dict[str, Any]], None]:
    def change(data: dict[str, Any]) -> None:
        entries = [
            e for e in data["services"][service]["environment"] if not e.startswith(key + "=")
        ]
        if value is not None:
            entries.append(f"{key}={value}")
        data["services"][service]["environment"] = entries

    return change


# -- the real templates --------------------------------------------------------------------------
@pytest.mark.reads_repository
def test_the_real_compose_template_passes() -> None:
    assert compose_problems(COMPOSE_TEXT) == []


@pytest.mark.reads_repository
def test_kibana_health_accepts_any_http_version() -> None:
    """Kibana answers over HTTP/2, whose status line has no reason phrase (Phase 2, sitting 5)."""
    check = yaml.safe_load(COMPOSE_TEXT)["services"]["kibana"]["healthcheck"]["test"][1]
    pattern = re.search(r"grep -qE '([^']+)'", check)
    assert pattern is not None
    for line in ("HTTP/2 302", "HTTP/1.1 302 Found"):
        assert re.search(pattern.group(1), line)
    for line in ("HTTP/2 503", "HTTP/1.1 200 OK", "x-note: HTTP/2 302"):
        assert not re.search(pattern.group(1), line)


@pytest.mark.reads_repository
def test_only_the_long_running_services_restart() -> None:
    services = yaml.safe_load(COMPOSE_TEXT)["services"]
    restart = {name: service.get("restart") for name, service in services.items()}
    assert restart == {"setup": None, "es01": "unless-stopped", "kibana": "unless-stopped"}


@pytest.mark.reads_repository
def test_the_compose_template_is_the_file_that_runs_on_the_vm() -> None:
    """The owner reported this sha256 from the Elastic VM (docs/lab/versions.md)."""
    digest = hashlib.sha256((PROJECT_ROOT / COMPOSE).read_bytes()).hexdigest()
    assert digest == "e9fac14f1bcdc0dc0b9d7f015eb679959ba7e17b855530c49cad241bd3918f23"


@pytest.mark.reads_repository
def test_the_real_env_example_passes() -> None:
    assert env_example_problems(ENV_TEXT, COMPOSE_TEXT) == []


@pytest.mark.reads_repository
@pytest.mark.parametrize("path", VICTIM_SCRIPTS)
def test_the_real_victim_scripts_pass(path: str) -> None:
    assert victim_script_problems((PROJECT_ROOT / path).read_text(encoding="utf-8")) == []


@pytest.mark.reads_repository
def test_this_repository_passes_the_template_checks() -> None:
    assert [finding.render() for finding in check_lab_templates(PROJECT_ROOT)] == []


def test_environment_in_mapping_syntax_is_understood() -> None:
    def to_mapping(data: dict[str, Any]) -> None:
        for service in data["services"].values():
            entries = service.get("environment", [])
            service["environment"] = dict(entry.split("=", 1) for entry in entries)

    assert compose_with(to_mapping) == []


def test_long_port_syntax_bound_to_the_lab_ip_passes() -> None:
    def long_syntax(data: dict[str, Any]) -> None:
        data["services"]["es01"]["ports"] = [
            {"host_ip": "${LAB_IP}", "target": 9200, "published": "9200"}
        ]

    assert compose_with(long_syntax) == []


# -- ports, images, isolation ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "ports",
    [["9200:9200"], ["0.0.0.0:9200:9200"], ["127.0.0.1:9200:9200"], [9200], [{"target": 9200}]],
)
def test_a_port_not_bound_to_the_lab_ip_is_refused(ports: list[object]) -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["es01"]["ports"] = ports

    assert compose_with(change) == ["service `es01`: port mapping 1 is not bound to ${LAB_IP}"]


def test_ports_that_are_not_a_list_are_refused() -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["kibana"]["ports"] = "${LAB_IP}:5601:5601"

    assert compose_with(change) == ["service `kibana`: `ports` must be a list"]


@pytest.mark.parametrize(
    "image",
    [
        "docker.elastic.co/kibana/kibana:latest",
        "docker.elastic.co/kibana/kibana:9.0.0",
        "kibana:${STACK_VERSION}",
        "docker.elastic.co/kibana/kibana",
    ],
)
def test_an_image_without_the_stack_version_is_refused(image: str) -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["kibana"]["image"] = image

    assert compose_with(change) == [
        "service `kibana`: image must be docker.elastic.co/...:${STACK_VERSION}"
    ]


@pytest.mark.parametrize(("key", "value"), [("network_mode", "host"), ("privileged", True)])
def test_host_networking_or_privileged_mode_is_refused(key: str, value: object) -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["setup"][key] = value

    assert compose_with(change) == [
        "service `setup`: host networking and privileged mode are not allowed"
    ]


@pytest.mark.parametrize("service", ["setup", "es01", "kibana"])
def test_a_missing_service_is_refused(service: str) -> None:
    def change(data: dict[str, Any]) -> None:
        del data["services"][service]

    assert f"service `{service}` is missing" in compose_with(change)


def test_a_service_that_is_not_a_mapping_is_refused() -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["extra"] = "oops"

    assert compose_with(change) == ["service `extra` must be a mapping"]


@pytest.mark.parametrize("text", ["services: [", "- a list\n", "services: 3\n"])
def test_unusable_compose_files_are_refused(text: str) -> None:
    assert compose_problems(text) in (["not valid YAML"], ["no `services` mapping"])


# -- Elasticsearch security, TLS, heap, memlock ---------------------------------------------------
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("xpack.security.enabled", "false"),
        ("xpack.security.http.ssl.enabled", "false"),
        ("xpack.security.transport.ssl.enabled", None),
        ("discovery.type", "multi-node"),
        ("bootstrap.memory_lock", None),
        ("ELASTIC_PASSWORD", "hunter-two"),
    ],
)
def test_elasticsearch_security_settings_are_required(key: str, value: str | None) -> None:
    problems = compose_with(set_env("es01", key, value))
    assert len(problems) == 1
    assert problems[0].startswith(f"service `es01`: `{key}` must be")
    assert "hunter-two" not in problems[0]


@pytest.mark.parametrize(
    ("options", "problem"),
    [
        ("-Xms1g -Xmx2g", "-Xms and -Xmx must be equal sizes"),
        ("-Xms3g -Xmx3g", "the heap is larger than half of `mem_limit`"),
        ("-Xmx2g", "ES_JAVA_OPTS must set both -Xms and -Xmx"),
        ("-Xmsbig -Xmxbig", "-Xms and -Xmx must be equal sizes"),
        ("-Xms2048m -Xmx2048m", None),
        ("-Xms1536m -Xmx1536m", None),
    ],
)
def test_the_heap_must_be_fixed_and_at_most_half_the_limit(
    options: str, problem: str | None
) -> None:
    problems = compose_with(set_env("es01", "ES_JAVA_OPTS", options))
    assert problems == ([] if problem is None else [f"service `es01`: {problem}"])


@pytest.mark.parametrize("limit", [None, "lots", True])
def test_a_missing_memory_limit_is_refused(limit: object) -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["es01"]["mem_limit"] = limit

    assert compose_with(change) == ["service `es01`: `mem_limit` is missing or not a size"]


def test_a_memory_limit_in_bytes_is_understood() -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["es01"]["mem_limit"] = 4 * 1024**3

    assert compose_with(change) == []


@pytest.mark.parametrize(
    "ulimits",
    [None, {}, {"memlock": -1}, {"memlock": {"soft": -1}}, {"memlock": {"soft": -1, "hard": 0}}],
)
def test_memlock_must_be_unlimited_soft_and_hard(ulimits: object) -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["es01"]["ulimits"] = ulimits

    assert compose_with(change) == [
        "service `es01`: `ulimits.memlock` soft and hard must both be -1"
    ]


# -- Kibana -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SERVER_SSL_ENABLED", "false"),
        ("ELASTICSEARCH_PASSWORD", "plain-text"),
        ("XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY", None),
        ("ELASTICSEARCH_USERNAME", "elastic"),
    ],
)
def test_kibana_tls_and_secret_settings_are_required(key: str, value: str | None) -> None:
    problems = compose_with(set_env("kibana", key, value))
    assert len(problems) == 1
    assert problems[0].startswith(f"service `kibana`: `{key}` must be")


def test_kibana_must_reach_elasticsearch_over_https() -> None:
    problems = compose_with(set_env("kibana", "ELASTICSEARCH_HOSTS", "http://es01:9200"))
    assert problems == ["service `kibana`: ELASTICSEARCH_HOSTS must use https://"]


def test_kibana_needs_a_memory_limit() -> None:
    def change(data: dict[str, Any]) -> None:
        del data["services"]["kibana"]["mem_limit"]

    assert compose_with(change) == ["service `kibana`: `mem_limit` is missing or not a size"]


# -- .env.example -------------------------------------------------------------------------------
def env_with(old: str, new: str) -> list[str]:
    assert old in ENV_TEXT
    return env_example_problems(ENV_TEXT.replace(old, new), COMPOSE_TEXT)


@pytest.mark.parametrize("key", ["ELASTIC_PASSWORD", "KIBANA_PASSWORD", "ENCRYPTION_KEY"])
def test_secrets_in_env_example_must_be_the_placeholder(key: str) -> None:
    problems = env_with(f"{key}=CHANGE_ME", f"{key}=s3cr3t-value")
    assert problems == [f"`{key}` must be exactly CHANGE_ME"]
    assert "s3cr3t-value" not in problems[0]


def test_an_empty_secret_is_refused() -> None:
    assert env_with("KIBANA_PASSWORD=CHANGE_ME", "KIBANA_PASSWORD=") == [
        "`KIBANA_PASSWORD` must be exactly CHANGE_ME"
    ]


def test_the_stack_version_is_never_pinned_in_the_template() -> None:
    assert env_with("STACK_VERSION=CHANGE_ME", "STACK_VERSION=9.0.0") == [
        "`STACK_VERSION` must be CHANGE_ME (the owner picks the version)"
    ]


def test_the_lab_ip_must_be_the_elastic_vm() -> None:
    assert env_with("LAB_IP=10.10.56.40", "LAB_IP=0.0.0.0") == ["`LAB_IP` must be 10.10.56.40"]


def test_compose_variables_and_env_keys_must_match() -> None:
    problems = env_with("CLUSTER_NAME=soclab\n", "UNUSED_SETTING=1\n")
    assert problems == [
        "`CLUSTER_NAME` is used by the compose file but not defined",
        "`UNUSED_SETTING` is defined but not used by the compose file",
    ]


def test_env_parsing_reports_bad_and_duplicate_lines() -> None:
    values, problems = parse_env("# comment\n\nA=1\nnot a line\nA=2\n  B = 3\n")
    assert values == {"A": "1"}
    assert problems == [
        "line 4: not a KEY=VALUE line",
        "line 5: `A` is defined twice",
        "line 6: not a KEY=VALUE line",
    ]


# -- victim scripts -------------------------------------------------------------------------------
def test_a_victim_script_without_guards_is_refused() -> None:
    assert victim_script_problems("Write-Output 'hi'\n") == [
        "missing `#Requires -RunAsAdministrator`",
        "missing the guard that refuses to run outside win10-victim",
    ]


# -- the repository-level check ------------------------------------------------------------------
def copy_templates(root: Path) -> None:
    for path in (COMPOSE, ENV_EXAMPLE, *SINGLE_CHECKS):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((PROJECT_ROOT / path).read_bytes())


def test_missing_templates_are_reported(tmp_path: Path) -> None:
    findings = check_lab_templates(tmp_path)
    assert sorted(f.path for f in findings) == sorted([COMPOSE, ENV_EXAMPLE, *SINGLE_CHECKS])
    assert {f.message for f in findings} == {"template is missing"}


def test_problems_are_reported_per_file(tmp_path: Path) -> None:
    copy_templates(tmp_path)
    env = tmp_path / ENV_EXAMPLE
    env.write_text(ENV_TEXT.replace("LAB_IP=10.10.56.40", "LAB_IP=x"), encoding="utf-8")
    script = tmp_path / VICTIM_SCRIPTS[0]
    script.write_text("Write-Output 'hi'\n", encoding="utf-8")
    rendered = [finding.render() for finding in check_lab_templates(tmp_path)]
    assert rendered == [
        f"{ENV_EXAMPLE}: [lab-template] `LAB_IP` must be 10.10.56.40",
        f"{VICTIM_SCRIPTS[0]}: [lab-template] missing `#Requires -RunAsAdministrator`",
        f"{VICTIM_SCRIPTS[0]}: [lab-template] missing the guard that refuses to run outside "
        "win10-victim",
    ]


def test_env_is_not_checked_without_the_compose_file(tmp_path: Path) -> None:
    copy_templates(tmp_path)
    (tmp_path / COMPOSE).unlink()
    (tmp_path / ENV_EXAMPLE).write_text("broken\n", encoding="utf-8")
    assert [f.message for f in check_lab_templates(tmp_path)] == ["template is missing"]


def test_a_missing_env_example_is_reported_alone(tmp_path: Path) -> None:
    copy_templates(tmp_path)
    (tmp_path / ENV_EXAMPLE).unlink()
    assert [f.render() for f in check_lab_templates(tmp_path)] == [
        f"{ENV_EXAMPLE}: [lab-template] template is missing"
    ]


def test_a_service_without_environment_misses_every_setting() -> None:
    def change(data: dict[str, Any]) -> None:
        data["services"]["es01"]["environment"] = None

    problems = compose_with(change)
    assert "service `es01`: `xpack.security.enabled` must be `true`" in problems
    assert "service `es01`: ES_JAVA_OPTS must set both -Xms and -Xmx" in problems


# -- the agents: the same five channels everywhere (A4) -------------------------------------------
def real(path: str) -> str:
    return (PROJECT_ROOT / path).read_text(encoding="utf-8")


@pytest.mark.reads_repository
@pytest.mark.parametrize(
    ("path", "checker"),
    [
        (ELASTIC_AGENT, elastic_agent_problems),
        (SPLUNK_INPUTS, splunk_inputs_problems),
        (SPLUNK_OUTPUTS, splunk_outputs_problems),
        (SPLUNK_INDEXES, splunk_indexes_problems),
        (WAZUH_LOCALFILE, wazuh_localfile_problems),
    ],
)
def test_the_real_agent_and_splunk_templates_pass(
    path: str, checker: Callable[[str], list[str]]
) -> None:
    assert checker(real(path)) == []


def test_there_are_five_channels_including_defender() -> None:
    assert len(CHANNELS) == 5
    assert "Microsoft-Windows-Windows Defender/Operational" in CHANNELS


SPLUNK_STANZA = "[WinEventLog://{name}]\ndisabled = 0\nindex = soclab\nrenderXml = true\n\n"


def splunk_inputs(names: tuple[str, ...] = CHANNELS) -> str:
    return "".join(SPLUNK_STANZA.format(name=name) for name in names)


def test_splunk_inputs_with_the_five_channels_pass() -> None:
    assert splunk_inputs_problems(splunk_inputs()) == []


def test_splunk_inputs_need_all_five_channels() -> None:
    assert splunk_inputs_problems(splunk_inputs(CHANNELS[:4])) == [
        "channel `Microsoft-Windows-Windows Defender/Operational` is missing"
    ]


def test_splunk_inputs_refuse_an_extra_channel() -> None:
    assert splunk_inputs_problems(splunk_inputs((*CHANNELS, "Application"))) == [
        "unexpected channel `Application`"
    ]


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ("renderXml = true", "renderXml = false", "must have `renderXml = true`"),
        ("index = soclab", "index = main", "must have `index = soclab`"),
        ("disabled = 0", "disabled = 1", "must have `disabled = 0`"),
    ],
)
def test_splunk_inputs_settings_are_required(old: str, new: str, problem: str) -> None:
    text = splunk_inputs(("Security",)).replace(old, new) + splunk_inputs(CHANNELS[1:])
    assert splunk_inputs_problems(text) == [f"[WinEventLog://Security] {problem}"]


def test_splunk_keys_are_case_sensitive() -> None:
    text = splunk_inputs(("Security",)).replace("renderXml", "renderxml")
    text += splunk_inputs(CHANNELS[1:])
    assert splunk_inputs_problems(text) == ["[WinEventLog://Security] must have `renderXml = true`"]


@pytest.mark.parametrize("text", ["no stanza line\n", "[a]\nx = 1\n[a]\ny = 2\n"])
def test_invalid_splunk_conf_is_refused(text: str) -> None:
    for checker in (splunk_inputs_problems, splunk_outputs_problems, splunk_indexes_problems):
        assert checker(text) == ["not a valid Splunk .conf file"]


NO_GROUP = "[tcpout] defaultGroup must name a [tcpout:<group>] stanza"


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("[tcpout]\n", NO_GROUP),
        ("[tcpout]\ndefaultGroup = g\n", NO_GROUP),
        ("[tcpout]\ndefaultGroup = g\n[tcpout:g]\nserver = 192.0.2.7:9997\n", None),
        ("[tcpout]\ndefaultGroup = g\n[tcpout:g]\nserver = 10.10.56.30:9998\n", None),
        ("[tcpout]\ndefaultGroup = g\n[tcpout:g]\n", None),
    ],
)
def test_splunk_outputs_only_go_to_the_splunk_vm(text: str, problem: str | None) -> None:
    expected = problem or "[tcpout:g] server must be 10.10.56.30:9997"
    assert splunk_outputs_problems(text) == [expected]


def test_splunk_indexes_need_the_soclab_stanza_and_paths() -> None:
    assert splunk_indexes_problems("[main]\nhomePath = x\n") == ["no [soclab] index stanza"]
    assert splunk_indexes_problems("[soclab]\nhomePath = x\n") == [
        "[soclab] must set `coldPath`",
        "[soclab] must set `thawedPath`",
    ]


WAZUH_BLOCK = "<localfile><location>{name}</location><log_format>{fmt}</log_format></localfile>"


def wazuh(names: tuple[str, ...] = CHANNELS, fmt: str = "eventchannel") -> str:
    blocks = "".join(WAZUH_BLOCK.format(name=name, fmt=fmt) for name in names)
    return f"<!-- comment -->\n<ossec_config>{blocks}</ossec_config>\n"


def test_wazuh_localfile_with_the_five_channels_passes() -> None:
    assert wazuh_localfile_problems(wazuh()) == []


def test_wazuh_localfile_needs_every_channel_once() -> None:
    assert wazuh_localfile_problems(wazuh((*CHANNELS[:4], "Security"))) == [
        "channel `Microsoft-Windows-Windows Defender/Operational` is missing",
        "channel `Security` is listed twice",
    ]


def test_wazuh_localfile_needs_eventchannel_format() -> None:
    problems = wazuh_localfile_problems(wazuh(fmt="syslog"))
    assert problems == [f"localfile `{name}` must use log_format eventchannel" for name in CHANNELS]


ENTITY_BOMB = '<!DOCTYPE x [<!ENTITY e "boom">]><ossec_config>&e;</ossec_config>'


@pytest.mark.parametrize(
    "text",
    ["<ossec_config><localfile></ossec_config>", ENTITY_BOMB, '<!ENTITY e "x">'],
)
def test_malformed_or_declaring_wazuh_xml_is_refused(text: str) -> None:
    assert parse_wazuh_xml(text) is None
    assert wazuh_localfile_problems(text) == [
        "not well-formed XML, or it declares a DOCTYPE or ENTITY"
    ]


def test_several_top_level_wazuh_elements_parse() -> None:
    root = parse_wazuh_xml("<group name='a'><rule id='1'/></group><group name='b'/>")
    assert root is not None
    assert [group.get("name") for group in root] == ["a", "b"]


def agent_with(change: Callable[[dict[str, Any]], None]) -> list[str]:
    data = yaml.safe_load(real(ELASTIC_AGENT))
    change(data)
    return elastic_agent_problems(yaml.safe_dump(data))


@pytest.mark.parametrize(
    "hosts", [[], ["http://10.10.56.40:9200"], ["https://10.10.56.40:9200", "https://x.org:9200"]]
)
def test_elastic_agent_must_send_over_tls_to_the_elastic_vm(hosts: list[str]) -> None:
    def change(data: dict[str, Any]) -> None:
        data["outputs"]["default"]["hosts"] = hosts

    assert agent_with(change) == ["output hosts must all be https://10.10.56.40:..."]


def test_elastic_agent_api_key_must_be_the_placeholder() -> None:
    def change(data: dict[str, Any]) -> None:
        data["outputs"]["default"]["api_key"] = "abc:def-not-real"

    problems = agent_with(change)
    assert problems == ["output api_key must be exactly CHANGE_ME"]
    assert "abc:def" not in problems[0]


def test_elastic_agent_must_trust_the_lab_ca() -> None:
    def change(data: dict[str, Any]) -> None:
        del data["outputs"]["default"]["ssl.certificate_authorities"]

    assert agent_with(change) == ["output must trust the lab CA (ssl.certificate_authorities)"]


def test_elastic_agent_needs_the_five_winlog_channels() -> None:
    def change(data: dict[str, Any]) -> None:
        data["inputs"][0]["streams"].pop()
        data["inputs"].append({"type": "logfile", "streams": [{"name": "ignored"}]})

    assert agent_with(change) == [
        "channel `Microsoft-Windows-Windows Defender/Operational` is missing"
    ]


@pytest.mark.parametrize(
    ("text", "problem"), [("a: [", "not valid YAML"), ("- x\n", "not a YAML mapping")]
)
def test_unusable_elastic_agent_files_are_refused(text: str, problem: str) -> None:
    assert elastic_agent_problems(text) == [problem]


def test_an_empty_elastic_agent_file_misses_everything() -> None:
    problems = elastic_agent_problems("{}\n")
    assert problems[:3] == [
        "output hosts must all be https://10.10.56.40:...",
        "output api_key must be exactly CHANGE_ME",
        "output must trust the lab CA (ssl.certificate_authorities)",
    ]
    assert len(problems) == 3 + len(CHANNELS)


# -- Wazuh manager logall and Defender lab mode ------------------------------------------------
@pytest.mark.reads_repository
def test_the_real_logall_and_defender_templates_pass() -> None:
    assert wazuh_logall_problems(real(WAZUH_LOGALL)) == []
    assert defender_script_problems(real(DEFENDER_SCRIPT)) == []


LOGALL_PROBLEM = "must set <logall_json>yes</logall_json> once, inside <global>"


@pytest.mark.parametrize(
    "text",
    [
        "<ossec_config><global><logall_json>no</logall_json></global></ossec_config>",
        "<ossec_config><logall_json>yes</logall_json></ossec_config>",
        "<ossec_config><global/></ossec_config>",
        "<global><logall_json>yes</logall_json></global><global><logall_json>yes</logall_json>"
        "</global>",
    ],
)
def test_logall_must_be_on_once_inside_global(text: str) -> None:
    assert wazuh_logall_problems(text) == [LOGALL_PROBLEM]


def test_malformed_logall_xml_is_refused() -> None:
    assert wazuh_logall_problems("<global>") == [
        "not well-formed XML, or it declares a DOCTYPE or ENTITY"
    ]


def test_defender_lab_mode_must_refuse_while_nat_is_connected() -> None:
    text = real(DEFENDER_SCRIPT).replace("Get-NetRoute -DestinationPrefix '0.0.0.0/0'", "$null")
    assert defender_script_problems(text) == [
        "missing the guard that refuses to run while a default route exists"
    ]


def test_defender_lab_mode_also_needs_the_victim_guards() -> None:
    assert defender_script_problems("Set-MpPreference\n") == [
        "missing `#Requires -RunAsAdministrator`",
        "missing the guard that refuses to run outside win10-victim",
        "missing the guard that refuses to run while a default route exists",
    ]


# -- the Kali word list (A2) and the run.yaml example --------------------------------------------
@pytest.mark.reads_repository
def test_the_real_wordlist_and_run_example_pass() -> None:
    assert wordlist_problems(real(WORDLIST)) == []
    assert run_example_problems(real(RUN_EXAMPLE)) == []


def words(count: int) -> list[str]:
    return [
        chr(ord("a") + index // 26) + chr(ord("a") + index % 26) + "word" for index in range(count)
    ]


def test_twenty_unique_words_pass() -> None:
    assert wordlist_problems("\n".join(words(20)) + "\n") == []


@pytest.mark.parametrize("count", [9, 10, 19, 21])
def test_the_wordlist_has_exactly_twenty_lines(count: int) -> None:
    assert wordlist_problems("\n".join(words(count)) + "\n") == ["must have exactly 20 lines"]


def test_the_wordlist_must_end_with_a_newline() -> None:
    assert wordlist_problems("\n".join(words(20))) == [
        "must end with a newline, so the appended password starts its own line"
    ]


@pytest.mark.parametrize("bad", ["Summer2026!", "", "ab", "pass word", "x" * 13])
def test_wordlist_lines_are_generic_lower_case_words(bad: str) -> None:
    lines = words(20)
    lines[4] = bad
    assert wordlist_problems("\n".join(lines) + "\n") == ["line 5: not a generic lower-case word"]


def test_wordlist_words_are_unique() -> None:
    lines = words(20)
    lines[19] = lines[0]
    assert wordlist_problems("\n".join(lines) + "\n") == ["words must be unique"]


def test_a_broken_run_example_is_refused() -> None:
    text = real(RUN_EXAMPLE).replace("nat_disconnected: true", "nat_disconnected: false")
    assert run_example_problems(text) == [
        "does not pass the run schema: `checklist.nat_disconnected` must be true: the run is not "
        "valid otherwise"
    ]
