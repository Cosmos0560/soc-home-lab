"""The lab/ configuration templates (PLAN.md Phase 2 tests, D14, A12): every rule is shown to
refuse a broken copy, and the real templates pass."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from soclab.labtemplates import (
    COMPOSE,
    ENV_EXAMPLE,
    VICTIM_SCRIPTS,
    check_lab_templates,
    compose_problems,
    env_example_problems,
    parse_env,
    victim_script_problems,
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
    for path in (COMPOSE, ENV_EXAMPLE, *VICTIM_SCRIPTS):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((PROJECT_ROOT / path).read_bytes())


def test_missing_templates_are_reported(tmp_path: Path) -> None:
    findings = check_lab_templates(tmp_path)
    assert sorted(f.path for f in findings) == sorted([COMPOSE, ENV_EXAMPLE, *VICTIM_SCRIPTS])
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
