"""Checks of the configuration templates in `lab/` (PLAN.md Phase 2 tests, D14-D16, amendments A4
and A12). The templates are copied into the VMs by the owner; these checks make sure the copy
starts from a safe, consistent state: lab-only port bindings, security and TLS on, heap and memory
limits that fit the VM, secrets only as `CHANGE_ME`, and the same five event channels for every
agent."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml

from soclab.findings import Finding

CHECK = "lab-template"
PLACEHOLDER = "CHANGE_ME"
LAB_IP = "10.10.56.40"

COMPOSE = "lab/elastic/docker-compose.yml"
ENV_EXAMPLE = "lab/elastic/.env.example"
VICTIM_SCRIPTS = (
    "lab/victim/audit-policy.ps1",
    "lab/victim/powershell-logging.ps1",
)

# The Windows event channels every agent collects (PLAN.md D15 with A4).
CHANNELS = (
    "Security",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
)

ELASTICSEARCH_SETTINGS = {
    "discovery.type": "single-node",
    "xpack.security.enabled": "true",
    "xpack.security.http.ssl.enabled": "true",
    "xpack.security.transport.ssl.enabled": "true",
    "xpack.license.self_generated.type": "basic",
    "bootstrap.memory_lock": "true",
    "ELASTIC_PASSWORD": "${ELASTIC_PASSWORD}",
}
KIBANA_SETTINGS = {
    "SERVER_SSL_ENABLED": "true",
    "ELASTICSEARCH_USERNAME": "kibana_system",
    "ELASTICSEARCH_PASSWORD": "${KIBANA_PASSWORD}",
    "XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY": "${ENCRYPTION_KEY}",
}
REQUIRED_SERVICES = ("setup", "es01", "kibana")
IMAGE = re.compile(r"docker\.elastic\.co/[a-z0-9./-]+:\$\{STACK_VERSION\}")
VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-?+][^}]*)?\}")
SIZE = re.compile(r"(?i)(\d+)\s*([kmgt]?)b?")
UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}
SECRET_NAME = re.compile(r"(?i)password|secret|token|key")
ENV_LINE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)")
HOST_GUARD = "$env:COMPUTERNAME -ne 'WIN10-VICTIM'"
REQUIRES_ADMIN = "#Requires -RunAsAdministrator"


def _size(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        return None
    match = SIZE.fullmatch(value.strip())
    if match is None:
        return None
    return int(match.group(1)) * UNITS[match.group(2).lower()]


def _environment(service: Mapping[str, Any]) -> dict[str, str]:
    """A service's environment as a dict, from either compose syntax (list or mapping)."""
    raw = service.get("environment")
    if isinstance(raw, dict):
        return {str(key): str(value) for key, value in raw.items()}
    result: dict[str, str] = {}
    if isinstance(raw, list):
        for item in raw:
            name, _, value = str(item).partition("=")
            result[name] = value
    return result


def _port_problems(name: str, service: Mapping[str, Any]) -> list[str]:
    problems: list[str] = []
    ports = service.get("ports", [])
    if not isinstance(ports, list):
        return [f"service `{name}`: `ports` must be a list"]
    for index, port in enumerate(ports, start=1):
        if isinstance(port, dict):
            bound = port.get("host_ip") == "${LAB_IP}"
        else:
            parts = str(port).split(":")
            bound = len(parts) == 3 and parts[0] == "${LAB_IP}"
        if not bound:
            problems.append(f"service `{name}`: port mapping {index} is not bound to ${{LAB_IP}}")
    return problems


def _heap_problems(environment: Mapping[str, str], service: Mapping[str, Any]) -> list[str]:
    options = environment.get("ES_JAVA_OPTS", "")
    heap_min = re.search(r"-Xms(\S+)", options)
    heap_max = re.search(r"-Xmx(\S+)", options)
    limit = _size(service.get("mem_limit"))
    if limit is None:
        return ["service `es01`: `mem_limit` is missing or not a size"]
    if heap_min is None or heap_max is None:
        return ["service `es01`: ES_JAVA_OPTS must set both -Xms and -Xmx"]
    low, high = _size(heap_min.group(1)), _size(heap_max.group(1))
    if low is None or high is None or low != high:
        return ["service `es01`: -Xms and -Xmx must be equal sizes"]
    if 2 * high > limit:
        return ["service `es01`: the heap is larger than half of `mem_limit`"]
    return []


def _memlock_problems(service: Mapping[str, Any]) -> list[str]:
    ulimits = service.get("ulimits")
    memlock = ulimits.get("memlock") if isinstance(ulimits, dict) else None
    if not isinstance(memlock, dict) or memlock.get("soft") != -1 or memlock.get("hard") != -1:
        return ["service `es01`: `ulimits.memlock` soft and hard must both be -1"]
    return []


def _settings_problems(
    name: str, actual: Mapping[str, str], wanted: Mapping[str, str]
) -> list[str]:
    return [
        f"service `{name}`: `{key}` must be `{value}`"
        for key, value in wanted.items()
        if actual.get(key) != value
    ]


def compose_problems(text: str) -> list[str]:
    """Problems in the Elastic compose template (PLAN.md D14, A12)."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return ["not valid YAML"]
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return ["no `services` mapping"]
    problems = [
        f"service `{name}` is missing" for name in REQUIRED_SERVICES if name not in services
    ]
    for name, service in services.items():
        if not isinstance(service, dict):
            problems.append(f"service `{name}` must be a mapping")
            continue
        image = service.get("image")
        if not isinstance(image, str) or IMAGE.fullmatch(image) is None:
            problems.append(
                f"service `{name}`: image must be docker.elastic.co/...:${{STACK_VERSION}}"
            )
        problems.extend(_port_problems(name, service))
        if service.get("network_mode") == "host" or service.get("privileged") is True:
            problems.append(
                f"service `{name}`: host networking and privileged mode are not allowed"
            )
    es01, kibana = services.get("es01"), services.get("kibana")
    if isinstance(es01, dict):
        environment = _environment(es01)
        problems.extend(_settings_problems("es01", environment, ELASTICSEARCH_SETTINGS))
        problems.extend(_heap_problems(environment, es01))
        problems.extend(_memlock_problems(es01))
    if isinstance(kibana, dict):
        environment = _environment(kibana)
        problems.extend(_settings_problems("kibana", environment, KIBANA_SETTINGS))
        if not environment.get("ELASTICSEARCH_HOSTS", "").startswith("https://"):
            problems.append("service `kibana`: ELASTICSEARCH_HOSTS must use https://")
        if _size(kibana.get("mem_limit")) is None:
            problems.append("service `kibana`: `mem_limit` is missing or not a size")
    return problems


def parse_env(text: str) -> tuple[dict[str, str], list[str]]:
    """KEY=VALUE lines of a `.env` file; comments and blank lines are skipped."""
    values: dict[str, str] = {}
    problems: list[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = ENV_LINE.fullmatch(stripped)
        if match is None:
            problems.append(f"line {number}: not a KEY=VALUE line")
        elif match.group(1) in values:
            problems.append(f"line {number}: `{match.group(1)}` is defined twice")
        else:
            values[match.group(1)] = match.group(2)
    return values, problems


def env_example_problems(text: str, compose_text: str) -> list[str]:
    """`.env.example`: secrets are exactly `CHANGE_ME`, nothing pins a version, and its keys are
    exactly the variables the compose template uses."""
    values, problems = parse_env(text)
    for key, value in values.items():
        if SECRET_NAME.search(key) and value != PLACEHOLDER:
            problems.append(f"`{key}` must be exactly {PLACEHOLDER}")
    if values.get("STACK_VERSION") != PLACEHOLDER:
        problems.append(f"`STACK_VERSION` must be {PLACEHOLDER} (the owner picks the version)")
    if values.get("LAB_IP") != LAB_IP:
        problems.append(f"`LAB_IP` must be {LAB_IP}")
    used = set(VARIABLE.findall(compose_text))
    problems.extend(
        f"`{name}` is used by the compose file but not defined"
        for name in sorted(used - values.keys())
    )
    problems.extend(
        f"`{name}` is defined but not used by the compose file"
        for name in sorted(values.keys() - used)
    )
    return problems


def victim_script_problems(text: str) -> list[str]:
    """Victim scripts must refuse to run anywhere but the victim, and need an elevated shell."""
    problems: list[str] = []
    if REQUIRES_ADMIN not in text:
        problems.append(f"missing `{REQUIRES_ADMIN}`")
    if HOST_GUARD not in text:
        problems.append("missing the guard that refuses to run outside win10-victim")
    return problems


def _read(root: Path, path: str) -> str | None:
    file = root / path
    return file.read_text(encoding="utf-8") if file.is_file() else None


def _findings(path: str, problems: list[str]) -> list[Finding]:
    return [Finding(path, 0, CHECK, problem) for problem in problems]


def check_lab_templates(root: Path) -> list[Finding]:
    texts = {path: _read(root, path) for path in (COMPOSE, ENV_EXAMPLE, *VICTIM_SCRIPTS)}
    findings = [
        Finding(path, 0, CHECK, "template is missing")
        for path, text in texts.items()
        if text is None
    ]
    compose = texts[COMPOSE]
    if compose is not None:
        findings.extend(_findings(COMPOSE, compose_problems(compose)))
        env = texts[ENV_EXAMPLE]
        if env is not None:
            findings.extend(_findings(ENV_EXAMPLE, env_example_problems(env, compose)))
    single: tuple[tuple[str, Callable[[str], list[str]]], ...] = tuple(
        (path, victim_script_problems) for path in VICTIM_SCRIPTS
    )
    for path, checker in single:
        text = texts[path]
        if text is not None:
            findings.extend(_findings(path, checker(text)))
    return findings
