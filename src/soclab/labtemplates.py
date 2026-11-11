"""Checks of the configuration templates in `lab/` (PLAN.md Phase 2 tests, D14-D16, amendments A4
and A12). The templates are copied into the VMs by the owner; these checks make sure the copy
starts from a safe, consistent state: lab-only port bindings, security and TLS on, heap and memory
limits that fit the VM, secrets only as `CHANGE_ME`, and the same five event channels for every
agent."""

from __future__ import annotations

import configparser
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import yaml

from soclab.findings import Finding
from soclab.runs import RunSchemaError, parse_run

CHECK = "lab-template"
PLACEHOLDER = "CHANGE_ME"
LAB_IP = "10.10.56.40"

SPLUNK_IP = "10.10.56.30"
INDEX = "soclab"

COMPOSE = "lab/elastic/docker-compose.yml"
ENV_EXAMPLE = "lab/elastic/.env.example"
ELASTIC_AGENT = "lab/elastic/elastic-agent.yml.example"
SPLUNK_INPUTS = "lab/splunk/inputs.conf"
SPLUNK_OUTPUTS = "lab/splunk/outputs.conf.example"
SPLUNK_INDEXES = "lab/splunk/indexes.conf"
WAZUH_LOCALFILE = "lab/wazuh/agent-localfile.xml"
WAZUH_LOGALL = "lab/wazuh/manager-logall.xml"
DEFENDER_SCRIPT = "lab/victim/defender-lab-mode.ps1"
WORDLIST = "lab/kali/wordlist.txt"
RUN_EXAMPLE = "lab/run.yaml.example"
VICTIM_SCRIPTS = (
    "lab/victim/audit-policy.ps1",
    "lab/victim/powershell-logging.ps1",
    DEFENDER_SCRIPT,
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
WORDLIST_SIZE = 20  # A2: the burst rule needs >= 10 failures; the password is appended last
WORD = re.compile(r"[a-z]{3,12}")
ROUTE_GUARD = "Get-NetRoute -DestinationPrefix '0.0.0.0/0'"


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


def defender_script_problems(text: str) -> list[str]:
    """Defender lab mode additionally refuses to run while the victim has a default route
    (PLAN.md D16: only on VMnet10, NAT disconnected)."""
    problems = victim_script_problems(text)
    if ROUTE_GUARD not in text:
        problems.append("missing the guard that refuses to run while a default route exists")
    return problems


def _channel_problems(found: list[str]) -> list[str]:
    problems = [f"channel `{name}` is missing" for name in CHANNELS if name not in found]
    problems.extend(f"unexpected channel `{name}`" for name in found if name not in CHANNELS)
    problems.extend(
        f"channel `{name}` is listed twice" for name in sorted(set(found)) if found.count(name) > 1
    )
    return problems


def _conf(text: str) -> configparser.ConfigParser | None:
    """A Splunk .conf file: `[stanza]` sections of `key = value` lines, `#` comments."""
    parser = configparser.ConfigParser(
        interpolation=None, delimiters=("=",), comment_prefixes=("#",), strict=True
    )
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # Splunk keys are case-sensitive
    try:
        parser.read_string(text)
    except configparser.Error:
        return None
    return parser


def splunk_inputs_problems(text: str) -> list[str]:
    """Universal Forwarder inputs: the five channels, each enabled, as XML, into `soclab`."""
    conf = _conf(text)
    if conf is None:
        return ["not a valid Splunk .conf file"]
    prefix = "WinEventLog://"
    stanzas = [name for name in conf.sections() if name.startswith(prefix)]
    problems = _channel_problems([name[len(prefix) :] for name in stanzas])
    for name in stanzas:
        section = conf[name]
        if section.get("disabled") not in {"0", "false"}:
            problems.append(f"[{name}] must have `disabled = 0`")
        if section.get("renderXml") != "true":
            problems.append(f"[{name}] must have `renderXml = true`")
        if section.get("index") != INDEX:
            problems.append(f"[{name}] must have `index = {INDEX}`")
    return problems


def splunk_outputs_problems(text: str) -> list[str]:
    """Universal Forwarder output: only the Splunk VM's receiving port on VMnet10."""
    conf = _conf(text)
    if conf is None:
        return ["not a valid Splunk .conf file"]
    group = conf.get("tcpout", "defaultGroup", fallback=None)
    if group is None or not conf.has_section(f"tcpout:{group}"):
        return ["[tcpout] defaultGroup must name a [tcpout:<group>] stanza"]
    if conf.get(f"tcpout:{group}", "server", fallback=None) != f"{SPLUNK_IP}:9997":
        return [f"[tcpout:{group}] server must be {SPLUNK_IP}:9997"]
    return []


def splunk_indexes_problems(text: str) -> list[str]:
    conf = _conf(text)
    if conf is None:
        return ["not a valid Splunk .conf file"]
    if not conf.has_section(INDEX):
        return [f"no [{INDEX}] index stanza"]
    return [
        f"[{INDEX}] must set `{key}`"
        for key in ("homePath", "coldPath", "thawedPath")
        if not conf.get(INDEX, key, fallback="")
    ]


def parse_wazuh_xml(text: str) -> ElementTree.Element | None:
    """Wazuh configuration and rule files may have several top-level elements, so they are
    parsed inside a synthetic root. DOCTYPE and ENTITY declarations are refused before parsing
    (no entity expansion)."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        # Safe here: DOCTYPE and ENTITY declarations were refused above.
        return ElementTree.fromstring(f"<soclab-root>{text}</soclab-root>")
    except ElementTree.ParseError:
        return None


def wazuh_localfile_problems(text: str) -> list[str]:
    """Wazuh agent: the five channels as `eventchannel` localfile blocks."""
    root = parse_wazuh_xml(text)
    if root is None:
        return ["not well-formed XML, or it declares a DOCTYPE or ENTITY"]
    found: list[str] = []
    problems: list[str] = []
    for block in root.iter("localfile"):
        location = (block.findtext("location") or "").strip()
        if (block.findtext("log_format") or "").strip() != "eventchannel":
            problems.append(f"localfile `{location}` must use log_format eventchannel")
        found.append(location)
    return _channel_problems(found) + problems


def wazuh_logall_problems(text: str) -> list[str]:
    """Wazuh manager: `logall_json` on inside `global`, so archives.json keeps every event."""
    root = parse_wazuh_xml(text)
    if root is None:
        return ["not well-formed XML, or it declares a DOCTYPE or ENTITY"]
    values = [(node.text or "").strip() for node in root.iter("logall_json")]
    in_global = [node for node in root.iter("global") if node.find("logall_json") is not None]
    if values != ["yes"] or not in_global:
        return ["must set <logall_json>yes</logall_json> once, inside <global>"]
    return []


def elastic_agent_problems(text: str) -> list[str]:
    """Standalone Elastic Agent: TLS to the Elastic VM, API key only as a placeholder, the five
    channels as winlog streams."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return ["not valid YAML"]
    if not isinstance(data, dict):
        return ["not a YAML mapping"]
    problems: list[str] = []
    output = (data.get("outputs") or {}).get("default") or {}
    hosts = output.get("hosts") or []
    if not hosts or any(not str(host).startswith(f"https://{LAB_IP}:") for host in hosts):
        problems.append(f"output hosts must all be https://{LAB_IP}:...")
    if output.get("api_key") != PLACEHOLDER:
        problems.append(f"output api_key must be exactly {PLACEHOLDER}")
    if not output.get("ssl.certificate_authorities"):
        problems.append("output must trust the lab CA (ssl.certificate_authorities)")
    names = [
        str(stream.get("name"))
        for item in data.get("inputs") or []
        if isinstance(item, dict) and item.get("type") == "winlog"
        for stream in item.get("streams") or []
        if isinstance(stream, dict)
    ]
    return problems + _channel_problems(names)


def wordlist_problems(text: str) -> list[str]:
    """The Kali word list (A2): 20 generic lower-case words, one per line, no duplicates. The lab
    password is never in it; the owner appends it on Kali at run time."""
    if not text.endswith("\n"):
        return ["must end with a newline, so the appended password starts its own line"]
    words = text[:-1].split("\n")
    problems: list[str] = []
    if len(words) != WORDLIST_SIZE:
        problems.append(f"must have exactly {WORDLIST_SIZE} lines")
    bad = [number for number, word in enumerate(words, start=1) if WORD.fullmatch(word) is None]
    problems.extend(f"line {number}: not a generic lower-case word" for number in bad)
    if len(set(words)) != len(words):
        problems.append("words must be unique")
    return problems


def run_example_problems(text: str) -> list[str]:
    """`lab/run.yaml.example` must load with the run schema (PLAN.md Phase 2 tests)."""
    try:
        parse_run(text)
    except RunSchemaError as error:
        return [f"does not pass the run schema: {problem}" for problem in error.problems]
    return []


def _read(root: Path, path: str) -> str | None:
    file = root / path
    return file.read_text(encoding="utf-8") if file.is_file() else None


def _findings(path: str, problems: list[str]) -> list[Finding]:
    return [Finding(path, 0, CHECK, problem) for problem in problems]


# Templates checked on their own text; the compose file and .env.example are checked together.
SINGLE_CHECKS: dict[str, Callable[[str], list[str]]] = {
    ELASTIC_AGENT: elastic_agent_problems,
    SPLUNK_INPUTS: splunk_inputs_problems,
    SPLUNK_OUTPUTS: splunk_outputs_problems,
    SPLUNK_INDEXES: splunk_indexes_problems,
    WAZUH_LOCALFILE: wazuh_localfile_problems,
    WAZUH_LOGALL: wazuh_logall_problems,
    **dict.fromkeys(VICTIM_SCRIPTS, victim_script_problems),
    DEFENDER_SCRIPT: defender_script_problems,
    WORDLIST: wordlist_problems,
    RUN_EXAMPLE: run_example_problems,
}


def check_lab_templates(root: Path) -> list[Finding]:
    texts = {path: _read(root, path) for path in (COMPOSE, ENV_EXAMPLE, *SINGLE_CHECKS)}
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
    for path, checker in SINGLE_CHECKS.items():
        text = texts[path]
        if text is not None:
            findings.extend(_findings(path, checker(text)))
    return findings
