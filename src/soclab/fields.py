"""Which fields of the queries and Wazuh rules a real event has proved (PLAN.md D6).

A query that names a field the SIEM does not have returns nothing and looks like a missed detection.
So every field of every converted query and Wazuh rule must stand in the sanitized evidence of the
field checks or of a technique run, or be listed in `pipelines/unproven-fields.yaml` with its rule
and event. An entry that the evidence proves later is a finding too, so the list only ever holds
what is still open."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from soclab.findings import Finding
from soclab.wazuh import event_id, read_rules

CHECK = "field"
UNPROVEN = "pipelines/unproven-fields.yaml"
EVIDENCE = "*/{siem}/events.jsonl"  # below evidence/

# Fields that choose a log. Their name proves little, so they are proved together with their value.
SELECTORS = frozenset({"source", "data_stream.dataset", "winlog.channel"})

_SPL_TERM = re.compile(r'(\w+)(?:=("(?:\\.|[^"\\])*"|[^\s()"]+)| IN \()')
_SPL_GROUP = re.compile(r"\| stats [^|]* by _time ([\w ]+)")
_LUCENE_REGEX = re.compile(r":/(?:\\.|[^/\\])*/")
_LUCENE_TERM = re.compile(r"([\w.]+):((?:\\.|[^\s()\\])*)")


# Fields of the log record itself, independent of the event ID: one event proves them for all.
# A field of the event data (process.executable, say) is proved only for the IDs it was seen in.
ENVELOPE = frozenset(
    {"EventCode", "Name", "index", "event.code", "winlog.provider_name", "data.win.system.eventID"}
)


class Use(NamedTuple):
    """A field that a rule needs in an event with this event ID."""

    siem: str
    field: str
    event: str
    rule: str


def spl_fields(query: str) -> dict[str, str]:
    """Field -> last plain value, for the search part and the group-by of a correlation."""
    search, _, _ = query.partition("\n|")
    quoted = re.sub(r"IN \((?:\"(?:\\.|[^\"\\])*\"|[^()\"])*\)", "IN (", search)
    found = {name: value.strip('"') for name, value in _SPL_TERM.findall(quoted)}
    for group in _SPL_GROUP.findall(query):
        found.update(dict.fromkeys(group.split(), ""))
    return found


def lucene_fields(query: str) -> dict[str, str]:
    """Field -> last plain value (empty for a regular expression)."""
    plain = _LUCENE_REGEX.sub(":", query)
    return {name: re.sub(r"\\(.)", r"\1", value) for name, value in _LUCENE_TERM.findall(plain)}


READERS = {"splunk": (".spl", spl_fields), "elastic": (".lucene", lucene_fields)}
EVENT_FIELD = {
    "splunk": "EventCode",
    "elastic": "event.code",
    "wazuh": "data.win.system.eventID",
}


def _named(field: str, value: str) -> str:
    return f"{field}={value}" if field in SELECTORS else field


def query_uses(root: Path) -> Iterator[Use]:
    """Every field of every query under `conversions/`."""
    for siem, (suffix, read) in READERS.items():
        for file in sorted((root / "conversions" / siem).glob(f"*{suffix}")):
            fields = read(file.read_text(encoding="utf-8"))
            event = fields.get(EVENT_FIELD[siem], "")
            for field, value in fields.items():
                yield Use(siem, _named(field, value), event, file.stem)


def wazuh_uses(root: Path) -> Iterator[Use]:
    """Every field of every rule under `wazuh/rules/`. In the exported alerts and archives a rule's
    field `win.x` stands under `data`."""
    rules, _ = read_rules(root)
    for rule in rules.values():
        for name in {*(field.name for field in rule.fields), *rule.same_fields}:
            yield Use("wazuh", f"data.{name}", event_id(rule, rules), str(rule.id))


def _flat(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from _flat(inner, f"{path}.{key}" if path else str(key))
    else:
        yield path, str(value)


class Proof:
    """The fields of one SIEM's events, by event ID."""

    def __init__(self, siem: str, text: str) -> None:
        self.by_event: dict[str, set[str]] = {}
        for line in text.splitlines():
            record = json.loads(line)
            for wrapper in ("result", "_source"):
                # A Splunk event can have a plain field `result`; only a mapping is a wrapper.
                if isinstance(record.get(wrapper), dict):
                    record = record[wrapper]
            values = dict(_flat(record))
            fields = set(values) | {_named(f, values[f]) for f in SELECTORS & set(values)}
            event = values.get(EVENT_FIELD[siem], "")
            self.by_event.setdefault(event, set()).update(fields)
        seen = {field for fields in self.by_event.values() for field in fields}
        self.any_event = {field for field in seen if field in ENVELOPE or "=" in field}

    def proves(self, use: Use) -> bool:
        return use.field in (self.any_event | self.by_event.get(use.event, set()))


def unproven_uses(root: Path) -> set[Use]:
    proofs: dict[str, Proof] = {}
    unproven: set[Use] = set()
    for use in (*query_uses(root), *wazuh_uses(root)):
        if use.siem not in proofs:
            files = sorted((root / "evidence").glob(EVIDENCE.format(siem=use.siem)))
            text = "".join(file.read_text(encoding="utf-8") for file in files)
            proofs[use.siem] = Proof(use.siem, text)
        if not proofs[use.siem].proves(use):
            unproven.add(use)
    return unproven


def _listed(root: Path) -> set[Use] | None:
    try:
        data = yaml.safe_load((root / UNPROVEN).read_text(encoding="utf-8"))
        return {
            Use(siem, str(entry["field"]), str(entry["event"]), str(rule))
            for siem, entries in data["unproven"].items()
            for entry in entries
            for rule in entry["rules"]
        }
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError, KeyError, TypeError):
        return None


def check_fields(root: Path) -> list[Finding]:
    """The list of unproven fields is exactly what the evidence leaves open."""
    unproven = unproven_uses(root)
    if not unproven and not (root / UNPROVEN).exists():
        return []
    listed = _listed(root)
    if listed is None:
        return [Finding(UNPROVEN, 0, CHECK, "missing, or not a list of unproven fields")]

    def show(use: Use) -> str:
        return f"{use.siem} field `{use.field}` in event {use.event} ({use.rule})"

    return [
        Finding(UNPROVEN, 0, CHECK, f"{show(use)} is neither in the evidence nor listed")
        for use in sorted(unproven - listed)
    ] + [
        Finding(UNPROVEN, 0, CHECK, f"{show(use)} is listed but proved, or not used any more")
        for use in sorted(listed - unproven)
    ]
