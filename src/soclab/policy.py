"""`sanitize/policy.yaml`: what the sanitizer keeps, pseudonymizes and drops (PLAN.md D18, A8)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from soclab.findings import Finding
from soclab.ids import Siem

POLICY_PATH = "sanitize/policy.yaml"
CHECK = "policy"
SCHEMA_VERSION = 1
FIELD_KINDS = ("host", "user", "machine_guid", "process_guid")
DROP_GROUPS = ("common", *(siem.value for siem in Siem))

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class PolicyError(ValueError):
    """The policy file is missing or does not follow its schema."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = tuple(problems)


def _field_matcher(names: tuple[str, ...]) -> tuple[frozenset[str], tuple[str, ...]]:
    """Plain names match the last key; dotted names match the end of the dotted path."""
    folded = [name.casefold() for name in names]
    return (
        frozenset(name for name in folded if "." not in name),
        tuple(name for name in folded if "." in name),
    )


@dataclass(frozen=True, slots=True)
class FieldSet:
    last_keys: frozenset[str]
    dotted: tuple[str, ...]

    @classmethod
    def of(cls, names: tuple[str, ...]) -> FieldSet:
        last, dotted = _field_matcher(names)
        return cls(last, dotted)

    def matches(self, path: tuple[str, ...]) -> bool:
        """`path` is a non-empty key path: the sanitizer only asks about values under a key."""
        if path[-1].casefold() in self.last_keys:
            return True
        joined = ".".join(path).casefold()
        return any(joined == name or joined.endswith("." + name) for name in self.dotted)


@dataclass(frozen=True, slots=True)
class Policy:
    keep_networks: tuple[Network, ...]
    hosts: frozenset[str]
    users: frozenset[str]
    principals: frozenset[str]
    principal_patterns: tuple[re.Pattern[str], ...]
    fields: Mapping[str, FieldSet]
    drop: Mapping[str, FieldSet]
    sha256: str

    def keeps_address(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return any(address in network for network in self.keep_networks)

    def allows_name(self, name: str) -> bool:
        folded = name.casefold()
        if folded in self.hosts or folded in self.users or folded in self.principals:
            return True
        if folded.startswith("redacted_"):
            return True  # already a sanitizer placeholder (keeps the sanitizer idempotent)
        return any(pattern.fullmatch(name) for pattern in self.principal_patterns)

    def drop_fields(self, siem: Siem) -> FieldSet:
        common, own = self.drop["common"], self.drop[siem.value]
        return FieldSet(common.last_keys | own.last_keys, common.dotted + own.dotted)


def _names(value: object, where: str, problems: list[str]) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        problems.append(f"`{where}` must be a list of non-empty strings")
        return ()
    return tuple(value)


def _table(value: object, keys: tuple[str, ...], where: str, problems: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(keys):
        problems.append(f"`{where}` must have exactly: {', '.join(keys)}")
        return {}
    return value


def parse_policy(text: str) -> Policy:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        raise PolicyError(["not valid YAML"]) from None
    problems: list[str] = []
    top = _table(data, ("schema", "addresses", "allow", "fields", "drop"), "policy", problems)
    if not top:
        raise PolicyError(problems)
    if top["schema"] != SCHEMA_VERSION:
        problems.append(f"`schema` must be {SCHEMA_VERSION}")
    addresses = _table(top["addresses"], ("keep",), "addresses", problems)
    networks: list[Network] = []
    for entry in _names(addresses.get("keep", []), "addresses.keep", problems):
        try:
            networks.append(ipaddress.ip_network(entry))
        except ValueError:
            problems.append("`addresses.keep` has an entry that is not a network")
    allow_keys = ("hosts", "users", "principals", "principal_patterns")
    allow = _table(top["allow"], allow_keys, "allow", problems)
    names = {key: _names(allow.get(key, []), f"allow.{key}", problems) for key in allow_keys}
    patterns: list[re.Pattern[str]] = []
    for entry in names["principal_patterns"]:
        try:
            patterns.append(re.compile(entry, re.IGNORECASE))
        except re.error:
            problems.append("`allow.principal_patterns` has an invalid regular expression")
    fields = _table(top["fields"], FIELD_KINDS, "fields", problems)
    field_names = {
        kind: _names(fields.get(kind, []), f"fields.{kind}", problems) for kind in FIELD_KINDS
    }
    drop = _table(top["drop"], DROP_GROUPS, "drop", problems)
    drop_names = {
        group: _names(drop.get(group, []), f"drop.{group}", problems) for group in DROP_GROUPS
    }
    if problems:
        raise PolicyError(problems)
    return Policy(
        keep_networks=tuple(networks),
        hosts=frozenset(name.casefold() for name in names["hosts"]),
        users=frozenset(name.casefold() for name in names["users"]),
        principals=frozenset(name.casefold() for name in names["principals"]),
        principal_patterns=tuple(patterns),
        fields={kind: FieldSet.of(field_names[kind]) for kind in FIELD_KINDS},
        drop={group: FieldSet.of(drop_names[group]) for group in DROP_GROUPS},
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )


def load_policy(root: Path) -> Policy:
    file = root / POLICY_PATH
    if not file.is_file():
        raise PolicyError([f"{POLICY_PATH} is missing"])
    return parse_policy(file.read_text(encoding="utf-8"))


def check_policy(root: Path) -> list[Finding]:
    try:
        load_policy(root)
    except PolicyError as error:
        return [Finding(POLICY_PATH, 0, CHECK, problem) for problem in error.problems]
    return []
