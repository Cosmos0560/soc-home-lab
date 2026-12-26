"""Identifier forms used across the repository (PLAN.md D8, D25; CLAUDE.md section 6.4)."""

from __future__ import annotations

import re
from enum import StrEnum

TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
ATOMIC_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
GIT_COMMIT = re.compile(r"[0-9a-f]{40}")
TECHNIQUE_KEY = re.compile(r"(t\d{4}(?:-\d{3})?)-[a-z0-9]+(?:-[a-z0-9]+)*")
RUN_ID = re.compile(r"R-(T\d{4}(?:\.\d{3})?)-(wazuh|splunk|elastic)-\d{8}T\d{4}Z")

# Custom Wazuh rules may use 100000-120000; this project uses one block of it (CLAUDE.md 6.3).
WAZUH_ID_MIN = 100100
WAZUH_ID_MAX = 100199

# Enterprise ATT&CK tactic short names. The owner confirms them against the ATT&CK version the
# mapping names (PLAN.md D25, Phase 6); a change there is a change here. `stealth` and
# `defense-impairment` replace `defense-evasion`, as in the pinned atomics index (P3-2): keeping the
# old name would let an outdated tag pass.
ENTERPRISE_TACTICS = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "stealth",
        "defense-impairment",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)


class Siem(StrEnum):
    WAZUH = "wazuh"
    SPLUNK = "splunk"
    ELASTIC = "elastic"


def is_technique_id(value: str) -> bool:
    return TECHNIQUE_ID.fullmatch(value) is not None


def is_atomic_guid(value: str) -> bool:
    return ATOMIC_GUID.fullmatch(value) is not None


def is_git_commit(value: str) -> bool:
    return GIT_COMMIT.fullmatch(value) is not None


def is_wazuh_custom_id(value: int) -> bool:
    return WAZUH_ID_MIN <= value <= WAZUH_ID_MAX


def key_matches_technique(key: str, technique: str) -> bool:
    """`t1110-001-smb-password-guessing` belongs to `T1110.001`: the key starts with the
    technique ID in lower case, the dot written as a hyphen."""
    match = TECHNIQUE_KEY.fullmatch(key)
    return match is not None and match.group(1) == technique.lower().replace(".", "-")


def run_id_matches(run_id: str, technique: str, siem: Siem) -> bool:
    match = RUN_ID.fullmatch(run_id)
    return match is not None and match.group(1) == technique and match.group(2) == siem.value
