"""The ATT&CK Navigator layer (PLAN.md D25), generated from the mapping: the score of a technique is
the number of SIEMs in which it was `detected`, and the comment gives the outcome per SIEM."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from soclab.findings import Finding
from soclab.ids import Siem
from soclab.mapping import MAPPING_PATH, LabMapping, Outcome, Technique, parse_mapping

CHECK = "navigator"
LAYER_PATH = "navigator/soc-home-lab.layer.json"
LAYER_FORMAT = "4.5"
NAVIGATOR = "5.3.2"  # required by the layer format; the version that the layer was written for
REPOSITORY = "https://github.com/Cosmos0560/soc-home-lab"
COLOURS = ("#e8746a", "#f2b56b", "#f3e27a", "#7fc97f")  # detected in 0, 1, 2 and 3 SIEMs


class NavigatorError(Exception):
    """The layer cannot be written."""


def _technique(entry: Technique) -> dict[str, Any]:
    outcomes = {siem: entry.runs[siem].outcome for siem in Siem}
    item: dict[str, Any] = {
        "techniqueID": entry.technique,
        "score": sum(outcome is Outcome.DETECTED for outcome in outcomes.values()),
        "comment": ", ".join(
            f"{siem.value}: {outcome.value}" for siem, outcome in outcomes.items()
        ),
        "enabled": True,
        "metadata": [{"name": "procedure", "value": entry.procedure.runbook}],
    }
    if entry.writeup is not None:
        item["metadata"].append({"name": "write-up", "value": entry.writeup})
        item["links"] = [{"label": "write-up", "url": f"{REPOSITORY}/blob/main/{entry.writeup}"}]
    return item


def layer(mapping: LabMapping) -> str:
    """The layer file: one entry per technique, and its parent opened so that it can be seen."""
    versions = {"navigator": NAVIGATOR, "layer": LAYER_FORMAT}
    if mapping.attack_version is not None:
        versions["attack"] = mapping.attack_version
    entries = sorted(mapping.techniques, key=lambda item: item.technique)
    parents = sorted({entry.technique.partition(".")[0] for entry in entries})
    data = {
        "name": "soc-home-lab",
        "description": "Detections tested by a real run in Wazuh, Splunk and Elastic. "
        "The score is the number of SIEMs that detected the technique.",
        "domain": mapping.attack_domain,
        "versions": versions,
        "filters": {"platforms": ["Windows"]},
        "sorting": 0,
        "hideDisabled": False,
        "techniques": [
            *({"techniqueID": parent, "showSubtechniques": True} for parent in parents),
            *(_technique(entry) for entry in entries),
        ],
        "gradient": {"colors": list(COLOURS), "minValue": 0, "maxValue": len(Siem)},
        "legendItems": [
            {"label": f"detected in {count} of {len(Siem)} SIEMs", "color": colour}
            for count, colour in enumerate(COLOURS)
        ],
    }
    return json.dumps(data, indent=2) + "\n"


def _mapping(root: Path) -> LabMapping | None:
    file = root / MAPPING_PATH
    return parse_mapping(file.read_text(encoding="utf-8"))[0] if file.is_file() else None


def write_layer(root: Path) -> None:
    mapping = _mapping(root)
    if mapping is None:
        raise NavigatorError(f"{MAPPING_PATH} is missing or not valid")
    file = root / LAYER_PATH
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(layer(mapping), "utf-8", newline="\n")


def check_layer(root: Path) -> list[Finding]:
    mapping = _mapping(root)
    if mapping is None or not mapping.techniques:
        return []  # nothing to show, or the mapping check reports why
    file = root / LAYER_PATH
    if not file.is_file():
        return [Finding(LAYER_PATH, 0, CHECK, "missing: run `python -m soclab navigator`")]
    if file.read_text(encoding="utf-8") != layer(mapping):
        return [Finding(LAYER_PATH, 0, CHECK, "out of date: run `python -m soclab navigator`")]
    return []
