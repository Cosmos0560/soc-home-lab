"""The sanitizer (PLAN.md D18): the owner's JSON exports in `inbox/` become redacted, deterministic
JSONL in `evidence/`, PNG screenshots lose every chunk that is not part of the picture, and each
output file is listed with its hashes in `evidence/MANIFEST.yaml`.

Every string value passes, in order: the local denylist, email addresses, Windows profile paths,
domain SIDs (the RID is kept), machine GUIDs, the machine part of Sysmon process GUIDs, IPv6 and
IPv4 addresses outside the policy's kept networks (A8), MAC addresses, and host and user names
outside the lab allowlist. Names found in host and user fields become numbered pseudonyms,
consistent within one run, and are then replaced wherever else they appear. A final check
re-runs the patterns and the hygiene checks on the output, and an independent one searches it for
the identifiers read directly from the input's structured fields; either refuses to write if
anything is left. No message names a value it found: messages give file, line, field kind and
counts."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from soclab import __version__
from soclab.denylist import Denylist, load_denylist
from soclab.hygiene import ALLOWED_PROFILE_NAMES, EMAIL, PROFILE_PATHS, check_text, starts
from soclab.ids import Siem
from soclab.png import MAX_PNG_BYTES, PngError, strip
from soclab.policy import Policy, PolicyError, load_policy
from soclab.runs import RunSchemaError, dump_run, parse_run

EVIDENCE_DIR = "evidence"
MANIFEST_PATH = "evidence/MANIFEST.yaml"
MANIFEST_SCHEMA = 1
RUN_FILE = "run.yaml"
EVENT_SUFFIXES = (".json", ".jsonl", ".ndjson")
MAX_EVENTS = 100
# The extra run with Defender on (PLAN.md D16) has its own folder beside the SIEM's normal run.
DEFENDER_ON = "-defender-on"
SCREENSHOT = re.compile(r"\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.png")
MAX_JSONL_BYTES = 256 * 1024

# Left boundaries come from `starts`, which also accepts a literal escape (`\\n`) before the value.
# The SID and the GUID field names have no boundary at all: they are distinctive enough, and a
# boundary can only make them miss something.
SID = re.compile(r"(?i)S-1-5-21-\d+-\d+-\d+(?:-(\d+))?")
MAC = re.compile(
    starts("[0-9A-Fa-f:-]") + r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
)
IPV4 = re.compile(starts(r"[\d.]") + r"(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
IPV6 = re.compile(
    starts(r"[\w:.%]")
    + r"[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*(?:%[0-9A-Za-z_-]+)?(?![\w:%])"
)
GUID = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
ANY_GUID = re.compile(GUID)
# A field name followed by its value inside a raw string (XML `Name='ProcessGuid'>{...`, JSON
# text `"processGuid":"{...`): the separator is up to 8 quote, colon, equals, bracket or space.
_SEPARATOR = r"([\\\"'\s:=>]{1,8})"
PROCESS_GUID_TEXT = re.compile(
    r"(?i)(?:process|logon)_?guid" + _SEPARATOR + r"(\{?)([0-9a-f]{8})"
    r"(?=-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
MACHINE_GUID_TEXT = re.compile(r"(?i)machine_?guid" + _SEPARATOR + r"(\{?)" + GUID)
LEADING_MACHINE_PART = re.compile(r"^(\{?)([0-9A-Fa-f]{8})(?=-[0-9A-Fa-f]{4}-)")
# For the independent check: whole field values, and the field names (letters only) to trust.
WHOLE_GUID = re.compile(r"\{?([0-9A-Fa-f]{8})(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?")
WHOLE_SID = re.compile(r"(?i)\{?S-1-5-21-(\d+-\d+-\d+)(?:-\d+)?\}?")
GUID_KEYS = ("processguid", "entityid", "machineguid")
XML_COMPUTER = re.compile(r"<Computer>([^<]{1,255})</Computer>")
XML_DATA = re.compile(r"<Data Name=['\"]([A-Za-z]+)['\"]>([^<]{1,255})</Data>")


class SanitizeError(Exception):
    """The run cannot be sanitized; the message never contains a value from the input."""


@dataclass(frozen=True, slots=True)
class OutputFile:
    path: str  # repository-relative POSIX path
    sha256: str
    source_sha256: str
    events: int
    redactions: dict[str, int]


@dataclass(slots=True)
class Pseudonyms:
    """Numbered stand-ins, consistent within one run."""

    names: dict[str, str] = field(default_factory=dict)  # casefolded name -> pseudonym
    addresses: dict[str, str] = field(default_factory=dict)
    machine_parts: dict[str, str] = field(default_factory=dict)
    counters: Counter[str] = field(default_factory=Counter)

    def _next(self, kind: str) -> str:
        self.counters[kind] += 1
        return f"REDACTED_{kind}_{self.counters[kind]}"

    def name(self, kind: str, value: str) -> str:
        key = value.casefold()
        if key not in self.names:
            self.names[key] = self._next(kind)
        return self.names[key]

    def address(self, value: str) -> str:
        if value not in self.addresses:
            self.addresses[value] = self._next("IP")
        return self.addresses[value]

    def machine_part(self, value: str) -> str:
        key = value.casefold()
        if key not in self.machine_parts:
            self.machine_parts[key] = self._next("M")
        return self.machine_parts[key]


def _walk(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every string in a JSON value with its key path (list items share the list's path)."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk(item, (*path, str(key)))
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, path)
    elif isinstance(value, str):
        yield path, value


class Redactor:
    """Applies the policy to the strings of one run."""

    def __init__(self, policy: Policy, denylist: Denylist | None, siem: Siem) -> None:
        self.policy = policy
        self.denylist = (
            [re.compile(re.escape(term), re.IGNORECASE) for term in denylist.terms]
            if denylist
            else []
        )
        self.drop = policy.drop_fields(siem)
        self.pseudonyms = Pseudonyms()
        self.counts: Counter[str] = Counter()
        self._names: re.Pattern[str] | None = None

    # -- discovery: private host and user names --------------------------------------------------
    def _skip(self, value: str) -> bool:
        """Values that are not names (empty, numbers, SIDs, addresses) or are allowed."""
        return (
            not value
            or value.isdigit()
            or value.upper().startswith("S-1-")
            or self._is_address(value)
            or self.policy.allows_name(value)
        )

    def _register(self, kind: str, raw: str) -> None:
        value = raw.strip()
        if kind == "USER" and "\\" in value:
            # Wazuh's decoded fields keep the JSON escape, so the separator can be doubled.
            *domains, value = re.split(r"\\+", value)
            for domain in domains:
                self._register("HOST", domain)
        value = value.removesuffix("$")
        candidates = [value]
        if kind == "HOST" and "." in value and not self._is_address(value):
            candidates.append(value.split(".", 1)[0])
        for candidate in candidates:
            if not self._skip(candidate):
                self.pseudonyms.name(kind, candidate)

    @staticmethod
    def _is_address(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True

    def discover(self, events: list[dict[str, Any]]) -> None:
        hosts, users = self.policy.fields["host"], self.policy.fields["user"]
        for event in events:
            for path, text in _walk(event):
                if hosts.matches(path):
                    self._register("HOST", text)
                elif users.matches(path):
                    self._register("USER", text)
                for match in XML_COMPUTER.finditer(text):
                    self._register("HOST", match.group(1))
                for match in XML_DATA.finditer(text):
                    name = (match.group(1),)
                    if hosts.matches(name):
                        self._register("HOST", match.group(2))
                    elif users.matches(name):
                        self._register("USER", match.group(2))
        names = sorted(self.pseudonyms.names, key=lambda name: (-len(name), name))
        if names:
            alternation = "|".join(re.escape(name) for name in names)
            self._names = re.compile(
                starts(r"[\w-]") + rf"(?:{alternation})(?![\w-])", re.IGNORECASE
            )

    # -- redaction -------------------------------------------------------------------------------
    def _sub(
        self,
        kind: str,
        pattern: re.Pattern[str],
        text: str,
        replace: Callable[[re.Match[str]], str],
    ) -> str:
        result, count = pattern.subn(replace, text)
        self.counts[kind] += count
        return result

    def _profile(self, match: re.Match[str]) -> str:
        name = match.group(1)
        if name.casefold() in ALLOWED_PROFILE_NAMES or name.startswith(("%", "$")):
            return match.group(0)
        self.counts["profile_path"] += 1
        return match.group(0)[: match.start(1) - match.start(0)] + "REDACTED_USER"

    def _ipv6(self, match: re.Match[str]) -> str:
        candidate = match.group(0)
        # A sentence may end right after the address; the zone (`%12`) identifies nothing.
        text = candidate.rstrip(".").partition("%")[0]
        try:
            address = ipaddress.IPv6Address(text)
        except ValueError:
            return candidate
        if self.policy.keeps_address(address):
            return candidate
        self.counts["ip"] += 1
        # An IPv4-mapped address gets the same pseudonym as the plain IPv4 address.
        key = str(address.ipv4_mapped) if address.ipv4_mapped else address.compressed
        return self.pseudonyms.address(key) + candidate[len(text) :]  # zone and dots stay

    def _ipv4(self, match: re.Match[str]) -> str:
        try:
            address = ipaddress.IPv4Address(match.group(0))
        except ValueError:
            return match.group(0)
        if self.policy.keeps_address(address):
            return match.group(0)
        self.counts["ip"] += 1
        return self.pseudonyms.address(address.compressed)

    def _process_guid_text(self, match: re.Match[str]) -> str:
        head = match.group(0)[: match.start(3) - match.start(0)]
        return head + self.pseudonyms.machine_part(match.group(3))

    def redact(self, text: str, path: tuple[str, ...]) -> str:
        for pattern in self.denylist:
            text = self._sub("denylist", pattern, text, lambda _: "REDACTED_TERM")
        text = self._sub("email", EMAIL, text, lambda _: "REDACTED_EMAIL")
        for pattern in PROFILE_PATHS:
            text = pattern.sub(self._profile, text)
        text = self._sub("sid", SID, text, _sid)
        if self.policy.fields["machine_guid"].matches(path):
            text = self._sub("machine_guid", ANY_GUID, text, lambda _: "REDACTED_GUID")
        text = self._sub("machine_guid", MACHINE_GUID_TEXT, text, _machine_guid_text)
        if self.policy.fields["process_guid"].matches(path):
            text = self._sub(
                "process_guid",
                LEADING_MACHINE_PART,
                text,
                lambda m: m.group(1) + self.pseudonyms.machine_part(m.group(2)),
            )
        text = self._sub("process_guid", PROCESS_GUID_TEXT, text, self._process_guid_text)
        text = IPV6.sub(self._ipv6, text)
        text = IPV4.sub(self._ipv4, text)
        text = self._sub("mac", MAC, text, lambda _: "REDACTED_MAC")
        if self._names is not None:
            text = self._sub(
                "name", self._names, text, lambda m: self.pseudonyms.names[m.group(0).casefold()]
            )
        return text

    def _key(self, key: str) -> str:
        for pattern in self.denylist:
            key = self._sub("denylist", pattern, key, lambda _: "REDACTED_TERM")
        return key

    def clean(self, value: Any, path: tuple[str, ...] = ()) -> Any:
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, item in value.items():
                child = (*path, str(key))
                if self.drop.matches(child):
                    self.counts["dropped_field"] += 1
                    continue
                result[self._key(str(key))] = self.clean(item, child)
            return result
        if isinstance(value, list):
            return [self.clean(item, path) for item in value]
        if isinstance(value, str):
            return self.redact(value, path)
        return value

    # -- the final check --------------------------------------------------------------------------
    def residue(self, value: Any) -> list[str]:
        """Kinds of identifying data still present in `value` (an empty list is the goal)."""
        found: set[str] = set()
        for _, text in _walk(value):
            if any(pattern.search(text) for pattern in self.denylist):
                found.add("denylist term")
            if SID.search(text):
                found.add("domain SID")
            if MAC.search(text):
                found.add("MAC address")
            if self._names is not None and self._names.search(text):
                found.add("host or user name")
            for match in IPV4.finditer(text):
                if self._unkept(match.group(0), ipaddress.IPv4Address):
                    found.add("address")
            for match in IPV6.finditer(text):
                if self._unkept(match.group(0).rstrip(".").split("%", 1)[0], ipaddress.IPv6Address):
                    found.add("address")
        return sorted(found)

    def _unkept(
        self, text: str, kind: type[ipaddress.IPv4Address] | type[ipaddress.IPv6Address]
    ) -> bool:
        try:
            address = kind(text)
        except ValueError:
            return False
        return not self.policy.keeps_address(address)


@dataclass(frozen=True, slots=True)
class KnownIdentifiers:
    """The victim's identifiers, read from whole field values of the raw input. The final check
    searches the output for them as plain text, so a gap in the redaction patterns or in the
    policy's field lists (which `Redactor.residue` shares) cannot hide a leak from it."""

    machine_parts: frozenset[str]  # first group of a Sysmon GUID, lower case
    sid_bases: frozenset[str]  # `<a>-<b>-<c>` of a domain SID

    @classmethod
    def read(cls, events: list[dict[str, Any]]) -> KnownIdentifiers:
        machine_parts: set[str] = set()
        sid_bases: set[str] = set()
        for event in events:
            for path, text in _walk(event):
                key = re.sub(r"[^a-z]", "", path[-1].casefold()) if path else ""
                if key.endswith(GUID_KEYS) and (match := WHOLE_GUID.fullmatch(text.strip())):
                    machine_parts.add(match.group(1).casefold())
                if match := WHOLE_SID.fullmatch(text.strip()):
                    sid_bases.add(match.group(1))
        # An all-zero GUID means "no logon session"; it identifies nothing.
        return cls(frozenset(machine_parts - {"0" * 8}), frozenset(sid_bases))

    def found_in(self, text: str) -> list[str]:
        folded = text.casefold()
        kinds = (("machine part", self.machine_parts), ("domain SID base", self.sid_bases))
        return [kind for kind, values in kinds if any(value in folded for value in values)]


def _sid(match: re.Match[str]) -> str:
    rid = match.group(1)
    return "S-1-5-21-REDACTED" + (f"-{rid}" if rid else "")


def _machine_guid_text(match: re.Match[str]) -> str:
    # Keep the field name, separator and opening brace; a closing brace stays where it is.
    return match.group(0)[: match.end(2) - match.start(0)] + "REDACTED_GUID"


# -- reading exports -------------------------------------------------------------------------------
def _unwrap(item: Any) -> Any:
    """Splunk's JSON export wraps each event as {"preview": ..., "result": {...}}."""
    if isinstance(item, dict) and "preview" in item and isinstance(item.get("result"), dict):
        return item["result"]
    return item


def read_events(name: str, data: bytes) -> list[dict[str, Any]]:
    """Events from one export: a JSON array, an Elasticsearch `_search` response, one JSON
    object, or JSON lines (Wazuh `jq -c`, Splunk export)."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SanitizeError(f"{name}: not UTF-8") from None
    if not text.strip():
        return []
    items: list[Any]
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        items = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                raise SanitizeError(f"{name}: line {number} is not JSON") from None
    else:
        if isinstance(value, list):
            items = value
        elif (
            isinstance(value, dict)
            and isinstance(value.get("hits"), dict)
            and isinstance(value["hits"].get("hits"), list)
        ):
            items = [
                hit.get("_source", hit) if isinstance(hit, dict) else hit
                for hit in value["hits"]["hits"]
            ]
        else:
            items = [value]
    events = [_unwrap(item) for item in items]
    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            raise SanitizeError(f"{name}: item {index} is not a JSON object")
    return events


def _jsonl(events: list[dict[str, Any]]) -> bytes:
    lines = [
        json.dumps(event, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        for event in events
    ]
    return ("".join(line + "\n" for line in lines)).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- the run ---------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _Plan:
    siem: Siem
    out_relative: str
    run_text: str
    run_source: bytes
    event_files: tuple[tuple[str, bytes], ...]
    screenshots: tuple[tuple[str, bytes], ...]


def _plan(root: Path, source: Path, out: Path, denylist: Denylist | None) -> _Plan:
    source = source.resolve()
    if not source.is_dir():
        raise SanitizeError("the source is not a folder")
    key, folder = source.parent.name, source.name
    siem = next((s for s in Siem if s.value == folder.removesuffix(DEFENDER_ON)), None)
    if siem is None:
        raise SanitizeError(
            "the source folder must be <technique-key>/<siem> with siem wazuh, splunk or elastic"
        )
    expected = (root / EVIDENCE_DIR / key / folder).resolve()
    if out.resolve() != expected:
        raise SanitizeError(
            f"--out must be {EVIDENCE_DIR}/<technique-key>/{folder} for this source"
        )
    files = sorted(path for path in source.iterdir() if path.is_file())
    if denylist is not None and any(denylist.first_term(path.name) for path in files):
        raise SanitizeError("a file name in the source contains a denylist term; rename it")
    run_source: bytes | None = None
    events: list[tuple[str, bytes]] = []
    screenshots: list[tuple[str, bytes]] = []
    stems: set[str] = set()
    for path in files:
        if path.name == RUN_FILE:
            run_source = path.read_bytes()
        elif path.suffix.lower() in EVENT_SUFFIXES:
            if path.stem in stems:
                raise SanitizeError(f"{path.name}: two exports would both become {path.stem}.jsonl")
            stems.add(path.stem)
            events.append((path.name, path.read_bytes()))
        elif path.suffix.lower() == ".png":
            if not SCREENSHOT.fullmatch(path.name):
                raise SanitizeError(f"{path.name}: a screenshot is named NN-<slug>.png")
            screenshots.append((path.name, path.read_bytes()))
        else:
            raise SanitizeError(f"a file of type '{path.suffix or 'none'}' is not supported")
    if run_source is None:
        raise SanitizeError(f"{RUN_FILE} is missing from the source")
    try:
        run_text = run_source.decode("utf-8-sig")
        record = parse_run(run_text)
    except UnicodeDecodeError:
        raise SanitizeError(f"{RUN_FILE}: not UTF-8") from None
    except RunSchemaError as error:
        raise SanitizeError(f"{RUN_FILE}: " + "; ".join(error.problems)) from None
    if record.siem is not siem or record.technique_key != key:
        raise SanitizeError(f"{RUN_FILE}: `technique_key` and `siem` must match the source folder")
    if folder.endswith(DEFENDER_ON) == dict(record.checklist)["defender_lab_mode"]:
        raise SanitizeError(
            f"{RUN_FILE}: `defender_lab_mode` is false exactly in a folder <siem>{DEFENDER_ON}"
        )
    return _Plan(
        siem,
        f"{EVIDENCE_DIR}/{key}/{folder}",
        run_text,
        run_source,
        tuple(events),
        tuple(screenshots),
    )


def _load_manifest(root: Path) -> dict[str, Any]:
    file = root / MANIFEST_PATH
    if not file.is_file():
        return {"schema": MANIFEST_SCHEMA, "files": {}}
    try:
        data = yaml.safe_load(file.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        data = None
    if (
        not isinstance(data, dict)
        or data.get("schema") != MANIFEST_SCHEMA
        or not isinstance(data.get("files"), dict)
    ):
        raise SanitizeError(f"{MANIFEST_PATH} is not a manifest this version can update")
    return data


def sanitize(root: Path, source: Path, out: Path) -> list[OutputFile]:
    """Sanitize one run folder into `evidence/<key>/<siem>/` and update the manifest."""
    try:
        policy = load_policy(root)
    except PolicyError as error:
        raise SanitizeError("sanitize/policy.yaml: " + "; ".join(error.problems)) from None
    denylist = load_denylist(root)
    plan = _plan(root, source, out, denylist)
    redactor = Redactor(policy, denylist, plan.siem)
    parsed = [(name, data, read_events(name, data)) for name, data in plan.event_files]
    for name, _, events in parsed:
        if len(events) > MAX_EVENTS:
            raise SanitizeError(f"{name}: more than {MAX_EVENTS} events; narrow the export")
    everything = [event for _, _, events in parsed for event in events]
    redactor.discover(everything)
    known = KnownIdentifiers.read(everything)

    outputs: dict[str, tuple[bytes, bytes, int, Counter[str]]] = {}
    for name, data, events in parsed:
        before = Counter(redactor.counts)
        cleaned = [redactor.clean(event) for event in events]
        _verify(redactor, known, f"{plan.out_relative}/{Path(name).stem}.jsonl", cleaned)
        body = _jsonl(cleaned)
        if len(body) > MAX_JSONL_BYTES:
            raise SanitizeError(
                f"{name}: the sanitized file is larger than 256 KiB; narrow the export"
            )
        outputs[f"{Path(name).stem}.jsonl"] = (body, data, len(events), redactor.counts - before)
    for name, data in plan.screenshots:
        outputs[name] = _screenshot(name, data)
    before = Counter(redactor.counts)
    run_data = redactor.clean(yaml.safe_load(plan.run_text))
    _verify(redactor, known, f"{plan.out_relative}/{RUN_FILE}", run_data)
    run_body = dump_run(run_data)
    try:
        parse_run(run_body)
    except RunSchemaError:
        raise SanitizeError(
            f"{RUN_FILE}: no longer passes the run schema after redaction"
        ) from None
    outputs[RUN_FILE] = (run_body.encode("utf-8"), plan.run_source, 0, redactor.counts - before)
    return _write(root, plan, policy, outputs)


def _screenshot(name: str, data: bytes) -> tuple[bytes, bytes, int, Counter[str]]:
    try:
        body, dropped = strip(data)
    except PngError as error:
        raise SanitizeError(f"{name}: {error}") from None
    if len(body) > MAX_PNG_BYTES:
        raise SanitizeError(f"{name}: larger than 400 KiB; crop the screenshot")
    return body, data, 0, Counter({"png_chunk": dropped})


def _verify(redactor: Redactor, known: KnownIdentifiers, path: str, value: Any) -> None:
    kinds = redactor.residue(value)
    text = _jsonl(value).decode("ascii") if isinstance(value, list) else dump_run(value)
    kinds += sorted({f"hygiene check `{finding.check}`" for finding in check_text(path, text)})
    kinds += [f"{kind} from the input" for kind in known.found_in(text)]
    if kinds:
        raise SanitizeError(f"{path}: identifying data left after redaction ({', '.join(kinds)})")


def _write(
    root: Path,
    plan: _Plan,
    policy: Policy,
    outputs: dict[str, tuple[bytes, bytes, int, Counter[str]]],
) -> list[OutputFile]:
    manifest = _load_manifest(root)
    listed: dict[str, Any] = manifest["files"]
    prefix = plan.out_relative + "/"
    folder = root / plan.out_relative
    if folder.exists():
        for existing in sorted(folder.iterdir()):
            relative = f"{plan.out_relative}/{existing.name}"
            if relative not in listed or not existing.is_file():
                raise SanitizeError(
                    f"{plan.out_relative} has files the manifest does not list; move them away"
                )
    for relative in [path for path in listed if path.startswith(prefix)]:
        (root / relative).unlink(missing_ok=True)
        del listed[relative]
    folder.mkdir(parents=True, exist_ok=True)
    results: list[OutputFile] = []
    for name, (body, source, events, counts) in sorted(outputs.items()):
        relative = f"{plan.out_relative}/{name}"
        (root / relative).write_bytes(body)
        redactions = {kind: counts[kind] for kind in sorted(counts) if counts[kind]}
        listed[relative] = {
            "sha256": _sha256(body),
            "source_sha256": _sha256(source),
            "redactions": redactions,
            "sanitizer": __version__,
            "policy_sha256": policy.sha256,
        }
        results.append(OutputFile(relative, _sha256(body), _sha256(source), events, redactions))
    manifest["files"] = dict(sorted(listed.items()))
    manifest_file = root / MANIFEST_PATH
    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_file.write_bytes(
        yaml.safe_dump(manifest, sort_keys=True, default_flow_style=False).encode("utf-8")
    )
    return results
