"""Repository hygiene (PLAN.md D19, CLAUDE.md section 6.8): no email addresses, no Windows profile
paths, no secrets or key files, no invisible or control characters, nothing from `inbox/` or
`.local/`. Messages name the check and the line, never the matched text."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath

from soclab.findings import Finding

BINARY_SUFFIXES = frozenset({".png"})
BINARY_PROBE_BYTES = 8192
LF = chr(10)


def starts(excluded: str) -> str:
    """A left boundary: no `excluded` character before the match, unless that character ends a
    literal escape. In JSON text stored inside a string (Wazuh `full_log`) a line break is the two
    characters backslash and `n`, so `\\b` sees the letter `n` glued to the value that follows."""
    return rf"(?:(?<!{excluded})|(?<=\\[bfnrt])|(?<=\\u[0-9A-Fa-f]{{4}}))"


# No left boundary on purpose: a match that starts too early only redacts more.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

# A profile directory: `<drive>:\Users\<name>`, also with forward slashes or repeated ones
# (JSON, and JSON inside JSON), `/c/Users/<name>` (Git Bash) and `/mnt/<drive>/Users/<name>` (WSL).
# A name stops at separators, whitespace, quotes and angle brackets, so the documentation
# placeholder `<name>` is not a name.
_NAME = r"([^\\/\s\"'`<>|*?:]+)"
PROFILE_PATHS = (
    re.compile(starts(r"\w") + r"[A-Za-z]:(?:\\+|/)Users(?:\\+|/)" + _NAME, re.IGNORECASE),
    re.compile(starts(r"[\w.]") + r"/(?:mnt/)?[a-z]/Users/" + _NAME, re.IGNORECASE),
)
ALLOWED_PROFILE_NAMES = frozenset({"redacted_user", "public", "default"})

# Credential formats that are never legitimate in this repository, in any file type.
_WORD = starts(r"\w")
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(_WORD + r"(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(_WORD + r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})")),
    ("Slack token", re.compile(_WORD + r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(_WORD + r"AIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live key", re.compile(_WORD + r"[sr]k_live_[0-9A-Za-z]{16,}")),
    ("JSON web token", re.compile(_WORD + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")),
)

# `password: value` style assignments, only in configuration-like files: in Python the right-hand
# side is an expression, not a literal, and the specific patterns above still apply.
ASSIGNMENT_SUFFIXES = frozenset(
    {".yml", ".yaml", ".conf", ".ini", ".cfg", ".json", ".toml", ".env", ".txt", ".md", ".xml"}
    | {".ps1", ".sh", ".example", ".properties"}
)
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b[\w-]*(?:password|passwd|passphrase|secret|api[_-]?key|token|encryptionkey)\b"
    r"\s*[:=]\s*[\"']?([^\s\"',;#]{4,})"
)
PLACEHOLDER = re.compile(r"(?i)^(?:CHANGE_ME|REDACTED\w*|\$.*|<.*|\*+|x{3,}|none|null|false|true)$")

KEY_FILE_NAMES = (
    re.compile(r"(?i).*\.(?:key|pem|p12|pfx|keystore|jks|dmp)$"),
    re.compile(r"(?i)^id_(?:rsa|dsa|ecdsa|ed25519).*"),
    re.compile(r"(?i)^\.env(?:\..*)?$"),
    re.compile(r"(?i)^client\.keys$"),
)
ALLOWED_KEY_FILE_NAMES = frozenset({".env.example"})
PRIVATE_DIRECTORIES = ("inbox/", ".local/")

BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def is_binary(path: str, head: bytes) -> bool:
    return PurePosixPath(path).suffix.lower() in BINARY_SUFFIXES or b"\0" in head


def check_path(path: str) -> list[Finding]:
    """Checks on the file's name and location alone."""
    findings: list[Finding] = []
    name = PurePosixPath(path).name
    if name not in ALLOWED_KEY_FILE_NAMES and any(p.fullmatch(name) for p in KEY_FILE_NAMES):
        findings.append(Finding(path, 0, "key-file", "key, dump or environment file in Git"))
    if path.startswith(PRIVATE_DIRECTORIES):
        findings.append(Finding(path, 0, "private-dir", "inbox/ and .local/ are never committed"))
    return findings


def check_text(path: str, text: str) -> list[Finding]:
    """Line-by-line content checks of one decoded text file."""
    findings: list[Finding] = []
    if text.startswith("\ufeff"):
        findings.append(Finding(path, 1, "bom", "byte order mark at the start of the file"))
    assignments = PurePosixPath(path).suffix.lower() in ASSIGNMENT_SUFFIXES or PurePosixPath(
        path
    ).name.startswith(".env")
    # Split on LF only: splitlines() would also split on (and so hide) VT, FF, FS-RS and NEL.
    for number, line in enumerate(text.split(LF), start=1):
        findings.extend(_line_findings(path, number, line, assignments=assignments))
    return findings


def _line_findings(path: str, number: int, line: str, *, assignments: bool) -> Iterable[Finding]:
    if EMAIL.search(line):
        yield Finding(path, number, "email", "email address")
    for pattern in PROFILE_PATHS:
        for match in pattern.finditer(line):
            if match.group(1).lower() not in ALLOWED_PROFILE_NAMES and not match.group(
                1
            ).startswith(("%", "$")):
                yield Finding(path, number, "profile-path", "Windows profile path with a user name")
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(line):
            yield Finding(path, number, "secret", label)
    if assignments:
        for match in SECRET_ASSIGNMENT.finditer(line):
            if not PLACEHOLDER.match(match.group(1)):
                yield Finding(path, number, "secret", "credential-like assignment with a value")
    if any(char in BIDI for char in line):
        yield Finding(path, number, "bidi", "bidirectional control character")
    body = (
        line[1:] if number == 1 and line.startswith("\ufeff") else line
    )  # the BOM is its own check
    if any(char in ZERO_WIDTH for char in body):
        yield Finding(path, number, "zero-width", "zero-width character")
    if CONTROL.search(line.replace("\t", "").replace("\r", "")):
        yield Finding(path, number, "control", "control character")


def check_file(path: str, data: bytes) -> list[Finding]:
    """All hygiene checks for one file's path and raw bytes."""
    findings = check_path(path)
    if is_binary(path, data[:BINARY_PROBE_BYTES]):
        return findings
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [*findings, Finding(path, 0, "encoding", "not valid UTF-8")]
    return findings + check_text(path, text)
