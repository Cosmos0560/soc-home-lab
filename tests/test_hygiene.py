"""Hygiene checks (PLAN.md D19). Every planted value is built from fragments, so this file itself
stays clean; every negative case has a near-miss that must pass."""

from __future__ import annotations

import pytest

from soclab import hygiene
from soclab.findings import Finding
from tests.helpers import joined

ADDRESS = joined("analyst", "@", "example", ".org")
USER = joined("jd", "oe")
BACKSLASH = chr(92)


def _checks(path: str, text: str) -> list[str]:
    return [finding.check for finding in hygiene.check_text(path, text)]


@pytest.mark.parametrize(
    "line",
    [
        f"contact: {ADDRESS}",
        f"<{ADDRESS.upper()}>",
        joined("a.b+c", "@", "sub.example", ".co.uk"),
    ],
)
def test_email_addresses_are_found(line: str) -> None:
    assert _checks("notes.md", line) == ["email"]


@pytest.mark.parametrize(
    "line",
    [
        "@pytest.mark.slow",
        "uses: actions/checkout@v5",
        joined("pip install git+https://github.com/x/y", "@", "v1.0.0"),
        joined("user", "@", "localhost"),
        "a @ b.com",
    ],
)
def test_things_that_only_look_like_addresses_pass(line: str) -> None:
    assert _checks("notes.md", line) == []


@pytest.mark.parametrize(
    "line",
    [
        joined("C:", BACKSLASH, "Users", BACKSLASH, USER, BACKSLASH, "Desktop"),
        joined("c:", BACKSLASH * 2, "users", BACKSLASH * 2, USER),
        joined("D:/Users/", USER, "/x"),
        joined("cd /c/Users/", USER),
        joined("/mnt/c/Users/", USER, "/proj"),
        joined('"Image": "C:', BACKSLASH * 2, "Users", BACKSLASH * 2, USER, '"'),
        # JSON text inside a JSON string: every backslash is doubled twice.
        joined("Image: C:", BACKSLASH * 4, "Users", BACKSLASH * 4, USER),
        joined("Hash", BACKSLASH, "nC:", BACKSLASH, "Users", BACKSLASH, USER),
        joined("Hash", BACKSLASH * 2, "r", BACKSLASH * 2, "nC:/", "Users/", USER),
        joined("Hash", BACKSLASH, "n/c/", "Users/", USER),
    ],
)
def test_profile_paths_with_a_user_name_are_found(line: str) -> None:
    assert _checks("e.jsonl", line) == ["profile-path"]


@pytest.mark.parametrize(
    "line",
    [
        joined("C:", BACKSLASH, "Users", BACKSLASH, "REDACTED_USER", BACKSLASH, "x"),
        joined("C:", BACKSLASH, "Users", BACKSLASH, "Public"),
        joined("C:", BACKSLASH, "Users", BACKSLASH, "<name>"),
        joined("/c/Users/<name>"),
        joined("C:", BACKSLASH, "Users", BACKSLASH, "%USERNAME%"),
        joined("C:", BACKSLASH, "Users", BACKSLASH, "$env:USERNAME"),
        "/home/users/x",
        "https://example.invalid/users/x",
        joined("C:", BACKSLASH, "Studies", BACKSLASH, "Projects"),
    ],
)
def test_placeholders_and_other_paths_pass(line: str) -> None:
    assert _checks("e.jsonl", line) == []


@pytest.mark.parametrize(
    ("line", "label"),
    [
        (joined("-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----"), "private key block"),
        (joined("-----BEGIN ", "PRIVATE KEY-----"), "private key block"),
        (joined("AKIA", "ABCDEFGHIJKLMNOP"), "AWS access key ID"),
        (joined("ghp", "_", "a" * 36), "GitHub token"),
        (joined("github", "_pat_", "b" * 50), "GitHub token"),
        (joined("xox", "b-", "1234567890-abc"), "Slack token"),
        (joined("AI", "za", "c" * 35), "Google API key"),
        (joined("sk", "_live_", "d" * 24), "Stripe live key"),
        (joined("ey", "J", "e" * 12, ".ey", "J", "f" * 12, ".sig"), "JSON web token"),
    ],
)
def test_secret_formats_are_found_in_any_file_type(line: str, label: str) -> None:
    for path in ("a.py", "a.md", "a.yml"):
        findings = hygiene.check_text(path, line)
        assert [finding.message for finding in findings] == [label], path


@pytest.mark.parametrize(
    "line",
    [
        joined("ELASTIC_", "PASSWORD=", "hunter22"),
        joined("pass", "word: ", "'S3cret!'"),
        joined("api_", "key = ", "abcd1234"),
        joined("xpack.encryptedSavedObjects.", "encryptionKey: ", "0123456789abcdef"),
    ],
)
def test_credential_assignments_are_found_in_configuration_files(line: str) -> None:
    for path in ("lab/elastic/.env.example", "a.yml", "a.conf", "a.md", ".env"):
        assert _checks(path, line) == ["secret"], path


@pytest.mark.parametrize(
    "line",
    [
        joined("ELASTIC_", "PASSWORD=", "CHANGE_ME"),
        joined("pass", "word: ", "${ELASTIC_PASSWORD}"),
        joined("pass", "word: ", "<from your password manager>"),
        joined("pass", "word: ", "REDACTED"),
        joined("pass", "word: ", "****"),
        joined("pass", "word: ", "null"),
        joined("pass", "word: ", "abc"),
        "passwords are never committed",
        "SECRET_PATTERNS = (",
    ],
)
def test_placeholders_and_prose_pass_the_assignment_check(line: str) -> None:
    assert _checks("a.yml", line) == []


def test_python_code_is_exempt_from_the_assignment_check_only() -> None:
    line = joined("tok", "en = match.group(1)")
    assert _checks("a.py", line) == []
    assert _checks("a.yml", line) == ["secret"]


@pytest.mark.parametrize(
    ("char", "check"),
    [
        ("\u202e", "bidi"),
        ("\u2066", "bidi"),
        ("\u200f", "bidi"),
        ("\u200b", "zero-width"),
        ("\u2060", "zero-width"),
        ("\ufeff", "zero-width"),
        ("\x00", "control"),
        ("\x1b", "control"),
        ("\x7f", "control"),
        ("\x85", "control"),
    ],
)
def test_invisible_and_control_characters_are_found(char: str, check: str) -> None:
    assert _checks("a.md", f"line one\nab{char}cd\n") == [check]


def test_tabs_and_line_endings_are_allowed() -> None:
    assert _checks("a.md", "a\tb\r\nc\n") == []


def test_a_bom_is_reported_once_as_a_bom() -> None:
    assert _checks("a.md", "\ufeffhello\n") == ["bom"]


def test_findings_never_contain_the_matched_value() -> None:
    text = "\n".join([ADDRESS, joined("AKIA", "ABCDEFGHIJKLMNOP"), joined("/c/Users/", USER)])
    for finding in hygiene.check_text("a.md", text):
        rendered = finding.render()
        assert ADDRESS not in rendered
        assert "ABCDEFGHIJKLMNOP" not in rendered
        assert USER not in rendered
    assert [f.line for f in hygiene.check_text("a.md", text)] == [1, 2, 3]


@pytest.mark.parametrize(
    "path",
    [
        "lab/elastic/.env",
        ".env.local",
        "certs/ca.key",
        "certs/node.PEM",
        "x/id_rsa",
        "x/id_ed25519.pub",
        "store.p12",
        "store.pfx",
        "a.keystore",
        "a.jks",
        "lsass.dmp",
        "etc/client.keys",
    ],
)
def test_key_dump_and_environment_files_are_refused(path: str) -> None:
    assert [finding.check for finding in hygiene.check_path(path)] == ["key-file"]


@pytest.mark.parametrize(
    "path", ["lab/elastic/.env.example", "docs/keys.md", "src/soclab/denylist.py", "envoy.yml"]
)
def test_ordinary_names_pass(path: str) -> None:
    assert hygiene.check_path(path) == []


@pytest.mark.parametrize("path", ["inbox/t1059/splunk/events.json", ".local/denylist.txt"])
def test_private_directories_are_refused(path: str) -> None:
    assert [finding.check for finding in hygiene.check_path(path)] == ["private-dir"]


def test_binary_files_get_path_checks_only() -> None:
    data = b"\x89PNG\r\n\x1a\n" + ADDRESS.encode()
    assert hygiene.check_file("evidence/a.png", data) == []
    assert hygiene.check_file("blob.bin", b"\0" + ADDRESS.encode()) == []
    assert [f.check for f in hygiene.check_file("x.key", b"\0")] == ["key-file"]


def test_text_that_is_not_utf8_is_a_finding() -> None:
    assert hygiene.check_file("a.md", b"caf\xe9\n") == [
        Finding("a.md", 0, "encoding", "not valid UTF-8")
    ]


def test_check_file_combines_path_and_text_findings() -> None:
    findings = hygiene.check_file(".local/notes.md", ADDRESS.encode())
    assert [finding.check for finding in findings] == ["private-dir", "email"]


def test_a_secret_after_a_literal_escape_is_found() -> None:
    line = joined("Command", BACKSLASH, "n", "AK", "IA", "ABCDEFGHIJKLMNOP")
    assert _checks("e.jsonl", line) == ["secret"]
