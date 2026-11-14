"""Runbook lint (PLAN.md Phase 2, amendment A11): labels, VERIFY markers, sources, links,
overview coverage and lab/ file references."""

from __future__ import annotations

import pytest

from soclab.runbooks import (
    OVERVIEW,
    SPLUNK_FIREWALL_RULES,
    SPLUNK_RUNBOOK,
    check_runbook_set,
    check_runbooks,
    is_runbook,
    lint_runbook,
    relative_links,
    splunk_firewall_findings,
    verify_count,
)
from tests.helpers import PROJECT_ROOT

FENCE = "`" * 3
SOURCES = "## Sources to check\n\n- Vendor docs: https://docs.example.org/\n"


def runbook(body: str) -> str:
    return f"# Title\n\n{body}\n\n{SOURCES}"


def block(label: str | None, code: str = "whoami", info: str = "powershell") -> str:
    head = f"{label}\n" if label is not None else ""
    return f"{head}{FENCE}{info}\n{code}\n{FENCE}\n"


def messages(text: str) -> list[str]:
    return [finding.message for finding in lint_runbook("docs/lab/01-x.md", text)]


# -- labels -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "label",
    [
        "Runs on: victim",
        "Runs on: host (PowerShell)",
        "Runs on: Kali",
        "Runs on: Wazuh VM, Splunk VM, Elastic VM",
        "Runs on: Elastic VM (file /etc/netplan/60-vmnet10.yaml)",
        "  Runs on: victim (elevated PowerShell)  ",
    ],
)
def test_a_labelled_block_passes(label: str) -> None:
    assert messages(runbook(block(label))) == []


def test_a_blank_line_between_label_and_block_is_fine() -> None:
    assert messages(runbook("Runs on: victim\n\n" + block(None))) == []


@pytest.mark.parametrize(
    "label",
    [None, "Run on: victim", "Runs on:victim", "runs on: victim", "Some prose before the block."],
)
def test_a_block_without_a_label_is_refused(label: str | None) -> None:
    assert messages(runbook(block(label))) == [
        "fenced block without a `Runs on:` label on the line before it"
    ]


@pytest.mark.parametrize(
    "label", ["Runs on: laptop", "Runs on: victim, the cloud", "Runs on: kali"]
)
def test_an_unknown_place_is_refused(label: str) -> None:
    (message,) = messages(runbook(block(label)))
    assert message.startswith("`Runs on:` names an unknown place")


def test_each_block_needs_its_own_label() -> None:
    text = runbook(block("Runs on: victim") + "\n" + block(None))
    assert messages(text) == ["fenced block without a `Runs on:` label on the line before it"]


def test_text_inside_a_block_is_not_linted() -> None:
    inner = "## Sources to check\nVERIFY:\n" + FENCE[:2]
    assert messages(runbook(block("Runs on: Kali", code=inner))) == []


def test_tilde_fences_and_longer_backtick_fences_are_understood() -> None:
    tilde = "Runs on: victim\n~~~\nwhoami\n~~~\n"
    long = "Runs on: Kali\n" + "`" * 4 + "md\n" + FENCE + "\nnot a close\n" + "`" * 4 + "\n"
    assert messages(runbook(tilde + "\n" + long)) == []


def test_a_closing_fence_with_text_does_not_close() -> None:
    text = runbook("Runs on: victim\n" + FENCE + "\nwhoami\n" + FENCE + "bash\n")
    assert "fenced block is never closed" in messages(text)


def test_an_unclosed_block_is_reported_at_its_opening_line() -> None:
    findings = lint_runbook("docs/lab/01-x.md", "# T\n\nRuns on: victim\n" + FENCE + "\nwhoami\n")
    assert [(f.line, f.message) for f in findings if "closed" in f.message] == [
        (4, "fenced block is never closed")
    ]


# -- Sources to check ---------------------------------------------------------------------------
def test_missing_sources_section_is_refused() -> None:
    assert messages("# T\n\nText.\n") == ["the last section must be `## Sources to check`"]


def test_sources_section_must_be_last() -> None:
    text = "# T\n\n" + SOURCES + "\n## Later section\n\nText.\n"
    assert messages(text) == ["the last section must be `## Sources to check`"]


@pytest.mark.parametrize(
    "items",
    [
        "",
        "- plain text, no link\n",
        "- http://insecure.example.org/\n",
        "https://not-a-list.org/\n",
    ],
)
def test_sources_section_needs_https_list_items(items: str) -> None:
    text = "# T\n\n## Sources to check\n\n" + items
    assert messages(text) == ["`Sources to check` lists no https:// documentation"]


def test_a_heading_inside_a_block_is_not_a_section() -> None:
    text = "# T\n\n" + SOURCES + "\n" + block("Runs on: Kali", code="## Not a heading")
    assert messages(text) == []


# -- VERIFY markers -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [
        "VERIFY: compare with the netplan documentation.",
        "- VERIFY: the adapter name shown in the editor.",
        "   VERIFY:   flag names in `netexec smb --help`.",
    ],
)
def test_a_verify_marker_with_text_passes(line: str) -> None:
    assert messages(runbook(line)) == []


@pytest.mark.parametrize("line", ["VERIFY:", "VERIFY: docs", "- VERIFY:   short"])
def test_a_verify_marker_without_text_is_refused(line: str) -> None:
    assert messages(runbook(line)) == ["`VERIFY:` without what to compare against"]


def test_verify_count_ignores_code_and_prose_mentions() -> None:
    text = runbook(
        "VERIFY: first marker with enough text.\n"
        "The `VERIFY:` convention is explained here.\n"
        "- VERIFY: second marker, as a list item.\n" + block("Runs on: Kali", code="VERIFY: code")
    )
    assert verify_count(text) == 2


# -- links and the runbook set ------------------------------------------------------------------
def test_relative_links_skip_external_targets_and_anchors() -> None:
    text = (
        "[a](01-network.md) [b](https://x.org/) [c](#section) [d](mailto:x)\n"
        "[e](../../lab/victim/audit-policy.ps1#L3)\n"
    )
    assert relative_links(text) == [(1, "01-network.md"), (2, "../../lab/victim/audit-policy.ps1")]


def good_set() -> tuple[dict[str, str], set[str]]:
    texts = {
        OVERVIEW: runbook("[Network](01-network.md) and [versions](versions.md)"),
        "docs/lab/01-network.md": runbook("Uses `lab/victim/audit-policy.ps1`."),
    }
    files = {*texts, "docs/lab/versions.md", "lab/victim/audit-policy.ps1"}
    return texts, files


def set_messages(texts: dict[str, str], files: set[str]) -> list[tuple[str, str]]:
    return [(f.path, f.message) for f in check_runbook_set(texts, files)]


def test_a_consistent_runbook_set_passes() -> None:
    assert set_messages(*good_set()) == []


def test_a_broken_relative_link_is_refused() -> None:
    texts, files = good_set()
    texts[OVERVIEW] += "\n[gone](02-snapshots.md)\n"
    assert set_messages(texts, files) == [(OVERVIEW, "relative link does not resolve")]


def test_a_link_out_of_the_repository_is_refused() -> None:
    texts, files = good_set()
    texts["docs/lab/01-network.md"] += "\n[out](../../../elsewhere.md)\n"
    assert set_messages(texts, files) == [
        ("docs/lab/01-network.md", "relative link does not resolve")
    ]


def test_a_link_to_a_directory_with_files_resolves() -> None:
    texts, files = good_set()
    texts["docs/lab/01-network.md"] += "\n[templates](../../lab/victim/) [here](./01-network.md)\n"
    assert set_messages(texts, files) == []


def test_a_runbook_missing_from_the_overview_is_refused() -> None:
    texts, files = good_set()
    texts["docs/lab/02-snapshots.md"] = runbook("Snapshots.")
    files.add("docs/lab/02-snapshots.md")
    assert set_messages(texts, files) == [
        ("docs/lab/02-snapshots.md", "runbook is not linked from 00-overview")
    ]


def test_procedures_need_no_overview_link() -> None:
    texts, files = good_set()
    texts["docs/lab/procedures/t1059-001-x.md"] = runbook("Procedure.")
    files.add("docs/lab/procedures/t1059-001-x.md")
    assert set_messages(texts, files) == []


def test_a_missing_overview_is_refused() -> None:
    texts, files = good_set()
    del texts[OVERVIEW]
    assert (OVERVIEW, "the runbook overview is missing") in set_messages(texts, files)


def test_an_unreferenced_lab_file_is_refused() -> None:
    texts, files = good_set()
    files.add("lab/kali/wordlist.txt")
    assert set_messages(texts, files) == [
        ("lab/kali/wordlist.txt", "lab/ file is not referenced by any runbook")
    ]


def test_lint_findings_of_each_runbook_are_included() -> None:
    texts, files = good_set()
    texts["docs/lab/01-network.md"] += "\n" + block(None)
    assert set_messages(texts, files) == [
        ("docs/lab/01-network.md", "fenced block without a `Runs on:` label on the line before it")
    ]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("docs/lab/00-overview.md", True),
        ("docs/lab/11-run-and-export.md", True),
        ("docs/lab/procedures/t1110-001-smb-password-guessing.md", True),
        ("docs/lab/versions.md", False),
        ("docs/lab/1-short.md", False),
        ("docs/incidents/TEMPLATE.md", False),
        ("lab/sysmon/README.md", False),
    ],
)
def test_which_files_are_runbooks(path: str, expected: bool) -> None:
    assert is_runbook(path) is expected


@pytest.mark.requires_git
@pytest.mark.reads_repository
def test_this_repository_passes_the_runbook_lint() -> None:
    assert [finding.render() for finding in check_runbooks(PROJECT_ROOT)] == []


def test_a_block_on_the_first_line_has_no_label() -> None:
    assert messages(block(None) + "\n" + SOURCES) == [
        "fenced block without a `Runs on:` label on the line before it"
    ]


def test_a_resolving_link_outside_the_overview_does_not_count_as_an_overview_link() -> None:
    texts, files = good_set()
    texts[OVERVIEW] = runbook("[versions](versions.md)")
    texts["docs/lab/01-network.md"] += "\n[self](01-network.md)\n"
    assert set_messages(texts, files) == [
        ("docs/lab/01-network.md", "runbook is not linked from 00-overview")
    ]


# -- Splunk firewall rules (threat T13, amendment A15) ------------------------------------------

SECTION_1 = "## 1. Firewall first"


def firewall_runbook(
    rules: tuple[tuple[str, str], ...] = SPLUNK_FIREWALL_RULES,
    extra: str = "",
    deny: str = "sudo ufw default deny incoming",
    title: str = SECTION_1,
) -> str:
    allows = "".join(f"sudo ufw allow from {s} to any port {p} proto tcp\n" for s, p in rules)
    code = f"{deny}\nsudo ufw default allow outgoing\n{allows}{extra}sudo ufw enable"
    return runbook(f"{title}\n\n{block('Runs on: Splunk VM', code, 'bash')}")


def firewall_messages(text: str) -> list[str]:
    return [finding.message for finding in splunk_firewall_findings(SPLUNK_RUNBOOK, text)]


def test_the_five_t13_rules_pass() -> None:
    assert firewall_messages(firewall_runbook()) == []


def test_the_firewall_section_may_be_the_last_one() -> None:
    text = firewall_runbook().split("## Sources", 1)[0]
    assert "\n## " not in text.split(SECTION_1, 1)[1]
    assert firewall_messages(text) == []


@pytest.mark.parametrize("dropped", range(len(SPLUNK_FIREWALL_RULES)))
def test_a_missing_t13_rule_is_refused(dropped: int) -> None:
    source, port = SPLUNK_FIREWALL_RULES[dropped]
    rules = SPLUNK_FIREWALL_RULES[:dropped] + SPLUNK_FIREWALL_RULES[dropped + 1 :]
    assert firewall_messages(firewall_runbook(rules)) == [
        f"section 1 lacks the T13 rule {port}/tcp from {source}"
    ]


@pytest.mark.parametrize(
    "extra",
    [
        "sudo ufw allow from 10.10.56.50 to any port 22 proto tcp",
        "sudo ufw allow from 10.10.56.10 to any port 8000 proto tcp",
        "sudo ufw allow from 10.10.56.0/24 to any port 8089 proto tcp",
        "sudo ufw allow 8000/tcp",
        "sudo ufw allow ssh",
    ],
)
def test_a_wider_allow_rule_is_refused(extra: str) -> None:
    assert firewall_messages(firewall_runbook(extra=extra + "\n")) == [
        "section 1 has a `ufw allow` rule that is not one of the five T13 rules"
    ]


def test_default_deny_is_required() -> None:
    assert firewall_messages(firewall_runbook(deny="sudo ufw default allow incoming")) == [
        "section 1 lacks `sudo ufw default deny incoming`"
    ]


def test_rules_outside_section_1_do_not_count() -> None:
    first = firewall_runbook(rules=(), title="## 1. Other").split("## Sources", 1)[0]
    later = firewall_runbook(title="## 2. Later").split("# Title\n", 1)[1]
    assert len(firewall_messages(first + later)) == len(SPLUNK_FIREWALL_RULES)


def test_a_splunk_runbook_without_section_1_is_refused() -> None:
    assert firewall_messages(runbook("Text.")) == ["section 1 (the firewall) is missing"]


def test_the_set_check_applies_the_firewall_lint_to_the_splunk_runbook() -> None:
    texts, files = good_set()
    texts[SPLUNK_RUNBOOK] = runbook("Text.")
    files.add(SPLUNK_RUNBOOK)
    assert (SPLUNK_RUNBOOK, "section 1 (the firewall) is missing") in set_messages(texts, files)


@pytest.mark.reads_repository
def test_runbook_07_section_1_has_exactly_the_five_t13_rules() -> None:
    text = (PROJECT_ROOT / SPLUNK_RUNBOOK).read_text(encoding="utf-8")
    assert firewall_messages(text) == []
    section = text.split("\n## 1. ", 1)[1].split("\n## ", 1)[0]
    allows = [line for line in section.split("\n") if line.startswith("sudo ufw allow")]
    assert allows == [
        f"sudo ufw allow from {source} to any port {port} proto tcp"
        for source, port in SPLUNK_FIREWALL_RULES
    ]
