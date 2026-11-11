"""The optional local denylist (PLAN.md D19, CLAUDE.md section 6.9).

`.local/denylist.txt` holds private words (host account names, home network names, ...), one per
line; blank lines and lines starting with `#` are ignored. `.local/` is listed in
`.git/info/exclude`, so the file never reaches Git. When it exists, every term is searched
case-insensitively in every checked file's path and text. Findings give the term's number, never
the term: the output may end up in a public CI log."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from soclab.findings import Finding

DENYLIST_PATH = ".local/denylist.txt"
CHECK = "denylist"


@dataclass(frozen=True, slots=True)
class Denylist:
    terms: tuple[str, ...]  # case-folded

    def first_term(self, text: str) -> int | None:
        """1-based number of the first term found in `text`, or None."""
        folded = text.casefold()
        for number, term in enumerate(self.terms, start=1):
            if term in folded:
                return number
        return None


def parse_denylist(text: str) -> Denylist:
    terms: list[str] = []
    for line in text.splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            terms.append(term.casefold())
    return Denylist(tuple(dict.fromkeys(terms)))


def load_denylist(root: Path) -> Denylist | None:
    file = root / DENYLIST_PATH
    if not file.is_file():
        return None
    return parse_denylist(file.read_text(encoding="utf-8-sig"))


def check_denylisted(denylist: Denylist, path: str, text: str | None) -> list[Finding]:
    findings: list[Finding] = []
    number = denylist.first_term(path)
    if number is not None:
        findings.append(Finding(path, 0, CHECK, f"file path contains denylist term #{number}"))
    if text is not None:
        for line_number, line in enumerate(text.splitlines(), start=1):
            number = denylist.first_term(line)
            if number is not None:
                findings.append(Finding(path, line_number, CHECK, f"denylist term #{number}"))
    return findings
