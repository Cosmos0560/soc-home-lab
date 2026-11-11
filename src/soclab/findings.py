"""The one result type every check returns."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, order=True)
class Finding:
    """A problem in one file. `message` never contains the offending value itself: check output
    ends up in public CI logs (PLAN.md threat model T9)."""

    path: str
    line: int  # 1-based; 0 when the finding is about the whole file
    check: str
    message: str

    def render(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}: [{self.check}] {self.message}"
