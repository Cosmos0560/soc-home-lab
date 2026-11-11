"""Small shared helpers for tests."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def joined(*parts: str) -> str:
    """Build a string from fragments, so that no test file contains it literally (an address,
    a secret-like token or a profile path would otherwise trip the hygiene check)."""
    return "".join(parts)
