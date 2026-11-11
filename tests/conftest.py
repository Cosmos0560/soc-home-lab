"""Shared fixtures: the socket blocker and the named skip markers (CLAUDE.md section 8)."""

from __future__ import annotations

import os
import shutil
import socket
import sys
from collections.abc import Iterator

import pytest


class NetworkBlockedError(RuntimeError):
    """Raised by any socket call made during a test."""


class _BlockedSocket(socket.socket):
    def __init__(self, *args: object, **kwargs: object) -> None:
        raise NetworkBlockedError("network access is blocked in tests")


def _blocked(*args: object, **kwargs: object) -> object:
    raise NetworkBlockedError("network access is blocked in tests")


_SOCKET_FUNCTIONS = (
    "create_connection",
    "create_server",
    "getaddrinfo",
    "gethostbyname",
    "gethostbyname_ex",
    "gethostbyaddr",
    "socketpair",
)


@pytest.fixture(scope="session", autouse=True)
def _no_network() -> Iterator[None]:
    """Make every socket call fail for the whole session."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket, "socket", _BlockedSocket)
        for name in _SOCKET_FUNCTIONS:
            patch.setattr(socket, name, _blocked)
        yield


# Marker -> the program it needs. A missing one fails CI (a silent skip would hide the coverage
# loss) and skips elsewhere.
REQUIRED_TOOLS = {"requires_git": "git", "requires_sh": "sh"}


def missing_tool_outcome(*, in_ci: bool) -> str:
    """What a `requires_git` / `requires_sh` test does without its tool."""
    return "fail" if in_ci else "skip"


def platform_skip_reason(names: set[str], *, platform: str) -> str | None:
    if "posix_only" in names and platform == "win32":
        return "posix_only: meaningful only on POSIX systems"
    if "windows_only" in names and platform != "win32":
        return "windows_only: meaningful only on Windows"
    return None


def pytest_runtest_setup(item: pytest.Item) -> None:
    names = {marker.name for marker in item.iter_markers()}
    reason = platform_skip_reason(names, platform=sys.platform)
    if reason is not None:
        pytest.skip(reason)
    for marker, tool in REQUIRED_TOOLS.items():
        if marker in names and shutil.which(tool) is None:
            message = f"{marker}: no {tool} binary on PATH"
            if missing_tool_outcome(in_ci=bool(os.environ.get("CI"))) == "fail":
                pytest.fail(message + f" (a skipped {marker} test fails CI)", pytrace=False)
            pytest.skip(message)
