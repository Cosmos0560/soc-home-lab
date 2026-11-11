"""Throw-away git repositories for tests: argument lists only, no hooks, no commits (so no git
identity is ever needed or set)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def git(root: Path, *arguments: str) -> None:
    binary = shutil.which("git")
    if binary is None:  # pragma: no cover - requires_git tests are skipped or failed earlier
        raise RuntimeError("git is not on PATH")
    environment = dict(os.environ)
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    subprocess.run(
        [binary, "-c", "core.hooksPath=", *arguments],
        cwd=root,
        env=environment,
        check=True,
        capture_output=True,
        timeout=60,
    )


def make_repo(root: Path, files: dict[str, str | bytes]) -> Path:
    """`git init` a repository at `root` with `files` written (not staged)."""
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "--template=", "-b", "main")
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="\n")
    return root
