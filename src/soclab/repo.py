"""Which files the checks look at: tracked files plus untracked files that are not ignored
(PLAN.md D19), listed by git."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

GIT_TIMEOUT_SECONDS = 60


class RepositoryError(Exception):
    """git is missing, or the root is not a git work tree."""


def _git(root: Path, *arguments: str) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise RepositoryError("git is not on PATH")
    try:
        done = subprocess.run(
            [git, *arguments],
            cwd=root,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RepositoryError(f"git could not run ({type(error).__name__})") from error
    if done.returncode != 0:
        raise RepositoryError(f"`git {arguments[0]}` failed with exit code {done.returncode}")
    return [item for item in done.stdout.decode("utf-8", errors="replace").split("\0") if item]


def checked_files(root: Path) -> list[str]:
    """Tracked and untracked-not-ignored files, as sorted repository-relative POSIX paths.
    Files deleted from the work tree but still in the index are left out."""
    listed = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return sorted({path for path in listed if (root / path).is_file()})


def tracked_files(root: Path, *pathspecs: str) -> list[str]:
    """Files in the index (optionally limited to `pathspecs`)."""
    return sorted(_git(root, "ls-files", "-z", "--cached", "--", *pathspecs))
