"""Command line: `python -m soclab {check,convert,sanitize,navigator,report}`."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

import yaml
from sigma.exceptions import SigmaError

from soclab import __version__
from soclab.check import run_checks
from soclab.convert import ConversionError, convert
from soclab.parity import PARITY_PATH, ParityError, write_parity
from soclab.repo import RepositoryError
from soclab.sanitize import SanitizeError, sanitize

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

# Subcommands planned for later phases (PLAN.md section 4); each refuses until it exists.
LATER = {
    "navigator": "Phase 6",
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soclab", description=__doc__)
    parser.add_argument("--version", action="version", version=f"soclab {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="run every content, drift and hygiene check")
    check.add_argument("--root", type=Path, default=Path(), help="repository root (default: .)")
    make = commands.add_parser("convert", help="regenerate conversions/ from rules/sigma/")
    make.add_argument("--root", type=Path, default=Path(), help="repository root (default: .)")
    clean = commands.add_parser(
        "sanitize", help="sanitize one run folder from inbox/ into evidence/"
    )
    clean.add_argument("source", type=Path, help="inbox/<technique-key>/<siem>")
    clean.add_argument("--out", type=Path, required=True, help="evidence/<technique-key>/<siem>")
    clean.add_argument("--root", type=Path, default=Path(), help="repository root (default: .)")
    report = commands.add_parser("report", help="regenerate the matrix in docs/parity.md")
    report.add_argument("--root", type=Path, default=Path(), help="repository root (default: .)")
    for name, phase in LATER.items():
        commands.add_parser(name, help=f"not implemented yet ({phase})")
    return parser


def _check(root: Path, out: TextIO, err: TextIO) -> int:
    try:
        results = run_checks(root)
    except RepositoryError as error:
        print(f"soclab check: {error}", file=err)
        return EXIT_USAGE
    total = 0
    for name, findings in results:
        for finding in findings:
            print(finding.render(), file=out)
        status = "ok" if not findings else f"{len(findings)} finding(s)"
        print(f"== {name}: {status}", file=out)
        total += len(findings)
    print(f"soclab check: {'PASSED' if total == 0 else f'FAILED ({total} findings)'}", file=out)
    return EXIT_OK if total == 0 else EXIT_FINDINGS


def _convert(root: Path, out: TextIO, err: TextIO) -> int:
    try:
        files, removed = convert(root)
    except (ConversionError, SigmaError, OSError, yaml.YAMLError) as error:
        print(f"soclab convert: {type(error).__name__}: {error}", file=err)
        return EXIT_FINDINGS
    for path in removed:
        print(f"removed {path}", file=out)
    print(f"wrote {len(files)} files under conversions/", file=out)
    return EXIT_OK


def _sanitize(root: Path, source: Path, target: Path, out: TextIO, err: TextIO) -> int:
    try:
        results = sanitize(root, source, target)
    except SanitizeError as error:
        print(f"soclab sanitize: {error}", file=err)
        return EXIT_FINDINGS
    for result in results:
        counts = ", ".join(f"{kind}={count}" for kind, count in result.redactions.items())
        print(
            f"wrote {result.path}: {result.events} events; redactions: {counts or 'none'}", file=out
        )
    print(f"updated evidence/MANIFEST.yaml ({len(results)} files)", file=out)
    return EXIT_OK


def _report(root: Path, out: TextIO, err: TextIO) -> int:
    try:
        write_parity(root)
    except ParityError as error:
        print(f"soclab report: {error}", file=err)
        return EXIT_FINDINGS
    print(f"wrote {PARITY_PATH}", file=out)
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None, *, out: TextIO | None = None, err: TextIO | None = None
) -> int:
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exit_:
        return exit_.code if isinstance(exit_.code, int) else EXIT_USAGE
    if args.command == "check":
        return _check(args.root, stdout, stderr)
    if args.command == "convert":
        return _convert(args.root, stdout, stderr)
    if args.command == "sanitize":
        return _sanitize(args.root, args.source, args.out, stdout, stderr)
    if args.command == "report":
        return _report(args.root, stdout, stderr)
    print(f"soclab {args.command}: not implemented yet ({LATER[args.command]})", file=stderr)
    return EXIT_USAGE
