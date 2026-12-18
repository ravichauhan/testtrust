"""Command-line interface for TestTrust."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from rich.console import Console
from rich.text import Text

from testtrust import __version__
from testtrust.formatters import format_json, format_markdown, render_terminal, sanitize_terminal
from testtrust.git_diff import GitError
from testtrust.scanner import scan_repository


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="testtrust",
        description="Did your AI agent fix the code or weaken the tests?",
    )
    parser.add_argument("--version", action="version", version=f"testtrust {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan Git diff for suspicious test and coverage-threshold changes.",
    )
    scan_parser.add_argument(
        "--base",
        default="HEAD",
        help="Base Git ref to compare against (default: HEAD).",
    )
    scan_parser.add_argument(
        "--repo",
        default=".",
        help="Path inside the Git repository to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    scan_parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 on any finding (high, medium, or low).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the TestTrust CLI and return an exit code (0=pass, 1=findings, 2=error)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    stderr = Console(stderr=True)

    try:
        result = scan_repository(args.repo, base_ref=args.base)
    except GitError as exc:
        err = Text("Error: ", style="bold red")
        err.append(sanitize_terminal(str(exc)))
        stderr.print(err, highlight=False)
        return 2

    if args.format == "json":
        print(format_json(result))
    elif args.format == "markdown":
        print(format_markdown(result))
    else:
        render_terminal(result, Console())

    return 1 if result.has_blocking_findings(strict=args.strict) else 0
