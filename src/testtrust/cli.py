"""Command-line interface for TestTrust."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console
from rich.text import Text

from testtrust._version import __version__
from testtrust.baseline import BaselineError, write_baseline
from testtrust.config import STARTER_CONFIG, VALID_FAIL_ON, VALID_FORMATS, ConfigError, load_config
from testtrust.formatters import (
    format_json,
    format_markdown,
    format_rules_json,
    format_rules_markdown,
    format_sarif,
    render_rule_detail,
    render_rules,
    render_terminal,
    sanitize_terminal,
)
from testtrust.git_diff import GitError, get_repo_root
from testtrust.rules import get_rule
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
        help="Scan Git diff for suspicious test and configuration changes.",
    )
    scan_parser.add_argument(
        "--base",
        default=None,
        help="Base Git ref to compare against (default: config value or HEAD).",
    )
    scan_parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only staged changes in the Git index against HEAD.",
    )
    scan_parser.add_argument(
        "--repo",
        default=".",
        help="Path inside the Git repository to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--format",
        choices=tuple(sorted(VALID_FORMATS)),
        default=None,
        help="Output format (default: config value or terminal).",
    )
    scan_parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 on any finding (high, medium, or low).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=tuple(sorted(VALID_FAIL_ON)),
        default=None,
        help="Minimum severity that causes exit code 1 (default: config value or high).",
    )
    scan_parser.add_argument(
        "--config",
        default=None,
        help="Path to a .testtrust.toml or pyproject.toml configuration file.",
    )
    scan_parser.add_argument(
        "--exclude-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Exclude a rule ID from results (repeatable, e.g. --exclude-rule TT007).",
    )
    scan_parser.add_argument(
        "--exclude-path",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude matching file paths (repeatable, e.g. --exclude-path 'tests/legacy/**').",
    )
    scan_parser.add_argument(
        "--baseline",
        default=None,
        metavar="PATH",
        help="Path to a JSON baseline file of accepted finding fingerprints.",
    )
    scan_parser.add_argument(
        "--write-baseline",
        default=None,
        metavar="PATH",
        help="Write current findings to a JSON baseline file and exit 0.",
    )
    scan_parser.add_argument(
        "--output",
        default=None,
        metavar="PATH",
        help="Write formatted report output to a file instead of stdout (all formats).",
    )

    rules_parser = subparsers.add_parser(
        "rules",
        help="List all built-in detection rules.",
    )
    rules_parser.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format (default: terminal).",
    )

    explain_parser = subparsers.add_parser(
        "explain",
        help="Explain a detection rule, its risk, examples, and remediation.",
    )
    explain_parser.add_argument("rule_id", help="Rule ID to explain (e.g. TT001).")
    explain_parser.add_argument(
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Output format (default: terminal).",
    )

    init_parser = subparsers.add_parser(
        "init",
        help="Create a starter .testtrust.toml configuration file.",
    )
    init_parser.add_argument(
        "--repo",
        default=".",
        help="Existing directory where .testtrust.toml should be created (default: cwd).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .testtrust.toml file.",
    )
    return parser


def _print_error(stderr: Console, message: str) -> None:
    err = Text("Error: ", style="bold red")
    err.append(sanitize_terminal(message, single_line=True))
    stderr.print(err, highlight=False)


def _safe_write_text(path: Path, content: str) -> None:
    if path.is_symlink():
        raise OSError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | no_follow, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def _handle_init(args: argparse.Namespace, stdout: Console, stderr: Console) -> int:
    repo_dir = Path(args.repo).resolve()
    if not repo_dir.is_dir():
        _print_error(stderr, f"Directory does not exist: {args.repo}")
        return 2
    target = repo_dir / ".testtrust.toml"
    if (target.exists() or target.is_symlink()) and not args.force:
        _print_error(stderr, f"{target} already exists (use --force to overwrite).")
        return 2
    try:
        _safe_write_text(target, STARTER_CONFIG)
    except OSError as exc:
        _print_error(stderr, f"Could not write {target}: {exc}")
        return 2
    ok = Text("Created ", style="bold green")
    ok.append(sanitize_terminal(str(target), single_line=True))
    stdout.print(ok, highlight=False)
    return 0


def _handle_rules(args: argparse.Namespace, stdout: Console) -> int:
    if args.format == "json":
        print(format_rules_json())
    elif args.format == "markdown":
        print(format_rules_markdown())
    else:
        render_rules(stdout)
    return 0


def _handle_explain(args: argparse.Namespace, stdout: Console, stderr: Console) -> int:
    spec = get_rule(args.rule_id)
    if spec is None:
        _print_error(
            stderr,
            f"Unknown rule ID '{args.rule_id}'. Run 'testtrust rules' to list available rules.",
        )
        return 2
    if args.format == "json":
        print(json.dumps(spec.to_dict(), indent=2))
    else:
        render_rule_detail(spec, stdout)
    return 0


def _handle_scan(args: argparse.Namespace, stdout: Console, stderr: Console) -> int:
    try:
        repo_root = get_repo_root(Path(args.repo).resolve())
        cfg = load_config(repo_root, config_path=args.config)
        effective_format = args.format if args.format is not None else cfg.format
        effective_fail_on = (
            "low"
            if args.strict
            else (args.fail_on if args.fail_on is not None else cfg.effective_fail_on)
        )
        result = scan_repository(
            repo_root,
            base_ref=args.base,
            staged=args.staged,
            config=cfg,
            exclude_rules=args.exclude_rule,
            exclude_paths=args.exclude_path,
            baseline_path=args.baseline,
            apply_baseline=not bool(args.write_baseline),
            fail_on=effective_fail_on,
            _repo_root=repo_root,
        )
    except (GitError, ConfigError, BaselineError) as exc:
        _print_error(stderr, str(exc))
        return 2

    if args.write_baseline:
        bl_target = Path(args.write_baseline)
        if not bl_target.is_absolute():
            bl_target = repo_root / bl_target
        try:
            write_baseline(bl_target, result.findings)
        except (OSError, BaselineError) as exc:
            _print_error(stderr, f"Could not write baseline '{bl_target}': {exc}")
            return 2
        msg = Text("Wrote baseline with ", style="bold green")
        msg.append(f"{len(result.findings)} finding(s) to ")
        msg.append(sanitize_terminal(str(bl_target), single_line=True))
        stderr.print(msg, highlight=False)
        return 0

    rendered: str | None = None
    if effective_format == "json":
        rendered = format_json(result)
    elif effective_format == "markdown":
        rendered = format_markdown(result)
    elif effective_format == "sarif":
        rendered = format_sarif(result)

    if args.output:
        out_path = Path(args.output)
        try:
            if rendered is not None:
                _safe_write_text(out_path, rendered + "\n")
            else:
                from io import StringIO

                buf = StringIO()
                render_terminal(result, Console(file=buf, force_terminal=False, width=120))
                _safe_write_text(out_path, buf.getvalue())
        except OSError as exc:
            _print_error(stderr, f"Could not write report '{out_path}': {exc}")
            return 2
    elif rendered is not None:
        print(rendered)
    else:
        render_terminal(result, stdout)

    return 1 if result.has_blocking_findings(strict=args.strict, fail_on=effective_fail_on) else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the TestTrust CLI and return an exit code (0=pass, 1=findings, 2=error)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    stdout = Console()
    stderr = Console(stderr=True)

    if args.command == "init":
        return _handle_init(args, stdout, stderr)
    if args.command == "rules":
        return _handle_rules(args, stdout)
    if args.command == "explain":
        return _handle_explain(args, stdout, stderr)
    return _handle_scan(args, stdout, stderr)
