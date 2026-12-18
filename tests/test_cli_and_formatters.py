"""Tests for CLI flags, exit codes, and terminal/JSON/Markdown formatters."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from tests.conftest import TempRepo
from testtrust.cli import main
from testtrust.formatters import format_json, format_markdown, render_terminal, sanitize_terminal
from testtrust.models import Confidence, Finding, ScanResult, Severity


def _sample_result(findings: list[Finding], root: Path) -> ScanResult:
    return ScanResult(
        base_ref="main",
        resolved_base="abcdef1234567890",
        repo_root=str(root),
        scanned_files=["tests/test_demo.py"],
        findings=findings,
    )


def test_formatters_clean_and_injection_safety(tmp_path: Path) -> None:
    clean = _sample_result([], tmp_path)
    assert json.loads(format_json(clean))["summary"]["total"] == 0
    assert "No suspicious test modifications detected." in format_markdown(clean)

    buf = StringIO()
    render_terminal(clean, Console(file=buf, force_terminal=False, width=120))
    assert "PASS" in buf.getvalue()

    # Craft payload with Rich closing tags, link markup, ANSI escape, BiDi, HTML, pipes, backticks
    evil = Finding(
        rule_id="TT004",
        severity=Severity.MEDIUM,
        confidence=Confidence.HEURISTIC,
        file="tests/test_demo.py",
        line=12,
        title="Weakened assertion",
        message="Assert [/dim] [link=https://evil.example]click[/link] <script>x</script>\nline2",
        evidence=(
            "before: assert x == '[/dim]'",
            "after: <removed> | `a` \x1b[31mred\x1b[0m\u202e",
        ),
    )
    dirty = _sample_result([evil], tmp_path)
    data = json.loads(format_json(dirty))
    assert data["summary"]["medium"] == 1

    md = format_markdown(dirty)
    assert "## TestTrust Report" in md
    assert "<script>" not in md
    assert "&lt;script&gt;" in md
    assert "&lt;removed&gt;" in md
    assert "\\|" in md

    buf2 = StringIO()
    render_terminal(dirty, Console(file=buf2, force_terminal=False, width=120))
    out = buf2.getvalue()
    assert "TT004" in out
    assert "\x1b[31m" not in out
    assert "\u202e" not in out
    assert "\x1b]8;" not in out
    assert "Confidence" in out

    # Finding with empty evidence (e.g. TT010)
    no_ev = Finding("TT010", Severity.LOW, Confidence.HEURISTIC, "t.py", 1, "Syntax", "bad")
    buf3 = StringIO()
    render_terminal(_sample_result([no_ev], tmp_path), Console(file=buf3, force_terminal=False))
    assert "TT010" in buf3.getvalue()
    assert sanitize_terminal("ok\x1b]8;;https://x\x07!\u202e") == "ok!"


def test_cli_exit_codes_and_formats(
    make_repo: Callable[[], TempRepo],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    repo = make_repo()
    repo.write("tests/test_app.py", "def test_x():\n    assert res == 42\n")
    repo.commit_all("base")

    assert main(["scan", "--repo", str(repo.path), "--base", "main"]) == 0
    assert "PASS" in capsys.readouterr().out

    # Medium heuristic -> exit 0 default, exit 1 --strict
    repo.write("tests/test_app.py", "def test_x():\n    assert res\n")
    assert main(["scan", "--repo", str(repo.path), "--base", "main", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["medium"] == 1
    assert payload["summary"]["high"] == 0

    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--format",
                "markdown",
                "--strict",
            ]
        )
        == 1
    )
    assert "## TestTrust Report" in capsys.readouterr().out

    # High confirmed -> exit 1 without --strict
    repo.write("tests/test_app.py", "def test_x():\n    pass\n")
    assert main(["scan", "--repo", str(repo.path), "--base", "main"]) == 1
    assert "TT003" in capsys.readouterr().out

    # Non-git directory -> exit 2
    assert main(["scan", "--repo", str(tmp_path), "--base", "main"]) == 2
    assert "Error:" in capsys.readouterr().err


def test_python_module_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "testtrust", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "testtrust 0.2.0" in proc.stdout
