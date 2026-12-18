"""Targeted edge-case tests across config, baseline, git, cli, models, and analyzers."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.conftest import TempRepo
from testtrust.ast_analyzer import (
    _collect_imports,
    _is_literal_expr,
    _is_silent_handler_body,
    analyze_test_change,
)
from testtrust.baseline import BaselineError, filter_baseline, load_baseline, write_baseline
from testtrust.cli import main
from testtrust.config import (
    MAX_CONFIG_BYTES,
    ConfigError,
    load_config,
    matches_exclude_path,
)
from testtrust.config import TestTrustConfig as ConfigModel
from testtrust.config_check import analyze_coverage_config
from testtrust.git_diff import GitError, _read_index_blob, collect_changes
from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity
from testtrust.scanner import scan_repository


def test_config_edge_cases(tmp_path: Path, make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    # Explicit missing config path
    with pytest.raises(ConfigError):
        load_config(repo.path, config_path=tmp_path / "missing.toml")

    # Explicit valid config path
    ext = tmp_path / "custom.toml"
    ext.write_text('base = "main"\nfail_on = "none"\n', encoding="utf-8")
    assert load_config(repo.path, config_path=ext).fail_on == "none"

    # Explicit pyproject.toml missing [tool.testtrust]
    pp = tmp_path / "pyproject.toml"
    pp.write_text('[project]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(repo.path, config_path=pp)

    # Explicit valid pyproject.toml
    pp.write_text('[tool.testtrust]\nfail_on = "low"\n', encoding="utf-8")
    assert load_config(repo.path, config_path=pp).fail_on == "low"

    # Invalid TOML, invalid field types, oversized file
    repo.write(".testtrust.toml", "[broken")
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'base = ""\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'fail_on = "invalid"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'strict = "yes"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'format = "xml"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'exclude_rules = "TT001"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'baseline = ""\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'rule_severity = "bad"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", '[rule_severity]\nTT999 = "low"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", "a" * (MAX_CONFIG_BYTES + 10))
    with pytest.raises(ConfigError):
        load_config(repo.path)
    (repo.path / ".testtrust.toml").unlink()

    # Invalid [tool.testtrust] in repo pyproject.toml
    repo.write("pyproject.toml", '[tool]\ntesttrust = "bad"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)

    # Empty exclude patterns & leading dot-slash
    assert not matches_exclude_path("tests/a.py", ())
    assert not matches_exclude_path("tests/a.py", ("",))
    assert matches_exclude_path("tests/fixtures/a.py", ("./tests/fixtures/**",))
    assert matches_exclude_path("tests/fixtures", ("tests/fixtures/**",))


def test_baseline_and_models_edge_cases(tmp_path: Path) -> None:
    # Empty baseline filter
    f = Finding("TT004", Severity.MEDIUM, Confidence.HEURISTIC, "t.py", 1, "T", "M")
    assert filter_baseline([f], frozenset()) == ([f], 0)

    # with_overrides + to_dict with risk & remediation
    f2 = f.with_overrides(severity=Severity.HIGH, risk="R", remediation="Fix")
    assert f2.severity == Severity.HIGH
    d = f2.to_dict()
    assert d["risk"] == "R" and d["remediation"] == "Fix"
    assert f.with_overrides() is f

    # Missing, oversized, bad JSON, string entry, bad entry
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "nope.json")
    bad_findings = tmp_path / "bad_f.json"
    bad_findings.write_text('{"findings": "not-list"}', encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad_findings)
    bad_entry = tmp_path / "bad_e.json"
    bad_entry.write_text('{"findings": [123]}', encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad_entry)
    str_bl = tmp_path / "str.json"
    str_bl.write_text(json.dumps({"findings": [f.fingerprint]}), encoding="utf-8")
    assert f.fingerprint in load_baseline(str_bl)
    huge = tmp_path / "huge.json"
    huge.write_bytes(b" " * (5 * 1024 * 1024 + 5))
    with pytest.raises(BaselineError):
        load_baseline(huge)


def test_git_index_and_scanner_edges(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.write("src/x.py", "x = 1\n")
    repo.commit_all("base")

    assert _read_index_blob(repo.path, "bad\x00p") is None
    assert _read_index_blob(repo.path, "tests/missing.py") is None

    # Staged deletion
    repo.git("rm", "tests/test_a.py")
    base_sha = repo.git("rev-parse", "HEAD")
    changes = collect_changes(repo.path, base_sha, staged_only=True)
    assert any(c.status == ChangeStatus.DELETED for c in changes)

    # Explicit missing baseline path -> BaselineError
    repo.git("checkout", "HEAD", "--", "tests/test_a.py")
    with pytest.raises(BaselineError):
        scan_repository(repo.path, base_ref="HEAD", baseline_path=repo.path / "missing.json")

    # Config rule_severity override + exclude_paths
    repo.write("tests/legacy/test_old.py", "def test_old():\n    assert 1 == 1\n")
    repo.commit_all("add old")
    repo.write("tests/legacy/test_old.py", "def test_old():\n    pass\n")
    repo.write("tests/test_a.py", "def test_a():\n    pass\n")
    cfg = ConfigModel(
        exclude_paths=("tests/legacy/**",),
        rule_severity={"TT003": Severity.LOW},
    )
    res = scan_repository(repo.path, base_ref="HEAD", config=cfg)
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.LOW
    assert res.findings[0].file == "tests/test_a.py"
    assert not res.has_blocking_findings(fail_on="none")
    assert not res.has_blocking_findings(fail_on="high")
    assert res.has_blocking_findings(fail_on="low")

    # git diff failure
    with pytest.raises(GitError):
        collect_changes(repo.path, "0" * 40)


def test_cli_error_and_output_edges(
    make_repo: Callable[[], TempRepo],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert calc() == 1\n")
    repo.commit_all("base")
    repo.write("tests/test_a.py", "def test_a():\n    pass\n")

    # Terminal output written to file
    out_txt = tmp_path / "report.txt"
    assert main(["scan", "--repo", str(repo.path), "--base", "main", "--output", str(out_txt)]) == 1
    assert "TT003" in out_txt.read_text(encoding="utf-8")

    # Markdown with baselined findings
    bl = tmp_path / "bl.json"
    write_baseline(bl, scan_repository(repo.path, base_ref="main").findings)
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--baseline",
                str(bl),
                "--format",
                "markdown",
            ]
        )
        == 0
    )
    assert "Baselined (suppressed)" in capsys.readouterr().out

    # Terminal header with baselined count
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--baseline",
                str(bl),
                "--format",
                "terminal",
            ]
        )
        == 0
    )
    assert "baselined=1" in capsys.readouterr().out

    # Unwritable init/baseline/output paths -> exit 2 (via os.fdopen OSError)
    import os

    sub = tmp_path / "sub"
    sub.mkdir()
    with patch.object(os, "fdopen", side_effect=OSError("disk full")):
        assert main(["init", "--repo", str(sub)]) == 2
        assert (
            main(
                [
                    "scan",
                    "--repo",
                    str(repo.path),
                    "--base",
                    "main",
                    "--write-baseline",
                    str(tmp_path / "b2.json"),
                ]
            )
            == 2
        )
        assert (
            main(
                [
                    "scan",
                    "--repo",
                    str(repo.path),
                    "--base",
                    "main",
                    "--format",
                    "json",
                    "--output",
                    str(tmp_path / "o.json"),
                ]
            )
            == 2
        )
    capsys.readouterr()


def test_ast_and_config_extra_branches() -> None:
    import ast

    # Literal expression helpers
    assert _is_literal_expr(ast.parse("-1", mode="eval").body)
    assert _is_literal_expr(ast.parse("[1, (2, 3), {'a': 4}]", mode="eval").body)
    assert not _is_literal_expr(ast.parse("foo()", mode="eval").body)

    # Silent handler helper
    assert not _is_silent_handler_body([])
    assert _is_silent_handler_body(ast.parse("'doc'\npass").body)
    assert _is_silent_handler_body(ast.parse("continue").body)
    assert not _is_silent_handler_body(ast.parse("x = 1").body)

    # Import collector skips stdlib/pytest
    mod = ast.parse("import os\nimport app.svc\nfrom pytest import mark\nfrom app.x import fn\n")
    syms = _collect_imports(mod.body)
    assert "app.svc" in syms and "fn" in syms and "os" not in syms and "mark" not in syms

    # Class-level parametrize & monkeypatch.setattr
    b = (
        "import pytest\n"
        "@pytest.mark.parametrize(argnames='x', argvalues=[1, 2])\n"
        "class TestP:\n"
        "    def test_v(self, x):\n"
        "        assert x > 0\n"
    )
    a = (
        "import pytest\n"
        "@pytest.mark.parametrize(argnames='x', argvalues=[1])\n"
        "class TestP:\n"
        "    def test_v(self, x, monkeypatch):\n"
        "        monkeypatch.setattr(app, 'run', lambda: 1)\n"
        "        assert x > 0\n"
    )
    res = analyze_test_change(FileChange(ChangeStatus.MODIFIED, "tests/t.py", "tests/t.py", b, a))
    assert any(f.rule_id == "TT012" for f in res)
    assert any(f.rule_id == "TT007" for f in res)

    # unittest assertEqual literal vs literal & assertRaises
    bu = (
        "import unittest\n"
        "class C(unittest.TestCase):\n"
        "    def test_e(self):\n"
        "        self.assertEqual(get(), expected)\n"
    )
    au = (
        "import unittest\n"
        "class C(unittest.TestCase):\n"
        "    def test_e(self):\n"
        "        self.assertEqual(1, 2)\n"
    )
    assert any(
        f.rule_id == "TT017"
        for f in analyze_test_change(
            FileChange(ChangeStatus.MODIFIED, "tests/t.py", "tests/t.py", bu, au)
        )
    )

    # Config discovery custom python_files pattern introduced
    p_custom = analyze_coverage_config(
        FileChange(
            ChangeStatus.MODIFIED,
            "pyproject.toml",
            "pyproject.toml",
            '[tool.pytest.ini_options]\naddopts = "-q"\n',
            '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\naddopts = "-q"\n',
        )
    )
    assert any(f.rule_id == "TT015" and f.severity == Severity.MEDIUM for f in p_custom)
    # Invalid TOML in discovery check returns [] safely
    assert (
        analyze_coverage_config(
            FileChange(ChangeStatus.MODIFIED, "pyproject.toml", "pyproject.toml", "[bad", "[bad")
        )
        == []
    )
    # Deleted config returns [] from discovery/CI checks
    assert (
        analyze_coverage_config(
            FileChange(ChangeStatus.DELETED, "pytest.ini", "pytest.ini", "[pytest]\n", None)
        )
        == []
    )
    # pyproject.toml with tool.pytest.ini_options missing
    assert (
        analyze_coverage_config(
            FileChange(
                ChangeStatus.MODIFIED,
                "pyproject.toml",
                "pyproject.toml",
                '[project]\nname = "a"\n',
                '[project]\nname = "b"\n',
            )
        )
        == []
    )
