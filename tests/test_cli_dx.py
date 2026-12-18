"""Tests for config loading, baselines, staged mode, SARIF, rules, explain, and init."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.conftest import TempRepo
from testtrust.baseline import BaselineError, load_baseline, write_baseline
from testtrust.cli import main
from testtrust.config import ConfigError, load_config, matches_exclude_path
from testtrust.formatters import format_sarif
from testtrust.models import Confidence, Finding, ScanResult, Severity
from testtrust.rules import RULES, get_rule


def test_config_validation_and_exclusions(
    tmp_path: Path, make_repo: Callable[[], TempRepo]
) -> None:
    repo = make_repo()
    assert load_config(repo.path).fail_on == "high"

    # Valid .testtrust.toml
    repo.write(
        ".testtrust.toml",
        'base = "main"\n'
        'fail_on = "medium"\n'
        'exclude_rules = ["TT007"]\n'
        'exclude_paths = ["tests/legacy/**"]\n'
        "[rule_severity]\n"
        'TT004 = "high"\n',
    )
    cfg = load_config(repo.path)
    assert cfg.base == "main"
    assert cfg.fail_on == "medium"
    assert cfg.exclude_rules == ("TT007",)
    assert cfg.rule_severity["TT004"] == Severity.HIGH

    # Unknown key, bad rule, bad severity -> ConfigError
    repo.write(".testtrust.toml", "bogus = true\n")
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", 'exclude_rules = ["TT999"]\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)
    repo.write(".testtrust.toml", '[rule_severity]\nTT004 = "critical"\n')
    with pytest.raises(ConfigError):
        load_config(repo.path)

    # Symlink config refused
    outside = tmp_path / "ext.toml"
    outside.write_text('fail_on = "low"\n', encoding="utf-8")
    dot = repo.path / ".testtrust.toml"
    dot.unlink()
    dot.symlink_to(outside)
    with pytest.raises(ConfigError):
        load_config(repo.path)
    dot.unlink()

    # pyproject.toml [tool.testtrust]
    repo.write("pyproject.toml", '[tool.testtrust]\nstrict = true\nformat = "sarif"\n')
    p_cfg = load_config(repo.path)
    assert p_cfg.effective_fail_on == "low"
    assert p_cfg.format == "sarif"

    assert matches_exclude_path("tests/legacy/old.py", ("tests/legacy/**",))
    assert not matches_exclude_path("tests/payments/test_p.py", ("tests/legacy/**",))


def test_baseline_roundtrip_and_errors(tmp_path: Path) -> None:
    f1 = Finding(
        "TT004", Severity.MEDIUM, Confidence.HEURISTIC, "tests/t.py", 10, "Weak", "msg", ("a",)
    )
    bl = tmp_path / "baseline.json"
    write_baseline(bl, [f1, f1])
    fps = load_baseline(bl)
    assert len(fps) == 1
    assert f1.fingerprint in fps

    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad)

    link = tmp_path / "link.json"
    link.symlink_to(bl)
    with pytest.raises(BaselineError):
        load_baseline(link)


def test_cli_staged_baseline_sarif_rules_explain_init(
    make_repo: Callable[[], TempRepo],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    repo = make_repo()
    repo.write("tests/test_app.py", "def test_a():\n    assert calc(1) == 2\n")
    repo.commit_all("base")

    # --staged ignores unstaged edits
    repo.write("tests/test_app.py", "def test_a():\n    pass\n")
    assert main(["scan", "--repo", str(repo.path), "--staged"]) == 0
    capsys.readouterr()

    # Staging triggers exit 1
    repo.git("add", "tests/test_app.py")
    assert main(["scan", "--repo", str(repo.path), "--staged"]) == 1
    assert "TT003" in capsys.readouterr().out

    # --write-baseline + --baseline suppresses finding even if line shifts
    bl_path = repo.path / ".testtrust-baseline.json"
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--write-baseline",
                str(bl_path),
            ]
        )
        == 0
    )
    capsys.readouterr()

    repo.write("tests/test_app.py", "\n\n\ndef test_a():\n    pass\n")
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--baseline",
                str(bl_path),
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 0
    assert payload["summary"]["baselined"] == 1

    # SARIF output & --output file
    sarif_out = tmp_path / "out.sarif"
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--format",
                "sarif",
                "--output",
                str(sarif_out),
            ]
        )
        == 1
    )
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["tool"]["driver"]["name"] == "TestTrust"
    assert len(sarif_data["runs"][0]["results"]) >= 1
    capsys.readouterr()

    # --exclude-rule & --fail-on none
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--base",
                "main",
                "--exclude-rule",
                "TT003",
                "--fail-on",
                "high",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # rules & explain
    assert main(["rules", "--format", "json"]) == 0
    rules_json = json.loads(capsys.readouterr().out)
    assert len(rules_json) == len(RULES)

    assert main(["rules", "--format", "markdown"]) == 0
    assert "| `TT001` |" in capsys.readouterr().out

    assert main(["rules"]) == 0
    assert "TT017" in capsys.readouterr().out

    assert main(["explain", "tt001"]) == 0
    assert "TT001" in capsys.readouterr().out
    assert main(["explain", "TT011", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["rule_id"] == "TT011"
    assert main(["explain", "TT999"]) == 2
    assert "Unknown rule ID" in capsys.readouterr().err

    # init (creates once, refuses overwrite without --force)
    assert main(["init", "--repo", str(tmp_path)]) == 0
    assert (tmp_path / ".testtrust.toml").exists()
    assert main(["init", "--repo", str(tmp_path)]) == 2
    assert main(["init", "--repo", str(tmp_path), "--force"]) == 0
    capsys.readouterr()

    # Direct format_sarif sanity check
    res = ScanResult(
        base_ref="main",
        resolved_base="a" * 40,
        repo_root=str(tmp_path),
        scanned_files=["tests/test_app.py"],
        findings=[
            Finding(
                "TT001", Severity.HIGH, Confidence.CONFIRMED, "tests/test_app.py", 1, "Del", "m"
            )
        ],
    )
    assert get_rule("TT001") is not None
    assert "primaryLocationLineHash" in format_sarif(res)
