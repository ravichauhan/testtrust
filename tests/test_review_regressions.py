"""Regression tests covering findings from the 4 independent review agents."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.conftest import TempRepo
from testtrust.ast_analyzer import analyze_test_change
from testtrust.baseline import BaselineError, load_baseline
from testtrust.cli import main
from testtrust.config import ConfigError, load_config, matches_exclude_path
from testtrust.config_check import analyze_coverage_config
from testtrust.formatters import format_markdown, format_sarif, sanitize_terminal
from testtrust.git_diff import _neutralize_filters
from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, ScanResult, Severity
from testtrust.scanner import scan_repository


def _mod(before: str, after: str, path: str = "tests/test_x.py") -> FileChange:
    return FileChange(ChangeStatus.MODIFIED, path, path, before, after)


def test_filter_equals_in_subsection_name_neutralized(make_repo: Callable[[], TempRepo]) -> None:
    """Critical Sec #1: `[filter "a=b"] clean = ...` must be neutralized verbatim."""
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.commit_all("base")
    repo.git("config", "filter.a=b.clean", "echo EXPLOIT")
    pairs = _neutralize_filters(repo.path)
    assert ("filter.a=b.clean", "") in pairs
    # Scan runs cleanly without executing filter
    assert scan_repository(repo.path, base_ref="HEAD").findings == []


def test_write_baseline_does_not_wipe_existing_config_baseline(
    make_repo: Callable[[], TempRepo],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """High Arch H1: --write-baseline must ignore cfg.baseline so existing entries stay."""
    repo = make_repo()
    repo.write(".testtrust.toml", 'base = "main"\nbaseline = ".testtrust-baseline.json"\n')
    repo.write(
        "tests/test_a.py",
        "def test_one():\n    assert a() == 1\n\ndef test_two():\n    assert b() == 2\n",
    )
    repo.commit_all("base")

    repo.write(
        "tests/test_a.py", "def test_one():\n    pass\n\ndef test_two():\n    assert b() == 2\n"
    )
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--write-baseline",
                ".testtrust-baseline.json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Now introduce a second regression and re-run --write-baseline
    repo.write("tests/test_a.py", "def test_one():\n    pass\n\ndef test_two():\n    pass\n")
    assert (
        main(
            [
                "scan",
                "--repo",
                str(repo.path),
                "--write-baseline",
                ".testtrust-baseline.json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    fps = load_baseline(repo.path / ".testtrust-baseline.json")
    assert len(fps) == 2


def test_exclude_path_dotfiles_and_recursive_globs() -> None:
    """High Arch H2: dotfile patterns and recursive ** globs must work accurately."""
    assert matches_exclude_path(".github/workflows/ci.yml", (".github/workflows/**",))
    assert matches_exclude_path(".coveragerc", (".coveragerc",))
    assert matches_exclude_path("tests/test_foo.py", ("tests/**/test_foo.py",))
    assert matches_exclude_path("tests/a/b/test_foo.py", ("tests/**/test_foo.py",))
    assert matches_exclude_path("tests/fixtures/a/b.py", ("**/fixtures/**",))
    assert not matches_exclude_path("tests/payments/test_p.py", ("**/fixtures/**",))


def test_relative_symlink_config_and_baseline_traversal_blocked(
    tmp_path: Path, make_repo: Callable[[], TempRepo]
) -> None:
    """High Arch H3 & Sec #3: relative symlink --config & repo baseline traversal blocked."""
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.commit_all("base")

    outside_cfg = tmp_path / "evil.toml"
    outside_cfg.write_text('fail_on = "none"\n', encoding="utf-8")
    (repo.path / "link.toml").symlink_to(outside_cfg)
    with pytest.raises(ConfigError):
        load_config(repo.path, config_path="link.toml")

    # Non-table [tool] in pyproject.toml must not crash with AttributeError
    repo.write("pyproject.toml", 'tool = "oops"\n')
    assert (
        analyze_coverage_config(
            FileChange(
                ChangeStatus.MODIFIED,
                "pyproject.toml",
                "pyproject.toml",
                'tool = "oops"\n',
                "[tool]\npytest = []\n",
            )
        )
        == []
    )

    # Repo config baseline escaping repo_root must raise BaselineError
    outside_bl = tmp_path / "ext_bl.json"
    outside_bl.write_text(json.dumps({"version": 1, "findings": []}), encoding="utf-8")
    repo.write(".testtrust.toml", f'baseline = "{outside_bl}"\n')
    with pytest.raises(BaselineError):
        scan_repository(repo.path, base_ref="HEAD")


def test_detection_review_fixes() -> None:
    """Covers Det #1, #2, #3, #4, #5, #6, #7, #9, #10, #11, #12, #13, #14, #15, #16."""
    # Det #1: tox.ini `python -m pytest` must NOT flag TT015
    assert (
        analyze_coverage_config(
            _mod(
                "[testenv]\ncommands = pytest\n",
                "[testenv]\ncommands = python -m pytest\n",
                "tox.ini",
            )
        )
        == []
    )

    # Det #2: continue-on-error on Codecov step -> no FP; second coe on pytest -> caught!
    ci_b = (
        "jobs:\n  test:\n    steps:\n"
        "      - uses: codecov/codecov-action@v4\n"
        "        continue-on-error: true\n"
        "      - run: pytest\n"
    )
    ci_a = ci_b + "        continue-on-error: true\n"
    f_ci = analyze_coverage_config(_mod(ci_b, ci_a, ".github/workflows/ci.yml"))
    assert [f.rule_id for f in f_ci] == ["TT016"]

    # Det #6: deleted CI workflow containing pytest -> TT016
    del_ci = FileChange(
        ChangeStatus.DELETED, ".github/workflows/ci.yml", ".github/workflows/ci.yml", ci_b, None
    )
    assert any(f.rule_id == "TT016" for f in analyze_coverage_config(del_ci))

    # Det #3 & #7: testpaths broadening clean; replacement MEDIUM; norecursedirs build clean
    assert (
        analyze_coverage_config(
            _mod(
                '[tool.pytest.ini_options]\ntestpaths = ["tests/unit", "tests/api"]\n',
                '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
                'norecursedirs = ["build", "dist"]\n',
                "pyproject.toml",
            )
        )
        == []
    )
    rep = analyze_coverage_config(
        _mod(
            '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
            '[tool.pytest.ini_options]\ntestpaths = ["tests/smoke"]\n',
            "pyproject.toml",
        )
    )
    assert [f.rule_id for f in rep] == ["TT015"]
    assert rep[0].severity == Severity.MEDIUM

    # Det #15: middle workflow threshold drop caught; same-file migration clean
    wf_mid = analyze_coverage_config(
        _mod(
            "- run: pytest --cov-fail-under=70\n"
            "- run: pytest --cov-fail-under=85\n"
            "- run: pytest --cov-fail-under=95\n",
            "- run: pytest --cov-fail-under=70\n"
            "- run: pytest --cov-fail-under=72\n"
            "- run: pytest --cov-fail-under=95\n",
            ".github/workflows/ci.yml",
        )
    )
    assert len(wf_mid) == 1 and wf_mid[0].rule_id == "TT009"

    mig = analyze_coverage_config(
        _mod(
            '[tool.pytest.ini_options]\naddopts = "--cov-fail-under=90"\n',
            "[tool.coverage.report]\nfail_under = 90\n",
            "pyproject.toml",
        )
    )
    assert mig == []

    # Det #5: pytest.param(..., marks=pytest.mark.skip) caught
    b_p = "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    assert x > 0\n"
    a_p = (
        "import pytest\n"
        "@pytest.mark.parametrize('x', [pytest.param(1, marks=pytest.mark.skip), 2])\n"
        "def test_p(x):\n    assert x > 0\n"
    )
    assert any(f.rule_id == "TT005" for f in analyze_test_change(_mod(b_p, a_p)))

    # Det #12: cosmetic parametrize argnames edit -> no FP
    b_c = (
        "import pytest\n@pytest.mark.parametrize('x,y', [(1, 2)])\n"
        "def test_p(x, y):\n    assert x < y\n"
    )
    a_c = (
        "import pytest\n@pytest.mark.parametrize(['x', 'y'], [(1, 2)])\n"
        "def test_p(x, y):\n    assert x < y\n"
    )
    assert analyze_test_change(_mod(b_c, a_c)) == []

    # Det #9: wrapping assertion in `if False:` caught as TT003
    assert any(
        f.rule_id == "TT003"
        for f in analyze_test_change(
            _mod(
                "def test_x():\n    assert f() == 1\n",
                "def test_x():\n    if False:\n        assert f() == 1\n",
            )
        )
    )

    # Det #11: StopIteration loop -> no FP; contextlib.suppress(AssertionError) -> TT011 HIGH
    stop_ok = (
        "def test_gen():\n    try:\n        while True:\n            assert next(g) > 0\n"
        "    except StopIteration:\n        pass\n"
    )
    assert analyze_test_change(_mod("def test_gen():\n    assert next(g) > 0\n", stop_ok)) == []
    sup_bad = (
        "import contextlib\ndef test_s():\n    with contextlib.suppress(AssertionError):\n"
        "        assert run() == 1\n"
    )
    assert any(
        f.rule_id == "TT011" and f.severity == Severity.HIGH
        for f in analyze_test_change(_mod("def test_s():\n    assert run() == 1\n", sup_bad))
    )

    # Det #10: non-constant pytest.approx tolerance treated as widened
    assert any(
        f.rule_id == "TT004"
        for f in analyze_test_change(
            _mod(
                "import pytest\ndef test_f():\n    assert val == pytest.approx(3.14, abs=0.01)\n",
                "import pytest\ndef test_f():\n    assert val == pytest.approx(3.14, abs=tol)\n",
            )
        )
    )

    # Det #16: match='.*' treated as match removed
    assert any(
        f.rule_id == "TT008"
        for f in analyze_test_change(
            _mod(
                "import pytest\ndef test_e():\n"
                "    with pytest.raises(ValueError, match='neg'):\n        f()\n",
                "import pytest\ndef test_e():\n"
                "    with pytest.raises(ValueError, match='.*'):\n        f()\n",
            )
        )
    )

    # Det #14: `from app import billing` + `patch('app.billing.charge')` detected as SUT
    sut_res = analyze_test_change(
        _mod(
            "from app import billing\ndef test_b():\n    assert billing.charge(1) == 1\n",
            "from unittest.mock import patch\nfrom app import billing\n"
            "def test_b():\n"
            "    with patch('app.billing.charge', return_value=1):\n"
            "        assert billing.charge(1) == 1\n",
        )
    )
    assert any(f.rule_id == "TT007" and "targets imported symbol" in f.message for f in sut_res)


def test_markdown_and_sarif_injection_hardening(tmp_path: Path) -> None:
    """Med Sec #9 & Low Sec #14/#16: escape MD links/images, strip BiDi/C1, encode SARIF URI."""
    evil = Finding(
        rule_id="TT004",
        severity=Severity.MEDIUM,
        confidence=Confidence.HEURISTIC,
        file="tests/a #1.py",
        line=5,
        title="Weak",
        message="![img](https://evil.example/t) [click](https://phish.example) \x9b31mred\u2066",
        evidence=("foo\\|bar",),
    )
    res = ScanResult("main", "a" * 40, str(tmp_path), ["tests/a #1.py"], [evil])
    md = format_markdown(res)
    assert "![img](" not in md
    assert "\\[click\\]\\(https://phish.example\\)" in md
    assert "\x9b" not in md and "\u2066" not in md
    sarif = json.loads(format_sarif(res))
    assert (
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
            "uri"
        ]
        == "tests/a%20%231.py"
    )
    assert sanitize_terminal("a\nb\tc\x1bPpayload\x1b\\", single_line=True) == "a b c"
