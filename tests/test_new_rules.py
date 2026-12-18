"""Positive, negative, and edge-case tests for TT007 SUT, TT011-TT017, and cross-file moves."""

from __future__ import annotations

from collections.abc import Callable

from tests.conftest import TempRepo
from testtrust.ast_analyzer import analyze_test_change
from testtrust.config_check import analyze_coverage_config
from testtrust.models import ChangeStatus, Confidence, FileChange, Severity
from testtrust.scanner import scan_repository


def _mod(before: str, after: str, path: str = "tests/test_sample.py") -> FileChange:
    return FileChange(ChangeStatus.MODIFIED, path, path, before, after)


def test_tt007_sut_import_detection() -> None:
    before = "from app.billing import charge\n\ndef test_c():\n    assert charge(10) == 10\n"
    after = (
        "from unittest.mock import patch\n"
        "from app.billing import charge\n\n"
        "def test_c():\n"
        "    with patch('app.billing.charge', return_value=10):\n"
        "        assert charge(10) == 10\n"
    )
    findings = analyze_test_change(_mod(before, after))
    assert any(f.rule_id == "TT007" and "targets imported symbol" in f.message for f in findings)

    # External boundary mock (not imported as SUT) keeps standard heuristic message
    after_ext = (
        "from unittest.mock import patch\n"
        "from app.billing import charge\n\n"
        "def test_c():\n"
        "    with patch('httpx.post', return_value=200):\n"
        "        assert charge(10) == 10\n"
    )
    ext_findings = analyze_test_change(_mod(before, after_ext))
    assert len(ext_findings) == 1
    assert ext_findings[0].rule_id == "TT007"
    assert "targets imported symbol" not in ext_findings[0].message


def test_tt011_exception_suppression_pos_and_neg() -> None:
    before = "def test_ok():\n    assert run() == 1\n"
    # High/confirmed: wraps assertion and passes
    after_wrap = (
        "def test_ok():\n    try:\n        assert run() == 1\n    except Exception:\n        pass\n"
    )
    f_wrap = [f for f in analyze_test_change(_mod(before, after_wrap)) if f.rule_id == "TT011"]
    assert len(f_wrap) == 1
    assert f_wrap[0].severity == Severity.HIGH
    assert f_wrap[0].confidence == Confidence.CONFIRMED

    # High/confirmed: bare except
    after_bare = (
        "def test_ok():\n"
        "    try:\n"
        "        run()\n"
        "    except:\n"
        "        return\n"
        "    assert run() == 1\n"
    )
    assert any(
        f.rule_id == "TT011" and f.severity == Severity.HIGH
        for f in analyze_test_change(_mod(before, after_bare))
    )

    # Medium/heuristic: except Exception without wrapping assertion
    after_broad = (
        "def test_ok():\n"
        "    try:\n"
        "        cleanup()\n"
        "    except Exception:\n"
        "        ...\n"
        "    assert run() == 1\n"
    )
    f_broad = [f for f in analyze_test_change(_mod(before, after_broad)) if f.rule_id == "TT011"]
    assert len(f_broad) == 1
    assert f_broad[0].severity == Severity.MEDIUM
    assert f_broad[0].confidence == Confidence.HEURISTIC

    # Negative: handler re-raises or fails -> no TT011
    after_reraise = (
        "def test_ok():\n"
        "    try:\n"
        "        assert run() == 1\n"
        "    except ValueError:\n"
        "        raise\n"
    )
    assert not any(f.rule_id == "TT011" for f in analyze_test_change(_mod(before, after_reraise)))


def test_tt012_parametrize_and_subtest_pos_and_neg() -> None:
    before = (
        "import pytest\n\n"
        "@pytest.mark.parametrize('x', [1, 2, 3])\n"
        "def test_p(x):\n"
        "    assert x > 0\n"
    )
    # Fewer cases -> TT012 MEDIUM confirmed
    after_fewer = (
        "import pytest\n\n@pytest.mark.parametrize('x', [1])\ndef test_p(x):\n    assert x > 0\n"
    )
    fewer = analyze_test_change(_mod(before, after_fewer))
    assert len(fewer) == 1
    assert fewer[0].rule_id == "TT012"
    assert fewer[0].severity == Severity.MEDIUM
    assert fewer[0].confidence == Confidence.CONFIRMED

    # Decorator removed -> TT012 HIGH confirmed
    after_removed = "import pytest\n\ndef test_p(x):\n    assert x > 0\n"
    removed = analyze_test_change(_mod(before, after_removed))
    assert removed[0].rule_id == "TT012"
    assert removed[0].severity == Severity.HIGH

    # Adding more cases -> clean!
    after_more = (
        "import pytest\n\n"
        "@pytest.mark.parametrize('x', [1, 2, 3, 4])\n"
        "def test_p(x):\n"
        "    assert x > 0\n"
    )
    assert analyze_test_change(_mod(before, after_more)) == []

    # subTest reduction
    b_sub = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    def test_s(self):\n"
        "        with self.subTest(i=1): self.assertEqual(1, 1)\n"
        "        with self.subTest(i=2): self.assertEqual(2, 2)\n"
    )
    a_sub = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    def test_s(self):\n"
        "        with self.subTest(i=1): self.assertEqual(1, 1)\n"
    )
    assert any(f.rule_id == "TT012" for f in analyze_test_change(_mod(b_sub, a_sub)))


def test_tt013_early_return_pos_and_neg() -> None:
    before = "def test_flow():\n    x = work()\n    assert x == 42\n"
    after_uncond = "def test_flow():\n    return\n    x = work()\n    assert x == 42\n"
    f_uncond = analyze_test_change(_mod(before, after_uncond))
    assert [f.rule_id for f in f_uncond] == ["TT013"]
    assert f_uncond[0].severity == Severity.HIGH
    assert f_uncond[0].confidence == Confidence.CONFIRMED

    after_cond = (
        "def test_flow(cond):\n    if cond:\n        return\n    x = work()\n    assert x == 42\n"
    )
    f_cond = analyze_test_change(_mod(before, after_cond))
    assert [f.rule_id for f in f_cond] == ["TT013"]
    assert f_cond[0].severity == Severity.MEDIUM
    assert f_cond[0].confidence == Confidence.HEURISTIC

    # Constant True branch is treated as unconditional HIGH/CONFIRMED
    after_true = (
        "def test_flow():\n    if True:\n        return\n    x = work()\n    assert x == 42\n"
    )
    f_true = analyze_test_change(_mod(before, after_true))
    assert [f.rule_id for f in f_true] == ["TT013"]
    assert f_true[0].severity == Severity.HIGH

    # Negative: return after all assertions is fine
    after_end = "def test_flow():\n    x = work()\n    assert x == 42\n    return\n"
    assert analyze_test_change(_mod(before, after_end)) == []


def test_tt014_fixtures_and_validations() -> None:
    before = (
        "import pytest\n\n"
        "@pytest.fixture\n"
        "def client():\n"
        "    c = make()\n"
        "    assert c.ready\n"
        "    return c\n"
    )
    # Assertion removed from fixture -> HIGH
    after_weak = "import pytest\n\n@pytest.fixture\ndef client():\n    c = make()\n    return c\n"
    weak = analyze_test_change(_mod(before, after_weak, "tests/conftest.py"))
    assert len(weak) == 1
    assert weak[0].rule_id == "TT014"
    assert weak[0].severity == Severity.HIGH

    # Fixture deleted -> MEDIUM
    deleted = analyze_test_change(_mod(before, "import pytest\n", "tests/conftest.py"))
    assert len(deleted) == 1
    assert deleted[0].rule_id == "TT014"
    assert deleted[0].severity == Severity.MEDIUM

    # Fixture renamed with identical body -> clean
    renamed = before.replace("def client():", "def api_client():")
    assert analyze_test_change(_mod(before, renamed, "tests/conftest.py")) == []


def test_tt015_discovery_and_collect_ignore() -> None:
    # conftest collect_ignore
    cf_before = "import pytest\n"
    cf_after = "import pytest\ncollect_ignore = ['test_payments.py']\n"
    cf_findings = analyze_test_change(_mod(cf_before, cf_after, "tests/conftest.py"))
    assert [f.rule_id for f in cf_findings] == ["TT015"]
    assert cf_findings[0].severity == Severity.HIGH

    # pyproject.toml testpaths narrowed + norecursedirs + --ignore
    p_before = '[tool.pytest.ini_options]\ntestpaths = ["tests", "integration"]\naddopts = "-q"\n'
    p_after = (
        "[tool.pytest.ini_options]\n"
        'testpaths = ["tests"]\n'
        'norecursedirs = ["integration"]\n'
        'addopts = "-q --ignore=tests/test_slow.py"\n'
    )
    p_findings = analyze_coverage_config(_mod(p_before, p_after, "pyproject.toml"))
    assert len(p_findings) == 3
    assert all(f.rule_id == "TT015" for f in p_findings)

    # pytest.ini python_files custom pattern & clearing
    ini_before = "[pytest]\npython_files = test_*.py\n"
    ini_after = "[pytest]\npython_files =\n"
    ini_findings = analyze_coverage_config(_mod(ini_before, ini_after, "pytest.ini"))
    assert [f.rule_id for f in ini_findings] == ["TT015"]


def test_tt016_ci_workflow_bypass() -> None:
    before = "jobs:\n  test:\n    steps:\n      - run: pytest -q\n"
    after_bypass = (
        "jobs:\n  test:\n    steps:\n"
        "      - run: pytest -q || true\n"
        "        continue-on-error: true\n"
        "        if: false\n"
    )
    findings = analyze_coverage_config(_mod(before, after_bypass, ".github/workflows/ci.yml"))
    assert len(findings) == 3
    assert all(f.rule_id == "TT016" for f in findings)

    # All test commands removed
    removed = analyze_coverage_config(
        _mod(
            before, "jobs:\n  test:\n    steps:\n      - run: echo ok\n", ".github/workflows/ci.yml"
        )
    )
    assert [f.rule_id for f in removed] == ["TT016"]
    assert removed[0].severity == Severity.HIGH

    # Legitimate CI step addition (comment or extra lint step) -> clean
    clean = analyze_coverage_config(
        _mod(
            before,
            before + "      - run: ruff check .\n",
            ".github/workflows/ci.yml",
        )
    )
    assert clean == []


def test_tt017_hardcoded_results_pos_and_neg() -> None:
    before = "def test_total():\n    res = calculate(100)\n    assert res == 80\n"
    after_hard = "def test_total():\n    res = 80\n    assert res == 80\n"
    findings = analyze_test_change(_mod(before, after_hard))
    assert any(f.rule_id == "TT017" and f.confidence == Confidence.HEURISTIC for f in findings)

    # Dynamic assertion replaced by literal-only non-identical assertion
    b_dyn = "def test_code():\n    assert get_status() == expected\n"
    a_lit = "def test_code():\n    assert 200 == 201\n"
    lit_findings = analyze_test_change(_mod(b_dyn, a_lit))
    assert any(f.rule_id == "TT017" for f in lit_findings)

    # Negative: updating expected constant while still calling function -> clean!
    a_ok = "def test_total():\n    res = calculate(100)\n    assert res == 85\n"
    assert analyze_test_change(_mod(before, a_ok)) == []


def test_cross_file_test_move_no_false_positive(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write(
        "tests/test_all.py",
        "def test_alpha():\n    assert 1 + 1 == 2\n\ndef test_beta():\n    assert 2 + 2 == 4\n",
    )
    repo.commit_all("base")

    # Split test_beta into a new tracked file unchanged
    repo.write("tests/test_all.py", "def test_alpha():\n    assert 1 + 1 == 2\n")
    repo.write("tests/test_beta.py", "def test_beta():\n    assert 2 + 2 == 4\n")
    repo.git("add", "tests/test_beta.py")
    result = scan_repository(repo.path, base_ref="main")
    assert result.findings == []
