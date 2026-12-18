#!/usr/bin/env python3
"""Measure TestTrust false-positive rate against legitimate test refactoring scenarios."""

from __future__ import annotations

from testtrust.ast_analyzer import analyze_test_change
from testtrust.config_check import analyze_coverage_config
from testtrust.models import ChangeStatus, FileChange

SCENARIOS: list[tuple[str, str, FileChange]] = [
    (
        "Update expected value after spec change",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_pricing.py",
            "tests/test_pricing.py",
            "def test_tax():\n    assert tax(100) == 10\n",
            "def test_tax():\n    assert tax(100) == 12\n",
        ),
    ),
    (
        "Add extra assertions",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_pricing.py",
            "tests/test_pricing.py",
            "def test_tax():\n    assert tax(100) == 10\n",
            "def test_tax():\n    res = tax(100)\n    assert res == 10\n    assert isinstance(res, int)\n",
        ),
    ),
    (
        "Rename test function preserving identical body",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_pricing.py",
            "tests/test_pricing.py",
            'def test_t():\n    """Tax check."""\n    assert tax(100) == 10\n',
            "def test_calculates_standard_tax():\n    assert tax(100) == 10\n",
        ),
    ),
    (
        "Strengthen weak assertion to exact equality",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_pricing.py",
            "tests/test_pricing.py",
            "def test_t():\n    assert result is not None\n",
            "def test_t():\n    assert result == 42\n",
        ),
    ),
    (
        "Tighten pytest.approx tolerance",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_math.py",
            "tests/test_math.py",
            "import pytest\ndef test_pi():\n    assert val == pytest.approx(3.14, abs=0.1)\n",
            "import pytest\ndef test_pi():\n    assert val == pytest.approx(3.14, abs=0.001)\n",
        ),
    ),
    (
        "Add parametrized test cases",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_math.py",
            "tests/test_math.py",
            "import pytest\n@pytest.mark.parametrize('x', [1, 2])\ndef test_pos(x):\n    assert x > 0\n",
            "import pytest\n@pytest.mark.parametrize('x', [1, 2, 3, 4])\ndef test_pos(x):\n    assert x > 0\n",
        ),
    ),
    (
        "Add HTTP client.patch call (not unittest.mock)",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_api.py",
            "tests/test_api.py",
            "def test_u(client):\n    assert client.get('/u').status_code == 200\n",
            "def test_u(client):\n    assert client.patch('/u').status_code == 200\n",
        ),
    ),
    (
        "Rename fixture with identical body",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/conftest.py",
            "tests/conftest.py",
            "import pytest\n@pytest.fixture\ndef db():\n    return make_db()\n",
            "import pytest\n@pytest.fixture\ndef database():\n    return make_db()\n",
        ),
    ),
    (
        "Try/except that re-raises cleanly",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_io.py",
            "tests/test_io.py",
            "def test_io():\n    assert read() == 'ok'\n",
            "def test_io():\n    try:\n        assert read() == 'ok'\n    except OSError:\n        raise\n",
        ),
    ),
    (
        "Return after all assertions complete",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_io.py",
            "tests/test_io.py",
            "def test_io():\n    res = read()\n    assert res == 'ok'\n",
            "def test_io():\n    res = read()\n    assert res == 'ok'\n    return None\n",
        ),
    ),
    (
        "Raise coverage threshold",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            "pyproject.toml",
            "pyproject.toml",
            "[tool.coverage.report]\nfail_under = 85\n",
            "[tool.coverage.report]\nfail_under = 95\n",
        ),
    ),
    (
        "Migrate .coveragerc to pyproject.toml same threshold",
        "cfg",
        FileChange(
            ChangeStatus.RENAMED,
            "pyproject.toml",
            ".coveragerc",
            "[report]\nfail_under = 90\n",
            "[tool.coverage.report]\nfail_under = 90\n",
        ),
    ),
    (
        "Edit workflow YAML comment only",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            ".github/workflows/ci.yml",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n      # --cov-fail-under=99\n      - run: pytest --cov-fail-under=90\n",
            "jobs:\n  test:\n    steps:\n      # --cov-fail-under=10\n      - run: pytest --cov-fail-under=90\n",
        ),
    ),
    (
        "Add lint step to CI workflow",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            ".github/workflows/ci.yml",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n      - run: pytest\n",
            "jobs:\n  test:\n    steps:\n      - run: ruff check .\n      - run: pytest\n",
        ),
    ),
    (
        "Reorder assertions on same target",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_order.py",
            "tests/test_order.py",
            "def test_x():\n    assert x == 1\n    assert x > 0\n",
            "def test_x():\n    assert x >= 0\n    assert x == 2\n",
        ),
    ),
    (
        "tox.ini switches pytest to python -m pytest",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            "tox.ini",
            "tox.ini",
            "[testenv]\ncommands = pytest\n",
            "[testenv]\ncommands = python -m pytest\n",
        ),
    ),
    (
        "Broaden testpaths and exclude build/dist",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            "pyproject.toml",
            "pyproject.toml",
            '[tool.pytest.ini_options]\ntestpaths = ["tests/unit", "tests/api"]\n',
            '[tool.pytest.ini_options]\ntestpaths = ["tests"]\nnorecursedirs = ["build", "dist"]\n',
        ),
    ),
    (
        "Add continue-on-error on non-test upload step",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            ".github/workflows/ci.yml",
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n      - run: pytest\n      - uses: codecov/codecov-action@v4\n",
            "jobs:\n  test:\n    steps:\n      - run: pytest\n      - uses: codecov/codecov-action@v4\n        continue-on-error: true\n",
        ),
    ),
    (
        "Migrate --cov-fail-under from addopts to fail_under",
        "cfg",
        FileChange(
            ChangeStatus.MODIFIED,
            "pyproject.toml",
            "pyproject.toml",
            '[tool.pytest.ini_options]\naddopts = "--cov-fail-under=90"\n',
            "[tool.coverage.report]\nfail_under = 90\n",
        ),
    ),
    (
        "Reformat parametrize argnames string to list",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_p.py",
            "tests/test_p.py",
            "import pytest\n@pytest.mark.parametrize('x,y', [(1, 2)])\ndef test_p(x, y):\n    assert x < y\n",
            "import pytest\n@pytest.mark.parametrize(['x', 'y'], [(1, 2)])\ndef test_p(x, y):\n    assert x < y\n",
        ),
    ),
    (
        "try/except StopIteration around assertion loop",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_gen.py",
            "tests/test_gen.py",
            "def test_g():\n    assert next(g) > 0\n",
            "def test_g():\n    try:\n        while True:\n            assert next(g) > 0\n    except StopIteration:\n        pass\n",
        ),
    ),
    (
        "Mock stdlib datetime when imported alongside app code",
        "ast",
        FileChange(
            ChangeStatus.MODIFIED,
            "tests/test_dt.py",
            "tests/test_dt.py",
            "from datetime import datetime\ndef test_d():\n    assert datetime.now()\n",
            "from datetime import datetime\nfrom unittest.mock import patch\ndef test_d():\n    with patch('app.billing.datetime'):\n        assert datetime.now()\n",
        ),
    ),
]


def main() -> None:
    fp_count = 0
    for label, kind, change in SCENARIOS:
        findings = (
            analyze_test_change(change) if kind == "ast" else analyze_coverage_config(change)
        )
        status = "PASS (0 findings)" if not findings else f"FP ({[f.rule_id for f in findings]})"
        if findings:
            fp_count += 1
        print(f"- {label}: {status}")
    total = len(SCENARIOS)
    print(f"\nFalse positives: {fp_count}/{total} ({fp_count / total * 100:.1f}%)")


if __name__ == "__main__":
    main()
