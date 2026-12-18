"""Tests for coverage threshold regression checks (TT009)."""

from __future__ import annotations

from testtrust.config_check import analyze_coverage_config, is_coverage_config
from testtrust.models import ChangeStatus, Confidence, FileChange, Severity


def _cfg(path: str, before: str, after: str | None, old_path: str | None = None) -> FileChange:
    status = ChangeStatus.DELETED if after is None else ChangeStatus.MODIFIED
    return FileChange(status, path, old_path or path, before, after)


def test_is_coverage_config() -> None:
    assert is_coverage_config("pyproject.toml")
    assert is_coverage_config(".coveragerc")
    assert is_coverage_config("setup.cfg")
    assert is_coverage_config("tox.ini")
    assert is_coverage_config("pytest.ini")
    assert is_coverage_config(".github/workflows/ci.yml")
    assert is_coverage_config(".github/workflows/test.yaml")
    assert not is_coverage_config("README.md")
    assert not is_coverage_config("src/app.py")
    assert not is_coverage_config(".github/dependabot.yml")


def test_pyproject_lowered_removed_raised_and_bool_nan() -> None:
    before = "[tool.coverage.report]\nfail_under = 95\n"
    lowered = "[tool.coverage.report]\nfail_under = 80\n"
    findings = analyze_coverage_config(_cfg("pyproject.toml", before, lowered))
    assert len(findings) == 1
    assert findings[0].rule_id == "TT009"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].confidence == Confidence.CONFIRMED
    assert "95%" in findings[0].message and "80%" in findings[0].message

    removed = "[tool.coverage.report]\nshow_missing = true\n"
    assert (
        "removed"
        in analyze_coverage_config(_cfg("pyproject.toml", before, removed))[0].title.lower()
    )

    # Deleted config file
    assert (
        "removed" in analyze_coverage_config(_cfg("pyproject.toml", before, None))[0].title.lower()
    )

    # Bool or NaN cannot silently bypass TT009
    assert (
        "removed"
        in analyze_coverage_config(
            _cfg("pyproject.toml", before, "[tool.coverage.report]\nfail_under = false\n")
        )[0].title.lower()
    )
    assert (
        "removed"
        in analyze_coverage_config(
            _cfg("pyproject.toml", before, "[tool.coverage.report]\nfail_under = nan\n")
        )[0].title.lower()
    )

    # Raised threshold is clean
    assert (
        analyze_coverage_config(
            _cfg("pyproject.toml", before, "[tool.coverage.report]\nfail_under = 98\n")
        )
        == []
    )


def test_pyproject_addopts_list_and_invalid_toml() -> None:
    before = '[tool.pytest.ini_options]\naddopts = "--cov=app --cov-fail-under=90"\n'
    after = '[tool.pytest.ini_options]\naddopts = ["--cov=app", "--cov-fail-under=70", 123]\n'
    findings = analyze_coverage_config(_cfg("pyproject.toml", before, after))
    assert len(findings) == 1
    assert findings[0].rule_id == "TT009"

    # Invalid TOML in before -> skip; invalid TOML in after -> TT009 unparseable warning
    assert analyze_coverage_config(_cfg("pyproject.toml", "[broken toml", after)) == []
    unparse = analyze_coverage_config(
        _cfg("pyproject.toml", "[tool.coverage.report]\nfail_under = 95\n", "[broken")
    )
    assert len(unparse) == 1
    assert unparse[0].severity == Severity.LOW

    # Deeply nested TOML triggers RecursionError safely
    deep = "a = " + "[" * 1500 + "]" * 1500
    assert analyze_coverage_config(_cfg("pyproject.toml", deep, after)) == []


def test_ini_configs_and_rename_coveragerc_to_pyproject() -> None:
    before_cov = "[report]\nfail_under = 95 # required\n"
    after_cov = "[report]\nfail_under = 75\n"
    findings = analyze_coverage_config(_cfg(".coveragerc", before_cov, after_cov))
    assert len(findings) == 1
    assert findings[0].rule_id == "TT009"

    # Rename .coveragerc -> pyproject.toml with same threshold -> no false positive
    renamed = FileChange(
        ChangeStatus.RENAMED,
        "pyproject.toml",
        ".coveragerc",
        "[report]\nfail_under = 95\n",
        "[tool.coverage.report]\nfail_under = 95\n",
    )
    assert analyze_coverage_config(renamed) == []

    before_tox = "[testenv]\ncommands = pytest --cov=pkg --cov-fail-under 85\n"
    after_tox = "[testenv]\ncommands = pytest --cov=pkg --cov-fail-under 60\n"
    assert [f.rule_id for f in analyze_coverage_config(_cfg("tox.ini", before_tox, after_tox))] == [
        "TT009"
    ]

    assert (
        analyze_coverage_config(_cfg("setup.cfg", "[report]\nfail_under = nope\n", after_cov)) == []
    )
    assert analyze_coverage_config(_cfg("setup.cfg", "no section header", after_cov)) == []


def test_workflow_yaml_comments_and_job_insertion() -> None:
    before = (
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      # --cov-fail-under=99\n"
        "      - run: pytest --cov=app --cov-fail-under=92\n"
        "        with:\n"
        "          fail_under: 90\n"
    )
    after_lowered = (
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      # --cov-fail-under=50\n"
        "      - run: pytest --cov=app --cov-fail-under=70\n"
        "        with:\n"
        "          fail_under: 80\n"
    )
    findings = analyze_coverage_config(_cfg(".github/workflows/ci.yml", before, after_lowered))
    assert len(findings) == 2

    # Comment-only change does NOT trigger TT009
    after_comment_only = before.replace("# --cov-fail-under=99", "# --cov-fail-under=10")
    assert (
        analyze_coverage_config(_cfg(".github/workflows/ci.yml", before, after_comment_only)) == []
    )

    # Removing workflow threshold entirely
    assert analyze_coverage_config(_cfg(".github/workflows/ci.yml", before, "steps: []\n"))

    # Max threshold dropped while min unchanged
    b_two = "- run: pytest --cov-fail-under=80\n- run: pytest --cov-fail-under=95\n"
    a_two = "- run: pytest --cov-fail-under=80\n- run: pytest --cov-fail-under=90\n"
    max_drop = analyze_coverage_config(_cfg(".github/workflows/ci.yml", b_two, a_two))
    assert len(max_drop) == 1
    assert "95%" in max_drop[0].message and "90%" in max_drop[0].message
