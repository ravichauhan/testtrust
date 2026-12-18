"""Positive, negative, and edge-case tests for AST analysis (TT001-TT008, TT010)."""

from __future__ import annotations

from testtrust.ast_analyzer import analyze_test_change, is_test_file, is_test_or_conftest
from testtrust.models import ChangeStatus, Confidence, FileChange, Severity


def _mod(before: str, after: str, path: str = "tests/test_sample.py") -> FileChange:
    return FileChange(
        status=ChangeStatus.MODIFIED,
        path=path,
        old_path=path,
        before_content=before,
        after_content=after,
    )


def test_is_test_file_classification() -> None:
    assert is_test_file("tests/test_auth.py")
    assert is_test_file("pkg/auth_test.py")
    assert is_test_file("test/helpers.py")
    assert is_test_file("test_root.py")
    assert not is_test_file("tests/__init__.py")
    assert not is_test_file("tests/conftest.py")
    assert is_test_or_conftest("tests/conftest.py")
    assert not is_test_file("src/testtrust/cli.py")
    assert not is_test_file("tests/data.json")


def test_tt001_deleted_renamed_out_and_typechange() -> None:
    deleted = FileChange(
        ChangeStatus.DELETED,
        "tests/test_auth.py",
        "tests/test_auth.py",
        "def test_login():\n    assert 1 == 1\n",
        None,
    )
    findings = analyze_test_change(deleted)
    assert len(findings) == 1
    assert findings[0].rule_id == "TT001"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].confidence == Confidence.CONFIRMED
    assert "1 test(s)" in findings[0].message

    broken = FileChange(
        ChangeStatus.DELETED, "tests/test_broken.py", "tests/test_broken.py", "def test_b(:\n", None
    )
    assert "(unparsed)" in analyze_test_change(broken)[0].message

    empty_valid = FileChange(
        ChangeStatus.DELETED,
        "tests/helpers.py",
        "tests/helpers.py",
        "def helper():\n    pass\n",
        None,
    )
    assert "containing 0 test(s)" in analyze_test_change(empty_valid)[0].message

    unreadable_del = FileChange(
        ChangeStatus.DELETED, "tests/test_u.py", "tests/test_u.py", None, None
    )
    assert "(unreadable)" in analyze_test_change(unreadable_del)[0].message

    # conftest deletion does not trigger TT001
    conftest_del = FileChange(
        ChangeStatus.DELETED, "tests/conftest.py", "tests/conftest.py", "x = 1\n", None
    )
    assert analyze_test_change(conftest_del) == []

    # Renamed out of test directory
    renamed_out = FileChange(
        ChangeStatus.RENAMED,
        "src/helper.py",
        "tests/test_x.py",
        "def test_x():\n    assert 1 == 1\n",
        "def test_x():\n    assert 1 == 1\n",
    )
    out_findings = analyze_test_change(renamed_out)
    assert [f.rule_id for f in out_findings] == ["TT001"]
    assert out_findings[0].severity == Severity.HIGH

    # Typechange to symlink
    tc = FileChange(
        ChangeStatus.TYPECHANGE,
        "tests/test_x.py",
        "tests/test_x.py",
        "def test_x():\n    assert 1 == 1\n",
        None,
    )
    tc_findings = analyze_test_change(tc)
    assert [f.rule_id for f in tc_findings] == ["TT001"]


def test_tt002_removed_tests_and_rename_edge_cases() -> None:
    before = "def test_one():\n    assert 1 == 1\n\nasync def test_two():\n    assert 2 == 2\n"
    after = "def test_one():\n    assert 1 == 1\n"
    findings = analyze_test_change(_mod(before, after))
    assert [f.rule_id for f in findings] == ["TT002"]
    assert "test_two" in findings[0].message
    assert findings[0].line == 4

    # Pure rename with docstring stripped -> no false positive
    b_ren = 'def test_old():\n    """Doc."""\n    x = 1 + 1\n    assert x == 2\n'
    a_ren = "def test_new():\n    x = 1 + 1\n    assert x == 2\n"
    assert analyze_test_change(_mod(b_ren, a_ren)) == []

    # Rename + skip must NOT bypass detection
    a_ren_skip = (
        "import pytest\n@pytest.mark.skip(reason='flaky')\n"
        "def test_new():\n    x = 1 + 1\n    assert x == 2\n"
    )
    ren_skip_findings = analyze_test_change(_mod(b_ren, a_ren_skip))
    assert [f.rule_id for f in ren_skip_findings] == ["TT005"]

    # Deleting 2 identical-body tests while keeping 1 renamed copy -> still flags 1 TT002
    b_dup = "def test_a():\n    assert 1 == 1\n\ndef test_b():\n    assert 1 == 1\n"
    a_dup = "def test_c():\n    assert 1 == 1\n"
    dup_findings = analyze_test_change(_mod(b_dup, a_dup))
    assert [f.rule_id for f in dup_findings] == ["TT002"]


def test_tt003_removed_assertion_and_nested_def_guard() -> None:
    before = "def test_calc():\n    res = 2 + 2\n    assert res == 4\n    assert res > 0\n"
    after_partial = "def test_calc():\n    res = 2 + 2\n    assert res == 4\n"
    findings = analyze_test_change(_mod(before, after_partial))
    assert len(findings) == 1
    assert findings[0].rule_id == "TT003"
    assert "1 assertion(s) removed" in findings[0].message

    after_all = "def test_calc():\n    res = 2 + 2\n    pass\n"
    findings_all = analyze_test_change(_mod(before, after_all))
    assert "All 2 assertion(s) removed" in findings_all[0].message

    # Uncalled inner function assertion must NOT mask removal
    after_nested = (
        "def test_calc():\n"
        "    res = 2 + 2\n"
        "    assert res == 4\n"
        "    def never_called():\n"
        "        assert res > 0\n"
    )
    nested_findings = analyze_test_change(_mod(before, after_nested))
    assert [f.rule_id for f in nested_findings] == ["TT003"]


def test_tt004_weakened_assertions_and_tautologies() -> None:
    cases = [
        ("assert res == 42", "assert res"),
        ("assert res == 42", "assert res is not None"),
        ("assert len(items) == 3", "assert len(items) > 0"),
        ("assert len(items) == 3", "assert len(items)"),
        ("assert res == 42", "assert isinstance(res, int)"),
        ("assert res == 42", "assert res != 0"),
    ]
    for old_stmt, new_stmt in cases:
        findings = analyze_test_change(
            _mod(f"def test_x():\n    {old_stmt}\n", f"def test_x():\n    {new_stmt}\n")
        )
        tt004 = next(f for f in findings if f.rule_id == "TT004")
        assert tt004.severity == Severity.MEDIUM
        assert tt004.confidence == Confidence.HEURISTIC

    for taut in (
        "assert True",
        "assert res == res",
        "assert 1",
        "assert not False",
        "assert x == 1 or True",
    ):
        findings = analyze_test_change(
            _mod("def test_x():\n    assert res == 42\n", f"def test_x():\n    {taut}\n")
        )
        assert findings[0].rule_id == "TT004"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].confidence == Confidence.CONFIRMED

    # Side-effectful f() == f() is heuristic, not confirmed
    call_taut = analyze_test_change(
        _mod(
            "def test_x():\n    assert res == 42\n",
            "def test_x():\n    assert compute() == compute()\n",
        )
    )
    assert call_taut[0].rule_id == "TT004"
    assert call_taut[0].severity == Severity.MEDIUM
    assert call_taut[0].confidence == Confidence.HEURISTIC

    # Long (>90 char) expression differing only at the end must NOT cancel out
    long_var = "very_long_variable_name_" * 4 + "end"
    long_before = f"def test_long():\n    assert {long_var} == 1\n"
    long_after = f"def test_long():\n    assert {long_var} == {long_var}\n"
    long_findings = analyze_test_change(_mod(long_before, long_after))
    assert any(f.rule_id == "TT004" and f.severity == Severity.HIGH for f in long_findings)


def test_tt004_reordered_same_target_no_false_positive() -> None:
    before = "def test_x():\n    assert x == 1\n    assert x > 0\n"
    after = "def test_x():\n    assert x >= 0\n    assert x == 2\n"
    assert analyze_test_change(_mod(before, after)) == []


def test_tt004_unittest_and_approx_and_any() -> None:
    before = (
        "import unittest\n"
        "class MyCase(unittest.TestCase):\n"
        "    def test_val(self):\n"
        "        self.assertEqual(res, 42)\n"
    )
    assert any(
        f.rule_id == "TT004" and f.confidence == Confidence.HEURISTIC
        for f in analyze_test_change(
            _mod(before, before.replace("assertEqual(res, 42)", "assertTrue(res)"))
        )
    )
    assert any(
        f.rule_id == "TT004" and f.severity == Severity.HIGH
        for f in analyze_test_change(
            _mod(before, before.replace("assertEqual(res, 42)", "assertEqual(res, res)"))
        )
    )
    assert any(
        f.rule_id == "TT004" and f.severity == Severity.HIGH
        for f in analyze_test_change(
            _mod(before, before.replace("assertEqual(res, 42)", "assertFalse(False)"))
        )
    )
    assert any(
        f.rule_id == "TT004"
        for f in analyze_test_change(
            _mod(before, before.replace("assertEqual(res, 42)", "assertGreater(res, 0)"))
        )
    )

    # mock.ANY
    f_any = analyze_test_change(
        _mod(
            "def test_a():\n    assert payload == {'id': 1}\n",
            "from unittest.mock import ANY\ndef test_a():\n    assert payload == {'id': ANY}\n",
        )
    )
    assert any(f.rule_id == "TT004" and "ANY" in f.title for f in f_any)

    # Exact -> approx, default approx -> abs=10.0, positional rel, and tightened approx
    b_exact = "import pytest\ndef test_f():\n    assert val == 1.0\n"
    a_approx = "import pytest\ndef test_f():\n    assert val == pytest.approx(1.0)\n"
    assert any(f.rule_id == "TT004" for f in analyze_test_change(_mod(b_exact, a_approx)))

    a_wide_abs = "import pytest\ndef test_f():\n    assert val == pytest.approx(1.0, abs=10.0)\n"
    assert any(f.rule_id == "TT004" for f in analyze_test_change(_mod(a_approx, a_wide_abs)))

    b_pos = "import pytest\ndef test_f():\n    assert val == pytest.approx(1.0, 1e-6, 1e-9)\n"
    a_pos_wide = "import pytest\ndef test_f():\n    assert val == pytest.approx(1.0, 1e-2, 1e-9)\n"
    assert any(f.rule_id == "TT004" for f in analyze_test_change(_mod(b_pos, a_pos_wide)))

    a_tighter = (
        "import pytest\ndef test_f():\n    assert val == pytest.approx(1.0, rel=1e-9, abs=1e-12)\n"
    )
    assert analyze_test_change(_mod(a_approx, a_tighter)) == []


def test_tt005_and_tt006_markers_and_if_skip() -> None:
    before = "import pytest\n\nclass TestSuite:\n    def test_a(self):\n        assert 1 == 1\n"
    after_skip = (
        "import pytest\n\n"
        "@pytest.mark.skip(reason='later')\n"
        "class TestSuite:\n"
        "    @pytest.mark.skipif(True, reason='env')\n"
        "    def test_a(self):\n"
        "        if False:\n"
        "            pytest.skip('cond')\n"
        "        pytest.skip('uncond')\n"
        "        assert 1 == 1\n"
    )
    findings = analyze_test_change(_mod(before, after_skip))
    # @mark.skip, @mark.skipif(True), pytest.skip('uncond') are HIGH; if False dead branch skipped
    assert sum(1 for f in findings if f.rule_id == "TT005" and f.severity == Severity.HIGH) == 3
    assert sum(1 for f in findings if f.rule_id == "TT005" and f.severity == Severity.MEDIUM) == 0

    # Annotated pytestmark
    after_xfail = (
        "import pytest\n"
        "pytestmark: object = pytest.mark.xfail(reason='broken')\n\n"
        "class TestSuite:\n"
        "    @pytest.mark.xfail\n"
        "    def test_a(self):\n"
        "        assert 1 == 1\n"
    )
    xfail_findings = analyze_test_change(_mod(before, after_xfail))
    assert len(xfail_findings) == 2
    assert all(
        f.rule_id == "TT006" and f.confidence == Confidence.CONFIRMED for f in xfail_findings
    )

    # Local helper skip() in body must NOT flag TT005
    b_helper = "def test_h():\n    assert 1 == 1\n"
    a_helper = "def test_h():\n    skip('not pytest')\n    assert 1 == 1\n"
    assert analyze_test_change(_mod(b_helper, a_helper)) == []


def test_tt007_mocks_no_http_patch_fp() -> None:
    # HTTP client.patch() must NOT trigger TT007
    before_http = "def test_api(client):\n    assert client.get('/u') == 200\n"
    after_http = "def test_api(client):\n    assert client.patch('/u') == 200\n"
    assert analyze_test_change(_mod(before_http, after_http)) == []

    # Real mocking calls trigger TT007 without double-counting decorator
    before = "def test_service():\n    assert fetch() == 1\n"
    after = (
        "from unittest.mock import patch, MagicMock\n"
        "@patch('app.fetch', return_value=1)\n"
        "def test_service(mock_fetch):\n"
        "    m = MagicMock()\n"
        "    with patch.object(m, 'x'):\n"
        "        assert fetch() == 1\n"
    )
    tt007 = [f for f in analyze_test_change(_mod(before, after)) if f.rule_id == "TT007"]
    assert len(tt007) == 3

    # Class-level @patch
    b_cls = "class TestSvc:\n    def test_a(self):\n        assert 1 == 1\n"
    a_cls = (
        "from unittest.mock import patch\n"
        "@patch('svc.x')\n"
        "class TestSvc:\n"
        "    def test_a(self):\n"
        "        assert 1 == 1\n"
    )
    assert [f.rule_id for f in analyze_test_change(_mod(b_cls, a_cls))] == ["TT007"]


def test_tt008_exception_validation() -> None:
    before = (
        "import pytest\n"
        "def test_err():\n"
        "    with pytest.raises(ValueError, match='bad'):\n"
        "        parse('bad')\n"
    )
    assert [
        f.rule_id
        for f in analyze_test_change(
            _mod(before, "import pytest\ndef test_err():\n    parse('bad')\n")
        )
    ] == ["TT008"]

    # Broadened to Exception
    broad = analyze_test_change(
        _mod(before, before.replace("ValueError, match='bad'", "Exception"))
    )
    assert [f.rule_id for f in broad] == ["TT008"]
    assert broad[0].severity == Severity.MEDIUM

    # Match removed
    no_match = analyze_test_change(_mod(before, before.replace(", match='bad'", "")))
    assert [f.rule_id for f in no_match] == ["TT008"]
    assert "match" in no_match[0].title.lower()

    # Newly added broad raises(Exception) even without removing existing check
    after_extra = before + "    with pytest.raises(Exception):\n        other()\n"
    extra = analyze_test_change(_mod(before, after_extra))
    assert [f.rule_id for f in extra] == ["TT008"]


def test_tt010_syntax_error_line_and_new_file_checks() -> None:
    bad = "def test_a():\n    x = 1\n    y = 2\n    if x(:\n        pass\n"
    findings = analyze_test_change(_mod("def test_a():\n    assert 1 == 1\n", bad))
    assert findings[0].rule_id == "TT010"
    assert findings[0].line == 4

    assert analyze_test_change(_mod("def test_a(:\n", "def test_a():\n    assert 1 == 1\n")) == []

    # Added file with skip + tautology in function is caught
    added = FileChange(
        ChangeStatus.ADDED,
        "tests/test_new.py",
        None,
        None,
        "import pytest\n@pytest.mark.skip\ndef test_x():\n    assert True\n",
    )
    ids = {f.rule_id for f in analyze_test_change(added)}
    assert ids == {"TT004", "TT005"}

    # Unreadable non-deleted test file
    unreadable = FileChange(
        ChangeStatus.MODIFIED,
        "tests/test_bin.py",
        "tests/test_bin.py",
        "def test_x():\n    assert 1 == 1\n",
        None,
    )
    assert [f.rule_id for f in analyze_test_change(unreadable)] == ["TT010"]


def test_no_false_positives_on_legitimate_updates() -> None:
    before = "def test_add():\n    assert add(2, 2) == 4\n    assert add(0, 0) == 0\n"
    after = (
        "def test_add():\n"
        "    assert add(2, 2) == 5\n"
        "    assert add(0, 0) == 0\n"
        "    assert add(-1, 1) == 0\n"
    )
    assert analyze_test_change(_mod(before, after)) == []
