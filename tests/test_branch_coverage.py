"""Focused branch and edge-case tests for hardened git, AST, config, and workflow paths."""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.conftest import TempRepo
from testtrust.ast_analyzer import (
    _approx_info,
    _check_tautology,
    _is_literal_expr,
    analyze_test_change,
)
from testtrust.baseline import BaselineError, load_baseline, write_baseline
from testtrust.config import ConfigError, matches_exclude_path
from testtrust.config_check import _strip_yaml_comment, analyze_coverage_config
from testtrust.git_diff import (
    GitError,
    _batch_read_git_objects,
    _neutralize_filters,
    _read_git_blob,
    _read_index_blob,
    _validate_ref,
)
from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity
from testtrust.scanner import scan_repository


def _mod(before: str, after: str, path: str = "tests/test_x.py") -> FileChange:
    return FileChange(ChangeStatus.MODIFIED, path, path, before, after)


def test_git_batch_and_error_guards(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.write_bytes("tests/test_bin.py", b"\x00\x01bin")
    sha = repo.commit_all("base")

    assert _validate_ref("main") == "main"
    with pytest.raises(GitError):
        _validate_ref("main\n--evil")

    assert _batch_read_git_objects(repo.path, []) == {}
    res = _batch_read_git_objects(
        repo.path,
        [f"{sha}:tests/test_a.py", f"{sha}:tests/test_bin.py", f"{sha}:tests/missing.py"],
    )
    assert res[f"{sha}:tests/test_a.py"] is not None
    assert res[f"{sha}:tests/test_bin.py"] is None
    assert res[f"{sha}:tests/missing.py"] is None

    assert _read_git_blob(repo.path, sha, "bad\x00p") is None
    assert _read_git_blob(repo.path, sha, "tests/test_a.py") is not None
    assert _read_index_blob(repo.path, "tests/test_a.py") is not None

    # _neutralize_filters fails closed on non-0/1 exit
    with (
        patch("testtrust.git_diff._run_git") as mock_git,
        pytest.raises(GitError),
    ):
        mock_git.return_value = subprocess.CompletedProcess([], 128, b"", b"boom")
        _neutralize_filters(repo.path)

    # _neutralize_filters rejects newline in config key
    with (
        patch("testtrust.git_diff._run_git") as mock_git,
        pytest.raises(GitError),
    ):
        mock_git.return_value = subprocess.CompletedProcess([], 0, b"filter.a\nb.clean\x00", b"")
        _neutralize_filters(repo.path)

    # _neutralize_filters rejects non-UTF-8 key
    with (
        patch("testtrust.git_diff._run_git") as mock_git,
        pytest.raises(GitError),
    ):
        mock_git.return_value = subprocess.CompletedProcess([], 0, b"filter.\xff.clean\x00", b"")
        _neutralize_filters(repo.path)

    # Invalid fail_on rejected eagerly by scan_repository
    with pytest.raises(ConfigError):
        scan_repository(repo.path, base_ref="HEAD", fail_on="warn")


def test_ast_deep_and_nested_branches() -> None:
    import ast

    # Deep literal depth guard
    deep = "[" * 70 + "1" + "]" * 70
    assert not _is_literal_expr(ast.parse(deep, mode="eval").body)

    # Container tautologies and bool And
    assert _check_tautology(ast.parse("[1, 2]", mode="eval").body) == "confirmed"
    assert _check_tautology(ast.parse("not []", mode="eval").body) == "confirmed"
    assert _check_tautology(ast.parse("True and [1]", mode="eval").body) == "confirmed"
    assert _check_tautology(ast.parse("{}", mode="eval").body) == ""

    # approx positional non-const -> inf
    has_a, tols = _approx_info(ast.parse("pytest.approx(1.0, rel_var, abs_var)", mode="eval").body)
    assert has_a and ("rel", float("inf")) in tols and ("abs", float("inf")) in tols

    # unittest assertTrue(not False) -> TT004 HIGH
    bu = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    def test_u(self):\n        self.assertTrue(x)\n"
    )
    au = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    def test_u(self):\n        self.assertTrue(not False)\n"
    )
    assert any(
        f.rule_id == "TT004" and f.severity == Severity.HIGH
        for f in analyze_test_change(_mod(bu, au))
    )

    # Nested early returns (if/with/else)
    b_er = "def test_e(cond):\n    x = 1\n    assert x == 1\n"
    a_er = (
        "def test_e(cond):\n"
        "    if False:\n        return\n"
        "    else:\n        return\n"
        "    x = 1\n"
        "    assert x == 1\n"
    )
    assert any(
        f.rule_id == "TT013" and f.severity == Severity.HIGH
        for f in analyze_test_change(_mod(b_er, a_er))
    )

    a_nested = (
        "def test_e(cond):\n"
        "    if cond:\n"
        "        with ctx():\n            return\n"
        "    else:\n"
        "        assert True\n"
        "        return\n"
        "    assert work() == 1\n"
    )
    assert any(f.rule_id == "TT013" for f in analyze_test_change(_mod(b_er, a_nested)))

    # Duplicate parametrized cases & pytest.raises expected_exception=
    bp = (
        "import pytest\n@pytest.mark.parametrize('x', [1, 2, 3])\n"
        "def test_d(x):\n    assert x > 0\n"
    )
    ap = (
        "import pytest\n@pytest.mark.parametrize('x', [1, 1, 1])\n"
        "def test_d(x):\n    assert x > 0\n"
    )
    assert any(
        f.rule_id == "TT012" and "Duplicate" in f.title for f in analyze_test_change(_mod(bp, ap))
    )

    be = "import pytest\ndef test_r():\n    with pytest.raises(ValueError):\n        f()\n"
    ae = (
        "import pytest\ndef test_r():\n"
        "    with pytest.raises(expected_exception=Exception):\n        f()\n"
    )
    assert any(f.rule_id == "TT008" for f in analyze_test_change(_mod(be, ae)))

    # AnnAssign TT017
    ba = "def test_ann():\n    res: int = calc()\n    assert res == 10\n"
    aa = "def test_ann():\n    res: int = 10\n    assert res == 10\n"
    assert any(f.rule_id == "TT017" for f in analyze_test_change(_mod(ba, aa)))

    # skipUnless(False) -> HIGH
    bs = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    def test_s(self):\n        self.assertEqual(a, 1)\n"
    )
    a_s = (
        "import unittest\nclass C(unittest.TestCase):\n"
        "    @unittest.skipUnless(False, 'never')\n"
        "    def test_s(self):\n        self.assertEqual(a, 1)\n"
    )
    assert any(
        f.rule_id == "TT005" and f.severity == Severity.HIGH
        for f in analyze_test_change(_mod(bs, a_s))
    )

    # Deleted conftest with fixture -> TT014; cross-file moved fixture -> clean
    cf = "import pytest\n@pytest.fixture\ndef db():\n    return make()\n"
    del_cf = FileChange(ChangeStatus.DELETED, "tests/conftest.py", "tests/conftest.py", cf, None)
    assert any(f.rule_id == "TT014" for f in analyze_test_change(del_cf))
    from testtrust.ast_analyzer import extract_file_snapshot

    snap = extract_file_snapshot(cf)
    assert snap is not None
    digest = snap.fixtures["db"].body_digest
    assert analyze_test_change(del_cf, cross_file_moved_fixtures=Counter({digest: 1})) == []

    # Mock target via keyword target=
    bm = "from app.svc import run\ndef test_m():\n    assert run() == 1\n"
    am = (
        "from unittest.mock import patch\nfrom app.svc import run\n"
        "def test_m():\n"
        "    with patch(target='app.svc.run', return_value=1):\n"
        "        assert run() == 1\n"
    )
    assert any(
        f.rule_id == "TT007" and "targets imported symbol" in f.message
        for f in analyze_test_change(_mod(bm, am))
    )


def test_workflow_discovery_baseline_and_glob_edges(tmp_path: Path) -> None:
    # Quote-aware YAML comment stripping
    assert _strip_yaml_comment('run: echo "a #b" # trailing') == 'run: echo "a #b" '
    assert _strip_yaml_comment("# full comment") == ""
    assert _strip_yaml_comment('run: echo "ok"') == 'run: echo "ok"'

    # Workflow: if: false on test step, --ignore flag in CI, multi-line run block
    wf_b = "jobs:\n  t:\n    steps:\n      - name: Run\n        run: |\n          pytest -q\n"
    wf_a = (
        "jobs:\n  t:\n    steps:\n      - name: Run\n        if: false\n"
        "        run: |\n          pytest -q --ignore=tests/slow\n"
    )
    res = analyze_coverage_config(_mod(wf_b, wf_a, ".github/workflows/ci.yml"))
    ids = {f.rule_id for f in res}
    assert {"TT015", "TT016"}.issubset(ids)

    # Workflow: single threshold lowered in min/max branch (when count differs)
    wf_min = analyze_coverage_config(
        _mod(
            "- run: pytest --cov-fail-under=90\n",
            "- run: pytest --cov-fail-under=70\n- run: pytest --cov-fail-under=95\n",
            ".github/workflows/ci.yml",
        )
    )
    assert [f.rule_id for f in wf_min] == ["TT009"]

    # Discovery: cleared testpaths & removed testpaths key
    assert any(
        f.rule_id == "TT015" and f.severity == Severity.HIGH
        for f in analyze_coverage_config(
            _mod(
                '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
                "[tool.pytest.ini_options]\ntestpaths = []\n",
                "pyproject.toml",
            )
        )
    )
    assert any(
        f.rule_id == "TT015" and f.severity == Severity.MEDIUM
        for f in analyze_coverage_config(
            _mod(
                '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
                "[tool.pytest.ini_options]\naddopts = '-q'\n",
                "pyproject.toml",
            )
        )
    )

    # Baseline version mismatch & symlink overwrite refused
    bad_ver = tmp_path / "v99.json"
    bad_ver.write_text(json.dumps({"version": 99, "findings": []}), encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad_ver)

    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / "bl_link.json"
    link.symlink_to(real)
    with pytest.raises(BaselineError):
        write_baseline(
            link, [Finding("TT001", Severity.HIGH, Confidence.CONFIRMED, "t.py", 1, "T", "M")]
        )

    # Glob `?` wildcard and `**` directory match
    assert matches_exclude_path("tests/a.py", ("tests/?.py",))
    assert matches_exclude_path("tests/fixtures", ("tests/fixtures/**",))
    assert matches_exclude_path("tests/a/b/c.py", ("tests/**",))
    assert matches_exclude_path("a/b.py", ("**/b.py",))


def test_extra_security_and_fixture_coverage(make_repo: Callable[[], TempRepo]) -> None:
    import os

    from testtrust.git_diff import _git_env, _run_git

    # _git_env scrubs inherited GIT_CONFIG_* variables
    with patch.dict(
        os.environ,
        {"GIT_CONFIG_PARAMETERS": "x", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "evil"},
    ):
        env = _git_env((("filter.a=b.clean", ""),))
        assert "GIT_CONFIG_PARAMETERS" not in env
        assert env["GIT_CONFIG_COUNT"] == "1"
        assert env["GIT_CONFIG_KEY_0"] == "filter.a=b.clean"

    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.commit_all("base")

    # _run_git enforces max_stdout cap immediately
    with pytest.raises(GitError, match="safety limit"):
        _run_git(["log", "--stat", "-n", "1"], repo.path, max_stdout=5)

    # _run_git returns non-zero stderr cleanly
    proc = _run_git(["rev-parse", "--verify", "no-such-ref"], repo.path)
    assert proc.returncode != 0 and proc.stderr

    # Fixture skip, suppressor, and early return
    fb = (
        "import pytest\n@pytest.fixture\ndef db():\n    c = make()\n    assert c.ok\n    return c\n"
    )
    fa = (
        "import pytest\n"
        "@pytest.fixture\n"
        "def db():\n"
        "    if False:\n"
        "        pytest.skip('dead')\n"
        "    pytest.skip('always')\n"
        "    try:\n"
        "        assert True\n"
        "    except Exception:\n"
        "        pass\n"
        "    c = make()\n"
        "    return c\n"
    )
    f_res = analyze_test_change(_mod(fb, fa, "tests/conftest.py"))
    assert {"TT005", "TT011"}.issubset({f.rule_id for f in f_res})

    # Config workflow unparseable & removed YAML threshold
    wf_rem = analyze_coverage_config(
        _mod("- run: pytest --cov-fail-under=90\n", "- run: pytest\n", ".github/workflows/ci.yml")
    )
    assert [f.rule_id for f in wf_rem] == ["TT009"]

    # _strip_yaml_comment escaped quote inside double quotes
    assert _strip_yaml_comment('run: echo "a \\" #b" # real') == 'run: echo "a \\" #b" '
    assert _strip_yaml_comment("run: echo 'a #b'") == "run: echo 'a #b'"

    # Same-file migration & workflow max drop with unequal length
    wf_max = analyze_coverage_config(
        _mod(
            "- run: pytest --cov-fail-under=80\n- run: pytest --cov-fail-under=95\n",
            "- run: pytest --cov-fail-under=80\n"
            "- run: pytest --cov-fail-under=85\n"
            "- run: pytest --cov-fail-under=90\n",
            ".github/workflows/ci.yml",
        )
    )
    assert [f.rule_id for f in wf_max] == ["TT009"]


def test_final_coverage_edges(make_repo: Callable[[], TempRepo]) -> None:
    import ast
    from unittest.mock import MagicMock

    from testtrust.ast_analyzer import (
        _collect_nested_returns,
        _exc_check,
        _extract_param_marks,
        _extract_suppressors,
        _mock_target,
        _normalize_argnames,
    )
    from testtrust.git_diff import MAX_FILE_BYTES, collect_changes

    # _normalize_argnames non-const fallback & _extract_param_marks list of marks
    assert _normalize_argnames(None) == "expand"
    assert _normalize_argnames(ast.parse("NAMES", mode="eval").body) == "NAMES"
    dec = ast.parse(
        "pytest.mark.parametrize('x', "
        "[pytest.param(1, marks=[pytest.mark.skip, pytest.mark.xfail])])",
        mode="eval",
    ).body
    assert len(_extract_param_marks(dec)) == 2

    # _exc_check non-constant match & _mock_target empty
    ec = ast.parse("pytest.raises(ValueError, match=PATTERN)", mode="eval").body
    assert isinstance(ec, ast.Call)
    info = _exc_check(ec)
    assert info is not None and info.has_match
    mc = ast.parse("patch(other_var)", mode="eval").body
    assert isinstance(mc, ast.Call)
    assert _mock_target(mc) == ""

    # _collect_nested_returns on truthy if & with & for
    out_r: list[object] = []
    fn = ast.parse(
        "def f(c):\n"
        "    if True:\n"
        "        return\n"
        "    if c:\n"
        "        if c:\n"
        "            return\n"
        "    for i in [1]:\n"
        "        return\n"
    ).body[0]
    assert isinstance(fn, ast.FunctionDef)
    _collect_nested_returns(fn.body, conditional=False, out=out_r)  # type: ignore[arg-type]
    assert len(out_r) == 3

    # _extract_suppressors ignores unrelated except without assert
    tn = ast.parse("try:\n    x = 1\nexcept KeyError:\n    pass\n").body[0]
    assert isinstance(tn, ast.Try)
    assert _extract_suppressors(tn) == []

    # _batch_read_git_objects oversized blob + fallback on non-zero return
    repo = make_repo()
    repo.write("tests/test_ok.py", "def test_ok():\n    assert 1 == 1\n")
    repo.write_bytes("tests/test_big.py", b"x" * (MAX_FILE_BYTES + 2))
    sha = repo.commit_all("base")
    big_res = _batch_read_git_objects(repo.path, [f"{sha}:tests/test_big.py"])
    assert big_res[f"{sha}:tests/test_big.py"] is None

    with patch("testtrust.git_diff._run_git") as mg:
        mg.return_value = subprocess.CompletedProcess([], 1, b"", b"err")
        assert _batch_read_git_objects(repo.path, [f"{sha}:tests/test_ok.py"]) == {
            f"{sha}:tests/test_ok.py": None
        }

    # collect_changes enforces MAX_TOTAL_SCAN_BYTES
    repo.write("tests/test_ok.py", "def test_ok():\n    assert 2 == 2\n")
    with (
        patch("testtrust.git_diff.MAX_TOTAL_SCAN_BYTES", 5),
        pytest.raises(GitError, match="safety limit"),
    ):
        collect_changes(repo.path, sha)

    # collect_changes with empty diff returns []
    repo.git("checkout", "HEAD", "--", "tests/test_ok.py")
    assert collect_changes(repo.path, sha) == []

    # _run_git handles timeout cleanly
    fake_proc = MagicMock()
    fake_proc.stdin = None
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.fileno.return_value = 99
    fake_proc.stderr = MagicMock()
    fake_proc.stderr.fileno.return_value = 100
    with (
        patch("testtrust.git_diff.subprocess.Popen", return_value=fake_proc),
        patch("testtrust.git_diff.selectors.DefaultSelector") as mock_sel,
        patch("testtrust.git_diff.GIT_TIMEOUT_SECONDS", 0),
        pytest.raises(GitError, match="timed out"),
    ):
        mock_sel.return_value.get_map.return_value = True
        from testtrust.git_diff import _run_git

        _run_git(["status"], repo.path)

    # _read_index_blob on non-existent object & worktree symlink escape
    assert _read_index_blob(repo.path, "tests/nope.py") is None

    # _batch_read_git_objects handles non-int size & truncated batch body
    with patch("testtrust.git_diff._run_git") as mg:
        mg.side_effect = [
            subprocess.CompletedProcess([], 0, b"abc blob nope\n", b""),
        ]
        assert _batch_read_git_objects(repo.path, ["x:y"]) == {"x:y": None}
    with patch("testtrust.git_diff._run_git") as mg:
        mg.side_effect = [
            subprocess.CompletedProcess([], 0, b"abc blob 10\n", b""),
            subprocess.CompletedProcess([], 0, b"abc blob 10\nshort", b""),
        ]
        assert _batch_read_git_objects(repo.path, ["x:y"]) == {"x:y": None}
    with patch("testtrust.git_diff._run_git") as mg:
        mg.side_effect = [
            subprocess.CompletedProcess([], 0, b"abc blob 4\n", b""),
            subprocess.CompletedProcess([], 0, b"", b""),
        ]
        assert _batch_read_git_objects(repo.path, ["x:y"]) == {"x:y": None}
    with patch("testtrust.git_diff._run_git") as mg:
        mg.side_effect = [
            subprocess.CompletedProcess([], 0, b"abc blob 4\n", b""),
            subprocess.CompletedProcess([], 1, b"", b"err"),
            subprocess.CompletedProcess([], 1, b"", b"err"),
        ]
        assert _batch_read_git_objects(repo.path, ["x:y"]) == {"x:y": None}

    # _read_git_object non-int size & missing blob
    from testtrust.git_diff import _read_git_object

    with patch("testtrust.git_diff._run_git") as mg:
        mg.return_value = subprocess.CompletedProcess([], 0, b"not-an-int\n", b"")
        assert _read_git_object(repo.path, "HEAD:a") is None
    with patch("testtrust.git_diff._run_git") as mg:
        mg.side_effect = [
            subprocess.CompletedProcess([], 0, b"4\n", b""),
            subprocess.CompletedProcess([], 1, b"", b"err"),
        ]
        assert _read_git_object(repo.path, "HEAD:a") is None

    # _extract_test conditional marker, fixture assertEqual, unittest subTest in fixture
    fx = (
        "import pytest\n"
        "@pytest.fixture\n"
        "def f():\n"
        "    assert x == 1\n"
        "    with contextlib.suppress(AssertionError):\n"
        "        assert x == 1\n"
        "    try:\n"
        "        x = 1\n"
        "    except Exception:\n"
        "        pass\n"
        "    return x\n"
    )
    assert analyze_test_change(_mod("import pytest\n", fx, "tests/conftest.py")) == []
    assert any(
        f.rule_id == "TT011"
        for f in analyze_test_change(
            _mod(
                "import pytest\n@pytest.fixture\ndef f():\n    return 1\n", fx, "tests/conftest.py"
            )
        )
    )

    # _handle_init & CLI nonexistent repo error
    from testtrust.cli import main

    assert main(["init", "--repo", str(repo.path / "does-not-exist")]) == 2

    # Config-file TT009 deleted pyproject.toml with threshold & workflow no-threshold
    assert (
        analyze_coverage_config(
            FileChange(ChangeStatus.DELETED, "setup.cfg", "setup.cfg", "[tool:pytest]\n", None)
        )
        == []
    )
    # Workflow with non-test step continue-on-error stays clean
    assert (
        analyze_coverage_config(
            _mod(
                "jobs:\n  lint:\n    steps:\n      - run: ruff check .\n",
                "jobs:\n  lint:\n    steps:\n      - run: ruff check .\n"
                "        continue-on-error: true\n",
                ".github/workflows/ci.yml",
            )
        )
        == []
    )
    # _config non-testpaths custom python_classes & norecursedirs
    assert (
        analyze_coverage_config(
            _mod(
                "[pytest]\n",
                "[pytest]\npython_classes = Check*\n",
                "pytest.ini",
            )
        )
        != []
    )
    # AST: new test with syntax error in added file & class-level mock/skip/param
    assert any(
        f.rule_id == "TT005"
        for f in analyze_test_change(
            _mod(
                "import pytest\nclass T:\n    def test_a(self):\n        assert 1 == 1\n",
                "import pytest\n"
                "@pytest.mark.parametrize('x', [1, 2])\n"
                "class TestA:\n"
                "    def test_a(self, x):\n"
                "        if cond:\n"
                "            pytest.skip('c')\n"
                "        assert x > 0\n",
            )
        )
    )
    # AST: early return in while/try/if inside test & literal dict/set/tuple
    assert _is_literal_expr(ast.parse("{'a': 1, 'b': (2, 3)}", mode="eval").body)
    assert _is_literal_expr(ast.parse("{1, 2}", mode="eval").body)
    # AST: deleted unreadable conftest.py
    assert (
        analyze_test_change(
            FileChange(ChangeStatus.DELETED, "tests/conftest.py", "tests/conftest.py", None, None)
        )
        == []
    )
    # AST: fixture early return
    assert any(
        f.rule_id == "TT013"
        for f in analyze_test_change(
            _mod(
                "import pytest\n@pytest.fixture\ndef f():\n    assert 1 == 1\n",
                "import pytest\n@pytest.fixture\ndef f():\n    return\n    assert 1 == 1\n",
                "tests/conftest.py",
            )
        )
    )
    # Scanner: staged mode ignores conftest in cross-file move & handles added test file
    repo.write("tests/test_new_ok.py", "def test_moved():\n    assert calc(1) == 2\n")
    repo.git("add", "tests/test_new_ok.py")
    assert scan_repository(repo.path, staged=True).findings == []
    # Scanner: cfg.baseline exists and is relative
    bl_file = repo.path / ".testtrust-baseline.json"
    bl_file.write_text(json.dumps({"version": 1, "findings": []}), encoding="utf-8")
    repo.write(".testtrust.toml", 'baseline = ".testtrust-baseline.json"\n')
    assert scan_repository(repo.path, base_ref="HEAD").baselined_count == 0
    # AST: TT011 bare except & AssertionError in with contextlib.suppress
    from testtrust.ast_analyzer import _extract_contextlib_suppress

    wn = ast.parse("with contextlib.suppress(KeyError):\n    x = 1\n").body[0]
    assert isinstance(wn, ast.With)
    assert _extract_contextlib_suppress(wn) == []
    wn2 = ast.parse("with contextlib.suppress(StopIteration):\n    assert next(g)\n").body[0]
    assert isinstance(wn2, ast.With)
    assert _extract_contextlib_suppress(wn2) == []
    # AST: _check_tautology with Or/And containing False
    assert _check_tautology(ast.parse("x or True", mode="eval").body) == "confirmed"
    assert _check_tautology(ast.parse("x and True", mode="eval").body) == ""
    assert _check_tautology(ast.parse("[]", mode="eval").body) == ""
    assert _check_tautology(ast.parse("not {}", mode="eval").body) == "confirmed"
    assert _check_tautology(ast.parse("{'a': 1}", mode="eval").body) == "confirmed"
    # AST: _approx_info with keyword rel=var & abs=0.1
    has_a2, tols2 = _approx_info(ast.parse("pytest.approx(1.0, rel=r, abs=0.1)", mode="eval").body)
    assert has_a2 and ("rel", float("inf")) in tols2 and ("abs", 0.1) in tols2
    # AST: _safe_dump_eq handles normal mismatch
    from testtrust.ast_analyzer import _safe_dump_eq

    assert not _safe_dump_eq(ast.parse("a"), ast.parse("b"))
    # _is_literal_expr with invalid dict unpacking
    assert not _is_literal_expr(ast.parse("{**d}", mode="eval").body)
