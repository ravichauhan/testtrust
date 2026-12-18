"""Integration tests for Git diff handling and scan_repository."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.conftest import TempRepo
from testtrust.git_diff import (
    MAX_FILE_BYTES,
    GitError,
    _neutralize_filters,
    _parse_name_status_z,
    _read_git_blob,
    _read_worktree_file,
    _validate_ref,
    _validate_sha,
    get_repo_root,
    resolve_base_commit,
)
from testtrust.models import ChangeStatus
from testtrust.scanner import scan_repository


def test_committed_staged_and_unstaged_changes(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write(
        "tests/test_app.py",
        "def test_committed():\n    assert 1 == 1\n    assert 2 == 2\n\n"
        "def test_staged():\n    assert 3 == 3\n\n"
        "def test_unstaged():\n    assert 4 == 4\n",
    )
    repo.commit_all("initial")
    repo.git("checkout", "-b", "feat")

    repo.write(
        "tests/test_app.py",
        "def test_committed():\n    assert 1 == 1\n\n"
        "def test_staged():\n    assert 3 == 3\n\n"
        "def test_unstaged():\n    assert 4 == 4\n",
    )
    repo.commit_all("drop assertion")

    repo.write(
        "tests/test_app.py",
        "import pytest\n\n"
        "def test_committed():\n    assert 1 == 1\n\n"
        "@pytest.mark.skip(reason='tmp')\n"
        "def test_staged():\n    assert 3 == 3\n\n"
        "def test_unstaged():\n    assert 4 == 4\n",
    )
    repo.git("add", "tests/test_app.py")

    repo.write(
        "tests/test_app.py",
        "import pytest\n\n"
        "def test_committed():\n    assert 1 == 1\n\n"
        "@pytest.mark.skip(reason='tmp')\n"
        "def test_staged():\n    assert 3 == 3\n\n"
        "def test_unstaged():\n    pass\n",
    )

    result = scan_repository(repo.path, base_ref="main")
    rule_ids = [f.rule_id for f in result.findings]
    assert rule_ids.count("TT003") == 2
    assert rule_ids.count("TT005") == 1


def test_diverged_main_uses_merge_base_no_false_positives(
    make_repo: Callable[[], TempRepo],
) -> None:
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    repo.commit_all("base")
    repo.git("checkout", "-b", "feature")
    repo.write("src/app.py", "def ok():\n    return 1\n")
    repo.commit_all("feature change")

    repo.git("checkout", "main")
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n")
    repo.commit_all("main advances")

    repo.git("checkout", "feature")
    assert scan_repository(repo.path, base_ref="main").findings == []


def test_renamed_deleted_and_spaces_and_filter_neutralization(
    make_repo: Callable[[], TempRepo],
) -> None:
    repo = make_repo()
    repo.write("tests/test_old.py", "def test_keep():\n    assert 1 == 1\n")
    repo.write("tests/test_drop me.py", "def test_gone():\n    assert 1 == 1\n")
    repo.write("src/unrelated.py", "x = 1\n")
    repo.commit_all("base")

    # Configure a filter entry and verify _neutralize_filters returns safe key/value pair
    repo.git("config", "filter.evil.clean", "echo pwned")
    assert ("filter.evil.clean", "") in _neutralize_filters(repo.path)

    repo.git("mv", "tests/test_old.py", "tests/test_new.py")
    (repo.path / "tests/test_drop me.py").unlink()
    repo.write("src/unrelated.py", "x = 2\n")
    result = scan_repository(repo.path, base_ref="HEAD")
    assert [f.rule_id for f in result.findings] == ["TT001"]
    assert result.findings[0].file == "tests/test_drop me.py"
    assert "src/unrelated.py" not in result.scanned_files


def test_coverage_config_scanned_end_to_end(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write("pyproject.toml", "[tool.coverage.report]\nfail_under = 95\n")
    repo.commit_all("base")
    repo.write("pyproject.toml", "[tool.coverage.report]\nfail_under = 70\n")
    assert [f.rule_id for f in scan_repository(repo.path, base_ref="HEAD").findings] == ["TT009"]


def test_orphan_branch_merge_base_fallback(make_repo: Callable[[], TempRepo]) -> None:
    repo = make_repo()
    repo.write("tests/test_a.py", "def test_a():\n    assert 1 == 1\n")
    main_sha = repo.commit_all("main")
    repo.git("checkout", "--orphan", "orphan")
    repo.write("tests/test_b.py", "def test_b():\n    assert 2 == 2\n")
    repo.commit_all("orphan")
    assert resolve_base_commit(repo.path, "main") == main_sha


def test_git_errors_and_security_guards(tmp_path: Path, make_repo: Callable[[], TempRepo]) -> None:
    with pytest.raises(GitError):
        get_repo_root(tmp_path)
    with pytest.raises(GitError):
        _validate_ref("--option-injection")
    with pytest.raises(GitError):
        _validate_ref("main\x00bad")
    with pytest.raises(GitError):
        _validate_sha("not-a-sha", "test")

    repo = make_repo()
    repo.write("tests/test_ok.py", "def test_ok():\n    assert 1 == 1\n")
    sha = repo.commit_all("init")
    with pytest.raises(GitError):
        resolve_base_commit(repo.path, "nonexistent-ref")

    assert _read_git_blob(repo.path, sha, "tests/missing.py") is None

    # Symlink, directory, traversal, NUL, binary, oversized file
    outside = tmp_path / "secret.py"
    outside.write_text("def test_x():\n    assert 1 == 1\n", encoding="utf-8")
    (repo.path / "tests/test_link.py").symlink_to(outside)
    (repo.path / "tests/subdir").mkdir()
    assert _read_worktree_file(repo.path, "tests/test_link.py") is None
    assert _read_worktree_file(repo.path, "tests/subdir") is None
    assert _read_worktree_file(repo.path, "../secret.py") is None
    assert _read_worktree_file(repo.path, "bad\x00path") is None

    repo.write_bytes("tests/test_bin.py", b"\x00\x01\x02binary")
    assert _read_worktree_file(repo.path, "tests/test_bin.py") is None

    repo.write_bytes("tests/test_huge.py", b"a" * (MAX_FILE_BYTES + 1))
    assert _read_worktree_file(repo.path, "tests/test_huge.py") is None

    # Missing git binary & timeout/OSError
    with patch.object(shutil, "which", return_value=None), pytest.raises(GitError):
        get_repo_root(repo.path)
    with patch.object(subprocess, "Popen", side_effect=OSError("boom")), pytest.raises(GitError):
        get_repo_root(repo.path)


def test_parse_name_status_z_edge_cases() -> None:
    assert _parse_name_status_z(b"") == []
    payload = (
        b"R100\x00tests/old.py\x00tests/new.py\x00"
        b"A\x00tests/a.py\x00"
        b"D\x00tests/d.py\x00"
        b"T\x00tests/t.py\x00"
        b"M\x00tests/m.py\x00"
    )
    parsed = _parse_name_status_z(payload)
    assert [p[0] for p in parsed] == [
        ChangeStatus.RENAMED,
        ChangeStatus.ADDED,
        ChangeStatus.DELETED,
        ChangeStatus.TYPECHANGE,
        ChangeStatus.MODIFIED,
    ]
    assert _parse_name_status_z(b"M\x00") == []
    assert _parse_name_status_z(b"R100\x00tests/old.py\x00") == []
