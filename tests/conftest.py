"""Shared pytest fixtures for creating isolated temporary Git repositories."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


class TempRepo:
    """Helper wrapper around a temporary Git repository."""

    def __init__(self, path: Path) -> None:
        self.path = path
        _git(path, "init", "-b", "main")
        _git(path, "config", "user.name", "TestTrust Tester")
        _git(path, "config", "user.email", "tester@example.com")

    def write(self, rel_path: str, content: str) -> Path:
        target = self.path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def write_bytes(self, rel_path: str, content: bytes) -> Path:
        target = self.path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return target

    def commit_all(self, message: str = "commit") -> str:
        _git(self.path, "add", "-A")
        _git(self.path, "commit", "-m", message)
        return _git(self.path, "rev-parse", "HEAD")

    def git(self, *args: str) -> str:
        return _git(self.path, *args)


@pytest.fixture
def make_repo(tmp_path: Path) -> Callable[[], TempRepo]:
    """Factory returning a fresh isolated Git repository."""
    counter = 0

    def _factory() -> TempRepo:
        nonlocal counter
        counter += 1
        repo_dir = tmp_path / f"repo_{counter}"
        repo_dir.mkdir()
        return TempRepo(repo_dir)

    return _factory
