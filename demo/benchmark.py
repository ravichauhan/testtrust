#!/usr/bin/env python3
"""Reproducible wall-clock benchmark for TestTrust on generated Git repositories."""

from __future__ import annotations

import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from testtrust.scanner import scan_repository

TEST_TEMPLATE = """\
import pytest

def test_value_{idx}():
    result = {idx} * 2
    assert result == {expected}
    assert result >= 0

@pytest.mark.parametrize("n", [1, 2, 3, 4])
def test_param_{idx}(n):
    assert n + {idx} == n + {idx}
"""


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _run_case(num_files: int, modified_files: int, runs: int = 5) -> dict[str, float]:
    with tempfile.TemporaryDirectory(prefix="testtrust-bench-") as tmp:
        repo = Path(tmp)
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.name", "Bench")
        _git(repo, "config", "user.email", "bench@example.com")

        for i in range(num_files):
            test_file = repo / f"tests/test_mod_{i:03d}.py"
            test_file.parent.mkdir(parents=True, exist_ok=True)
            test_file.write_text(TEST_TEMPLATE.format(idx=i, expected=i * 2), encoding="utf-8")
        (repo / "pyproject.toml").write_text(
            "[tool.coverage.report]\nfail_under = 95\n", encoding="utf-8"
        )
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "base")

        for i in range(modified_files):
            test_file = repo / f"tests/test_mod_{i:03d}.py"
            text = test_file.read_text(encoding="utf-8").replace(
                f"assert result == {i * 2}",
                "assert result is not None",
            )
            test_file.write_text(text, encoding="utf-8")
        (repo / "pyproject.toml").write_text(
            "[tool.coverage.report]\nfail_under = 70\n", encoding="utf-8"
        )

        # Warm-up run
        res = scan_repository(repo, base_ref="main")
        times_ms: list[float] = []
        for _ in range(runs):
            t0 = time.perf_counter()
            scan_repository(repo, base_ref="main")
            times_ms.append((time.perf_counter() - t0) * 1000.0)

        return {
            "files": float(num_files),
            "modified": float(modified_files + 1),
            "findings": float(len(res.findings)),
            "median_ms": statistics.median(times_ms),
            "min_ms": min(times_ms),
            "max_ms": max(times_ms),
        }


def main() -> None:
    print(f"Python: {platform.python_version()} | Platform: {platform.platform()}")
    print("| Repo Size | Modified Files | Findings | Median (ms) | Min (ms) | Max (ms) |")
    print("| --- | --- | --- | --- | --- | --- |")
    for total, modified in ((5, 1), (25, 10), (100, 25), (200, 50)):
        stats = _run_case(total, modified)
        print(
            f"| {int(stats['files'])} test files "
            f"| {int(stats['modified'])} "
            f"| {int(stats['findings'])} "
            f"| {stats['median_ms']:.1f} "
            f"| {stats['min_ms']:.1f} "
            f"| {stats['max_ms']:.1f} |"
        )


if __name__ == "__main__":
    main()
