"""Orchestrates Git diff collection and static analyzers."""

from __future__ import annotations

from pathlib import Path

from testtrust.ast_analyzer import analyze_test_change, is_test_or_conftest
from testtrust.config_check import analyze_coverage_config, is_coverage_config
from testtrust.git_diff import collect_changes, get_repo_root, resolve_base_commit
from testtrust.models import Finding, ScanResult, Severity

_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


def _is_relevant_path(path: str) -> bool:
    return is_test_or_conftest(path) or is_coverage_config(path)


def scan_repository(path: Path | str = ".", *, base_ref: str = "HEAD") -> ScanResult:
    """Scan a Git repository for suspicious test and coverage-threshold changes."""
    repo_root = get_repo_root(Path(path).resolve())
    resolved_base = resolve_base_commit(repo_root, base_ref)
    changes = collect_changes(repo_root, resolved_base, path_filter=_is_relevant_path)

    scanned_files: list[str] = []
    findings: list[Finding] = []
    for change in changes:
        check_test = is_test_or_conftest(change.path) or (
            change.old_path is not None and is_test_or_conftest(change.old_path)
        )
        check_cov = is_coverage_config(change.path) or (
            change.old_path is not None and is_coverage_config(change.old_path)
        )
        if not (check_test or check_cov):
            continue
        scanned_files.append(change.path)
        if check_test:
            findings.extend(analyze_test_change(change))
        if check_cov:
            findings.extend(analyze_coverage_config(change))

    findings.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
    return ScanResult(
        base_ref=base_ref,
        resolved_base=resolved_base,
        repo_root=str(repo_root),
        scanned_files=scanned_files,
        findings=findings,
    )
