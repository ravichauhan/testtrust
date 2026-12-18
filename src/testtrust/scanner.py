"""Orchestrates Git diff collection, static analyzers, config, and baselining."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from testtrust.ast_analyzer import (
    FileSnapshot,
    analyze_test_change,
    extract_file_snapshot,
    is_test_file,
    is_test_or_conftest,
)
from testtrust.baseline import filter_baseline, load_baseline
from testtrust.config import (
    VALID_FAIL_ON,
    ConfigError,
    TestTrustConfig,
    load_config,
    matches_exclude_path,
)
from testtrust.config_check import analyze_coverage_config, is_coverage_config
from testtrust.git_diff import collect_changes, get_repo_root, resolve_base_commit
from testtrust.models import SEVERITY_ORDER, Finding, ScanResult, Severity


def _is_relevant_path(path: str) -> bool:
    return is_test_or_conftest(path) or is_coverage_config(path)


def scan_repository(
    path: Path | str = ".",
    *,
    base_ref: str | None = None,
    staged: bool = False,
    config: TestTrustConfig | None = None,
    config_path: Path | str | None = None,
    exclude_rules: Sequence[str] = (),
    exclude_paths: Sequence[str] = (),
    baseline_path: Path | str | None = None,
    apply_baseline: bool = True,
    fail_on: str | None = None,
    _repo_root: Path | None = None,
) -> ScanResult:
    """Scan a Git repository for suspicious test and configuration changes."""
    repo_root = _repo_root if _repo_root is not None else get_repo_root(Path(path).resolve())
    cfg = config if config is not None else load_config(repo_root, config_path=config_path)

    effective_base = "HEAD" if staged else (base_ref if base_ref is not None else cfg.base)
    effective_fail_on = fail_on if fail_on is not None else cfg.effective_fail_on
    if effective_fail_on not in VALID_FAIL_ON:
        allowed = ", ".join(sorted(VALID_FAIL_ON))
        raise ConfigError(
            f"Invalid fail_on value '{effective_fail_on}': expected one of {allowed}."
        )

    all_exclude_rules = {r.upper() for r in cfg.exclude_rules} | {r.upper() for r in exclude_rules}
    all_exclude_paths = (*cfg.exclude_paths, *exclude_paths)
    normalized_sev = {k.upper(): v for k, v in cfg.rule_severity.items()}

    resolved_base = resolve_base_commit(repo_root, effective_base)

    def _path_filter(rel_path: str) -> bool:
        return _is_relevant_path(rel_path) and not matches_exclude_path(rel_path, all_exclude_paths)

    changes = collect_changes(
        repo_root,
        resolved_base,
        path_filter=_path_filter,
        staged_only=staged,
    )

    # Parse every changed test/conftest file exactly once and cache snapshots
    snapshots: list[tuple[FileSnapshot | None, FileSnapshot | None]] = []
    added_test_digests: Counter[str] = Counter()
    added_fixture_digests: Counter[str] = Counter()
    for change in changes:
        check_test = is_test_or_conftest(change.path) or (
            change.old_path is not None and is_test_or_conftest(change.old_path)
        )
        if not check_test:
            snapshots.append((None, None))
            continue
        b_snap = extract_file_snapshot(change.before_content) if change.before_content else None
        a_snap = extract_file_snapshot(change.after_content) if change.after_content else None
        snapshots.append((b_snap, a_snap))
        if a_snap is not None:
            before_tests = set(b_snap.tests) if b_snap is not None else set()
            before_fixtures = set(b_snap.fixtures) if b_snap is not None else set()
            # Only count moved tests landing in pytest-collected test files (never conftest.py)
            if is_test_file(change.path):
                for name, info in a_snap.tests.items():
                    if name not in before_tests and info.body_digest:
                        added_test_digests[info.body_digest] += 1
            for name, finfo in a_snap.fixtures.items():
                if name not in before_fixtures and finfo.body_digest:
                    added_fixture_digests[finfo.body_digest] += 1

    scanned_files: list[str] = []
    findings: list[Finding] = []
    for change, (b_snap, a_snap) in zip(changes, snapshots, strict=True):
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
            findings.extend(
                analyze_test_change(
                    change,
                    cross_file_moved_digests=added_test_digests,
                    cross_file_moved_fixtures=added_fixture_digests,
                    before_snap=b_snap,
                    after_snap=a_snap,
                )
            )
        if check_cov:
            findings.extend(analyze_coverage_config(change))

    # Apply rule exclusions and severity overrides
    processed: list[Finding] = []
    for finding in findings:
        if finding.rule_id.upper() in all_exclude_rules:
            continue
        override: Severity | None = normalized_sev.get(finding.rule_id.upper())
        if override is not None:
            finding = finding.with_overrides(severity=override)
        processed.append(finding)

    # Apply baseline if requested and specified
    baselined_count = 0
    if apply_baseline:
        from_config = baseline_path is None and cfg.baseline is not None
        resolved_baseline = baseline_path if baseline_path is not None else cfg.baseline
        if resolved_baseline is not None:
            bl_path = Path(resolved_baseline)
            if not bl_path.is_absolute():
                bl_path = repo_root / bl_path
            contain_root = repo_root if from_config else None
            if bl_path.exists() or bl_path.is_symlink():
                fingerprints = load_baseline(bl_path, repo_root=contain_root)
                processed, baselined_count = filter_baseline(processed, fingerprints)
            elif baseline_path is not None:
                load_baseline(bl_path, repo_root=None)

    processed.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
    return ScanResult(
        base_ref=effective_base,
        resolved_base=resolved_base,
        repo_root=str(repo_root),
        scanned_files=scanned_files,
        findings=processed,
        baselined_count=baselined_count,
        mode="staged" if staged else "diff",
        fail_on=effective_fail_on,
    )
