"""Baseline generation and filtering for existing TestTrust findings."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from testtrust._version import __version__
from testtrust.models import Finding

BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 5 * 1024 * 1024


class BaselineError(ValueError):
    """Raised when a baseline file cannot be read, parsed, or validated."""


def _safe_read_json(path: Path, *, repo_root: Path | None = None) -> object:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    non_block = getattr(os, "O_NONBLOCK", 0)
    try:
        if path.is_symlink():
            raise BaselineError(f"Refusing to follow symlinked baseline file: {path}")
        if repo_root is not None:
            path.resolve().relative_to(repo_root.resolve())
        fd = os.open(path, os.O_RDONLY | no_follow | non_block)
    except BaselineError:
        raise
    except (OSError, ValueError) as exc:
        raise BaselineError(f"Cannot safely open baseline file '{path}': {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BASELINE_BYTES:
            raise BaselineError(f"Baseline file '{path}' must be a regular file under 5 MiB.")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_BASELINE_BYTES:
            chunk = os.read(fd, min(65536, MAX_BASELINE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_BASELINE_BYTES:
            raise BaselineError(
                f"Baseline file '{path}' exceeded 5 MiB safety limit while reading."
            )
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise BaselineError(f"Invalid baseline file '{path}': {exc}") from exc
    finally:
        os.close(fd)


def load_baseline(path: Path, *, repo_root: Path | None = None) -> frozenset[str]:
    """Load finding fingerprints from a JSON baseline file."""
    data = _safe_read_json(path, repo_root=repo_root)
    if not isinstance(data, dict):
        raise BaselineError(f"Invalid baseline format in '{path}': expected JSON object.")
    version = data.get("version")
    if version is not None and version != BASELINE_VERSION:
        raise BaselineError(
            f"Unsupported baseline version '{version}' in '{path}' (expected {BASELINE_VERSION})."
        )
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise BaselineError(f"Invalid baseline format in '{path}': expected 'findings' list.")
    fingerprints: set[str] = set()
    for item in entries:
        if isinstance(item, str) and item:
            fingerprints.add(item)
        elif (
            isinstance(item, dict)
            and isinstance(item.get("fingerprint"), str)
            and item["fingerprint"]
        ):
            fingerprints.add(item["fingerprint"])
        else:
            raise BaselineError(f"Invalid finding entry in baseline file '{path}'.")
    return frozenset(fingerprints)


def filter_baseline(findings: list[Finding], baseline: frozenset[str]) -> tuple[list[Finding], int]:
    """Filter out findings whose fingerprints exist in `baseline`."""
    if not baseline:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if finding.fingerprint in baseline:
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed


def write_baseline(path: Path, findings: list[Finding]) -> None:
    """Write a deterministic JSON baseline file safely without following symlinks."""
    seen: set[str] = set()
    entries: list[dict[str, object]] = []
    for finding in sorted(findings, key=lambda f: (f.rule_id, f.file, f.line)):
        fp = finding.fingerprint
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "file": finding.file,
                "title": finding.title,
            }
        )
    payload = {
        "version": BASELINE_VERSION,
        "generated_by": f"testtrust {__version__}",
        "findings": entries,
    }
    if path.is_symlink():
        raise BaselineError(f"Refusing to overwrite symlinked baseline file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | no_follow, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
    except Exception:
        raise
