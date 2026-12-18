"""Core data models for TestTrust scan results and findings."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Severity levels for test integrity findings."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Confidence(StrEnum):
    """Distinguishes confirmed structural changes from heuristic warnings."""

    CONFIRMED = "confirmed"
    HEURISTIC = "heuristic"


class ChangeStatus(StrEnum):
    """Git diff file change status."""

    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    ADDED = "added"
    TYPECHANGE = "typechange"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
}


def compute_fingerprint(
    rule_id: str,
    file: str,
    title: str,
    evidence: tuple[str, ...] = (),
) -> str:
    """Compute a stable line-independent fingerprint for baselining."""
    payload = "\x1f".join((rule_id, file, title, *evidence))
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class Finding:
    """A single suspicious test or configuration modification."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    title: str
    message: str
    evidence: tuple[str, ...] = ()
    risk: str = ""
    remediation: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable hash identifying this finding across line shifts."""
        return compute_fingerprint(self.rule_id, self.file, self.title, self.evidence)

    def with_overrides(
        self,
        *,
        severity: Severity | None = None,
        risk: str | None = None,
        remediation: str | None = None,
    ) -> Finding:
        """Return a copy with optional severity/metadata overrides."""
        updates: dict[str, Any] = {}
        if severity is not None:
            updates["severity"] = severity
        if risk is not None:
            updates["risk"] = risk
        if remediation is not None:
            updates["remediation"] = remediation
        return replace(self, **updates) if updates else self

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "message": self.message,
            "evidence": list(self.evidence),
            "fingerprint": self.fingerprint,
        }
        if self.risk:
            data["risk"] = self.risk
        if self.remediation:
            data["remediation"] = self.remediation
        return data


@dataclass(frozen=True, slots=True)
class FileChange:
    """Represents a file change between a base Git revision and target state."""

    status: ChangeStatus
    path: str
    old_path: str | None = None
    before_content: str | None = None
    after_content: str | None = None


@dataclass(slots=True)
class ScanResult:
    """Aggregated result of scanning a Git repository."""

    base_ref: str
    resolved_base: str
    repo_root: str
    scanned_files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    baselined_count: int = 0
    mode: str = "diff"
    fail_on: str = "high"

    @property
    def summary(self) -> dict[str, int]:
        """Return counts grouped by severity, confidence, total, and baselined."""
        counts = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "confirmed": 0,
            "heuristic": 0,
        }
        for finding in self.findings:
            counts[finding.severity.value] += 1
            counts[finding.confidence.value] += 1
        counts["total"] = len(self.findings)
        counts["baselined"] = self.baselined_count
        return counts

    def has_blocking_findings(
        self,
        *,
        strict: bool = False,
        fail_on: str | None = None,
    ) -> bool:
        """Return True if findings breach the configured exit policy."""
        threshold = "low" if strict else (fail_on if fail_on is not None else self.fail_on)
        if threshold == "none":
            return False
        max_rank = SEVERITY_ORDER[Severity(threshold)]
        return any(SEVERITY_ORDER[f.severity] <= max_rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full scan result to a JSON-compatible dictionary."""
        return {
            "base_ref": self.base_ref,
            "resolved_base": self.resolved_base,
            "repo_root": self.repo_root,
            "mode": self.mode,
            "fail_on": self.fail_on,
            "scanned_files": list(self.scanned_files),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }
