"""Core data models for TestTrust scan results and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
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


@dataclass(frozen=True, slots=True)
class Finding:
    """A single suspicious test or coverage-threshold modification."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    title: str
    message: str
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "message": self.message,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class FileChange:
    """Represents a file change between a base Git revision and the working tree."""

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

    @property
    def summary(self) -> dict[str, int]:
        """Return counts grouped by severity, confidence, and total."""
        counts = {"high": 0, "medium": 0, "low": 0, "confirmed": 0, "heuristic": 0}
        for finding in self.findings:
            counts[finding.severity.value] += 1
            counts[finding.confidence.value] += 1
        counts["total"] = len(self.findings)
        return counts

    def has_blocking_findings(self, *, strict: bool = False) -> bool:
        """Return True if findings breach the configured exit policy."""
        if strict:
            return bool(self.findings)
        return any(f.severity == Severity.HIGH for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full scan result to a JSON-compatible dictionary."""
        return {
            "base_ref": self.base_ref,
            "resolved_base": self.resolved_base,
            "repo_root": self.repo_root,
            "scanned_files": list(self.scanned_files),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }
