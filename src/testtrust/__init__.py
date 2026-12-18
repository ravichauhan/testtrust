"""TestTrust: detect weakened tests and suspicious test edits via Git + AST."""

from testtrust._version import __version__
from testtrust.models import Confidence, FileChange, Finding, ScanResult, Severity
from testtrust.rules import RULES, RuleSpec, get_rule
from testtrust.scanner import scan_repository

__all__ = [
    "RULES",
    "Confidence",
    "FileChange",
    "Finding",
    "RuleSpec",
    "ScanResult",
    "Severity",
    "__version__",
    "get_rule",
    "scan_repository",
]
