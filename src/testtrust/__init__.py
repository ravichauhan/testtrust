"""TestTrust: detect weakened tests and suspicious test edits via Git + AST."""

from testtrust.models import Confidence, FileChange, Finding, ScanResult, Severity
from testtrust.scanner import scan_repository

__version__ = "0.1.0"

__all__ = [
    "Confidence",
    "FileChange",
    "Finding",
    "ScanResult",
    "Severity",
    "__version__",
    "scan_repository",
]
