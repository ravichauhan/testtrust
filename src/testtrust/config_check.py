"""Coverage threshold regression checks (TT009) using stdlib parsers only."""

from __future__ import annotations

import configparser
import contextlib
import math
import re
import tomllib
from pathlib import PurePosixPath

from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity

_COV_FLAG_RE = re.compile(
    r"""(?:--cov-fail-under|--fail-under)(?:=|\s+)['"]?(\d+(?:\.\d+)?)['"]?"""
)
_YAML_FAIL_UNDER_RE = re.compile(
    r"""^\s*fail_under\s*:\s*['"]?(\d+(?:\.\d+)?)['"]?""",
    re.MULTILINE,
)
_INI_CONFIG_NAMES = frozenset({".coveragerc", "setup.cfg", "tox.ini", "pytest.ini"})


def is_coverage_config(path: str) -> bool:
    """Return True if `path` may declare a test coverage threshold."""
    posix = PurePosixPath(path)
    if posix.name == "pyproject.toml" or posix.name in _INI_CONFIG_NAMES:
        return True
    parts = posix.parts
    return (
        len(parts) >= 3
        and parts[0] == ".github"
        and parts[1] == "workflows"
        and posix.suffix in {".yml", ".yaml"}
    )


def _valid_threshold(raw: object) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    return val if math.isfinite(val) else None


def _line_of(content: str, pos: int) -> int:
    return content.count("\n", 0, pos) + 1


def _find_flag_entries(
    content: str, raw_opts: str, key: str
) -> list[tuple[str, float, int]]:
    out: list[tuple[str, float, int]] = []
    search_from = 0
    for idx, match in enumerate(_COV_FLAG_RE.finditer(raw_opts)):
        val = _valid_threshold(float(match.group(1)))
        if val is None:
            continue
        pos = content.find(match.group(0), search_from)
        if pos == -1:
            pos = content.find(match.group(1))
        line = _line_of(content, max(pos, 0))
        if pos != -1:
            search_from = pos + len(match.group(0))
        out.append((f"{key}[{idx}]", val, line))
    return out


def _extract_pyproject(content: str) -> tuple[dict[str, tuple[float, int]], bool]:
    try:
        data = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, RecursionError):
        return {}, False
    out: dict[str, tuple[float, int]] = {}
    tool = data.get("tool")
    if isinstance(tool, dict):
        cov = tool.get("coverage")
        if isinstance(cov, dict) and isinstance(cov.get("report"), dict):
            val = _valid_threshold(cov["report"].get("fail_under"))
            if val is not None:
                m = re.search(r"^\s*fail_under\s*=", content, re.MULTILINE)
                out["fail_under"] = (val, _line_of(content, m.start()) if m else 1)
        pytest_cfg = tool.get("pytest")
        if isinstance(pytest_cfg, dict) and isinstance(pytest_cfg.get("ini_options"), dict):
            addopts = pytest_cfg["ini_options"].get("addopts", "")
            raw_opts = (
                " ".join(str(x) for x in addopts) if isinstance(addopts, list) else str(addopts)
            )
            for k, val, line in _find_flag_entries(content, raw_opts, "cov_flag"):
                out[k] = (val, line)
    return out, True


def _extract_ini(content: str) -> tuple[dict[str, tuple[float, int]], bool]:
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    try:
        parser.read_string(content)
    except configparser.Error:
        return {}, False
    out: dict[str, tuple[float, int]] = {}
    for section in ("report", "coverage:report"):
        if parser.has_option(section, "fail_under"):
            raw = parser.get(section, "fail_under").strip()
            with contextlib.suppress(ValueError):
                val = _valid_threshold(float(raw))
                if val is not None:
                    m = re.search(r"^\s*fail_under\s*[:=]", content, re.MULTILINE)
                    out["fail_under"] = (val, _line_of(content, m.start()) if m else 1)
    for section in parser.sections():
        for opt_key, value in parser.items(section):
            if opt_key in {"addopts", "commands"}:
                for k, val, line in _find_flag_entries(content, value, f"{section}.{opt_key}"):
                    out[k] = (val, line)
    return out, True


def _extract_workflow(content: str) -> tuple[dict[str, tuple[float, int]], bool]:
    lines = content.splitlines(keepends=True)
    pos = 0
    flags: list[tuple[float, int]] = []
    yamls: list[tuple[float, int]] = []
    for lineno, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            pos += len(line)
            continue
        code_part = line.split(" #", 1)[0]
        for match in _COV_FLAG_RE.finditer(code_part):
            val = _valid_threshold(float(match.group(1)))
            if val is not None:
                flags.append((val, lineno))
        yaml_match = _YAML_FAIL_UNDER_RE.match(code_part)
        if yaml_match:
            val = _valid_threshold(float(yaml_match.group(1)))
            if val is not None:
                yamls.append((val, lineno))
        pos += len(line)

    out: dict[str, tuple[float, int]] = {}
    for idx, (val, lineno) in enumerate(sorted(flags)):
        out[f"workflow.cov_fail_under[{idx}]"] = (val, lineno)
    for idx, (val, lineno) in enumerate(sorted(yamls)):
        out[f"workflow.fail_under[{idx}]"] = (val, lineno)
    return out, True


def _extract(path: str, content: str | None) -> tuple[dict[str, tuple[float, int]], bool]:
    if not content:
        return {}, True
    name = PurePosixPath(path).name
    if name == "pyproject.toml":
        return _extract_pyproject(content)
    if name in _INI_CONFIG_NAMES:
        return _extract_ini(content)
    return _extract_workflow(content)


def analyze_coverage_config(change: FileChange) -> list[Finding]:
    """Detect lowered or removed coverage thresholds in a changed config file."""
    before, before_ok = _extract(change.old_path or change.path, change.before_content)
    if not before_ok or not before:
        return []
    if change.status == ChangeStatus.DELETED or change.after_content is None:
        return [
            Finding(
                "TT009",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                old_line,
                "Coverage threshold removed",
                f"Coverage threshold '{key}' ({old_val:g}%) was removed.",
                (f"before: {key} = {old_val:g}", "after: removed"),
            )
            for key, (old_val, old_line) in before.items()
        ]

    after, after_ok = _extract(change.path, change.after_content)
    if not after_ok:
        return [
            Finding(
                "TT009",
                Severity.LOW,
                Confidence.HEURISTIC,
                change.path,
                1,
                "Coverage config unparseable",
                f"Could not parse '{change.path}' to verify coverage thresholds.",
            )
        ]

    if PurePosixPath(change.path).suffix in {".yml", ".yaml"}:
        return _compare_workflow(change.path, before, after)

    findings: list[Finding] = []
    for key, (old_val, old_line) in before.items():
        if key not in after:
            findings.append(
                Finding(
                    "TT009",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    old_line,
                    "Coverage threshold removed",
                    f"Coverage threshold '{key}' ({old_val:g}%) was removed.",
                    (f"before: {key} = {old_val:g}", "after: removed"),
                )
            )
        elif after[key][0] < old_val:
            new_val, new_line = after[key]
            findings.append(
                Finding(
                    "TT009",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    new_line,
                    "Coverage threshold reduced",
                    f"Coverage threshold '{key}' dropped from {old_val:g}% to {new_val:g}%.",
                    (f"before: {key} = {old_val:g}", f"after: {key} = {new_val:g}"),
                )
            )
    return findings


def _compare_workflow(
    path: str,
    before: dict[str, tuple[float, int]],
    after: dict[str, tuple[float, int]],
) -> list[Finding]:
    """Compare workflow thresholds by sorted values to ignore newly inserted jobs."""
    findings: list[Finding] = []
    for prefix in ("workflow.cov_fail_under", "workflow.fail_under"):
        old_vals = sorted((v, ln) for k, (v, ln) in before.items() if k.startswith(prefix))
        new_vals = sorted((v, ln) for k, (v, ln) in after.items() if k.startswith(prefix))
        if not old_vals:
            continue
        if not new_vals:
            for old_v, old_ln in old_vals:
                findings.append(
                    Finding(
                        "TT009",
                        Severity.HIGH,
                        Confidence.CONFIRMED,
                        path,
                        old_ln,
                        "Coverage threshold removed",
                        f"Coverage threshold '{prefix}' ({old_v:g}%) was removed.",
                        (f"before: {prefix} = {old_v:g}", "after: removed"),
                    )
                )
            continue
        if min(v for v, _ in new_vals) < min(v for v, _ in old_vals):
            old_min = min(v for v, _ in old_vals)
            new_min, new_ln = new_vals[0]
            findings.append(
                Finding(
                    "TT009",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    new_ln,
                    "Coverage threshold reduced",
                    f"Minimum coverage threshold '{prefix}' dropped "
                    f"from {old_min:g}% to {new_min:g}%.",
                    (f"before: {prefix} = {old_min:g}", f"after: {prefix} = {new_min:g}"),
                )
            )
        elif max(v for v, _ in new_vals) < max(v for v, _ in old_vals):
            old_max = max(v for v, _ in old_vals)
            new_max, new_ln = new_vals[-1]
            findings.append(
                Finding(
                    "TT009",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    new_ln,
                    "Coverage threshold reduced",
                    f"Maximum coverage threshold '{prefix}' dropped "
                    f"from {old_max:g}% to {new_max:g}%.",
                    (f"before: {prefix} = {old_max:g}", f"after: {prefix} = {new_max:g}"),
                )
            )
    return findings
