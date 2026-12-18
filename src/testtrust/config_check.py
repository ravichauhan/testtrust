"""Config and CI workflow checks (TT009 coverage, TT015 discovery, TT016 CI bypass)."""

from __future__ import annotations

import configparser
import contextlib
import math
import re
import tomllib
from collections import Counter
from pathlib import PurePosixPath

from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity
from testtrust.rules import RULES_BY_ID

_COV_FLAG_RE = re.compile(
    r"""(?:--cov-fail-under|--fail-under)(?:=|\s+)['"]?(\d+(?:\.\d+)?)['"]?"""
)
_YAML_FAIL_UNDER_RE = re.compile(
    r"""^\s*fail_under\s*:\s*['"]?(\d+(?:\.\d+)?)['"]?""",
    re.MULTILINE,
)
_PYTEST_EXCLUSION_RE = re.compile(
    r"""(?:--ignore(?:-glob)?(?:=|\s+)\S+|--deselect(?:=|\s+)\S+|--collect-only\b|(?<!\w)-(?:k|m)\s+(?:'[^']*'|"[^"]*"|\S+))"""
)
_TEST_CMD_RE = re.compile(
    r"""(?:^|[;&|]\s*)(?:(?:uv|poetry|pipenv|hatch)\s+run\s+|python[\d.]*\s+-m\s+)?(?:pytest|py\.test|unittest|tox|nox)\b"""
)
_PYTEST_SEGMENT_RE = re.compile(r"""\b(?:pytest|py\.test|python[\d.]*\s+-m\s+pytest)\b(.*)$""")
_BYPASS_RE = re.compile(
    r"""(?:\|\|\s*(?:true|:|exit\s+0)|;\s*(?:true|exit\s+0))(?:\s*(?:&&|\|\||;|$))"""
)
_CONTINUE_ON_ERR_RE = re.compile(r"""^\s*continue-on-error\s*:\s*true\b""", re.IGNORECASE)
_IF_FALSE_RE = re.compile(
    r"""^\s*if\s*:\s*(?:\$\{\{\s*false\s*\}\}|false)\s*$""",
    re.IGNORECASE,
)
_RUN_LINE_RE = re.compile(r"""^\s*(?:-\s*)?run\s*:\s*(.*)$""")
_NON_TEST_DIRS = frozenset(
    {
        "build",
        "dist",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "docs",
        "doc",
        ".git",
        ".tox",
        ".nox",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "htmlcov",
    }
)
_INI_CONFIG_NAMES = frozenset({".coveragerc", "setup.cfg", "tox.ini", "pytest.ini"})


def _short(text: str, limit: int = 90) -> str:
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def _mk(
    rule_id: str,
    sev: Severity,
    conf: Confidence,
    path: str,
    line: int,
    title: str,
    msg: str,
    ev: tuple[str, ...] = (),
) -> Finding:
    spec = RULES_BY_ID.get(rule_id)
    return Finding(
        rule_id=rule_id,
        severity=sev,
        confidence=conf,
        file=path,
        line=line,
        title=title,
        message=msg,
        evidence=ev,
        risk=spec.risk if spec else "",
        remediation=spec.remediation if spec else "",
    )


def _strip_yaml_comment(line: str) -> str:
    """Strip a `# ...` YAML comment only when outside single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#"
            and not in_single
            and not in_double
            and (idx == 0 or line[idx - 1] in (" ", "\t"))
        ):
            return line[:idx]
    return line


def is_coverage_config(path: str) -> bool:
    """Return True if `path` may declare coverage, test discovery, or CI test steps."""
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


def _find_flag_entries(content: str, raw_opts: str, key: str) -> list[tuple[str, float, int]]:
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


def _normalize_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[\s,]+", value.strip()) if part.strip()]
    return []


def _extract_pyproject_all(
    content: str,
) -> tuple[dict[str, tuple[float, int]], dict[str, list[str]], str, bool]:
    """Parse pyproject.toml once for both coverage (TT009) and discovery (TT015)."""
    try:
        data = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, RecursionError):
        return {}, {}, "", False
    cov_out: dict[str, tuple[float, int]] = {}
    disc_fields: dict[str, list[str]] = {}
    raw_opts = ""
    tool = data.get("tool")
    if isinstance(tool, dict):
        cov = tool.get("coverage")
        if isinstance(cov, dict) and isinstance(cov.get("report"), dict):
            val = _valid_threshold(cov["report"].get("fail_under"))
            if val is not None:
                m = re.search(r"^\s*fail_under\s*=", content, re.MULTILINE)
                cov_out["fail_under"] = (val, _line_of(content, m.start()) if m else 1)
        pytest_cfg = tool.get("pytest")
        if isinstance(pytest_cfg, dict) and isinstance(pytest_cfg.get("ini_options"), dict):
            ini = pytest_cfg["ini_options"]
            for key in (
                "testpaths",
                "python_files",
                "python_classes",
                "python_functions",
                "norecursedirs",
            ):
                if key in ini:
                    disc_fields[key] = _normalize_list(ini[key])
            addopts = ini.get("addopts", "")
            raw_opts = (
                " ".join(str(x) for x in addopts) if isinstance(addopts, list) else str(addopts)
            )
            for k, val, line in _find_flag_entries(content, raw_opts, "cov_flag"):
                cov_out[k] = (val, line)
    return cov_out, disc_fields, raw_opts, True


def _extract_ini_all(
    content: str,
) -> tuple[dict[str, tuple[float, int]], dict[str, list[str]], str, bool]:
    """Parse INI config once for both coverage (TT009) and discovery (TT015)."""
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    try:
        parser.read_string(content)
    except configparser.Error:
        return {}, {}, "", False
    cov_out: dict[str, tuple[float, int]] = {}
    for section in ("report", "coverage:report"):
        if parser.has_option(section, "fail_under"):
            raw = parser.get(section, "fail_under").strip()
            with contextlib.suppress(ValueError):
                val = _valid_threshold(float(raw))
                if val is not None:
                    m = re.search(r"^\s*fail_under\s*[:=]", content, re.MULTILINE)
                    cov_out["fail_under"] = (val, _line_of(content, m.start()) if m else 1)
    disc_fields: dict[str, list[str]] = {}
    pytest_opts_parts: list[str] = []
    for section in parser.sections():
        if section in {"pytest", "tool:pytest"}:
            for key in (
                "testpaths",
                "python_files",
                "python_classes",
                "python_functions",
                "norecursedirs",
            ):
                if parser.has_option(section, key):
                    disc_fields[key] = _normalize_list(parser.get(section, key))
            if parser.has_option(section, "addopts"):
                pytest_opts_parts.append(parser.get(section, "addopts"))
        for opt_key, value in parser.items(section):
            if opt_key in {"addopts", "commands"}:
                for k, val, line in _find_flag_entries(content, value, f"{section}.{opt_key}"):
                    cov_out[k] = (val, line)
            if opt_key == "commands":
                # Only extract flags after pytest/py.test (never `python -m pytest`)
                for cmd_line in value.splitlines():
                    pm = _PYTEST_SEGMENT_RE.search(cmd_line)
                    if pm:
                        pytest_opts_parts.append(pm.group(1))
    return cov_out, disc_fields, " ".join(pytest_opts_parts), True


def _extract_workflow(content: str) -> tuple[dict[str, tuple[float, int]], bool]:
    flags: list[tuple[float, int]] = []
    yamls: list[tuple[float, int]] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        code_part = _strip_yaml_comment(line)
        if not code_part.strip():
            continue
        for match in _COV_FLAG_RE.finditer(code_part):
            val = _valid_threshold(float(match.group(1)))
            if val is not None:
                flags.append((val, lineno))
        yaml_match = _YAML_FAIL_UNDER_RE.match(code_part)
        if yaml_match:
            val = _valid_threshold(float(yaml_match.group(1)))
            if val is not None:
                yamls.append((val, lineno))

    out: dict[str, tuple[float, int]] = {}
    for idx, (val, lineno) in enumerate(sorted(flags)):
        out[f"workflow.cov_fail_under[{idx}]"] = (val, lineno)
    for idx, (val, lineno) in enumerate(sorted(yamls)):
        out[f"workflow.fail_under[{idx}]"] = (val, lineno)
    return out, True


def _find_key_line(content: str, key: str) -> int:
    m = re.search(rf"^\s*{re.escape(key)}\s*[:=]", content, re.MULTILINE)
    return _line_of(content, m.start()) if m else 1


def _is_covered_by_parent(dropped_path: str, new_paths: list[str]) -> bool:
    dp = PurePosixPath(dropped_path.rstrip("/"))
    for np_str in new_paths:
        np = PurePosixPath(np_str.rstrip("/"))
        if np == PurePosixPath(".") or np in dp.parents:
            return True
    return False


def _analyze_discovery_fields(
    change: FileChange,
    b_fields: dict[str, list[str]],
    b_opts: str,
    a_fields: dict[str, list[str]],
    a_opts: str,
) -> list[Finding]:
    if change.after_content is None:
        return []
    findings: list[Finding] = []
    for key in ("testpaths", "python_files", "python_classes", "python_functions"):
        old_vals = b_fields.get(key)
        new_vals = a_fields.get(key)
        if old_vals is not None and new_vals is not None:
            if not new_vals and old_vals:
                findings.append(
                    _mk(
                        "TT015",
                        Severity.HIGH,
                        Confidence.CONFIRMED,
                        change.path,
                        _find_key_line(change.after_content, key),
                        "Test discovery cleared",
                        f"'{key}' was cleared in '{change.path}'.",
                        (
                            f"before: {key} = {_short(', '.join(old_vals))}",
                            f"after: {key} = <empty>",
                        ),
                    )
                )
                continue
            dropped = [
                v
                for v in old_vals
                if v not in new_vals
                and not (key == "testpaths" and _is_covered_by_parent(v, new_vals))
            ]
            if dropped:
                is_shrink = len(new_vals) < len(old_vals)
                sev = Severity.HIGH if is_shrink else Severity.MEDIUM
                conf = Confidence.CONFIRMED if is_shrink else Confidence.HEURISTIC
                findings.append(
                    _mk(
                        "TT015",
                        sev,
                        conf,
                        change.path,
                        _find_key_line(change.after_content, key),
                        "Test discovery narrowed",
                        f"'{key}' removed or replaced pattern(s)/path(s) in '{change.path}'.",
                        (
                            f"before: {key} = {_short(', '.join(old_vals))}",
                            f"after: {key} = {_short(', '.join(new_vals))}",
                        ),
                    )
                )
        elif old_vals is not None and new_vals is None:
            findings.append(
                _mk(
                    "TT015",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    change.path,
                    _find_key_line(change.before_content or "", key),
                    "Test discovery config removed",
                    f"'{key}' was removed from '{change.path}'.",
                    (f"before: {key} = {_short(', '.join(old_vals))}", "after: removed"),
                )
            )
        elif key in a_fields and not a_fields[key]:
            findings.append(
                _mk(
                    "TT015",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    _find_key_line(change.after_content, key),
                    "Test discovery cleared",
                    f"'{key}' was set to empty in '{change.path}'.",
                    (f"after: {key} = <empty>",),
                )
            )
        elif key != "testpaths" and key not in b_fields and key in a_fields:
            findings.append(
                _mk(
                    "TT015",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    change.path,
                    _find_key_line(change.after_content, key),
                    "Test discovery pattern changed",
                    f"Custom '{key}' pattern introduced in '{change.path}'.",
                    (f"after: {key} = {_short(', '.join(a_fields[key]))}",),
                )
            )

    old_no_rec = set(b_fields.get("norecursedirs", []))
    added_no_rec = [
        v
        for v in a_fields.get("norecursedirs", [])
        if v not in old_no_rec and v.strip("/") not in _NON_TEST_DIRS
    ]
    if added_no_rec:
        findings.append(
            _mk(
                "TT015",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                _find_key_line(change.after_content, "norecursedirs"),
                "Test directory excluded",
                f"'norecursedirs' added exclusion(s) in '{change.path}'.",
                (f"added: {_short(', '.join(added_no_rec))}",),
            )
        )

    old_flags = {m.group(0) for m in _PYTEST_EXCLUSION_RE.finditer(b_opts)}
    for m in _PYTEST_EXCLUSION_RE.finditer(a_opts):
        flag = m.group(0)
        if flag not in old_flags:
            pos = change.after_content.find(flag)
            line = _line_of(change.after_content, pos) if pos != -1 else 1
            findings.append(
                _mk(
                    "TT015",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    line,
                    "Test filter/ignore flag added",
                    f"Test exclusion flag '{_short(flag)}' added in '{change.path}'.",
                    (f"added: {_short(flag)}",),
                )
            )
    return findings


def _parse_workflow_steps(text: str) -> list[tuple[int, str, str]]:
    """Return `(lineno, kind, value)` for relevant YAML lines scoped to test blocks."""
    # Track blocks by indentation; group step items under `- ` lines
    raw_lines = text.splitlines()
    entries: list[tuple[int, str, str, bool]] = []
    # Pass 1: identify each line's step group index
    step_id = 0
    step_indent = -1
    step_has_test: dict[int, bool] = {}
    parsed_lines: list[tuple[int, int, str, str]] = []
    for lineno, raw in enumerate(raw_lines, start=1):
        code = _strip_yaml_comment(raw)
        if not code.strip():
            continue
        indent = len(code) - len(code.lstrip(" "))
        stripped = code.strip()
        if stripped.startswith("- "):
            if step_indent == -1 or indent <= step_indent:
                step_id += 1
                step_indent = indent
            else:
                step_id += 1
        elif step_indent != -1 and indent < step_indent:
            step_id += 1
            step_indent = -1
        run_m = _RUN_LINE_RE.match(code)
        if run_m:
            cmd = run_m.group(1).strip()
            if _TEST_CMD_RE.search(cmd):
                step_has_test[step_id] = True
            parsed_lines.append((lineno, step_id, "run", cmd))
        elif _CONTINUE_ON_ERR_RE.match(code):
            parsed_lines.append((lineno, step_id, "continue_on_error", stripped))
        elif _IF_FALSE_RE.match(code):
            parsed_lines.append((lineno, step_id, "if_false", stripped))
        elif _TEST_CMD_RE.search(stripped) and not stripped.startswith(("name:", "uses:", "id:")):
            # Continuation line of a multi-line `run: |` block
            step_has_test[step_id] = True
            parsed_lines.append((lineno, step_id, "run", stripped))

    result: list[tuple[int, str, str]] = []
    for lineno, sid, kind, val in parsed_lines:
        if kind in {"continue_on_error", "if_false"} and not step_has_test.get(sid, False):
            continue
        result.append((lineno, kind, val))
        entries.append((lineno, kind, val, step_has_test.get(sid, False)))
    return result


def _analyze_workflow_ci_bypass(change: FileChange) -> list[Finding]:
    if PurePosixPath(change.path).suffix not in {".yml", ".yaml"}:
        return []
    before_text = change.before_content or ""
    before_entries = _parse_workflow_steps(before_text)
    before_test_cmds = [v for _, k, v in before_entries if k == "run" and _TEST_CMD_RE.search(v)]

    if change.status == ChangeStatus.DELETED or change.after_content is None:
        if before_test_cmds:
            return [
                _mk(
                    "TT016",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    1,
                    "CI workflow with tests deleted",
                    f"Workflow '{change.path}' running tests was deleted.",
                    (f"removed: {_short(before_test_cmds[0])}",),
                )
            ]
        return []

    after_entries = _parse_workflow_steps(change.after_content)
    before_coe_count = sum(1 for _, k, _ in before_entries if k == "continue_on_error")
    before_if_false_count = sum(1 for _, k, _ in before_entries if k == "if_false")
    before_run_set = Counter(v for _, k, v in before_entries if k == "run")

    before_flags: set[str] = set()
    for _, k, v in before_entries:
        if k == "run":
            pm = _PYTEST_SEGMENT_RE.search(v)
            if pm:
                before_flags.update(m.group(0) for m in _PYTEST_EXCLUSION_RE.finditer(pm.group(1)))

    findings: list[Finding] = []
    after_test_cmds = 0
    seen_coe = 0
    seen_if_false = 0
    for lineno, kind, val in after_entries:
        if kind == "run":
            if _TEST_CMD_RE.search(val):
                after_test_cmds += 1
                if _BYPASS_RE.search(val) and before_run_set[val] == 0:
                    findings.append(
                        _mk(
                            "TT016",
                            Severity.HIGH,
                            Confidence.CONFIRMED,
                            change.path,
                            lineno,
                            "CI test failure suppressed",
                            f"Test command suppresses non-zero exit code in '{change.path}'.",
                            (f"added: {_short(val)}",),
                        )
                    )
            pm = _PYTEST_SEGMENT_RE.search(val)
            if pm:
                for fm in _PYTEST_EXCLUSION_RE.finditer(pm.group(1)):
                    flag = fm.group(0)
                    if flag not in before_flags:
                        findings.append(
                            _mk(
                                "TT015",
                                Severity.HIGH,
                                Confidence.CONFIRMED,
                                change.path,
                                lineno,
                                "Test filter/ignore flag added in CI",
                                f"CI workflow added test exclusion flag '{_short(flag)}'.",
                                (f"added: {_short(flag)}",),
                            )
                        )
        elif kind == "continue_on_error":
            seen_coe += 1
            if seen_coe > before_coe_count:
                findings.append(
                    _mk(
                        "TT016",
                        Severity.HIGH,
                        Confidence.CONFIRMED,
                        change.path,
                        lineno,
                        "CI continue-on-error added on test step",
                        f"'continue-on-error: true' added to a test step in '{change.path}'.",
                        (f"added: {_short(val)}",),
                    )
                )
        elif kind == "if_false":
            seen_if_false += 1
            if seen_if_false > before_if_false_count:
                findings.append(
                    _mk(
                        "TT016",
                        Severity.MEDIUM,
                        Confidence.HEURISTIC,
                        change.path,
                        lineno,
                        "CI test step disabled",
                        f"'if: false' added to a test step in '{change.path}'.",
                        (f"added: {_short(val)}",),
                    )
                )

    if before_test_cmds and after_test_cmds == 0:
        findings.append(
            _mk(
                "TT016",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                1,
                "CI test command removed",
                f"All test execution command(s) were removed from '{change.path}'.",
                (f"removed: {_short(before_test_cmds[0])}",),
            )
        )
    return findings


def _parse_config_file(
    path: str, content: str | None
) -> tuple[dict[str, tuple[float, int]], dict[str, list[str]], str, bool]:
    if not content:
        return {}, {}, "", True
    name = PurePosixPath(path).name
    if name == "pyproject.toml":
        return _extract_pyproject_all(content)
    if name in _INI_CONFIG_NAMES:
        return _extract_ini_all(content)
    cov, ok = _extract_workflow(content)
    return cov, {}, "", ok


def analyze_coverage_config(change: FileChange) -> list[Finding]:
    """Detect coverage (TT009), test discovery (TT015), and CI bypass (TT016) regressions."""
    findings: list[Finding] = []
    if PurePosixPath(change.path).suffix in {".yml", ".yaml"}:
        findings.extend(_analyze_workflow_ci_bypass(change))

    before_cov, b_fields, b_opts, before_ok = _parse_config_file(
        change.old_path or change.path, change.before_content
    )
    if change.status == ChangeStatus.DELETED or change.after_content is None:
        if before_ok and before_cov:
            findings.extend(
                _mk(
                    "TT009",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    old_line,
                    "Coverage threshold removed",
                    f"Coverage threshold '{key}' ({old_val:g}%) was removed.",
                    (f"before: {key} = {old_val:g}", "after: removed"),
                )
                for key, (old_val, old_line) in before_cov.items()
            )
        return findings

    after_cov, a_fields, a_opts, after_ok = _parse_config_file(change.path, change.after_content)
    if before_ok and after_ok and PurePosixPath(change.path).suffix not in {".yml", ".yaml"}:
        findings.extend(_analyze_discovery_fields(change, b_fields, b_opts, a_fields, a_opts))

    if not before_ok or not before_cov:
        return findings
    if not after_ok:
        findings.append(
            _mk(
                "TT009",
                Severity.LOW,
                Confidence.HEURISTIC,
                change.path,
                1,
                "Coverage config unparseable",
                f"Could not parse '{change.path}' to verify coverage thresholds.",
            )
        )
        return findings

    if PurePosixPath(change.path).suffix in {".yml", ".yaml"}:
        findings.extend(_compare_workflow(change.path, before_cov, after_cov))
        return findings

    # Recognize same-file migrations (e.g., addopts --cov-fail-under=90 -> fail_under = 90)
    after_vals_multiset = Counter(v for v, _ in after_cov.values())
    for key, (old_val, old_line) in before_cov.items():
        if key not in after_cov:
            if after_vals_multiset[old_val] > 0:
                # Same threshold value still present under another key in this file
                after_vals_multiset[old_val] -= 1
                continue
            findings.append(
                _mk(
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
        elif after_cov[key][0] < old_val:
            new_val, new_line = after_cov[key]
            findings.append(
                _mk(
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
    """Compare workflow thresholds element-wise when equal length, or min/max otherwise."""
    findings: list[Finding] = []
    for prefix in ("workflow.cov_fail_under", "workflow.fail_under"):
        old_vals = sorted((v, ln) for k, (v, ln) in before.items() if k.startswith(prefix))
        new_vals = sorted((v, ln) for k, (v, ln) in after.items() if k.startswith(prefix))
        if not old_vals:
            continue
        if not new_vals:
            for old_v, old_ln in old_vals:
                findings.append(
                    _mk(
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
        if len(old_vals) == len(new_vals):
            for (old_v, _), (new_v, new_ln) in zip(old_vals, new_vals, strict=True):
                if new_v < old_v:
                    findings.append(
                        _mk(
                            "TT009",
                            Severity.HIGH,
                            Confidence.CONFIRMED,
                            path,
                            new_ln,
                            "Coverage threshold reduced",
                            f"Coverage threshold '{prefix}' dropped from {old_v:g}% to {new_v:g}%.",
                            (f"before: {prefix} = {old_v:g}", f"after: {prefix} = {new_v:g}"),
                        )
                    )
        elif min(v for v, _ in new_vals) < min(v for v, _ in old_vals):
            old_min = min(v for v, _ in old_vals)
            new_min, new_ln = new_vals[0]
            findings.append(
                _mk(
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
                _mk(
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
