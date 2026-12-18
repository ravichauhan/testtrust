"""Repository-level configuration loader and validator (.testtrust.toml / pyproject.toml)."""

from __future__ import annotations

import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from testtrust.models import Severity
from testtrust.rules import RULES_BY_ID

MAX_CONFIG_BYTES = 1024 * 1024
VALID_FAIL_ON = frozenset({"high", "medium", "low", "none"})
VALID_FORMATS = frozenset({"terminal", "json", "markdown", "sarif"})
_ALLOWED_KEYS = frozenset(
    {
        "base",
        "fail_on",
        "strict",
        "format",
        "exclude_rules",
        "exclude_paths",
        "baseline",
        "rule_severity",
    }
)

STARTER_CONFIG = """\
# TestTrust repository configuration
# Full docs: https://github.com/ravichauhan/testtrust

base = "HEAD"             # Use "origin/main" in CI pull request workflows
fail_on = "high"          # "high" | "medium" | "low" | "none"
strict = false
format = "terminal"       # "terminal" | "json" | "markdown" | "sarif"
exclude_rules = []        # e.g. ["TT007"]
exclude_paths = []        # e.g. ["tests/fixtures/**", ".github/workflows/**"]
# baseline = ".testtrust-baseline.json"

[rule_severity]
# Override default severity per rule if desired:
# TT007 = "low"
"""


class ConfigError(ValueError):
    """Raised when a TestTrust configuration file is invalid or unsafe."""


@dataclass(slots=True)
class TestTrustConfig:
    """Validated repository-level configuration."""

    base: str = "HEAD"
    fail_on: str = "high"
    strict: bool = False
    format: str = "terminal"
    exclude_rules: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()
    baseline: str | None = None
    rule_severity: dict[str, Severity] = field(default_factory=dict)
    source: str | None = None

    @property
    def effective_fail_on(self) -> str:
        """Return effective severity gate accounting for `strict`."""
        return "low" if self.strict else self.fail_on


def _read_config_file(path: Path, *, repo_root: Path | None) -> str:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    non_block = getattr(os, "O_NONBLOCK", 0)
    try:
        if path.is_symlink():
            raise ConfigError(f"Refusing to follow symlinked config file: {path}")
        if repo_root is not None:
            resolved_root = repo_root.resolve()
            path.resolve().relative_to(resolved_root)
        fd = os.open(path, os.O_RDONLY | no_follow | non_block)
    except ConfigError:
        raise
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Cannot safely read config file '{path}': {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"Config file '{path}' must be a regular file under 1 MiB.")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_CONFIG_BYTES:
            chunk = os.read(fd, min(65536, MAX_CONFIG_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_CONFIG_BYTES:
            raise ConfigError(f"Config file '{path}' exceeded 1 MiB safety limit while reading.")
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Failed to decode config file '{path}': {exc}") from exc
    finally:
        os.close(fd)


def _validate_str_list(data: dict[str, Any], key: str, source: str) -> tuple[str, ...]:
    if key not in data:
        return ()
    raw = data[key]
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ConfigError(f"Invalid '{key}' in {source}: expected a list of strings.")
    return tuple(item.strip() for item in raw if item.strip())


def _parse_section(data: dict[str, Any], source: str) -> TestTrustConfig:
    unknown = sorted(set(data) - _ALLOWED_KEYS)
    if unknown:
        raise ConfigError(f"Unknown config key(s) in {source}: {', '.join(unknown)}.")

    base = data.get("base", "HEAD")
    if not isinstance(base, str) or not base.strip():
        raise ConfigError(f"Invalid 'base' in {source}: expected a non-empty string.")

    fail_on = data.get("fail_on", "high")
    if not isinstance(fail_on, str) or fail_on not in VALID_FAIL_ON:
        allowed = ", ".join(sorted(VALID_FAIL_ON))
        raise ConfigError(f"Invalid 'fail_on' in {source}: expected one of {allowed}.")

    strict = data.get("strict", False)
    if not isinstance(strict, bool):
        raise ConfigError(f"Invalid 'strict' in {source}: expected a boolean.")

    fmt = data.get("format", "terminal")
    if not isinstance(fmt, str) or fmt not in VALID_FORMATS:
        allowed_f = ", ".join(sorted(VALID_FORMATS))
        raise ConfigError(f"Invalid 'format' in {source}: expected one of {allowed_f}.")

    exclude_rules = tuple(r.upper() for r in _validate_str_list(data, "exclude_rules", source))
    bad_rules = [r for r in exclude_rules if r not in RULES_BY_ID]
    if bad_rules:
        raise ConfigError(
            f"Unknown rule ID(s) in exclude_rules in {source}: {', '.join(bad_rules)}."
        )

    exclude_paths = _validate_str_list(data, "exclude_paths", source)

    baseline = data.get("baseline")
    if baseline is not None and (not isinstance(baseline, str) or not baseline.strip()):
        raise ConfigError(f"Invalid 'baseline' in {source}: expected a non-empty string.")

    valid_sev_values = {s.value for s in Severity}
    rule_severity: dict[str, Severity] = {}
    raw_sev = data.get("rule_severity")
    if raw_sev is not None:
        if not isinstance(raw_sev, dict):
            raise ConfigError(f"Invalid 'rule_severity' in {source}: expected a table.")
        for rule_id, sev_val in raw_sev.items():
            rid = str(rule_id).upper()
            if rid not in RULES_BY_ID:
                raise ConfigError(f"Unknown rule ID '{rule_id}' in [rule_severity] in {source}.")
            if not isinstance(sev_val, str) or sev_val not in valid_sev_values:
                raise ConfigError(
                    f"Invalid severity '{sev_val}' for rule '{rid}' in {source}: "
                    "expected high, medium, or low."
                )
            rule_severity[rid] = Severity(sev_val)

    return TestTrustConfig(
        base=base.strip(),
        fail_on=fail_on,
        strict=strict,
        format=fmt,
        exclude_rules=exclude_rules,
        exclude_paths=exclude_paths,
        baseline=baseline.strip() if isinstance(baseline, str) else None,
        rule_severity=rule_severity,
        source=source,
    )


def _load_toml(text: str, source: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise ConfigError(f"Failed to parse TOML config '{source}': {exc}") from exc


def load_config(repo_root: Path, config_path: Path | str | None = None) -> TestTrustConfig:
    """Load and validate TestTrust configuration from repo root or explicit path."""
    if config_path is not None:
        raw_target = Path(config_path)
        target = raw_target if raw_target.is_absolute() else (repo_root / raw_target)
        if not target.exists() and not target.is_symlink():
            raise ConfigError(f"Configuration file not found: {config_path}")
        raw = _load_toml(_read_config_file(target, repo_root=None), str(target))
        if target.name == "pyproject.toml":
            tool = raw.get("tool")
            section = tool.get("testtrust") if isinstance(tool, dict) else None
            if not isinstance(section, dict):
                raise ConfigError(f"Missing [tool.testtrust] section in {target}.")
            return _parse_section(section, str(target))
        return _parse_section(raw, str(target))

    dotfile = repo_root / ".testtrust.toml"
    if dotfile.exists() or dotfile.is_symlink():
        raw = _load_toml(_read_config_file(dotfile, repo_root=repo_root), ".testtrust.toml")
        return _parse_section(raw, ".testtrust.toml")

    pyproject = repo_root / "pyproject.toml"
    if pyproject.exists() or pyproject.is_symlink():
        text = _read_config_file(pyproject, repo_root=repo_root)
        raw = _load_toml(text, "pyproject.toml")
        tool = raw.get("tool")
        if isinstance(tool, dict) and "testtrust" in tool:
            section = tool["testtrust"]
            if not isinstance(section, dict):
                raise ConfigError("Invalid [tool.testtrust] section in pyproject.toml.")
            return _parse_section(section, "pyproject.toml")

    return TestTrustConfig()


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX glob supporting recursive `**`, `*`, and `?` into a regex."""
    i = 0
    n = len(pattern)
    parts: list[str] = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_exclude_path(path: str, patterns: tuple[str, ...]) -> bool:
    """Return True if POSIX-normalized `path` matches any glob pattern."""
    if not patterns:
        return False
    norm_path = path.replace("\\", "/")
    while norm_path.startswith("./"):
        norm_path = norm_path[2:]
    norm_path = norm_path.lstrip("/")
    for pattern in patterns:
        norm = pattern.replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        if not norm:
            continue
        if _glob_to_regex(norm).match(norm_path):
            return True
        if norm.endswith("/**") and norm_path == norm[:-3]:
            return True
    return False
