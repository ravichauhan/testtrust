"""Safe, read-only Git diff collection supporting committed, staged, and unstaged edits."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

from testtrust.models import ChangeStatus, FileChange

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_STDOUT_BYTES = 6 * 1024 * 1024
GIT_TIMEOUT_SECONDS = 30
_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_DANGEROUS_CFG_RE = r"^(filter\..*\.(clean|process|smudge)|diff\..*\.textconv)$"


class GitError(RuntimeError):
    """Raised when a Git repository or revision cannot be inspected."""


def _git_executable() -> str:
    git_path = shutil.which("git")
    if git_path is None:
        raise GitError("git executable not found on PATH.")
    return git_path


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    return env


def _run_git(
    args: list[str],
    cwd: Path,
    *,
    extra_config: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[bytes]:
    git_bin = _git_executable()
    cmd = [
        git_bin,
        "--no-pager",
        "--no-replace-objects",
        "--no-optional-locks",
        "-c",
        "core.quotepath=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.askPass=",
        "-c",
        "diff.external=",
        "-c",
        "protocol.allow=never",
        *extra_config,
        *args,
    ]
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_git_env(),
        )
        stdout, stderr = proc.communicate(timeout=GIT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.communicate()
        raise GitError(f"git command timed out after {GIT_TIMEOUT_SECONDS}s.") from exc
    except OSError as exc:
        raise GitError(f"Failed to execute git: {exc}") from exc

    if len(stdout) > MAX_STDOUT_BYTES:
        raise GitError("git command output exceeded safety limit.")
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def _neutralize_filters(repo_root: Path) -> tuple[str, ...]:
    proc = _run_git(["config", "--name-only", "-z", "--get-regexp", _DANGEROUS_CFG_RE], repo_root)
    if proc.returncode != 0 or not proc.stdout:
        return ()
    overrides: list[str] = []
    for raw_key in proc.stdout.decode("utf-8", errors="ignore").split("\x00"):
        key = raw_key.strip()
        if key:
            overrides.extend(["-c", f"{key}="])
    return tuple(overrides)


def _validate_ref(ref: str) -> str:
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-") or "\x00" in cleaned:
        raise GitError(f"Invalid Git reference: {ref!r}")
    return cleaned


def _validate_sha(sha: str, label: str) -> str:
    cleaned = sha.strip()
    if not _SHA_RE.fullmatch(cleaned):
        raise GitError(f"Unexpected non-SHA result for {label}: {sha!r}")
    return cleaned


def _decode_text(raw: bytes) -> str | None:
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
        return None
    return raw.decode("utf-8", errors="replace")


def get_repo_root(start_path: Path) -> Path:
    """Resolve the root directory of the Git repository containing `start_path`."""
    proc = _run_git(["rev-parse", "--show-toplevel"], start_path)
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"Not a Git repository ({start_path}): {detail}")
    return Path(proc.stdout.decode("utf-8", errors="replace").strip()).resolve()


def resolve_base_commit(repo_root: Path, base_ref: str) -> str:
    """Resolve `base_ref` to a commit SHA, preferring the merge-base with HEAD."""
    safe_ref = _validate_ref(base_ref)
    verify = _run_git(["rev-parse", "--verify", f"{safe_ref}^{{commit}}"], repo_root)
    if verify.returncode != 0:
        detail = verify.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"Cannot resolve base reference {safe_ref!r}: {detail}")
    base_sha = _validate_sha(verify.stdout.decode("utf-8", errors="replace"), base_ref)

    head = _run_git(["rev-parse", "--verify", "HEAD^{commit}"], repo_root)
    if head.returncode == 0:
        head_sha = _validate_sha(head.stdout.decode("utf-8", errors="replace"), "HEAD")
        merge_base = _run_git(["merge-base", base_sha, head_sha], repo_root)
        if merge_base.returncode == 0:
            candidate = merge_base.stdout.decode("utf-8", errors="replace").strip()
            if _SHA_RE.fullmatch(candidate):
                return candidate
    return base_sha


def _read_git_blob(repo_root: Path, commit: str, rel_path: str) -> str | None:
    obj = f"{commit}:{rel_path}"
    size_proc = _run_git(["cat-file", "-s", obj], repo_root)
    if size_proc.returncode != 0:
        return None
    try:
        if int(size_proc.stdout.strip()) > MAX_FILE_BYTES:
            return None
    except ValueError:
        return None
    proc = _run_git(["cat-file", "blob", obj], repo_root)
    if proc.returncode != 0:
        return None
    return _decode_text(proc.stdout)


def _read_worktree_file(repo_root: Path, rel_path: str) -> str | None:
    if "\x00" in rel_path:
        return None
    candidate = repo_root / rel_path
    try:
        resolved = candidate.resolve()
        resolved.relative_to(repo_root)
        if candidate.is_symlink():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(resolved, flags)
    except (OSError, ValueError):
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_FILE_BYTES:
            chunk = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return _decode_text(b"".join(chunks))
    except OSError:
        return None
    finally:
        os.close(fd)


def _parse_name_status_z(payload: bytes) -> list[tuple[ChangeStatus, str, str | None]]:
    """Parse `git diff --name-status -M -z` output into structured tuples."""
    if not payload:
        return []
    tokens = payload.decode("utf-8", errors="replace").split("\x00")
    entries: list[tuple[ChangeStatus, str, str | None]] = []
    idx = 0
    while idx < len(tokens):
        code = tokens[idx]
        if not code:
            break
        kind = code[0]
        if kind in {"R", "C"}:
            if idx + 2 >= len(tokens) or not tokens[idx + 1] or not tokens[idx + 2]:
                break
            old_path, new_path = tokens[idx + 1], tokens[idx + 2]
            status = ChangeStatus.RENAMED if kind == "R" else ChangeStatus.ADDED
            entries.append((status, new_path, old_path if kind == "R" else None))
            idx += 3
        else:
            if idx + 1 >= len(tokens) or not tokens[idx + 1]:
                break
            path = tokens[idx + 1]
            if kind == "D":
                entries.append((ChangeStatus.DELETED, path, path))
            elif kind == "A":
                entries.append((ChangeStatus.ADDED, path, None))
            elif kind == "T":
                entries.append((ChangeStatus.TYPECHANGE, path, path))
            else:
                entries.append((ChangeStatus.MODIFIED, path, path))
            idx += 2
    return entries


def collect_changes(
    repo_root: Path,
    resolved_base: str,
    *,
    path_filter: Callable[[str], bool] | None = None,
) -> list[FileChange]:
    """Collect changed files between `resolved_base` and the current working tree."""
    safe_base = _validate_sha(resolved_base, "resolved_base")
    overrides = _neutralize_filters(repo_root)
    diff = _run_git(
        ["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", "-z", safe_base, "--"],
        repo_root,
        extra_config=overrides,
    )
    if diff.returncode != 0:
        detail = diff.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git diff failed: {detail}")

    changes: list[FileChange] = []
    for status, path, old_path in _parse_name_status_z(diff.stdout):
        if path_filter is not None and not (
            path_filter(path) or (old_path is not None and path_filter(old_path))
        ):
            continue
        before = _read_git_blob(repo_root, safe_base, old_path) if old_path else None
        after = None if status == ChangeStatus.DELETED else _read_worktree_file(repo_root, path)
        changes.append(FileChange(status, path, old_path, before, after))
    return changes
