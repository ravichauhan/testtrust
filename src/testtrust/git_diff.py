"""Safe, read-only Git diff collection supporting committed, staged, and unstaged edits."""

from __future__ import annotations

import os
import re
import selectors
import shutil
import stat
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from testtrust.models import ChangeStatus, FileChange

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_STDOUT_BYTES = 6 * 1024 * 1024
MAX_STDERR_BYTES = 1 * 1024 * 1024
MAX_TOTAL_SCAN_BYTES = 50 * 1024 * 1024
GIT_TIMEOUT_SECONDS = 30
_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_DANGEROUS_CFG_RE = r"^(filter\..*\.(clean|process|smudge)|diff\..*\.textconv)$"
_SCRUB_ENV_KEYS = (
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
)


class GitError(RuntimeError):
    """Raised when a Git repository or revision cannot be inspected."""


def _git_executable() -> str:
    git_path = shutil.which("git")
    if git_path is None:
        raise GitError("git executable not found on PATH.")
    return git_path


def _git_env(extra_config_pairs: tuple[tuple[str, str], ...] = ()) -> dict[str, str]:
    env = dict(os.environ)
    for key in _SCRUB_ENV_KEYS:
        env.pop(key, None)
    # Remove any inherited GIT_CONFIG_KEY_* / GIT_CONFIG_VALUE_*
    for key in list(env):
        if key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            env.pop(key, None)
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    if extra_config_pairs:
        env["GIT_CONFIG_COUNT"] = str(len(extra_config_pairs))
        for idx, (cfg_key, cfg_val) in enumerate(extra_config_pairs):
            env[f"GIT_CONFIG_KEY_{idx}"] = cfg_key
            env[f"GIT_CONFIG_VALUE_{idx}"] = cfg_val
    return env


def _base_git_cmd(args: list[str]) -> list[str]:
    return [
        _git_executable(),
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
        "diff.renameLimit=200",
        "-c",
        "protocol.allow=never",
        *args,
    ]


def _run_git(
    args: list[str],
    cwd: Path,
    *,
    extra_config_pairs: tuple[tuple[str, str], ...] = (),
    stdin_bytes: bytes | None = None,
    max_stdout: int = MAX_STDOUT_BYTES,
) -> subprocess.CompletedProcess[bytes]:
    cmd = _base_git_cmd(args)
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            cwd=cwd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=_git_env(extra_config_pairs),
        )
    except OSError as exc:
        raise GitError(f"Failed to execute git: {exc}") from exc

    if stdin_bytes is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_bytes)
        except BrokenPipeError:
            pass
        finally:
            proc.stdin.close()

    if proc.stdout is None or proc.stderr is None:
        raise GitError("Failed to capture git process streams.")
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = 0
    err_len = 0
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, ("out", proc.stdout))
    sel.register(proc.stderr, selectors.EVENT_READ, ("err", proc.stderr))
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise GitError(f"git command timed out after {GIT_TIMEOUT_SECONDS}s.")
            events = sel.select(timeout=remaining)
            for key, _ in events:
                tag, stream = key.data
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    sel.unregister(stream)
                    continue
                if tag == "out":
                    out_len += len(chunk)
                    if out_len > max_stdout:
                        proc.kill()
                        proc.wait()
                        raise GitError("git command output exceeded safety limit.")
                    out_chunks.append(chunk)
                else:
                    err_len += len(chunk)
                    if err_len > MAX_STDERR_BYTES:
                        proc.kill()
                        proc.wait()
                        raise GitError("git command stderr exceeded safety limit.")
                    err_chunks.append(chunk)
        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.wait()
        raise GitError(f"git command timed out after {GIT_TIMEOUT_SECONDS}s.") from exc
    finally:
        sel.close()
        proc.stdout.close()
        proc.stderr.close()

    return subprocess.CompletedProcess(cmd, returncode, b"".join(out_chunks), b"".join(err_chunks))


def _neutralize_filters(repo_root: Path) -> tuple[tuple[str, str], ...]:
    """Return GIT_CONFIG_KEY/VALUE pairs neutralizing dangerous filter/textconv keys."""
    proc = _run_git(["config", "--name-only", "-z", "--get-regexp", _DANGEROUS_CFG_RE], repo_root)
    if proc.returncode == 1:
        return ()
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"Failed to inspect git config for filter neutralization: {detail}")
    if not proc.stdout:
        return ()
    pairs: list[tuple[str, str]] = []
    for raw_key in proc.stdout.split(b"\x00"):
        if not raw_key:
            continue
        if b"\n" in raw_key or b"\r" in raw_key:
            raise GitError("Unsafe newline character in git config key.")
        try:
            key = raw_key.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise GitError("Unsafe non-UTF-8 git config filter key.") from exc
        if key:
            pairs.append((key, ""))
    return tuple(pairs)


def _validate_ref(ref: str) -> str:
    cleaned = ref.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or "\x00" in cleaned
        or "\n" in cleaned
        or "\r" in cleaned
    ):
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
    return Path(proc.stdout.decode("utf-8", errors="replace").rstrip("\r\n")).resolve()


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


def _read_git_object(repo_root: Path, obj: str) -> str | None:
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


def _read_git_blob(repo_root: Path, commit: str, rel_path: str) -> str | None:
    if "\x00" in rel_path:
        return None
    return _read_git_object(repo_root, f"{commit}:{rel_path}")


def _read_index_blob(repo_root: Path, rel_path: str) -> str | None:
    if "\x00" in rel_path:
        return None
    return _read_git_object(repo_root, f":{rel_path}")


def _batch_read_git_objects(repo_root: Path, objects: list[str]) -> dict[str, str | None]:
    """Read many Git blob objects in a single `git cat-file --batch` subprocess."""
    results: dict[str, str | None] = {}
    unique = [obj for obj in dict.fromkeys(objects) if "\x00" not in obj and "\n" not in obj]
    if not unique:
        return results
    # Query sizes first in one batch so oversized blobs are never buffered
    check_input = ("\n".join(unique) + "\n").encode("utf-8", errors="surrogateescape")
    meta_proc = _run_git(["cat-file", "--batch-check"], repo_root, stdin_bytes=check_input)
    if meta_proc.returncode != 0:
        return {obj: _read_git_object(repo_root, obj) for obj in unique}

    to_fetch: list[str] = []
    meta_lines = meta_proc.stdout.splitlines()
    for obj, meta in zip(unique, meta_lines, strict=False):
        parts = meta.split(b" ")
        if len(parts) == 3 and parts[1] == b"blob":
            try:
                size = int(parts[2])
            except ValueError:
                results[obj] = None
                continue
            if size <= MAX_FILE_BYTES:
                to_fetch.append(obj)
            else:
                results[obj] = None
        else:
            results[obj] = None

    if not to_fetch:
        return results

    batch_input = ("\n".join(to_fetch) + "\n").encode("utf-8", errors="surrogateescape")
    max_batch = min(MAX_TOTAL_SCAN_BYTES, max(MAX_STDOUT_BYTES, len(to_fetch) * 65536))
    proc = _run_git(
        ["cat-file", "--batch"],
        repo_root,
        stdin_bytes=batch_input,
        max_stdout=max_batch,
    )
    if proc.returncode != 0:
        for obj in to_fetch:
            results[obj] = _read_git_object(repo_root, obj)
        return results

    buf = proc.stdout
    pos = 0
    for obj in to_fetch:
        nl = buf.find(b"\n", pos)
        if nl == -1:
            results[obj] = None
            continue
        header = buf[pos:nl].split(b" ")
        pos = nl + 1
        if len(header) != 3 or header[1] != b"blob":
            results[obj] = None
            continue
        try:
            size = int(header[2])
        except ValueError:
            results[obj] = None
            continue
        if size > MAX_FILE_BYTES or pos + size > len(buf):
            results[obj] = None
            pos += size + 1
            continue
        raw = buf[pos : pos + size]
        pos += size + 1
        results[obj] = _decode_text(raw)
    return results


def _read_worktree_file(repo_root: Path, rel_path: str) -> str | None:
    if "\x00" in rel_path or rel_path.startswith("/"):
        return None
    parts = Path(rel_path).parts
    if not parts or any(part in {"", ".."} for part in parts):
        return None
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    non_block = getattr(os, "O_NONBLOCK", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    fd: int | None = None
    try:
        root_fd = os.open(repo_root, os.O_RDONLY | o_dir)
        try:
            cur_fd = root_fd
            owned_fds: list[int] = []
            try:
                for part in parts[:-1]:
                    next_fd = os.open(part, os.O_RDONLY | no_follow | o_dir, dir_fd=cur_fd)
                    owned_fds.append(next_fd)
                    cur_fd = next_fd
                fd = os.open(parts[-1], os.O_RDONLY | no_follow | non_block, dir_fd=cur_fd)
            finally:
                for intermediate in owned_fds:
                    os.close(intermediate)
        finally:
            os.close(root_fd)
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
    staged_only: bool = False,
) -> list[FileChange]:
    """Collect changed files between `resolved_base` and either the working tree or index."""
    safe_base = _validate_sha(resolved_base, "resolved_base")
    overrides = _neutralize_filters(repo_root)
    diff_args = ["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", "-z"]
    if staged_only:
        diff_args.append("--cached")
    diff_args.extend([safe_base, "--"])
    diff = _run_git(diff_args, repo_root, extra_config_pairs=overrides)
    if diff.returncode != 0:
        detail = diff.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git diff failed: {detail}")

    filtered_entries = [
        entry
        for entry in _parse_name_status_z(diff.stdout)
        if path_filter is None
        or path_filter(entry[1])
        or (entry[2] is not None and path_filter(entry[2]))
    ]
    if not filtered_entries:
        return []

    git_objects: list[str] = []
    for status, path, old_path in filtered_entries:
        if old_path:
            git_objects.append(f"{safe_base}:{old_path}")
        if staged_only and status not in {ChangeStatus.DELETED, ChangeStatus.TYPECHANGE}:
            git_objects.append(f":{path}")

    blob_cache = _batch_read_git_objects(repo_root, git_objects)
    changes: list[FileChange] = []
    total_bytes = 0
    for status, path, old_path in filtered_entries:
        before = blob_cache.get(f"{safe_base}:{old_path}") if old_path else None
        if status == ChangeStatus.DELETED:
            after: str | None = None
        elif status == ChangeStatus.TYPECHANGE:
            after = None if staged_only else _read_worktree_file(repo_root, path)
        elif staged_only:
            after = blob_cache.get(f":{path}")
        else:
            after = _read_worktree_file(repo_root, path)
        total_bytes += len(before or "") + len(after or "")
        if total_bytes > MAX_TOTAL_SCAN_BYTES:
            raise GitError("Total scanned diff content exceeded safety limit (50 MiB).")
        changes.append(FileChange(status, path, old_path, before, after))
    return changes
