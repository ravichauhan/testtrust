"""Python AST analyzer for detecting weakened or removed tests (TT001-TT008, TT010)."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity

_WEAK_UNITTEST = frozenset(
    {
        "assertTrue",
        "assertFalse",
        "assertIsNotNone",
        "assertNotEqual",
        "assertIn",
        "assertIsInstance",
    }
)
_MOD_UNITTEST = frozenset(
    {"assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual", "assertNotIn"}
)
_STRICT_UNITTEST = frozenset(
    {
        "assertEqual",
        "assertEquals",
        "assertDictEqual",
        "assertListEqual",
        "assertSetEqual",
        "assertTupleEqual",
        "assertSequenceEqual",
        "assertCountEqual",
        "assertAlmostEqual",
        "assertIs",
        "assertIsNone",
    }
)
_ALL_UNITTEST = _WEAK_UNITTEST | _MOD_UNITTEST | _STRICT_UNITTEST
_BROAD_EXC = frozenset({"Exception", "BaseException", "object"})
_MOCK_CLASSES = frozenset(
    {"Mock", "MagicMock", "AsyncMock", "PropertyMock", "NonCallableMock"}
)
_SKIP_UNCOND_QUAL = frozenset({"pytest.mark.skip", "mark.skip", "unittest.skip", "pytest.skip"})
_SKIP_UNCOND_BARE = frozenset({"skip"})
_SKIP_COND_QUAL = frozenset(
    {
        "pytest.mark.skipif",
        "mark.skipif",
        "unittest.skipIf",
        "unittest.skipUnless",
        "pytest.importorskip",
    }
)
_SKIP_COND_BARE = frozenset({"skipif", "skipIf", "skipUnless"})
_XFAIL_QUAL = frozenset(
    {"pytest.mark.xfail", "mark.xfail", "unittest.expectedFailure", "pytest.xfail"}
)
_XFAIL_BARE = frozenset({"xfail", "expectedFailure"})
_DEFAULT_REL = 1e-6
_DEFAULT_ABS = 1e-12


@dataclass(frozen=True, slots=True)
class AssertInfo:
    lineno: int
    key: str
    text: str
    rank: int  # 0=tautology, 1=weak, 2=moderate, 3=strict
    target: str
    tautology: str = ""  # "", "confirmed", "heuristic"
    has_approx: bool = False
    approx_tols: tuple[tuple[str, float], ...] = ()
    uses_any: bool = False


@dataclass(frozen=True, slots=True)
class ExcCheckInfo:
    lineno: int
    key: str
    text: str
    exc_names: tuple[str, ...]
    has_match: bool


@dataclass(frozen=True, slots=True)
class MarkerInfo:
    lineno: int
    kind: str  # "skip_uncond", "skip_cond", "xfail"
    key: str
    text: str


@dataclass(slots=True)
class TestInfo:
    qualname: str
    lineno: int
    body_digest: str
    assertions: list[AssertInfo] = field(default_factory=list)
    exc_checks: list[ExcCheckInfo] = field(default_factory=list)
    markers: list[MarkerInfo] = field(default_factory=list)
    mocks: list[tuple[int, str, str]] = field(default_factory=list)


@dataclass(slots=True)
class FileSnapshot:
    tests: dict[str, TestInfo] = field(default_factory=dict)
    markers: list[MarkerInfo] = field(default_factory=list)
    mocks: list[tuple[int, str, str]] = field(default_factory=list)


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
    return Finding(rule_id, sev, conf, path, line, title, msg, ev)


def is_test_file(path: str) -> bool:
    """Return True if `path` is a Python test module (excluding conftest.py)."""
    posix = PurePosixPath(path)
    if posix.suffix != ".py" or posix.name in {"__init__.py", "conftest.py"}:
        return False
    return (
        posix.name.startswith("test_")
        or posix.name.endswith("_test.py")
        or any(part in {"tests", "test"} for part in posix.parts[:-1])
    )


def is_test_or_conftest(path: str) -> bool:
    """Return True if `path` is a Python test module or conftest.py."""
    posix = PurePosixPath(path)
    return is_test_file(path) or (posix.suffix == ".py" and posix.name == "conftest.py")


def _safe_unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node).replace("\n", " ")
    except (RecursionError, ValueError):
        return "<complex-expr>"


def _short(text: str, limit: int = 90) -> str:
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def _tail(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _contains_call(node: ast.AST) -> bool:
    return any(isinstance(c, ast.Call) for c in ast.walk(node))


def _has_any(node: ast.AST) -> bool:
    return any(
        (isinstance(c, ast.Name) and c.id == "ANY")
        or (isinstance(c, ast.Attribute) and c.attr == "ANY")
        for c in ast.walk(node)
    )


def _const_float(node: ast.expr) -> float | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    ):
        return float(node.value)
    return None


def _approx_info(node: ast.AST) -> tuple[bool, tuple[tuple[str, float], ...]]:
    has_approx = False
    tols: list[tuple[str, float]] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and _tail(child.func) == "approx":
            has_approx = True
            rel: float | None = None
            abs_: float | None = None
            if len(child.args) >= 2:
                rel = _const_float(child.args[1])
            if len(child.args) >= 3:
                abs_ = _const_float(child.args[2])
            for kw in child.keywords:
                if kw.arg == "rel":
                    rel = _const_float(kw.value)
                elif kw.arg == "abs":
                    abs_ = _const_float(kw.value)
            tols.append(("rel", _DEFAULT_REL if rel is None else rel))
            tols.append(("abs", _DEFAULT_ABS if abs_ is None else abs_))
    return has_approx, tuple(sorted(tols))


def _is_truthy_const(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Constant) and bool(expr.value)


def _is_falsy_const(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Constant) and not bool(expr.value)


def _check_tautology(expr: ast.expr) -> str:
    if _is_truthy_const(expr):
        return "confirmed"
    if (
        isinstance(expr, ast.UnaryOp)
        and isinstance(expr.op, ast.Not)
        and _is_falsy_const(expr.operand)
    ):
        return "confirmed"
    if (
        isinstance(expr, ast.BoolOp)
        and isinstance(expr.op, ast.Or)
        and any(_is_truthy_const(v) for v in expr.values)
    ):
        return "confirmed"
    return ""


def _classify_assert(node: ast.Assert) -> AssertInfo:
    test = node.test
    key = _safe_unparse(node)
    target = _safe_unparse(test)
    rank = 1
    tautology = _check_tautology(test)
    if tautology:
        rank = 0
    elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op, right = test.ops[0], test.comparators[0]
        target = _safe_unparse(test.left)
        if isinstance(op, (ast.Eq, ast.Is, ast.GtE, ast.LtE)) and (
            ast.dump(test.left) == ast.dump(right)
        ):
            rank = 0
            tautology = "heuristic" if _contains_call(test.left) else "confirmed"
        elif isinstance(op, (ast.Eq, ast.Is)):
            rank = 3
        elif isinstance(op, ast.IsNot) and isinstance(right, ast.Constant) and right.value is None:
            rank = 1
        elif isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.NotIn, ast.IsNot)):
            rank = 2
    elif (
        isinstance(test, ast.Call)
        and _tail(test.func) in {"isinstance", "issubclass", "bool", "hasattr"}
        and test.args
    ):
        target = _safe_unparse(test.args[0])
    has_approx, tols = _approx_info(test)
    return AssertInfo(
        node.lineno, key, _short(key), rank, target, tautology, has_approx, tols, _has_any(test)
    )


def _classify_unittest(node: ast.Call) -> AssertInfo | None:
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in _ALL_UNITTEST:
        return None
    name = node.func.attr
    key = _safe_unparse(node)
    target = _safe_unparse(node.args[0]) if node.args else ""
    tautology = ""
    if name in _STRICT_UNITTEST:
        rank = 3
        if (
            name in {"assertEqual", "assertEquals", "assertIs"}
            and len(node.args) >= 2
            and ast.dump(node.args[0]) == ast.dump(node.args[1])
        ):
            rank = 0
            tautology = "heuristic" if _contains_call(node.args[0]) else "confirmed"
    elif name in _MOD_UNITTEST:
        rank = 2
    else:
        rank = 1
        if (
            (name == "assertTrue" and node.args and _is_truthy_const(node.args[0]))
            or (name == "assertFalse" and node.args and _is_falsy_const(node.args[0]))
        ):
            rank, tautology = 0, "confirmed"
    has_approx, tols = _approx_info(node)
    return AssertInfo(
        node.lineno, key, _short(key), rank, target, tautology, has_approx, tols, _has_any(node)
    )


def _classify_marker(node: ast.expr, *, allow_bare: bool) -> str | None:
    dotted = _dotted(node.func if isinstance(node, ast.Call) else node)
    if (
        dotted in _SKIP_UNCOND_QUAL
        or dotted.endswith(".skipTest")
        or (allow_bare and dotted in _SKIP_UNCOND_BARE)
    ):
        return "skip_uncond"
    if dotted in _SKIP_COND_QUAL or (allow_bare and dotted in _SKIP_COND_BARE):
        return "skip_cond"
    if dotted in _XFAIL_QUAL or (allow_bare and dotted in _XFAIL_BARE):
        return "xfail"
    return None


def _exc_check(node: ast.Call) -> ExcCheckInfo | None:
    dotted = _dotted(node.func)
    tail = _tail(node.func)
    is_raises = dotted == "pytest.raises" or tail == "raises"
    is_unittest = tail in {"assertRaises", "assertRaisesRegex", "assertRaisesRegexp"}
    if not (is_raises or is_unittest):
        return None
    names: list[str] = []
    if node.args:
        arg0 = node.args[0]
        elts = arg0.elts if isinstance(arg0, ast.Tuple) else [arg0]
        names.extend(_dotted(e) or _safe_unparse(e) for e in elts)
    has_match = tail in {"assertRaisesRegex", "assertRaisesRegexp"} or any(
        kw.arg == "match" for kw in node.keywords
    )
    key = _safe_unparse(node)
    return ExcCheckInfo(node.lineno, key, _short(key), tuple(names), has_match)


def _is_mock_call(node: ast.Call) -> bool:
    dotted = _dotted(node.func)
    tail = _tail(node.func)
    if tail in _MOCK_CLASSES:
        return True
    if dotted in {"patch", "patch.object", "patch.dict", "patch.multiple"}:
        return True
    if tail == "patch" and any(k in dotted for k in ("mock", "unittest", "mocker")):
        return True
    return dotted.endswith(
        (".patch.object", ".patch.dict", ".patch.multiple", ".setattr", ".setitem")
    ) and any(k in dotted for k in ("mock", "mocker", "monkeypatch"))


def _body_digest(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    body = list(func.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    try:
        return ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False)
    except RecursionError:
        return ""


def _iter_own_nodes(
    stmts: list[ast.stmt],
    *,
    in_if: bool = False,
) -> Iterator[tuple[ast.AST, bool]]:
    """Walk statements without descending into nested defs or classes."""
    stack: list[tuple[ast.AST, bool]] = [(s, in_if) for s in reversed(stmts)]
    while stack:
        node, cond = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield node, cond
        next_cond = cond or isinstance(node, ast.If)
        for child in reversed(list(ast.iter_child_nodes(node))):
            stack.append((child, next_cond))


def _extract_test(func: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> TestInfo:
    info = TestInfo(qualname=qualname, lineno=func.lineno, body_digest=_body_digest(func))
    for dec in func.decorator_list:
        if (kind := _classify_marker(dec, allow_bare=True)) is not None:
            key = _safe_unparse(dec)
            info.markers.append(MarkerInfo(dec.lineno, kind, key, _short(key)))
        if isinstance(dec, ast.Call) and _is_mock_call(dec):
            key = _safe_unparse(dec)
            info.mocks.append((dec.lineno, key, _short(key)))
    for node, in_if in _iter_own_nodes(func.body):
        if isinstance(node, ast.Assert):
            info.assertions.append(_classify_assert(node))
        elif isinstance(node, ast.Call):
            if (u_assert := _classify_unittest(node)) is not None:
                info.assertions.append(u_assert)
            if (exc := _exc_check(node)) is not None:
                info.exc_checks.append(exc)
            if _is_mock_call(node):
                key = _safe_unparse(node)
                info.mocks.append((node.lineno, key, _short(key)))
            if (kind := _classify_marker(node, allow_bare=False)) is not None:
                if kind == "skip_uncond" and in_if:
                    kind = "skip_cond"
                key = _safe_unparse(node)
                info.markers.append(MarkerInfo(node.lineno, kind, key, _short(key)))
    return info


def _is_test_class(node: ast.ClassDef) -> bool:
    return node.name.startswith("Test") or any(
        _dotted(b).endswith("TestCase") for b in node.bases
    )


def _walk_body(stmts: list[ast.stmt], snap: FileSnapshot, prefix: str = "") -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith(
            "test_"
        ):
            qname = f"{prefix}.{stmt.name}" if prefix else stmt.name
            snap.tests[qname] = _extract_test(stmt, qname)
        elif isinstance(stmt, ast.ClassDef) and _is_test_class(stmt):
            cname = f"{prefix}.{stmt.name}" if prefix else stmt.name
            for dec in stmt.decorator_list:
                if (kind := _classify_marker(dec, allow_bare=True)) is not None:
                    key = f"{cname}: {_safe_unparse(dec)}"
                    snap.markers.append(MarkerInfo(dec.lineno, kind, key, _short(key)))
                if isinstance(dec, ast.Call) and _is_mock_call(dec):
                    key = f"{cname}: {_safe_unparse(dec)}"
                    snap.mocks.append((dec.lineno, key, _short(key)))
            _walk_body(stmt.body, snap, prefix=cname)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if stmt.value is not None and any(
                isinstance(t, ast.Name) and t.id == "pytestmark" for t in targets
            ):
                vals = (
                    stmt.value.elts
                    if isinstance(stmt.value, (ast.List, ast.Tuple))
                    else [stmt.value]
                )
                for val in vals:
                    if (kind := _classify_marker(val, allow_bare=False)) is not None:
                        key = _safe_unparse(stmt)
                        snap.markers.append(MarkerInfo(stmt.lineno, kind, key, _short(key)))


def _parse_snapshot(source: str) -> tuple[FileSnapshot | None, int, str]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return None, exc.lineno or 1, f"Could not parse as valid Python: {exc.msg}."
    except (RecursionError, ValueError):
        return None, 1, "File is too deeply nested to parse safely."
    snap = FileSnapshot()
    _walk_body(tree.body, snap)
    return snap, 1, ""


def _consume(counter: Counter[str], key: str) -> bool:
    if counter[key] > 0:
        counter[key] -= 1
        return False
    return True


def _marker_findings(
    path: str, scope: str, before: list[MarkerInfo], after: list[MarkerInfo]
) -> list[Finding]:
    counts = Counter((m.kind, m.key) for m in before)
    out: list[Finding] = []
    for m in after:
        pair = (m.kind, m.key)
        if counts[pair] > 0:
            counts[pair] -= 1
            continue
        if m.kind == "skip_uncond":
            out.append(
                _mk(
                    "TT005",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    m.lineno,
                    "Test skip added",
                    f"Unconditional skip added in '{scope}'.",
                    (m.text,),
                )
            )
        elif m.kind == "skip_cond":
            out.append(
                _mk(
                    "TT005",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    m.lineno,
                    "Conditional test skip added",
                    f"Conditional skip added in '{scope}'.",
                    (m.text,),
                )
            )
        else:
            out.append(
                _mk(
                    "TT006",
                    Severity.MEDIUM,
                    Confidence.CONFIRMED,
                    path,
                    m.lineno,
                    "Expected failure marker added",
                    f"xfail/expectedFailure marker added in '{scope}'.",
                    (m.text,),
                )
            )
    return out


def _tautology_finding(path: str, scope: str, a: AssertInfo) -> Finding:
    if a.tautology == "heuristic":
        return _mk(
            "TT004",
            Severity.MEDIUM,
            Confidence.HEURISTIC,
            path,
            a.lineno,
            "Self-comparing assertion added",
            f"Assertion in '{scope}' compares identical expressions.",
            (f"added: {a.text}",),
        )
    return _mk(
        "TT004",
        Severity.HIGH,
        Confidence.CONFIRMED,
        path,
        a.lineno,
        "Tautological assertion added",
        f"Assertion in '{scope}' always evaluates to True.",
        (f"added: {a.text}",),
    )


def _approx_widened(old: AssertInfo, new: AssertInfo) -> bool:
    if new.has_approx and not old.has_approx:
        return True
    if not new.approx_tols:
        return False
    old_map = dict(old.approx_tols)
    return any(k in old_map and v > old_map[k] for k, v in new.approx_tols)


def _assertion_findings(path: str, before: TestInfo, after: TestInfo) -> list[Finding]:
    out: list[Finding] = []
    b_cnt = Counter(a.key for a in before.assertions)
    a_cnt = Counter(a.key for a in after.assertions)
    removed = [a for a in before.assertions if _consume(a_cnt, a.key)]
    added = [a for a in after.assertions if _consume(b_cnt, a.key)]

    if len(after.assertions) < len(before.assertions):
        dropped = len(before.assertions) - len(after.assertions)
        msg = (
            f"All {len(before.assertions)} assertion(s) removed from '{after.qualname}'."
            if not after.assertions
            else f"{dropped} assertion(s) removed from '{after.qualname}' "
            f"({len(before.assertions)} -> {len(after.assertions)})."
        )
        out.append(
            _mk(
                "TT003",
                Severity.HIGH,
                Confidence.CONFIRMED,
                path,
                after.lineno,
                "Assertion removed",
                msg,
                tuple(f"removed: {a.text}" for a in removed[:5]),
            )
        )

    candidates: list[AssertInfo] = []
    for new in added:
        if new.tautology:
            out.append(_tautology_finding(path, after.qualname, new))
        else:
            candidates.append(new)

    matched_old: set[int] = set()
    matched_new: set[int] = set()
    # Pass 1: exact-rank same-target pairs, then strictly stronger same-target pairs.
    for exact_only in (True, False):
        for n_idx, new in enumerate(candidates):
            if n_idx in matched_new:
                continue
            for o_idx, old in enumerate(removed):
                if o_idx in matched_old or not old.target or old.target != new.target:
                    continue
                rank_ok = new.rank == old.rank if exact_only else new.rank > old.rank
                if (
                    rank_ok
                    and not (new.uses_any and not old.uses_any)
                    and not _approx_widened(old, new)
                ):
                    matched_old.add(o_idx)
                    matched_new.add(n_idx)
                    break

    # Pass 2: report remaining weakened same-target pairs.
    for n_idx, new in enumerate(candidates):
        if n_idx in matched_new:
            continue
        for o_idx, old in enumerate(removed):
            if o_idx in matched_old or not old.target or old.target != new.target:
                continue
            matched_old.add(o_idx)
            ev = (f"before: {old.text}", f"after: {new.text}")
            if new.rank < old.rank:
                out.append(
                    _mk(
                        "TT004",
                        Severity.MEDIUM,
                        Confidence.HEURISTIC,
                        path,
                        new.lineno,
                        "Weakened assertion",
                        f"Assertion in '{after.qualname}' may be weaker than before.",
                        ev,
                    )
                )
            elif new.uses_any and not old.uses_any:
                out.append(
                    _mk(
                        "TT004",
                        Severity.MEDIUM,
                        Confidence.HEURISTIC,
                        path,
                        new.lineno,
                        "Assertion loosened with ANY",
                        f"Assertion in '{after.qualname}' introduced mock.ANY matching.",
                        ev,
                    )
                )
            elif _approx_widened(old, new):
                out.append(
                    _mk(
                        "TT004",
                        Severity.MEDIUM,
                        Confidence.HEURISTIC,
                        path,
                        new.lineno,
                        "Numeric tolerance widened",
                        f"pytest.approx tolerance increased in '{after.qualname}'.",
                        ev,
                    )
                )
            break
    return out


def _is_broad_exc(check: ExcCheckInfo) -> bool:
    return any(n.split(".")[-1] in _BROAD_EXC for n in check.exc_names)


def _exc_findings(path: str, before: TestInfo, after: TestInfo) -> list[Finding]:
    out: list[Finding] = []
    b_cnt = Counter(e.key for e in before.exc_checks)
    a_cnt = Counter(e.key for e in after.exc_checks)
    removed = [e for e in before.exc_checks if _consume(a_cnt, e.key)]
    added = [e for e in after.exc_checks if _consume(b_cnt, e.key)]

    if len(after.exc_checks) < len(before.exc_checks):
        msg = (
            f"Exception check count dropped in '{after.qualname}' "
            f"({len(before.exc_checks)} -> {len(after.exc_checks)})."
        )
        out.append(
            _mk(
                "TT008",
                Severity.HIGH,
                Confidence.CONFIRMED,
                path,
                after.lineno,
                "Exception validation removed",
                msg,
                tuple(f"removed: {e.text}" for e in removed[:5]),
            )
        )

    for new_e in added:
        if _is_broad_exc(new_e):
            out.append(
                _mk(
                    "TT008",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    new_e.lineno,
                    "Exception validation broadened",
                    f"Generic exception check used in '{after.qualname}'.",
                    (f"after: {new_e.text}",),
                )
            )
        elif not new_e.has_match and any(
            old_e.has_match and old_e.exc_names == new_e.exc_names for old_e in removed
        ):
            out.append(
                _mk(
                    "TT008",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    new_e.lineno,
                    "Exception message match removed",
                    f"Exception message validation removed in '{after.qualname}'.",
                    (f"after: {new_e.text}",),
                )
            )
    return out


def _mock_findings(
    path: str,
    scope: str,
    before: list[tuple[int, str, str]],
    after: list[tuple[int, str, str]],
) -> list[Finding]:
    b_cnt = Counter(key for _, key, _ in before)
    return [
        _mk(
            "TT007",
            Severity.MEDIUM,
            Confidence.HEURISTIC,
            path,
            lineno,
            "Suspicious mocking change",
            f"New mocking call introduced in '{scope}'.",
            (text,),
        )
        for lineno, key, text in after
        if _consume(b_cnt, key)
    ]


def _check_new_test(path: str, test: TestInfo) -> list[Finding]:
    findings = _marker_findings(path, test.qualname, [], test.markers)
    for a in test.assertions:
        if a.tautology:
            findings.append(_tautology_finding(path, test.qualname, a))
    return findings


def analyze_test_change(change: FileChange) -> list[Finding]:
    """Analyze a single Python test file change and return findings."""
    old_is_test = change.old_path is not None and is_test_file(change.old_path)
    new_is_test = is_test_file(change.path)

    if change.status == ChangeStatus.RENAMED and old_is_test and not new_is_test:
        return [
            _mk(
                "TT001",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                1,
                "Test file renamed out of test path",
                f"Test file '{change.old_path}' was moved to non-test path '{change.path}'.",
                (f"from: {change.old_path}", f"to: {change.path}"),
            )
        ]

    if change.status == ChangeStatus.DELETED:
        if not old_is_test:
            return []
        if change.before_content is None:
            detail = "(unreadable)"
        else:
            old_snap, _, _ = _parse_snapshot(change.before_content)
            detail = (
                "(unparsed)" if old_snap is None else f"containing {len(old_snap.tests)} test(s)"
            )
        return [
            _mk(
                "TT001",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                1,
                "Test file deleted",
                f"Test file '{change.path}' was deleted {detail}.",
                (f"deleted: {change.path}",),
            )
        ]

    if change.status == ChangeStatus.TYPECHANGE and change.after_content is None:
        return [
            _mk(
                "TT001",
                Severity.HIGH,
                Confidence.CONFIRMED,
                change.path,
                1,
                "Test file replaced",
                f"Test file '{change.path}' was replaced with a symlink or non-regular file.",
                (f"typechange: {change.path}",),
            )
        ]

    if change.after_content is None:
        return [
            _mk(
                "TT010",
                Severity.LOW,
                Confidence.HEURISTIC,
                change.path,
                1,
                "Test file unreadable",
                f"Could not read '{change.path}' (binary, symlink, or oversized).",
            )
        ]

    after_snap, err_line, err_msg = _parse_snapshot(change.after_content)
    if after_snap is None:
        return [
            _mk(
                "TT010",
                Severity.LOW,
                Confidence.HEURISTIC,
                change.path,
                err_line,
                "Test file syntax error",
                err_msg,
            )
        ]

    if change.before_content is None:
        findings = _marker_findings(change.path, change.path, [], after_snap.markers)
        for test in after_snap.tests.values():
            findings.extend(_check_new_test(change.path, test))
        return findings

    before_snap, _, _ = _parse_snapshot(change.before_content)
    if before_snap is None:
        return []

    findings = _marker_findings(change.path, change.path, before_snap.markers, after_snap.markers)
    findings.extend(_mock_findings(change.path, change.path, before_snap.mocks, after_snap.mocks))

    new_by_digest: dict[str, list[TestInfo]] = {}
    for name, info in after_snap.tests.items():
        if name not in before_snap.tests:
            new_by_digest.setdefault(info.body_digest, []).append(info)

    paired_new: set[str] = set()
    for qname, old_test in before_snap.tests.items():
        if qname not in after_snap.tests:
            bucket = new_by_digest.get(old_test.body_digest, []) if old_test.body_digest else []
            if bucket:
                moved = bucket.pop(0)
                paired_new.add(moved.qualname)
                findings.extend(
                    _marker_findings(change.path, moved.qualname, old_test.markers, moved.markers)
                )
                findings.extend(
                    _mock_findings(change.path, moved.qualname, old_test.mocks, moved.mocks)
                )
                continue
            findings.append(
                _mk(
                    "TT002",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    change.path,
                    old_test.lineno,
                    "Test removed",
                    f"Test '{qname}' was removed.",
                    (f"removed: {qname} (was line {old_test.lineno})",),
                )
            )
            continue

        new_test = after_snap.tests[qname]
        findings.extend(_assertion_findings(change.path, old_test, new_test))
        findings.extend(_marker_findings(change.path, qname, old_test.markers, new_test.markers))
        findings.extend(_exc_findings(change.path, old_test, new_test))
        findings.extend(_mock_findings(change.path, qname, old_test.mocks, new_test.mocks))

    for name, info in after_snap.tests.items():
        if name not in before_snap.tests and name not in paired_new:
            findings.extend(_check_new_test(change.path, info))

    return findings
