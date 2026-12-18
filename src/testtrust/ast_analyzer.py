"""Python AST analyzer for detecting weakened or removed tests (TT001-TT008, TT010-TT015, TT017)."""

from __future__ import annotations

import ast
import hashlib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from testtrust.models import ChangeStatus, Confidence, FileChange, Finding, Severity
from testtrust.rules import RULES_BY_ID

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
_SUPPRESS_EXC = frozenset({"AssertionError", "Exception", "BaseException", "object"})
_MOCK_CLASSES = frozenset({"Mock", "MagicMock", "AsyncMock", "PropertyMock", "NonCallableMock"})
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
_FIXTURE_METHODS = frozenset(
    {"setUp", "tearDown", "setUpClass", "tearDownClass", "asyncSetUp", "asyncTearDown"}
)
_PARAM_QUAL = frozenset(
    {
        "pytest.mark.parametrize",
        "mark.parametrize",
        "parameterized.expand",
        "parameterized.parameterized.expand",
    }
)
_PARAM_BARE = frozenset({"parametrize", "expand"})
_EXPECTED_STOP_EXC = frozenset({"StopIteration", "StopAsyncIteration", "EOFError", "GeneratorExit"})
_STDLIB_NON_SUT = frozenset(
    {
        "pytest",
        "unittest",
        "mock",
        "typing",
        "sys",
        "os",
        "time",
        "datetime",
        "json",
        "re",
        "math",
        "pathlib",
        "collections",
        "itertools",
        "functools",
        "contextlib",
        "io",
        "logging",
        "subprocess",
        "shutil",
        "tempfile",
        "requests",
        "httpx",
        "urllib",
        "asyncio",
    }
)
_WILDCARD_MATCHES = frozenset({"", ".*", ".+", "^.*$", "^.+$", r"[\s\S]*"})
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
    literal_compare: bool = False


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


@dataclass(frozen=True, slots=True)
class SuppressInfo:
    lineno: int
    key: str
    text: str
    high_conf: bool
    wraps_assertion: bool


@dataclass(frozen=True, slots=True)
class ParamInfo:
    lineno: int
    key: str
    text: str
    case_count: int | None
    unique_count: int | None = None


@dataclass(frozen=True, slots=True)
class EarlyReturnInfo:
    lineno: int
    key: str
    text: str
    conditional: bool


@dataclass(frozen=True, slots=True)
class MockInfo:
    lineno: int
    key: str
    text: str
    target: str


@dataclass(slots=True)
class TestInfo:
    qualname: str
    lineno: int
    body_digest: str
    assertions: list[AssertInfo] = field(default_factory=list)
    exc_checks: list[ExcCheckInfo] = field(default_factory=list)
    markers: list[MarkerInfo] = field(default_factory=list)
    mocks: list[MockInfo] = field(default_factory=list)
    suppressors: list[SuppressInfo] = field(default_factory=list)
    params: list[ParamInfo] = field(default_factory=list)
    subtest_count: int = 0
    early_returns: list[EarlyReturnInfo] = field(default_factory=list)
    assign_calls: dict[str, str] = field(default_factory=dict)
    assign_literals: dict[str, tuple[int, str]] = field(default_factory=dict)


@dataclass(slots=True)
class FixtureInfo:
    qualname: str
    lineno: int
    body_digest: str
    assertions: list[AssertInfo] = field(default_factory=list)
    markers: list[MarkerInfo] = field(default_factory=list)
    suppressors: list[SuppressInfo] = field(default_factory=list)
    early_returns: list[EarlyReturnInfo] = field(default_factory=list)


@dataclass(slots=True)
class FileSnapshot:
    tests: dict[str, TestInfo] = field(default_factory=dict)
    fixtures: dict[str, FixtureInfo] = field(default_factory=dict)
    markers: list[MarkerInfo] = field(default_factory=list)
    mocks: list[MockInfo] = field(default_factory=list)
    params: list[ParamInfo] = field(default_factory=list)
    collect_ignores: dict[str, tuple[int, tuple[str, ...]]] = field(default_factory=dict)
    imported_symbols: dict[str, str] = field(default_factory=dict)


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


def _is_literal_expr(node: ast.expr, depth: int = 0) -> bool:
    if depth > 64:
        return False
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return isinstance(node.operand, ast.Constant)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_literal_expr(elt, depth + 1) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is not None and _is_literal_expr(k, depth + 1) and _is_literal_expr(v, depth + 1))
            for k, v in zip(node.keys, node.values, strict=True)
        )
    return False


def _safe_dump_eq(left: ast.AST, right: ast.AST) -> bool:
    try:
        return ast.dump(left) == ast.dump(right)
    except RecursionError:
        return False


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
                val = _const_float(child.args[1])
                rel = float("inf") if val is None else val
            if len(child.args) >= 3:
                val = _const_float(child.args[2])
                abs_ = float("inf") if val is None else val
            for kw in child.keywords:
                if kw.arg == "rel":
                    val = _const_float(kw.value)
                    rel = float("inf") if val is None else val
                elif kw.arg == "abs":
                    val = _const_float(kw.value)
                    abs_ = float("inf") if val is None else val
            tols.append(("rel", _DEFAULT_REL if rel is None else rel))
            tols.append(("abs", _DEFAULT_ABS if abs_ is None else abs_))
    return has_approx, tuple(sorted(tols))


def _is_truthy_const(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        return bool(expr.value)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return bool(expr.elts)
    if isinstance(expr, ast.Dict):
        return bool(expr.keys)
    return False


def _is_falsy_const(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        return not bool(expr.value)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return len(expr.elts) == 0
    if isinstance(expr, ast.Dict):
        return len(expr.keys) == 0
    return False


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
    if (
        isinstance(expr, ast.BoolOp)
        and isinstance(expr.op, ast.And)
        and expr.values
        and all(_check_tautology(v) == "confirmed" for v in expr.values)
    ):
        return "confirmed"
    return ""


def _classify_assert(node: ast.Assert) -> AssertInfo:
    test = node.test
    key = _safe_unparse(node)
    target = _safe_unparse(test)
    rank = 1
    tautology = _check_tautology(test)
    literal_compare = False
    if tautology:
        rank = 0
    elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op, right = test.ops[0], test.comparators[0]
        target = _safe_unparse(test.left)
        if isinstance(op, (ast.Eq, ast.Is, ast.GtE, ast.LtE)) and _safe_dump_eq(test.left, right):
            rank = 0
            tautology = "heuristic" if _contains_call(test.left) else "confirmed"
        elif isinstance(op, (ast.Eq, ast.Is)):
            rank = 3
            if _is_literal_expr(test.left) and _is_literal_expr(right):
                literal_compare = True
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
        node.lineno,
        key,
        _short(key),
        rank,
        target,
        tautology,
        has_approx,
        tols,
        _has_any(test),
        literal_compare,
    )


def _classify_unittest(node: ast.Call) -> AssertInfo | None:
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in _ALL_UNITTEST:
        return None
    name = node.func.attr
    key = _safe_unparse(node)
    target = _safe_unparse(node.args[0]) if node.args else ""
    tautology = ""
    literal_compare = False
    if name in _STRICT_UNITTEST:
        rank = 3
        if name in {"assertEqual", "assertEquals", "assertIs"} and len(node.args) >= 2:
            if _safe_dump_eq(node.args[0], node.args[1]):
                rank = 0
                tautology = "heuristic" if _contains_call(node.args[0]) else "confirmed"
            elif _is_literal_expr(node.args[0]) and _is_literal_expr(node.args[1]):
                literal_compare = True
    elif name in _MOD_UNITTEST:
        rank = 2
    else:
        rank = 1
        if (
            name == "assertTrue" and node.args and _check_tautology(node.args[0]) == "confirmed"
        ) or (name == "assertFalse" and node.args and _is_falsy_const(node.args[0])):
            rank, tautology = 0, "confirmed"
    has_approx, tols = _approx_info(node)
    return AssertInfo(
        node.lineno,
        key,
        _short(key),
        rank,
        target,
        tautology,
        has_approx,
        tols,
        _has_any(node),
        literal_compare,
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
        if isinstance(node, ast.Call) and node.args:
            cond = node.args[0]
            if dotted.endswith("skipUnless") and _is_falsy_const(cond):
                return "skip_uncond"
            if dotted.endswith(("skipif", "skipIf")) and _is_truthy_const(cond):
                return "skip_uncond"
        return "skip_cond"
    if dotted in _XFAIL_QUAL or (allow_bare and dotted in _XFAIL_BARE):
        return "xfail"
    return None


def _classify_fixture_decorator(dec: ast.expr) -> bool:
    dotted = _dotted(dec.func if isinstance(dec, ast.Call) else dec)
    return dotted in {"pytest.fixture", "fixture"}


def _normalize_argnames(node: ast.expr | None) -> str:
    if node is None:
        return "expand"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        parts = [p.strip() for p in node.value.replace(",", " ").split() if p.strip()]
        return ",".join(parts)
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = [
            e.value.strip()
            for e in node.elts
            if isinstance(e, ast.Constant) and isinstance(e.value, str)
        ]
        if len(vals) == len(node.elts):
            return ",".join(vals)
    return _safe_unparse(node)


def _extract_param_info(dec: ast.expr) -> ParamInfo | None:
    if not isinstance(dec, ast.Call):
        return None
    dotted = _dotted(dec.func)
    if dotted not in _PARAM_QUAL and dotted not in _PARAM_BARE:
        return None
    is_expand = dotted.endswith("expand")
    arg_idx = 0 if is_expand else 1
    case_count: int | None = None
    unique_count: int | None = None
    val_node: ast.expr | None = None
    argnames_node: ast.expr | None = dec.args[0] if (not is_expand and dec.args) else None
    if len(dec.args) > arg_idx:
        val_node = dec.args[arg_idx]
    if not is_expand:
        for kw in dec.keywords:
            if kw.arg == "argnames":
                argnames_node = kw.value
            elif kw.arg == "argvalues":
                val_node = kw.value
    if isinstance(val_node, (ast.List, ast.Tuple, ast.Set)):
        case_count = len(val_node.elts)
        unique_count = len({_safe_unparse(e) for e in val_node.elts})
    canon_name = _tail(dec.func)
    key = f"{canon_name}:{_normalize_argnames(argnames_node)}"
    return ParamInfo(dec.lineno, key, _short(_safe_unparse(dec)), case_count, unique_count)


def _exc_check(node: ast.Call) -> ExcCheckInfo | None:
    dotted = _dotted(node.func)
    tail = _tail(node.func)
    is_raises = dotted == "pytest.raises" or tail == "raises"
    is_unittest = tail in {"assertRaises", "assertRaisesRegex", "assertRaisesRegexp"}
    if not (is_raises or is_unittest):
        return None
    names: list[str] = []
    exc_node: ast.expr | None = node.args[0] if node.args else None
    if exc_node is None:
        for kw in node.keywords:
            if kw.arg == "expected_exception":
                exc_node = kw.value
                break
    if exc_node is not None:
        elts = exc_node.elts if isinstance(exc_node, ast.Tuple) else [exc_node]
        names.extend(_dotted(e) or _safe_unparse(e) for e in elts)
    has_match = tail in {"assertRaisesRegex", "assertRaisesRegexp"}
    if not has_match:
        for kw in node.keywords:
            if kw.arg == "match":
                if isinstance(kw.value, ast.Constant):
                    if (
                        isinstance(kw.value.value, str)
                        and kw.value.value.strip() not in _WILDCARD_MATCHES
                    ):
                        has_match = True
                else:
                    has_match = True
    key = _safe_unparse(node)
    return ExcCheckInfo(node.lineno, key, _short(key), tuple(names), has_match)


def _mock_target(node: ast.Call) -> str:
    dotted = _dotted(node.func)
    if dotted.endswith(("patch", "patch.dict", "patch.multiple")):
        if (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value
        for kw in node.keywords:
            if (
                kw.arg == "target"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                return kw.value.value
    if dotted.endswith((".patch.object", ".setattr")) and len(node.args) >= 2:
        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value
        obj = _dotted(node.args[0])
        attr = node.args[1].value if isinstance(node.args[1], ast.Constant) else ""
        if isinstance(attr, str) and attr:
            return f"{obj}.{attr}" if obj else attr
    return ""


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
        dumped = ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False)
        return hashlib.sha256(dumped.encode("utf-8", errors="replace")).hexdigest()
    except RecursionError:
        return ""


def _iter_own_nodes(
    stmts: list[ast.stmt],
    *,
    in_if: bool = False,
) -> Iterator[tuple[ast.AST, bool]]:
    """Walk statements without descending into nested defs, classes, or dead False branches."""
    stack: list[tuple[ast.AST, bool]] = [(s, in_if) for s in reversed(stmts)]
    while stack:
        node, cond = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield node, cond
        if isinstance(node, ast.If):
            if _is_falsy_const(node.test):
                for child in reversed(node.orelse):
                    stack.append((child, cond))
                continue
            if _is_truthy_const(node.test):
                for child in reversed(node.body):
                    stack.append((child, cond))
                continue
        if isinstance(node, ast.While) and _is_falsy_const(node.test):
            continue
        next_cond = cond or isinstance(node, ast.If)
        for sub in reversed(list(ast.iter_child_nodes(node))):
            stack.append((sub, next_cond))


def _contains_assertion_or_exc(stmts: list[ast.stmt]) -> bool:
    for node, _ in _iter_own_nodes(stmts):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call) and (
            _classify_unittest(node) is not None or _exc_check(node) is not None
        ):
            return True
    return False


def _handler_exc_names(handler: ast.ExceptHandler) -> tuple[str, ...]:
    if handler.type is None:
        return ()
    if isinstance(handler.type, ast.Tuple):
        return tuple(_dotted(e) or _safe_unparse(e) for e in handler.type.elts)
    return (_dotted(handler.type) or _safe_unparse(handler.type),)


def _is_silent_handler_body(body: list[ast.stmt]) -> bool:
    if not body:
        return False
    for stmt in body:
        if isinstance(stmt, (ast.Pass, ast.Continue, ast.Break)):
            continue
        if isinstance(stmt, ast.Return) and (stmt.value is None or _is_literal_expr(stmt.value)):
            continue
        if isinstance(stmt, ast.Expr) and (
            (isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis)
            or (isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str))
        ):
            continue
        return False
    return True


def _extract_suppressors(try_node: ast.Try | ast.TryStar) -> list[SuppressInfo]:
    wraps_assert = _contains_assertion_or_exc(try_node.body)
    out: list[SuppressInfo] = []
    for handler in try_node.handlers:
        if not _is_silent_handler_body(handler.body):
            continue
        names = _handler_exc_names(handler)
        is_bare = handler.type is None
        tails = {n.split(".")[-1] for n in names}
        if wraps_assert and tails and tails.issubset(_EXPECTED_STOP_EXC):
            continue
        catches_assert = "AssertionError" in tails
        catches_broad = bool(tails & _SUPPRESS_EXC)
        if not (is_bare or catches_broad or wraps_assert):
            continue
        label = "bare except" if is_bare else f"except ({', '.join(names)})"
        body_desc = _safe_unparse(handler.body[0])
        key = f"{label}: {body_desc}|wraps={wraps_assert}"
        high_conf = is_bare or catches_assert or (wraps_assert and catches_broad)
        out.append(
            SuppressInfo(
                handler.lineno, key, _short(f"{label}: {body_desc}"), high_conf, wraps_assert
            )
        )
    return out


def _extract_contextlib_suppress(node: ast.With | ast.AsyncWith) -> list[SuppressInfo]:
    wraps_assert = _contains_assertion_or_exc(node.body)
    out: list[SuppressInfo] = []
    for item in node.items:
        ctx = item.context_expr
        if isinstance(ctx, ast.Call) and _dotted(ctx.func) in {"contextlib.suppress", "suppress"}:
            names = tuple(_dotted(a) or _safe_unparse(a) for a in ctx.args)
            tails = {n.split(".")[-1] for n in names}
            if not (tails & _SUPPRESS_EXC) and not wraps_assert:
                continue
            if wraps_assert and tails and tails.issubset(_EXPECTED_STOP_EXC):
                continue
            label = f"suppress({', '.join(names)})"
            high_conf = "AssertionError" in tails or (wraps_assert and bool(tails & _SUPPRESS_EXC))
            out.append(
                SuppressInfo(
                    node.lineno,
                    f"{label}|wraps={wraps_assert}",
                    _short(label),
                    high_conf,
                    wraps_assert,
                )
            )
    return out


def _collect_nested_returns(
    stmts: list[ast.stmt], *, conditional: bool, out: list[EarlyReturnInfo], label_prefix: str = ""
) -> None:
    if _contains_assertion_or_exc(stmts):
        # Statements inside this branch assert before returning
        saw_assert = False
        for stmt in stmts:
            if isinstance(stmt, ast.Return) and not saw_assert:
                text = _short(f"{label_prefix}{_safe_unparse(stmt)}")
                kind = "cond" if conditional else "uncond"
                out.append(EarlyReturnInfo(stmt.lineno, f"{kind}:{text}", text, conditional))
            elif _contains_assertion_or_exc([stmt]):
                saw_assert = True
        return
    for stmt in stmts:
        if isinstance(stmt, ast.Return):
            text = _short(f"{label_prefix}{_safe_unparse(stmt)}")
            kind = "cond" if conditional else "uncond"
            out.append(EarlyReturnInfo(stmt.lineno, f"{kind}:{text}", text, conditional))
        elif isinstance(stmt, ast.If):
            if _is_falsy_const(stmt.test):
                _collect_nested_returns(
                    stmt.orelse, conditional=conditional, out=out, label_prefix=label_prefix
                )
            elif _is_truthy_const(stmt.test):
                _collect_nested_returns(
                    stmt.body, conditional=conditional, out=out, label_prefix=label_prefix
                )
            else:
                cond_txt = _safe_unparse(stmt.test)
                _collect_nested_returns(
                    stmt.body, conditional=True, out=out, label_prefix=f"if {cond_txt}: "
                )
                _collect_nested_returns(
                    stmt.orelse, conditional=True, out=out, label_prefix=f"if not ({cond_txt}): "
                )
        elif isinstance(
            stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar)
        ):
            _collect_nested_returns(
                stmt.body, conditional=conditional, out=out, label_prefix=label_prefix
            )


def _extract_early_returns(stmts: list[ast.stmt]) -> list[EarlyReturnInfo]:
    out: list[EarlyReturnInfo] = []
    seen_assert_after = False
    for stmt in reversed(stmts):
        if seen_assert_after:
            if isinstance(stmt, ast.Return):
                text = _short(_safe_unparse(stmt))
                out.append(EarlyReturnInfo(stmt.lineno, f"uncond:{text}", text, conditional=False))
            elif isinstance(stmt, ast.If):
                if _is_truthy_const(stmt.test):
                    _collect_nested_returns(stmt.body, conditional=False, out=out)
                elif _is_falsy_const(stmt.test):
                    _collect_nested_returns(stmt.orelse, conditional=False, out=out)
                else:
                    cond_txt = _safe_unparse(stmt.test)
                    _collect_nested_returns(
                        stmt.body, conditional=True, out=out, label_prefix=f"if {cond_txt}: "
                    )
                    _collect_nested_returns(
                        stmt.orelse,
                        conditional=True,
                        out=out,
                        label_prefix=f"if not ({cond_txt}): ",
                    )
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _collect_nested_returns(stmt.body, conditional=False, out=out)
        if not seen_assert_after and _contains_assertion_or_exc([stmt]):
            seen_assert_after = True
    out.reverse()
    return out


def _collect_imports(stmts: list[ast.stmt]) -> dict[str, str]:
    symbols: dict[str, str] = {}
    for stmt in stmts:
        if isinstance(stmt, ast.ImportFrom) and stmt.module:
            if stmt.module.split(".")[0] in _STDLIB_NON_SUT:
                continue
            for alias in stmt.names:
                local = alias.asname or alias.name
                symbols[local] = f"{stmt.module}.{alias.name}"
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name.split(".")[0] in _STDLIB_NON_SUT:
                    continue
                local = alias.asname or alias.name
                symbols[local] = alias.name
    return symbols


def _extract_param_marks(dec: ast.expr) -> list[MarkerInfo]:
    """Extract skip/xfail markers nested inside `pytest.param(..., marks=...)`."""
    marks: list[MarkerInfo] = []
    if not isinstance(dec, ast.Call):
        return marks
    for node in ast.walk(dec):
        if isinstance(node, ast.Call) and _tail(node.func) == "param":
            for kw in node.keywords:
                if kw.arg != "marks":
                    continue
                vals = kw.value.elts if isinstance(kw.value, (ast.List, ast.Tuple)) else [kw.value]
                for val in vals:
                    if (kind := _classify_marker(val, allow_bare=False)) is not None:
                        key = _safe_unparse(val)
                        marks.append(MarkerInfo(val.lineno, kind, key, _short(key)))
    return marks


def _extract_test(func: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> TestInfo:
    info = TestInfo(qualname=qualname, lineno=func.lineno, body_digest=_body_digest(func))
    for dec in func.decorator_list:
        if (kind := _classify_marker(dec, allow_bare=True)) is not None:
            key = _safe_unparse(dec)
            info.markers.append(MarkerInfo(dec.lineno, kind, key, _short(key)))
        if (param := _extract_param_info(dec)) is not None:
            info.params.append(param)
            info.markers.extend(_extract_param_marks(dec))
        if isinstance(dec, ast.Call) and _is_mock_call(dec):
            key = _safe_unparse(dec)
            info.mocks.append(MockInfo(dec.lineno, key, _short(key), _mock_target(dec)))

    for stmt in func.body:
        var: str | None = None
        val_node: ast.expr | None = None
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            var = stmt.targets[0].id
            val_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            var = stmt.target.id
            val_node = stmt.value
        if var is not None and val_node is not None:
            if isinstance(val_node, ast.Call):
                info.assign_calls[var] = _short(_safe_unparse(val_node))
                info.assign_literals.pop(var, None)
            elif _is_literal_expr(val_node):
                info.assign_literals[var] = (stmt.lineno, _short(_safe_unparse(val_node)))
                info.assign_calls.pop(var, None)

    info.early_returns = _extract_early_returns(func.body)

    for node, in_if in _iter_own_nodes(func.body):
        if isinstance(node, ast.Assert):
            info.assertions.append(_classify_assert(node))
        elif isinstance(node, (ast.Try, ast.TryStar)):
            info.suppressors.extend(_extract_suppressors(node))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            info.suppressors.extend(_extract_contextlib_suppress(node))
        elif isinstance(node, ast.Call):
            if _tail(node.func) == "subTest":
                info.subtest_count += 1
            if (u_assert := _classify_unittest(node)) is not None:
                info.assertions.append(u_assert)
            if (exc := _exc_check(node)) is not None:
                info.exc_checks.append(exc)
            if _is_mock_call(node):
                key = _safe_unparse(node)
                info.mocks.append(MockInfo(node.lineno, key, _short(key), _mock_target(node)))
            if (kind := _classify_marker(node, allow_bare=False)) is not None:
                if kind == "skip_uncond" and in_if:
                    kind = "skip_cond"
                key = _safe_unparse(node)
                info.markers.append(MarkerInfo(node.lineno, kind, key, _short(key)))
    return info


def _extract_fixture(func: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> FixtureInfo:
    info = FixtureInfo(qualname=qualname, lineno=func.lineno, body_digest=_body_digest(func))
    info.early_returns = _extract_early_returns(func.body)
    for node, in_if in _iter_own_nodes(func.body):
        if isinstance(node, ast.Assert):
            info.assertions.append(_classify_assert(node))
        elif isinstance(node, (ast.Try, ast.TryStar)):
            info.suppressors.extend(_extract_suppressors(node))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            info.suppressors.extend(_extract_contextlib_suppress(node))
        elif isinstance(node, ast.Call):
            if (u_assert := _classify_unittest(node)) is not None:
                info.assertions.append(u_assert)
            if (kind := _classify_marker(node, allow_bare=False)) is not None:
                if kind == "skip_uncond" and in_if:
                    kind = "skip_cond"
                key = _safe_unparse(node)
                info.markers.append(MarkerInfo(node.lineno, kind, key, _short(key)))
    return info


def _is_test_class(node: ast.ClassDef) -> bool:
    return node.name.startswith("Test") or any(_dotted(b).endswith("TestCase") for b in node.bases)


def _walk_body(stmts: list[ast.stmt], snap: FileSnapshot, prefix: str = "") -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qname = f"{prefix}.{stmt.name}" if prefix else stmt.name
            if stmt.name.startswith("test_"):
                snap.tests[qname] = _extract_test(stmt, qname)
            elif any(_classify_fixture_decorator(dec) for dec in stmt.decorator_list) or (
                prefix and stmt.name in _FIXTURE_METHODS
            ):
                snap.fixtures[qname] = _extract_fixture(stmt, qname)
        elif isinstance(stmt, ast.ClassDef) and _is_test_class(stmt):
            cname = f"{prefix}.{stmt.name}" if prefix else stmt.name
            for dec in stmt.decorator_list:
                if (kind := _classify_marker(dec, allow_bare=True)) is not None:
                    key = f"{cname}: {_safe_unparse(dec)}"
                    snap.markers.append(MarkerInfo(dec.lineno, kind, key, _short(key)))
                if (param := _extract_param_info(dec)) is not None:
                    snap.params.append(
                        ParamInfo(
                            param.lineno, f"{cname}:{param.key}", param.text, param.case_count
                        )
                    )
                if isinstance(dec, ast.Call) and _is_mock_call(dec):
                    key = f"{cname}: {_safe_unparse(dec)}"
                    snap.mocks.append(MockInfo(dec.lineno, key, _short(key), _mock_target(dec)))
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
            if (
                not prefix
                and stmt.value is not None
                and isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set))
            ):
                for t in targets:
                    if isinstance(t, ast.Name) and t.id in {
                        "collect_ignore",
                        "collect_ignore_glob",
                    }:
                        vals_str = tuple(
                            e.value
                            for e in stmt.value.elts
                            if isinstance(e, ast.Constant) and isinstance(e.value, str)
                        )
                        snap.collect_ignores[t.id] = (stmt.lineno, vals_str)


def _parse_snapshot(source: str) -> tuple[FileSnapshot | None, int, str]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return None, exc.lineno or 1, f"Could not parse as valid Python: {exc.msg}."
    except (RecursionError, ValueError):
        return None, 1, "File is too deeply nested to parse safely."
    snap = FileSnapshot(imported_symbols=_collect_imports(tree.body))
    _walk_body(tree.body, snap)
    return snap, 1, ""


def extract_file_snapshot(source: str) -> FileSnapshot | None:
    """Parse Python source into a FileSnapshot, or return None on syntax/nesting error."""
    snap, _, _ = _parse_snapshot(source)
    return snap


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
            matched_new.add(n_idx)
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

    # TT017: literal-only comparison added when dynamic assertion was removed
    dynamic_removed = [
        a for i, a in enumerate(removed) if i not in matched_old and not a.literal_compare
    ]
    for n_idx, new in enumerate(candidates):
        if n_idx not in matched_new and new.literal_compare and dynamic_removed:
            ev = (f"before: {dynamic_removed[0].text}", f"after: {new.text}")
            out.append(
                _mk(
                    "TT017",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    new.lineno,
                    "Hardcoded literal assertion",
                    f"Assertion in '{after.qualname}' compares only literals "
                    "instead of dynamic output.",
                    ev,
                )
            )
            matched_new.add(n_idx)

    # TT017: asserted variable changed from call result to hardcoded literal
    asserted_vars = {a.target.split(".")[0].split("[")[0] for a in after.assertions}
    for var, old_call in before.assign_calls.items():
        if var in asserted_vars and var not in after.assign_calls and var in after.assign_literals:
            lit_line, lit_val = after.assign_literals[var]
            out.append(
                _mk(
                    "TT017",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    lit_line,
                    "Hardcoded result replaces call",
                    f"Variable '{var}' in '{after.qualname}' switched from a call "
                    "to a hardcoded literal.",
                    (f"before: {var} = {old_call}", f"after: {var} = {lit_val}"),
                )
            )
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


def _targets_imported_sut(target: str, imported_symbols: dict[str, str]) -> bool:
    if not target:
        return False
    for local, full in imported_symbols.items():
        if target in (full, local):
            return True
        if target.startswith(full + "."):
            return True
    return False


def _mock_findings(
    path: str,
    scope: str,
    before: list[MockInfo],
    after: list[MockInfo],
    imported_symbols: dict[str, str],
) -> list[Finding]:
    b_cnt = Counter(m.key for m in before)
    out: list[Finding] = []
    for m in after:
        if not _consume(b_cnt, m.key):
            continue
        is_sut = _targets_imported_sut(m.target, imported_symbols)
        msg = (
            f"New mocking call in '{scope}' targets imported symbol '{m.target}'."
            if is_sut
            else f"New mocking call introduced in '{scope}'."
        )
        title = "Mocking symbol under test" if is_sut else "Suspicious mocking change"
        out.append(
            _mk(
                "TT007",
                Severity.MEDIUM,
                Confidence.HEURISTIC,
                path,
                m.lineno,
                title,
                msg,
                (m.text,),
            )
        )
    return out


def _suppress_findings(
    path: str, scope: str, before: list[SuppressInfo], after: list[SuppressInfo]
) -> list[Finding]:
    b_cnt = Counter(s.key for s in before)
    out: list[Finding] = []
    for s in after:
        if not _consume(b_cnt, s.key):
            continue
        sev = Severity.HIGH if s.high_conf else Severity.MEDIUM
        conf = Confidence.CONFIRMED if s.wraps_assertion or s.high_conf else Confidence.HEURISTIC
        detail = (
            f"Exception handler silently suppresses assertion/failure in '{scope}'."
            if s.wraps_assertion
            else f"Exception handler silently suppresses errors in '{scope}'."
        )
        out.append(
            _mk(
                "TT011",
                sev,
                conf,
                path,
                s.lineno,
                "Exception suppresses test failure",
                detail,
                (s.text,),
            )
        )
    return out


def _param_findings(
    path: str,
    scope: str,
    before: list[ParamInfo],
    after: list[ParamInfo],
    before_subtests: int = 0,
    after_subtests: int = 0,
    default_line: int = 1,
) -> list[Finding]:
    out: list[Finding] = []
    after_by_key: dict[str, list[ParamInfo]] = {}
    for p in after:
        after_by_key.setdefault(p.key, []).append(p)
    for old in before:
        matches = after_by_key.get(old.key, [])
        if not matches:
            out.append(
                _mk(
                    "TT012",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    old.lineno,
                    "Parametrize decorator removed",
                    f"Parameterization removed from '{scope}'.",
                    (f"removed: {old.text}",),
                )
            )
            continue
        new = matches.pop(0)
        if (
            old.case_count is not None
            and new.case_count is not None
            and new.case_count < old.case_count
        ):
            sev = Severity.HIGH if new.case_count == 0 else Severity.MEDIUM
            out.append(
                _mk(
                    "TT012",
                    sev,
                    Confidence.CONFIRMED,
                    path,
                    new.lineno,
                    "Parameterized cases removed",
                    f"Parameterized test cases reduced in '{scope}' "
                    f"({old.case_count} -> {new.case_count}).",
                    (f"before: {old.text}", f"after: {new.text}"),
                )
            )
        elif (
            old.unique_count is not None
            and new.unique_count is not None
            and new.unique_count < old.unique_count
        ):
            out.append(
                _mk(
                    "TT012",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    new.lineno,
                    "Duplicate parameterized cases",
                    f"Unique parameterized cases dropped in '{scope}' "
                    f"({old.unique_count} -> {new.unique_count}).",
                    (f"before: {old.text}", f"after: {new.text}"),
                )
            )
    if after_subtests < before_subtests:
        out.append(
            _mk(
                "TT012",
                Severity.MEDIUM,
                Confidence.CONFIRMED,
                path,
                after[0].lineno if after else default_line,
                "subTest checks removed",
                f"subTest count dropped in '{scope}' ({before_subtests} -> {after_subtests}).",
                (f"before: {before_subtests} subTest(s)", f"after: {after_subtests} subTest(s)"),
            )
        )
    return out


def _early_return_findings(
    path: str, scope: str, before: list[EarlyReturnInfo], after: list[EarlyReturnInfo]
) -> list[Finding]:
    b_cnt = Counter(r.key for r in before)
    out: list[Finding] = []
    for r in after:
        if not _consume(b_cnt, r.key):
            continue
        if r.conditional:
            out.append(
                _mk(
                    "TT013",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    r.lineno,
                    "Conditional early return",
                    f"Conditional return in '{scope}' may bypass subsequent assertions.",
                    (r.text,),
                )
            )
        else:
            out.append(
                _mk(
                    "TT013",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    r.lineno,
                    "Early return bypasses assertions",
                    f"Unconditional return in '{scope}' exits before remaining assertions.",
                    (r.text,),
                )
            )
    return out


def _fixture_findings(
    path: str,
    before: FileSnapshot,
    after: FileSnapshot,
    *,
    cross_file_moved_fixtures: Counter[str] | None = None,
) -> list[Finding]:
    out: list[Finding] = []
    new_digests = {
        f.body_digest for name, f in after.fixtures.items() if name not in before.fixtures
    }
    for name, old_fix in before.fixtures.items():
        if name not in after.fixtures:
            if old_fix.body_digest and old_fix.body_digest in new_digests:
                continue
            if (
                cross_file_moved_fixtures
                and old_fix.body_digest
                and cross_file_moved_fixtures[old_fix.body_digest] > 0
            ):
                cross_file_moved_fixtures[old_fix.body_digest] -= 1
                continue
            out.append(
                _mk(
                    "TT014",
                    Severity.MEDIUM,
                    Confidence.HEURISTIC,
                    path,
                    old_fix.lineno,
                    "Fixture removed",
                    f"Fixture or lifecycle method '{name}' was removed.",
                    (f"removed: {name} (was line {old_fix.lineno})",),
                )
            )
            continue
        new_fix = after.fixtures[name]
        if len(new_fix.assertions) < len(old_fix.assertions):
            a_cnt = Counter(a.key for a in new_fix.assertions)
            removed = [a for a in old_fix.assertions if _consume(a_cnt, a.key)]
            out.append(
                _mk(
                    "TT014",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    new_fix.lineno,
                    "Fixture validation removed",
                    f"Assertions removed from fixture '{name}' "
                    f"({len(old_fix.assertions)} -> {len(new_fix.assertions)}).",
                    tuple(f"removed: {a.text}" for a in removed[:5]),
                )
            )
        out.extend(_marker_findings(path, name, old_fix.markers, new_fix.markers))
        out.extend(_suppress_findings(path, name, old_fix.suppressors, new_fix.suppressors))
        out.extend(_early_return_findings(path, name, old_fix.early_returns, new_fix.early_returns))
    return out


def _collect_ignore_findings(path: str, before: FileSnapshot, after: FileSnapshot) -> list[Finding]:
    out: list[Finding] = []
    for key, (lineno, after_vals) in after.collect_ignores.items():
        old_vals = set(before.collect_ignores.get(key, (0, ()))[1])
        added = [v for v in after_vals if v not in old_vals]
        if added:
            out.append(
                _mk(
                    "TT015",
                    Severity.HIGH,
                    Confidence.CONFIRMED,
                    path,
                    lineno,
                    "Tests excluded via collect_ignore",
                    f"'{key}' added exclusion(s) in '{path}'.",
                    tuple(f"added: {v}" for v in added[:5]),
                )
            )
    return out


def _check_new_test(path: str, test: TestInfo) -> list[Finding]:
    findings = _marker_findings(path, test.qualname, [], test.markers)
    for a in test.assertions:
        if a.tautology:
            findings.append(_tautology_finding(path, test.qualname, a))
    findings.extend(_suppress_findings(path, test.qualname, [], test.suppressors))
    findings.extend(_early_return_findings(path, test.qualname, [], test.early_returns))
    return findings


def analyze_test_change(
    change: FileChange,
    *,
    cross_file_moved_digests: Counter[str] | set[str] | None = None,
    cross_file_moved_fixtures: Counter[str] | None = None,
    before_snap: FileSnapshot | None = None,
    after_snap: FileSnapshot | None = None,
) -> list[Finding]:
    """Analyze a single Python test or conftest file change and return findings."""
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
                (f"from: {_short(change.old_path or '')}", f"to: {_short(change.path)}"),
            )
        ]

    if change.status == ChangeStatus.DELETED:
        if not old_is_test:
            # Check deleted conftest.py for fixtures with assertions
            if change.before_content and PurePosixPath(change.path).name == "conftest.py":
                del_snap = (
                    before_snap
                    if before_snap is not None
                    else _parse_snapshot(change.before_content)[0]
                )
                if del_snap is not None and del_snap.fixtures:
                    return _fixture_findings(
                        change.path,
                        del_snap,
                        FileSnapshot(),
                        cross_file_moved_fixtures=cross_file_moved_fixtures,
                    )
            return []
        if change.before_content is None:
            detail = "(unreadable)"
        else:
            old_snap = (
                before_snap
                if before_snap is not None
                else _parse_snapshot(change.before_content)[0]
            )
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
                (f"deleted: {_short(change.path)}",),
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
                (f"typechange: {_short(change.path)}",),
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

    if after_snap is None:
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
        findings.extend(_collect_ignore_findings(change.path, FileSnapshot(), after_snap))
        for test in after_snap.tests.values():
            findings.extend(_check_new_test(change.path, test))
        return findings

    if before_snap is None:
        before_snap, _, _ = _parse_snapshot(change.before_content)
        if before_snap is None:
            return []

    findings = _marker_findings(change.path, change.path, before_snap.markers, after_snap.markers)
    findings.extend(
        _mock_findings(
            change.path,
            change.path,
            before_snap.mocks,
            after_snap.mocks,
            after_snap.imported_symbols,
        )
    )
    findings.extend(
        _param_findings(change.path, change.path, before_snap.params, after_snap.params)
    )
    findings.extend(
        _fixture_findings(
            change.path,
            before_snap,
            after_snap,
            cross_file_moved_fixtures=cross_file_moved_fixtures,
        )
    )
    findings.extend(_collect_ignore_findings(change.path, before_snap, after_snap))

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
                    _mock_findings(
                        change.path,
                        moved.qualname,
                        old_test.mocks,
                        moved.mocks,
                        after_snap.imported_symbols,
                    )
                )
                findings.extend(
                    _param_findings(
                        change.path,
                        moved.qualname,
                        old_test.params,
                        moved.params,
                        old_test.subtest_count,
                        moved.subtest_count,
                        default_line=moved.lineno,
                    )
                )
                continue
            if cross_file_moved_digests and old_test.body_digest:
                if isinstance(cross_file_moved_digests, Counter):
                    if cross_file_moved_digests[old_test.body_digest] > 0:
                        cross_file_moved_digests[old_test.body_digest] -= 1
                        continue
                elif old_test.body_digest in cross_file_moved_digests:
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
        findings.extend(
            _mock_findings(
                change.path,
                qname,
                old_test.mocks,
                new_test.mocks,
                after_snap.imported_symbols,
            )
        )
        findings.extend(
            _suppress_findings(change.path, qname, old_test.suppressors, new_test.suppressors)
        )
        findings.extend(
            _param_findings(
                change.path,
                qname,
                old_test.params,
                new_test.params,
                old_test.subtest_count,
                new_test.subtest_count,
                default_line=new_test.lineno,
            )
        )
        findings.extend(
            _early_return_findings(
                change.path, qname, old_test.early_returns, new_test.early_returns
            )
        )

    for name, info in after_snap.tests.items():
        if name not in before_snap.tests and name not in paired_new:
            findings.extend(_check_new_test(change.path, info))

    return findings
