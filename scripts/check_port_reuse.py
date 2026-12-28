#!/usr/bin/env python3
"""Check source trees for ephemeral port-reuse anti-patterns.

Flags helpers that bind port 0, read the assigned port, close or drop the
socket/listener, and hand back the port for another server to rebind.
"""

from __future__ import annotations

import argparse
import ast
import re
import shlex
import sys
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

REMEDIATION_MESSAGE = "let the server bind port 0 and read its address, or keep the socket open and pass the fd"


class Language(Enum):
    """Supported source languages."""

    JS_TS = "js_ts"
    PYTHON = "python"
    GO = "go"
    RUST = "rust"


EXTENSION_LANGUAGE: dict[str, Language] = {
    ".js": Language.JS_TS,
    ".mjs": Language.JS_TS,
    ".cjs": Language.JS_TS,
    ".ts": Language.JS_TS,
    ".mts": Language.JS_TS,
    ".cts": Language.JS_TS,
    ".tsx": Language.JS_TS,
    ".jsx": Language.JS_TS,
    ".py": Language.PYTHON,
    ".go": Language.GO,
    ".rs": Language.RUST,
}

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".astro",
        ".cloudflare",
        ".next",
        ".nuxt",
        ".output",
        ".wrangler",
        ".turbo",
        ".cache",
        "vendor",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "coverage",
        ".tox",
        ".eggs",
    },
)


@dataclass(frozen=True, slots=True)
class Finding:
    """Single detected ephemeral port-reuse violation."""

    rel_path: str
    line: int
    symbol: str
    language: Language
    detail: str

    @property
    def key(self) -> str:
        """Canonical shrink-only baseline key."""
        return f"{self.rel_path}::{self.symbol}"


@dataclass(frozen=True, slots=True)
class Baseline:
    """Loaded shrink-only baseline allowlist."""

    path: Path
    entries: frozenset[str]


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    """Result of evaluating findings against an optional baseline."""

    findings: tuple[Finding, ...]
    unbaselined: tuple[Finding, ...]
    stale_entries: tuple[str, ...]
    ambiguous_baselined: tuple[Finding, ...] = ()

    @property
    def passed(self) -> bool:
        """Return True when there are no unbaselined, stale, or ambiguous findings."""
        return not self.unbaselined and not self.stale_entries and not self.ambiguous_baselined


class BaselineError(Exception):
    """Raised when a baseline file is missing, unreadable, or malformed."""


@dataclass(frozen=True, slots=True)
class Token:
    """Single lexical token from a source file."""

    kind: str
    value: str
    line: int


def _validate_rel_posix_path(rel_path: str, baseline_path: Path, lineno: int) -> None:
    """Validate the relative POSIX path half of a baseline entry."""
    if not rel_path or any(ch.isspace() for ch in rel_path) or "\\" in rel_path:
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: invalid relative path '{rel_path}'")
    if rel_path.startswith("/") or rel_path.endswith("/"):
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: path must be relative without edge slashes")
    segments = rel_path.split("/")
    if any(seg in {"", ".", ".."} for seg in segments):
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: invalid path segment in '{rel_path}'")


def _validate_baseline_line(line: str, baseline_path: Path, lineno: int) -> str:
    """Validate and return an active baseline entry line."""
    if line != line.strip():
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: entry must not have leading or trailing whitespace")
    parts = line.split("::")
    if len(parts) != 2:
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: expected '<rel-posix-path>::<symbol>'")
    rel_path, symbol = parts
    _validate_rel_posix_path(rel_path, baseline_path, lineno)
    if not symbol or any(ch.isspace() for ch in symbol):
        raise BaselineError(f"Baseline {baseline_path}:{lineno}: invalid symbol '{symbol}'")
    return line


def load_baseline(path: Path) -> Baseline:
    """Load and validate a shrink-only baseline file."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline file does not exist: {path}") from exc
    except IsADirectoryError as exc:
        raise BaselineError(f"Baseline path is a directory, not a file: {path}") from exc
    except PermissionError as exc:
        raise BaselineError(f"Baseline file is not readable (permission denied): {path}") from exc
    except UnicodeDecodeError as exc:
        raise BaselineError(f"Baseline file is not valid UTF-8: {path}") from exc
    except OSError as exc:
        raise BaselineError(f"Could not read baseline file {path}: {exc}") from exc

    entries: set[str] = set()
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entry = _validate_baseline_line(line, path, lineno)
        if entry in entries:
            raise BaselineError(f"Baseline {path}:{lineno}: duplicate entry '{entry}'")
        entries.add(entry)
    return Baseline(path=path, entries=frozenset(entries))


def evaluate_findings(findings: Sequence[Finding], baseline: Baseline | None) -> CheckOutcome:
    """Evaluate findings against an optional shrink-only baseline."""
    key_counts = Counter(finding.key for finding in findings)
    allowed = baseline.entries if baseline is not None else frozenset()
    found_keys = set(key_counts)
    unbaselined = tuple(finding for finding in findings if finding.key not in allowed)
    ambiguous_baselined = tuple(
        finding for finding in findings if finding.key in allowed and key_counts[finding.key] > 1
    )
    stale = tuple(sorted(entry for entry in allowed if entry not in found_keys))
    return CheckOutcome(
        findings=tuple(findings),
        unbaselined=unbaselined,
        stale_entries=stale,
        ambiguous_baselined=ambiguous_baselined,
    )


PYTHON_SERVER_CLASSES: frozenset[str] = frozenset(
    {"TCPServer", "HTTPServer", "UDPServer", "ThreadingTCPServer", "ThreadingHTTPServer"},
)
PYTHON_TAINT_CALLS: frozenset[str] = frozenset({"int", "str", "format", "cast"})
PYTHON_SERVE_METHODS: frozenset[str] = frozenset({"serve_forever", "accept", "handle_request"})
PYTHON_NON_ESCAPE_CALLS: frozenset[str] = frozenset({"closing", "print", "repr", "str", "len"})


@dataclass(frozen=True, slots=True)
class _PyScope:
    """Extracted Python module or function scope."""

    symbol: str
    line: int
    body: Sequence[ast.stmt]
    is_module: bool
    args: ast.arguments | None = None


@dataclass
class _PyScopeState:
    """Accumulated port-reuse signals for one Python scope."""

    local_tuples: dict[str, ast.AST] = field(default_factory=dict)
    local_zero_ints: set[str] = field(default_factory=set)
    bound_vars: set[str] = field(default_factory=set)
    with_managed_vars: set[str] = field(default_factory=set)
    unconditional_closed_vars: set[str] = field(default_factory=set)
    escaped_vars: set[str] = field(default_factory=set)
    addr_vars: set[str] = field(default_factory=set)
    port_vars: set[str] = field(default_factory=set)
    has_bind: bool = False
    bind_line: int | None = None
    has_port_read: bool = False
    has_close: bool = False
    has_yield_handoff: bool = False
    has_stdout_handoff: bool = False
    has_serving_call: bool = False


def _py_receiver_key(node: ast.AST | None) -> str | None:
    """Return canonical receiver identity ('s', 'self.sock') or unwrap '.sockets[i]' to its server."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "sockets":
        return _py_receiver_key(node.value.value)
    return None


def _py_is_zero_int(node: ast.AST, local_zero_ints: set[str]) -> bool:
    """Return True if node is integer literal 0 (not bool) or a variable bound to 0."""
    if isinstance(node, ast.Constant) and type(node.value) is int and node.value == 0:
        return True
    return isinstance(node, ast.Name) and node.id in local_zero_ints


def _py_collect_module_constants(tree: ast.Module) -> tuple[dict[str, ast.AST], set[str]]:
    """Collect module-level tuple and zero-integer constants."""
    tuples: dict[str, ast.AST] = {}
    zero_ints: set[str] = set()
    for stmt in tree.body:
        targets: Sequence[ast.expr]
        value: ast.expr | None
        if isinstance(stmt, ast.Assign):
            targets, value = stmt.targets, stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            targets, value = (stmt.target,), stmt.value
        else:
            continue
        if value is None:
            continue
        if isinstance(value, (ast.Tuple, ast.List)):
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    tuples[tgt.id] = value
        elif _py_is_zero_int(value, zero_ints):
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    zero_ints.add(tgt.id)
    return tuples, zero_ints


def _py_collect_scopes(tree: ast.Module) -> list[_PyScope]:
    """Collect module-level statements and every nested function with dot-qualified names."""
    scopes: list[_PyScope] = []
    module_stmts = [
        stmt for stmt in tree.body if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    if module_stmts:
        scopes.append(_PyScope("<module>", module_stmts[0].lineno, module_stmts, True))

    def visit_block(stmts: Sequence[ast.stmt], prefix: str) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                cls_prefix = f"{prefix}.{stmt.name}" if prefix else stmt.name
                visit_block(stmt.body, cls_prefix)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sym = f"{prefix}.{stmt.name}" if prefix else stmt.name
                scopes.append(_PyScope(sym, stmt.lineno, stmt.body, False, stmt.args))
                visit_block(stmt.body, sym)
            else:
                for child_stmts in _py_child_stmt_lists(stmt):
                    visit_block(child_stmts, prefix)

    visit_block(tree.body, "")
    return scopes


def _py_apply_param_defaults(args: ast.arguments, state: _PyScopeState) -> None:
    """Seed local tuple and zero-integer bindings from function parameter defaults."""
    pos_args = [*args.posonlyargs, *args.args]
    all_param_names = {arg.arg for arg in (*pos_args, *args.kwonlyargs)}
    for name in all_param_names:
        state.local_tuples.pop(name, None)
        state.local_zero_ints.discard(name)

    pos_offset = len(pos_args) - len(args.defaults)
    pairs: list[tuple[str, ast.expr | None]] = [
        (arg.arg, default) for arg, default in zip(pos_args[pos_offset:], args.defaults, strict=True)
    ]
    pairs.extend(zip((arg.arg for arg in args.kwonlyargs), args.kw_defaults, strict=True))
    for name, default in pairs:
        if default is None:
            continue
        if isinstance(default, (ast.Tuple, ast.List)):
            state.local_tuples[name] = default
        elif _py_is_zero_int(default, state.local_zero_ints):
            state.local_zero_ints.add(name)


def _py_child_stmt_lists(stmt: ast.stmt) -> list[Sequence[ast.stmt]]:
    """Return nested statement lists inside compound statements, excluding defs/classes."""
    blocks: list[Sequence[ast.stmt]] = []
    for attr in ("body", "orelse", "finalbody"):
        sub = getattr(stmt, attr, None)
        if isinstance(sub, list) and sub:
            blocks.append(sub)
    if isinstance(stmt, (ast.Try, ast.TryStar)):
        blocks.extend(handler.body for handler in stmt.handlers if handler.body)
    elif isinstance(stmt, ast.Match):
        blocks.extend(case.body for case in stmt.cases if case.body)
    return blocks


def _py_iter_scope_stmts(
    stmts: Sequence[ast.stmt],
    *,
    in_except: bool = False,
    in_conditional: bool = False,
) -> Iterator[tuple[ast.stmt, bool, bool]]:
    """Yield (stmt, in_except, in_conditional) without descending into nested defs or classes."""
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield stmt, in_except, in_conditional
        if isinstance(stmt, (ast.Try, ast.TryStar)):
            yield from _py_iter_scope_stmts(stmt.body, in_except=in_except, in_conditional=in_conditional)
            for handler in stmt.handlers:
                yield from _py_iter_scope_stmts(handler.body, in_except=True, in_conditional=True)
            yield from _py_iter_scope_stmts(stmt.orelse, in_except=in_except, in_conditional=in_conditional)
            yield from _py_iter_scope_stmts(stmt.finalbody, in_except=in_except, in_conditional=in_conditional)
        elif isinstance(stmt, ast.Match):
            for case in stmt.cases:
                yield from _py_iter_scope_stmts(case.body, in_except=in_except, in_conditional=True)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            yield from _py_iter_scope_stmts(stmt.body, in_except=in_except, in_conditional=in_conditional)
        else:
            for attr in ("body", "orelse"):
                sub = getattr(stmt, attr, None)
                if isinstance(sub, list) and sub:
                    yield from _py_iter_scope_stmts(sub, in_except=in_except, in_conditional=True)


def _py_iter_expr_nodes(node: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes within an expression without entering lambdas."""
    yield node
    if isinstance(node, ast.Lambda):
        return
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, ast.Lambda):
            yield from _py_iter_expr_nodes(child)


def _py_is_zero_port_tuple(node: ast.AST, local_tuples: dict[str, ast.AST], local_zero_ints: set[str]) -> bool:
    """Return True if node represents a (host, 0, ...) tuple/list."""
    target = local_tuples.get(node.id, node) if isinstance(node, ast.Name) else node
    if not isinstance(target, (ast.Tuple, ast.List)) or len(target.elts) < 2:
        return False
    return _py_is_zero_int(target.elts[1], local_zero_ints)


def _py_kwarg_value(call: ast.Call, names: frozenset[str]) -> ast.AST | None:
    """Return the first matching keyword argument value from call."""
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _py_server_ctor_is_zero_port(
    call: ast.Call,
    local_tuples: dict[str, ast.AST],
    local_zero_ints: set[str],
) -> bool:
    """Return True when call constructs a stdlib or asyncio socket/server bound to port 0."""
    func = call.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if name == "start_server":
        port_arg = call.args[2] if len(call.args) >= 3 else _py_kwarg_value(call, frozenset({"port"}))
        return port_arg is not None and _py_is_zero_int(port_arg, local_zero_ints)
    if name == "create_server":
        if len(call.args) >= 3 and _py_is_zero_int(call.args[2], local_zero_ints):
            return True
        port_kw = _py_kwarg_value(call, frozenset({"port"}))
        if port_kw is not None and _py_is_zero_int(port_kw, local_zero_ints):
            return True
        addr_arg = call.args[0] if call.args else _py_kwarg_value(call, frozenset({"address"}))
        return addr_arg is not None and _py_is_zero_port_tuple(addr_arg, local_tuples, local_zero_ints)
    if name not in PYTHON_SERVER_CLASSES:
        return False
    addr_arg = call.args[0] if call.args else _py_kwarg_value(call, frozenset({"server_address", "address"}))
    return addr_arg is not None and _py_is_zero_port_tuple(addr_arg, local_tuples, local_zero_ints)


def _py_with_item_managed_keys(item: ast.withitem, state: _PyScopeState) -> tuple[set[str], bool]:
    """Return (managed_receiver_keys, closes_anonymous_ctor) for a with-item."""
    keys: set[str] = set()
    closes_anon = False
    ctx: ast.AST = item.context_expr.value if isinstance(item.context_expr, ast.Await) else item.context_expr
    ctx_key = _py_receiver_key(ctx)
    if ctx_key is not None:
        keys.add(ctx_key)
    opt_key = _py_receiver_key(item.optional_vars)
    if opt_key is not None:
        keys.add(opt_key)
    if isinstance(ctx, ast.Call):
        fn = ctx.func
        fn_name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
        if fn_name == "closing" and ctx.args:
            inner: ast.AST = ctx.args[0].value if isinstance(ctx.args[0], ast.Await) else ctx.args[0]
            inner_key = _py_receiver_key(inner)
            if inner_key is not None:
                keys.add(inner_key)
            elif (
                isinstance(inner, ast.Call)
                and _py_server_ctor_is_zero_port(inner, state.local_tuples, state.local_zero_ints)
                and opt_key is None
            ):
                closes_anon = True
        elif _py_server_ctor_is_zero_port(ctx, state.local_tuples, state.local_zero_ints) and opt_key is None:
            closes_anon = True
    return keys, closes_anon


def _py_record_with_item(item: ast.withitem, state: _PyScopeState) -> None:
    """Record context-managed socket/server variables from a with-item."""
    keys, _ = _py_with_item_managed_keys(item, state)
    state.with_managed_vars.update(keys)
    ctx: ast.AST = item.context_expr.value if isinstance(item.context_expr, ast.Await) else item.context_expr
    if not isinstance(ctx, ast.Call):
        return
    fn = ctx.func
    fn_name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
    inner_ctor: ast.Call | None = None
    if fn_name == "closing" and ctx.args:
        arg0: ast.AST = ctx.args[0].value if isinstance(ctx.args[0], ast.Await) else ctx.args[0]
        if isinstance(arg0, ast.Call) and _py_server_ctor_is_zero_port(arg0, state.local_tuples, state.local_zero_ints):
            inner_ctor = arg0
    elif _py_server_ctor_is_zero_port(ctx, state.local_tuples, state.local_zero_ints):
        inner_ctor = ctx
    if inner_ctor is not None:
        state.has_bind = True
        state.bind_line = state.bind_line or inner_ctor.lineno
        opt_key = _py_receiver_key(item.optional_vars)
        if opt_key is not None:
            state.bound_vars.add(opt_key)


def _py_record_assign_binding(targets: Sequence[ast.expr], value: ast.expr, state: _PyScopeState) -> None:
    """Record tuple, zero-integer, and zero-port server constructor bindings from an assignment."""
    if isinstance(value, (ast.Tuple, ast.List)):
        for tgt in targets:
            if isinstance(tgt, ast.Name):
                state.local_tuples[tgt.id] = value
    elif _py_is_zero_int(value, state.local_zero_ints):
        for tgt in targets:
            if isinstance(tgt, ast.Name):
                state.local_zero_ints.add(tgt.id)
    unwrapped: ast.AST = value.value if isinstance(value, ast.Await) else value
    if isinstance(unwrapped, ast.Call) and _py_server_ctor_is_zero_port(
        unwrapped,
        state.local_tuples,
        state.local_zero_ints,
    ):
        state.has_bind = True
        state.bind_line = state.bind_line or unwrapped.lineno
        for tgt in targets:
            key = _py_receiver_key(tgt)
            if key is not None:
                state.bound_vars.add(key)


def _py_record_expr_binds(stmt: ast.stmt, state: _PyScopeState) -> None:
    """Scan direct expressions of stmt for zero-port .bind() and server constructor calls."""
    for expr in _py_stmt_top_exprs(stmt):
        for node in _py_iter_expr_nodes(expr):
            if not isinstance(node, ast.Call):
                continue
            if _py_server_ctor_is_zero_port(node, state.local_tuples, state.local_zero_ints):
                state.has_bind = True
                state.bind_line = state.bind_line or node.lineno
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "bind"
                and node.args
                and _py_is_zero_port_tuple(node.args[0], state.local_tuples, state.local_zero_ints)
            ):
                state.has_bind = True
                state.bind_line = state.bind_line or node.lineno
                recv_key = _py_receiver_key(node.func.value)
                if recv_key is not None:
                    state.bound_vars.add(recv_key)


def _py_record_stmt_binds_and_tuples(stmt: ast.stmt, state: _PyScopeState) -> None:
    """Collect local tuple bindings, zero-int bindings, with-managed vars, and ephemeral bind calls."""
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            _py_record_with_item(item, state)
    elif isinstance(stmt, ast.Assign):
        _py_record_assign_binding(stmt.targets, stmt.value, state)
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        _py_record_assign_binding((stmt.target,), stmt.value, state)
    _py_record_expr_binds(stmt, state)


def _py_stmt_top_exprs(stmt: ast.stmt) -> list[ast.AST]:
    """Return direct expression fields of a statement without recursing into child statements."""
    exprs: list[ast.AST] = []
    for field_name in ("value", "test", "iter", "exc", "cause", "subject"):
        val = getattr(stmt, field_name, None)
        if isinstance(val, ast.AST):
            exprs.append(val)
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        exprs.extend(item.context_expr for item in stmt.items)
    return exprs


def _py_recv_matches_bound(recv: ast.AST, state: _PyScopeState) -> bool:
    """Return True if recv belongs to a tracked bound receiver or no receiver was named."""
    if not state.bound_vars:
        return True
    recv_key = _py_receiver_key(recv)
    return recv_key is None or recv_key in state.bound_vars


def _py_is_addr_tuple_expr(node: ast.AST, state: _PyScopeState) -> bool:
    """Return True if node directly produces a (host, port) address tuple."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "getsockname":
        return _py_recv_matches_bound(node.func.value, state)
    if isinstance(node, ast.Attribute) and node.attr == "server_address":
        return _py_recv_matches_bound(node.value, state)
    return isinstance(node, ast.Name) and node.id in state.addr_vars


def _py_is_direct_port_expr(node: ast.AST, state: _PyScopeState) -> bool:
    """Return True if node directly reads an ephemeral socket address or port."""
    if _py_is_addr_tuple_expr(node, state):
        return True
    if isinstance(node, ast.Attribute) and node.attr == "server_port":
        return _py_recv_matches_bound(node.value, state)
    return False


def _py_expr_is_tainted(node: ast.AST, state: _PyScopeState) -> bool:
    """Return True if an expression derives from a read ephemeral port or address."""
    tainted = _py_is_direct_port_expr(node, state)
    if tainted:
        return True
    if isinstance(node, ast.Name):
        tainted = node.id in state.port_vars or node.id in state.addr_vars
    elif isinstance(node, (ast.Subscript, ast.Await, ast.FormattedValue, ast.NamedExpr)):
        tainted = _py_expr_is_tainted(node.value, state)
    elif isinstance(node, ast.JoinedStr):
        tainted = any(_py_expr_is_tainted(val, state) for val in node.values)
    elif isinstance(node, ast.BinOp):
        tainted = _py_expr_is_tainted(node.left, state) or _py_expr_is_tainted(node.right, state)
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        tainted = any(_py_expr_is_tainted(elt, state) for elt in node.elts)
    elif isinstance(node, ast.Dict):
        tainted = any(val is not None and _py_expr_is_tainted(val, state) for val in node.values)
    elif isinstance(node, ast.IfExp):
        tainted = _py_expr_is_tainted(node.body, state) or _py_expr_is_tainted(node.orelse, state)
    elif isinstance(node, ast.Call):
        tainted = _py_call_is_tainted(node, state)
    return tainted


def _py_call_is_tainted(call: ast.Call, state: _PyScopeState) -> bool:
    """Return True if a Python call propagates port taint."""
    if isinstance(call.func, ast.Attribute) and call.func.attr == "format":
        return any(_py_expr_is_tainted(arg, state) for arg in call.args) or any(
            _py_expr_is_tainted(kw.value, state) for kw in call.keywords
        )
    fn_name = call.func.id if isinstance(call.func, ast.Name) else None
    if fn_name in PYTHON_TAINT_CALLS:
        return any(_py_expr_is_tainted(arg, state) for arg in call.args)
    return False


def _py_extract_target_names(target: ast.AST) -> list[str]:
    """Collect assigned variable names from an assignment target."""
    if isinstance(target, ast.Name):
        return [target.id] if target.id != "_" else []
    if isinstance(target, ast.Starred):
        return _py_extract_target_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_py_extract_target_names(elt))
        return names
    return []


def _py_record_assign_taint(target: ast.AST, value: ast.AST, state: _PyScopeState) -> None:
    """Propagate port/address taint into assignment targets."""
    if _py_is_addr_tuple_expr(value, state):
        if isinstance(target, ast.Name) and target.id != "_":
            state.addr_vars.add(target.id)
            state.port_vars.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) >= 2:
            for name in _py_extract_target_names(target.elts[1]):
                state.port_vars.add(name)
        return
    if _py_expr_is_tainted(value, state):
        for name in _py_extract_target_names(target):
            state.port_vars.add(name)


def _py_is_stdout_handoff(call: ast.Call, state: _PyScopeState) -> bool:
    """Return True if a call prints or writes a port-tainted expression to stdout."""
    is_print = isinstance(call.func, ast.Name) and call.func.id == "print"
    is_stdout_write = (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "write"
        and (
            (isinstance(call.func.value, ast.Name) and call.func.value.id == "stdout")
            or (isinstance(call.func.value, ast.Attribute) and call.func.value.attr == "stdout")
        )
    )
    if not (is_print or is_stdout_write):
        return False
    return any(_py_expr_is_tainted(arg, state) for arg in call.args)


def _py_expr_value_keys(expr: ast.AST) -> set[str]:
    """Return receiver keys referenced as values (not attribute bases) within expr."""
    attr_receivers = {node.value for node in _py_iter_expr_nodes(expr) if isinstance(node, ast.Attribute)}
    keys: set[str] = set()
    for node in _py_iter_expr_nodes(expr):
        if node in attr_receivers:
            continue
        if isinstance(node, ast.Name):
            keys.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            keys.add(f"{node.value.id}.{node.attr}")
    return keys


def _py_return_exposes_unclosed_bound(expr: ast.AST, state: _PyScopeState, closed_vars: set[str]) -> bool:
    """Return True when expr exposes an open bound socket/server value itself."""
    if not state.bound_vars:
        return False
    open_bound = state.bound_vars - closed_vars
    return bool(open_bound & _py_expr_value_keys(expr))


def _py_target_is_escaping_store(target: ast.AST) -> bool:
    """Return True if an assignment target stores onto an attribute or subscript."""
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        return True
    if isinstance(target, ast.Starred):
        return _py_target_is_escaping_store(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return any(_py_target_is_escaping_store(elt) for elt in target.elts)
    return False


def _py_record_escapes(stmt: ast.stmt, state: _PyScopeState) -> None:
    """Record bound plain-local variables that escape the current function scope."""
    plain_bound = {var for var in state.bound_vars if "." not in var}
    if not plain_bound:
        return
    if isinstance(stmt, (ast.Global, ast.Nonlocal)):
        state.escaped_vars.update(plain_bound & set(stmt.names))
        return
    if isinstance(stmt, ast.Assign):
        if any(_py_target_is_escaping_store(tgt) for tgt in stmt.targets):
            state.escaped_vars.update(plain_bound & _py_expr_value_keys(stmt.value))
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and _py_target_is_escaping_store(stmt.target):
        state.escaped_vars.update(plain_bound & _py_expr_value_keys(stmt.value))
    for expr in _py_stmt_top_exprs(stmt):
        for node in _py_iter_expr_nodes(expr):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            if fn_name in PYTHON_NON_ESCAPE_CALLS:
                continue
            for arg in (*node.args, *(kw.value for kw in node.keywords)):
                state.escaped_vars.update(plain_bound & _py_expr_value_keys(arg))


def _py_block_is_error_only(body: Sequence[ast.stmt], state: _PyScopeState) -> bool:
    """Return True if an if/else branch exits via raise or return None without returning a port."""
    if not body:
        return False
    last = body[-1]
    terminates_error = isinstance(last, ast.Raise) or (
        isinstance(last, ast.Return)
        and (last.value is None or (isinstance(last.value, ast.Constant) and last.value.value is None))
    )
    if not terminates_error:
        return False
    for stmt, _, _ in _py_iter_scope_stmts(body):
        if isinstance(stmt, ast.Return) and stmt.value is not None and _py_expr_is_tainted(stmt.value, state):
            return False
        for expr in _py_stmt_top_exprs(stmt):
            for node in _py_iter_expr_nodes(expr):
                if isinstance(node, ast.Yield) and node.value is not None and _py_expr_is_tainted(node.value, state):
                    return False
    return True


def _py_process_taint_stmt(stmt: ast.stmt, state: _PyScopeState) -> None:
    """Propagate port reads, taint, serving calls, and stdout handoff for one statement."""
    if isinstance(stmt, ast.Assign):
        for target in stmt.targets:
            _py_record_assign_taint(target, stmt.value, state)
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        _py_record_assign_taint(stmt.target, stmt.value, state)

    for expr in _py_stmt_top_exprs(stmt):
        for node in _py_iter_expr_nodes(expr):
            if isinstance(node, ast.NamedExpr):
                _py_record_assign_taint(node.target, node.value, state)
            if _py_is_direct_port_expr(node, state):
                state.has_port_read = True
            if isinstance(node, ast.Call):
                if _py_is_stdout_handoff(node, state):
                    state.has_stdout_handoff = True
                if isinstance(node.func, ast.Attribute) and node.func.attr in PYTHON_SERVE_METHODS:
                    state.has_serving_call = True


def _py_record_close_call(
    call: ast.Call,
    *,
    in_conditional: bool,
    state: _PyScopeState,
    closed_so_far: set[str],
    anon_closed_so_far: list[bool],
) -> None:
    """Record a non-error .close() / .server_close() call against tracked bound receivers."""
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in {"close", "server_close"}:
        return
    recv_key = _py_receiver_key(call.func.value)
    if state.bound_vars:
        if recv_key is None or recv_key not in state.bound_vars:
            return
        state.has_close = True
        closed_so_far.add(recv_key)
        if not in_conditional:
            state.unconditional_closed_vars.add(recv_key)
    else:
        state.has_close = True
        anon_closed_so_far[0] = True


def _py_check_stmt_yields(
    stmt: ast.stmt,
    state: _PyScopeState,
    closed_so_far: set[str],
    anon_closed_so_far: list[bool],
) -> None:
    """Flag a yield of a tainted port when its bound socket was already closed before yielding."""
    has_prior_close = bool(closed_so_far & state.bound_vars) if state.bound_vars else anon_closed_so_far[0]
    if not has_prior_close:
        return
    for expr in _py_stmt_top_exprs(stmt):
        for node in _py_iter_expr_nodes(expr):
            if (
                isinstance(node, ast.Yield)
                and node.value is not None
                and _py_expr_is_tainted(node.value, state)
                and not _py_return_exposes_unclosed_bound(node.value, state, closed_so_far)
            ):
                state.has_yield_handoff = True


def _py_walk_closes_and_yields(
    stmts: Sequence[ast.stmt],
    state: _PyScopeState,
    *,
    in_except: bool,
    in_conditional: bool,
    in_error_if: bool,
    closed_so_far: set[str],
    anon_closed_so_far: list[bool],
    is_module: bool,
) -> None:
    """Walk statements in execution order to track closes, escapes, and pre-closed yields."""
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not is_module:
            _py_record_escapes(stmt, state)
        if not in_except and not in_error_if:
            for expr in _py_stmt_top_exprs(stmt):
                for node in _py_iter_expr_nodes(expr):
                    if isinstance(node, ast.Call):
                        _py_record_close_call(
                            node,
                            in_conditional=in_conditional,
                            state=state,
                            closed_so_far=closed_so_far,
                            anon_closed_so_far=anon_closed_so_far,
                        )
        if not is_module:
            _py_check_stmt_yields(stmt, state, closed_so_far, anon_closed_so_far)
        _py_walk_stmt_children(
            stmt,
            state,
            in_except=in_except,
            in_conditional=in_conditional,
            in_error_if=in_error_if,
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )


def _py_walk_stmt_children(
    stmt: ast.stmt,
    state: _PyScopeState,
    *,
    in_except: bool,
    in_conditional: bool,
    in_error_if: bool,
    closed_so_far: set[str],
    anon_closed_so_far: list[bool],
    is_module: bool,
) -> None:
    """Descend into compound Python statement blocks while tracking active context managers."""
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        _py_walk_closes_and_yields(
            stmt.body,
            state,
            in_except=in_except,
            in_conditional=in_conditional,
            in_error_if=in_error_if,
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        if not in_except and not in_error_if:
            for item in stmt.items:
                keys, closes_anon = _py_with_item_managed_keys(item, state)
                closed_so_far.update(keys & state.bound_vars)
                if closes_anon and not state.bound_vars:
                    anon_closed_so_far[0] = True
        return
    if isinstance(stmt, ast.If):
        _py_walk_closes_and_yields(
            stmt.body,
            state,
            in_except=in_except,
            in_conditional=True,
            in_error_if=in_error_if or _py_block_is_error_only(stmt.body, state),
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        _py_walk_closes_and_yields(
            stmt.orelse,
            state,
            in_except=in_except,
            in_conditional=True,
            in_error_if=in_error_if or _py_block_is_error_only(stmt.orelse, state),
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        return
    if isinstance(stmt, (ast.Try, ast.TryStar)):
        _py_walk_closes_and_yields(
            stmt.body,
            state,
            in_except=in_except,
            in_conditional=in_conditional,
            in_error_if=in_error_if,
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        _py_walk_closes_and_yields(
            stmt.orelse,
            state,
            in_except=in_except,
            in_conditional=in_conditional,
            in_error_if=in_error_if,
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        for handler in stmt.handlers:
            _py_walk_closes_and_yields(
                handler.body,
                state,
                in_except=True,
                in_conditional=True,
                in_error_if=in_error_if,
                closed_so_far=closed_so_far,
                anon_closed_so_far=anon_closed_so_far,
                is_module=is_module,
            )
        _py_walk_closes_and_yields(
            stmt.finalbody,
            state,
            in_except=in_except,
            in_conditional=in_conditional,
            in_error_if=in_error_if,
            closed_so_far=closed_so_far,
            anon_closed_so_far=anon_closed_so_far,
            is_module=is_module,
        )
        return
    if isinstance(stmt, ast.Match):
        for case in stmt.cases:
            _py_walk_closes_and_yields(
                case.body,
                state,
                in_except=in_except,
                in_conditional=True,
                in_error_if=in_error_if,
                closed_so_far=closed_so_far,
                anon_closed_so_far=anon_closed_so_far,
                is_module=is_module,
            )
        return
    for attr in ("body", "orelse"):
        sub = getattr(stmt, attr, None)
        if isinstance(sub, list) and sub:
            _py_walk_closes_and_yields(
                sub,
                state,
                in_except=in_except,
                in_conditional=True,
                in_error_if=in_error_if,
                closed_so_far=closed_so_far,
                anon_closed_so_far=anon_closed_so_far,
                is_module=is_module,
            )


def _py_build_scope_finding(
    rel_path: str,
    scope: _PyScope,
    stmts: Sequence[tuple[ast.stmt, bool, bool]],
    state: _PyScopeState,
) -> Finding | None:
    """Return a Finding when the analysed Python scope hands off a port from a closed socket."""
    if scope.is_module:
        if state.has_close and state.has_stdout_handoff and not state.has_serving_call:
            return Finding(
                rel_path=rel_path,
                line=state.bind_line or scope.line,
                symbol=scope.symbol,
                language=Language.PYTHON,
                detail="binds port 0, closes socket, and prints port to stdout",
            )
        return None
    if state.has_yield_handoff:
        return Finding(
            rel_path=rel_path,
            line=scope.line,
            symbol=scope.symbol,
            language=Language.PYTHON,
            detail="binds port 0, closes socket, and yields the port",
        )
    implicit_closed = {var for var in state.bound_vars if "." not in var and var not in state.escaped_vars}
    if not (state.has_close or implicit_closed):
        return None
    has_return_handoff = any(
        isinstance(stmt, ast.Return)
        and stmt.value is not None
        and _py_expr_is_tainted(stmt.value, state)
        and not _py_return_exposes_unclosed_bound(stmt.value, state, state.unconditional_closed_vars)
        for stmt, _, _ in stmts
    )
    if not has_return_handoff:
        return None
    return Finding(
        rel_path=rel_path,
        line=scope.line,
        symbol=scope.symbol,
        language=Language.PYTHON,
        detail="binds port 0, closes socket, and returns the port",
    )


def _analyze_py_scope(
    rel_path: str,
    scope: _PyScope,
    module_tuples: dict[str, ast.AST],
    module_zero_ints: set[str],
) -> Finding | None:
    """Analyse a single Python function or module scope for port-reuse violations."""
    stmts = list(_py_iter_scope_stmts(scope.body))
    state = _PyScopeState(local_tuples=dict(module_tuples), local_zero_ints=set(module_zero_ints))
    if scope.args is not None:
        _py_apply_param_defaults(scope.args, state)
    for stmt, _, _ in stmts:
        _py_record_stmt_binds_and_tuples(stmt, state)
    if not state.has_bind:
        return None

    for var in state.bound_vars & state.with_managed_vars:
        state.unconditional_closed_vars.add(var)
        state.has_close = True

    for _ in range(2):
        for stmt, _, _ in stmts:
            _py_process_taint_stmt(stmt, state)

    if not state.has_port_read:
        return None

    _py_walk_closes_and_yields(
        scope.body,
        state,
        in_except=False,
        in_conditional=False,
        in_error_if=False,
        closed_so_far=set(),
        anon_closed_so_far=[False],
        is_module=scope.is_module,
    )
    return _py_build_scope_finding(rel_path, scope, stmts, state)


def analyze_python(rel_path: str, source: str | bytes) -> list[Finding]:
    """Analyse a Python source file using the stdlib AST."""
    parsed_source: str | bytes = source.removeprefix("\ufeff") if isinstance(source, str) else source
    try:
        tree = ast.parse(parsed_source, filename=rel_path)
    except SyntaxError:
        return []
    module_tuples, module_zero_ints = _py_collect_module_constants(tree)
    findings: list[Finding] = []
    for scope in _py_collect_scopes(tree):
        finding = _analyze_py_scope(rel_path, scope, module_tuples, module_zero_ints)
        if finding is not None:
            findings.append(finding)
    return findings


JS_REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "instanceof", "typeof", "void", "delete", "new", "await", "yield", "of", "else"},
)
JS_MULTI_PUNCT: tuple[str, ...] = (
    "===",
    "!==",
    "...",
    "=>",
    "?.",
    "??",
    "&&",
    "||",
    "==",
    "!=",
    "<=",
    ">=",
    "++",
    "--",
    "+=",
    "-=",
    "*=",
    "/=",
)
GO_MULTI_PUNCT: tuple[str, ...] = ("...", ":=", "<-", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=")
RUST_MULTI_PUNCT: tuple[str, ...] = ("..=", "::", "->", "=>", "..", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=")


def _scan_quoted(source: str, pos: int, line: int, quote: str) -> tuple[str, int, int]:
    """Scan a single- or double-quoted string with backslash escapes."""
    n = len(source)
    start = pos
    pos += 1
    while pos < n:
        ch = source[pos]
        if ch == "\\":
            if pos + 1 < n and source[pos + 1] == "\n":
                line += 1
            pos += 2
            continue
        if ch == "\n":
            line += 1
        pos += 1
        if ch == quote:
            break
    return source[start:pos], pos, line


def _scan_line_comment(source: str, pos: int) -> int:
    """Advance past a single-line comment up to (not including) the newline."""
    nl = source.find("\n", pos)
    return len(source) if nl == -1 else nl


def _scan_block_comment(source: str, pos: int, line: int, *, nested: bool) -> tuple[int, int]:
    """Advance past a /* ... */ block comment (supporting nesting for Rust)."""
    n = len(source)
    pos += 2
    depth = 1
    while pos < n and depth > 0:
        if nested and source[pos : pos + 2] == "/*":
            depth += 1
            pos += 2
        elif source[pos : pos + 2] == "*/":
            depth -= 1
            pos += 2
        else:
            if source[pos] == "\n":
                line += 1
            pos += 1
    return pos, line


def _scan_number(source: str, pos: int) -> int:
    """Advance past a numeric literal."""
    n = len(source)
    while pos < n and (source[pos].isalnum() or source[pos] in {"_", "."}):
        pos += 1
    return pos


def _scan_ident(source: str, pos: int, *, allow_dollar: bool) -> int:
    """Advance past an identifier token."""
    n = len(source)
    while pos < n and (source[pos].isalnum() or source[pos] == "_" or (allow_dollar and source[pos] == "$")):
        pos += 1
    return pos


def _match_multi_punct(source: str, pos: int, table: tuple[str, ...]) -> str:
    """Match the longest multi-character punctuation operator at pos."""
    for op in table:
        if source.startswith(op, pos):
            return op
    return source[pos]


def _build_bracket_map(tokens: Sequence[Token]) -> dict[int, int]:
    """Map opening bracket indices (, {, [, ${ to their matching closing indices."""
    pairs = {"(": ")", "{": "}", "[": "]", "${": "}"}
    stack: list[tuple[str, int]] = []
    result: dict[int, int] = {}
    for idx, tok in enumerate(tokens):
        if tok.kind != "punct":
            continue
        if tok.value in pairs:
            stack.append((pairs[tok.value], idx))
        elif tok.value in {")", "}", "]"} and stack and stack[-1][0] == tok.value:
            _, open_idx = stack.pop()
            result[open_idx] = idx
    return result


def _js_can_start_regex(prev: Token | None) -> bool:
    """Return True if a '/' after prev starts a JS regex literal rather than division."""
    if prev is None:
        return True
    if prev.kind == "ident":
        return prev.value in JS_REGEX_PREFIX_KEYWORDS
    if prev.kind == "punct":
        return prev.value not in {")", "]", "++", "--", "<"}
    return False


def _scan_js_regex(source: str, pos: int, line: int) -> tuple[Token | None, int, int]:
    """Attempt to scan a JS regex literal starting at '/'; return None if not a regex."""
    n = len(source)
    cur = pos + 1
    in_class = False
    while cur < n:
        ch = source[cur]
        if ch == "\n":
            return None, pos, line
        if ch == "\\":
            cur += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            cur += 1
            while cur < n and source[cur].isalpha():
                cur += 1
            return Token("regex", source[pos:cur], line), cur, line
        cur += 1
    return None, pos, line


def _scan_js_template(source: str, pos: int, line: int, *, is_start: bool) -> tuple[Token, int, int, bool]:
    """Scan a JS template literal chunk until closing '`' or '${'.

    Returns (token, new_pos, new_line, entered_expr).
    """
    n = len(source)
    start = pos
    start_line = line
    if is_start:
        pos += 1
    while pos < n:
        ch = source[pos]
        if ch == "\\":
            if pos + 1 < n and source[pos + 1] == "\n":
                line += 1
            pos += 2
            continue
        if ch == "\n":
            line += 1
        if ch == "`":
            pos += 1
            kind = "template" if is_start else "template_part"
            return Token(kind, source[start:pos], start_line), pos, line, False
        if ch == "$" and pos + 1 < n and source[pos + 1] == "{":
            return Token("template_part", source[start:pos], start_line), pos + 2, line, True
        pos += 1
    kind = "template" if is_start else "template_part"
    return Token(kind, source[start:pos], start_line), pos, line, False


@dataclass
class _JsLexState:
    """Mutable state for single-pass JS/TS tokenisation."""

    tokens: list[Token] = field(default_factory=list)
    pos: int = 0
    line: int = 1
    brace_depth: int = 0
    template_depths: list[int] = field(default_factory=list)


def _js_lex_template_chunk(source: str, st: _JsLexState, *, is_start: bool) -> None:
    """Consume a template literal chunk and track nested ${...} brace depth."""
    tok, st.pos, st.line, entered = _scan_js_template(source, st.pos, st.line, is_start=is_start)
    st.tokens.append(tok)
    if entered:
        st.template_depths.append(st.brace_depth)
        st.tokens.append(Token("punct", "${", st.line))


def _js_lex_non_trivia(source: str, st: _JsLexState) -> None:
    """Lex one non-whitespace, non-comment JS/TS token."""
    ch = source[st.pos]
    if ch in {"'", '"'}:
        start_line = st.line
        raw, st.pos, st.line = _scan_quoted(source, st.pos, st.line, ch)
        st.tokens.append(Token("string", raw, start_line))
        return
    if ch == "`":
        _js_lex_template_chunk(source, st, is_start=True)
        return
    if ch == "}" and st.template_depths and st.brace_depth == st.template_depths[-1]:
        st.template_depths.pop()
        st.tokens.append(Token("punct", "}", st.line))
        st.pos += 1
        _js_lex_template_chunk(source, st, is_start=False)
        return
    if ch == "/" and _js_can_start_regex(st.tokens[-1] if st.tokens else None):
        regex_tok, new_pos, new_line = _scan_js_regex(source, st.pos, st.line)
        if regex_tok is not None:
            st.tokens.append(regex_tok)
            st.pos, st.line = new_pos, new_line
            return
    if ch.isdigit():
        end = _scan_number(source, st.pos)
        st.tokens.append(Token("number", source[st.pos : end], st.line))
        st.pos = end
        return
    if ch.isalpha() or ch in {"_", "$"}:
        end = _scan_ident(source, st.pos, allow_dollar=True)
        st.tokens.append(Token("ident", source[st.pos : end], st.line))
        st.pos = end
        return
    op = _match_multi_punct(source, st.pos, JS_MULTI_PUNCT)
    if op == "{":
        st.brace_depth += 1
    elif op == "}":
        st.brace_depth = max(0, st.brace_depth - 1)
    st.tokens.append(Token("punct", op, st.line))
    st.pos += len(op)


def tokenize_js_ts(source: str) -> list[Token]:
    """Lex JS/TS source code into tokens, stripping comments and preserving template expressions."""
    st = _JsLexState()
    n = len(source)
    if source.startswith("#!"):
        st.pos = _scan_line_comment(source, 0)
    while st.pos < n:
        ch = source[st.pos]
        if ch.isspace():
            if ch == "\n":
                st.line += 1
            st.pos += 1
        elif source.startswith("//", st.pos):
            st.pos = _scan_line_comment(source, st.pos)
        elif source.startswith("/*", st.pos):
            st.pos, st.line = _scan_block_comment(source, st.pos, st.line, nested=False)
        else:
            _js_lex_non_trivia(source, st)
    return st.tokens


def tokenize_go(source: str) -> list[Token]:
    """Lex Go source code into tokens, stripping comments and preserving raw/quoted strings."""
    tokens: list[Token] = []
    n = len(source)
    pos = 0
    line = 1
    while pos < n:
        ch = source[pos]
        if ch.isspace():
            if ch == "\n":
                line += 1
            pos += 1
            continue
        if source.startswith("//", pos):
            pos = _scan_line_comment(source, pos)
            continue
        if source.startswith("/*", pos):
            pos, line = _scan_block_comment(source, pos, line, nested=False)
            continue
        if ch == "`":
            start = pos
            start_line = line
            pos += 1
            while pos < n and source[pos] != "`":
                if source[pos] == "\n":
                    line += 1
                pos += 1
            pos = min(n, pos + 1)
            tokens.append(Token("string", source[start:pos], start_line))
            continue
        if ch in {'"', "'"}:
            start_line = line
            raw, pos, line = _scan_quoted(source, pos, line, ch)
            tokens.append(Token("string", raw, start_line))
            continue
        if ch.isdigit():
            end = _scan_number(source, pos)
            tokens.append(Token("number", source[pos:end], line))
            pos = end
            continue
        if ch.isalpha() or ch == "_":
            end = _scan_ident(source, pos, allow_dollar=False)
            tokens.append(Token("ident", source[pos:end], line))
            pos = end
            continue
        op = _match_multi_punct(source, pos, GO_MULTI_PUNCT)
        tokens.append(Token("punct", op, line))
        pos += len(op)
    return tokens


def _scan_rust_raw_string(source: str, pos: int, line: int) -> tuple[Token | None, int, int]:
    """Scan a Rust raw string (r\"...\", r#\"...\"#, br#\"...\"#, cr#\"...\"#)."""
    n = len(source)
    start = pos
    start_line = line
    if source.startswith(("br", "cr"), pos):
        cur = pos + 2
    elif source[pos] == "r":
        cur = pos + 1
    else:
        return None, pos, line
    hashes = 0
    while cur < n and source[cur] == "#":
        hashes += 1
        cur += 1
    if cur >= n or source[cur] != '"':
        return None, pos, line
    cur += 1
    closing = '"' + ("#" * hashes)
    while cur < n:
        if source.startswith(closing, cur):
            cur += len(closing)
            return Token("string", source[start:cur], start_line), cur, line
        if source[cur] == "\n":
            line += 1
        cur += 1
    return Token("string", source[start:cur], start_line), cur, line


def _scan_rust_apostrophe(source: str, pos: int, line: int) -> tuple[Token, int, int]:
    """Disambiguate a Rust char literal ('a', '\\n') from a lifetime ('a, 'static)."""
    n = len(source)
    if pos + 1 < n and source[pos + 1] == "\\":
        raw, new_pos, new_line = _scan_quoted(source, pos, line, "'")
        return Token("string", raw, line), new_pos, new_line
    if pos + 2 < n and source[pos + 2] == "'" and source[pos + 1] != "\n":
        return Token("string", source[pos : pos + 3], line), pos + 3, line
    end = _scan_ident(source, pos + 1, allow_dollar=False)
    return Token("lifetime", source[pos:end], line), end, line


def _scan_rust_prefixed_literal(source: str, pos: int, line: int) -> tuple[Token | None, int, int]:
    """Scan a Rust raw, byte, or C string/char literal starting with r/b/c."""
    ch = source[pos]
    raw_tok, new_pos, new_line = _scan_rust_raw_string(source, pos, line)
    if raw_tok is not None:
        return raw_tok, new_pos, new_line
    n = len(source)
    if ch in {"b", "c"} and pos + 1 < n and source[pos + 1] == '"':
        raw, next_pos, next_line = _scan_quoted(source, pos + 1, line, '"')
        return Token("string", ch + raw, line), next_pos, next_line
    if ch == "b" and pos + 1 < n and source[pos + 1] == "'":
        raw, next_pos, next_line = _scan_quoted(source, pos + 1, line, "'")
        return Token("string", "b" + raw, line), next_pos, next_line
    return None, pos, line


def _rust_lex_non_trivia(source: str, pos: int, line: int) -> tuple[Token, int, int]:
    """Lex one non-whitespace, non-comment Rust token."""
    ch = source[pos]
    if ch in {"r", "b", "c"}:
        lit_tok, new_pos, new_line = _scan_rust_prefixed_literal(source, pos, line)
        if lit_tok is not None:
            return lit_tok, new_pos, new_line
    if ch == '"':
        raw, next_pos, next_line = _scan_quoted(source, pos, line, '"')
        return Token("string", raw, line), next_pos, next_line
    if ch == "'":
        return _scan_rust_apostrophe(source, pos, line)
    if ch.isdigit():
        end = _scan_number(source, pos)
        return Token("number", source[pos:end], line), end, line
    if ch.isalpha() or ch == "_":
        end = _scan_ident(source, pos, allow_dollar=False)
        return Token("ident", source[pos:end], line), end, line
    op = _match_multi_punct(source, pos, RUST_MULTI_PUNCT)
    return Token("punct", op, line), pos + len(op), line


def tokenize_rust(source: str) -> list[Token]:
    """Lex Rust source code into tokens, handling nested block comments, raw strings, and lifetimes."""
    tokens: list[Token] = []
    n = len(source)
    pos = 0
    line = 1
    while pos < n:
        ch = source[pos]
        if ch.isspace():
            if ch == "\n":
                line += 1
            pos += 1
        elif source.startswith("//", pos):
            pos = _scan_line_comment(source, pos)
        elif source.startswith("/*", pos):
            pos, line = _scan_block_comment(source, pos, line, nested=True)
        else:
            tok, pos, line = _rust_lex_non_trivia(source, pos, line)
            tokens.append(tok)
    return tokens


JS_ARGV_EXEC_NAMES: frozenset[str] = frozenset({"execFileSync", "spawnSync", "execFile", "spawn"})
JS_SHELL_EXEC_NAMES: frozenset[str] = frozenset({"execSync", "exec"})
JS_EXEC_NAMES: frozenset[str] = JS_ARGV_EXEC_NAMES | JS_SHELL_EXEC_NAMES
JS_EVAL_FLAGS: frozenset[str] = frozenset({"-e", "--eval", "-p", "--print"})
JS_EVAL_PREFIXES: tuple[str, ...] = ("--eval=", "--print=")
JS_NON_TCP_LISTEN_KEYS: frozenset[str] = frozenset({"path", "fd", "handle"})
JS_SIMPLE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "/": "/",
    "`": "`",
    "$": "$",
}
JS_SHUTDOWN_NAMES: frozenset[str] = frozenset(
    {"close", "stop", "shutdown", "dispose", "cleanup", "teardown", "destroy", "end"},
)
JS_LIFECYCLE_HOOKS: frozenset[str] = frozenset(
    {"afterAll", "afterEach", "after", "onTestFinished", "onCleanup", "addEventListener"},
)
JS_EXIT_EVENTS: frozenset[str] = frozenset(
    {"exit", "SIGINT", "SIGTERM", "SIGHUP", "beforeExit", "error", "close", "disconnect", "uncaughtException"},
)
JS_CONTROL_KEYWORDS: frozenset[str] = frozenset({"if", "for", "while", "switch", "catch", "with", "return"})
JS_CLASS_MODIFIERS: frozenset[str] = frozenset(
    {"public", "private", "protected", "static", "readonly", "override", "async", "get", "set", "abstract", "declare"},
)
JS_SUITE_CALLS: frozenset[str] = frozenset({"describe", "suite", "test", "it", "beforeAll", "beforeEach"})
JS_PURE_PORT_CALLS: frozenset[str] = frozenset(
    {"address", "Number", "String", "parseInt", "parseFloat", "toString", "trim", "URL"},
)
JS_EXPR_PREV_TOKENS: frozenset[str] = frozenset(
    {"(", ",", ":", "=", "return", "=>", "?", "&&", "||", "??", "!", "[", "default"},
)
JS_RECV_STOP: frozenset[str] = frozenset(
    {
        ",",
        ";",
        "=",
        "+",
        "-",
        "*",
        "/",
        "%",
        "?",
        ":",
        "&&",
        "||",
        "??",
        "==",
        "!=",
        "===",
        "!==",
        "<",
        ">",
        "<=",
        ">=",
        "!",
        "=>",
        "(",
        "[",
        "{",
        "${",
        "return",
        "await",
        "typeof",
        "new",
        "void",
    },
)


@dataclass(frozen=True, slots=True)
class _JsScope:
    """Named JS/TS function or top-level statement span."""

    symbol: str
    line: int
    start: int
    end: int
    is_module: bool = False
    is_expression_body: bool = False
    excluded_spans: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True, slots=True)
class _JsStringBindings:
    """Collected string and string-array constant bindings for JS/TS script evaluation."""

    strings: dict[str, str] = field(default_factory=dict)
    arrays: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _js_skip_generics(tokens: Sequence[Token], idx: int, limit: int) -> int:
    """Skip a TypeScript generic parameter list <...> if present at idx."""
    if idx >= limit or tokens[idx].value != "<":
        return idx
    depth = 0
    cur = idx
    while cur < limit:
        val = tokens[cur].value
        if val == "<":
            depth += 1
        elif val == ">":
            depth -= 1
            if depth == 0:
                return cur + 1
        elif val in {";", "{", "}"}:
            return idx
        cur += 1
    return idx


def _js_skip_return_type(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
    *,
    stop_tokens: frozenset[str] = frozenset({"{", "=>", ";", "="}),
) -> int:
    """Skip an optional TypeScript ': Type' annotation until one of stop_tokens."""
    if idx >= limit or tokens[idx].value != ":":
        return idx
    cur = idx + 1
    angle_depth = 0
    while cur < limit:
        val = tokens[cur].value
        if val in {"(", "{", "[", "${"} and cur in brackets:
            if val == "{" and angle_depth == 0 and "{" in stop_tokens:
                nxt = brackets[cur] + 1
                if nxt < limit and tokens[nxt].value in {"{", "=>", "|", "&", "["}:
                    cur = nxt
                    continue
                return cur
            cur = brackets[cur] + 1
            continue
        if val == "<":
            angle_depth += 1
        elif val == ">":
            angle_depth = max(0, angle_depth - 1)
        elif angle_depth == 0 and val in stop_tokens:
            return cur
        cur += 1
    return cur


def _js_find_stmt_end(tokens: Sequence[Token], idx: int, limit: int, brackets: dict[int, int]) -> int:
    """Find the end index of a JS expression/statement starting at idx."""
    cur = idx
    while cur < limit:
        tok = tokens[cur]
        if tok.kind == "punct" and tok.value in {"(", "{", "[", "${"} and cur in brackets:
            cur = brackets[cur] + 1
            continue
        if tok.kind == "punct" and tok.value == ";":
            return cur + 1
        if tok.kind == "punct" and tok.value == "}":
            return cur
        if (
            cur > idx
            and tok.line > tokens[cur - 1].line
            and tok.kind == "ident"
            and tok.value in {"const", "let", "var", "function", "async", "export", "class", "return", "if", "for"}
        ):
            return cur
        cur += 1
    return limit


def _js_parse_function_decl(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[_JsScope | None, int]:
    """Parse '[export [default]] [async] function [*] [name](...) { ... }'."""
    cur = idx
    is_default = False
    if cur < limit and tokens[cur].value == "export":
        cur += 1
        if cur < limit and tokens[cur].value == "default":
            is_default = True
            cur += 1
    if cur < limit and tokens[cur].value == "async":
        cur += 1
    if cur >= limit or tokens[cur].value != "function":
        return None, idx
    fn_line = tokens[cur].line
    cur += 1
    if cur < limit and tokens[cur].value == "*":
        cur += 1
    symbol = "default" if is_default else ""
    if cur < limit and tokens[cur].kind == "ident":
        symbol = tokens[cur].value
        cur += 1
    cur = _js_skip_generics(tokens, cur, limit)
    if cur >= limit or tokens[cur].value != "(" or cur not in brackets:
        return None, idx
    cur = _js_skip_return_type(tokens, brackets[cur] + 1, limit, brackets)
    if cur >= limit or tokens[cur].value != "{" or cur not in brackets:
        return None, idx
    body_end = brackets[cur] + 1
    if not symbol:
        return None, body_end
    return _JsScope(symbol=symbol, line=fn_line, start=cur + 1, end=brackets[cur]), body_end


def _js_parse_var_decl(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[_JsScope | None, int]:
    """Parse '[export] const/let/var name = <arrow | function | execCall>'."""
    cur = idx + 1 if tokens[idx].value == "export" else idx
    if cur + 2 >= limit or tokens[cur].value not in {"const", "let", "var"}:
        return None, idx
    if tokens[cur + 1].kind != "ident":
        return None, idx
    name = tokens[cur + 1].value
    decl_line = tokens[cur + 1].line
    cur += 2
    if cur < limit and tokens[cur].value == ":":
        cur = _js_skip_return_type(tokens, cur, limit, brackets, stop_tokens=frozenset({"=", ";"}))
    if cur >= limit or tokens[cur].value != "=":
        return None, idx
    rhs = cur + 1
    scope = _js_parse_rhs_function(tokens, name, decl_line, rhs=rhs, limit=limit, brackets=brackets)
    if scope is not None:
        return scope[0], scope[1]
    stmt_end = _js_find_stmt_end(tokens, rhs, limit, brackets)
    if _js_span_has_exec_call(tokens, rhs, stmt_end):
        return _JsScope(symbol=name, line=decl_line, start=rhs, end=stmt_end), stmt_end
    return None, idx


def _js_parse_rhs_function(
    tokens: Sequence[Token],
    name: str,
    decl_line: int,
    *,
    rhs: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[_JsScope, int] | None:
    """Parse an arrow function or function expression on the RHS of a variable declaration."""
    cur = rhs + 1 if rhs < limit and tokens[rhs].value == "async" else rhs
    if cur < limit and tokens[cur].value == "function":
        cur += 1
        if cur < limit and tokens[cur].value == "*":
            cur += 1
        if cur < limit and tokens[cur].kind == "ident":
            cur += 1
        cur = _js_skip_generics(tokens, cur, limit)
        if cur < limit and tokens[cur].value == "(" and cur in brackets:
            cur = _js_skip_return_type(tokens, brackets[cur] + 1, limit, brackets)
            if cur < limit and tokens[cur].value == "{" and cur in brackets:
                return _JsScope(symbol=name, line=decl_line, start=cur + 1, end=brackets[cur]), brackets[cur] + 1
        return None

    cur = _js_skip_generics(tokens, cur, limit)
    if cur < limit and tokens[cur].value == "(" and cur in brackets:
        after_params = _js_skip_return_type(tokens, brackets[cur] + 1, limit, brackets)
    elif cur < limit and tokens[cur].kind == "ident":
        after_params = cur + 1
    else:
        return None
    if after_params >= limit or tokens[after_params].value != "=>":
        return None
    body_start = after_params + 1
    if body_start < limit and tokens[body_start].value == "{" and body_start in brackets:
        return _JsScope(symbol=name, line=decl_line, start=body_start + 1, end=brackets[body_start]), (
            brackets[body_start] + 1
        )
    stmt_end = _js_find_stmt_end(tokens, body_start, limit, brackets)
    return _JsScope(symbol=name, line=decl_line, start=body_start, end=stmt_end, is_expression_body=True), stmt_end


def _js_span_has_exec_call(tokens: Sequence[Token], start: int, end: int) -> bool:
    """Return True if a token span invokes a child-process exec/spawn helper."""
    for idx in range(start, end - 1):
        if tokens[idx].kind == "ident" and tokens[idx].value in JS_EXEC_NAMES and tokens[idx + 1].value == "(":
            return True
    return False


def _js_parse_class_member(
    tokens: Sequence[Token],
    pos: int,
    body_end: int,
    brackets: dict[int, int],
    cls_name: str,
) -> tuple[_JsScope | None, int]:
    """Parse one method or arrow-function class field starting at member identifier pos."""
    method_name = tokens[pos].value
    method_line = tokens[pos].line
    nxt = _js_skip_generics(tokens, pos + 1, body_end)
    if nxt < body_end and tokens[nxt].value == "(" and nxt in brackets:
        after = _js_skip_return_type(tokens, brackets[nxt] + 1, body_end, brackets)
        if after < body_end and tokens[after].value == "{" and after in brackets:
            return _JsScope(f"{cls_name}.{method_name}", method_line, after + 1, brackets[after]), brackets[after] + 1
    field_cur = pos + 1
    if field_cur < body_end and tokens[field_cur].value in {"?", "!"}:
        field_cur += 1
    if field_cur < body_end and tokens[field_cur].value == ":":
        field_cur = _js_skip_return_type(
            tokens,
            field_cur,
            body_end,
            brackets,
            stop_tokens=frozenset({"=", ";"}),
        )
    if field_cur < body_end and tokens[field_cur].value == "=":
        parsed = _js_parse_rhs_function(
            tokens,
            f"{cls_name}.{method_name}",
            method_line,
            rhs=field_cur + 1,
            limit=body_end,
            brackets=brackets,
        )
        if parsed is not None:
            return parsed[0], parsed[1]
    return None, brackets[pos] + 1 if pos in brackets else pos + 1


def _js_parse_class_methods(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[list[_JsScope], int]:
    """Extract method and arrow-field scopes from '[export [default]] class Name { ... }'."""
    cur = idx
    if cur < limit and tokens[cur].value == "export":
        cur += 1
        if cur < limit and tokens[cur].value == "default":
            cur += 1
    if cur >= limit or tokens[cur].value != "class":
        return [], idx
    cur += 1
    cls_name = tokens[cur].value if cur < limit and tokens[cur].kind == "ident" else "default"
    while cur < limit and tokens[cur].value != "{":
        cur += 1
    if cur >= limit or cur not in brackets:
        return [], idx
    body_end = brackets[cur]
    scopes: list[_JsScope] = []
    pos = cur + 1
    while pos < body_end:
        while pos < body_end and tokens[pos].value in JS_CLASS_MODIFIERS:
            pos += 1
        if pos < body_end and tokens[pos].value == "*":
            pos += 1
        if pos >= body_end or tokens[pos].kind != "ident" or tokens[pos].value in JS_CONTROL_KEYWORDS:
            pos = brackets[pos] + 1 if pos in brackets else pos + 1
            continue
        member_scope, pos = _js_parse_class_member(tokens, pos, body_end, brackets, cls_name)
        if member_scope is not None:
            scopes.append(member_scope)
    return scopes, body_end + 1


def _js_find_suite_callback(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[int, int, int] | None:
    """Detect describe/test/it/beforeAll/beforeEach (including chained forms) callback bodies."""
    if tokens[idx].kind != "ident":
        return None
    chain_names = [tokens[idx].value]
    cur = idx
    while cur + 2 < limit and tokens[cur + 1].value == "." and tokens[cur + 2].kind == "ident":
        cur += 2
        chain_names.append(tokens[cur].value)
    if not any(name in JS_SUITE_CALLS for name in chain_names):
        return None
    open_p = cur + 1
    if open_p >= limit or tokens[open_p].value != "(" or open_p not in brackets:
        return None
    close_p = brackets[open_p]
    for arg_start, arg_end in _js_split_top_level(tokens, open_p + 1, close_p, brackets):
        parsed = _js_parse_rhs_function(
            tokens,
            "suite",
            tokens[arg_start].line,
            rhs=arg_start,
            limit=arg_end,
            brackets=brackets,
        )
        if parsed is not None:
            return parsed[0].start, parsed[0].end, close_p + 1
    return None


def _js_parse_default_arrow(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[_JsScope | None, int]:
    """Parse 'export default [async] (...) => ...' as symbol 'default'."""
    if idx + 2 >= limit or tokens[idx].value != "export" or tokens[idx + 1].value != "default":
        return None, idx
    parsed = _js_parse_rhs_function(tokens, "default", tokens[idx].line, rhs=idx + 2, limit=limit, brackets=brackets)
    if parsed is None:
        return None, idx
    return parsed[0], parsed[1]


def _js_parse_object_member_scope(
    tokens: Sequence[Token],
    obj_name: str,
    p_start: int,
    p_end: int,
    brackets: dict[int, int],
) -> _JsScope | None:
    """Parse one method or arrow/function property inside an object literal."""
    pos = p_start
    while pos < p_end and tokens[pos].value in {"async", "get", "set", "*"}:
        pos += 1
    if pos >= p_end or tokens[pos].kind != "ident" or tokens[pos].value in JS_CONTROL_KEYWORDS:
        return None
    prop_name = tokens[pos].value
    prop_line = tokens[pos].line
    symbol = f"{obj_name}.{prop_name}"
    nxt = _js_skip_generics(tokens, pos + 1, p_end)
    if nxt < p_end and tokens[nxt].value == "(" and nxt in brackets:
        after = _js_skip_return_type(tokens, brackets[nxt] + 1, p_end, brackets)
        if after < p_end and tokens[after].value == "{" and after in brackets:
            return _JsScope(symbol=symbol, line=prop_line, start=after + 1, end=brackets[after])
    if pos == p_start and pos + 2 < p_end and tokens[pos + 1].value == ":":
        parsed = _js_parse_rhs_function(tokens, symbol, prop_line, rhs=pos + 2, limit=p_end, brackets=brackets)
        if parsed is not None:
            return parsed[0]
    return None


def _js_parse_object_literal_methods(
    tokens: Sequence[Token],
    idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[list[_JsScope], int]:
    """Extract method and arrow/function properties from '[export] const/let/var obj = { ... }'."""
    cur = idx
    obj_name = ""
    if cur + 2 < limit and tokens[cur].value == "export" and tokens[cur + 1].value == "default":
        obj_name = "default"
        cur += 2
    else:
        if cur < limit and tokens[cur].value == "export":
            cur += 1
        if cur + 2 >= limit or tokens[cur].value not in {"const", "let", "var"} or tokens[cur + 1].kind != "ident":
            return [], idx
        obj_name = tokens[cur + 1].value
        cur += 2
        if cur < limit and tokens[cur].value == ":":
            cur = _js_skip_return_type(tokens, cur, limit, brackets, stop_tokens=frozenset({"=", ";"}))
        if cur >= limit or tokens[cur].value != "=":
            return [], idx
        cur += 1
    if cur >= limit or tokens[cur].value != "{" or cur not in brackets:
        return [], idx
    close_br = brackets[cur]
    scopes: list[_JsScope] = []
    for p_start, p_end in _js_split_top_level(tokens, cur + 1, close_br, brackets):
        member = _js_parse_object_member_scope(tokens, obj_name, p_start, p_end, brackets)
        if member is not None:
            scopes.append(member)
    if not scopes:
        return [], idx
    return scopes, close_br + 1


def _js_parse_nested_function_decl(
    tokens: Sequence[Token],
    idx: int,
    *,
    start: int,
    limit: int,
    brackets: dict[int, int],
    parent_symbol: str,
) -> tuple[_JsScope | None, int]:
    """Parse a nested named '[async] function [*] name(...) { ... }' statement."""
    if idx > start and tokens[idx - 1].value in JS_EXPR_PREV_TOKENS:
        return None, idx
    cur = idx + 1 if idx < limit and tokens[idx].value == "async" else idx
    if cur >= limit or tokens[cur].value != "function":
        return None, idx
    fn_line = tokens[cur].line
    cur += 1
    if cur < limit and tokens[cur].value == "*":
        cur += 1
    if cur >= limit or tokens[cur].kind != "ident":
        return None, idx
    name = tokens[cur].value
    cur = _js_skip_generics(tokens, cur + 1, limit)
    if cur >= limit or tokens[cur].value != "(" or cur not in brackets:
        return None, idx
    cur = _js_skip_return_type(tokens, brackets[cur] + 1, limit, brackets)
    if cur >= limit or tokens[cur].value != "{" or cur not in brackets:
        return None, idx
    return _JsScope(f"{parent_symbol}.{name}", fn_line, cur + 1, brackets[cur]), brackets[cur] + 1


def _js_expand_nested_functions(
    tokens: Sequence[Token],
    scope: _JsScope,
    brackets: dict[int, int],
) -> list[_JsScope]:
    """Extract nested named function declarations and record their spans for outer exclusion."""
    nested_spans: list[tuple[int, int]] = []
    nested_scopes: list[_JsScope] = []
    idx = scope.start
    while idx < scope.end:
        if tokens[idx].value in {"function", "async"}:
            child, nxt = _js_parse_nested_function_decl(
                tokens,
                idx,
                start=scope.start,
                limit=scope.end,
                brackets=brackets,
                parent_symbol=scope.symbol,
            )
            if child is not None:
                nested_spans.append((idx, nxt))
                nested_scopes.extend(_js_expand_nested_functions(tokens, child, brackets))
                idx = nxt
                continue
        idx += 1
    outer = (
        _JsScope(
            symbol=scope.symbol,
            line=scope.line,
            start=scope.start,
            end=scope.end,
            is_module=scope.is_module,
            is_expression_body=scope.is_expression_body,
            excluded_spans=tuple(nested_spans),
        )
        if nested_spans
        else scope
    )
    return [outer, *nested_scopes]


def _extract_js_scopes_in_range(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    collect_module_spans: bool,
) -> tuple[list[_JsScope], list[tuple[int, int]]]:
    """Extract named JS/TS scopes inside [start, end), plus covered ranges."""
    scopes: list[_JsScope] = []
    covered: list[tuple[int, int]] = []
    idx = start
    while idx < end:
        fn_scope, nxt = _js_parse_function_decl(tokens, idx, end, brackets)
        if fn_scope is not None:
            scopes.extend(_js_expand_nested_functions(tokens, fn_scope, brackets))
            covered.append((idx, nxt))
            idx = nxt
            continue
        def_scope, nxt = _js_parse_default_arrow(tokens, idx, end, brackets)
        if def_scope is not None:
            scopes.extend(_js_expand_nested_functions(tokens, def_scope, brackets))
            covered.append((idx, nxt))
            idx = nxt
            continue
        var_scope, nxt = _js_parse_var_decl(tokens, idx, end, brackets)
        if var_scope is not None:
            scopes.extend(_js_expand_nested_functions(tokens, var_scope, brackets))
            covered.append((idx, nxt))
            idx = nxt
            continue
        obj_scopes, nxt = _js_parse_object_literal_methods(tokens, idx, end, brackets)
        if nxt > idx:
            for obj_scope in obj_scopes:
                scopes.extend(_js_expand_nested_functions(tokens, obj_scope, brackets))
            covered.append((idx, nxt))
            idx = nxt
            continue
        cls_scopes, nxt = _js_parse_class_methods(tokens, idx, end, brackets)
        if nxt > idx:
            for cls_scope in cls_scopes:
                scopes.extend(_js_expand_nested_functions(tokens, cls_scope, brackets))
            covered.append((idx, nxt))
            idx = nxt
            continue
        suite = _js_find_suite_callback(tokens, idx, end, brackets)
        if suite is not None:
            body_start, body_end, call_end = suite
            nested, _ = _extract_js_scopes_in_range(
                tokens,
                body_start,
                body_end,
                brackets,
                collect_module_spans=False,
            )
            scopes.extend(nested)
            covered.append((idx, call_end))
            idx = call_end
            continue
        idx = brackets[idx] + 1 if idx in brackets else idx + 1

    if collect_module_spans:
        remaining = _js_uncovered_tokens(tokens, start, end, covered)
        if remaining:
            scopes.append(_JsScope("<module>", remaining[0].line, 0, len(remaining), is_module=True))
    return scopes, covered


def _js_uncovered_tokens(
    tokens: Sequence[Token],
    start: int,
    end: int,
    covered: Sequence[tuple[int, int]],
) -> list[Token]:
    """Return tokens in [start, end) outside covered spans."""
    if not covered:
        return list(tokens[start:end])
    result: list[Token] = []
    cursor = start
    for cov_start, cov_end in covered:
        if cursor < cov_start:
            result.extend(tokens[cursor:cov_start])
        cursor = max(cursor, cov_end)
    if cursor < end:
        result.extend(tokens[cursor:end])
    return result


def _decode_js_hex_or_unicode(inner: str, idx: int) -> tuple[str, int] | None:
    """Decode a JS \\xHH, \\uHHHH, or \\u{H...} escape starting at backslash index idx."""
    n = len(inner)
    nxt = inner[idx + 1]
    digits: str | None = None
    next_idx = idx
    if nxt == "x" and idx + 3 < n:
        digits, next_idx = inner[idx + 2 : idx + 4], idx + 4
    elif nxt == "u":
        if idx + 2 < n and inner[idx + 2] == "{":
            close = inner.find("}", idx + 3)
            if close != -1:
                digits, next_idx = inner[idx + 3 : close], close + 1
        elif idx + 5 < n:
            digits, next_idx = inner[idx + 2 : idx + 6], idx + 6
    if digits is None:
        return None
    try:
        cp = int(digits, 16)
    except ValueError:
        return None
    return (chr(cp), next_idx) if 0 <= cp <= 0x10FFFF else None


def _decode_js_escape_seq(inner: str, idx: int) -> tuple[str, int]:
    """Decode one JS escape sequence starting at backslash index idx."""
    n = len(inner)
    if idx + 1 >= n:
        return "\\", n
    nxt = inner[idx + 1]
    if nxt in JS_SIMPLE_ESCAPES:
        return JS_SIMPLE_ESCAPES[nxt], idx + 2
    if nxt in {"\r", "\n"}:
        step = 3 if nxt == "\r" and idx + 2 < n and inner[idx + 2] == "\n" else 2
        return "", idx + step
    hex_or_uni = _decode_js_hex_or_unicode(inner, idx)
    if hex_or_uni is not None:
        return hex_or_uni
    return nxt, idx + 2


def _decode_js_escapes(inner: str) -> str:
    """Decode JS string/template escape sequences without emitting DeprecationWarning."""
    if "\\" not in inner:
        return inner
    out: list[str] = []
    idx = 0
    n = len(inner)
    while idx < n:
        if inner[idx] != "\\":
            out.append(inner[idx])
            idx += 1
            continue
        decoded, idx = _decode_js_escape_seq(inner, idx)
        out.append(decoded)
    return "".join(out)


def _decode_js_string_literal(raw: str) -> str:
    """Decode a JS single-, double-, or backtick-quoted string literal."""
    if len(raw) < 2:
        return raw
    return _decode_js_escapes(raw[1:-1])


def _eval_js_string_array(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> tuple[str, ...] | None:
    """Evaluate a JS string array literal '[str1, str2, ...]'."""
    while end > start and tokens[end - 1].value == ";":
        end -= 1
    if start >= end or tokens[start].value != "[" or start not in brackets or brackets[start] != end - 1:
        return None
    pieces: list[str] = []
    for elem_start, elem_end in _js_split_top_level(tokens, start + 1, brackets[start], brackets):
        elem_val = _eval_js_string_expr(tokens, elem_start, elem_end, brackets, bindings)
        if elem_val is None:
            return None
        pieces.append(elem_val)
    return tuple(pieces)


def _js_collect_local_strings(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    base: _JsStringBindings | None = None,
) -> _JsStringBindings:
    """Collect simple const/let/var string and string-array initialisers in a JS scope."""
    bindings = _JsStringBindings(
        strings=dict(base.strings) if base is not None else {},
        arrays=dict(base.arrays) if base is not None else {},
    )
    idx = start
    while idx + 3 < end:
        if tokens[idx].value in {"const", "let", "var"} and tokens[idx + 1].kind == "ident":
            name = tokens[idx + 1].value
            eq = idx + 2
            if eq < end and tokens[eq].value == ":":
                eq = _js_skip_return_type(tokens, eq, end, brackets, stop_tokens=frozenset({"=", ";"}))
            if eq < end and tokens[eq].value == "=":
                rhs_end = _js_find_stmt_end(tokens, eq + 1, end, brackets)
                decoded = _eval_js_string_expr(tokens, eq + 1, rhs_end, brackets, bindings)
                if decoded is not None:
                    bindings.strings[name] = decoded
                else:
                    arr = _eval_js_string_array(tokens, eq + 1, rhs_end, brackets, bindings)
                    if arr is not None:
                        bindings.arrays[name] = arr
                idx = rhs_end
                continue
        idx += 1
    return bindings


def _js_split_top_level(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> list[tuple[int, int]]:
    """Split a token range on top-level commas."""
    parts: list[tuple[int, int]] = []
    cur = start
    seg_start = start
    while cur < end:
        if cur in brackets and brackets[cur] < end:
            cur = brackets[cur] + 1
            continue
        if tokens[cur].value == ",":
            if seg_start < cur:
                parts.append((seg_start, cur))
            seg_start = cur + 1
        cur += 1
    if seg_start < end:
        parts.append((seg_start, end))
    return parts


def _eval_js_array_join(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> str | None:
    """Evaluate a JS '[str1, str2, ...].join(sep)' or 'ARR.join(sep)' expression."""
    if start >= end:
        return None
    pieces: Sequence[str] | None = None
    dot_idx = -1
    if tokens[start].value == "[" and start in brackets:
        close_br = brackets[start]
        elems: list[str] = []
        for elem_start, elem_end in _js_split_top_level(tokens, start + 1, close_br, brackets):
            elem_val = _eval_js_string_expr(tokens, elem_start, elem_end, brackets, bindings)
            if elem_val is None:
                return None
            elems.append(elem_val)
        pieces = elems
        dot_idx = close_br + 1
    elif tokens[start].kind == "ident" and tokens[start].value in bindings.arrays:
        pieces = bindings.arrays[tokens[start].value]
        dot_idx = start + 1
    if pieces is None or dot_idx + 2 >= end or tokens[dot_idx].value != "." or tokens[dot_idx + 1].value != "join":
        return None
    join_open = dot_idx + 2
    if tokens[join_open].value != "(" or join_open not in brackets:
        return None
    join_close = brackets[join_open]
    sep = ","
    if join_open + 1 < join_close:
        sep_val = _eval_js_string_expr(tokens, join_open + 1, join_close, brackets, bindings)
        if sep_val is None:
            return None
        sep = sep_val
    return sep.join(pieces)


def _js_split_plus(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> list[tuple[int, int]]:
    """Split a JS expression range on top-level '+' operators."""
    parts: list[tuple[int, int]] = []
    cur = start
    seg_start = start
    while cur < end:
        if cur in brackets and brackets[cur] < end:
            cur = brackets[cur] + 1
            continue
        if tokens[cur].value == "+":
            parts.append((seg_start, cur))
            seg_start = cur + 1
        cur += 1
    parts.append((seg_start, end))
    return parts


def _js_is_process_exec_path(tokens: Sequence[Token], start: int, end: int) -> bool:
    """Return True if [start, end) represents process.execPath."""
    return (
        end - start == 3
        and tokens[start].value == "process"
        and tokens[start + 1].value == "."
        and tokens[start + 2].value == "execPath"
    )


def _eval_js_template_expr(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> str | None:
    """Evaluate a JS template literal with ${...} interpolations against string bindings."""
    if start >= end or tokens[start].kind != "template_part" or not tokens[start].value.startswith("`"):
        return None
    pieces: list[str] = [_decode_js_escapes(tokens[start].value[1:])]
    cur = start + 1
    while cur < end:
        if tokens[cur].value != "${" or cur not in brackets or brackets[cur] >= end:
            return None
        expr_close = brackets[cur]
        val = (
            "node"
            if _js_is_process_exec_path(tokens, cur + 1, expr_close)
            else _eval_js_string_expr(tokens, cur + 1, expr_close, brackets, bindings)
        )
        cur = expr_close + 1
        if val is None or cur >= end or tokens[cur].kind != "template_part":
            return None
        pieces.append(val)
        raw_part = tokens[cur].value
        if cur == end - 1:
            return "".join([*pieces, _decode_js_escapes(raw_part[:-1])]) if raw_part.endswith("`") else None
        pieces.append(_decode_js_escapes(raw_part))
        cur += 1
    return None


def _eval_js_string_expr(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> str | None:
    """Decode a JS string literal, template literal, '+' concatenation, or array .join()."""
    while end > start and tokens[end - 1].value == ";":
        end -= 1
    if start >= end:
        return None
    plus_parts = _js_split_plus(tokens, start, end, brackets)
    if len(plus_parts) > 1:
        decoded_parts: list[str] = []
        for p_start, p_end in plus_parts:
            part = _eval_js_string_expr(tokens, p_start, p_end, brackets, bindings)
            if part is None:
                return None
            decoded_parts.append(part)
        return "".join(decoded_parts)

    result: str | None = None
    if tokens[start].value == "(" and start in brackets and brackets[start] == end - 1:
        result = _eval_js_string_expr(tokens, start + 1, end - 1, brackets, bindings)
    elif tokens[start].kind == "template_part":
        result = _eval_js_template_expr(tokens, start, end, brackets, bindings)
    elif start + 1 == end:
        tok = tokens[start]
        if tok.kind in {"string", "template"}:
            result = _decode_js_string_literal(tok.value)
        elif tok.kind == "ident":
            result = bindings.strings.get(tok.value)
    else:
        result = _eval_js_array_join(tokens, start, end, brackets, bindings)
    return result


def _is_node_binary_name(exe: str) -> bool:
    """Return True if exe names a Node executable (node, node.exe, or .../node)."""
    base = exe.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in {"node", "node.exe"}


def _js_is_node_executable_expr(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> bool:
    """Return True if an argument expression refers to Node."""
    while start < end and tokens[start].value == "(" and start in brackets and brackets[start] == end - 1:
        start += 1
        end -= 1
    if _js_is_process_exec_path(tokens, start, end):
        return True
    if end - start >= 2 and tokens[end - 2].value == "." and tokens[end - 1].value == "execPath":
        return True
    exe = _eval_js_string_expr(tokens, start, end, brackets, bindings)
    return exe is not None and _is_node_binary_name(exe)


def _extract_eval_from_argv(argv: Sequence[str | None]) -> list[str]:
    """Extract inline JS scripts from an argv sequence following -e/--eval/-p/--print."""
    scripts: list[str] = []
    for idx, val in enumerate(argv):
        if val is None:
            continue
        if val in JS_EVAL_FLAGS and idx + 1 < len(argv):
            next_val = argv[idx + 1]
            if next_val:
                scripts.append(next_val)
        else:
            for prefix in JS_EVAL_PREFIXES:
                if val.startswith(prefix):
                    scripts.append(val.removeprefix(prefix))
                    break
    return scripts


def _extract_eval_from_shell_cmd(cmd: str) -> list[str]:
    """Extract inline Node script text following -e/--eval/-p/--print inside a shell command."""
    if not any(flag in cmd for flag in ("-e", "--eval", "-p", "--print")):
        return []
    try:
        argv = shlex.split(cmd)
    except ValueError:
        argv = []
    if argv:
        first_flag = next(
            (i for i, a in enumerate(argv) if a in JS_EVAL_FLAGS or a.startswith(JS_EVAL_PREFIXES)),
            -1,
        )
        if first_flag == -1 or not any(_is_node_binary_name(tok) for tok in argv[:first_flag]):
            return []
        return _extract_eval_from_argv(argv[first_flag:])
    match = re.search(r"""(?:^|\s)(?:-e|--eval|-p|--print)\s+(?:"([^"]+)"|'([^']+)')""", cmd)
    if match and re.search(r"(?:^|[\s/\\;|&])node(?:\.exe)?\b", cmd[: match.start()], re.IGNORECASE):
        return [match.group(1) or match.group(2)]
    return []


def _eval_js_argv_arg(
    tokens: Sequence[Token],
    arg_start: int,
    arg_end: int,
    brackets: dict[int, int],
    bindings: _JsStringBindings,
) -> list[str | None] | None:
    """Resolve an argv array argument (literal array or bound array variable)."""
    if arg_start < arg_end and tokens[arg_start].value == "[" and arg_start in brackets:
        arr_elems = _js_split_top_level(tokens, arg_start + 1, brackets[arg_start], brackets)
        return [_eval_js_string_expr(tokens, s, e, brackets, bindings) for s, e in arr_elems]
    if arg_start + 1 == arg_end and tokens[arg_start].kind == "ident":
        arr = bindings.arrays.get(tokens[arg_start].value)
        if arr is not None:
            return list(arr)
    return None


def _extract_scripts_from_call_args(
    tokens: Sequence[Token],
    open_p: int,
    close_p: int,
    brackets: dict[int, int],
    *,
    fn_name: str,
    bindings: _JsStringBindings,
) -> list[str]:
    """Extract inline Node -e/--eval/-p/--print scripts from a call's argument list."""
    args = _js_split_top_level(tokens, open_p + 1, close_p, brackets)
    if not args:
        return []
    if fn_name in JS_ARGV_EXEC_NAMES:
        if len(args) < 2 or not _js_is_node_executable_expr(tokens, args[0][0], args[0][1], brackets, bindings):
            return []
        argv = _eval_js_argv_arg(tokens, args[1][0], args[1][1], brackets, bindings)
        return _extract_eval_from_argv(argv) if argv is not None else []
    if fn_name in JS_SHELL_EXEC_NAMES:
        cmd = _eval_js_string_expr(tokens, args[0][0], args[0][1], brackets, bindings)
        return _extract_eval_from_shell_cmd(cmd) if cmd is not None else []

    scripts: list[str] = []
    node_exe = _js_is_node_executable_expr(tokens, args[0][0], args[0][1], brackets, bindings)
    for arg_start, arg_end in args:
        argv = _eval_js_argv_arg(tokens, arg_start, arg_end, brackets, bindings)
        if argv is not None:
            if node_exe:
                scripts.extend(_extract_eval_from_argv(argv))
        else:
            cmd = _eval_js_string_expr(tokens, arg_start, arg_end, brackets, bindings)
            if cmd is not None:
                scripts.extend(_extract_eval_from_shell_cmd(cmd))
    return scripts


def _extract_inline_node_scripts(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    base_bindings: _JsStringBindings | None = None,
) -> list[tuple[int, str]]:
    """Find inline Node -e/--eval/-p/--print scripts invoked inside a JS/TS scope."""
    local_bindings = _js_collect_local_strings(tokens, start, end, brackets, base=base_bindings)
    results: list[tuple[int, str]] = []
    for idx in range(start, end - 1):
        if tokens[idx].kind != "ident" or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
            continue
        open_p = idx + 1
        close_p = brackets[open_p]
        fn_name = tokens[idx].value
        if fn_name not in JS_EXEC_NAMES:
            arg_vals = {t.value for t in tokens[open_p + 1 : close_p]}
            has_eval_flag = any(
                v in {'"-e"', "'-e'", '"--eval"', "'--eval'", '"-p"', "'-p'", '"--print"', "'--print'"}
                for v in arg_vals
            )
            has_node_ref = "execPath" in arg_vals or any("node" in v for v in arg_vals)
            if not (has_eval_flag and has_node_ref):
                continue
        for script in _extract_scripts_from_call_args(
            tokens,
            open_p,
            close_p,
            brackets,
            fn_name=fn_name,
            bindings=local_bindings,
        ):
            results.append((tokens[idx].line, script))
    return results


def _js_collect_returned_vars(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> set[str]:
    """Collect variable names returned directly via 'return [await] <var>'."""
    returned: set[str] = set()
    for idx in range(start, end):
        if tokens[idx].value != "return":
            continue
        cur = idx + 1
        ret_end = _js_find_stmt_end(tokens, cur, end, brackets)
        while ret_end > cur and tokens[ret_end - 1].value == ";":
            ret_end -= 1
        if cur < ret_end and tokens[cur].value == "await":
            cur += 1
        while cur < ret_end and tokens[cur].value == "(" and cur in brackets and brackets[cur] == ret_end - 1:
            cur += 1
            ret_end -= 1
        if cur + 1 == ret_end and tokens[cur].kind == "ident":
            returned.add(tokens[cur].value)
    return returned


def _js_new_promise_is_returned(
    tokens: Sequence[Token],
    new_idx: int,
    *,
    start: int,
    rev_brackets: dict[int, int],
    returned_vars: set[str],
    is_expression_body: bool,
) -> bool:
    """Return True if 'new Promise(...)' at new_idx is returned by the enclosing function."""
    cur = new_idx - 1
    while cur >= start and tokens[cur].value == "(":
        cur -= 1
    if cur < start:
        return is_expression_body
    if tokens[cur].value == "return":
        return True
    if tokens[cur].value == "await":
        before_await = cur - 1
        while before_await >= start and tokens[before_await].value == "(":
            before_await -= 1
        if before_await < start:
            return is_expression_body
        return tokens[before_await].value == "return"
    if tokens[cur].value == "=":
        lhs = _js_lhs_var_before_eq(tokens, cur, start, rev_brackets)
        return lhs is not None and lhs in returned_vars
    return False


def _js_find_destructuring_braces(
    tokens: Sequence[Token],
    idx: int,
    start: int,
    rev_brackets: dict[int, int],
) -> tuple[int, int] | None:
    """Locate the '{ ... }' destructuring LHS preceding '=' before idx."""
    scan = idx - 1
    while scan >= start and tokens[scan].value not in {"=", ";", "{", "}"}:
        scan -= 1
    if scan < start or tokens[scan].value != "=":
        return None
    lhs_end = scan - 1
    while lhs_end >= start and tokens[lhs_end].value not in {"}", ";", "const", "let", "var"}:
        lhs_end -= 1
    if lhs_end < start or tokens[lhs_end].value != "}" or lhs_end not in rev_brackets:
        return None
    return rev_brackets[lhs_end], lhs_end


def _js_collect_with_resolvers(
    tokens: Sequence[Token],
    idx: int,
    *,
    start: int,
    end: int,
    brackets: dict[int, int],
    rev_brackets: dict[int, int],
    returned_vars: set[str],
    resolve_names: set[str],
    reject_names: set[str],
) -> None:
    """Capture destructured resolve/reject names from 'const { promise, resolve, reject } = Promise.withResolvers()'."""
    if idx + 2 >= end or tokens[idx].value != "Promise" or tokens[idx + 1].value != ".":
        return
    if tokens[idx + 2].value != "withResolvers":
        return
    braces = _js_find_destructuring_braces(tokens, idx, start, rev_brackets)
    if braces is None:
        return
    open_br, lhs_end = braces
    promise_alias: str | None = None
    resolve_alias: str | None = None
    for p_start, p_end in _js_split_top_level(tokens, open_br + 1, lhs_end, brackets):
        if p_start >= p_end or tokens[p_start].kind != "ident":
            continue
        key = tokens[p_start].value
        alias = (
            tokens[p_start + 2].value
            if p_start + 2 < p_end and tokens[p_start + 1].value == ":" and tokens[p_start + 2].kind == "ident"
            else key
        )
        if key == "promise":
            promise_alias = alias
        elif key == "resolve":
            resolve_alias = alias
        elif key == "reject":
            reject_names.add(alias)
    if resolve_alias is not None and promise_alias is not None and promise_alias in returned_vars:
        resolve_names.add(resolve_alias)


def _js_collect_promise_params(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    is_expression_body: bool = False,
) -> tuple[set[str], set[str]]:
    """Capture resolve names from returned promises and reject names from all promises."""
    resolve_names: set[str] = set()
    reject_names: set[str] = set()
    rev_brackets = {v: k for k, v in brackets.items()}
    returned_vars = _js_collect_returned_vars(tokens, start, end, brackets)
    for idx in range(start, end - 2):
        _js_collect_with_resolvers(
            tokens,
            idx,
            start=start,
            end=end,
            brackets=brackets,
            rev_brackets=rev_brackets,
            returned_vars=returned_vars,
            resolve_names=resolve_names,
            reject_names=reject_names,
        )
        if tokens[idx].value != "new" or tokens[idx + 1].value != "Promise":
            continue
        cur = _js_skip_generics(tokens, idx + 2, end)
        if cur >= end or tokens[cur].value != "(" or cur not in brackets:
            continue
        is_returned = _js_new_promise_is_returned(
            tokens,
            idx,
            start=start,
            rev_brackets=rev_brackets,
            returned_vars=returned_vars,
            is_expression_body=is_expression_body,
        )
        inner = cur + 1
        inner_end = brackets[cur]
        if inner < inner_end and tokens[inner].value == "async":
            inner += 1
        if inner < inner_end and tokens[inner].value == "function":
            inner += 1
            if inner < inner_end and tokens[inner].kind == "ident":
                inner += 1
        if inner < inner_end and tokens[inner].value == "(" and inner in brackets:
            params = _js_split_top_level(tokens, inner + 1, brackets[inner], brackets)
            if is_returned and params and tokens[params[0][0]].kind == "ident":
                resolve_names.add(tokens[params[0][0]].value)
            if len(params) >= 2 and tokens[params[1][0]].kind == "ident":
                reject_names.add(tokens[params[1][0]].value)
        elif is_returned and inner < inner_end and tokens[inner].kind == "ident":
            resolve_names.add(tokens[inner].value)
    return resolve_names, reject_names


def _js_in_ranges(idx: int, ranges: Sequence[tuple[int, int]]) -> bool:
    """Return True if idx falls inside any [start, end) excluded range."""
    return any(r_start <= idx < r_end for r_start, r_end in ranges)


def _js_span_has_call(tokens: Sequence[Token], start: int, end: int, names: set[str]) -> bool:
    """Return True if any identifier in names is called inside [start, end)."""
    if not names:
        return False
    return any(
        tokens[i].kind == "ident" and tokens[i].value in names and i + 1 < end and tokens[i + 1].value == "("
        for i in range(start, end)
    )


def _js_find_prop_value_end(tokens: Sequence[Token], start: int, limit: int, brackets: dict[int, int]) -> int:
    """Find the end of an object-literal property value starting at start."""
    cur = start
    while cur < limit:
        if cur in brackets and brackets[cur] < limit:
            cur = brackets[cur] + 1
            continue
        if tokens[cur].value in {",", "}"}:
            return cur
        cur += 1
    return limit


def _js_find_closures_in_container(
    tokens: Sequence[Token],
    open_idx: int,
    close_idx: int,
    brackets: dict[int, int],
) -> list[tuple[int, int]]:
    """Collect function/arrow body spans inside an object '{ ... }' or array '[ ... ]' literal."""
    spans: list[tuple[int, int]] = []
    is_obj = tokens[open_idx].value == "{"
    for p_start, p_end in _js_split_top_level(tokens, open_idx + 1, close_idx, brackets):
        if is_obj:
            member = _js_parse_object_member_scope(tokens, "obj", p_start, p_end, brackets)
            if member is not None:
                spans.append((member.start, member.end))
        else:
            parsed = _js_parse_rhs_function(
                tokens,
                "cleanup",
                tokens[p_start].line,
                rhs=p_start,
                limit=p_end,
                brackets=brackets,
            )
            if parsed is not None:
                spans.append((parsed[0].start, parsed[0].end))
    return spans


def _js_iter_direct_block_indices(
    tokens: Sequence[Token],
    body_open: int,
    body_close: int,
    brackets: dict[int, int],
) -> Iterator[int]:
    """Yield token indices in a block excluding nested if/else/try/catch/finally/loop blocks."""
    cur = body_open + 1
    while cur < body_close:
        val = tokens[cur].value
        if val in {"if", "for", "while", "switch", "catch"}:
            nxt = cur + 1
            if nxt < body_close and tokens[nxt].value == "(" and nxt in brackets:
                nxt = brackets[nxt] + 1
            if nxt < body_close and tokens[nxt].value == "{" and nxt in brackets:
                cur = brackets[nxt] + 1
            else:
                cur = _js_find_stmt_end(tokens, nxt, body_close, brackets)
            continue
        if val in {"try", "finally", "else"}:
            nxt = cur + 1
            if nxt < body_close and tokens[nxt].value == "if":
                cur = nxt
                continue
            if nxt < body_close and tokens[nxt].value == "{" and nxt in brackets:
                cur = brackets[nxt] + 1
            else:
                cur = _js_find_stmt_end(tokens, nxt, body_close, brackets)
            continue
        yield cur
        cur += 1


def _js_local_helper_called_inline(
    tokens: Sequence[Token],
    name: str,
    *,
    start: int,
    end: int,
    own_span: tuple[int, int],
    excluded: Sequence[tuple[int, int]],
) -> bool:
    """Return True if local function name(...) is invoked directly in active code."""
    own_start, own_end = own_span
    for idx in range(start, end - 1):
        if own_start <= idx < own_end or _js_in_ranges(idx, excluded):
            continue
        if tokens[idx].kind != "ident" or tokens[idx].value != name or tokens[idx + 1].value != "(":
            continue
        if idx > start and tokens[idx - 1].value in {".", "?."}:
            continue
        return True
    return False


def _js_collect_excluded_ranges(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    reject_names: set[str],
    resolve_names: set[str],
    port_vars: set[str],
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Collect (close_excluded, handoff_excluded) token spans."""
    close_excluded: list[tuple[int, int]] = []
    handoff_excluded: list[tuple[int, int]] = []
    local_shutdown_helpers: list[tuple[str, int, int]] = []
    for idx in range(start, end):
        if tokens[idx].kind != "ident":
            continue
        _js_check_shutdown_prop(
            tokens,
            idx,
            start=start,
            end=end,
            brackets=brackets,
            excluded=close_excluded,
            local_helpers=local_shutdown_helpers,
        )
        _js_check_returned_closure(
            tokens,
            idx,
            end=end,
            brackets=brackets,
            resolve_names=resolve_names,
            excluded=close_excluded,
        )
        _js_check_lifecycle_hook(tokens, idx, start=start, end=end, brackets=brackets, excluded=close_excluded)
        _js_check_error_branch(
            tokens,
            idx,
            end=end,
            brackets=brackets,
            reject_names=reject_names,
            resolve_names=resolve_names,
            port_vars=port_vars,
            excluded=handoff_excluded,
        )
    close_excluded.extend(handoff_excluded)
    for helper_name, helper_start, helper_end in local_shutdown_helpers:
        if not _js_local_helper_called_inline(
            tokens,
            helper_name,
            start=start,
            end=end,
            own_span=(helper_start, helper_end),
            excluded=close_excluded,
        ):
            close_excluded.append((helper_start, helper_end))
    return close_excluded, handoff_excluded


def _js_check_shutdown_prop(
    tokens: Sequence[Token],
    idx: int,
    *,
    start: int,
    end: int,
    brackets: dict[int, int],
    excluded: list[tuple[int, int]],
    local_helpers: list[tuple[str, int, int]],
) -> None:
    """Exclude object shutdown properties/methods and record local shutdown helper closures."""
    name = tokens[idx].value
    if name not in JS_SHUTDOWN_NAMES:
        return
    prev = tokens[idx - 1].value if idx > start else ""
    if prev in {"{", ","} or (prev == "async" and idx - 2 >= start and tokens[idx - 2].value in {"{", ","}):
        if idx + 1 < end and tokens[idx + 1].value == ":":
            val_end = _js_find_prop_value_end(tokens, idx + 2, end, brackets)
            excluded.append((idx + 2, val_end))
        elif idx + 1 < end and tokens[idx + 1].value == "(" and (idx + 1) in brackets:
            after = _js_skip_return_type(tokens, brackets[idx + 1] + 1, end, brackets)
            if after < end and tokens[after].value == "{" and after in brackets:
                excluded.append((after, brackets[after] + 1))
    elif prev in {"const", "let", "var"}:
        eq = idx + 1
        if eq < end and tokens[eq].value == ":":
            eq = _js_skip_return_type(tokens, eq, end, brackets, stop_tokens=frozenset({"=", ";"}))
        if eq < end and tokens[eq].value == "=":
            parsed = _js_parse_rhs_function(tokens, name, tokens[idx].line, rhs=eq + 1, limit=end, brackets=brackets)
            if parsed is not None:
                local_helpers.append((name, parsed[0].start, parsed[0].end))


def _js_check_returned_closure(
    tokens: Sequence[Token],
    idx: int,
    *,
    end: int,
    brackets: dict[int, int],
    resolve_names: set[str],
    excluded: list[tuple[int, int]],
) -> None:
    """Exclude returned/resolved cleanup closures including those inside object or array literals."""
    val = tokens[idx].value
    expr_start = -1
    if val == "return" and idx + 1 < end:
        expr_start = idx + 1
    elif val in resolve_names and idx + 2 < end and tokens[idx + 1].value == "(" and (idx + 1) in brackets:
        expr_start = idx + 2
    if expr_start == -1 or expr_start >= end:
        return
    parsed = _js_parse_rhs_function(tokens, "cleanup", tokens[idx].line, rhs=expr_start, limit=end, brackets=brackets)
    if parsed is not None:
        excluded.append((parsed[0].start, parsed[0].end))
        return
    if tokens[expr_start].value in {"{", "["} and expr_start in brackets:
        excluded.extend(_js_find_closures_in_container(tokens, expr_start, brackets[expr_start], brackets))


def _js_check_lifecycle_hook(
    tokens: Sequence[Token],
    idx: int,
    *,
    start: int,
    end: int,
    brackets: dict[int, int],
    excluded: list[tuple[int, int]],
) -> None:
    """Exclude teardown hooks (afterAll/afterEach/after/onTestFinished/onCleanup/process events)."""
    name = tokens[idx].value
    if idx + 1 >= end or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
        return
    open_p = idx + 1
    close_p = brackets[open_p]
    if name in JS_LIFECYCLE_HOOKS:
        excluded.append((open_p, close_p + 1))
        return
    if name not in {"on", "once", "addListener"}:
        return
    is_process = idx >= start + 2 and tokens[idx - 1].value == "." and tokens[idx - 2].value == "process"
    if is_process:
        excluded.append((open_p, close_p + 1))
        return
    if open_p + 1 < close_p and tokens[open_p + 1].kind in {"string", "template"}:
        event_name = _decode_js_string_literal(tokens[open_p + 1].value)
        if event_name in JS_EXIT_EVENTS:
            excluded.append((open_p, close_p + 1))


def _js_check_error_branch(
    tokens: Sequence[Token],
    idx: int,
    *,
    end: int,
    brackets: dict[int, int],
    reject_names: set[str],
    resolve_names: set[str],
    port_vars: set[str],
    excluded: list[tuple[int, int]],
) -> None:
    """Exclude catch blocks and error-only if blocks whose direct statements throw or reject."""
    val = tokens[idx].value
    if val == "catch":
        cur = idx + 1
        if cur < end and tokens[cur].value == "(" and cur in brackets:
            cur = brackets[cur] + 1
        if cur < end and tokens[cur].value == "{" and cur in brackets:
            excluded.append((cur, brackets[cur] + 1))
        return
    if val != "if" or idx + 1 >= end or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
        return
    body_open = brackets[idx + 1] + 1
    if body_open >= end or tokens[body_open].value != "{" or body_open not in brackets:
        return
    body_close = brackets[body_open]
    direct = list(_js_iter_direct_block_indices(tokens, body_open, body_close, brackets))
    has_direct_error = any(
        tokens[i].value == "throw"
        or (
            tokens[i].kind == "ident"
            and tokens[i].value in reject_names
            and i + 1 < body_close
            and tokens[i + 1].value == "("
        )
        for i in direct
    )
    if not has_direct_error:
        return
    if _js_span_has_call(tokens, body_open, body_close, resolve_names):
        return
    has_tainted_return = any(
        tokens[i].value == "return"
        and _js_span_is_port_tainted(
            tokens,
            i + 1,
            _js_find_stmt_end(tokens, i + 1, body_close, brackets),
            port_vars,
        )
        for i in range(body_open + 1, body_close)
    )
    if not has_tainted_return:
        excluded.append((body_open, body_close + 1))


def _js_is_zero_literal(tok: Token) -> bool:
    """Return True if tok is a JS numeric literal equal to zero (0, 0x0, 0b0, 0o0, 0_0, 0.0)."""
    if tok.kind != "number":
        return False
    cleaned = tok.value.replace("_", "").lower().rstrip("n")
    if not cleaned:
        return False
    try:
        if cleaned.startswith(("0x", "0b", "0o")):
            return int(cleaned, 0) == 0
        return float(cleaned) == 0.0
    except ValueError:
        return False


def _js_object_prop_name(tok: Token) -> str | None:
    """Return the property name for an unquoted or quoted JS object key."""
    if tok.kind == "ident":
        return tok.value
    if tok.kind == "string":
        return _decode_js_string_literal(tok.value)
    return None


def _js_expr_is_zero(tokens: Sequence[Token], start: int, end: int, zero_vars: set[str]) -> bool:
    """Return True if [start, end) is a single zero literal or zero-bound variable."""
    if start + 1 != end:
        return False
    tok = tokens[start]
    return _js_is_zero_literal(tok) or (tok.kind == "ident" and tok.value in zero_vars)


def _js_object_is_zero_port(
    tokens: Sequence[Token],
    open_br: int,
    close_br: int,
    brackets: dict[int, int],
    zero_vars: set[str],
    *,
    allow_omitted_port: bool,
) -> bool:
    """Return True if an object literal binds port 0 (explicitly or via omitted port)."""
    has_port = False
    port_is_zero = False
    has_non_tcp_target = False
    for p_start, p_end in _js_split_top_level(tokens, open_br + 1, close_br, brackets):
        if p_start + 1 == p_end and tokens[p_start].kind == "ident":
            key = tokens[p_start].value
            if key == "port":
                has_port = True
                port_is_zero = "port" in zero_vars
            elif key in JS_NON_TCP_LISTEN_KEYS:
                has_non_tcp_target = True
        elif p_start + 2 < p_end and tokens[p_start + 1].value == ":":
            key = _js_object_prop_name(tokens[p_start])
            if key == "port":
                has_port = True
                port_is_zero = _js_expr_is_zero(tokens, p_start + 2, p_end, zero_vars)
            elif key in JS_NON_TCP_LISTEN_KEYS:
                has_non_tcp_target = True
    if has_port:
        return port_is_zero
    return allow_omitted_port and not has_non_tcp_target


def _js_arg_is_zero_port(
    tokens: Sequence[Token],
    arg_start: int,
    arg_end: int,
    brackets: dict[int, int],
    *,
    zero_vars: set[str],
    zero_opts_vars: set[str],
    allow_omitted_port: bool,
) -> bool:
    """Return True if an argument is literal/var 0 or a zero-port options object."""
    if arg_start + 1 == arg_end:
        tok = tokens[arg_start]
        if _js_is_zero_literal(tok):
            return True
        return tok.kind == "ident" and (tok.value in zero_vars or tok.value in zero_opts_vars)
    if tokens[arg_start].value == "{" and arg_start in brackets and brackets[arg_start] == arg_end - 1:
        return _js_object_is_zero_port(
            tokens,
            arg_start,
            brackets[arg_start],
            brackets,
            zero_vars,
            allow_omitted_port=allow_omitted_port,
        )
    return False


def _js_arg_is_callback(tokens: Sequence[Token], arg_start: int, arg_end: int, brackets: dict[int, int]) -> bool:
    """Return True if an argument is a function/arrow callback literal."""
    if arg_start >= arg_end:
        return False
    cur = arg_start + 1 if tokens[arg_start].value == "async" else arg_start
    if cur < arg_end and tokens[cur].value == "function":
        return True
    if cur < arg_end and tokens[cur].value == "(" and cur in brackets:
        after = brackets[cur] + 1
        return after < arg_end and tokens[after].value == "=>"
    return cur + 1 < arg_end and tokens[cur].kind == "ident" and tokens[cur + 1].value == "=>"


def _js_has_chained_address(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> bool:
    """Return True if '.address(' is chained on the same statement after start."""
    stmt_end = _js_find_stmt_end(tokens, start, end, brackets)
    cur = start
    while cur < stmt_end:
        if (
            tokens[cur].value in {".", "?."}
            and cur + 2 < stmt_end
            and tokens[cur + 1].value == "address"
            and tokens[cur + 2].value == "("
        ):
            return True
        cur = brackets[cur] + 1 if cur in brackets else cur + 1
    return False


def _js_lhs_var_before_eq(tokens: Sequence[Token], eq_idx: int, start: int, rev_brackets: dict[int, int]) -> str | None:
    """Return the declared or assigned identifier preceding '=' on the same statement."""
    decl = eq_idx - 1
    while decl >= start and tokens[decl].value not in {";", "{", "}"}:
        if decl in rev_brackets and rev_brackets[decl] >= start:
            decl = rev_brackets[decl] - 1
            continue
        if tokens[decl].value in {"const", "let", "var"}:
            if decl + 1 < eq_idx and tokens[decl + 1].kind == "ident":
                return tokens[decl + 1].value
            return None
        decl -= 1
    if eq_idx - 1 >= start and tokens[eq_idx - 1].kind == "ident":
        return tokens[eq_idx - 1].value
    return None


def _js_find_receiver_var(
    tokens: Sequence[Token],
    dot_idx: int,
    start: int,
    rev_brackets: dict[int, int],
    *,
    allow_lhs_assignment: bool,
) -> str | None:
    """Return the variable name bound by '<var>.listen(...)' or 'const <var> [: T] = createServer().listen(...)'."""
    if dot_idx > start and tokens[dot_idx - 1].kind == "ident":
        name = tokens[dot_idx - 1].value
        return None if name == "this" else name
    if not allow_lhs_assignment:
        return None
    scan = dot_idx - 1
    while scan >= start and tokens[scan].value not in {";", "{", "}"}:
        if scan in rev_brackets and rev_brackets[scan] >= start:
            scan = rev_brackets[scan] - 1
            continue
        if tokens[scan].value == "=":
            return _js_lhs_var_before_eq(tokens, scan, start, rev_brackets)
        scan -= 1
    return None


def _js_collect_bind_helpers(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Collect local zero-number vars, zero-port option vars, omitted-port option vars, and dgram socket vars."""
    zero_vars: set[str] = set()
    zero_opts_vars: set[str] = set()
    omitted_opts_vars: set[str] = set()
    dgram_vars: set[str] = set()
    idx = start
    while idx + 2 < end:
        name: str | None = None
        eq = -1
        if tokens[idx].value in {"const", "let", "var"} and tokens[idx + 1].kind == "ident":
            name = tokens[idx + 1].value
            eq = idx + 2
            if eq < end and tokens[eq].value == ":":
                eq = _js_skip_return_type(tokens, eq, end, brackets, stop_tokens=frozenset({"=", ";"}))
        elif tokens[idx].kind == "ident" and tokens[idx + 1].value == "=":
            name = tokens[idx].value
            eq = idx + 1
        if name is not None and eq < end and tokens[eq].value == "=":
            rhs_start = eq + 1
            rhs_end = _js_find_stmt_end(tokens, rhs_start, end, brackets)
            expr_end = rhs_end
            while expr_end > rhs_start and tokens[expr_end - 1].value == ";":
                expr_end -= 1
            if _js_expr_is_zero(tokens, rhs_start, expr_end, zero_vars):
                zero_vars.add(name)
            elif rhs_start < expr_end and tokens[rhs_start].value == "{" and rhs_start in brackets:
                if brackets[rhs_start] == expr_end - 1:
                    if _js_object_is_zero_port(
                        tokens,
                        rhs_start,
                        brackets[rhs_start],
                        brackets,
                        zero_vars,
                        allow_omitted_port=False,
                    ):
                        zero_opts_vars.add(name)
                    elif _js_object_is_zero_port(
                        tokens,
                        rhs_start,
                        brackets[rhs_start],
                        brackets,
                        zero_vars,
                        allow_omitted_port=True,
                    ):
                        omitted_opts_vars.add(name)
            elif any(
                tokens[i].kind == "ident"
                and tokens[i].value == "createSocket"
                and i + 1 < expr_end
                and tokens[i + 1].value == "("
                for i in range(rhs_start, expr_end)
            ):
                dgram_vars.add(name)
            idx = rhs_start
            continue
        idx += 1
    return zero_vars, zero_opts_vars, omitted_opts_vars, dgram_vars


def _js_recv_is_dgram_socket(
    tokens: Sequence[Token],
    dot_idx: int,
    start: int,
    rev_brackets: dict[int, int],
    dgram_vars: set[str],
) -> bool:
    """Return True if the receiver of .bind(...) is a dgram socket variable or createSocket() chain."""
    if dot_idx > start and tokens[dot_idx - 1].kind == "ident" and tokens[dot_idx - 1].value in dgram_vars:
        return True
    recv_start = _expr_receiver_start(tokens, dot_idx, start, rev_brackets, JS_RECV_STOP)
    return any(
        tokens[i].kind == "ident"
        and tokens[i].value == "createSocket"
        and i + 1 < dot_idx
        and tokens[i + 1].value == "("
        for i in range(recv_start, dot_idx)
    )


def _js_detect_binds(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> tuple[bool, int | None, set[str]]:
    """Detect ephemeral .listen(...) / .bind(...) calls and collect bound server/socket vars."""
    zero_vars, zero_opts_vars, omitted_opts_vars, dgram_vars = _js_collect_bind_helpers(tokens, start, end, brackets)
    listen_opts_vars = zero_opts_vars | omitted_opts_vars
    has_bind = False
    bind_line: int | None = None
    bound_vars: set[str] = set()
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start + 1, end - 1):
        if tokens[idx - 1].value not in {".", "?."} or tokens[idx].kind != "ident":
            continue
        method = tokens[idx].value
        if method not in {"listen", "bind"} or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
            continue
        open_p = idx + 1
        close_p = brackets[open_p]
        args = _js_split_top_level(tokens, open_p + 1, close_p, brackets)
        is_ephemeral = False
        if method == "listen":
            is_ephemeral = (
                not args
                or _js_arg_is_zero_port(
                    tokens,
                    args[0][0],
                    args[0][1],
                    brackets,
                    zero_vars=zero_vars,
                    zero_opts_vars=listen_opts_vars,
                    allow_omitted_port=True,
                )
                or _js_arg_is_callback(tokens, args[0][0], args[0][1], brackets)
            )
        elif args and _js_arg_is_zero_port(
            tokens,
            args[0][0],
            args[0][1],
            brackets,
            zero_vars=zero_vars,
            zero_opts_vars=zero_opts_vars,
            allow_omitted_port=False,
        ):
            is_ephemeral = True
        elif _js_recv_is_dgram_socket(tokens, idx - 1, start, rev_brackets, dgram_vars):
            is_ephemeral = not args or _js_arg_is_callback(tokens, args[0][0], args[0][1], brackets)
        if is_ephemeral:
            has_bind = True
            bind_line = bind_line or tokens[idx].line
            chained_addr = _js_has_chained_address(tokens, close_p + 1, end, brackets)
            recv = _js_find_receiver_var(
                tokens,
                idx - 1,
                start,
                rev_brackets,
                allow_lhs_assignment=not chained_addr,
            )
            if recv is not None:
                bound_vars.add(recv)
    return has_bind, bind_line, bound_vars


def _js_span_is_port_tainted(tokens: Sequence[Token], start: int, end: int, port_vars: set[str]) -> bool:
    """Return True if a token slice reads .address()/.port or references a port-tainted variable."""
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "ident" and tok.value in port_vars:
            return True
        if idx > start and tokens[idx - 1].value in {".", "?."} and tok.kind == "ident":
            if tok.value == "port":
                return True
            if tok.value == "address" and idx + 1 < end and tokens[idx + 1].value == "(":
                return True
    return False


def _expr_receiver_start(
    tokens: Sequence[Token],
    dot_idx: int,
    start: int,
    rev_brackets: dict[int, int],
    stop_tokens: frozenset[str],
) -> int:
    """Walk backwards from a dot operator to the start of its receiver expression."""
    cur = dot_idx - 1
    while cur >= start:
        if cur in rev_brackets and rev_brackets[cur] >= start:
            cur = rev_brackets[cur] - 1
            continue
        if tokens[cur].value in stop_tokens:
            return cur + 1
        cur -= 1
    return start


def _js_is_pure_port_derivation(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    port_vars: set[str],
) -> bool:
    """Return True if a JS/TS expression derives a port/address without calling non-pure functions."""
    if not _js_span_is_port_tainted(tokens, start, end, port_vars):
        return False
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start, end):
        if tokens[idx].kind != "ident":
            continue
        call_open = _js_skip_generics(tokens, idx + 1, end)
        if call_open < end and tokens[call_open].value == "?.":
            call_open += 1
        if call_open >= end or tokens[call_open].value != "(" or call_open not in brackets:
            continue
        if tokens[idx].value in JS_PURE_PORT_CALLS:
            continue
        close_p = min(brackets[call_open], end)
        if _js_span_is_port_tainted(tokens, call_open + 1, close_p, port_vars):
            return False
        if idx > start and tokens[idx - 1].value in {".", "?."}:
            recv_start = _expr_receiver_start(tokens, idx - 1, start, rev_brackets, JS_RECV_STOP)
            if _js_span_is_port_tainted(tokens, recv_start, idx - 1, port_vars):
                return False
    return True


def _js_collect_destructured_names(tokens: Sequence[Token], open_br: int, close_br: int) -> set[str]:
    """Collect variable names bound by '{ port }' or '{ port: p }' destructuring."""
    names: set[str] = set()
    idx = open_br + 1
    while idx < close_br:
        if tokens[idx].kind == "ident":
            if idx + 2 < close_br and tokens[idx + 1].value == ":" and tokens[idx + 2].kind == "ident":
                names.add(tokens[idx + 2].value)
                idx += 3
                continue
            names.add(tokens[idx].value)
        idx += 1
    return names


def _js_address_call_owner(
    tokens: Sequence[Token],
    dot_idx: int,
    start: int,
    rev_brackets: dict[int, int],
    bound_vars: set[str],
) -> str | None:
    """Return the bound server variable owning a '<expr>.address()' call, or None if anonymous."""
    if dot_idx > start and tokens[dot_idx - 1].kind == "ident" and tokens[dot_idx - 1].value in bound_vars:
        return tokens[dot_idx - 1].value
    recv_start = _expr_receiver_start(tokens, dot_idx, start, rev_brackets, JS_RECV_STOP)
    while recv_start < dot_idx and tokens[recv_start].value == "(":
        recv_start += 1
    if recv_start < dot_idx and tokens[recv_start].kind == "ident" and tokens[recv_start].value in bound_vars:
        return tokens[recv_start].value
    return None


def _js_span_port_owners(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    port_owners: dict[str, set[str | None]],
) -> set[str | None]:
    """Collect the set of bound server variable names (or None) owning port values in [start, end)."""
    owners: set[str | None] = set()
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "ident" and tok.value in port_owners:
            owners.update(port_owners[tok.value])
        if idx > start and tokens[idx - 1].value in {".", "?."} and tok.kind == "ident":
            if tok.value == "address" and idx + 1 < end and tokens[idx + 1].value == "(":
                owners.add(_js_address_call_owner(tokens, idx - 1, start, rev_brackets, bound_vars))
            elif tok.value == "port":
                recv_start = _expr_receiver_start(tokens, idx - 1, start, rev_brackets, JS_RECV_STOP)
                if not _js_span_is_port_tainted(tokens, recv_start, idx - 1, set(port_owners)):
                    owners.add(None)
    return owners


def _js_propagate_port_pass(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    port_vars: set[str],
    port_owners: dict[str, set[str | None]],
) -> None:
    """Run one pass of JS/TS port-taint and owner propagation across pure port derivations."""
    idx = start
    while idx + 2 < end:
        if tokens[idx].value in {"const", "let", "var"}:
            lhs_start = idx + 1
            eq_idx = lhs_start
            while eq_idx < end and tokens[eq_idx].value not in {"=", ";"}:
                eq_idx = brackets[eq_idx] + 1 if eq_idx in brackets else eq_idx + 1
            if eq_idx < end and tokens[eq_idx].value == "=":
                rhs_end = _js_find_stmt_end(tokens, eq_idx + 1, end, brackets)
                if _js_is_pure_port_derivation(tokens, eq_idx + 1, rhs_end, brackets, port_vars):
                    owners = _js_span_port_owners(
                        tokens,
                        eq_idx + 1,
                        rhs_end,
                        brackets,
                        bound_vars=bound_vars,
                        port_owners=port_owners,
                    )
                    if tokens[lhs_start].kind == "ident":
                        var_name = tokens[lhs_start].value
                        port_vars.add(var_name)
                        port_owners.setdefault(var_name, set()).update(owners or {None})
                    elif tokens[lhs_start].value == "{" and lhs_start in brackets:
                        for var_name in _js_collect_destructured_names(tokens, lhs_start, brackets[lhs_start]):
                            port_vars.add(var_name)
                            port_owners.setdefault(var_name, set()).update(owners or {None})
                idx = eq_idx + 1
                continue
        elif tokens[idx].kind == "ident" and tokens[idx + 1].value == "=":
            rhs_end = _js_find_stmt_end(tokens, idx + 2, end, brackets)
            if _js_is_pure_port_derivation(tokens, idx + 2, rhs_end, brackets, port_vars):
                owners = _js_span_port_owners(
                    tokens,
                    idx + 2,
                    rhs_end,
                    brackets,
                    bound_vars=bound_vars,
                    port_owners=port_owners,
                )
                var_name = tokens[idx].value
                port_vars.add(var_name)
                port_owners.setdefault(var_name, set()).update(owners or {None})
            idx += 2
            continue
        idx += 1


def _js_collect_port_vars(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bound_vars: set[str],
) -> tuple[bool, set[str], dict[str, set[str | None]]]:
    """Detect .address() / .port reads and propagate local port-tainted variables and server owners."""
    has_read = any(
        tokens[idx - 1].value in {".", "?."}
        and tokens[idx].kind == "ident"
        and (
            tokens[idx].value == "port"
            or (tokens[idx].value == "address" and idx + 1 < end and tokens[idx + 1].value == "(")
        )
        for idx in range(start + 1, end)
    )
    if not has_read:
        return False, set(), {}

    port_vars: set[str] = set()
    port_owners: dict[str, set[str | None]] = {}
    for _ in range(2):
        _js_propagate_port_pass(
            tokens,
            start,
            end,
            brackets,
            bound_vars=bound_vars,
            port_vars=port_vars,
            port_owners=port_owners,
        )
    return True, port_vars, port_owners


def _js_collect_closed_bound_vars(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    excluded: Sequence[tuple[int, int]],
    reject_names: set[str],
    resolve_names: set[str],
) -> set[str | None]:
    """Collect server/socket receivers actively closed in the allocation flow (None for this/anonymous)."""
    closed: set[str | None] = set()
    for idx in range(start + 1, end - 1):
        if tokens[idx].value != "close" or tokens[idx - 1].value not in {".", "?."} or tokens[idx + 1].value != "(":
            continue
        if _js_in_ranges(idx, excluded) or (idx + 1) not in brackets:
            continue
        recv = tokens[idx - 2].value if idx >= start + 2 and tokens[idx - 2].kind == "ident" else None
        if bound_vars and recv is not None and recv not in bound_vars and recv != "this":
            continue
        open_p = idx + 1
        close_p = brackets[open_p]
        has_reject = _js_span_has_call(tokens, open_p + 1, close_p, reject_names) or any(
            tokens[i].value == "throw" for i in range(open_p + 1, close_p)
        )
        has_resolve = _js_span_has_call(tokens, open_p + 1, close_p, resolve_names)
        if has_reject and not has_resolve:
            continue
        closed.add(None if recv in {None, "this"} else recv)
    return closed


def _js_owners_match_closed(owners: set[str | None], closed_bound_vars: set[str | None]) -> bool:
    """Return True when the port owners intersect the actively closed server receivers."""
    if not owners or not closed_bound_vars:
        return False
    if None in owners or None in closed_bound_vars:
        return True
    return bool(owners & closed_bound_vars)


def _js_closure_has_cleanup(
    tokens: Sequence[Token],
    start: int,
    end: int,
    bound_vars: set[str],
) -> bool:
    """Return True if a closure body closes or references a bound server/socket."""
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind != "ident":
            continue
        if tok.value in bound_vars:
            return True
        if tok.value in JS_SHUTDOWN_NAMES and idx + 1 < end and tokens[idx + 1].value == "(":
            return True
    return False


def _js_expr_keeps_server_alive(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    bound_vars: set[str],
) -> bool:
    """Return True if a returned/resolved expression exposes a bound server or cleanup closure."""
    if start < end and tokens[start].value in {"{", "["} and start in brackets:
        for c_start, c_end in _js_find_closures_in_container(tokens, start, brackets[start], brackets):
            if _js_closure_has_cleanup(tokens, c_start, c_end, bound_vars):
                return True
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind != "ident":
            continue
        next_val = tokens[idx + 1].value if idx + 1 < end else ""
        prev_val = tokens[idx - 1].value if idx > start else ""
        if tok.value in bound_vars and next_val not in {".", "?."} and prev_val not in {".", "?."}:
            return True
        if tok.value in JS_SHUTDOWN_NAMES and prev_val in {"{", ",", "async"} and next_val in {":", "(", ",", "}"}:
            return True
    return False


def _js_handoff_expr_matches(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    port_vars: set[str],
    port_owners: dict[str, set[str | None]],
    closed_bound_vars: set[str | None],
    check_keepalive: bool,
) -> bool:
    """Return True if [start, end) hands off a port owned by a closed server without keeping it alive."""
    if not _js_is_pure_port_derivation(tokens, start, end, brackets, port_vars):
        return False
    if check_keepalive and _js_expr_keeps_server_alive(tokens, start, end, brackets, bound_vars):
        return False
    owners = _js_span_port_owners(
        tokens,
        start,
        end,
        brackets,
        bound_vars=bound_vars,
        port_owners=port_owners,
    )
    return _js_owners_match_closed(owners, closed_bound_vars)


def _js_has_handoff(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    port_vars: set[str],
    port_owners: dict[str, set[str | None]],
    closed_bound_vars: set[str | None],
    excluded: Sequence[tuple[int, int]],
    resolve_names: set[str],
    inline_script: bool,
) -> bool:
    """Return True if a JS/TS scope hands back a closed server's port without keeping the server open."""
    for idx in range(start, end):
        if _js_in_ranges(idx, excluded):
            continue
        tok = tokens[idx]
        if tok.value == "return":
            ret_end = _js_find_stmt_end(tokens, idx + 1, end, brackets)
            if _js_handoff_expr_matches(
                tokens,
                idx + 1,
                ret_end,
                brackets,
                bound_vars=bound_vars,
                port_vars=port_vars,
                port_owners=port_owners,
                closed_bound_vars=closed_bound_vars,
                check_keepalive=True,
            ):
                return True
        elif tok.kind == "ident" and tok.value in resolve_names and idx + 1 < end and tokens[idx + 1].value == "(":
            if (idx + 1) in brackets and _js_handoff_expr_matches(
                tokens,
                idx + 2,
                brackets[idx + 1],
                brackets,
                bound_vars=bound_vars,
                port_vars=port_vars,
                port_owners=port_owners,
                closed_bound_vars=closed_bound_vars,
                check_keepalive=True,
            ):
                return True
        elif inline_script and _js_is_stdout_call(
            tokens,
            idx,
            start=start,
            end=end,
            brackets=brackets,
            bound_vars=bound_vars,
            port_vars=port_vars,
            port_owners=port_owners,
            closed_bound_vars=closed_bound_vars,
        ):
            return True
    return False


def _js_is_stdout_call(
    tokens: Sequence[Token],
    idx: int,
    *,
    start: int,
    end: int,
    brackets: dict[int, int],
    bound_vars: set[str],
    port_vars: set[str],
    port_owners: dict[str, set[str | None]],
    closed_bound_vars: set[str | None],
) -> bool:
    """Return True if idx is console.log(<port>) or process.stdout.write(<port>)."""
    if idx + 1 >= end or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
        return False
    is_console_log = (
        tokens[idx].value == "log"
        and idx >= start + 2
        and tokens[idx - 1].value == "."
        and tokens[idx - 2].value == "console"
    )
    is_stdout_write = (
        tokens[idx].value == "write"
        and idx >= start + 2
        and tokens[idx - 1].value == "."
        and tokens[idx - 2].value == "stdout"
    )
    if not (is_console_log or is_stdout_write):
        return False
    return _js_handoff_expr_matches(
        tokens,
        idx + 2,
        brackets[idx + 1],
        brackets,
        bound_vars=bound_vars,
        port_vars=port_vars,
        port_owners=port_owners,
        closed_bound_vars=closed_bound_vars,
        check_keepalive=False,
    )


def _js_module_has_client_or_server_work(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> bool:
    """Return True if a module script performs client/server work rather than acting as a port probe."""
    for idx in range(start, end - 1):
        if tokens[idx].kind != "ident" or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
            continue
        name = tokens[idx].value
        if name in {"fetch", "spawn"}:
            return True
        if (
            name in {"get", "request"}
            and idx >= start + 2
            and tokens[idx - 1].value == "."
            and tokens[idx - 2].value in {"http", "https"}
        ):
            return True
        if name == "createServer":
            args = _js_split_top_level(tokens, idx + 2, brackets[idx + 1], brackets)
            if any(
                _js_arg_is_callback(tokens, a_start, a_end, brackets)
                or (a_start + 1 == a_end and tokens[a_start].kind == "ident")
                for a_start, a_end in args
            ):
                return True
    return False


def _analyze_js_tokens(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    inline_script: bool,
    is_expression_body: bool = False,
) -> int | None:
    """Analyse a JS/TS token range and return the bind line if a violation is found."""
    has_bind, bind_line, bound_vars = _js_detect_binds(tokens, start, end, brackets)
    if not has_bind:
        return None
    has_port_read, port_vars, port_owners = _js_collect_port_vars(tokens, start, end, brackets, bound_vars)
    if not has_port_read:
        return None
    resolve_names, reject_names = _js_collect_promise_params(
        tokens,
        start,
        end,
        brackets,
        is_expression_body=is_expression_body,
    )
    close_excluded, handoff_excluded = _js_collect_excluded_ranges(
        tokens,
        start,
        end,
        brackets,
        reject_names=reject_names,
        resolve_names=resolve_names,
        port_vars=port_vars,
    )
    closed_bound_vars = _js_collect_closed_bound_vars(
        tokens,
        start,
        end,
        brackets,
        bound_vars=bound_vars,
        excluded=close_excluded,
        reject_names=reject_names,
        resolve_names=resolve_names,
    )
    if not closed_bound_vars:
        return None
    if not _js_has_handoff(
        tokens,
        start,
        end,
        brackets,
        bound_vars=bound_vars,
        port_vars=port_vars,
        port_owners=port_owners,
        closed_bound_vars=closed_bound_vars,
        excluded=handoff_excluded,
        resolve_names=resolve_names,
        inline_script=inline_script,
    ):
        return None
    return bind_line


def _analyze_js_scope(
    rel_path: str,
    scope: _JsScope,
    tokens: Sequence[Token],
    brackets: dict[int, int],
    base_bindings: _JsStringBindings,
) -> Finding | None:
    """Analyse one JS/TS scope for inline node -e scripts and direct port-reuse flows."""
    if scope.excluded_spans:
        scope_tokens = _js_uncovered_tokens(tokens, scope.start, scope.end, scope.excluded_spans)
        scope_brackets = _build_bracket_map(scope_tokens)
        s_start, s_end = 0, len(scope_tokens)
    else:
        scope_tokens, scope_brackets = tokens, brackets
        s_start, s_end = scope.start, scope.end

    for call_line, script in _extract_inline_node_scripts(
        scope_tokens,
        s_start,
        s_end,
        scope_brackets,
        base_bindings=base_bindings,
    ):
        sub_tokens = tokenize_js_ts(script)
        sub_brackets = _build_bracket_map(sub_tokens)
        if _analyze_js_tokens(sub_tokens, 0, len(sub_tokens), sub_brackets, inline_script=True) is not None:
            return Finding(
                rel_path=rel_path,
                line=scope.line if not scope.is_module else call_line,
                symbol=scope.symbol,
                language=Language.JS_TS,
                detail="spawns inline node script that binds port 0, closes socket, and prints port",
            )
    allow_stdout = scope.is_module and not _js_module_has_client_or_server_work(
        scope_tokens,
        s_start,
        s_end,
        scope_brackets,
    )
    bind_line = _analyze_js_tokens(
        scope_tokens,
        s_start,
        s_end,
        scope_brackets,
        inline_script=allow_stdout,
        is_expression_body=scope.is_expression_body,
    )
    if bind_line is None:
        return None
    return Finding(
        rel_path=rel_path,
        line=scope.line if not scope.is_module else bind_line,
        symbol=scope.symbol,
        language=Language.JS_TS,
        detail="binds port 0, closes socket/server, and hands back the port",
    )


def analyze_js_ts(rel_path: str, source: str) -> list[Finding]:
    """Analyse a JS/TS source file for ephemeral port-reuse violations."""
    if "listen" not in source and "bind" not in source:
        return []
    tokens = tokenize_js_ts(source)
    brackets = _build_bracket_map(tokens)
    scopes, covered = _extract_js_scopes_in_range(tokens, 0, len(tokens), brackets, collect_module_spans=True)
    module_tokens = _js_uncovered_tokens(tokens, 0, len(tokens), covered)
    module_brackets = _build_bracket_map(module_tokens) if module_tokens else {}
    module_bindings = (
        _js_collect_local_strings(module_tokens, 0, len(module_tokens), module_brackets)
        if module_tokens
        else _JsStringBindings()
    )

    findings: list[Finding] = []
    for scope in scopes:
        if scope.is_module:
            finding = _analyze_js_scope(rel_path, scope, module_tokens, module_brackets, module_bindings)
        else:
            finding = _analyze_js_scope(rel_path, scope, tokens, brackets, module_bindings)
        if finding is not None:
            findings.append(finding)
    return findings


GO_PURE_PORT_CALLS: frozenset[str] = frozenset(
    {
        "Addr",
        "LocalAddr",
        "String",
        "SplitHostPort",
        "JoinHostPort",
        "Itoa",
        "Atoi",
        "FormatInt",
        "FormatUint",
        "Sprintf",
        "Sprint",
        "int",
        "int32",
        "int64",
        "uint",
        "uint16",
        "uint32",
        "uint64",
        "string",
    },
)
GO_TYPE_KEYWORDS: frozenset[str] = frozenset({"chan", "func", "interface", "map", "struct"})
GO_FATAL_HELPERS: frozenset[str] = frozenset({"Fatal", "Fatalf", "FailNow", "panic"})
GO_ERROR_INDICATORS: frozenset[str] = frozenset({"nil", "err", "Errorf", "InvalidInputError", "false"})
GO_CONTINUATION_TOKENS: frozenset[str] = frozenset(
    {
        ",",
        "+",
        "-",
        "*",
        "/",
        "%",
        "&",
        "|",
        "^",
        ".",
        ":",
        ":=",
        "=",
        "==",
        "!=",
        "<",
        ">",
        "<=",
        ">=",
        "&&",
        "||",
        "<-",
    },
)
GO_RECV_STOP: frozenset[str] = frozenset(
    {
        ",",
        ";",
        ":=",
        "=",
        "+",
        "-",
        "*",
        "/",
        "%",
        "&",
        "|",
        "^",
        ":",
        "&&",
        "||",
        "==",
        "!=",
        "<",
        ">",
        "<=",
        ">=",
        "!",
        "<-",
        "(",
        "[",
        "{",
        "return",
        "defer",
        "go",
    },
)


@dataclass(frozen=True, slots=True)
class _GoFunc:
    """Extracted Go function, method, package func-var, or helper closure."""

    symbol: str
    line: int
    ret_tokens: list[Token]
    body_tokens: list[Token]


def _go_parse_func_literal(
    tokens: Sequence[Token],
    func_idx: int,
    limit: int,
    brackets: dict[int, int],
) -> tuple[list[Token], list[Token], int] | None:
    """Parse 'func(...) RetType { ... }' starting at func_idx, returning (ret, body, next_idx)."""
    if (
        func_idx + 1 >= limit
        or tokens[func_idx].value != "func"
        or tokens[func_idx + 1].value != "("
        or (func_idx + 1) not in brackets
    ):
        return None
    ret_start = brackets[func_idx + 1] + 1
    body_open = ret_start
    while body_open < limit and tokens[body_open].value not in {"{", ";"}:
        body_open = brackets[body_open] + 1 if body_open in brackets else body_open + 1
    if body_open >= limit or tokens[body_open].value != "{" or body_open not in brackets:
        return None
    body_close = brackets[body_open]
    return list(tokens[ret_start:body_open]), list(tokens[body_open + 1 : body_close]), body_close + 1


def _go_extract_var_func_in_range(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
) -> list[_GoFunc]:
    """Extract 'name [Type] = func(...) Ret { ... }' bindings inside a var block or statement."""
    funcs: list[_GoFunc] = []
    idx = start
    while idx < end:
        if tokens[idx].kind == "ident" and tokens[idx].value not in {"var", "const"}:
            name = tokens[idx].value
            line = tokens[idx].line
            eq = idx + 1
            while eq < end and tokens[eq].value not in {"=", ";"}:
                if tokens[eq].line > tokens[eq - 1].line and tokens[eq - 1].value not in GO_CONTINUATION_TOKENS:
                    break
                eq = brackets[eq] + 1 if eq in brackets else eq + 1
            if eq < end and tokens[eq].value == "=":
                parsed = _go_parse_func_literal(tokens, eq + 1, end, brackets)
                if parsed is not None:
                    ret_toks, body_toks, nxt = parsed
                    funcs.append(_GoFunc(symbol=name, line=line, ret_tokens=ret_toks, body_tokens=body_toks))
                    idx = nxt
                    continue
        idx = brackets[idx] + 1 if idx in brackets else idx + 1
    return funcs


def _go_extract_helper_closures(fn: _GoFunc) -> list[_GoFunc]:
    """Extract named non-void helper closures inside a Go function body."""
    body = fn.body_tokens
    brackets = _build_bracket_map(body)
    helpers: list[_GoFunc] = []
    idx = 0
    n = len(body)
    while idx < n:
        if body[idx].value == "func":
            parsed = _go_parse_func_literal(body, idx, n, brackets)
            if parsed is not None:
                ret_toks, body_toks, nxt = parsed
                if ret_toks and idx >= 2 and body[idx - 1].value in {":=", "="}:
                    lhs_start = _go_find_lhs_start(body, idx - 1)
                    lhs_vars = _go_extract_lhs_vars(body, lhs_start, idx - 1)
                    if lhs_vars and lhs_vars[0] not in {None, "_"}:
                        helpers.append(
                            _GoFunc(
                                symbol=f"{fn.symbol}.{lhs_vars[0]}",
                                line=body[idx].line,
                                ret_tokens=ret_toks,
                                body_tokens=body_toks,
                            ),
                        )
                idx = nxt
                continue
        idx += 1
    return helpers


def _go_parse_top_level_func(
    tokens: Sequence[Token],
    idx: int,
    brackets: dict[int, int],
) -> tuple[_GoFunc | None, int]:
    """Parse one top-level Go function or method declaration starting at 'func'."""
    n = len(tokens)
    fn_line = tokens[idx].line
    cur = idx + 1
    recv_type = ""
    if cur < n and tokens[cur].value == "(" and cur in brackets:
        recv_end = brackets[cur]
        idents = [t.value for t in tokens[cur + 1 : recv_end] if t.kind == "ident"]
        if idents:
            recv_type = idents[-1]
        cur = recv_end + 1
    if cur >= n or tokens[cur].kind != "ident":
        return None, cur + 1
    fn_name = tokens[cur].value
    cur += 1
    if cur < n and tokens[cur].value == "[" and cur in brackets:
        cur = brackets[cur] + 1
    if cur >= n or tokens[cur].value != "(" or cur not in brackets:
        return None, cur + 1
    ret_start = brackets[cur] + 1
    body_open = ret_start
    while body_open < n and tokens[body_open].value != "{":
        body_open = brackets[body_open] + 1 if body_open in brackets else body_open + 1
    if body_open >= n or body_open not in brackets:
        return None, body_open + 1
    body_close = brackets[body_open]
    symbol = f"{recv_type}.{fn_name}" if recv_type else fn_name
    fn = _GoFunc(
        symbol=symbol,
        line=fn_line,
        ret_tokens=list(tokens[ret_start:body_open]),
        body_tokens=list(tokens[body_open + 1 : body_close]),
    )
    return fn, body_close + 1


def _extract_go_funcs(tokens: Sequence[Token], brackets: dict[int, int]) -> list[_GoFunc]:
    """Extract top-level Go functions, methods, package func vars, and nested helper closures."""
    funcs: list[_GoFunc] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        if tokens[idx].value == "var":
            if idx + 1 < n and tokens[idx + 1].value == "(" and (idx + 1) in brackets:
                close_p = brackets[idx + 1]
                funcs.extend(_go_extract_var_func_in_range(tokens, idx + 2, close_p, brackets))
                idx = close_p + 1
                continue
            stmt_end = _go_find_stmt_end(tokens, idx + 1, brackets)
            funcs.extend(_go_extract_var_func_in_range(tokens, idx + 1, stmt_end, brackets))
            idx = stmt_end
            continue
        if tokens[idx].value != "func":
            idx = brackets[idx] + 1 if idx in brackets else idx + 1
            continue
        fn, idx = _go_parse_top_level_func(tokens, idx, brackets)
        if fn is not None:
            funcs.append(fn)
            funcs.extend(_go_extract_helper_closures(fn))
    return funcs


def _go_filter_closures(body: Sequence[Token]) -> tuple[list[Token], set[int]]:
    """Inline 'defer func() { ... }()' bodies and strip non-defer nested closure bodies.

    Returns (filtered_tokens, deferred_token_indices).
    """
    brackets = _build_bracket_map(body)
    filtered: list[Token] = []
    deferred_indices: set[int] = set()
    idx = 0
    n = len(body)
    while idx < n:
        if body[idx].value == "func" and idx + 1 < n and body[idx + 1].value == "(" and (idx + 1) in brackets:
            is_defer = idx > 0 and body[idx - 1].value == "defer"
            body_open = brackets[idx + 1] + 1
            while body_open < n and body[body_open].value != "{":
                body_open = brackets[body_open] + 1 if body_open in brackets else body_open + 1
            if body_open < n and body_open in brackets:
                body_close = brackets[body_open]
                after = body_close + 1
                is_iife = after < n and body[after].value == "(" and after in brackets
                if is_defer and is_iife:
                    inner, _ = _go_filter_closures(body[body_open + 1 : body_close])
                    base = len(filtered)
                    filtered.extend(inner)
                    deferred_indices.update(range(base, len(filtered)))
                    idx = brackets[after] + 1
                    continue
                idx = body_close + 1
                continue
        filtered.append(body[idx])
        idx += 1
    return filtered, deferred_indices


def _go_parse_named_returns(ret_tokens: Sequence[Token]) -> set[str]:
    """Extract named return variable names from a Go parenthesised return signature."""
    if len(ret_tokens) < 4 or ret_tokens[0].value != "(" or ret_tokens[-1].value != ")":
        return set()
    brackets = _build_bracket_map(ret_tokens)
    parts = [
        ret_tokens[p_start:p_end]
        for p_start, p_end in _js_split_top_level(ret_tokens, 1, len(ret_tokens) - 1, brackets)
    ]
    has_named = any(
        len(part) >= 2
        and part[0].kind == "ident"
        and part[0].value not in GO_TYPE_KEYWORDS
        and part[1].value not in {".", "[", "(", "{"}
        for part in parts
    )
    if not has_named:
        return set()
    return {part[0].value for part in parts if part and part[0].kind == "ident" and part[0].value != "_"}


def _go_find_stmt_end(tokens: Sequence[Token], start: int, brackets: dict[int, int]) -> int:
    """Find the end of a Go expression/statement starting at start, respecting brackets and line continuations."""
    cur = start
    n = len(tokens)
    while cur < n:
        if cur in brackets:
            cur = brackets[cur] + 1
            continue
        tok = tokens[cur]
        if tok.value in {";", "}"}:
            return cur
        if cur > start and tok.line > tokens[cur - 1].line and tokens[cur - 1].value not in GO_CONTINUATION_TOKENS:
            return cur
        cur += 1
    return n


def _go_find_lhs_start(tokens: Sequence[Token], assign_idx: int) -> int:
    """Walk backwards from ':=' or '=' to the start of the Go LHS identifier list."""
    lhs = assign_idx
    while lhs > 0:
        prev = tokens[lhs - 1]
        if prev.value in {";", "{", "}"}:
            break
        if prev.line < tokens[lhs].line and prev.value != ",":
            break
        lhs -= 1
    return lhs


def _go_extract_lhs_vars(tokens: Sequence[Token], lhs_start: int, assign_idx: int) -> list[str | None]:
    """Extract plain LHS variable names for an assignment, returning None for field/index slots."""
    if lhs_start >= assign_idx:
        return []
    if tokens[lhs_start].value in {"var", "const"}:
        cur = lhs_start + 1
        if cur >= assign_idx or tokens[cur].kind != "ident":
            return []
        names: list[str | None] = [tokens[cur].value]
        cur += 1
        while cur + 1 < assign_idx and tokens[cur].value == "," and tokens[cur + 1].kind == "ident":
            names.append(tokens[cur + 1].value)
            cur += 2
        return names
    sub_brackets = _build_bracket_map(tokens[lhs_start:assign_idx])
    shifted = {k + lhs_start: v + lhs_start for k, v in sub_brackets.items()}
    slots: list[str | None] = []
    for s, e in _js_split_top_level(tokens, lhs_start, assign_idx, shifted):
        if s + 1 == e and tokens[s].kind == "ident":
            slots.append(tokens[s].value)
        else:
            slots.append(None)
    return slots


def _go_string_is_zero_port(raw: str) -> bool:
    """Return True if a Go string literal is empty, ends with ':0', or ends with ':'."""
    if len(raw) < 2:
        return False
    inner = raw[1:-1]
    return inner == "" or inner.endswith((":0", ":"))


def _go_string_is_zero_port_arg(raw: str) -> bool:
    """Return True if a Go string literal represents port 0 ('0' or '') for net.JoinHostPort."""
    return len(raw) >= 2 and raw[1:-1] in {"", "0"}


def _go_struct_has_zero_port(
    tokens: Sequence[Token],
    open_br: int,
    close_br: int,
    brackets: dict[int, int],
) -> bool:
    """Return True if a Go TCPAddr/UDPAddr struct literal sets Port: 0 or omits Port."""
    fields = _js_split_top_level(tokens, open_br + 1, close_br, brackets)
    if not fields:
        return True
    has_keyed = any(any(tokens[i].value == ":" for i in range(f_start, f_end)) for f_start, f_end in fields)
    if has_keyed:
        for f_start, f_end in fields:
            if f_start + 2 < f_end and tokens[f_start].value == "Port" and tokens[f_start + 1].value == ":":
                return (
                    f_start + 3 == f_end and tokens[f_start + 2].kind == "number" and tokens[f_start + 2].value == "0"
                )
        return True
    if len(fields) < 2:
        return True
    p_start, p_end = fields[1]
    return p_start + 1 == p_end and tokens[p_start].kind == "number" and tokens[p_start].value == "0"


def _go_join_host_port_is_zero(
    tokens: Sequence[Token],
    open_p: int,
    close_p: int,
    brackets: dict[int, int],
    zero_port_str_vars: set[str],
) -> bool:
    """Return True if net.JoinHostPort(host, port) passes '0', '', or a zero-port var as port."""
    args = _js_split_top_level(tokens, open_p + 1, close_p, brackets)
    if len(args) < 2:
        return False
    p_s, p_e = args[1]
    if p_s + 1 != p_e:
        return False
    ptok = tokens[p_s]
    return (ptok.kind == "string" and _go_string_is_zero_port_arg(ptok.value)) or (
        ptok.kind == "ident" and ptok.value in zero_port_str_vars
    )


def _go_arg_is_zero_addr(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    zero_addr_vars: set[str],
    zero_port_str_vars: set[str],
    allow_nil: bool,
) -> bool:
    """Return True if a Go argument represents an ephemeral port-0 address."""
    if start + 1 == end:
        tok = tokens[start]
        if tok.kind == "string":
            return _go_string_is_zero_port(tok.value)
        if tok.kind == "ident":
            return tok.value in zero_addr_vars or (allow_nil and tok.value == "nil")
    idx = start
    while idx < end:
        tok = tokens[idx]
        if (
            tok.kind == "ident"
            and tok.value == "JoinHostPort"
            and idx + 1 < end
            and tokens[idx + 1].value == "("
            and (idx + 1) in brackets
            and brackets[idx + 1] < end
        ):
            if _go_join_host_port_is_zero(tokens, idx + 1, brackets[idx + 1], brackets, zero_port_str_vars):
                return True
            idx = brackets[idx + 1] + 1
            continue
        if (
            tok.value == "{"
            and idx in brackets
            and brackets[idx] < end
            and idx > start
            and tokens[idx - 1].kind == "ident"
            and tokens[idx - 1].value in {"TCPAddr", "UDPAddr"}
        ):
            if _go_struct_has_zero_port(tokens, idx, brackets[idx], brackets):
                return True
            idx = brackets[idx] + 1
            continue
        if tok.kind == "string" and _go_string_is_zero_port(tok.value):
            return True
        idx += 1
    return False


def _go_record_zero_binding(
    tokens: Sequence[Token],
    lhs_start: int,
    assign_idx: int,
    rhs_end: int,
    brackets: dict[int, int],
    *,
    zero_addr_vars: set[str],
    zero_port_str_vars: set[str],
) -> None:
    """Record zero-port address or zero-port string variable bindings from an assignment."""
    lhs_vars = _go_extract_lhs_vars(tokens, lhs_start, assign_idx)
    if not lhs_vars or lhs_vars[0] in {None, "_"}:
        return
    name = lhs_vars[0]
    if (
        assign_idx + 2 == rhs_end
        and tokens[assign_idx + 1].kind == "string"
        and _go_string_is_zero_port_arg(tokens[assign_idx + 1].value)
    ):
        zero_port_str_vars.add(name)
    if _go_arg_is_zero_addr(
        tokens,
        assign_idx + 1,
        rhs_end,
        brackets,
        zero_addr_vars=zero_addr_vars,
        zero_port_str_vars=zero_port_str_vars,
        allow_nil=False,
    ):
        zero_addr_vars.add(name)


def _go_collect_pkg_zero_bindings(
    tokens: Sequence[Token],
    brackets: dict[int, int],
) -> tuple[set[str], set[str]]:
    """Collect package-level const/var zero-port address and port-string bindings."""
    zero_addr_vars: set[str] = set()
    zero_port_str_vars: set[str] = set()
    idx = 0
    n = len(tokens)
    while idx < n:
        if tokens[idx].value in {"const", "var"}:
            if idx + 1 < n and tokens[idx + 1].value == "(" and (idx + 1) in brackets:
                close_p = brackets[idx + 1]
                cur = idx + 2
                while cur < close_p:
                    if tokens[cur].value == "=":
                        lhs_start = _go_find_lhs_start(tokens, cur)
                        rhs_end = min(_go_find_stmt_end(tokens, cur + 1, brackets), close_p)
                        _go_record_zero_binding(
                            tokens,
                            lhs_start,
                            cur,
                            rhs_end,
                            brackets,
                            zero_addr_vars=zero_addr_vars,
                            zero_port_str_vars=zero_port_str_vars,
                        )
                        cur = rhs_end
                        continue
                    cur = brackets[cur] + 1 if cur in brackets else cur + 1
                idx = close_p + 1
                continue
            stmt_end = _go_find_stmt_end(tokens, idx + 1, brackets)
            for cur in range(idx + 1, stmt_end):
                if tokens[cur].value == "=":
                    _go_record_zero_binding(
                        tokens,
                        idx,
                        cur,
                        stmt_end,
                        brackets,
                        zero_addr_vars=zero_addr_vars,
                        zero_port_str_vars=zero_port_str_vars,
                    )
                    break
            idx = stmt_end
            continue
        idx = brackets[idx] + 1 if idx in brackets else idx + 1
    return zero_addr_vars, zero_port_str_vars


def _go_find_lhs_first_var(tokens: Sequence[Token], call_idx: int, rev_brackets: dict[int, int]) -> str | None:
    """Find the first LHS identifier of 'ln, err := ...Listen(...)' across single or multi-line statements."""
    scan = call_idx - 1
    while scan >= 0:
        if scan in rev_brackets:
            scan = rev_brackets[scan] - 1
            continue
        tok = tokens[scan]
        if tok.value in {":=", "="}:
            stmt_start = _go_find_lhs_start(tokens, scan)
            lhs_vars = _go_extract_lhs_vars(tokens, stmt_start, scan)
            if lhs_vars and lhs_vars[0] not in {None, "_"}:
                return lhs_vars[0]
            return None
        if tok.value in {";", "{", "}"}:
            return None
        if scan + 1 < len(tokens) and tok.line < tokens[scan + 1].line and tok.value not in GO_CONTINUATION_TOKENS:
            return None
        scan -= 1
    return None


def _go_detect_binds(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    pkg_zero_addr_vars: set[str],
    pkg_zero_port_str_vars: set[str],
) -> tuple[bool, int | None, set[str]]:
    """Detect Go Listen/ListenPacket/ListenTCP/ListenUDP calls bound to port 0."""
    zero_addr_vars = set(pkg_zero_addr_vars)
    zero_port_str_vars = set(pkg_zero_port_str_vars)
    has_bind = False
    bind_line: int | None = None
    bound_vars: set[str] = set()
    rev_brackets = {v: k for k, v in brackets.items()}

    for idx, tok in enumerate(tokens):
        if tok.value in {":=", "="}:
            lhs_start = _go_find_lhs_start(tokens, idx)
            rhs_end = _go_find_stmt_end(tokens, idx + 1, brackets)
            _go_record_zero_binding(
                tokens,
                lhs_start,
                idx,
                rhs_end,
                brackets,
                zero_addr_vars=zero_addr_vars,
                zero_port_str_vars=zero_port_str_vars,
            )
        if (
            tok.kind == "ident"
            and tok.value in {"Listen", "ListenPacket", "ListenTCP", "ListenUDP"}
            and idx + 1 < len(tokens)
            and tokens[idx + 1].value == "("
            and (idx + 1) in brackets
        ):
            args = _js_split_top_level(tokens, idx + 2, brackets[idx + 1], brackets)
            allow_nil = tok.value in {"ListenTCP", "ListenUDP"}
            if args and any(
                _go_arg_is_zero_addr(
                    tokens,
                    s,
                    e,
                    brackets,
                    zero_addr_vars=zero_addr_vars,
                    zero_port_str_vars=zero_port_str_vars,
                    allow_nil=allow_nil,
                )
                for s, e in args
            ):
                has_bind = True
                bind_line = bind_line or tok.line
                lhs = _go_find_lhs_first_var(tokens, idx, rev_brackets)
                if lhs is not None:
                    bound_vars.add(lhs)
    return has_bind, bind_line, bound_vars


def _go_span_is_port_tainted(tokens: Sequence[Token], start: int, end: int, port_vars: set[str]) -> bool:
    """Return True if a Go expression reads .Addr()/.LocalAddr() or uses a port-tainted var."""
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "ident" and tok.value in port_vars:
            return True
        if (
            idx > start
            and tokens[idx - 1].value == "."
            and tok.value in {"Addr", "LocalAddr"}
            and idx + 1 < end
            and tokens[idx + 1].value == "("
        ):
            return True
    return False


def _go_is_pure_port_derivation(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    port_vars: set[str],
) -> bool:
    """Return True if a Go expression derives a port/address without calling non-pure functions."""
    if not _go_span_is_port_tainted(tokens, start, end, port_vars):
        return False
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start, end - 1):
        if tokens[idx].kind != "ident" or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
            continue
        if tokens[idx].value in GO_PURE_PORT_CALLS:
            continue
        close_p = min(brackets[idx + 1], end)
        if _go_span_is_port_tainted(tokens, idx + 2, close_p, port_vars):
            return False
        if idx > start and tokens[idx - 1].value == ".":
            recv_start = _expr_receiver_start(tokens, idx - 1, start, rev_brackets, GO_RECV_STOP)
            if _go_span_is_port_tainted(tokens, recv_start, idx - 1, port_vars):
                return False
    return True


def _go_addr_call_owner(
    tokens: Sequence[Token],
    dot_idx: int,
    start: int,
    rev_brackets: dict[int, int],
    bound_vars: set[str],
) -> str | None:
    """Return the bound listener variable owning a '<expr>.Addr()' / '.LocalAddr()' call."""
    if dot_idx > start and tokens[dot_idx - 1].kind == "ident" and tokens[dot_idx - 1].value in bound_vars:
        return tokens[dot_idx - 1].value
    recv_start = _expr_receiver_start(tokens, dot_idx, start, rev_brackets, GO_RECV_STOP)
    while recv_start < dot_idx and tokens[recv_start].value == "(":
        recv_start += 1
    if recv_start < dot_idx and tokens[recv_start].kind == "ident" and tokens[recv_start].value in bound_vars:
        return tokens[recv_start].value
    return None


def _go_span_port_owners(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    bound_vars: set[str],
    port_owners: dict[str, set[str | None]],
) -> set[str | None]:
    """Collect the set of bound listener variable names (or None) owning port values in [start, end)."""
    owners: set[str | None] = set()
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "ident" and tok.value in port_owners:
            owners.update(port_owners[tok.value])
        if (
            idx > start
            and tokens[idx - 1].value == "."
            and tok.value in {"Addr", "LocalAddr"}
            and idx + 1 < end
            and tokens[idx + 1].value == "("
        ):
            owners.add(_go_addr_call_owner(tokens, idx - 1, start, rev_brackets, bound_vars))
    return owners


def _go_collect_port_vars(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    bound_vars: set[str],
) -> tuple[bool, set[str], dict[str, set[str | None]]]:
    """Detect Go .Addr()/.LocalAddr() reads and propagate port taint and owning listeners."""
    has_read = any(
        idx > 0
        and tokens[idx - 1].value == "."
        and tokens[idx].value in {"Addr", "LocalAddr"}
        and idx + 1 < len(tokens)
        and tokens[idx + 1].value == "("
        for idx in range(len(tokens))
    )
    if not has_read:
        return False, set(), {}

    port_vars: set[str] = set()
    port_owners: dict[str, set[str | None]] = {}
    for _ in range(2):
        for idx, tok in enumerate(tokens):
            if tok.value not in {":=", "="}:
                continue
            lhs_start = _go_find_lhs_start(tokens, idx)
            rhs_end = _go_find_stmt_end(tokens, idx + 1, brackets)
            if not _go_is_pure_port_derivation(tokens, idx + 1, rhs_end, brackets, port_vars):
                continue
            owners = _go_span_port_owners(
                tokens,
                idx + 1,
                rhs_end,
                brackets,
                bound_vars=bound_vars,
                port_owners=port_owners,
            ) or {None}
            lhs_slots = _go_extract_lhs_vars(tokens, lhs_start, idx)
            is_split = any(t.value == "SplitHostPort" for t in tokens[idx + 1 : rhs_end])
            if is_split and len(lhs_slots) >= 2:
                port_slot = lhs_slots[1]
                if port_slot is not None and port_slot != "_":
                    port_vars.add(port_slot)
                    port_owners.setdefault(port_slot, set()).update(owners)
            else:
                for name in lhs_slots:
                    if name is not None and name not in {"_", "err"}:
                        port_vars.add(name)
                        port_owners.setdefault(name, set()).update(owners)
    return True, port_vars, port_owners


def _go_return_has_error_indicator(tokens: Sequence[Token], start: int, end: int) -> bool:
    """Return True if a Go return expression list contains a zero or error indicator."""
    for i in range(start, end):
        tok = tokens[i]
        if tok.kind == "ident" and tok.value in GO_ERROR_INDICATORS:
            return True
        if (
            tok.kind == "ident"
            and tok.value == "New"
            and i >= start + 2
            and tokens[i - 1].value == "."
            and tokens[i - 2].value == "errors"
        ):
            return True
        if tok.kind == "number" and tok.value == "0":
            return True
        if tok.kind == "string" and tok.value in {'""', "``"}:
            return True
    return False


def _go_if_body_is_error_only(
    tokens: Sequence[Token],
    body_open: int,
    body_close: int,
    brackets: dict[int, int],
    *,
    port_vars: set[str],
    named_returns: set[str],
) -> bool:
    """Return True if an if-block exits via a fatal helper or error/zero return without returning a port."""
    has_fatal = False
    last_top_return: tuple[int, int] | None = None
    cur = body_open + 1
    while cur < body_close:
        tok = tokens[cur]
        if tok.value == "return":
            is_bare = cur + 1 >= body_close or tokens[cur + 1].line > tok.line or tokens[cur + 1].value in {";", "}"}
            if is_bare:
                if named_returns & port_vars:
                    return False
                cur += 1
                continue
            ret_end = min(_go_find_stmt_end(tokens, cur + 1, brackets), body_close)
            if _go_span_is_port_tainted(tokens, cur + 1, ret_end, port_vars):
                return False
            last_top_return = (cur + 1, ret_end)
            cur = ret_end
            continue
        if (
            tok.kind == "ident"
            and tok.value in GO_FATAL_HELPERS
            and cur + 1 < body_close
            and tokens[cur + 1].value == "("
        ):
            has_fatal = True
        if cur in brackets:
            inner_end = min(brackets[cur], body_close)
            if any(
                tokens[i].value == "return"
                and _go_span_is_port_tainted(
                    tokens,
                    i + 1,
                    min(_go_find_stmt_end(tokens, i + 1, brackets), inner_end),
                    port_vars,
                )
                for i in range(cur + 1, inner_end)
            ):
                return False
            cur = brackets[cur] + 1
            continue
        cur += 1
    if has_fatal:
        return True
    if last_top_return is None:
        return False
    ret_start, ret_end = last_top_return
    trailing = ret_end
    while trailing < body_close and tokens[trailing].value == ";":
        trailing += 1
    return trailing == body_close and _go_return_has_error_indicator(tokens, ret_start, ret_end)


def _go_error_if_ranges(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    port_vars: set[str],
    named_returns: set[str],
) -> list[tuple[int, int]]:
    """Collect Go error-only 'if ... { ... }' block ranges."""
    ranges: list[tuple[int, int]] = []
    for idx, tok in enumerate(tokens):
        if tok.value != "if":
            continue
        cur = idx + 1
        while cur < len(tokens) and tokens[cur].value != "{":
            cur = brackets[cur] + 1 if cur in brackets else cur + 1
        if cur >= len(tokens) or cur not in brackets:
            continue
        body_end = brackets[cur]
        if _go_if_body_is_error_only(
            tokens,
            cur,
            body_end,
            brackets,
            port_vars=port_vars,
            named_returns=named_returns,
        ):
            ranges.append((cur, body_end + 1))
    return ranges


def _go_detect_closes(
    tokens: Sequence[Token],
    bound_vars: set[str],
    err_ranges: Sequence[tuple[int, int]],
) -> set[str | None]:
    """Collect bound listener receivers closed outside error-only if blocks (explicit or deferred)."""
    closed_vars: set[str | None] = set()
    for idx in range(1, len(tokens) - 1):
        if tokens[idx - 1].value != "." or tokens[idx].value != "Close" or tokens[idx + 1].value != "(":
            continue
        if _js_in_ranges(idx, err_ranges):
            continue
        recv = tokens[idx - 2].value if idx >= 2 and tokens[idx - 2].kind == "ident" else None
        if bound_vars and recv is not None and recv not in bound_vars:
            continue
        closed_vars.add(recv if recv in bound_vars else None)
    return closed_vars


def _go_has_handoff(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    *,
    named_returns: set[str],
    bound_vars: set[str],
    port_vars: set[str],
    port_owners: dict[str, set[str | None]],
    closed_vars: set[str | None],
    err_ranges: Sequence[tuple[int, int]],
) -> bool:
    """Return True if a Go function returns a port whose owning listener is closed."""
    named_closed = {var for var in closed_vars if var is not None}
    for idx, tok in enumerate(tokens):
        if tok.value != "return" or _js_in_ranges(idx, err_ranges):
            continue
        is_bare = idx + 1 >= len(tokens) or tokens[idx + 1].line > tok.line or tokens[idx + 1].value in {";", "}"}
        if is_bare:
            tainted_named = named_returns & port_vars
            if not tainted_named:
                continue
            owners: set[str | None] = set()
            for name in tainted_named:
                owners.update(port_owners.get(name, {None}))
            if _js_owners_match_closed(owners, closed_vars) and not ((named_returns & bound_vars) - named_closed):
                return True
            continue
        ret_end = _go_find_stmt_end(tokens, idx + 1, brackets)
        if not _go_is_pure_port_derivation(tokens, idx + 1, ret_end, brackets, port_vars):
            continue
        owners = _go_span_port_owners(
            tokens,
            idx + 1,
            ret_end,
            brackets,
            bound_vars=bound_vars,
            port_owners=port_owners,
        )
        if not _js_owners_match_closed(owners, closed_vars):
            continue
        returns_open_ln = any(
            tokens[i].kind == "ident"
            and tokens[i].value in bound_vars
            and tokens[i].value not in named_closed
            and (i + 1 >= ret_end or tokens[i + 1].value != ".")
            and (i <= idx + 1 or tokens[i - 1].value != ".")
            for i in range(idx + 1, ret_end)
        )
        if not returns_open_ln:
            return True
    return False


def analyze_go(rel_path: str, source: str) -> list[Finding]:
    """Analyse a Go source file for ephemeral port-reuse violations."""
    if "Listen" not in source:
        return []
    tokens = tokenize_go(source)
    brackets = _build_bracket_map(tokens)
    pkg_zero_addr_vars, pkg_zero_port_str_vars = _go_collect_pkg_zero_bindings(tokens, brackets)
    findings: list[Finding] = []
    for fn in _extract_go_funcs(tokens, brackets):
        if not fn.ret_tokens:
            continue
        body, _ = _go_filter_closures(fn.body_tokens)
        body_brackets = _build_bracket_map(body)
        has_bind, _, bound_vars = _go_detect_binds(
            body,
            body_brackets,
            pkg_zero_addr_vars,
            pkg_zero_port_str_vars,
        )
        if not has_bind:
            continue
        has_port_read, port_vars, port_owners = _go_collect_port_vars(body, body_brackets, bound_vars)
        if not has_port_read:
            continue
        named_returns = _go_parse_named_returns(fn.ret_tokens)
        err_ranges = _go_error_if_ranges(body, body_brackets, port_vars, named_returns)
        closed_vars = _go_detect_closes(body, bound_vars, err_ranges)
        if not closed_vars:
            continue
        if _go_has_handoff(
            body,
            body_brackets,
            named_returns=named_returns,
            bound_vars=bound_vars,
            port_vars=port_vars,
            port_owners=port_owners,
            closed_vars=closed_vars,
            err_ranges=err_ranges,
        ):
            findings.append(
                Finding(
                    rel_path=rel_path,
                    line=fn.line,
                    symbol=fn.symbol,
                    language=Language.GO,
                    detail="binds port 0, closes listener/conn, and returns the port",
                ),
            )
    return findings


RUST_LIVE_TYPES: frozenset[str] = frozenset({"TcpListener", "UdpSocket"})
RUST_KEEPALIVE_METHODS: frozenset[str] = frozenset(
    {"into_raw_fd", "into_raw_socket", "as_raw_fd", "as_raw_socket", "accept", "incoming"},
)
RUST_PURE_PORT_CALLS: frozenset[str] = frozenset(
    {
        "local_addr",
        "port",
        "to_string",
        "unwrap",
        "expect",
        "ok",
        "Ok",
        "Some",
        "map_err",
        "context",
        "with_context",
        "map",
        "ok_or",
        "ok_or_else",
        "unwrap_or_else",
        "unwrap_or",
        "unwrap_or_default",
        "into",
    },
)
RUST_INT_SUFFIXES: tuple[str, ...] = (
    "u128",
    "i128",
    "usize",
    "isize",
    "u64",
    "i64",
    "u32",
    "i32",
    "u16",
    "i16",
    "u8",
    "i8",
)
RUST_RECV_STOP: frozenset[str] = frozenset(
    {
        ",",
        ";",
        "=",
        "+",
        "-",
        "*",
        "/",
        "%",
        ":",
        "&&",
        "||",
        "==",
        "!=",
        "<",
        ">",
        "<=",
        ">=",
        "!",
        "=>",
        "(",
        "[",
        "{",
        "return",
        "let",
        "if",
        "else",
        "match",
    },
)


@dataclass(frozen=True, slots=True)
class _RustFunc:
    """Extracted Rust function, impl method, or named closure."""

    symbol: str
    line: int
    ret_tokens: list[Token]
    body_tokens: list[Token]
    is_closure: bool = False


def _rust_token_is_zero(tok: Token) -> bool:
    """Return True if tok is a Rust integer literal equal to zero (0, 0u16, 0_u16, 0x0, etc.)."""
    if tok.kind != "number":
        return False
    raw = tok.value.lower()
    for suffix in RUST_INT_SUFFIXES:
        if raw.endswith(suffix):
            raw = raw[: -len(suffix)]
            break
    cleaned = raw.replace("_", "")
    if not cleaned:
        return False
    try:
        return int(cleaned, 0) == 0
    except ValueError:
        return False


def _rust_collect_live_types(tokens: Sequence[Token]) -> frozenset[str]:
    """Collect TcpListener/UdpSocket and any file-level 'use ... as Alias' import aliases."""
    live = set(RUST_LIVE_TYPES)
    idx = 0
    n = len(tokens)
    while idx < n:
        if tokens[idx].value == "use":
            semi = idx + 1
            while semi < n and tokens[semi].value != ";":
                semi += 1
            for k in range(idx + 1, semi - 2):
                if (
                    tokens[k].kind == "ident"
                    and tokens[k].value in RUST_LIVE_TYPES
                    and tokens[k + 1].value == "as"
                    and tokens[k + 2].kind == "ident"
                    and tokens[k + 2].value != "_"
                ):
                    live.add(tokens[k + 2].value)
            idx = semi + 1
            continue
        idx += 1
    return frozenset(live)


def _rust_impl_type_name(tokens: Sequence[Token], start: int, end: int) -> str:
    """Extract the target type identifier from an 'impl ... TypeName' header."""
    cur = start
    if cur < end and tokens[cur].value == "<":
        cur = _js_skip_generics(tokens, cur, end)
    angle = 0
    for idx in range(cur, end):
        val = tokens[idx].value
        if val == "<":
            angle += 1
        elif val == ">":
            angle = max(0, angle - 1)
        elif angle == 0 and val == "for":
            cur = idx + 1
            break
    last_ident = ""
    angle = 0
    for idx in range(cur, end):
        val = tokens[idx].value
        if val == "where" and angle == 0:
            break
        if val == "<":
            angle += 1
        elif val == ">":
            angle = max(0, angle - 1)
        elif angle == 0 and tokens[idx].kind == "ident":
            last_ident = val
    return last_ident


def _rust_fn_item_start(tokens: Sequence[Token], fn_idx: int, start: int) -> int:
    """Walk back over optional qualifiers (async, unsafe, const, pub) preceding a nested fn."""
    cur = fn_idx
    while cur > start and tokens[cur - 1].value in {"async", "unsafe", "const", "pub"}:
        cur -= 1
    return cur


def _rust_skip_closure_params(
    tokens: Sequence[Token],
    cur: int,
    end: int,
    brackets: dict[int, int],
) -> int | None:
    """Skip '[async] [move] (|| | |...|)' and return the next index, or None if not a closure."""
    while cur < end and tokens[cur].value in {"async", "move"}:
        cur += 1
    if cur >= end:
        return None
    if tokens[cur].value == "||":
        return cur + 1
    if tokens[cur].value != "|":
        return None
    cur += 1
    while cur < end and tokens[cur].value != "|":
        if tokens[cur].value in {";", "{", "}"}:
            return None
        cur = brackets[cur] + 1 if cur in brackets else cur + 1
    return cur + 1 if cur < end else None


def _rust_parse_let_closure(
    tokens: Sequence[Token],
    idx: int,
    end: int,
    brackets: dict[int, int],
    prefix: str,
) -> tuple[list[_RustFunc], tuple[int, int] | None, int] | None:
    """Parse 'let [mut] name [: Type] = [async] [move] |...| [-> Ret] { ... }'."""
    var_idx = idx + 2 if idx + 1 < end and tokens[idx + 1].value == "mut" else idx + 1
    if var_idx >= end or tokens[var_idx].kind != "ident" or tokens[var_idx].value == "_":
        return None
    name = tokens[var_idx].value
    line = tokens[var_idx].line
    eq_idx = var_idx + 1
    while eq_idx < end and tokens[eq_idx].value not in {"=", ";", "}"}:
        eq_idx = brackets[eq_idx] + 1 if eq_idx in brackets else eq_idx + 1
    if eq_idx >= end or tokens[eq_idx].value != "=":
        return None
    cur = _rust_skip_closure_params(tokens, eq_idx + 1, end, brackets)
    if cur is None:
        return None
    ret_tokens: list[Token] = []
    if cur < end and tokens[cur].value == "->":
        ret_start = cur + 1
        cur = ret_start
        while cur < end and tokens[cur].value not in {"{", ";"}:
            cur = brackets[cur] + 1 if cur in brackets else cur + 1
        ret_tokens = list(tokens[ret_start:cur])
    if cur >= end or tokens[cur].value != "{" or cur not in brackets:
        return None
    body_close = brackets[cur]
    symbol = f"{prefix}.{name}" if prefix else name
    nested_funcs, nested_spans = _extract_rust_funcs_in_range(
        tokens,
        cur + 1,
        body_close,
        brackets,
        symbol,
        descend_blocks=True,
    )
    body_toks = (
        _js_uncovered_tokens(tokens, cur + 1, body_close, nested_spans)
        if nested_spans
        else list(tokens[cur + 1 : body_close])
    )
    closure = _RustFunc(symbol=symbol, line=line, ret_tokens=ret_tokens, body_tokens=body_toks, is_closure=True)
    stmt_end = body_close + 2 if body_close + 1 < end and tokens[body_close + 1].value == ";" else body_close + 1
    has_own_bind = any(tok.kind == "ident" and tok.value == "bind" for tok in body_toks)
    cover_span = (idx, stmt_end) if has_own_bind else None
    return [closure, *nested_funcs], cover_span, stmt_end


def _rust_parse_block_container(
    tokens: Sequence[Token],
    idx: int,
    end: int,
    brackets: dict[int, int],
    prefix: str,
) -> tuple[list[_RustFunc], int] | None:
    """Extract nested functions from an 'impl ... { ... }' or 'mod name { ... }' block."""
    val = tokens[idx].value
    if val == "impl":
        brace = idx + 1
        while brace < end and tokens[brace].value != "{":
            brace = brackets[brace] + 1 if brace in brackets else brace + 1
        if brace < end and brace in brackets:
            impl_type = _rust_impl_type_name(tokens, idx + 1, brace)
            next_prefix = f"{prefix}.{impl_type}" if prefix and impl_type else (impl_type or prefix)
            nested, _ = _extract_rust_funcs_in_range(tokens, brace + 1, brackets[brace], brackets, next_prefix)
            return nested, brackets[brace] + 1
    elif val == "mod" and idx + 2 < end and tokens[idx + 1].kind == "ident" and tokens[idx + 2].value == "{":
        brace = idx + 2
        if brace in brackets:
            mod_name = tokens[idx + 1].value
            next_prefix = f"{prefix}.{mod_name}" if prefix else mod_name
            nested, _ = _extract_rust_funcs_in_range(tokens, brace + 1, brackets[brace], brackets, next_prefix)
            return nested, brackets[brace] + 1
    return None


def _extract_rust_funcs_in_range(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    prefix: str,
    *,
    descend_blocks: bool = False,
) -> tuple[list[_RustFunc], list[tuple[int, int]]]:
    """Extract Rust functions and named closures inside [start, end)."""
    funcs: list[_RustFunc] = []
    covered: list[tuple[int, int]] = []
    idx = start
    while idx < end:
        val = tokens[idx].value
        if val in {"impl", "mod"}:
            container = _rust_parse_block_container(tokens, idx, end, brackets, prefix)
            if container is not None:
                nested, nxt = container
                funcs.extend(nested)
                covered.append((idx, nxt))
                idx = nxt
                continue
        elif val == "fn" and idx + 1 < end and tokens[idx + 1].kind == "ident":
            fn_items, nxt = _rust_parse_fn(tokens, idx, end, brackets, prefix)
            if fn_items:
                funcs.extend(fn_items)
                covered.append((_rust_fn_item_start(tokens, idx, start), nxt))
            idx = nxt
            continue
        elif descend_blocks and val == "let":
            parsed_closure = _rust_parse_let_closure(tokens, idx, end, brackets, prefix)
            if parsed_closure is not None:
                c_funcs, c_span, nxt = parsed_closure
                funcs.extend(c_funcs)
                if c_span is not None:
                    covered.append(c_span)
                idx = nxt
                continue
        idx = brackets[idx] + 1 if not descend_blocks and idx in brackets else idx + 1
    return funcs, covered


def _rust_parse_fn(
    tokens: Sequence[Token],
    idx: int,
    end: int,
    brackets: dict[int, int],
    prefix: str,
) -> tuple[list[_RustFunc], int]:
    """Parse one Rust 'fn name<...>(...) [-> Ret] [where ...] { ... }' and any nested functions."""
    fn_name = tokens[idx + 1].value
    fn_line = tokens[idx + 1].line
    cur = _js_skip_generics(tokens, idx + 2, end)
    if cur >= end or tokens[cur].value != "(" or cur not in brackets:
        return [], idx + 2
    cur = brackets[cur] + 1
    ret_tokens: list[Token] = []
    if cur < end and tokens[cur].value == "->":
        ret_start = cur + 1
        cur = ret_start
        while cur < end and tokens[cur].value not in {"{", ";", "where"}:
            cur = brackets[cur] + 1 if cur in brackets else cur + 1
        ret_tokens = list(tokens[ret_start:cur])
    while cur < end and tokens[cur].value not in {"{", ";"}:
        cur = brackets[cur] + 1 if cur in brackets else cur + 1
    if cur >= end or tokens[cur].value != "{" or cur not in brackets:
        return [], cur + 1
    body_close = brackets[cur]
    symbol = f"{prefix}.{fn_name}" if prefix else fn_name
    nested_funcs, nested_spans = _extract_rust_funcs_in_range(
        tokens,
        cur + 1,
        body_close,
        brackets,
        symbol,
        descend_blocks=True,
    )
    outer_body = (
        _js_uncovered_tokens(tokens, cur + 1, body_close, nested_spans)
        if nested_spans
        else list(tokens[cur + 1 : body_close])
    )
    outer = _RustFunc(symbol=symbol, line=fn_line, ret_tokens=ret_tokens, body_tokens=outer_body)
    return [outer, *nested_funcs], body_close + 1


def _rust_return_is_unit(ret_tokens: Sequence[Token]) -> bool:
    """Return True if a Rust return type is omitted, '()', or 'Result<(), ...>'."""
    if not ret_tokens:
        return True
    vals = [t.value for t in ret_tokens]
    if vals == ["(", ")"]:
        return True
    for idx, tok in enumerate(ret_tokens):
        if (
            tok.value == "Result"
            and idx + 3 < len(ret_tokens)
            and ret_tokens[idx + 1].value == "<"
            and ret_tokens[idx + 2].value == "("
            and ret_tokens[idx + 3].value == ")"
        ):
            return True
    return False


def _rust_string_is_zero_port(raw: str) -> bool:
    """Return True if a Rust normal or raw string literal ends with ':0'."""
    first_q = raw.find('"')
    last_q = raw.rfind('"')
    if first_q == -1 or last_q <= first_q:
        return False
    return raw[first_q + 1 : last_q].endswith(":0")


def _rust_is_zero_port_call(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    zero_addr_vars: set[str],
    zero_int_vars: set[str],
) -> bool:
    """Return True if a Rust expression calls SocketAddr::from((..., 0)) or SocketAddrV4/V6::new(..., 0)."""
    for idx in range(start, end - 1):
        if tokens[idx].kind != "ident" or tokens[idx + 1].value != "(" or (idx + 1) not in brackets:
            continue
        args = _js_split_top_level(tokens, idx + 2, brackets[idx + 1], brackets)
        if tokens[idx].value == "from" and args:
            if _rust_is_zero_port_expr(
                tokens,
                args[0][0],
                args[0][1],
                brackets,
                zero_addr_vars=zero_addr_vars,
                zero_int_vars=zero_int_vars,
            ):
                return True
        elif tokens[idx].value == "new" and len(args) >= 2:
            p_start, p_end = args[1]
            if p_start + 1 == p_end and (
                _rust_token_is_zero(tokens[p_start])
                or (tokens[p_start].kind == "ident" and tokens[p_start].value in zero_int_vars)
            ):
                return True
    return False


def _rust_is_zero_port_expr(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    *,
    zero_addr_vars: set[str],
    zero_int_vars: set[str],
) -> bool:
    """Return True if a Rust expression constructs an ephemeral port-0 bind address."""
    if start >= end:
        return False
    if tokens[start].value == "&":
        return _rust_is_zero_port_expr(
            tokens,
            start + 1,
            end,
            brackets,
            zero_addr_vars=zero_addr_vars,
            zero_int_vars=zero_int_vars,
        )
    if start + 1 == end:
        tok = tokens[start]
        if tok.kind == "string":
            return _rust_string_is_zero_port(tok.value)
        return tok.kind == "ident" and tok.value in zero_addr_vars
    if tokens[start].value == "(" and start in brackets and brackets[start] == end - 1:
        elts = _js_split_top_level(tokens, start + 1, end - 1, brackets)
        if len(elts) >= 2:
            p_start, p_end = elts[1]
            return p_start + 1 == p_end and (
                _rust_token_is_zero(tokens[p_start])
                or (tokens[p_start].kind == "ident" and tokens[p_start].value in zero_int_vars)
            )
    return _rust_is_zero_port_call(
        tokens,
        start,
        end,
        brackets,
        zero_addr_vars=zero_addr_vars,
        zero_int_vars=zero_int_vars,
    )


def _rust_record_zero_binding(
    tokens: Sequence[Token],
    var_idx: int,
    eq_idx: int,
    semi: int,
    brackets: dict[int, int],
    *,
    zero_addr_vars: set[str],
    zero_int_vars: set[str],
) -> None:
    """Record a let/const/static binding when its RHS is zero or a zero-port bind address."""
    if var_idx >= len(tokens) or tokens[var_idx].kind != "ident" or tokens[var_idx].value == "_":
        return
    name = tokens[var_idx].value
    if eq_idx + 2 == semi and (
        _rust_token_is_zero(tokens[eq_idx + 1])
        or (tokens[eq_idx + 1].kind == "ident" and tokens[eq_idx + 1].value in zero_int_vars)
    ):
        zero_int_vars.add(name)
    elif _rust_is_zero_port_expr(
        tokens,
        eq_idx + 1,
        semi,
        brackets,
        zero_addr_vars=zero_addr_vars,
        zero_int_vars=zero_int_vars,
    ):
        zero_addr_vars.add(name)


def _rust_collect_const_static_zero_bindings(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    *,
    skip_fn_bodies: bool,
) -> tuple[set[str], set[str]]:
    """Collect const and static zero-port address and zero-integer bindings."""
    zero_addr_vars: set[str] = set()
    zero_int_vars: set[str] = set()
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if skip_fn_bodies and tok.value == "fn":
            cur = idx + 1
            while cur < n and tokens[cur].value not in {"{", ";"}:
                cur = brackets[cur] + 1 if cur in brackets else cur + 1
            idx = brackets[cur] + 1 if cur < n and cur in brackets else cur + 1
            continue
        if tok.value in {"const", "static"}:
            var_idx = idx + 2 if tok.value == "static" and idx + 1 < n and tokens[idx + 1].value == "mut" else idx + 1
            if (
                var_idx + 1 < n
                and tokens[var_idx].kind == "ident"
                and tokens[var_idx].value not in {"fn", "unsafe", "extern"}
                and tokens[var_idx + 1].value == ":"
            ):
                eq_idx = var_idx + 2
                while eq_idx < n and tokens[eq_idx].value not in {"=", ";", "}"}:
                    eq_idx = brackets[eq_idx] + 1 if eq_idx in brackets else eq_idx + 1
                if eq_idx < n and tokens[eq_idx].value == "=":
                    semi = eq_idx + 1
                    while semi < n and tokens[semi].value != ";":
                        semi = brackets[semi] + 1 if semi in brackets else semi + 1
                    _rust_record_zero_binding(
                        tokens,
                        var_idx,
                        eq_idx,
                        semi,
                        brackets,
                        zero_addr_vars=zero_addr_vars,
                        zero_int_vars=zero_int_vars,
                    )
                    idx = semi + 1
                    continue
        idx += 1
    return zero_addr_vars, zero_int_vars


def _rust_find_let_var(tokens: Sequence[Token], expr_idx: int) -> str | None:
    """Find the variable bound by 'let [mut] <var> [: Type] = ...' preceding expr_idx."""
    scan = expr_idx - 1
    while scan >= 0 and tokens[scan].value not in {";", "{", "}"}:
        if tokens[scan].value == "let":
            cur = scan + 1
            if cur < expr_idx and tokens[cur].value == "mut":
                cur += 1
            if cur < expr_idx and tokens[cur].kind == "ident" and tokens[cur].value != "_":
                return tokens[cur].value
            return None
        scan -= 1
    return None


def _rust_has_chained_local_addr(tokens: Sequence[Token], start: int, brackets: dict[int, int]) -> bool:
    """Return True if '.local_addr(' is chained after start before the statement terminates."""
    cur = start
    while cur < len(tokens) and tokens[cur].value not in {";", "}"}:
        if (
            tokens[cur].value == "."
            and cur + 2 < len(tokens)
            and tokens[cur + 1].value == "local_addr"
            and tokens[cur + 2].value == "("
        ):
            return True
        cur = brackets[cur] + 1 if cur in brackets else cur + 1
    return False


def _rust_detect_binds(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    live_types: frozenset[str],
    file_zero_addrs: set[str],
    file_zero_ints: set[str],
) -> tuple[bool, int | None, set[str]]:
    """Detect Rust TcpListener/UdpSocket (and alias) bind calls bound to port 0."""
    local_const_addrs, local_const_ints = _rust_collect_const_static_zero_bindings(
        tokens,
        brackets,
        skip_fn_bodies=False,
    )
    zero_addr_vars = file_zero_addrs | local_const_addrs
    zero_int_vars = file_zero_ints | local_const_ints
    has_bind = False
    bind_line: int | None = None
    bound_vars: set[str] = set()

    for idx, tok in enumerate(tokens):
        if tok.value == "let":
            var_idx = idx + 2 if idx + 1 < len(tokens) and tokens[idx + 1].value == "mut" else idx + 1
            eq_idx = var_idx
            while eq_idx < len(tokens) and tokens[eq_idx].value not in {"=", ";"}:
                eq_idx = brackets[eq_idx] + 1 if eq_idx in brackets else eq_idx + 1
            if eq_idx < len(tokens) and tokens[eq_idx].value == "=":
                semi = eq_idx + 1
                while semi < len(tokens) and tokens[semi].value != ";":
                    semi = brackets[semi] + 1 if semi in brackets else semi + 1
                _rust_record_zero_binding(
                    tokens,
                    var_idx,
                    eq_idx,
                    semi,
                    brackets,
                    zero_addr_vars=zero_addr_vars,
                    zero_int_vars=zero_int_vars,
                )
        if (
            tok.value in live_types
            and idx + 3 < len(tokens)
            and tokens[idx + 1].value == "::"
            and tokens[idx + 2].value == "bind"
            and tokens[idx + 3].value == "("
            and (idx + 3) in brackets
        ):
            close_p = brackets[idx + 3]
            args = _js_split_top_level(tokens, idx + 4, close_p, brackets)
            if args and _rust_is_zero_port_expr(
                tokens,
                args[0][0],
                args[0][1],
                brackets,
                zero_addr_vars=zero_addr_vars,
                zero_int_vars=zero_int_vars,
            ):
                has_bind = True
                bind_line = bind_line or tok.line
                if not _rust_has_chained_local_addr(tokens, close_p + 1, brackets):
                    var = _rust_find_let_var(tokens, idx)
                    if var is not None:
                        bound_vars.add(var)
    return has_bind, bind_line, bound_vars


def _rust_span_is_port_tainted(tokens: Sequence[Token], start: int, end: int, port_vars: set[str]) -> bool:
    """Return True if a Rust token range reads .local_addr() or references a port-tainted var."""
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "ident" and tok.value in port_vars:
            return True
        if tok.kind == "string" and port_vars and any(f"{{{v}}}" in tok.value for v in port_vars):
            return True
        if (
            idx > start
            and tokens[idx - 1].value == "."
            and tok.value == "local_addr"
            and idx + 1 < end
            and tokens[idx + 1].value == "("
        ):
            return True
    return False


def _rust_call_is_pure_port_op(tokens: Sequence[Token], idx: int, start: int) -> bool:
    """Return True if the Rust call identifier at idx is an allowlisted port/address derivation."""
    name = tokens[idx].value
    if name in RUST_PURE_PORT_CALLS:
        return True
    return name == "from" and idx >= start + 2 and tokens[idx - 1].value == "::" and tokens[idx - 2].value == "String"


def _rust_is_pure_port_derivation(
    tokens: Sequence[Token],
    start: int,
    end: int,
    brackets: dict[int, int],
    port_vars: set[str],
) -> bool:
    """Return True if a Rust expression derives a port/address without calling non-pure functions."""
    if not _rust_span_is_port_tainted(tokens, start, end, port_vars):
        return False
    rev_brackets = {v: k for k, v in brackets.items()}
    for idx in range(start, end):
        if tokens[idx].kind != "ident":
            continue
        if (
            idx + 2 < end
            and tokens[idx + 1].value == "!"
            and tokens[idx + 2].value in {"(", "[", "{"}
            and (idx + 2) in brackets
        ):
            if tokens[idx].value != "format" and _rust_span_is_port_tainted(
                tokens,
                idx + 3,
                min(brackets[idx + 2], end),
                port_vars,
            ):
                return False
            continue
        call_open = idx + 1
        if call_open + 1 < end and tokens[call_open].value == "::" and tokens[call_open + 1].value == "<":
            call_open = _js_skip_generics(tokens, call_open + 1, end)
        if call_open >= end or tokens[call_open].value != "(" or call_open not in brackets:
            continue
        if _rust_call_is_pure_port_op(tokens, idx, start):
            continue
        close_p = min(brackets[call_open], end)
        if _rust_span_is_port_tainted(tokens, call_open + 1, close_p, port_vars):
            return False
        if idx > start and tokens[idx - 1].value == ".":
            recv_start = _expr_receiver_start(tokens, idx - 1, start, rev_brackets, RUST_RECV_STOP)
            if _rust_span_is_port_tainted(tokens, recv_start, idx - 1, port_vars):
                return False
    return True


def _rust_collect_port_vars(tokens: Sequence[Token], brackets: dict[int, int]) -> tuple[bool, set[str]]:
    """Detect Rust .local_addr() calls and propagate port taint through let and bare reassignments."""
    has_read = any(
        idx > 0
        and tokens[idx - 1].value == "."
        and tokens[idx].value == "local_addr"
        and idx + 1 < len(tokens)
        and tokens[idx + 1].value == "("
        for idx in range(len(tokens))
    )
    if not has_read:
        return False, set()

    port_vars: set[str] = set()
    n = len(tokens)
    for _ in range(2):
        idx = 0
        while idx < n:
            if tokens[idx].value == "let":
                var_idx = idx + 2 if idx + 1 < n and tokens[idx + 1].value == "mut" else idx + 1
                eq_idx = var_idx
                while eq_idx < n and tokens[eq_idx].value not in {"=", ";"}:
                    eq_idx = brackets[eq_idx] + 1 if eq_idx in brackets else eq_idx + 1
                if eq_idx < n and tokens[eq_idx].value == "=":
                    semi = eq_idx + 1
                    while semi < n and tokens[semi].value not in {";", "}"}:
                        semi = brackets[semi] + 1 if semi in brackets else semi + 1
                    if (
                        var_idx < n
                        and tokens[var_idx].kind == "ident"
                        and tokens[var_idx].value != "_"
                        and _rust_is_pure_port_derivation(tokens, eq_idx + 1, semi, brackets, port_vars)
                    ):
                        port_vars.add(tokens[var_idx].value)
                    idx = semi + 1
                    continue
            elif (
                tokens[idx].kind == "ident"
                and tokens[idx].value != "_"
                and idx + 1 < n
                and tokens[idx + 1].value == "="
                and (idx == 0 or tokens[idx - 1].value not in {".", "let", "mut"})
            ):
                semi = idx + 2
                while semi < n and tokens[semi].value not in {";", "}"}:
                    semi = brackets[semi] + 1 if semi in brackets else semi + 1
                if _rust_is_pure_port_derivation(tokens, idx + 2, semi, brackets, port_vars):
                    port_vars.add(tokens[idx].value)
                idx = semi + 1
                continue
            idx += 1
    return True, port_vars


def _rust_collect_non_keepalive_spans(tokens: Sequence[Token], brackets: dict[int, int]) -> list[tuple[int, int]]:
    """Collect macro, drop(...), drop::<T>(...), and let _ = <expr> spans that never keep a listener alive."""
    spans: list[tuple[int, int]] = []
    n = len(tokens)
    for idx in range(n):
        tok = tokens[idx]
        if (
            idx + 2 < n
            and tok.kind == "ident"
            and tokens[idx + 1].value == "!"
            and tokens[idx + 2].value in {"(", "[", "{"}
            and (idx + 2) in brackets
        ):
            spans.append((idx + 2, brackets[idx + 2] + 1))
        elif tok.kind == "ident" and tok.value == "drop" and (idx == 0 or tokens[idx - 1].value != "."):
            cur = idx + 1
            if cur + 1 < n and tokens[cur].value == "::" and tokens[cur + 1].value == "<":
                cur = _js_skip_generics(tokens, cur + 1, n)
            if cur < n and tokens[cur].value == "(" and cur in brackets:
                spans.append((cur, brackets[cur] + 1))
        elif tok.value == "let" and idx + 1 < n and tokens[idx + 1].value == "_":
            eq = idx + 2
            while eq < n and tokens[eq].value not in {"=", ";", "}"}:
                eq = brackets[eq] + 1 if eq in brackets else eq + 1
            if eq < n and tokens[eq].value == "=":
                semi = eq + 1
                while semi < n and tokens[semi].value not in {";", "}"}:
                    semi = brackets[semi] + 1 if semi in brackets else semi + 1
                spans.append((eq + 1, semi))
        elif (
            tok.value == "_"
            and idx + 1 < n
            and tokens[idx + 1].value == "="
            and (idx == 0 or tokens[idx - 1].value in {";", "{", "}"})
        ):
            semi = idx + 2
            while semi < n and tokens[semi].value not in {";", "}"}:
                semi = brackets[semi] + 1 if semi in brackets else semi + 1
            spans.append((idx + 2, semi))
    return spans


def _rust_is_kept_alive(
    tokens: Sequence[Token],
    brackets: dict[int, int],
    ret_tokens: Sequence[Token],
    bound_vars: set[str],
    live_types: frozenset[str],
) -> bool:
    """Return True if a Rust listener/socket is returned, spawned, converted to fd, or moved."""
    if any(t.kind == "ident" and t.value in live_types for t in ret_tokens):
        return True
    if not bound_vars:
        return False
    ignored_spans = _rust_collect_non_keepalive_spans(tokens, brackets)
    for idx, tok in enumerate(tokens):
        if (
            tok.value in {"spawn", "spawn_blocking"}
            and idx + 1 < len(tokens)
            and tokens[idx + 1].value == "("
            and (idx + 1) in brackets
        ):
            close_p = brackets[idx + 1]
            if any(tokens[i].kind == "ident" and tokens[i].value in bound_vars for i in range(idx + 2, close_p)):
                return True
        if tok.kind == "ident" and tok.value in bound_vars:
            if (
                idx + 2 < len(tokens)
                and tokens[idx + 1].value == "."
                and tokens[idx + 2].value in RUST_KEEPALIVE_METHODS
            ):
                return True
            if _rust_var_is_moved_value(tokens, idx, ignored_spans):
                return True
    return False


def _rust_var_is_moved_value(tokens: Sequence[Token], idx: int, ignored_spans: Sequence[tuple[int, int]]) -> bool:
    """Return True if bound variable at idx is moved by value outside macros, drops, and discards."""
    if _js_in_ranges(idx, ignored_spans):
        return False
    prev = tokens[idx - 1].value if idx > 0 else ""
    nxt = tokens[idx + 1].value if idx + 1 < len(tokens) else ""
    if prev in {"let", "mut", "&", "."}:
        return False
    if nxt in {".", "=", ":"}:
        return False
    return prev in {"(", ",", "{", ":"} or nxt in {")", ",", "}"}


def _rust_returns_port(tokens: Sequence[Token], brackets: dict[int, int], port_vars: set[str]) -> bool:
    """Return True if a Rust function returns a port-tainted explicit return or tail expression."""
    for idx, tok in enumerate(tokens):
        if tok.value == "return":
            semi = idx + 1
            while semi < len(tokens) and tokens[semi].value not in {";", "}", ","}:
                semi = brackets[semi] + 1 if semi in brackets else semi + 1
            if _rust_is_pure_port_derivation(tokens, idx + 1, semi, brackets, port_vars):
                return True
    tail_start = 0
    idx = 0
    while idx < len(tokens):
        if idx in brackets:
            idx = brackets[idx] + 1
            continue
        if tokens[idx].value == ";":
            tail_start = idx + 1
        idx += 1
    return tail_start < len(tokens) and _rust_is_pure_port_derivation(
        tokens,
        tail_start,
        len(tokens),
        brackets,
        port_vars,
    )


def analyze_rust(rel_path: str, source: str) -> list[Finding]:
    """Analyse a Rust source file for ephemeral port-reuse violations."""
    if "bind" not in source:
        return []
    tokens = tokenize_rust(source)
    brackets = _build_bracket_map(tokens)
    live_types = _rust_collect_live_types(tokens)
    file_zero_addrs, file_zero_ints = _rust_collect_const_static_zero_bindings(
        tokens,
        brackets,
        skip_fn_bodies=True,
    )
    funcs, _ = _extract_rust_funcs_in_range(tokens, 0, len(tokens), brackets, "")
    findings: list[Finding] = []
    for fn in funcs:
        if not fn.is_closure and _rust_return_is_unit(fn.ret_tokens):
            continue
        if fn.is_closure and fn.ret_tokens and _rust_return_is_unit(fn.ret_tokens):
            continue
        body_brackets = _build_bracket_map(fn.body_tokens)
        has_bind, _, bound_vars = _rust_detect_binds(
            fn.body_tokens,
            body_brackets,
            live_types,
            file_zero_addrs,
            file_zero_ints,
        )
        if not has_bind:
            continue
        has_port_read, port_vars = _rust_collect_port_vars(fn.body_tokens, body_brackets)
        if not has_port_read:
            continue
        if _rust_is_kept_alive(fn.body_tokens, body_brackets, fn.ret_tokens, bound_vars, live_types):
            continue
        if not _rust_returns_port(fn.body_tokens, body_brackets, port_vars):
            continue
        findings.append(
            Finding(
                rel_path=rel_path,
                line=fn.line,
                symbol=fn.symbol,
                language=Language.RUST,
                detail="binds port 0, drops listener/socket, and returns the port",
            ),
        )
    return findings


def analyze_file(rel_path: str, source: str | bytes, language: Language) -> list[Finding]:
    """Dispatch source analysis to the matching language analyser."""
    if language is Language.PYTHON:
        return analyze_python(rel_path, source)
    text = (
        source.decode("utf-8", errors="replace").removeprefix("\ufeff")
        if isinstance(source, bytes)
        else source.removeprefix("\ufeff")
    )
    if language is Language.JS_TS:
        return analyze_js_ts(rel_path, text)
    if language is Language.GO:
        return analyze_go(rel_path, text)
    return analyze_rust(rel_path, text)


_PYTHON_SHEBANG = re.compile(rb"^#!.*\bpython(?:\d+(?:\.\d+)*)?\b")


def _shebang_language(path: Path) -> Language | None:
    """Treat an extensionless file with a Python shebang as Python source."""
    if path.suffix:
        return None
    try:
        with path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return None
    if _PYTHON_SHEBANG.match(first):
        return Language.PYTHON
    return None


def _is_nested_checkout(directory: Path) -> bool:
    """Return True when directory is a nested Git checkout or worktree."""
    return (directory / ".git").exists()


def _walk_source_files(
    directory: Path,
    excluded_dirs: frozenset[str] = IGNORED_DIRS,
) -> Iterator[tuple[Path, Language]]:
    """Yield (path, language) pairs under directory, skipping excluded dirs and symlinks."""
    entries = sorted(directory.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir():
            if entry.name in excluded_dirs or _is_nested_checkout(entry):
                continue
            yield from _walk_source_files(entry, excluded_dirs)
        elif entry.is_file():
            language = EXTENSION_LANGUAGE.get(entry.suffix.lower())
            if language is None:
                language = _shebang_language(entry)
            if language is not None:
                yield entry, language


def scan_directory(
    root: Path,
    excluded_dirs: frozenset[str] = IGNORED_DIRS,
) -> tuple[Finding, ...]:
    """Recursively scan root and return findings sorted by (rel_path, line, symbol)."""
    findings: list[Finding] = []
    for file_path, language in _walk_source_files(root, excluded_dirs):
        rel_path = file_path.relative_to(root).as_posix()
        raw = file_path.read_bytes()
        findings.extend(analyze_file(rel_path, raw, language))
    findings.sort(key=lambda item: (item.rel_path, item.line, item.symbol))
    return tuple(findings)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Parse command-line arguments."""
    default_excluded = ", ".join(sorted(IGNORED_DIRS))
    parser = argparse.ArgumentParser(
        description="Check a repository for ephemeral port-reuse anti-patterns.",
        epilog=f"Default excluded directories:\n  {default_excluded}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(),
        help="Root directory to scan (default: .)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional shrink-only baseline file listing allowed '<rel-posix-path>::<symbol>' entries",
    )
    parser.add_argument(
        "--include-dir",
        action="append",
        default=[],
        metavar="NAME",
        help="Directory name to include even if excluded by default (repeatable)",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        metavar="NAME",
        help="Additional directory name to exclude from scanning (repeatable)",
    )
    return parser.parse_args(argv)


def _format_root_scan_error(root: Path, exc: OSError) -> str:
    """Format a user-facing error message for an unreadable or invalid scan path."""
    raw_target = exc.filename
    if isinstance(raw_target, bytes):
        target = raw_target.decode("utf-8", errors="replace")
    elif raw_target:
        target = str(raw_target)
    else:
        target = str(root)
    if isinstance(exc, FileNotFoundError):
        return f"ERROR: path does not exist: {target}\n"
    if isinstance(exc, NotADirectoryError):
        return f"ERROR: path is not a directory: {target}\n"
    if isinstance(exc, PermissionError):
        return f"ERROR: path is not readable: {target} ({exc})\n"
    return f"ERROR: could not scan {target}: {exc}\n"


def _report_failures(outcome: CheckOutcome, baseline: Baseline | None) -> None:
    """Write unbaselined, ambiguous, and stale baseline findings to stderr."""
    if outcome.unbaselined:
        sys.stderr.write("FAIL: unbaselined ephemeral port-reuse finding(s):\n")
        for finding in outcome.unbaselined:
            sys.stderr.write(
                f"  - {finding.rel_path}:{finding.line}: {finding.symbol} ({finding.key})"
                f" [{finding.language.value}] - {finding.detail}\n",
            )
        sys.stderr.write(f"Remediation: {REMEDIATION_MESSAGE}\n")

    if outcome.ambiguous_baselined:
        counts = Counter(finding.key for finding in outcome.ambiguous_baselined)
        sys.stderr.write("FAIL: ambiguous baseline key(s) match multiple findings:\n")
        for key in sorted(counts):
            sys.stderr.write(f"  - {key} ({counts[key]} findings)\n")
        for finding in outcome.ambiguous_baselined:
            sys.stderr.write(
                f"  - {finding.rel_path}:{finding.line}: {finding.symbol} ({finding.key})"
                f" [{finding.language.value}] - {finding.detail}\n",
            )

    if outcome.stale_entries:
        baseline_label = str(baseline.path) if baseline is not None else "baseline"
        sys.stderr.write(
            f"FAIL: stale baseline entry(s) in {baseline_label} (delete these from the baseline file):\n",
        )
        for entry in outcome.stale_entries:
            sys.stderr.write(f"  - {entry}\n")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    root: Path = args.root
    excluded_dirs = (IGNORED_DIRS - set(args.include_dir)) | set(args.exclude_dir)

    baseline: Baseline | None = None
    if args.baseline is not None:
        try:
            baseline = load_baseline(args.baseline)
        except BaselineError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 2

    try:
        findings = scan_directory(root, excluded_dirs=excluded_dirs)
    except OSError as exc:
        sys.stderr.write(_format_root_scan_error(root, exc))
        return 2

    outcome = evaluate_findings(findings, baseline)
    if outcome.passed:
        if outcome.findings:
            sys.stdout.write(f"PASS: all {len(outcome.findings)} port-reuse finding(s) are baselined.\n")
        else:
            sys.stdout.write("PASS: no port-reuse findings.\n")
        return 0

    _report_failures(outcome, baseline)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
