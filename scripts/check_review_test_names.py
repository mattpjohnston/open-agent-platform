#!/usr/bin/env python3
"""Check that test filenames and declarations do not use review-process names.

CI shrink-only usage:
  git show origin/main:<baseline> > /tmp/base-baseline.txt
  python3 scripts/check_review_test_names.py \\
    --root . --baseline <baseline> --base-baseline /tmp/base-baseline.txt
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import stat
import sys
import warnings
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

Language = Literal["go", "ts_js", "python", "rust"]
ViolationKind = Literal["file", "test"]

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".agents",
        ".cache",
        ".cursor",
        ".git",
        ".next",
        ".venv",
        ".wrangler",
        "__pycache__",
        "artifacts",
        "build",
        "coverage",
        "dist",
        "node_modules",
        "target",
        "vendor",
        "venv",
    },
)

NUMBERED_MARKERS: frozenset[str] = frozenset({"round", "loop", "finding", "nit", "review", "fix", "fixes"})
REVIEW_FOLLOWERS: frozenset[str] = frozenset(
    {"fix", "fixes", "loop", "round", "finding", "findings", "nit", "nits", "pass", "feedback"},
)
REVIEW_PREFIXES: frozenset[str] = frozenset({"post", "pr"})
JOINED_REVIEW_MARKERS: frozenset[str] = frozenset(
    {
        "postreview",
        "prreview",
        "reviewfeedback",
        "reviewfinding",
        "reviewfindings",
        "reviewfix",
        "reviewfixes",
        "reviewloop",
        "reviewnit",
        "reviewnits",
        "reviewpass",
        "reviewround",
    },
)
ROUND_NUMERIC_UNITS: frozenset[str] = frozenset(
    {"decimal", "decimals", "digit", "digits", "place", "places", "dp", "sf", "sigfig", "sigfigs"},
)

TS_JS_EXT_RE = re.compile(r"\.(?:[cm]?[jt]s|[jt]sx)$")
TS_JS_TEST_RE = re.compile(r"\.(?:test|spec)\.(?:[cm]?[jt]s|[jt]sx)$")
TS_JS_DTS_SUFFIXES: tuple[str, ...] = (".d.ts", ".d.mts", ".d.cts")
GO_TEST_FUNC_RE = re.compile(
    r"^[ \t]*func[ \t]+((?:Test|Benchmark|Fuzz|Example)\w*)[ \t]*\(",
    re.MULTILINE,
)
PY_FALLBACK_DECL_RE = re.compile(
    r"^[ \t]*(?:(?:async[ \t]+)?def[ \t]+(test(?:_|[A-Z])\w*)[ \t]*\(|class[ \t]+(Test\w*)\b)",
    re.MULTILINE,
)

ALNUM_CHUNK_RE = re.compile(r"[^\W_]+")
TOKEN_SPLIT_RE = re.compile(
    r"(?<=[^\W\d_A-Z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|(?<=[^\W\d_])(?=[0-9])|(?<=[0-9])(?=[^\W\d_])",
)
NUMBERED_JOINER_RE = re.compile(r"^(?:[_.-]?#?|\s+#?\s*)$")
ROUND_UNIT_JOINER_RE = re.compile(r"^(?:[_.-]?|\s+)$")
COMPOUND_JOINER_RE = re.compile(r"^[\s_.-]*$")

RUST_TEST_ATTR_RE = re.compile(
    r"^(?:::)?(?:test|(?:[A-Za-z_][A-Za-z0-9_]*::)+test|(?:[A-Za-z_][A-Za-z0-9_]*::)*rstest)(?:\s*\(.*\))?$",
    re.DOTALL,
)
RUST_CFG_ATTR_RE = re.compile(r"^(?:::)?cfg_attr\s*\((.*)\)$", re.DOTALL)
RUST_FN_QUALIFIERS: frozenset[str] = frozenset({"pub", "async", "unsafe", "const", "extern"})
RUST_RESET_KEYWORDS: frozenset[str] = frozenset(
    {"mod", "struct", "enum", "trait", "impl", "type", "use", "static", "macro_rules"},
)

TS_JS_CALL_BASES: frozenset[str] = frozenset({"describe", "it", "test"})
TS_JS_CHAIN_MODIFIERS: frozenset[str] = frozenset(
    {"only", "skip", "todo", "concurrent", "sequential", "fails", "failing", "serial", "parallel", "fixme", "step"},
)
TS_JS_TABLE_MODIFIERS: frozenset[str] = frozenset({"each", "for"})
TS_JS_BLOCKED_PREV_PUNCT: frozenset[str] = frozenset({".", "?."})
TS_JS_BLOCKED_PREV_IDENT: frozenset[str] = frozenset(
    {"function", "class", "const", "let", "var", "import", "export"},
)
TS_JS_REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do"},
)
TS_JS_REGEX_BLOCKED_PUNCT: frozenset[str] = frozenset({")", "]", "++", "--", "<"})
SIMPLE_ESCAPES: dict[str, str] = {
    "n": " ",
    "r": "",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "`": "`",
}
HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


class CheckerConfigError(Exception):
    """Raised when CLI inputs or the baseline file are missing, unreadable, or malformed."""


@dataclass(frozen=True, slots=True)
class NameToken:
    """A word or digit token extracted from an identifier or title."""

    text: str
    lower: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Declaration:
    """A test declaration discovered inside a source file."""

    name: str
    line: int


@dataclass(frozen=True, slots=True)
class Violation:
    """A review-process naming violation on a file or test declaration."""

    rel_path: str
    line: int
    kind: ViolationKind
    name: str
    marker: str

    @property
    def baseline_key(self) -> str:
        """Return the deterministic baseline key for this violation."""
        return f"{self.rel_path}::{self.kind}::{self.name}"

    def format_diagnostic(self) -> str:
        """Format the human-readable failure diagnostic."""
        return (
            f"{self.rel_path}:{self.line}: {self.name} contains review-process marker "
            f"'{self.marker}'; rename to describe the behaviour under test"
        )


@dataclass(frozen=True, slots=True)
class CheckReport:
    """Outcome of checking a repository against a parsed baseline."""

    scanned_files: int
    violations: tuple[Violation, ...]
    unbaselined: tuple[Violation, ...]
    stale_entries: tuple[str, ...]
    added_baseline_entries: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        """Return True when no unbaselined, stale, or added baseline issues exist."""
        return not self.unbaselined and not self.stale_entries and not self.added_baseline_entries


@dataclass(frozen=True, slots=True)
class _LexToken:
    kind: str
    value: str
    line: int


def tokenize_name(text: str) -> tuple[NameToken, ...]:
    """Split an identifier or title into token-bounded word and digit spans."""
    tokens: list[NameToken] = []
    for chunk_match in ALNUM_CHUNK_RE.finditer(text):
        chunk = chunk_match.group(0)
        chunk_start = chunk_match.start()
        cursor = 0
        for split_match in TOKEN_SPLIT_RE.finditer(chunk):
            end = split_match.start()
            part = chunk[cursor:end]
            tokens.append(NameToken(part, part.lower(), chunk_start + cursor, chunk_start + end))
            cursor = end
        tail = chunk[cursor:]
        tokens.append(NameToken(tail, tail.lower(), chunk_start + cursor, chunk_start + len(chunk)))
    return tuple(tokens)


def _is_decimal_number(text: str, end_offset: int) -> bool:
    return (
        end_offset + 1 < len(text)
        and text[end_offset] == "."
        and text[end_offset + 1].isascii()
        and text[end_offset + 1].isdigit()
    )


def _is_round_numeric_unit(
    text: str,
    tokens: Sequence[NameToken],
    index: int,
    between: str,
) -> bool:
    if tokens[index].lower != "round" or "#" in between or index + 2 >= len(tokens):
        return False
    after_between = text[tokens[index + 1].end : tokens[index + 2].start]
    return ROUND_UNIT_JOINER_RE.match(after_between) is not None and tokens[index + 2].lower in ROUND_NUMERIC_UNITS


def find_review_marker(text: str) -> str | None:
    """Return the first review-process marker found in text, or None."""
    tokens = tokenize_name(text)
    for index, token in enumerate(tokens):
        if token.lower in JOINED_REVIEW_MARKERS:
            return token.lower

        next_token = tokens[index + 1] if index + 1 < len(tokens) else None
        if next_token is None:
            continue

        between = text[token.end : next_token.start]
        if token.lower in REVIEW_PREFIXES and next_token.lower == "review" and COMPOUND_JOINER_RE.match(between):
            return f"{token.lower}_review" if between == "" else text[token.start : next_token.end].lower()

        if token.lower == "review" and next_token.lower in REVIEW_FOLLOWERS and COMPOUND_JOINER_RE.match(between):
            return f"review_{next_token.lower}" if between == "" else text[token.start : next_token.end].lower()

        if (
            token.lower in NUMBERED_MARKERS
            and next_token.text.isascii()
            and next_token.text.isdigit()
            and NUMBERED_JOINER_RE.match(between)
            and not _is_decimal_number(text, next_token.end)
            and not _is_round_numeric_unit(text, tokens, index, between)
        ):
            return text[token.start : next_token.end].lower()

    return None


def classify_file(rel_path: PurePosixPath) -> tuple[Language, bool] | None:
    """Return (language, check_filename) for scanned files, or None to ignore."""
    name = rel_path.name
    if name.endswith("_test.go"):
        return ("go", True)
    if TS_JS_TEST_RE.search(name) or (
        "__tests__" in rel_path.parts[:-1] and TS_JS_EXT_RE.search(name) and not name.endswith(TS_JS_DTS_SUFFIXES)
    ):
        return ("ts_js", True)
    if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")):
        return ("python", True)
    if name.endswith(".rs"):
        is_rust_test_file = (
            "tests" in rel_path.parts[:-1] or name.endswith(("_test.rs", "_tests.rs")) or name.startswith("test_")
        )
        return ("rust", is_rust_test_file)
    return None


def _scan_quoted_preserve_newlines(
    source: str, start: int, quote: str, *, allow_escapes: bool
) -> tuple[list[str], int]:
    out = [" "]
    pos = start + 1
    length = len(source)
    while pos < length:
        ch = source[pos]
        if allow_escapes and ch == "\\" and pos + 1 < length:
            nxt = source[pos + 1]
            out.append("\n" if nxt == "\n" else " ")
            out.append(" ")
            pos += 2
            continue
        out.append("\n" if ch == "\n" else " ")
        pos += 1
        if ch == quote:
            break
    return out, pos


def _mask_go_comments_and_strings(source: str) -> str:
    out: list[str] = []
    pos = 0
    length = len(source)
    while pos < length:
        ch = source[pos]
        nxt = source[pos + 1] if pos + 1 < length else ""
        if ch == "/" and nxt == "/":
            while pos < length and source[pos] != "\n":
                out.append(" ")
                pos += 1
            continue
        if ch == "/" and nxt == "*":
            out.extend((" ", " "))
            pos += 2
            while pos < length:
                if source[pos] == "*" and pos + 1 < length and source[pos + 1] == "/":
                    out.extend((" ", " "))
                    pos += 2
                    break
                out.append("\n" if source[pos] == "\n" else " ")
                pos += 1
            continue
        if ch in ('"', "'", "`"):
            masked, pos = _scan_quoted_preserve_newlines(source, pos, ch, allow_escapes=ch != "`")
            out.extend(masked)
            continue
        out.append(ch)
        pos += 1
    return "".join(out)


def extract_go_declarations(source: str) -> list[Declaration]:
    """Extract Go test, benchmark, fuzz, and example function declarations."""
    masked = _mask_go_comments_and_strings(source)
    declarations: list[Declaration] = []
    for match in GO_TEST_FUNC_RE.finditer(masked):
        line = source.count("\n", 0, match.start()) + 1
        declarations.append(Declaration(name=match.group(1), line=line))
    return declarations


def _is_python_test_func_name(name: str, *, in_class: bool) -> bool:
    if name.startswith("test_"):
        return True
    return in_class and len(name) > 4 and name.startswith("test") and (name[4].isupper() or name[4].isdigit())


def _extract_python_ast_declarations(tree: ast.AST) -> list[Declaration]:
    declarations: list[Declaration] = []

    def visit(node: ast.AST, *, in_class: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_python_test_func_name(node.name, in_class=in_class):
                declarations.append(Declaration(name=node.name, line=node.lineno))
            for child in ast.iter_child_nodes(node):
                visit(child, in_class=False)
            return
        if isinstance(node, ast.ClassDef):
            if node.name.startswith("Test"):
                declarations.append(Declaration(name=node.name, line=node.lineno))
            for child in node.body:
                visit(child, in_class=True)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, in_class=in_class)

    visit(tree, in_class=False)
    declarations.sort(key=lambda decl: (decl.line, decl.name))
    return declarations


def extract_python_declarations(source: str) -> list[Declaration]:
    """Extract Python test functions, async test functions, and Test* classes."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
    except SyntaxError:
        declarations: list[Declaration] = []
        for match in PY_FALLBACK_DECL_RE.finditer(source):
            name = match.group(1) or match.group(2)
            line = source.count("\n", 0, match.start()) + 1
            declarations.append(Declaration(name=name, line=line))
        return declarations
    return _extract_python_ast_declarations(tree)


def _normalise_escaped_char(codepoint: int) -> str:
    if codepoint == 0x0A:
        return " "
    if codepoint == 0x0D:
        return ""
    return chr(codepoint)


def _decode_js_unicode_escape(source: str, pos: int) -> tuple[str, int]:
    length = len(source)
    if pos + 2 < length and source[pos + 2] == "{":
        close = source.find("}", pos + 3)
        if close > pos + 3:
            hex_body = source[pos + 3 : close]
            if all(ch in HEX_DIGITS for ch in hex_body):
                codepoint = int(hex_body, 16)
                if codepoint <= 0x10FFFF:
                    return _normalise_escaped_char(codepoint), close + 1
    if pos + 6 <= length:
        hex4 = source[pos + 2 : pos + 6]
        if all(ch in HEX_DIGITS for ch in hex4):
            unit = int(hex4, 16)
            if 0xD800 <= unit <= 0xDBFF and pos + 12 <= length and source[pos + 6 : pos + 8] == "\\u":
                low_hex = source[pos + 8 : pos + 12]
                if all(ch in HEX_DIGITS for ch in low_hex):
                    low = int(low_hex, 16)
                    if 0xDC00 <= low <= 0xDFFF:
                        scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                        return chr(scalar), pos + 12
            return _normalise_escaped_char(unit), pos + 6
    return "u", pos + 2


def _decode_js_escape(source: str, pos: int, line: int) -> tuple[str, int, int]:
    length = len(source)
    nxt = source[pos + 1]
    if nxt == "\r" and pos + 2 < length and source[pos + 2] == "\n":
        return "", pos + 3, line + 1
    if nxt == "\n":
        return "", pos + 2, line + 1
    if nxt == "x" and pos + 4 <= length:
        hex2 = source[pos + 2 : pos + 4]
        if all(ch in HEX_DIGITS for ch in hex2):
            return _normalise_escaped_char(int(hex2, 16)), pos + 4, line
    if nxt == "u":
        decoded, next_pos = _decode_js_unicode_escape(source, pos)
        return decoded, next_pos, line
    return SIMPLE_ESCAPES.get(nxt, nxt), pos + 2, line


def _decode_js_string(source: str, start: int, quote: str, line: int) -> tuple[str | None, int, int]:
    """Decode a single- or double-quoted JS string; return None text if unterminated before newline."""
    chars: list[str] = []
    pos = start + 1
    length = len(source)
    while pos < length:
        ch = source[pos]
        if ch == "\\" and pos + 1 < length:
            decoded, pos, line = _decode_js_escape(source, pos, line)
            chars.append(decoded)
            continue
        if ch == quote:
            return "".join(chars), pos + 1, line
        if ch in ("\n", "\r"):
            return None, pos, line
        chars.append(ch)
        pos += 1
    return None, pos, line


def _scan_js_template(source: str, start: int, line: int) -> tuple[str, int, int, bool]:
    """Scan a JS/TS template segment starting at ` or }.

    Returns (decoded_segment, next_pos, next_line, entered_interpolation).
    """
    chars: list[str] = []
    pos = start + 1
    length = len(source)
    while pos < length:
        ch = source[pos]
        if ch == "\\" and pos + 1 < length:
            decoded, pos, line = _decode_js_escape(source, pos, line)
            chars.append(decoded)
            continue
        if ch == "$" and pos + 1 < length and source[pos + 1] == "{":
            return "".join(chars), pos + 2, line, True
        if ch == "`":
            return "".join(chars), pos + 1, line, False
        if ch == "\r" and pos + 1 < length and source[pos + 1] == "\n":
            line += 1
            chars.append(" ")
            pos += 2
            continue
        if ch in ("\n", "\r"):
            line += 1
            chars.append(" ")
        else:
            chars.append(ch)
        pos += 1
    return "".join(chars), pos, line, False


def _can_start_js_regex(prev_token: _LexToken | None, source: str, pos: int) -> bool:
    if prev_token is None or prev_token.kind in ("template_open", "template_mid"):
        return True
    if prev_token.kind in ("string", "template_plain", "template_close", "number", "regex"):
        return False
    if prev_token.kind == "ident":
        return prev_token.value in TS_JS_REGEX_PREFIX_KEYWORDS
    if prev_token.kind == "punct" and prev_token.value == "}" and source.startswith("/>", pos):
        return False
    return prev_token.kind != "punct" or prev_token.value not in TS_JS_REGEX_BLOCKED_PUNCT


def _scan_js_regex(source: str, start: int) -> int:
    pos = start + 1
    length = len(source)
    in_class = False
    while pos < length:
        ch = source[pos]
        if ch in ("\n", "\r"):
            return start + 1
        if ch == "\\" and pos + 1 < length:
            pos += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            pos += 1
            while pos < length and source[pos].isalpha():
                pos += 1
            return pos
        pos += 1
    return start + 1


def _scan_js_comment(source: str, pos: int, line: int) -> tuple[int, int] | None:
    length = len(source)
    if pos + 1 >= length or source[pos] != "/":
        return None
    nxt = source[pos + 1]
    if nxt == "/":
        nl = source.find("\n", pos + 2)
        return (length, line) if nl == -1 else (nl, line)
    if nxt == "*":
        end = source.find("*/", pos + 2)
        if end == -1:
            return length, line + source.count("\n", pos + 2)
        return end + 2, line + source.count("\n", pos + 2, end)
    return None


def _scan_js_word_or_number(source: str, pos: int, line: int) -> tuple[_LexToken, int] | None:
    length = len(source)
    ch = source[pos]
    if ch.isalpha() or ch in ("_", "$"):
        end = pos + 1
        while end < length and (source[end].isalnum() or source[end] in ("_", "$")):
            end += 1
        return _LexToken("ident", source[pos:end], line), end
    if ch.isdigit():
        end = pos + 1
        while end < length and (source[end].isalnum() or source[end] in ("_", ".")):
            end += 1
        return _LexToken("number", source[pos:end], line), end
    return None


def _scan_js_punct(source: str, pos: int, line: int) -> tuple[_LexToken, int]:
    two = source[pos : pos + 2]
    if two in ("?.", "++", "--", "=>"):
        return _LexToken("punct", two, line), pos + 2
    return _LexToken("punct", source[pos], line), pos + 1


def _advance_js_template(
    source: str,
    pos: int,
    line: int,
    template_brace_stack: list[int],
    brace_depth: int,
    *,
    is_resume: bool,
) -> tuple[_LexToken, int, int, int]:
    start_line = line
    if is_resume:
        template_brace_stack.pop()
        brace_depth -= 1
    segment, pos, line, has_interp = _scan_js_template(source, pos, line)
    if has_interp:
        brace_depth += 1
        template_brace_stack.append(brace_depth)
        kind = "template_mid" if is_resume else "template_open"
        return _LexToken(kind, segment, start_line), pos, line, brace_depth
    kind = "template_close" if is_resume else "template_plain"
    return _LexToken(kind, segment, start_line), pos, line, brace_depth


def _lex_ts_js(source: str) -> list[_LexToken]:
    tokens: list[_LexToken] = []
    pos = 0
    line = 1
    length = len(source)
    template_brace_stack: list[int] = []
    brace_depth = 0

    while pos < length:
        ch = source[pos]
        if ch.isspace():
            line += 1 if ch == "\n" else 0
            pos += 1
            continue

        comment = _scan_js_comment(source, pos, line)
        if comment is not None:
            pos, line = comment
            continue

        if ch == "/" and _can_start_js_regex(tokens[-1] if tokens else None, source, pos):
            end = _scan_js_regex(source, pos)
            if end > pos + 1:
                tokens.append(_LexToken("regex", source[pos:end], line))
                pos = end
                continue

        if ch in ('"', "'"):
            start_line = line
            decoded, next_pos, next_line = _decode_js_string(source, pos, ch, line)
            if decoded is not None:
                tokens.append(_LexToken("string", decoded, start_line))
                pos, line = next_pos, next_line
            else:
                tokens.append(_LexToken("punct", ch, start_line))
                pos += 1
            continue

        if ch == "`" or (ch == "}" and template_brace_stack and brace_depth == template_brace_stack[-1]):
            tok, pos, line, brace_depth = _advance_js_template(
                source, pos, line, template_brace_stack, brace_depth, is_resume=ch == "}"
            )
            tokens.append(tok)
            continue

        word = _scan_js_word_or_number(source, pos, line)
        if word is not None:
            tok, pos = word
            tokens.append(tok)
            continue

        tok, pos = _scan_js_punct(source, pos, line)
        brace_depth += 1 if tok.value == "{" else (-1 if tok.value == "}" and brace_depth > 0 else 0)
        tokens.append(tok)

    return tokens


def _is_blocked_ts_js_prev(prev: _LexToken) -> bool:
    if prev.kind == "punct" and prev.value in TS_JS_BLOCKED_PREV_PUNCT:
        return True
    return prev.kind == "ident" and prev.value in TS_JS_BLOCKED_PREV_IDENT


def _has_matching_outer_parens(tokens: Sequence[_LexToken]) -> bool:
    if len(tokens) < 2 or tokens[0].kind != "punct" or tokens[0].value != "(":
        return False
    if tokens[-1].kind != "punct" or tokens[-1].value != ")":
        return False
    depth = 0
    for idx, tok in enumerate(tokens):
        if tok.kind == "punct" and tok.value == "(":
            depth += 1
        elif tok.kind == "punct" and tok.value == ")":
            depth -= 1
            if depth == 0 and idx < len(tokens) - 1:
                return False
    return depth == 0


def _split_js_top_level_plus(tokens: Sequence[_LexToken]) -> list[list[_LexToken]]:
    parts: list[list[_LexToken]] = []
    current: list[_LexToken] = []
    paren_depth = 0
    tmpl_depth = 0
    for tok in tokens:
        if tok.kind == "template_open":
            tmpl_depth += 1
        elif tok.kind == "template_close" and tmpl_depth > 0:
            tmpl_depth -= 1
        elif tok.kind == "punct" and tok.value in ("(", "[", "{"):
            paren_depth += 1
        elif tok.kind == "punct" and tok.value in (")", "]", "}") and paren_depth > 0:
            paren_depth -= 1
        elif tok.kind == "punct" and tok.value == "+" and paren_depth == 0 and tmpl_depth == 0:
            parts.append(current)
            current = []
            continue
        current.append(tok)
    parts.append(current)
    return parts


def _eval_js_plus_parts(parts: Sequence[Sequence[_LexToken]]) -> str | int | None:
    acc: str | int | None = None
    for part in parts:
        val = _eval_js_static_expr(part)
        if val is None:
            return None
        if acc is None:
            acc = val
        elif isinstance(acc, int) and isinstance(val, int):
            acc = acc + val
        else:
            acc = f"{acc}{val}"
    return acc


def _eval_js_static_expr(tokens: Sequence[_LexToken]) -> str | int | None:
    stripped = list(tokens)
    while _has_matching_outer_parens(stripped):
        stripped = stripped[1:-1]
    if not stripped:
        return None

    parts = _split_js_top_level_plus(stripped)
    if len(parts) > 1:
        return _eval_js_plus_parts(parts)

    if stripped[0].kind == "template_open":
        nested = _extract_ts_js_template_title(stripped, 0)
        return nested[0] if nested is not None and nested[1] == len(stripped) - 1 else None
    if len(stripped) == 1:
        tok = stripped[0]
        if tok.kind in ("string", "template_plain"):
            return tok.value
        if tok.kind == "number" and tok.value.isascii() and tok.value.isdigit():
            return int(tok.value)
    return None


def _fold_js_template_expr(expr_tokens: Sequence[_LexToken]) -> str | None:
    stripped = list(expr_tokens)
    while _has_matching_outer_parens(stripped):
        stripped = stripped[1:-1]
    if len(stripped) == 1 and stripped[0].kind == "number":
        return stripped[0].value
    evaluated = _eval_js_static_expr(stripped)
    return None if evaluated is None else str(evaluated)


def _extract_ts_js_template_title(tokens: Sequence[_LexToken], start: int) -> tuple[str, int] | None:
    parts: list[str] = [tokens[start].value]
    expr_tokens: list[_LexToken] = []
    depth = 1
    cursor = start + 1
    total = len(tokens)

    while cursor < total:
        tok = tokens[cursor]
        if tok.kind == "template_open":
            depth += 1
            expr_tokens.append(tok)
        elif tok.kind == "template_mid" and depth == 1:
            folded = _fold_js_template_expr(expr_tokens)
            parts.append("${...}" if folded is None else folded)
            parts.append(tok.value)
            expr_tokens = []
        elif tok.kind == "template_close":
            if depth == 1:
                folded = _fold_js_template_expr(expr_tokens)
                parts.append("${...}" if folded is None else folded)
                parts.append(tok.value)
                return re.sub(r"[\r\n]+", " ", "".join(parts)), cursor
            depth -= 1
            expr_tokens.append(tok)
        else:
            expr_tokens.append(tok)
        cursor += 1
    return None


def _skip_js_balanced_parens(tokens: Sequence[_LexToken], start: int) -> int | None:
    if start >= len(tokens) or tokens[start].kind != "punct" or tokens[start].value != "(":
        return None
    depth = 0
    cursor = start
    while cursor < len(tokens):
        tok = tokens[cursor]
        if tok.kind == "punct" and tok.value == "(":
            depth += 1
        elif tok.kind == "punct" and tok.value == ")":
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return None


def _skip_js_generic_type_args(tokens: Sequence[_LexToken], start: int) -> int | None:
    if start >= len(tokens) or tokens[start].kind != "punct" or tokens[start].value != "<":
        return None
    angle_depth = 0
    bracket_depth = 0
    cursor = start
    while cursor < len(tokens):
        tok = tokens[cursor]
        if tok.kind == "punct":
            if tok.value in ("(", "[", "{"):
                bracket_depth += 1
            elif tok.value in (")", "]", "}") and bracket_depth > 0:
                bracket_depth -= 1
            elif tok.value == "<" and bracket_depth == 0:
                angle_depth += 1
            elif tok.value == ">" and bracket_depth == 0:
                angle_depth -= 1
                if angle_depth == 0:
                    return cursor + 1
        cursor += 1
    return None


def _skip_js_table_arg(tokens: Sequence[_LexToken], start: int) -> int | None:
    if start >= len(tokens):
        return None
    cursor = start
    if tokens[cursor].kind == "punct" and tokens[cursor].value == "<":
        after_generics = _skip_js_generic_type_args(tokens, cursor)
        if after_generics is None or after_generics >= len(tokens):
            return None
        cursor = after_generics
    tok = tokens[cursor]
    if tok.kind == "punct" and tok.value == "(":
        return _skip_js_balanced_parens(tokens, cursor)
    if tok.kind == "template_plain":
        return cursor + 1
    if tok.kind == "template_open":
        extracted = _extract_ts_js_template_title(tokens, cursor)
        return None if extracted is None else extracted[1] + 1
    return None


def _collect_first_js_arg_tokens(tokens: Sequence[_LexToken], open_paren_index: int) -> list[_LexToken] | None:
    total = len(tokens)
    if open_paren_index >= total or tokens[open_paren_index].kind != "punct" or tokens[open_paren_index].value != "(":
        return None
    arg_tokens: list[_LexToken] = []
    depth = 0
    tmpl_depth = 0
    cursor = open_paren_index + 1
    while cursor < total:
        tok = tokens[cursor]
        if tok.kind == "template_open":
            tmpl_depth += 1
        elif tok.kind == "template_close" and tmpl_depth > 0:
            tmpl_depth -= 1
        elif tok.kind == "punct" and tok.value in ("(", "[", "{"):
            depth += 1
        elif tok.kind == "punct" and tok.value in (")", "]", "}"):
            if depth == 0 and tmpl_depth == 0 and tok.value == ")":
                return arg_tokens
            if depth > 0:
                depth -= 1
        elif tok.kind == "punct" and tok.value == "," and depth == 0 and tmpl_depth == 0:
            return arg_tokens
        arg_tokens.append(tok)
        cursor += 1
    return None


def _extract_ts_js_title_arg(tokens: Sequence[_LexToken], open_paren_index: int) -> str | None:
    arg_tokens = _collect_first_js_arg_tokens(tokens, open_paren_index)
    if not arg_tokens:
        return None
    evaluated = _eval_js_static_expr(arg_tokens)
    if not isinstance(evaluated, str):
        return None
    return re.sub(r"[\r\n]+", " ", evaluated)


def _match_ts_js_test_call(tokens: Sequence[_LexToken], index: int) -> Declaration | None:
    tok = tokens[index]
    if tok.kind != "ident" or tok.value not in TS_JS_CALL_BASES:
        return None
    if index > 0 and _is_blocked_ts_js_prev(tokens[index - 1]):
        return None

    cursor = index + 1
    total = len(tokens)
    while cursor + 1 < total and tokens[cursor].kind == "punct" and tokens[cursor].value == ".":
        mod_tok = tokens[cursor + 1]
        if mod_tok.kind != "ident":
            break
        if mod_tok.value in TS_JS_CHAIN_MODIFIERS or (tok.value == "test" and mod_tok.value == "describe"):
            cursor += 2
            continue
        if mod_tok.value in TS_JS_TABLE_MODIFIERS:
            after_table = _skip_js_table_arg(tokens, cursor + 2)
            if after_table is None:
                return None
            cursor = after_table
            break
        break

    title = _extract_ts_js_title_arg(tokens, cursor)
    return None if title is None else Declaration(name=title, line=tok.line)


def extract_ts_js_declarations(source: str) -> list[Declaration]:
    """Extract describe/it/test declarations with static string literal titles."""
    tokens = _lex_ts_js(source)
    declarations: list[Declaration] = []
    for index in range(len(tokens)):
        decl = _match_ts_js_test_call(tokens, index)
        if decl is not None:
            declarations.append(decl)
    return declarations


def _scan_rust_block_comment(source: str, pos: int, line: int) -> tuple[int, int]:
    depth = 1
    pos += 2
    length = len(source)
    while pos < length and depth > 0:
        if source[pos] == "/" and pos + 1 < length and source[pos + 1] == "*":
            depth += 1
            pos += 2
        elif source[pos] == "*" and pos + 1 < length and source[pos + 1] == "/":
            depth -= 1
            pos += 2
        else:
            if source[pos] == "\n":
                line += 1
            pos += 1
    return pos, line


def _scan_rust_raw_string(source: str, pos: int, line: int) -> tuple[int, int] | None:
    length = len(source)
    prefix_len = 0
    if source.startswith(("br", "cr"), pos):
        prefix_len = 2
    elif source[pos] == "r":
        prefix_len = 1
    else:
        return None

    cursor = pos + prefix_len
    hashes = 0
    while cursor < length and source[cursor] == "#":
        hashes += 1
        cursor += 1
    if cursor >= length or source[cursor] != '"':
        return None

    closing = '"' + "#" * hashes
    end = source.find(closing, cursor + 1)
    if end == -1:
        return length, line + source.count("\n", cursor + 1)
    return end + len(closing), line + source.count("\n", cursor + 1, end)


def _scan_rust_string(source: str, pos: int, line: int) -> tuple[int, int]:
    pos += 1
    length = len(source)
    while pos < length:
        ch = source[pos]
        if ch == "\\" and pos + 1 < length:
            if source[pos + 1] == "\n":
                line += 1
            pos += 2
            continue
        if ch == "\n":
            line += 1
        pos += 1
        if ch == '"':
            break
    return pos, line


def _scan_rust_char_or_lifetime(source: str, pos: int) -> tuple[str, int]:
    length = len(source)
    if pos + 2 < length and source[pos + 1] == "\\":
        cursor = pos + 3
        while cursor < length and source[cursor] not in ("'", "\n"):
            cursor += 1
        if cursor < length and source[cursor] == "'":
            return "char", cursor + 1
        return "punct", pos + 1
    if pos + 2 < length and source[pos + 2] == "'" and source[pos + 1] != "\n":
        return "char", pos + 3
    cursor = pos + 1
    while cursor < length and (source[cursor].isalnum() or source[cursor] == "_"):
        cursor += 1
    return "lifetime", cursor


def _skip_rust_trivia(source: str, pos: int, line: int) -> tuple[int, int]:
    length = len(source)
    while pos < length:
        ch = source[pos]
        if ch.isspace():
            line += 1 if ch == "\n" else 0
            pos += 1
            continue
        nxt = source[pos + 1] if pos + 1 < length else ""
        if ch == "/" and nxt == "/":
            nl = source.find("\n", pos + 2)
            pos = length if nl == -1 else nl
            continue
        if ch == "/" and nxt == "*":
            pos, line = _scan_rust_block_comment(source, pos, line)
            continue
        break
    return pos, line


def _scan_rust_attr_from_bracket(source: str, bracket_pos: int, line: int) -> tuple[str, int, int]:
    """Scan a Rust attribute starting at '[' and return (inner_text, next_pos, next_line)."""
    cursor = bracket_pos + 1
    start_inner = cursor
    depth = 1
    length = len(source)
    while cursor < length and depth > 0:
        ch = source[cursor]
        nxt = source[cursor + 1] if cursor + 1 < length else ""
        if ch == "/" and nxt == "/":
            nl = source.find("\n", cursor + 2)
            cursor = length if nl == -1 else nl
            continue
        if ch == "/" and nxt == "*":
            cursor, line = _scan_rust_block_comment(source, cursor, line)
            continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            cursor, line = _scan_rust_string(source, cursor if ch == '"' else cursor + 1, line)
            continue
        if ch == "'" or (ch == "b" and nxt == "'"):
            _, cursor = _scan_rust_char_or_lifetime(source, cursor if ch == "'" else cursor + 1)
            continue
        raw = _scan_rust_raw_string(source, cursor, line)
        if raw is not None:
            cursor, line = raw
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return source[start_inner:cursor].strip(), cursor + 1, line
        elif ch == "\n":
            line += 1
        cursor += 1
    return source[start_inner:cursor].strip(), cursor, line


def _scan_rust_literal_or_ident(source: str, pos: int, line: int) -> tuple[_LexToken, int, int]:
    length = len(source)
    ch = source[pos]
    nxt = source[pos + 1] if pos + 1 < length else ""

    raw_str = _scan_rust_raw_string(source, pos, line)
    if raw_str is not None:
        next_pos, next_line = raw_str
        return _LexToken("string", "", line), next_pos, next_line

    if ch == '"' or (ch in ("b", "c") and nxt == '"'):
        quote_pos = pos if ch == '"' else pos + 1
        next_pos, next_line = _scan_rust_string(source, quote_pos, line)
        return _LexToken("string", "", line), next_pos, next_line

    if ch == "'" or (ch == "b" and nxt == "'"):
        quote_pos = pos if ch == "'" else pos + 1
        kind, next_pos = _scan_rust_char_or_lifetime(source, quote_pos)
        return _LexToken(kind, "", line), next_pos, line

    if source.startswith("r#", pos) and pos + 2 < length and (source[pos + 2].isalpha() or source[pos + 2] == "_"):
        end = pos + 3
        while end < length and (source[end].isalnum() or source[end] == "_"):
            end += 1
        return _LexToken("ident", source[pos + 2 : end], line), end, line

    if ch.isalpha() or ch == "_":
        end = pos + 1
        while end < length and (source[end].isalnum() or source[end] == "_"):
            end += 1
        return _LexToken("ident", source[pos:end], line), end, line

    return _LexToken("punct", ch, line), pos + 1, line


def _lex_rust(source: str) -> list[_LexToken]:
    tokens: list[_LexToken] = []
    pos = 0
    line = 1
    length = len(source)

    while pos < length:
        pos, line = _skip_rust_trivia(source, pos, line)
        if pos >= length:
            break

        if source[pos] == "#":
            start_line = line
            after_pos, after_line = _skip_rust_trivia(source, pos + 1, line)
            if after_pos < length and source[after_pos] == "[":
                attr_inner, pos, line = _scan_rust_attr_from_bracket(source, after_pos, after_line)
                tokens.append(_LexToken("attr", attr_inner, start_line))
                continue

        tok, pos, line = _scan_rust_literal_or_ident(source, pos, line)
        tokens.append(tok)

    return tokens


def _strip_rust_comments(text: str) -> str:
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        ch = text[pos]
        nxt = text[pos + 1] if pos + 1 < length else ""
        if ch == "/" and nxt == "/":
            nl = text.find("\n", pos + 2)
            pos = length if nl == -1 else nl
            continue
        if ch == "/" and nxt == "*":
            pos, _ = _scan_rust_block_comment(text, pos, 1)
            out.append(" ")
            continue
        raw_str = _scan_rust_raw_string(text, pos, 1)
        if raw_str is not None:
            next_pos, _ = raw_str
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            next_pos, _ = _scan_rust_string(text, pos if ch == '"' else pos + 1, 1)
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        if ch == "'" or (ch == "b" and nxt == "'"):
            _, next_pos = _scan_rust_char_or_lifetime(text, pos if ch == "'" else pos + 1)
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        out.append(ch)
        pos += 1
    return "".join(out)


def _split_rust_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    pos = 0
    depth = 0
    length = len(text)
    while pos < length:
        ch = text[pos]
        nxt = text[pos + 1] if pos + 1 < length else ""
        raw_str = _scan_rust_raw_string(text, pos, 1)
        if raw_str is not None:
            pos, _ = raw_str
            continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            pos, _ = _scan_rust_string(text, pos if ch == '"' else pos + 1, 1)
            continue
        if ch == "'" or (ch == "b" and nxt == "'"):
            _, pos = _scan_rust_char_or_lifetime(text, pos if ch == "'" else pos + 1)
            continue
        if ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}") and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:pos].strip())
            start = pos + 1
        pos += 1
    parts.append(text[start:].strip())
    return parts


def _is_rust_test_attr(attr_inner: str) -> bool:
    cleaned = _strip_rust_comments(attr_inner).strip()
    normalized = re.sub(r"\s*::\s*", "::", cleaned)
    if RUST_TEST_ATTR_RE.match(normalized) is not None:
        return True
    cfg_match = RUST_CFG_ATTR_RE.match(normalized)
    if cfg_match is None:
        return False
    args = _split_rust_top_level_commas(cfg_match.group(1))
    return any(_is_rust_test_attr(sub_attr) for sub_attr in args[1:] if sub_attr)


def _skip_rust_paren_group(tokens: Sequence[_LexToken], start: int) -> int:
    depth = 0
    cursor = start
    while cursor < len(tokens):
        if tokens[cursor].value == "(":
            depth += 1
        elif tokens[cursor].value == ")":
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return cursor


def extract_rust_declarations(source: str) -> list[Declaration]:
    """Extract test-attributed Rust functions across all .rs files."""
    tokens = _lex_rust(source)
    declarations: list[Declaration] = []
    has_test_attr = False
    index = 0
    total = len(tokens)

    while index < total:
        tok = tokens[index]
        if tok.kind == "attr":
            if _is_rust_test_attr(tok.value):
                has_test_attr = True
            index += 1
            continue

        if tok.kind == "ident" and tok.value == "fn":
            if index + 2 < total and tokens[index + 1].kind == "ident" and tokens[index + 2].value in ("(", "<"):
                if has_test_attr:
                    declarations.append(Declaration(name=tokens[index + 1].value, line=tok.line))
                has_test_attr = False
                index += 2
                continue
            has_test_attr = False
            index += 1
            continue

        if tok.kind == "ident" and tok.value in RUST_FN_QUALIFIERS:
            index += 1
            if tok.value == "pub" and index < total and tokens[index].value == "(":
                index = _skip_rust_paren_group(tokens, index)
            elif tok.value == "extern" and index < total and tokens[index].kind == "string":
                index += 1
            continue

        if tok.value in (";", "{", "}") or (tok.kind == "ident" and tok.value in RUST_RESET_KEYWORDS):
            has_test_attr = False
        index += 1

    return declarations


def extract_declarations(language: Language, source: str) -> list[Declaration]:
    """Extract test declarations for a single file based on its language."""
    if language == "go":
        return extract_go_declarations(source)
    if language == "python":
        return extract_python_declarations(source)
    if language == "ts_js":
        return extract_ts_js_declarations(source)
    return extract_rust_declarations(source)


def _validate_baseline_entry(entry: str, baseline_path: Path, lineno: int) -> tuple[str, ViolationKind]:
    parts = entry.split("::", 2)
    if len(parts) != 3:
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: malformed baseline entry '{entry}'; "
            "expected '<rel-posix-path>::<kind>::<identifier>'",
        )
    rel_path, kind, identifier = parts
    if not rel_path or rel_path != rel_path.strip() or "\\" in rel_path or rel_path.startswith("/"):
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: malformed path '{rel_path}'; must be a relative POSIX path",
        )
    segments = rel_path.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: malformed path '{rel_path}'; contains empty or dot segments",
        )
    if kind not in ("file", "test"):
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: invalid kind '{kind}'; expected 'file' or 'test'",
        )
    if not identifier:
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: malformed baseline entry '{entry}'; identifier must not be empty",
        )
    if kind == "file" and PurePosixPath(rel_path).name != identifier:
        raise CheckerConfigError(
            f"{baseline_path}:{lineno}: malformed file entry '{entry}'; "
            f"identifier must match basename '{PurePosixPath(rel_path).name}'",
        )
    validated_kind: ViolationKind = "file" if kind == "file" else "test"
    return entry, validated_kind


def load_baseline(baseline_path: Path) -> Counter[str]:
    """Load and validate a line-oriented shrink-only baseline file."""
    if not baseline_path.exists():
        raise CheckerConfigError(f"baseline file not found: {baseline_path}")
    if not baseline_path.is_file():
        raise CheckerConfigError(f"baseline path is not a file: {baseline_path}")
    try:
        raw_text = baseline_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckerConfigError(f"failed to read baseline file {baseline_path}: {exc}") from exc

    entries: Counter[str] = Counter()
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        validated, kind = _validate_baseline_entry(line, baseline_path, lineno)
        if kind == "file" and entries[validated] >= 1:
            raise CheckerConfigError(f"{baseline_path}:{lineno}: duplicate baseline entry: {validated}")
        entries[validated] += 1
    return entries


def _lstat_entry(path: Path) -> os.stat_result:
    try:
        return path.lstat()
    except OSError as exc:
        raise CheckerConfigError(f"failed to inspect path {path}: {exc}") from exc


def scan_root(root: Path) -> tuple[int, tuple[Violation, ...]]:
    """Scan test files under root and return (scanned_file_count, sorted_violations)."""
    if not root.exists():
        raise CheckerConfigError(f"root directory not found: {root}")
    if not root.is_dir():
        raise CheckerConfigError(f"root path is not a directory: {root}")

    scanned_files = 0
    violations: list[Violation] = []

    def on_walk_error(exc: OSError) -> None:
        raise CheckerConfigError(f"failed to traverse directory under {root}: {exc}") from exc

    for dirpath, dirnames, filenames in root.walk(top_down=True, on_error=on_walk_error, follow_symlinks=False):
        dirnames[:] = [
            name
            for name in sorted(dirnames)
            if name not in SKIP_DIRS and not stat.S_ISLNK(_lstat_entry(dirpath / name).st_mode)
        ]
        rel_dir = dirpath.relative_to(root)
        for filename in sorted(filenames):
            file_path = dirpath / filename
            mode = _lstat_entry(file_path).st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                continue

            rel_posix = PurePosixPath(*rel_dir.parts, filename)
            classification = classify_file(rel_posix)
            if classification is None:
                continue

            language, check_filename = classification
            scanned_files += 1
            rel_str = str(rel_posix)

            if check_filename:
                file_marker = find_review_marker(filename)
                if file_marker is not None:
                    violations.append(
                        Violation(
                            rel_path=rel_str,
                            line=1,
                            kind="file",
                            name=filename,
                            marker=file_marker,
                        ),
                    )

            try:
                source = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                raise CheckerConfigError(f"failed to read test file {file_path}: {exc}") from exc

            for decl in extract_declarations(language, source):
                marker = find_review_marker(decl.name)
                if marker is not None:
                    violations.append(
                        Violation(
                            rel_path=rel_str,
                            line=decl.line,
                            kind="test",
                            name=decl.name,
                            marker=marker,
                        ),
                    )

    violations.sort(key=lambda item: (item.rel_path, item.line, item.kind, item.name))
    return scanned_files, tuple(violations)


def evaluate_root(
    root: Path,
    baseline_entries: Mapping[str, int],
    *,
    base_baseline_entries: Mapping[str, int] | None = None,
) -> CheckReport:
    """Scan root and compare discovered violations against baseline_entries by count."""
    scanned_files, violations = scan_root(root)
    remaining: Counter[str] = Counter(baseline_entries)
    unbaselined: list[Violation] = []
    for item in violations:
        key = item.baseline_key
        if remaining[key] > 0:
            remaining[key] -= 1
        else:
            unbaselined.append(item)
    stale_entries = tuple(entry for entry in sorted(remaining) for _ in range(remaining[entry]) if remaining[entry] > 0)
    added_entries: tuple[str, ...] = ()
    if base_baseline_entries is not None:
        added_entries = tuple(
            entry
            for entry in sorted(baseline_entries)
            for _ in range(max(0, baseline_entries[entry] - base_baseline_entries.get(entry, 0)))
        )
    return CheckReport(
        scanned_files=scanned_files,
        violations=violations,
        unbaselined=tuple(unbaselined),
        stale_entries=stale_entries,
        added_baseline_entries=added_entries,
    )


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Reject review-process names in test filenames and test declarations. "
            "Pass --base-baseline with the base branch's baseline file in CI to enforce shrink-only updates."
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(),
        help="Repository root directory to scan (default: .)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        required=True,
        help="Path to the shrink-only baseline file",
    )
    parser.add_argument(
        "--base-baseline",
        type=Path,
        default=None,
        help="Optional base revision baseline file; fails if --baseline adds entries or raises counts",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        baseline_entries = load_baseline(args.baseline)
        base_entries = load_baseline(args.base_baseline) if args.base_baseline is not None else None
        report = evaluate_root(args.root, baseline_entries, base_baseline_entries=base_entries)
    except CheckerConfigError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    if report.passed:
        sys.stdout.write(
            f"PASS: checked {report.scanned_files} test files; "
            "no unbaselined review-named tests or stale baseline entries.\n",
        )
        return 0

    for violation in report.unbaselined:
        sys.stderr.write(f"{violation.format_diagnostic()}\n")
    for entry in report.stale_entries:
        sys.stderr.write(f"stale baseline entry: {entry}; delete it from {args.baseline}\n")
    for entry in report.added_baseline_entries:
        sys.stderr.write(
            f"added baseline entry: {entry}; baseline is shrink-only relative to {args.base_baseline}\n",
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
