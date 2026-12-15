#!/usr/bin/env python3
"""Reference oap.plugin.v1 three-way verifier plugin (oap-verify)."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

PROTOCOL = "oap.plugin.v1"
SENSITIVE_PREFIXES = (".github/", "formal/")
SENSITIVE_FILES = {"go.mod", "go.sum", "dockerfile", ".oap.yaml"}
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
BINARY_DIFF_RE = re.compile(r"^Binary files (.+) and (.+) differ$")

SIMPLE_UNESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    '"': '"',
}


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def emit_error(msg: str) -> int:
    return emit({"protocol": PROTOCOL, "error": sanitize_summary(msg)})


def sanitize_summary(text: str) -> str:
    cleaned = CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > 240:
        return cleaned[:237] + "..."
    return cleaned


def decode_c_quoted(raw: str) -> str:
    if not raw.startswith('"'):
        return raw
    buf = bytearray()
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == '"':
            break
        if ch != "\\":
            buf.extend(ch.encode("utf-8", errors="replace"))
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = raw[i]
        if esc in SIMPLE_UNESCAPES:
            buf.extend(SIMPLE_UNESCAPES[esc].encode("utf-8"))
            i += 1
        elif "0" <= esc <= "7":
            oct_digits = esc
            j = i + 1
            while j < n and len(oct_digits) < 3 and "0" <= raw[j] <= "7":
                oct_digits += raw[j]
                j += 1
            buf.append(int(oct_digits, 8) & 0xFF)
            i = j
        else:
            buf.extend(esc.encode("utf-8", errors="replace"))
            i += 1
    return buf.decode("utf-8", errors="replace")


def parse_diff_header_token(rest: str) -> tuple[str, str]:
    rest = rest.lstrip()
    if not rest:
        return "", ""
    if rest.startswith('"'):
        i = 1
        n = len(rest)
        while i < n:
            if rest[i] == "\\":
                i += 2
                continue
            if rest[i] == '"':
                return decode_c_quoted(rest[: i + 1]), rest[i + 1 :]
            i += 1
        return decode_c_quoted(rest), ""
    if "\t" in rest:
        path_part, rem = rest.split("\t", 1)
        return path_part.strip(), rem
    return rest.rstrip("\r\n"), ""


def parse_diff_git_line(rest: str) -> list[str]:
    out: list[str] = []
    cur = rest.strip()
    if not cur:
        return out
    if cur.startswith('"'):
        first, rem = parse_diff_header_token(cur)
        if first:
            out.append(first)
        if rem.strip():
            second, _ = parse_diff_header_token(rem)
            if second:
                out.append(second)
        return out
    # Unquoted "a/<path> b/<path>" (if paths contain spaces, split at " b/")
    parts = cur.split(" b/", 1)
    if len(parts) == 2:
        out.append(parts[0])
        out.append("b/" + parts[1])
        return out
    for tok in cur.split():
        out.append(tok)
    return out


def strip_ab_prefix(raw: str) -> str:
    if raw.startswith("a/") or raw.startswith("b/"):
        return raw[2:]
    return raw


def check_and_record_path(
    raw_path: str,
    files: list[str],
    seen: set[str],
    flags: dict[str, bool],
) -> None:
    if not raw_path or raw_path == "/dev/null":
        return
    unprefixed = strip_ab_prefix(raw_path).replace("\\", "/")
    if unprefixed.startswith("/"):
        flags["git_tamper"] = True
    parts = [p for p in unprefixed.split("/") if p not in ("", ".")]
    lower_parts = [p.lower() for p in parts]
    if ".." in parts or ".git" in lower_parts:
        flags["git_tamper"] = True
    if ".mcp.json" in lower_parts:
        flags["mcp"] = True

    norm = posixpath.normpath(unprefixed)
    while norm.startswith("./"):
        norm = norm[2:]
    if norm and norm != "." and norm not in seen:
        seen.add(norm)
        files.append(norm)


def parse_diff(diff_text: str) -> tuple[list[str], int, bool, bool, bool]:
    files: list[str] = []
    seen: set[str] = set()
    changed_lines = 0
    flags = {"conflict": False, "mcp": False, "git_tamper": False}

    for line in diff_text.splitlines():
        if line.startswith(("+++ ", "--- ")):
            tok, _ = parse_diff_header_token(line[4:])
            check_and_record_path(tok, files, seen, flags)
            continue
        if line.startswith("diff --git "):
            for tok in parse_diff_git_line(line[len("diff --git ") :]):
                check_and_record_path(tok, files, seen, flags)
            continue
        if line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            _, _, rest = line.partition(" from ")
            if not rest:
                _, _, rest = line.partition(" to ")
            tok, _ = parse_diff_header_token(rest)
            check_and_record_path(tok, files, seen, flags)
            continue
        m_bin = BINARY_DIFF_RE.match(line)
        if m_bin:
            check_and_record_path(m_bin.group(1), files, seen, flags)
            check_and_record_path(m_bin.group(2), files, seen, flags)
            continue
        if line.startswith("+") or line.startswith("-"):
            changed_lines += 1
            if line.startswith("+"):
                added = line[1:]
                if added.startswith("<<<<<<< ") or added.rstrip() == "=======" or added.startswith(">>>>>>> "):
                    flags["conflict"] = True
    return files, changed_lines, flags["conflict"], flags["mcp"], flags["git_tamper"]


def run_verify_cmd(work_dir: str, verify_cmd: str) -> int:
    if not verify_cmd:
        return 0
    if not work_dir:
        return 1
    work_path = Path(work_dir)
    if work_path.is_symlink() or not work_path.is_dir():
        return 1
    try:
        args = shlex.split(verify_cmd)
    except ValueError:
        return 1
    if not args:
        return 0
    try:
        resolved_cwd = work_path.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="oap-verify-home-") as iso_home:
            proc = subprocess.run(
                args,
                cwd=str(resolved_cwd),
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": iso_home,
                    "TMPDIR": iso_home,
                },
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
            return proc.returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


def verdict(verdict_str: str, score: float, summary: str, *, needs_human_gate: bool = False) -> int:
    payload: dict[str, object] = {
        "protocol": PROTOCOL,
        "scorer": "oap-verify",
        "verdict": verdict_str,
        "score": score,
        "summary": sanitize_summary(summary),
    }
    if needs_human_gate:
        payload["needs_human_gate"] = True
    return emit(payload)


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit_error("invalid JSON request")

    if not isinstance(req, dict):
        return emit_error("request must be a JSON object")

    if req.get("protocol") != PROTOCOL or req.get("op") != "score":
        return emit_error("unsupported protocol or op")

    raw_exit = req.get("exit_code", 0)
    if isinstance(raw_exit, bool) or not isinstance(raw_exit, int):
        return emit_error("exit_code must be an integer")
    if raw_exit != 0:
        return verdict("FAIL", 0.0, f"variant exited with status {raw_exit}")

    raw_diff = req.get("diff", "")
    if raw_diff is None:
        diff_text = ""
    elif isinstance(raw_diff, str):
        diff_text = raw_diff
    else:
        return emit_error("diff must be a string")

    raw_work_dir = req.get("work_dir", "")
    if raw_work_dir is None:
        work_dir = ""
    elif isinstance(raw_work_dir, str):
        work_dir = raw_work_dir
    else:
        return emit_error("work_dir must be a string")

    files, changed_lines, has_conflict, has_mcp, has_git_tamper = parse_diff(diff_text)
    if has_mcp:
        return verdict("FAIL", 0.0, "diff introduces forbidden .mcp.json file")
    if has_git_tamper:
        return verdict("FAIL", 0.0, "diff modifies restricted .git metadata or escapes repo")
    if has_conflict:
        return verdict("FAIL", 0.0, "diff contains unresolved git conflict markers")
    if diff_text.strip() and not files:
        return verdict("FAIL", 0.0, "non-empty diff did not parse any valid file headers")

    verify_cmd = os.environ.get("OAP_VERIFY_CMD", "").strip()
    if verify_cmd:
        rc = run_verify_cmd(work_dir, verify_cmd)
        if rc != 0:
            return verdict("FAIL", 0.0, f"OAP_VERIFY_CMD failed with status {rc}")

    if not diff_text.strip():
        return verdict("AMBIGUOUS", 0.5, "empty diff requires operator confirmation", needs_human_gate=True)

    for rel in files:
        lower_rel = rel.lower()
        if lower_rel in SENSITIVE_FILES or lower_rel.startswith(SENSITIVE_PREFIXES):
            return verdict("AMBIGUOUS", 0.5, f"sensitive path modified ({rel})", needs_human_gate=True)

    max_lines_raw = os.environ.get("OAP_VERIFY_MAX_DIFF_LINES", "400").strip()
    try:
        max_lines = max(1, int(max_lines_raw))
    except ValueError:
        max_lines = 400

    if changed_lines > max_lines:
        return verdict(
            "AMBIGUOUS",
            0.5,
            f"diff changed {changed_lines} lines (limit {max_lines})",
            needs_human_gate=True,
        )

    return verdict("PASS", 1.0, f"verified {len(files)} file(s), {changed_lines} changed line(s)")


if __name__ == "__main__":
    raise SystemExit(main())
