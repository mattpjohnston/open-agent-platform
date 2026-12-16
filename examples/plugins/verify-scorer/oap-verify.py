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
HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
SIMILARITY_HDR_RE = re.compile(r"^(?:similarity|dissimilarity) index \d{1,3}%$")
INDEX_HDR_RE = re.compile(r"^index [0-9a-fA-F]+\.\.[0-9a-fA-F]+(?: ([0-7]{6,7}))?$")
RENAME_COPY_PREFIXES = (
    "rename from ",
    "rename to ",
    "rename old ",
    "rename new ",
    "copy from ",
    "copy to ",
)
MODE_PREFIXES = (
    "new file mode ",
    "deleted file mode ",
    "old mode ",
    "new mode ",
)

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


def has_header_control_chars(line: str, *, allow_tab: bool = False) -> bool:
    for ch in line:
        code = ord(ch)
        if code == 0x7F or (code < 0x20 and not (allow_tab and ch == "\t")):
            return True
    return False


def is_regular_file_mode(mode_str: str) -> bool:
    if not (6 <= len(mode_str) <= 7) or not all(ch in "01234567" for ch in mode_str):
        return False
    val = int(mode_str, 8)
    return 0o100000 <= val <= 0o100777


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


def parse_quoted_token(rest: str) -> tuple[str, str]:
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


def decode_single_token(raw: str) -> str:
    stripped = raw.strip()
    if stripped.startswith('"'):
        tok, _ = parse_quoted_token(stripped)
        return tok
    return stripped


def parse_unified_header_candidates(rest: str, active_git_paths: set[str]) -> tuple[list[str], list[str]]:
    """Returns (primary_paths, extra_prefix_paths_to_validate)."""
    trimmed = rest.lstrip(" \t")
    if trimmed.endswith("\r"):
        trimmed = trimmed[:-1]
    if not trimmed:
        return [], []
    if trimmed.startswith('"'):
        tok, _ = parse_quoted_token(trimmed)
        return ([tok] if tok else []), []

    has_tab = "\t" in trimmed
    if has_tab:
        trimmed = trimmed.split("\t", 1)[0].strip()
    else:
        trimmed = trimmed.strip()

    if not trimmed or trimmed == "/dev/null" or (not has_tab and trimmed.startswith("/dev/null ")):
        return [], []

    extra_prefixes: list[str] = []
    if not has_tab and " " in trimmed:
        # Traditional unified headers allow space-delimited timestamps accepted by
        # git apply / patch; always validate every space-delimited prefix regardless
        # of prior diff --git headers.
        for idx, ch in enumerate(trimmed):
            if ch == " ":
                prefix = trimmed[:idx].strip()
                if prefix and prefix != trimmed and prefix not in extra_prefixes:
                    extra_prefixes.append(prefix)

    if trimmed in active_git_paths:
        return [trimmed], extra_prefixes
    return [trimmed] + extra_prefixes, []


def parse_diff_git_line(rest: str) -> list[str]:
    cur = rest.strip()
    if not cur:
        return []
    if cur.startswith('"'):
        first, rem = parse_quoted_token(cur)
        rem = rem.lstrip()
        out = [first] if first else []
        if rem:
            out.append(decode_single_token(rem))
        return out

    # Handle unquoted first path + C-quoted second path (e.g. a/clean.txt "b/sub\303\251/.mcp.json")
    for marker in (' "b/', ' "'):
        idx = cur.find(marker)
        if idx != -1:
            first = cur[:idx].strip()
            second, _ = parse_quoted_token(cur[idx + 1 :])
            return [tok for tok in (first, second) if tok]

    # Handle two unquoted paths ("a/<path> b/<path>")
    parts = cur.split(" b/", 1)
    if len(parts) == 2:
        return [parts[0], "b/" + parts[1]]
    return [decode_single_token(tok) for tok in cur.split()]


def parse_binary_diff_line(line: str) -> list[str] | None:
    if not line.startswith("Binary files ") or not line.endswith(" differ"):
        return None
    body = line[len("Binary files ") : -len(" differ")]
    if not body:
        return None

    # Quoted first path: "p1" and <p2>
    if body.startswith('"'):
        first, rem = parse_quoted_token(body)
        if not rem.startswith(" and "):
            return None
        second_raw = rem[len(" and ") :]
        return [first, decode_single_token(second_raw)]

    # Unquoted first path + quoted second path: p1 and "p2"
    if body.endswith('"'):
        sep = ' and "'
        start = 0
        while True:
            idx = body.find(sep, start)
            if idx == -1:
                break
            second, trailing = parse_quoted_token(body[idx + len(" and ") :])
            if trailing == "":
                return [body[:idx], second]
            start = idx + 1

    # Unquoted paths: validate every " and " split candidate to avoid greedy splitting
    # when either filename contains literal " and ".
    out: list[str] = []
    start = 0
    found = False
    while True:
        idx = body.find(" and ", start)
        if idx == -1:
            break
        found = True
        left = body[:idx].strip()
        right = body[idx + len(" and ") :].strip()
        if left and left not in out:
            out.append(left)
        if right and right not in out:
            out.append(right)
        start = idx + 1
    return out if found else None


def strip_ab_prefix(raw: str) -> str:
    if raw.startswith("a/") or raw.startswith("b/"):
        return raw[2:]
    return raw


def normalize_rel_path(path_str: str) -> str:
    norm = posixpath.normpath(path_str)
    while norm.startswith("./"):
        norm = norm[2:]
    return "" if norm == "." else norm


def is_sensitive_rel(rel: str) -> bool:
    lower_rel = rel.lower()
    return lower_rel in SENSITIVE_FILES or lower_rel.startswith(SENSITIVE_PREFIXES)


def check_and_record_path(
    raw_path: str,
    files: list[str],
    seen: set[str],
    flags: dict[str, bool],
    sensitive_hits: list[str],
    *,
    record_file: bool = True,
    forbid_dev_null: bool = False,
) -> None:
    if not raw_path:
        return
    if raw_path == "/dev/null":
        if forbid_dev_null:
            flags["git_tamper"] = True
        return
    if "\x00" in raw_path:
        flags["git_tamper"] = True
        return

    slashed = raw_path.replace("\\", "/")
    unprefixed = strip_ab_prefix(slashed)
    if unprefixed.startswith("/"):
        flags["git_tamper"] = True

    parts = [p for p in unprefixed.split("/") if p not in ("", ".")]
    lower_parts = [p.lower() for p in parts]
    if ".." in parts or ".git" in lower_parts:
        flags["git_tamper"] = True
    if ".mcp.json" in lower_parts:
        flags["mcp"] = True

    norm = normalize_rel_path(unprefixed)
    if norm and is_sensitive_rel(norm) and norm not in sensitive_hits:
        sensitive_hits.append(norm)

    # git apply / patch -p1 strips ANY first path component (e.g. orig/go.mod,
    # orig//etc/passwd, or diff.mnemonicPrefix i/.github/ci.yml), so also inspect
    # the -p1-stripped tail for both absolute escapes and sensitive paths.
    if "/" in slashed and not slashed.startswith("/"):
        p1_tail = slashed.split("/", 1)[1]
        if p1_tail.startswith("/"):
            flags["git_tamper"] = True
        p1_norm = normalize_rel_path(p1_tail)
        if p1_norm and is_sensitive_rel(p1_norm) and p1_norm not in sensitive_hits:
            sensitive_hits.append(p1_norm)

    if record_file and norm and norm not in seen:
        seen.add(norm)
        files.append(norm)


def parse_diff(diff_text: str) -> tuple[list[str], int, bool, bool, bool, list[str]]:
    files: list[str] = []
    seen: set[str] = set()
    sensitive_hits: list[str] = []
    active_git_paths: set[str] = set()
    changed_lines = 0
    old_rem = 0
    new_rem = 0
    flags = {"conflict": False, "mcp": False, "git_tamper": "\x00" in diff_text}

    # Split strictly on LF (matching git/patch) so \f, \v, \u2028, or bare \r inside
    # hunk lines cannot prematurely terminate hunk line counting.
    for raw_line in diff_text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line

        if old_rem > 0 or new_rem > 0:
            if line.startswith("diff --git ") or line.startswith("@@ ") or parse_binary_diff_line(line) is not None:
                old_rem = 0
                new_rem = 0
                active_git_paths = set()
            elif line.startswith("-") and old_rem > 0:
                old_rem -= 1
                changed_lines += 1
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            elif line.startswith("+") and new_rem > 0:
                new_rem -= 1
                changed_lines += 1
                added = line[1:]
                if added.startswith("<<<<<<< ") or added.rstrip() == "=======" or added.startswith(">>>>>>> "):
                    flags["conflict"] = True
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            elif (line == "" or line.startswith(" ")) and old_rem > 0 and new_rem > 0:
                old_rem -= 1
                new_rem -= 1
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            elif line.startswith("\\ "):
                continue
            else:
                old_rem = 0
                new_rem = 0
                active_git_paths = set()

        if line == "":
            active_git_paths = set()
            continue

        if line.startswith("\\ "):
            if has_header_control_chars(line):
                flags["git_tamper"] = True
            continue

        if line.startswith("diff --git "):
            if has_header_control_chars(line):
                flags["git_tamper"] = True
                continue
            active_git_paths = set()
            for tok in parse_diff_git_line(line[len("diff --git ") :]):
                active_git_paths.add(tok)
                check_and_record_path(tok, files, seen, flags, sensitive_hits)
            continue

        if line.startswith(("--- ", "---\t", "+++ ", "+++\t")):
            if has_header_control_chars(line, allow_tab=True):
                flags["git_tamper"] = True
                continue
            primary, extra = parse_unified_header_candidates(line[4:], active_git_paths)
            for cand in primary:
                check_and_record_path(cand, files, seen, flags, sensitive_hits)
            for cand in extra:
                check_and_record_path(cand, files, seen, flags, sensitive_hits, record_file=False)
            if line.startswith(("+++ ", "+++\t")):
                active_git_paths = set()
            continue

        matched_rc = False
        for prefix in RENAME_COPY_PREFIXES:
            if line.startswith(prefix):
                if has_header_control_chars(line):
                    flags["git_tamper"] = True
                else:
                    tok = decode_single_token(line[len(prefix) :])
                    check_and_record_path(tok, files, seen, flags, sensitive_hits, forbid_dev_null=True)
                matched_rc = True
                break
        if matched_rc:
            continue

        matched_mode = False
        for prefix in MODE_PREFIXES:
            if line.startswith(prefix):
                if has_header_control_chars(line) or not is_regular_file_mode(line[len(prefix) :].strip()):
                    flags["git_tamper"] = True
                matched_mode = True
                break
        if matched_mode:
            continue

        if line.startswith("index "):
            m_idx = INDEX_HDR_RE.match(line)
            if has_header_control_chars(line) or m_idx is None:
                flags["git_tamper"] = True
            elif m_idx.group(1) is not None and not is_regular_file_mode(m_idx.group(1)):
                flags["git_tamper"] = True
            continue

        if SIMILARITY_HDR_RE.match(line):
            continue

        bin_paths = parse_binary_diff_line(line)
        if bin_paths is not None:
            active_git_paths = set()
            if has_header_control_chars(line):
                flags["git_tamper"] = True
                continue
            for tok in bin_paths:
                check_and_record_path(tok, files, seen, flags, sensitive_hits)
            continue

        m_hunk = HUNK_HDR_RE.match(line)
        if m_hunk:
            if has_header_control_chars(line, allow_tab=True):
                flags["git_tamper"] = True
                continue
            old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            continue

        # Any other non-empty line outside a hunk (e.g. GIT binary patch, Index:,
        # context-diff headers, indented headers) fails closed.
        flags["git_tamper"] = True

    return files, changed_lines, flags["conflict"], flags["mcp"], flags["git_tamper"], sensitive_hits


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

    files, changed_lines, has_conflict, has_mcp, has_git_tamper, sensitive_hits = parse_diff(diff_text)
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

    if sensitive_hits:
        return verdict("AMBIGUOUS", 0.5, f"sensitive path modified ({sensitive_hits[0]})", needs_human_gate=True)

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
