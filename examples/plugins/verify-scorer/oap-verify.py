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
HUNK_HDR_RE = re.compile(r"^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: |$)")
SIMILARITY_HDR_RE = re.compile(r"^(?:similarity|dissimilarity) index ([0-9]{1,3})%$")
INDEX_HDR_RE = re.compile(r"^index [0-9a-fA-F]+\.\.[0-9a-fA-F]+(?: ([0-7]{6,7}))?$")
MAX_HUNK_INT = (1 << 31) - 1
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


def parse_quoted_token(rest: str) -> tuple[str, str] | None:
    """Strictly parse a git C-quoted path token; return None on any syntax error."""
    if not rest.startswith('"'):
        return None
    buf = bytearray()
    i = 1
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch == '"':
            return buf.decode("utf-8", errors="replace"), rest[i + 1 :]
        if ch != "\\":
            buf.extend(ch.encode("utf-8", errors="replace"))
            i += 1
            continue
        i += 1
        if i >= n:
            return None
        esc = rest[i]
        if esc in SIMPLE_UNESCAPES:
            buf.extend(SIMPLE_UNESCAPES[esc].encode("utf-8"))
            i += 1
        elif "0" <= esc <= "3":
            if i + 2 >= n:
                return None
            d1, d2 = rest[i + 1], rest[i + 2]
            if not ("0" <= d1 <= "7" and "0" <= d2 <= "7"):
                return None
            val = int(esc + d1 + d2, 8)
            if val > 0xFF:
                return None
            buf.append(val)
            i += 3
        else:
            return None
    # Unterminated quote fails closed.
    return None


def decode_single_token(raw: str) -> str | None:
    stripped = raw.strip()
    if not stripped:
        return None
    if stripped.startswith('"'):
        parsed = parse_quoted_token(stripped)
        if parsed is None:
            return None
        tok, rem = parsed
        if rem != "" or not tok:
            return None
        return tok
    if '"' in stripped:
        return None
    return stripped


def parse_unified_header_candidates(rest: str, active_git_paths: set[str]) -> tuple[list[str], list[str], bool]:
    """Returns (primary_paths, extra_prefix_paths_to_validate, ok)."""
    trimmed = rest.lstrip(" \t")
    if not trimmed:
        return [], [], False
    if trimmed.startswith('"'):
        parsed = parse_quoted_token(trimmed)
        if parsed is None:
            return [], [], False
        tok, rem = parsed
        if not tok or (rem != "" and rem[0] not in (" ", "\t")):
            return [], [], False
        if tok == "/dev/null":
            return [], [], True
        return [tok], [], True

    has_tab = "\t" in trimmed
    if has_tab:
        trimmed = trimmed.split("\t", 1)[0].strip()
    else:
        trimmed = trimmed.strip()

    if not trimmed or trimmed == "/dev/null" or (not has_tab and trimmed.startswith("/dev/null ")):
        return [], [], True
    if '"' in trimmed:
        return [], [], False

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
        return [trimmed], extra_prefixes, True
    return [trimmed] + extra_prefixes, [], True


def parse_diff_git_line(rest: str) -> list[str] | None:
    cur = rest.strip()
    if not cur:
        return None
    if cur.startswith('"'):
        parsed = parse_quoted_token(cur)
        if parsed is None:
            return None
        first, rem = parsed
        if not first or not rem.startswith(" "):
            return None
        second = decode_single_token(rem)
        if second is None:
            return None
        return [first, second]

    # Handle unquoted first path + C-quoted second path (e.g. a/clean.txt "b/sub\303\251/.mcp.json")
    if ' "' in cur:
        for marker in (' "b/', ' "'):
            idx = cur.find(marker)
            if idx != -1:
                first = cur[:idx].strip()
                if not first or '"' in first:
                    return None
                second = decode_single_token(cur[idx + 1 :])
                if second is None:
                    return None
                return [first, second]
        return None

    if '"' in cur:
        return None

    # Handle two unquoted paths ("a/<path> b/<path>")
    parts = cur.split(" b/", 1)
    if len(parts) == 2 and parts[0]:
        return [parts[0], "b/" + parts[1]]
    toks = cur.split()
    if len(toks) != 2:
        return None
    return toks


def parse_binary_diff_line(line: str) -> tuple[list[str], bool] | None:
    if not line.startswith("Binary files ") or not line.endswith(" differ"):
        return None
    body = line[len("Binary files ") : -len(" differ")]
    if not body:
        return [], False

    # Quoted first path: "p1" and <p2>
    if body.startswith('"'):
        parsed = parse_quoted_token(body)
        if parsed is None:
            return [], False
        first, rem = parsed
        if not first or not rem.startswith(" and "):
            return [], False
        second = decode_single_token(rem[len(" and ") :])
        if second is None:
            return [], False
        return [first, second], True

    # Unquoted first path + quoted second path: p1 and "p2"
    if ' and "' in body:
        sep = ' and "'
        start = 0
        while True:
            idx = body.find(sep, start)
            if idx == -1:
                break
            left = body[:idx].strip()
            if left and '"' not in left:
                second = decode_single_token(body[idx + len(" and ") :])
                if second is not None:
                    return [left, second], True
            start = idx + 1
        return [], False

    if '"' in body:
        return [], False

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
    return (out, True) if found else ([], False)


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
    saw_old_header = False
    hunk_allowed = False
    flags = {"conflict": False, "mcp": False, "git_tamper": "\x00" in diff_text}

    # Split strictly on LF (matching git/patch) so \f, \v, \u2028, or bare \r inside
    # hunk lines cannot prematurely terminate hunk line counting, and drop only the
    # single synthetic empty sentinel produced by a trailing '\n'.
    raw_lines = diff_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    for raw_line in raw_lines:
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line

        if old_rem > 0 or new_rem > 0:
            if line.startswith("-"):
                if old_rem == 0:
                    flags["git_tamper"] = True
                    continue
                old_rem -= 1
                changed_lines += 1
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            if line.startswith("+"):
                if new_rem == 0:
                    flags["git_tamper"] = True
                    continue
                new_rem -= 1
                changed_lines += 1
                added = line[1:]
                if added.startswith("<<<<<<< ") or added.rstrip() == "=======" or added.startswith(">>>>>>> "):
                    flags["conflict"] = True
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            if line == "" or line.startswith(" "):
                if old_rem == 0 or new_rem == 0:
                    flags["git_tamper"] = True
                    continue
                old_rem -= 1
                new_rem -= 1
                if old_rem == 0 and new_rem == 0:
                    active_git_paths = set()
                continue
            if line.startswith("\\ "):
                continue
            # Interrupted / malformed hunk fails closed.
            flags["git_tamper"] = True
            old_rem = 0
            new_rem = 0
            active_git_paths = set()
            continue

        if line == "":
            saw_old_header = False
            hunk_allowed = False
            active_git_paths = set()
            continue

        if hunk_allowed and line.startswith("\\ "):
            if has_header_control_chars(line):
                flags["git_tamper"] = True
            continue

        if line.startswith("diff --git "):
            saw_old_header = False
            hunk_allowed = False
            active_git_paths = set()
            if has_header_control_chars(line):
                flags["git_tamper"] = True
                continue
            parsed_git = parse_diff_git_line(line[len("diff --git ") :])
            if parsed_git is None:
                flags["git_tamper"] = True
                continue
            for tok in parsed_git:
                active_git_paths.add(tok)
                check_and_record_path(tok, files, seen, flags, sensitive_hits)
            continue

        if line.startswith(("--- ", "---\t", "+++ ", "+++\t")):
            if has_header_control_chars(line, allow_tab=True):
                flags["git_tamper"] = True
                continue
            primary, extra, ok = parse_unified_header_candidates(line[4:], active_git_paths)
            if not ok:
                flags["git_tamper"] = True
                continue
            for cand in primary:
                check_and_record_path(cand, files, seen, flags, sensitive_hits)
            for cand in extra:
                check_and_record_path(cand, files, seen, flags, sensitive_hits, record_file=False)
            if line.startswith(("--- ", "---\t")):
                saw_old_header = True
                hunk_allowed = False
            else:
                hunk_allowed = saw_old_header
                saw_old_header = False
                active_git_paths = set()
            continue

        matched_rc = False
        for prefix in RENAME_COPY_PREFIXES:
            if line.startswith(prefix):
                saw_old_header = False
                hunk_allowed = False
                if has_header_control_chars(line):
                    flags["git_tamper"] = True
                else:
                    tok = decode_single_token(line[len(prefix) :])
                    if tok is None:
                        flags["git_tamper"] = True
                    else:
                        check_and_record_path(tok, files, seen, flags, sensitive_hits, forbid_dev_null=True)
                matched_rc = True
                break
        if matched_rc:
            continue

        matched_mode = False
        for prefix in MODE_PREFIXES:
            if line.startswith(prefix):
                saw_old_header = False
                hunk_allowed = False
                if has_header_control_chars(line) or not is_regular_file_mode(line[len(prefix) :].strip()):
                    flags["git_tamper"] = True
                matched_mode = True
                break
        if matched_mode:
            continue

        if line.startswith("index "):
            saw_old_header = False
            hunk_allowed = False
            m_idx = INDEX_HDR_RE.match(line)
            if has_header_control_chars(line) or m_idx is None:
                flags["git_tamper"] = True
            elif m_idx.group(1) is not None and not is_regular_file_mode(m_idx.group(1)):
                flags["git_tamper"] = True
            continue

        m_sim = SIMILARITY_HDR_RE.match(line)
        if m_sim is not None:
            saw_old_header = False
            hunk_allowed = False
            if int(m_sim.group(1)) > 100:
                flags["git_tamper"] = True
            continue

        bin_parsed = parse_binary_diff_line(line)
        if bin_parsed is not None:
            saw_old_header = False
            hunk_allowed = False
            active_git_paths = set()
            bin_paths, ok = bin_parsed
            if has_header_control_chars(line) or not ok:
                flags["git_tamper"] = True
                continue
            for tok in bin_paths:
                check_and_record_path(tok, files, seen, flags, sensitive_hits)
            continue

        m_hunk = HUNK_HDR_RE.match(line)
        if m_hunk is not None:
            if not hunk_allowed or has_header_control_chars(line, allow_tab=True):
                flags["git_tamper"] = True
                continue
            g1, g2, g3, g4 = m_hunk.group(1), m_hunk.group(2), m_hunk.group(3), m_hunk.group(4)
            if any(len(g) > 10 for g in (g1, g2, g3, g4) if g is not None):
                flags["git_tamper"] = True
                continue
            old_start = int(g1)
            old_count = int(g2) if g2 is not None else 1
            new_start = int(g3)
            new_count = int(g4) if g4 is not None else 1
            if (
                old_start > MAX_HUNK_INT
                or old_count > MAX_HUNK_INT
                or new_start > MAX_HUNK_INT
                or new_count > MAX_HUNK_INT
            ):
                flags["git_tamper"] = True
                continue
            old_rem = old_count
            new_rem = new_count
            continue

        # Any other non-empty line outside a hunk (e.g. GIT binary patch, Index:,
        # orphan/malformed @@, context-diff headers, indented headers) fails closed.
        flags["git_tamper"] = True

    if old_rem > 0 or new_rem > 0:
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
