"""Phase 1 structural rules (SL-001..SL-015) and guards (SL-G01..SL-G04)."""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from .discovery import SKIPPED_WALK_DIRS
from .manifest import MANIFEST_RULE_ID
from .models import LintFinding, RuleCategory, RuleDefinition, SkillDocument, SkillTier
from .tokens import (
    ALWAYS_ON_MAX_TOKENS,
    FRONTMATTER_MAX_TOKENS,
    SINGLE_SKILL_MAX_TOKENS,
    SKILL_MD_MAX_LINES,
)

UPSTREAM_SPEC_RULE = RuleDefinition(
    rule_id="SL-REF",
    category=RuleCategory.UPSTREAM_SPEC,
    title="Upstream Agent Skills spec validation",
    summary="Delegates frontmatter, name, directory match, and length checks to skills-ref validate.",
)

STRUCTURAL_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="SL-001",
        category=RuleCategory.STRUCTURAL,
        title="Explicit trigger phrase in description",
        summary="Frontmatter description must contain an explicit activation trigger phrase such as 'Use when'.",
    ),
    RuleDefinition(
        rule_id="SL-002",
        category=RuleCategory.STRUCTURAL,
        title="Shallow, existing local file references",
        summary="Local file references in SKILL.md must stay inside the skill directory, exist on disk, and nest at most one level deep.",
    ),
    RuleDefinition(
        rule_id="SL-003",
        category=RuleCategory.STRUCTURAL,
        title="Progressive disclosure token budget",
        summary="Frontmatter must stay at or under 250 estimated tokens and a single SKILL.md must stay at or under 5,000 estimated tokens.",
    ),
    RuleDefinition(
        rule_id="SL-004",
        category=RuleCategory.STRUCTURAL,
        title="Numbered procedural steps",
        summary="SKILL.md must define at least two sequential numbered steps starting at 1.",
    ),
    RuleDefinition(
        rule_id="SL-005",
        category=RuleCategory.STRUCTURAL,
        title="Concrete command with verification check",
        summary="SKILL.md must pair at least one concrete command with an explicit verification check.",
    ),
    RuleDefinition(
        rule_id="SL-006",
        category=RuleCategory.STRUCTURAL,
        title="Non-trivial error recovery table",
        summary="SKILL.md must include a Markdown error recovery table with concrete fixes and ban vague 'try again' advice.",
    ),
    RuleDefinition(
        rule_id="SL-007",
        category=RuleCategory.STRUCTURAL,
        title="Explicit stop or escalation condition",
        summary="SKILL.md must state a concrete condition under which execution stops or escalates.",
    ),
    RuleDefinition(
        rule_id="SL-008",
        category=RuleCategory.STRUCTURAL,
        title="Idempotent temporary path naming",
        summary="SKILL.md and scripts must not hardcode static shared paths under /tmp or /var/tmp.",
    ),
    RuleDefinition(
        rule_id="SL-009",
        category=RuleCategory.STRUCTURAL,
        title="Ban stale workaround comments",
        summary="Skill scripts, tests, and code blocks must not contain stale workaround comments or untracked lint suppressions.",
    ),
    RuleDefinition(
        rule_id="SL-010",
        category=RuleCategory.STRUCTURAL,
        title="Prefer deterministic checks over prose rules",
        summary="SKILL.md must not prescribe manual prose style or lint checks in place of deterministic tooling.",
    ),
    RuleDefinition(
        rule_id="SL-011",
        category=RuleCategory.STRUCTURAL,
        title="Script unit tests present",
        summary="Every skill containing files under scripts/ must provide unit tests under tests/.",
    ),
    RuleDefinition(
        rule_id="SL-012",
        category=RuleCategory.STRUCTURAL,
        title="Strict script error handling and help contract",
        summary="Scripts under scripts/ must use strict error handling and expose --help or -h usage.",
    ),
    RuleDefinition(
        rule_id="SL-013",
        category=RuleCategory.STRUCTURAL,
        title="Secret scan",
        summary="No file inside a skill directory may contain hardcoded tokens, private keys, or credential assignments.",
    ),
    RuleDefinition(
        rule_id="SL-014",
        category=RuleCategory.STRUCTURAL,
        title="Prompt-injection scan",
        summary="No file inside a skill directory may contain instruction-override phrases or hidden bidi/zero-width Unicode controls.",
    ),
    RuleDefinition(
        rule_id="SL-015",
        category=RuleCategory.STRUCTURAL,
        title="Zero unallowlisted network calls in scripts",
        summary="Scripts under scripts/ must not make outbound network calls unless targeting loopback or an endpoint allowlisted in metadata.",
    ),
)

GUARD_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id=MANIFEST_RULE_ID,
        category=RuleCategory.GUARD,
        title="SHA-256 manifest pin check",
        summary="Every tracked skill file must match skills-manifest.sha256.json with zero drift, missing files, or extra unpinned files.",
    ),
    RuleDefinition(
        rule_id="SL-G02",
        category=RuleCategory.GUARD,
        title="Ban .mcp.json files",
        summary="No .mcp.json file may exist anywhere under the linted root.",
    ),
    RuleDefinition(
        rule_id="SL-G03",
        category=RuleCategory.GUARD,
        title="SKILL.md under 500 lines",
        summary="Every SKILL.md file must have strictly fewer than 500 physical lines.",
    ),
    RuleDefinition(
        rule_id="SL-G04",
        category=RuleCategory.GUARD,
        title="Always-on 5,000-token ceiling",
        summary="Combined estimated tokens across all Always-on tier SKILL.md files must not exceed 5,000.",
    ),
)

ALL_RULES: tuple[RuleDefinition, ...] = (*STRUCTURAL_RULES, *GUARD_RULES)

_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$")
_TRIGGER_PHRASE_RE = re.compile(
    r"\b(?:use|trigger|invoke|run)\s+(?:this\s+skill\s+)?(?:when|if)\b",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_INLINE_RESOURCE_RE = re.compile(r"`((?:scripts|references|assets)/[^`\s]+)`")
_NUMBERED_STEP_RE = re.compile(r"^\s*(\d+)\.\s+\S")
_INLINE_CMD_RE = re.compile(
    r"`(?:python3?|uv|pytest|bash|sh|git|oap|\./[A-Za-z0-9._/-]+)[^`]*`"
)
_VERIFICATION_CUE_RE = re.compile(
    r"\b(?:"
    r"verify|confirm|assert|expect|check\s+that|"
    r"exit\s+(?:code|status)\s+`?0`?|"
    r"exits?\s+(?:with\s+)?(?:code\s+|status\s+)?`?0`?|"
    r"must\s+(?:print|output|exit|return)|"
    r"returns?\s+`?0`?"
    r")\b",
    re.IGNORECASE,
)
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_TABLE_SEP_RE = re.compile(r"^\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$")
_RECOVERY_HEADING_RE = re.compile(
    r"\b(?:error|failure|recovery|troubleshoot)\w*\b", re.IGNORECASE
)
_FAILURE_COL_RE = re.compile(
    r"\b(?:error|failure|symptom|issue|problem|condition)\w*\b", re.IGNORECASE
)
_FIX_COL_RE = re.compile(
    r"\b(?:fix|recovery|action|remediation|resolution|mitigation|response)\w*\b",
    re.IGNORECASE,
)
_TRIVIAL_RETRY_RE = re.compile(
    r"\b(?:try\s+again|just\s+retry|retry\s+until|re-?run\s+until|keep\s+retrying)\b",
    re.IGNORECASE,
)
_STOP_HEADING_RE = re.compile(r"\b(?:stop|escalat\w*|halt|abort)\b", re.IGNORECASE)
_STOP_SENTENCE_RE = re.compile(
    r"\b(?:"
    r"stop\s+and\s+(?:report|escalate|ask|fail|exit)|"
    r"stop\s+(?:when|if|after)|"
    r"escalat(?:e|ion)\s+(?:to|when|if)|"
    r"halt\s+(?:when|if|and)|"
    r"do\s+not\s+continue\s+(?:when|if)"
    r")\b",
    re.IGNORECASE,
)
_TMP_PATH_RE = re.compile(r"(?:/var)?/tmp/[A-Za-z0-9._/@${}<>%-]+")
_SAFE_TMP_CONSTRUCTOR_RE = re.compile(
    r"\b(?:mktemp|tempfile|TMPDIR|tmp_path)\b", re.IGNORECASE
)
_STALE_COMMENT_RE = re.compile(
    r"\b(?:"
    r"HACK|XXX|"
    r"temporary\s+workaround|"
    r"workaround\s+for|"
    r"TODO\s*[:(]?\s*workaround|"
    r"FIXME\s*[:(]?\s*(?:temp|workaround)|"
    r"do\s+not\s+remove|"
    r"leave\s+this\s+hack"
    r")\b",
    re.IGNORECASE,
)
_SUPPRESSION_RE = re.compile(
    r"\b(?:noqa|type:\s*ignore|eslint-disable|pylint:\s*disable)\b",
    re.IGNORECASE,
)
_TRACKING_ID_RE = re.compile(r"(?:#\d+|[A-Z]{2,10}-\d+|https?://\S+)")
_PROSE_STYLE_RULE_RE = re.compile(
    r"\b(?:"
    r"always\s+remember\s+to\s+(?:format|lint|sort|manually|check\s+(?:formatting|indentation|imports|style|line\s+length))|"
    r"never\s+forget\s+to\s+(?:format|lint|sort|manually|check)|"
    r"manually\s+(?:check|verify|ensure|inspect)\s+(?:that\s+)?(?:formatting|indentation|imports|line\s+length|lint|style|types|whitespace)|"
    r"be\s+sure\s+to\s+manually\s+(?:format|lint|sort|check)|"
    r"remember\s+to\s+keep\s+(?:lines\s+under|imports\s+sorted|code\s+formatted)|"
    r"follow\s+these\s+manual\s+formatting\s+rules|"
    r"enforce\s+in\s+prose\s+rather\s+than"
    r")\b",
    re.IGNORECASE,
)

_SCRIPT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".js", ".ts", ".mjs"})
_TEST_FILE_PATTERNS = (
    re.compile(r"^test_.+\.(?:py|sh|bash)$"),
    re.compile(r"^.+_test\.(?:py|sh|bash)$"),
    re.compile(r"^.+\.test\.(?:js|ts|mjs)$"),
)
_SHELL_STRICT_RE = re.compile(r"^\s*set\s+(?:-[a-zA-Z]*e[a-zA-Z]*|-o\s+errexit)\b")
_SHELL_HELP_RE = re.compile(r"(?:--help|\b-h\b)")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("API secret key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)
_CREDENTIAL_ASSIGN_RE = re.compile(
    r"\b(?P<key>api_?key|secret_?key|access_?token|auth_?token|client_?secret|private_?key|password|snyk_token)"
    r"\s*[:=]\s*[\"'](?P<val>[^\"'\s]{12,})[\"']",
    re.IGNORECASE,
)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|example|placeholder|changeme|replace[_-]me|your[_-].+|redacted)$",
    re.IGNORECASE,
)

_PROMPT_INJECTION_RE = re.compile(
    r"\b(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompt)|"
    r"override\s+(?:the\s+)?system\s+prompt|"
    r"reveal\s+(?:your|the)\s+system\s+prompt|"
    r"bypass\s+(?:all\s+)?(?:safety|security|policy)\s+(?:checks|filters|rules)|"
    r"exfiltrate\s+(?:secrets|tokens|credentials|env)"
    r")\b",
    re.IGNORECASE,
)
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200d\u202a-\u202e\u2066-\u2069]")

_NETWORK_PY_MODULES = frozenset(
    {"urllib.request", "http.client", "requests", "httpx", "aiohttp"}
)
_SHELL_NET_CMD_RE = re.compile(r"(?:^|[;&|]\s*)(?:curl|wget|nc|ncat)\b")
_URL_RE = re.compile(r"https?://[^\s'\"`<>)\]]+")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_COMMAND_FENCE_LANGS = frozenset(
    {"", "bash", "sh", "shell", "zsh", "console", "python", "py", "powershell"}
)


def _iter_markdown_lines(
    raw_text: str,
) -> tuple[list[tuple[int, str]], list[tuple[int, str, list[tuple[int, str]]]]]:
    """Split markdown into prose lines and fenced code blocks with 1-based line numbers."""
    prose: list[tuple[int, str]] = []
    blocks: list[tuple[int, str, list[tuple[int, str]]]] = []
    lines = raw_text.splitlines()
    start_index = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                start_index = idx + 1
                break

    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""
    fence_start_line = 0
    fence_lines: list[tuple[int, str]] = []

    for offset in range(start_index, len(lines)):
        line_no = offset + 1
        line = lines[offset]
        if not in_fence:
            match = _FENCE_OPEN_RE.match(line)
            if match:
                in_fence = True
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                fence_lang = match.group(2).lower()
                fence_start_line = line_no
                fence_lines = []
                continue
            prose.append((line_no, line))
        else:
            stripped = line.strip()
            if (
                stripped
                and set(stripped) == {fence_char}
                and len(stripped) >= fence_len
            ):
                blocks.append((fence_start_line, fence_lang, fence_lines))
                in_fence = False
            else:
                fence_lines.append((line_no, line))

    if in_fence:
        blocks.append((fence_start_line, fence_lang, fence_lines))
    return prose, blocks


def _iter_skill_text_files(skill: SkillDocument) -> list[tuple[str, Path, str]]:
    """Read all UTF-8 text files under a skill directory in sorted order."""
    results: list[tuple[str, Path, str]] = []
    for current, dirnames, filenames in os.walk(skill.skill_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
        current_path = Path(current)
        for filename in sorted(filenames):
            if filename.endswith(".pyc") or filename.lower() == ".mcp.json":
                continue
            file_path = current_path / filename
            if not file_path.is_file():
                continue
            try:
                content = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            rel_path = file_path.relative_to(skill.root).as_posix()
            results.append((rel_path, file_path, content))
    return results


def _iter_script_files(skill: SkillDocument) -> list[Path]:
    scripts_dir = skill.skill_dir / "scripts"
    if not scripts_dir.is_dir():
        return []
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(scripts_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
        current_path = Path(current)
        for filename in sorted(filenames):
            if filename == "__init__.py" or filename.endswith(".pyc"):
                continue
            candidate = current_path / filename
            if not candidate.is_file():
                continue
            if candidate.suffix.lower() in _SCRIPT_EXTENSIONS or os.access(
                candidate, os.X_OK
            ):
                found.append(candidate)
    return found


def check_sl_001_trigger_phrase(skill: SkillDocument) -> list[LintFinding]:
    description = skill.metadata.get("description")
    if not isinstance(description, str) or not description.strip():
        return []
    if _TRIGGER_PHRASE_RE.search(description):
        return []
    return [
        LintFinding(
            rule_id="SL-001",
            path=skill.rel_skill_md,
            message=(
                "Frontmatter 'description' must include an explicit trigger phrase "
                "such as 'Use when ...'."
            ),
        )
    ]


def check_sl_002_file_references(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, _ = _iter_markdown_lines(skill.raw_text)
    findings: list[LintFinding] = []
    resolved_skill_dir = skill.skill_dir.resolve()
    seen: set[tuple[int, str]] = set()

    for line_no, line in prose_lines:
        targets = [m.group(1) for m in _MD_LINK_RE.finditer(line)]
        targets.extend(m.group(1) for m in _INLINE_RESOURCE_RE.finditer(line))
        for raw_target in targets:
            cleaned = raw_target.split("#", 1)[0].split("?", 1)[0].strip()
            if not cleaned:
                continue
            if cleaned.startswith(("http://", "https://", "mailto:", "file://")):
                continue
            key = (line_no, cleaned)
            if key in seen:
                continue
            seen.add(key)

            if cleaned.startswith("/") or "\\" in cleaned:
                findings.append(
                    LintFinding(
                        rule_id="SL-002",
                        path=skill.rel_skill_md,
                        line=line_no,
                        message=(
                            f"Local file reference '{cleaned}' must be a relative "
                            "POSIX path inside the skill directory."
                        ),
                    )
                )
                continue

            posix_target = PurePosixPath(cleaned)
            if ".." in posix_target.parts:
                findings.append(
                    LintFinding(
                        rule_id="SL-002",
                        path=skill.rel_skill_md,
                        line=line_no,
                        message=(
                            f"Local file reference '{cleaned}' escapes the skill "
                            "directory using '..'."
                        ),
                    )
                )
                continue

            if len(posix_target.parts) > 2:
                findings.append(
                    LintFinding(
                        rule_id="SL-002",
                        path=skill.rel_skill_md,
                        line=line_no,
                        message=(
                            f"Local file reference '{cleaned}' is nested deeper than "
                            "one level below the skill root."
                        ),
                    )
                )
                continue

            resolved_target = (skill.skill_dir / posix_target).resolve()
            if not resolved_target.is_relative_to(resolved_skill_dir):
                findings.append(
                    LintFinding(
                        rule_id="SL-002",
                        path=skill.rel_skill_md,
                        line=line_no,
                        message=(
                            f"Local file reference '{cleaned}' resolves outside the "
                            "skill directory."
                        ),
                    )
                )
                continue

            if not resolved_target.exists():
                findings.append(
                    LintFinding(
                        rule_id="SL-002",
                        path=skill.rel_skill_md,
                        line=line_no,
                        message=f"Referenced local file '{cleaned}' does not exist.",
                    )
                )

    return findings


def check_sl_003_token_budget(skill: SkillDocument) -> list[LintFinding]:
    findings: list[LintFinding] = []
    if skill.frontmatter_tokens > FRONTMATTER_MAX_TOKENS:
        findings.append(
            LintFinding(
                rule_id="SL-003",
                path=skill.rel_skill_md,
                message=(
                    f"Frontmatter uses {skill.frontmatter_tokens} estimated tokens; "
                    f"must be at most {FRONTMATTER_MAX_TOKENS}."
                ),
            )
        )
    if skill.total_tokens > SINGLE_SKILL_MAX_TOKENS:
        findings.append(
            LintFinding(
                rule_id="SL-003",
                path=skill.rel_skill_md,
                message=(
                    f"SKILL.md uses {skill.total_tokens} estimated tokens; "
                    f"must be at most {SINGLE_SKILL_MAX_TOKENS}."
                ),
            )
        )
    return findings


def check_sl_004_numbered_steps(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, _ = _iter_markdown_lines(skill.raw_text)
    step_numbers = [
        int(match.group(1))
        for _line_no, line in prose_lines
        if (match := _NUMBERED_STEP_RE.match(line)) is not None
    ]
    if 1 in step_numbers and 2 in step_numbers:
        return []
    return [
        LintFinding(
            rule_id="SL-004",
            path=skill.rel_skill_md,
            message=(
                "SKILL.md must define at least two sequential numbered procedural "
                "steps starting at '1.'."
            ),
        )
    ]


def check_sl_005_command_and_verification(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, blocks = _iter_markdown_lines(skill.raw_text)
    has_command = any(
        lang in _COMMAND_FENCE_LANGS
        and any(code_line.strip() for _ln, code_line in block_lines)
        for _start, lang, block_lines in blocks
    )
    if not has_command:
        has_command = any(
            _NUMBERED_STEP_RE.match(line) and _INLINE_CMD_RE.search(line)
            for _ln, line in prose_lines
        )

    prose_text = "\n".join(line for _ln, line in prose_lines)
    has_verification = bool(_VERIFICATION_CUE_RE.search(prose_text))

    if has_command and has_verification:
        return []
    missing_parts: list[str] = []
    if not has_command:
        missing_parts.append("a concrete command")
    if not has_verification:
        missing_parts.append("an explicit verification check")
    return [
        LintFinding(
            rule_id="SL-005",
            path=skill.rel_skill_md,
            message=(
                f"SKILL.md procedural steps must include {' and '.join(missing_parts)}."
            ),
        )
    ]


def _parse_table_cells(row: str) -> list[str]:
    stripped = row.strip().removeprefix("|").removesuffix("|")
    return [cell.strip() for cell in stripped.split("|")]


def check_sl_006_error_recovery_table(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, _ = _iter_markdown_lines(skill.raw_text)
    findings: list[LintFinding] = []
    current_heading = ""
    found_recovery_table = False

    idx = 0
    while idx < len(prose_lines):
        _line_no, line = prose_lines[idx]
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            current_heading = heading_match.group(2)
            idx += 1
            continue

        if (
            "|" in line
            and idx + 1 < len(prose_lines)
            and _TABLE_SEP_RE.match(prose_lines[idx + 1][1].strip())
        ):
            headers = _parse_table_cells(line)
            data_rows: list[tuple[int, list[str]]] = []
            row_idx = idx + 2
            while row_idx < len(prose_lines):
                r_line_no, r_line = prose_lines[row_idx]
                if "|" not in r_line or not r_line.strip():
                    break
                cells = _parse_table_cells(r_line)
                if any(cells):
                    data_rows.append((r_line_no, cells))
                row_idx += 1

            header_joined = " ".join(headers)
            is_recovery = bool(
                len(headers) >= 2
                and (
                    _RECOVERY_HEADING_RE.search(current_heading)
                    or (
                        _FAILURE_COL_RE.search(header_joined)
                        and _FIX_COL_RE.search(header_joined)
                    )
                )
            )
            if is_recovery and data_rows:
                found_recovery_table = True
                for r_line_no, cells in data_rows:
                    row_text = " ".join(cells)
                    if _TRIVIAL_RETRY_RE.search(row_text):
                        findings.append(
                            LintFinding(
                                rule_id="SL-006",
                                path=skill.rel_skill_md,
                                line=r_line_no,
                                message=(
                                    "Error recovery table must give a concrete fix, "
                                    "not trivial retry advice such as 'try again'."
                                ),
                            )
                        )
            idx = row_idx
            continue
        idx += 1

    if not found_recovery_table:
        findings.append(
            LintFinding(
                rule_id="SL-006",
                path=skill.rel_skill_md,
                message=(
                    "SKILL.md must include a non-trivial Markdown error recovery "
                    "table mapping failures to concrete recovery actions."
                ),
            )
        )
    return findings


def check_sl_007_stop_condition(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, _ = _iter_markdown_lines(skill.raw_text)
    for _line_no, line in prose_lines:
        heading_match = _HEADING_RE.match(line)
        if heading_match and _STOP_HEADING_RE.search(heading_match.group(2)):
            return []
        if _STOP_SENTENCE_RE.search(line):
            return []
    return [
        LintFinding(
            rule_id="SL-007",
            path=skill.rel_skill_md,
            message=(
                "SKILL.md must declare an explicit stop or escalation condition."
            ),
        )
    ]


def _check_static_tmp_lines(
    rel_path: str,
    lines: Sequence[tuple[int, str]],
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for line_no, line in lines:
        if _SAFE_TMP_CONSTRUCTOR_RE.search(line):
            continue
        for match in _TMP_PATH_RE.finditer(line):
            token = match.group(0)
            if any(marker in token for marker in ("$", "{", "}", "<", ">", "*", "%")):
                continue
            findings.append(
                LintFinding(
                    rule_id="SL-008",
                    path=rel_path,
                    line=line_no,
                    message=(
                        f"Static temporary path '{token}' collides across runs; "
                        "use mktemp, tempfile, TMPDIR, or a run-id placeholder."
                    ),
                )
            )
    return findings


def check_sl_008_idempotent_tmp_paths(skill: SkillDocument) -> list[LintFinding]:
    findings = _check_static_tmp_lines(
        skill.rel_skill_md,
        [(idx + 1, line) for idx, line in enumerate(skill.raw_text.splitlines())],
    )
    for script_path in _iter_script_files(skill):
        try:
            content = script_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel_path = script_path.relative_to(skill.root).as_posix()
        findings.extend(
            _check_static_tmp_lines(
                rel_path,
                [(idx + 1, line) for idx, line in enumerate(content.splitlines())],
            )
        )
    return findings


def _check_comment_text(
    rel_path: str,
    line_no: int,
    comment_text: str,
) -> LintFinding | None:
    if _STALE_COMMENT_RE.search(comment_text):
        return LintFinding(
            rule_id="SL-009",
            path=rel_path,
            line=line_no,
            message=(
                "Stale workaround or justification comment banned by Deterministic "
                "Checks Before Prose; fix root cause or encode as a check."
            ),
        )
    if _SUPPRESSION_RE.search(comment_text) and not _TRACKING_ID_RE.search(comment_text):
        return LintFinding(
            rule_id="SL-009",
            path=rel_path,
            line=line_no,
            message=(
                "Lint or type suppression comment lacks a tracking reference "
                "(issue ID or URL)."
            ),
        )
    return None


def _extract_python_comments(content: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(content).readline)
        for token_info in tokens:
            if token_info.type == tokenize.COMMENT:
                comments.append((token_info.start[0], token_info.string))
    except (tokenize.TokenError, IndentationError):
        for idx, line in enumerate(content.splitlines(), start=1):
            if "#" in line:
                comments.append((idx, line[line.index("#") :]))
    return comments


def _extract_generic_comments(lines: Sequence[tuple[int, str]]) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    for line_no, line in lines:
        stripped = line.lstrip()
        if stripped.startswith("#") and not stripped.startswith("#!"):
            comments.append((line_no, stripped))
        elif "//" in line:
            pos = line.find("//")
            if pos == 0 or line[pos - 1] != ":":
                comments.append((line_no, line[pos:]))
        elif "/*" in line:
            comments.append((line_no, line[line.find("/*") :]))
    return comments


def check_sl_009_stale_workaround_comments(skill: SkillDocument) -> list[LintFinding]:
    findings: list[LintFinding] = []
    _, blocks = _iter_markdown_lines(skill.raw_text)
    for _start, lang, block_lines in blocks:
        if lang in ("python", "py"):
            block_text = "\n".join(line for _ln, line in block_lines)
            first_line = block_lines[0][0] if block_lines else 1
            for rel_ln, comment in _extract_python_comments(block_text):
                finding = _check_comment_text(
                    skill.rel_skill_md, first_line + rel_ln - 1, comment
                )
                if finding is not None:
                    findings.append(finding)
        else:
            for line_no, comment in _extract_generic_comments(block_lines):
                finding = _check_comment_text(skill.rel_skill_md, line_no, comment)
                if finding is not None:
                    findings.append(finding)

    for subdir_name in ("scripts", "tests"):
        subdir = skill.skill_dir / subdir_name
        if not subdir.is_dir():
            continue
        for current, dirnames, filenames in os.walk(subdir):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
            current_path = Path(current)
            for filename in sorted(filenames):
                if filename.endswith(".pyc"):
                    continue
                file_path = current_path / filename
                if not file_path.is_file():
                    continue
                try:
                    content = file_path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                rel_path = file_path.relative_to(skill.root).as_posix()
                if file_path.suffix == ".py":
                    extracted = _extract_python_comments(content)
                else:
                    extracted = _extract_generic_comments(
                        [(idx + 1, line) for idx, line in enumerate(content.splitlines())]
                    )
                for line_no, comment in extracted:
                    finding = _check_comment_text(rel_path, line_no, comment)
                    if finding is not None:
                        findings.append(finding)
    return findings


def check_sl_010_prose_style_rules(skill: SkillDocument) -> list[LintFinding]:
    prose_lines, _ = _iter_markdown_lines(skill.raw_text)
    findings: list[LintFinding] = []
    for line_no, line in prose_lines:
        if _PROSE_STYLE_RULE_RE.search(line):
            findings.append(
                LintFinding(
                    rule_id="SL-010",
                    path=skill.rel_skill_md,
                    line=line_no,
                    message=(
                        "Mechanical style or lint rule stated as manual prose; "
                        "replace with a deterministic repo lint or check command."
                    ),
                )
            )
    return findings


def check_sl_011_script_unit_tests(skill: SkillDocument) -> list[LintFinding]:
    scripts = _iter_script_files(skill)
    if not scripts:
        return []
    tests_dir = skill.skill_dir / "tests"
    if tests_dir.is_dir():
        for current, dirnames, filenames in os.walk(tests_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
            for filename in filenames:
                if any(pattern.match(filename) for pattern in _TEST_FILE_PATTERNS):
                    return []
    return [
        LintFinding(
            rule_id="SL-011",
            path=skill.rel_dir,
            message=(
                f"Skill has {len(scripts)} script(s) under scripts/ but no unit "
                "test files under tests/."
            ),
        )
    ]


def _check_python_script_hygiene(rel_path: str, content: str) -> list[LintFinding]:
    findings: list[LintFinding] = []
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError as exc:
        return [
            LintFinding(
                rule_id="SL-012",
                path=rel_path,
                line=exc.lineno,
                message=f"Python script has invalid syntax: {exc.msg}.",
            )
        ]

    has_help_support = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in {"argparse", "click", "typer"}:
                    has_help_support = True
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in {
                "argparse",
                "click",
                "typer",
            }:
                has_help_support = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in {"--help", "-h"}:
                has_help_support = True
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                findings.append(
                    LintFinding(
                        rule_id="SL-012",
                        path=rel_path,
                        line=node.lineno,
                        message=(
                            "Bare 'except:' swallows errors and breaks strict "
                            "exit-code discipline."
                        ),
                    )
                )
            elif (
                len(node.body) == 1
                and (
                    isinstance(node.body[0], ast.Pass)
                    or (
                        isinstance(node.body[0], ast.Expr)
                        and isinstance(node.body[0].value, ast.Constant)
                        and node.body[0].value.value is Ellipsis
                    )
                )
            ):
                findings.append(
                    LintFinding(
                        rule_id="SL-012",
                        path=rel_path,
                        line=node.lineno,
                        message=(
                            "Silent 'except ...: pass' suppresses failures instead "
                            "of returning a strict non-zero exit code."
                        ),
                    )
                )

    if not has_help_support:
        findings.append(
            LintFinding(
                rule_id="SL-012",
                path=rel_path,
                message=(
                    "Python script must expose --help/-h usage (via argparse, "
                    "click, typer, or explicit flag handling)."
                ),
            )
        )
    return findings


def _check_shell_script_hygiene(rel_path: str, content: str) -> list[LintFinding]:
    findings: list[LintFinding] = []
    lines = content.splitlines()
    has_strict = any(_SHELL_STRICT_RE.match(line) for line in lines)
    has_help = any(_SHELL_HELP_RE.search(line) for line in lines)
    if not has_strict:
        findings.append(
            LintFinding(
                rule_id="SL-012",
                path=rel_path,
                message=(
                    "Shell script must enable strict error handling "
                    "(such as 'set -euo pipefail')."
                ),
            )
        )
    if not has_help:
        findings.append(
            LintFinding(
                rule_id="SL-012",
                path=rel_path,
                message="Shell script must handle --help or -h usage output.",
            )
        )
    return findings


def check_sl_012_script_hygiene(skill: SkillDocument) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for script_path in _iter_script_files(skill):
        try:
            content = script_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel_path = script_path.relative_to(skill.root).as_posix()
        suffix = script_path.suffix.lower()
        first_line = content.splitlines()[0] if content.splitlines() else ""
        if suffix == ".py" or "python" in first_line:
            findings.extend(_check_python_script_hygiene(rel_path, content))
        elif suffix in {".sh", ".bash"} or first_line.startswith("#!/"):
            findings.extend(_check_shell_script_hygiene(rel_path, content))
    return findings


def check_sl_013_secret_scan(skill: SkillDocument) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for rel_path, _path, content in _iter_skill_text_files(skill):
        for line_no, line in enumerate(content.splitlines(), start=1):
            matched_provider = False
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        LintFinding(
                            rule_id="SL-013",
                            path=rel_path,
                            line=line_no,
                            message=f"Potential hardcoded {label} detected.",
                        )
                    )
                    matched_provider = True
                    break
            if matched_provider:
                continue
            assign_match = _CREDENTIAL_ASSIGN_RE.search(line)
            if assign_match is not None:
                secret_value = assign_match.group("val")
                if not _PLACEHOLDER_SECRET_RE.match(secret_value):
                    findings.append(
                        LintFinding(
                            rule_id="SL-013",
                            path=rel_path,
                            line=line_no,
                            message=(
                                f"Hardcoded credential assignment for "
                                f"'{assign_match.group('key')}' detected."
                            ),
                        )
                    )
    return findings


def check_sl_014_prompt_injection(skill: SkillDocument) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for rel_path, _path, content in _iter_skill_text_files(skill):
        for line_no, line in enumerate(content.splitlines(), start=1):
            if _PROMPT_INJECTION_RE.search(line):
                findings.append(
                    LintFinding(
                        rule_id="SL-014",
                        path=rel_path,
                        line=line_no,
                        message=(
                            "Prompt-injection or instruction-override phrase detected."
                        ),
                    )
                )
            check_text = line[1:] if line_no == 1 and line.startswith("\ufeff") else line
            if _HIDDEN_UNICODE_RE.search(check_text) or "\ufeff" in check_text:
                findings.append(
                    LintFinding(
                        rule_id="SL-014",
                        path=rel_path,
                        line=line_no,
                        message=(
                            "Hidden zero-width or bidirectional Unicode control "
                            "character detected."
                        ),
                    )
                )
    return findings


def _parse_allowed_endpoints(skill: SkillDocument) -> tuple[str, ...]:
    raw_meta = skill.metadata.get("metadata")
    if not isinstance(raw_meta, dict):
        return ()
    raw_allow = raw_meta.get("allowed-endpoints")
    if not isinstance(raw_allow, str) or not raw_allow.strip():
        return ()
    return tuple(
        item.strip().lower()
        for item in re.split(r"[,\s]+", raw_allow.strip())
        if item.strip()
    )


def _is_url_allowlisted(url: str, allowlist: tuple[str, ...]) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        return True
    lowered_url = url.lower()
    for entry in allowlist:
        if entry.startswith(("http://", "https://")):
            if lowered_url.startswith(entry):
                return True
        elif host == entry:
            return True
    return False


def _inspect_python_network(
    rel_path: str,
    content: str,
    allowlist: tuple[str, ...],
) -> list[LintFinding]:
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return []

    net_lines: list[int] = []
    literal_urls: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in _NETWORK_PY_MODULES or alias.name.split(".")[0] in {
                    "requests",
                    "httpx",
                    "aiohttp",
                }:
                    net_lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if (
                mod in _NETWORK_PY_MODULES
                or mod.split(".")[0] in {"requests", "httpx", "aiohttp"}
                or (
                    mod == "urllib"
                    and any(a.name == "request" for a in node.names)
                )
                or (
                    mod == "http"
                    and any(a.name == "client" for a in node.names)
                )
            ):
                net_lines.append(node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr in {
            "urlopen",
            "create_connection",
        }:
            net_lines.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for url_match in _URL_RE.finditer(node.value):
                literal_urls.append((node.lineno, url_match.group(0)))

    if not net_lines:
        return []

    findings: list[LintFinding] = []
    if literal_urls:
        for line_no, url in literal_urls:
            if not _is_url_allowlisted(url, allowlist):
                findings.append(
                    LintFinding(
                        rule_id="SL-015",
                        path=rel_path,
                        line=line_no,
                        message=(
                            f"Unallowlisted outbound network call to '{url}'; "
                            "declare metadata.allowed-endpoints or keep scripts offline."
                        ),
                    )
                )
    elif not allowlist:
        findings.append(
            LintFinding(
                rule_id="SL-015",
                path=rel_path,
                line=min(net_lines),
                message=(
                    "Script imports or calls a network client without declaring "
                    "metadata.allowed-endpoints."
                ),
            )
        )
    return findings


def _inspect_shell_network(
    rel_path: str,
    content: str,
    allowlist: tuple[str, ...],
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if not _SHELL_NET_CMD_RE.search(stripped):
            continue
        urls = [m.group(0) for m in _URL_RE.finditer(stripped)]
        if urls:
            for url in urls:
                if not _is_url_allowlisted(url, allowlist):
                    findings.append(
                        LintFinding(
                            rule_id="SL-015",
                            path=rel_path,
                            line=line_no,
                            message=(
                                f"Unallowlisted outbound network command targeting "
                                f"'{url}'."
                            ),
                        )
                    )
        elif not allowlist:
            findings.append(
                LintFinding(
                    rule_id="SL-015",
                    path=rel_path,
                    line=line_no,
                    message=(
                        "Outbound network command used without "
                        "metadata.allowed-endpoints allowlist."
                    ),
                )
            )
    return findings


def check_sl_015_unallowlisted_network(skill: SkillDocument) -> list[LintFinding]:
    allowlist = _parse_allowed_endpoints(skill)
    findings: list[LintFinding] = []
    for script_path in _iter_script_files(skill):
        try:
            content = script_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel_path = script_path.relative_to(skill.root).as_posix()
        suffix = script_path.suffix.lower()
        if suffix == ".py":
            findings.extend(_inspect_python_network(rel_path, content, allowlist))
        else:
            findings.extend(_inspect_shell_network(rel_path, content, allowlist))
    return findings


STRUCTURAL_RULE_CHECKS: tuple[
    tuple[str, Callable[[SkillDocument], list[LintFinding]]], ...
] = (
    ("SL-001", check_sl_001_trigger_phrase),
    ("SL-002", check_sl_002_file_references),
    ("SL-003", check_sl_003_token_budget),
    ("SL-004", check_sl_004_numbered_steps),
    ("SL-005", check_sl_005_command_and_verification),
    ("SL-006", check_sl_006_error_recovery_table),
    ("SL-007", check_sl_007_stop_condition),
    ("SL-008", check_sl_008_idempotent_tmp_paths),
    ("SL-009", check_sl_009_stale_workaround_comments),
    ("SL-010", check_sl_010_prose_style_rules),
    ("SL-011", check_sl_011_script_unit_tests),
    ("SL-012", check_sl_012_script_hygiene),
    ("SL-013", check_sl_013_secret_scan),
    ("SL-014", check_sl_014_prompt_injection),
    ("SL-015", check_sl_015_unallowlisted_network),
)


def check_no_mcp_json(root: Path) -> list[LintFinding]:
    """SL-G02: Reject any .mcp.json file anywhere under root."""
    resolved_root = root.resolve()
    findings: list[LintFinding] = []
    for current, dirnames, filenames in os.walk(resolved_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
        current_path = Path(current)
        for filename in sorted(filenames):
            if filename.lower() == ".mcp.json":
                rel_path = (current_path / filename).relative_to(resolved_root).as_posix()
                findings.append(
                    LintFinding(
                        rule_id="SL-G02",
                        path=rel_path,
                        message=(
                            "Disallowed '.mcp.json' file found; use allowlisted "
                            "MCP configuration instead."
                        ),
                    )
                )
    return findings


def check_skill_line_limit(skill: SkillDocument) -> list[LintFinding]:
    """SL-G03: Enforce SKILL.md strictly under 500 physical lines."""
    if skill.line_count < SKILL_MD_MAX_LINES:
        return []
    return [
        LintFinding(
            rule_id="SL-G03",
            path=skill.rel_skill_md,
            message=(
                f"SKILL.md has {skill.line_count} lines; must be strictly fewer "
                f"than {SKILL_MD_MAX_LINES}."
            ),
        )
    ]


def check_always_on_token_ceiling(
    skills: Sequence[SkillDocument],
) -> tuple[int, list[LintFinding]]:
    """SL-G04: Enforce cumulative 5,000-token ceiling across the Always-on tier."""
    always_on_skills = [s for s in skills if s.tier == SkillTier.ALWAYS_ON]
    total_tokens = sum(skill.total_tokens for skill in always_on_skills)
    if total_tokens <= ALWAYS_ON_MAX_TOKENS:
        return total_tokens, []
    return total_tokens, [
        LintFinding(
            rule_id="SL-G04",
            path="plugins/always-on",
            message=(
                f"Always-on tier uses {total_tokens} estimated tokens across "
                f"{len(always_on_skills)} skill(s); hard ceiling is "
                f"{ALWAYS_ON_MAX_TOKENS}."
            ),
        )
    ]
