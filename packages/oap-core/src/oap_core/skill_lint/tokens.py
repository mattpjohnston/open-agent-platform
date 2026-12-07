"""Deterministic offline token estimation and frontmatter splitting."""

from __future__ import annotations

import math
import re

FRONTMATTER_MAX_TOKENS = 250
SINGLE_SKILL_MAX_TOKENS = 5000
ALWAYS_ON_MAX_TOKENS = 5000
SKILL_MD_MAX_LINES = 500

_TOKEN_CHUNK_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


def estimate_tokens(text: str) -> int:
    """Estimate BPE-equivalent tokens offline without network calls.

    Takes the conservative maximum of:
    - ceil(len(text) / 4) character-based estimate
    - chunk-based count where word chunks count as ceil(len(chunk) / 4)
      and non-whitespace punctuation/symbol characters count as 1 each.
    """
    if not text:
        return 0
    char_estimate = math.ceil(len(text) / 4)
    chunk_estimate = 0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        token = match.group(0)
        if len(token) <= 4:
            chunk_estimate += 1
        else:
            chunk_estimate += math.ceil(len(token) / 4)
    return max(char_estimate, chunk_estimate)


def split_frontmatter_raw(content: str) -> tuple[str, str]:
    """Return raw YAML frontmatter block and markdown body without parsing."""
    if not content.startswith("---"):
        return "", content
    lines = content.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return "", content
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            frontmatter = "".join(lines[1:index])
            body = "".join(lines[index + 1 :])
            return frontmatter, body
    return "", content
