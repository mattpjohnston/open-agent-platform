"""Skill directory discovery, tier detection, and skills-ref delegation."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

import skills_ref
from skills_ref.errors import ParseError as SkillsRefParseError
from skills_ref.parser import parse_frontmatter as skills_ref_parse_frontmatter

from .models import SkillDocument, SkillTier
from .tokens import estimate_tokens, split_frontmatter_raw

SKIPPED_WALK_DIRS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules"}
)
SKILL_MD_NAMES = ("SKILL.md", "skill.md")


def detect_tier(rel_dir: PurePosixPath, override: SkillTier | None) -> SkillTier:
    """Infer marketplace tier from parent directory segments or explicit override."""
    if override is not None:
        return override
    parts = rel_dir.parts
    parent_parts = parts[:-1] if len(parts) >= 2 else ()
    if "always-on" in parent_parts:
        return SkillTier.ALWAYS_ON
    if "core" in parent_parts:
        return SkillTier.CORE
    if "domain" in parent_parts:
        return SkillTier.DOMAIN
    return SkillTier.STANDALONE


def _find_skill_md_in_dir(directory: Path) -> Path | None:
    for name in SKILL_MD_NAMES:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def _load_skill(
    root: Path,
    skill_dir: Path,
    skill_md: Path,
    tier_override: SkillTier | None,
) -> SkillDocument:
    rel_dir_path = PurePosixPath(skill_dir.relative_to(root).as_posix())
    rel_dir = rel_dir_path.as_posix()
    rel_skill_md = skill_md.relative_to(root).as_posix()
    raw_text = skill_md.read_text(encoding="utf-8")
    frontmatter_raw, fallback_body = split_frontmatter_raw(raw_text)

    spec_errors = tuple(skills_ref.validate(skill_dir))
    metadata: dict[str, object]
    body: str
    try:
        parsed_meta, parsed_body = skills_ref_parse_frontmatter(raw_text)
        metadata = dict(parsed_meta)
        body = parsed_body
    except SkillsRefParseError:
        metadata = {}
        body = fallback_body

    return SkillDocument(
        root=root,
        skill_dir=skill_dir,
        skill_md=skill_md,
        rel_dir=rel_dir,
        rel_skill_md=rel_skill_md,
        tier=detect_tier(rel_dir_path, tier_override),
        raw_text=raw_text,
        frontmatter_raw=frontmatter_raw,
        metadata=metadata,
        body=body,
        line_count=len(raw_text.splitlines()),
        frontmatter_tokens=estimate_tokens(frontmatter_raw),
        total_tokens=estimate_tokens(raw_text),
        spec_errors=spec_errors,
    )


def discover_skills(
    root: Path,
    tier_override: SkillTier | None = None,
) -> tuple[SkillDocument, ...]:
    """Walk root deterministically and load every skill directory containing SKILL.md."""
    resolved_root = root.resolve()
    discovered: list[SkillDocument] = []

    for current, dirnames, _filenames in os.walk(resolved_root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
        skill_md = _find_skill_md_in_dir(current_path)
        if skill_md is not None:
            discovered.append(
                _load_skill(resolved_root, current_path, skill_md, tier_override)
            )
            dirnames[:] = []

    discovered.sort(key=lambda doc: doc.rel_dir)
    return tuple(discovered)
