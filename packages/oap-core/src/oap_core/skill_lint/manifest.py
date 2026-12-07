"""SHA-256 skill manifest generation and pin verification (SL-G01)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from .discovery import SKIPPED_WALK_DIRS, discover_skills
from .models import LintFinding, SkillDocument, SkillLintInputError

MANIFEST_RULE_ID = "SL-G01"
MANIFEST_FILENAME = "skills-manifest.sha256.json"
MANIFEST_SCHEMA_VERSION = "oap/skill-manifest/v1"
MANIFEST_ALGORITHM = "sha256"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_IGNORED_FILENAMES = frozenset({MANIFEST_FILENAME, ".DS_Store"})


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def collect_skill_files(
    root: Path,
    skills: Sequence[SkillDocument],
) -> dict[str, Path]:
    """Collect all regular files inside discovered skill directories relative to root."""
    resolved_root = root.resolve()
    files: dict[str, Path] = {}
    for skill in skills:
        for current, dirnames, filenames in os.walk(skill.skill_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
            current_path = Path(current)
            for filename in sorted(filenames):
                if filename in _IGNORED_FILENAMES or filename.endswith(".pyc"):
                    continue
                if filename.lower() == ".mcp.json":
                    continue
                file_path = current_path / filename
                if not file_path.is_file():
                    continue
                rel_path = file_path.relative_to(resolved_root).as_posix()
                files[rel_path] = file_path
    return dict(sorted(files.items()))


def build_manifest(
    root: Path,
    skills: Sequence[SkillDocument] | None = None,
) -> dict[str, object]:
    """Build a canonical oap/skill-manifest/v1 mapping for all skills under root."""
    resolved_root = root.resolve()
    skill_docs = skills if skills is not None else discover_skills(resolved_root)
    tracked = collect_skill_files(resolved_root, skill_docs)
    return {
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "algorithm": MANIFEST_ALGORITHM,
        "files": {
            rel_path: compute_file_sha256(file_path)
            for rel_path, file_path in tracked.items()
        },
    }


def _is_safe_rel_posix_path(raw_path: str) -> bool:
    if not raw_path or "\\" in raw_path or raw_path.startswith("/"):
        return False
    parsed = PurePosixPath(raw_path)
    return ".." not in parsed.parts and parsed.as_posix() == raw_path


def verify_manifest(
    root: Path,
    skills: Sequence[SkillDocument],
    manifest_path: Path | None = None,
) -> list[LintFinding]:
    """Verify SHA-256 manifest pin against every tracked skill file under root."""
    resolved_root = root.resolve()
    explicit = manifest_path is not None
    target_manifest = (
        manifest_path.resolve()
        if manifest_path is not None
        else resolved_root / MANIFEST_FILENAME
    )
    rel_manifest = (
        target_manifest.relative_to(resolved_root).as_posix()
        if target_manifest.is_relative_to(resolved_root)
        else target_manifest.as_posix()
    )

    if not target_manifest.is_file():
        if explicit:
            raise SkillLintInputError(f"manifest file not found: {target_manifest}")
        return [
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message=(
                    f"Missing SHA-256 skill manifest '{MANIFEST_FILENAME}'; "
                    "pin all skill file digests before committing."
                ),
            )
        ]

    try:
        raw_payload = json.loads(target_manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message=f"Invalid JSON in skill manifest: {exc}",
            )
        ]

    if not isinstance(raw_payload, dict):
        return [
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message="Skill manifest root must be a JSON object.",
            )
        ]

    findings: list[LintFinding] = []
    if raw_payload.get("schemaVersion") != MANIFEST_SCHEMA_VERSION:
        findings.append(
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message=(
                    f"Expected manifest schemaVersion '{MANIFEST_SCHEMA_VERSION}', "
                    f"got {raw_payload.get('schemaVersion')!r}."
                ),
            )
        )
    if raw_payload.get("algorithm") != MANIFEST_ALGORITHM:
        findings.append(
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message=(
                    f"Expected manifest algorithm '{MANIFEST_ALGORITHM}', "
                    f"got {raw_payload.get('algorithm')!r}."
                ),
            )
        )

    files_raw = raw_payload.get("files")
    if not isinstance(files_raw, dict):
        findings.append(
            LintFinding(
                rule_id=MANIFEST_RULE_ID,
                path=rel_manifest,
                message="Skill manifest 'files' entry must be a JSON object.",
            )
        )
        return findings

    if findings:
        return findings

    pinned: dict[str, str] = {}
    for rel_key, digest_val in files_raw.items():
        if not isinstance(rel_key, str) or not _is_safe_rel_posix_path(rel_key):
            findings.append(
                LintFinding(
                    rule_id=MANIFEST_RULE_ID,
                    path=rel_manifest,
                    message=f"Invalid relative POSIX file path in manifest: {rel_key!r}.",
                )
            )
            continue
        if not isinstance(digest_val, str) or not _SHA256_HEX_RE.match(digest_val):
            findings.append(
                LintFinding(
                    rule_id=MANIFEST_RULE_ID,
                    path=rel_key,
                    message=(
                        f"Manifest digest for '{rel_key}' must be 64 lowercase hex "
                        "characters."
                    ),
                )
            )
            continue
        pinned[rel_key] = digest_val

    actual = collect_skill_files(resolved_root, skills)

    for rel_key in sorted(pinned):
        if rel_key not in actual:
            findings.append(
                LintFinding(
                    rule_id=MANIFEST_RULE_ID,
                    path=rel_key,
                    message=f"Pinned file missing on disk: '{rel_key}'.",
                )
            )
            continue
        actual_digest = compute_file_sha256(actual[rel_key])
        if actual_digest != pinned[rel_key]:
            findings.append(
                LintFinding(
                    rule_id=MANIFEST_RULE_ID,
                    path=rel_key,
                    message=(
                        f"SHA-256 digest mismatch for '{rel_key}': "
                        f"expected {pinned[rel_key][:12]}..., "
                        f"got {actual_digest[:12]}...."
                    ),
                )
            )

    for rel_key in sorted(actual):
        if rel_key not in pinned:
            findings.append(
                LintFinding(
                    rule_id=MANIFEST_RULE_ID,
                    path=rel_key,
                    message=f"Unpinned skill file not listed in manifest: '{rel_key}'.",
                )
            )

    return findings
