"""Read-only skill host-overlay composer and Layer 4 SkillRegistryAdapter protocol."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable
from uuid import uuid4

from oap_core.config.models import SLUG_PATTERN
from oap_core.skill_lint import (
    ALWAYS_ON_MAX_TOKENS,
    LintFinding,
    SkillDocument,
    SkillLintInputError,
    SkillTier,
    estimate_tokens,
    lint_path,
)
from oap_core.skill_lint.discovery import discover_skills
from oap_core.skill_lint.rules import check_always_on_token_ceiling

from oap_eval.verifier import (
    SymlinkEscapeError,
    SymlinkViolation,
    assert_no_symlink_escapes,
)

logger = logging.getLogger(__name__)

SkillStatus = Literal["active", "deprecated", "retired"]
ActivationMode = Literal["baseline", "passive", "forced", "standard"]

OVERLAY_SKILL_DIRS: tuple[str, ...] = (
    ".agents/skills",
    ".claude/skills",
    ".github/skills",
)
OVERLAY_CURSOR_RULES_DIR = ".cursor/rules"
OVERLAY_PLAYBOOKS_DIR = "playbooks"
OVERLAY_AGENTS_MD = "AGENTS.md"
OVERLAY_HASH_PREFIX = "oap-skills-overlay:v1\n"
AGENTS_MD_MAX_LINES = 100

_VALID_STATUSES: frozenset[str] = frozenset({"active", "deprecated", "retired"})
_VALID_ACTIVATION_MODES: frozenset[str] = frozenset(
    {"baseline", "passive", "forced", "standard"}
)
_SLUG_RE = re.compile(SLUG_PATTERN)
_GIT_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_IGNORED_COPY_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache"})
_IGNORED_COPY_FILES: frozenset[str] = frozenset({".DS_Store"})


class BundleComposerError(Exception):
    """Base error for skill overlay composition failures."""


class RetiredSkillError(BundleComposerError):
    """Raised when an attempt is made to compose a skill whose status is retired."""

    def __init__(self, skill_id: str, source_dir: Path | None = None) -> None:
        self.skill_id = skill_id
        self.source_dir = source_dir
        location = f" ({source_dir.as_posix()})" if source_dir is not None else ""
        super().__init__(f"Refusing to compose retired skill '{skill_id}'{location}")


class UnknownSkillError(BundleComposerError):
    """Raised when a requested skill reference does not exist in a skill registry."""

    def __init__(self, skill_ref: str) -> None:
        self.skill_ref = skill_ref
        super().__init__(f"Unknown skill reference: '{skill_ref}'")


class OverlayLintError(BundleComposerError):
    """Raised when a skill source fails oap skill-lint validation."""

    def __init__(
        self,
        source_dir: Path,
        findings: Sequence[LintFinding],
        message: str | None = None,
    ) -> None:
        self.source_dir = source_dir
        self.findings = tuple(findings)
        detail = message or "; ".join(
            f"{item.rule_id} {item.path}: {item.message}" for item in self.findings
        )
        super().__init__(f"Skill lint failed for {source_dir.as_posix()}: {detail}")


class OverlayPolicyError(BundleComposerError):
    """Raised when an overlay violates a repository or platform safety invariant."""


class OverlayOutputExistsError(BundleComposerError):
    """Raised when the target output_dir already exists and is non-empty."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        super().__init__(
            f"Overlay output directory already exists and is not empty: "
            f"{output_dir.as_posix()}"
        )


@dataclass(frozen=True, slots=True)
class SkillSource:
    """Validated descriptor for one local skill tree included in an overlay arm."""

    source_dir: Path
    skill_id: str | None = None
    status: SkillStatus = "active"
    tier: SkillTier | None = None
    manifest_path: Path | None = None
    bundle_root: Path | None = None
    git_sha: str | None = None


@dataclass(frozen=True, slots=True)
class OverlayWarning:
    """Structured non-fatal warning emitted during overlay composition."""

    code: Literal["deprecated_skill"]
    skill_id: str
    message: str


@dataclass(frozen=True, slots=True)
class ComposedSkillSummary:
    """Per-skill metrics recorded in a ComposedOverlay."""

    skill_id: str
    status: SkillStatus
    tier: SkillTier
    frontmatter_tokens: int
    total_tokens: int
    turn0_tokens: int
    git_sha: str | None = None


@dataclass(frozen=True, slots=True)
class ComposedOverlay:
    """Immutable result of composing a read-only skill host overlay."""

    host_dir: Path
    skills_overlay_hash: str
    turn0_tokens: int
    activation_mode: ActivationMode
    skills: tuple[ComposedSkillSummary, ...]
    warnings: tuple[OverlayWarning, ...]
    has_agents_md: bool
    cursor_rule_files: tuple[str, ...]
    playbook_files: tuple[str, ...]
    file_count: int

    def to_contract_dict(self) -> dict[str, object]:
        """Return the Contracts v1 Layer 4 composeOverlay result shape."""
        return {
            "hostDir": self.host_dir.as_posix(),
            "skillsOverlayHash": self.skills_overlay_hash,
            "turn0Tokens": self.turn0_tokens,
        }

    def to_skill_refs(self) -> list[dict[str, object]]:
        """Return Eval V1 SkillRef items when every composed skill has a pinned git_sha."""
        refs: list[dict[str, object]] = []
        for skill in self.skills:
            if skill.git_sha is None:
                raise BundleComposerError(
                    f"Skill '{skill.skill_id}' has no pinned git_sha for SkillRef export"
                )
            refs.append(
                {
                    "name": skill.skill_id,
                    "gitSha": skill.git_sha,
                    "tokens": skill.turn0_tokens,
                }
            )
        return refs


@runtime_checkable
class SkillRegistryAdapter(Protocol):
    """Vendor-neutral Layer 4 skill registry adapter for read-only overlay composition."""

    def compose_overlay(
        self,
        skill_refs: Sequence[str],
        *,
        output_dir: str | Path,
        activation_mode: ActivationMode = "passive",
        agents_md: str | Path | None = None,
        include_generated_agents_md: bool = True,
        cursor_rules: Sequence[str | Path] = (),
        playbooks: Sequence[str | Path] = (),
        lint_skills: bool = True,
        check_manifest: bool = True,
    ) -> ComposedOverlay:
        """Resolve skill_refs, enforce lifecycle rules, and materialize a read-only overlay."""
        ...


def _compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def compute_skills_overlay_hash(overlay_dir: str | Path) -> str:
    """Compute a deterministic domain-separated SHA-256 digest of a materialized overlay tree.

    Covers sorted relative POSIX paths for directories, regular files (with executable bit
    and content SHA-256), and symlinks (raw link target), while ignoring host path,
    timestamps, ownership, and read-only write-bit state.
    """
    raw_root = Path(overlay_dir)
    if not raw_root.exists() or not raw_root.is_dir():
        raise BundleComposerError(
            f"Overlay directory does not exist or is not a directory: {raw_root}"
        )
    resolved_root = raw_root.resolve(strict=True)
    records: list[tuple[str, str, str]] = []

    for current, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current)
        dirnames.sort()
        filenames.sort()

        for dirname in dirnames:
            entry = current_path / dirname
            rel_posix = entry.relative_to(resolved_root).as_posix()
            if entry.is_symlink():
                records.append((rel_posix, "L", os.readlink(entry)))
            else:
                records.append((rel_posix, "D", ""))

        for filename in filenames:
            entry = current_path / filename
            rel_posix = entry.relative_to(resolved_root).as_posix()
            if entry.is_symlink():
                records.append((rel_posix, "L", os.readlink(entry)))
            elif entry.is_file():
                mode = entry.lstat().st_mode
                exec_bit = "1" if (mode & 0o111) else "0"
                records.append(
                    (rel_posix, "F", f"{exec_bit}\t{_compute_file_sha256(entry)}")
                )

    records.sort(key=lambda item: (item[0], item[1]))
    digest = hashlib.sha256()
    digest.update(OVERLAY_HASH_PREFIX.encode("utf-8"))
    for rel_posix, kind, payload in records:
        if kind == "D":
            line = f"D\t{rel_posix}\n"
        else:
            line = f"{kind}\t{rel_posix}\t{payload}\n"
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


def make_tree_readonly(root: str | Path) -> None:
    """Lock every regular file and directory under root bottom-up to read-only POSIX modes."""
    target_root = Path(root)
    if not target_root.exists() or not target_root.is_dir():
        raise BundleComposerError(
            f"Cannot lock non-existent or non-directory path: {target_root}"
        )

    for current, dirnames, filenames in os.walk(
        target_root,
        topdown=False,
        followlinks=False,
    ):
        current_path = Path(current)
        for filename in filenames:
            entry = current_path / filename
            if entry.is_symlink():
                continue
            mode = entry.lstat().st_mode
            if stat.S_ISREG(mode):
                new_mode = 0o555 if (mode & 0o100) else 0o444
                os.chmod(entry, new_mode)
        for dirname in dirnames:
            entry = current_path / dirname
            if entry.is_symlink():
                continue
            os.chmod(entry, 0o555)
        os.chmod(current_path, 0o555)


def _unlock_tree_for_removal(root: Path) -> None:
    if not root.exists():
        return
    if root.is_symlink():
        return
    if root.is_dir():
        os.chmod(root, 0o700)
        for current, dirnames, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
        ):
            current_path = Path(current)
            os.chmod(current_path, 0o700)
            for dirname in dirnames:
                entry = current_path / dirname
                if not entry.is_symlink():
                    os.chmod(entry, 0o700)
            for filename in filenames:
                entry = current_path / filename
                if not entry.is_symlink():
                    os.chmod(entry, 0o600)


def remove_readonly_overlay(overlay_dir: str | Path) -> None:
    """Restore owner write bits top-down and delete a read-only overlay directory."""
    target = Path(overlay_dir)
    if not target.exists():
        return
    _unlock_tree_for_removal(target)
    shutil.rmtree(target)


def _check_no_mcp_json_under(root: Path) -> None:
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
        for filename in filenames:
            if filename.lower() == ".mcp.json":
                rel = (Path(current) / filename).relative_to(root).as_posix()
                raise OverlayPolicyError(
                    f"Disallowed file '.mcp.json' found at '{rel}' under {root.as_posix()}"
                )


def _validate_single_file_path(path: Path, *, label: str) -> Path:
    if not path.exists() and not path.is_symlink():
        raise BundleComposerError(f"{label} path does not exist: {path}")
    if path.name.lower() == ".mcp.json":
        raise OverlayPolicyError(
            f"Disallowed file '.mcp.json' passed as {label}: {path}"
        )
    if path.is_symlink():
        parent_root = path.parent.resolve(strict=True)
        resolved = path.resolve(strict=False)
        if not resolved.is_relative_to(parent_root):
            violation = SymlinkViolation(
                path=path.name,
                link_target=os.readlink(path),
                resolved_target=resolved.as_posix(),
                kind="escapes_root",
                message=(
                    f"{label} symlink '{path.name}' resolves outside its parent directory"
                ),
            )
            raise SymlinkEscapeError(parent_root, (violation,))
        if not resolved.exists():
            violation = SymlinkViolation(
                path=path.name,
                link_target=os.readlink(path),
                resolved_target=resolved.as_posix(),
                kind="broken_symlink",
                message=f"{label} symlink '{path.name}' target does not exist",
            )
            raise SymlinkEscapeError(parent_root, (violation,))
    if not path.is_file():
        raise BundleComposerError(f"{label} path must be a regular file: {path}")
    return path.resolve(strict=True)


def _copy_regular_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    src_mode = src.lstat().st_mode
    os.chmod(dst, 0o755 if (src_mode & 0o111) else 0o644)


def _copy_verified_tree(source_dir: Path, dest_dir: Path) -> int:
    """Copy a symlink-verified tree into dest_dir preserving safe internal relative symlinks."""
    resolved_source = source_dir.resolve(strict=True)
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied_files = 0

    for current, dirnames, filenames in os.walk(resolved_source, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
        rel_dir = current_path.relative_to(resolved_source)
        target_dir = dest_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        for dirname in list(dirnames):
            src_dir_entry = current_path / dirname
            if src_dir_entry.is_symlink():
                raw_target = os.readlink(src_dir_entry)
                if os.path.isabs(raw_target):
                    resolved_target = src_dir_entry.resolve(strict=True)
                    link_target = os.path.relpath(resolved_target, current_path)
                else:
                    link_target = raw_target
                os.symlink(link_target, target_dir / dirname)
                dirnames.remove(dirname)

        for filename in sorted(filenames):
            if filename in _IGNORED_COPY_FILES or filename.endswith(".pyc"):
                continue
            if filename.lower() == ".mcp.json":
                rel_bad = (
                    (current_path / filename).relative_to(resolved_source).as_posix()
                )
                raise OverlayPolicyError(
                    f"Disallowed file '.mcp.json' found at '{rel_bad}'"
                )
            src_entry = current_path / filename
            dst_entry = target_dir / filename
            if src_entry.is_symlink():
                raw_target = os.readlink(src_entry)
                if os.path.isabs(raw_target):
                    resolved_target = src_entry.resolve(strict=True)
                    link_target = os.path.relpath(resolved_target, current_path)
                else:
                    link_target = raw_target
                os.symlink(link_target, dst_entry)
            elif src_entry.is_file():
                _copy_regular_file(src_entry, dst_entry)
                copied_files += 1

    return copied_files


def _copy_asset_entries(
    assets: Sequence[str | Path],
    dest_dir: Path,
    *,
    label: str,
) -> tuple[list[str], int]:
    """Copy verified file or directory assets into dest_dir and return relative POSIX paths."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied_files = 0
    seen_targets: set[str] = set()

    for raw_item in assets:
        item_path = Path(raw_item)
        if item_path.is_dir() and not item_path.is_symlink():
            resolved_dir = item_path.resolve(strict=True)
            assert_no_symlink_escapes(resolved_dir)
            _check_no_mcp_json_under(resolved_dir)
            for current, dirnames, filenames in os.walk(
                resolved_dir, followlinks=False
            ):
                current_path = Path(current)
                dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
                for dirname in list(dirnames):
                    src_dir_entry = current_path / dirname
                    if src_dir_entry.is_symlink():
                        rel_posix = src_dir_entry.relative_to(resolved_dir).as_posix()
                        if rel_posix in seen_targets:
                            raise OverlayPolicyError(
                                f"Duplicate {label} target path '{rel_posix}'"
                            )
                        seen_targets.add(rel_posix)
                        dst_entry = dest_dir / rel_posix
                        dst_entry.parent.mkdir(parents=True, exist_ok=True)
                        raw_target = os.readlink(src_dir_entry)
                        if os.path.isabs(raw_target):
                            link_target = os.path.relpath(
                                src_dir_entry.resolve(strict=True), current_path
                            )
                        else:
                            link_target = raw_target
                        os.symlink(link_target, dst_entry)
                        dirnames.remove(dirname)
                for filename in sorted(filenames):
                    if filename in _IGNORED_COPY_FILES or filename.endswith(".pyc"):
                        continue
                    src_entry = current_path / filename
                    rel_posix = src_entry.relative_to(resolved_dir).as_posix()
                    if rel_posix in seen_targets:
                        raise OverlayPolicyError(
                            f"Duplicate {label} target path '{rel_posix}'"
                        )
                    seen_targets.add(rel_posix)
                    dst_entry = dest_dir / rel_posix
                    dst_entry.parent.mkdir(parents=True, exist_ok=True)
                    if src_entry.is_symlink():
                        raw_target = os.readlink(src_entry)
                        if os.path.isabs(raw_target):
                            link_target = os.path.relpath(
                                src_entry.resolve(strict=True), current_path
                            )
                        else:
                            link_target = raw_target
                        os.symlink(link_target, dst_entry)
                    elif src_entry.is_file():
                        _copy_regular_file(src_entry, dst_entry)
                        copied_files += 1
        else:
            resolved_file = _validate_single_file_path(item_path, label=label)
            rel_posix = item_path.name
            if rel_posix in seen_targets:
                raise OverlayPolicyError(f"Duplicate {label} target path '{rel_posix}'")
            seen_targets.add(rel_posix)
            _copy_regular_file(resolved_file, dest_dir / rel_posix)
            copied_files += 1

    return sorted(seen_targets), copied_files


def _render_generated_agents_md(
    skills: Sequence[ComposedSkillSummary],
    *,
    activation_mode: ActivationMode,
) -> str:
    lines: list[str] = [
        "# Composed skill overlay",
        "",
        f"Activation mode: `{activation_mode}`.",
        "",
        "## Mounted skills",
        "",
    ]
    for skill in skills:
        status_suffix = " (deprecated)" if skill.status == "deprecated" else ""
        lines.append(
            f"- `{skill.skill_id}` (`{skill.tier.value}`{status_suffix}): "
            f"`.agents/skills/{skill.skill_id}/SKILL.md`"
        )
    content = "\n".join(lines) + "\n"
    if len(content.splitlines()) >= AGENTS_MD_MAX_LINES:
        raise OverlayPolicyError(
            f"Generated AGENTS.md has {len(content.splitlines())} lines; "
            f"must be strictly fewer than {AGENTS_MD_MAX_LINES}"
        )
    return content


def _resolve_agents_md_content(
    agents_md: str | Path | None,
    *,
    skills: Sequence[ComposedSkillSummary],
    activation_mode: ActivationMode,
    include_generated_agents_md: bool,
) -> str | None:
    if agents_md is None:
        if not skills or not include_generated_agents_md:
            return None
        return _render_generated_agents_md(skills, activation_mode=activation_mode)

    if isinstance(agents_md, Path):
        resolved = _validate_single_file_path(agents_md, label="AGENTS.md")
        content = resolved.read_text(encoding="utf-8")
    else:
        content = agents_md

    line_count = len(content.splitlines())
    if line_count >= AGENTS_MD_MAX_LINES:
        raise OverlayPolicyError(
            f"AGENTS.md has {line_count} lines; must be strictly fewer than "
            f"{AGENTS_MD_MAX_LINES}"
        )
    if content and not content.endswith("\n"):
        content += "\n"
    return content


def _validate_skill_source_boundary(skill: SkillSource) -> tuple[Path, Path | None]:
    if skill.status not in _VALID_STATUSES:
        raise BundleComposerError(
            f"Unsupported skill status {skill.status!r}; expected one of "
            f"{sorted(_VALID_STATUSES)}"
        )
    if skill.git_sha is not None and not _GIT_SHA_RE.match(skill.git_sha):
        raise BundleComposerError(
            f"Invalid git_sha {skill.git_sha!r}; expected 40 lowercase hex characters"
        )

    raw_dir = Path(skill.source_dir)
    if skill.status == "retired":
        label = skill.skill_id or raw_dir.name
        raise RetiredSkillError(label, raw_dir)

    if not raw_dir.exists() or not raw_dir.is_dir():
        raise BundleComposerError(
            f"Skill source directory does not exist or is not a directory: {raw_dir}"
        )
    resolved_dir = raw_dir.resolve(strict=True)

    resolved_bundle: Path | None = None
    if skill.bundle_root is not None:
        raw_bundle = Path(skill.bundle_root)
        if not raw_bundle.exists() or not raw_bundle.is_dir():
            raise BundleComposerError(
                f"Skill bundle_root does not exist or is not a directory: {raw_bundle}"
            )
        resolved_bundle = raw_bundle.resolve(strict=True)
        if not resolved_dir.is_relative_to(resolved_bundle):
            raise OverlayPolicyError(
                f"Skill source_dir '{resolved_dir.as_posix()}' is outside "
                f"bundle_root '{resolved_bundle.as_posix()}'"
            )

    has_skill_md = (resolved_dir / "SKILL.md").is_file() or (
        resolved_dir / "skill.md"
    ).is_file()
    if not has_skill_md:
        raise BundleComposerError(
            f"Skill source directory does not contain SKILL.md: {resolved_dir}"
        )
    return resolved_dir, resolved_bundle


def _derive_skill_id(skill: SkillSource, doc: SkillDocument) -> str:
    if skill.skill_id is not None:
        candidate = skill.skill_id.strip()
    else:
        raw_name = doc.metadata.get("name")
        if isinstance(raw_name, str) and raw_name.strip():
            candidate = raw_name.strip()
        else:
            candidate = doc.skill_dir.name
    if not _SLUG_RE.match(candidate):
        raise OverlayPolicyError(
            f"Invalid skill_id {candidate!r}; must match {SLUG_PATTERN}"
        )
    return candidate


def _prepare_output_dir(output_dir: str | Path) -> Path:
    target = Path(output_dir)
    if target.is_symlink():
        raise OverlayPolicyError(f"Overlay output_dir must not be a symlink: {target}")
    if target.exists():
        if not target.is_dir():
            raise OverlayPolicyError(
                f"Overlay output_dir exists and is not a directory: {target}"
            )
        if any(target.iterdir()):
            raise OverlayOutputExistsError(target)
    return target


def compose_overlay(
    skills: Sequence[SkillSource],
    *,
    output_dir: str | Path,
    activation_mode: ActivationMode = "passive",
    agents_md: str | Path | None = None,
    include_generated_agents_md: bool = True,
    cursor_rules: Sequence[str | Path] = (),
    playbooks: Sequence[str | Path] = (),
    lint_skills: bool = True,
    check_manifest: bool = True,
) -> ComposedOverlay:
    """Materialize a deterministic, verified, read-only Plane 1 skill host overlay.

    Directory layout produced under output_dir:
    - `.agents/skills/<skill-id>/...`
    - `.claude/skills/<skill-id>/...`
    - `.github/skills/<skill-id>/...`
    - `.cursor/rules/<rule-file>`
    - `playbooks/<playbook-file>`
    - `AGENTS.md` (when supplied or generated for non-empty skill arms)
    """
    if activation_mode not in _VALID_ACTIVATION_MODES:
        raise BundleComposerError(
            f"Unsupported activation_mode {activation_mode!r}; expected one of "
            f"{sorted(_VALID_ACTIVATION_MODES)}"
        )

    target_dir = _prepare_output_dir(output_dir)

    validated_inputs: list[tuple[SkillSource, Path, Path | None]] = []
    verified_symlink_roots: set[Path] = set()
    linted_roots: set[tuple[Path, Path | None, SkillTier | None]] = set()

    for skill in skills:
        resolved_dir, resolved_bundle = _validate_skill_source_boundary(skill)
        containment_root = resolved_bundle or resolved_dir
        if containment_root not in verified_symlink_roots:
            assert_no_symlink_escapes(containment_root)
            _check_no_mcp_json_under(containment_root)
            verified_symlink_roots.add(containment_root)

        if lint_skills:
            lint_root = resolved_bundle or resolved_dir
            lint_tier = None if resolved_bundle is not None else skill.tier
            lint_key = (lint_root, skill.manifest_path, lint_tier)
            if lint_key not in linted_roots:
                try:
                    report = lint_path(
                        lint_root,
                        manifest_path=skill.manifest_path,
                        check_manifest=check_manifest,
                        tier_override=lint_tier,
                    )
                except SkillLintInputError as exc:
                    raise OverlayLintError(lint_root, (), str(exc)) from exc
                if not report.ok:
                    raise OverlayLintError(lint_root, report.findings)
                linted_roots.add(lint_key)

        validated_inputs.append((skill, resolved_dir, resolved_bundle))

    resolved_records: list[tuple[str, SkillSource, Path, SkillDocument]] = []
    seen_ids: set[str] = set()
    for skill, resolved_dir, resolved_bundle in validated_inputs:
        discovery_root = resolved_bundle or resolved_dir
        docs = discover_skills(discovery_root, tier_override=skill.tier)
        matched_doc = next(
            (doc for doc in docs if doc.skill_dir.resolve() == resolved_dir),
            None,
        )
        if matched_doc is None:
            raise BundleComposerError(
                f"Could not discover SKILL.md metadata for {resolved_dir}"
            )
        skill_id = _derive_skill_id(skill, matched_doc)
        if skill_id in seen_ids:
            raise OverlayPolicyError(f"Duplicate skill_id in overlay arm: '{skill_id}'")
        seen_ids.add(skill_id)
        resolved_records.append((skill_id, skill, resolved_dir, matched_doc))

    resolved_records.sort(key=lambda item: item[0])

    if lint_skills and resolved_records:
        all_docs = [doc for _sid, _src, _dir, doc in resolved_records]
        always_on_tokens, ceiling_findings = check_always_on_token_ceiling(all_docs)
        if ceiling_findings or always_on_tokens > ALWAYS_ON_MAX_TOKENS:
            raise OverlayLintError(
                target_dir,
                ceiling_findings,
                f"Combined Always-on skills exceed {ALWAYS_ON_MAX_TOKENS} tokens "
                f"({always_on_tokens})",
            )

    warnings: list[OverlayWarning] = []
    summaries: list[ComposedSkillSummary] = []
    turn0_tokens = 0

    for skill_id, skill, _resolved_dir, doc in resolved_records:
        if skill.status == "deprecated":
            warning = OverlayWarning(
                code="deprecated_skill",
                skill_id=skill_id,
                message=(
                    f"Skill '{skill_id}' is deprecated and will be removed in a "
                    "future release."
                ),
            )
            warnings.append(warning)
            logger.warning("%s", warning.message)

        skill_turn0 = (
            doc.total_tokens
            if doc.tier == SkillTier.ALWAYS_ON
            else doc.frontmatter_tokens
        )
        turn0_tokens += skill_turn0
        summaries.append(
            ComposedSkillSummary(
                skill_id=skill_id,
                status=skill.status,
                tier=doc.tier,
                frontmatter_tokens=doc.frontmatter_tokens,
                total_tokens=doc.total_tokens,
                turn0_tokens=skill_turn0,
                git_sha=skill.git_sha,
            )
        )

    agents_md_content = _resolve_agents_md_content(
        agents_md,
        skills=summaries,
        activation_mode=activation_mode,
        include_generated_agents_md=include_generated_agents_md,
    )
    if agents_md_content is not None:
        turn0_tokens += estimate_tokens(agents_md_content)

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = target_dir.parent / f".oap-overlay-stage-{uuid4().hex[:12]}"
    staging_dir.mkdir(parents=False, exist_ok=False)

    try:
        for rel_skill_root in OVERLAY_SKILL_DIRS:
            (staging_dir / rel_skill_root).mkdir(parents=True, exist_ok=True)
        cursor_rules_dest = staging_dir / OVERLAY_CURSOR_RULES_DIR
        playbooks_dest = staging_dir / OVERLAY_PLAYBOOKS_DIR
        cursor_rules_dest.mkdir(parents=True, exist_ok=True)
        playbooks_dest.mkdir(parents=True, exist_ok=True)

        total_files = 0
        for skill_id, _skill, resolved_dir, _doc in resolved_records:
            for rel_skill_root in OVERLAY_SKILL_DIRS:
                total_files += _copy_verified_tree(
                    resolved_dir,
                    staging_dir / rel_skill_root / skill_id,
                )

        rule_rel_paths, rule_file_count = _copy_asset_entries(
            cursor_rules,
            cursor_rules_dest,
            label="cursor_rules",
        )
        total_files += rule_file_count
        for rel_rule in rule_rel_paths:
            rule_file = cursor_rules_dest / rel_rule
            if rule_file.is_file():
                try:
                    turn0_tokens += estimate_tokens(
                        rule_file.read_text(encoding="utf-8")
                    )
                except UnicodeDecodeError:
                    pass

        playbook_rel_paths, playbook_file_count = _copy_asset_entries(
            playbooks,
            playbooks_dest,
            label="playbooks",
        )
        total_files += playbook_file_count

        if agents_md_content is not None:
            agents_path = staging_dir / OVERLAY_AGENTS_MD
            agents_path.write_text(agents_md_content, encoding="utf-8")
            os.chmod(agents_path, 0o644)
            total_files += 1

        assert_no_symlink_escapes(staging_dir)
        _check_no_mcp_json_under(staging_dir)
        overlay_hash = compute_skills_overlay_hash(staging_dir)

        make_tree_readonly(staging_dir)

        if target_dir.exists():
            target_dir.rmdir()
        os.replace(staging_dir, target_dir)
    except BaseException:
        if staging_dir.exists():
            remove_readonly_overlay(staging_dir)
        raise

    return ComposedOverlay(
        host_dir=target_dir.resolve(strict=True),
        skills_overlay_hash=overlay_hash,
        turn0_tokens=turn0_tokens,
        activation_mode=activation_mode,
        skills=tuple(summaries),
        warnings=tuple(warnings),
        has_agents_md=agents_md_content is not None,
        cursor_rule_files=tuple(rule_rel_paths),
        playbook_files=tuple(playbook_rel_paths),
        file_count=total_files,
    )
