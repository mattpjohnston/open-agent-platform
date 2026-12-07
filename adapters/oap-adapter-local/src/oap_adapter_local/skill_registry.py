"""Local filesystem and merged-config SkillRegistryAdapter for Phase 1 evaluations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from oap_core.config.models import MergedConfig
from oap_core.skill_lint import SkillDocument, SkillTier
from oap_core.skill_lint.discovery import discover_skills
from oap_eval.bundle_composer import (
    ActivationMode,
    BundleComposerError,
    ComposedOverlay,
    SkillSource,
    SkillStatus,
    UnknownSkillError,
    compose_overlay,
)
from oap_eval.verifier import assert_no_symlink_escapes

_STATUS_BY_VALUE: dict[str, SkillStatus] = {
    "active": "active",
    "deprecated": "deprecated",
    "retired": "retired",
}
_TIER_BY_VALUE: dict[str, SkillTier] = {tier.value: tier for tier in SkillTier}


def _status_from_skill_doc(doc: SkillDocument) -> SkillStatus:
    metadata_block = doc.metadata.get("metadata")
    if isinstance(metadata_block, Mapping):
        raw_status = metadata_block.get("status")
        if isinstance(raw_status, str):
            lowered = raw_status.strip().lower()
            status = _STATUS_BY_VALUE.get(lowered)
            if status is not None:
                return status
            raise BundleComposerError(
                f"Skill '{doc.rel_skill_md}' declares invalid metadata.status "
                f"{raw_status!r}; expected one of {sorted(_STATUS_BY_VALUE)}"
            )
    return "active"


def _skill_id_from_doc(doc: SkillDocument) -> str:
    raw_name = doc.metadata.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        return raw_name.strip()
    return doc.skill_dir.name


class LocalSkillRegistryAdapter:
    """Phase 1 local implementation of Layer 4 SkillRegistryAdapter.

    Resolves skill references from local skill trees or merged oap/config/v1
    installations (PR #7) and delegates read-only overlay composition to
    oap_eval.bundle_composer.compose_overlay.
    """

    def __init__(self, skills: Mapping[str, SkillSource]) -> None:
        self._skills: dict[str, SkillSource] = dict(skills)

    @property
    def skill_ids(self) -> tuple[str, ...]:
        """Return sorted skill identifiers registered in this local catalog."""
        return tuple(sorted(self._skills))

    def get(self, skill_ref: str) -> SkillSource:
        """Return the registered SkillSource for skill_ref or raise UnknownSkillError."""
        entry = self._skills.get(skill_ref)
        if entry is None:
            raise UnknownSkillError(skill_ref)
        return entry

    @classmethod
    def from_plugins_tree(
        cls,
        root: str | Path,
        *,
        status_overrides: Mapping[str, SkillStatus] | None = None,
        git_sha: str | None = None,
        manifest_path: Path | None = None,
    ) -> LocalSkillRegistryAdapter:
        """Index every skill under a local plugins or skills tree using PR #6 discovery."""
        resolved_root = Path(root).resolve()
        if not resolved_root.exists() or not resolved_root.is_dir():
            raise BundleComposerError(
                f"Plugins tree does not exist or is not a directory: {root}"
            )
        assert_no_symlink_escapes(resolved_root)
        overrides = status_overrides or {}
        docs = discover_skills(resolved_root)
        entries: dict[str, SkillSource] = {}
        for doc in docs:
            skill_id = _skill_id_from_doc(doc)
            if skill_id in entries:
                raise BundleComposerError(
                    f"Duplicate skill_id '{skill_id}' discovered under {resolved_root}"
                )
            status = overrides.get(skill_id, _status_from_skill_doc(doc))
            entries[skill_id] = SkillSource(
                source_dir=doc.skill_dir,
                skill_id=skill_id,
                status=status,
                tier=doc.tier,
                manifest_path=manifest_path,
                bundle_root=resolved_root,
                git_sha=git_sha,
            )
        return cls(entries)

    @classmethod
    def from_merged_config(
        cls,
        merged: MergedConfig,
        *,
        status_overrides: Mapping[str, SkillStatus] | None = None,
        git_sha_by_skill: Mapping[str, str] | None = None,
    ) -> LocalSkillRegistryAdapter:
        """Build a local registry from installed skills and plugins in a PR #7 MergedConfig."""
        overrides = status_overrides or {}
        sha_map = git_sha_by_skill or {}
        entries: dict[str, SkillSource] = {}

        raw_plugins: Sequence[Mapping[str, Any]] = merged.config.get("plugins", ())
        for plugin in raw_plugins:
            install_raw = plugin.get("installPath")
            if not isinstance(install_raw, str) or not install_raw.strip():
                continue
            install_dir = Path(install_raw)
            if not install_dir.is_dir():
                raise BundleComposerError(
                    f"Installed plugin path for '{plugin.get('id')}' does not exist: "
                    f"{install_dir}"
                )
            resolved_plugin = install_dir.resolve()
            assert_no_symlink_escapes(resolved_plugin)
            for doc in discover_skills(resolved_plugin):
                skill_id = _skill_id_from_doc(doc)
                status = overrides.get(skill_id, _status_from_skill_doc(doc))
                entries[skill_id] = SkillSource(
                    source_dir=doc.skill_dir,
                    skill_id=skill_id,
                    status=status,
                    tier=doc.tier,
                    bundle_root=resolved_plugin,
                    git_sha=sha_map.get(skill_id),
                )

        raw_skills: Sequence[Mapping[str, Any]] = merged.config.get("skills", ())
        for skill in raw_skills:
            install_raw = skill.get("installPath")
            if not isinstance(install_raw, str) or not install_raw.strip():
                continue
            install_dir = Path(install_raw)
            if not install_dir.is_dir():
                raise BundleComposerError(
                    f"Installed skill path for '{skill.get('id')}' does not exist: "
                    f"{install_dir}"
                )
            resolved_skill = install_dir.resolve()
            assert_no_symlink_escapes(resolved_skill)
            tier_raw = skill.get("tier")
            tier_override = (
                _TIER_BY_VALUE.get(tier_raw) if isinstance(tier_raw, str) else None
            )
            docs = discover_skills(resolved_skill, tier_override=tier_override)
            if len(docs) != 1:
                raise BundleComposerError(
                    f"Expected exactly 1 SKILL.md under installed skill '{skill.get('id')}': "
                    f"{resolved_skill}"
                )
            doc = docs[0]
            skill_id = str(skill.get("id") or _skill_id_from_doc(doc))
            status = overrides.get(skill_id, _status_from_skill_doc(doc))
            entries[skill_id] = SkillSource(
                source_dir=resolved_skill,
                skill_id=skill_id,
                status=status,
                tier=tier_override or doc.tier,
                bundle_root=None,
                git_sha=sha_map.get(skill_id),
            )

        return cls(entries)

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
        """Resolve skill_refs from the local catalog and compose a read-only overlay."""
        sources: list[SkillSource] = [self.get(ref) for ref in skill_refs]
        return compose_overlay(
            sources,
            output_dir=output_dir,
            activation_mode=activation_mode,
            agents_md=agents_md,
            include_generated_agents_md=include_generated_agents_md,
            cursor_rules=cursor_rules,
            playbooks=playbooks,
            lint_skills=lint_skills,
            check_manifest=check_manifest,
        )
