"""Offline tests for oap_eval.bundle_composer read-only skill host overlays."""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import shutil
import socket
from pathlib import Path
from typing import Any

import pytest
from oap_core.skill_lint import SkillTier, build_manifest
from oap_eval import (
    OVERLAY_AGENTS_MD,
    OVERLAY_CURSOR_RULES_DIR,
    OVERLAY_PLAYBOOKS_DIR,
    OVERLAY_SKILL_DIRS,
    OverlayLintError,
    OverlayOutputExistsError,
    OverlayPolicyError,
    RetiredSkillError,
    SkillSource,
    SymlinkEscapeError,
    compose_overlay,
    compute_skills_overlay_hash,
    remove_readonly_overlay,
    validate_eval_row,
    verify_no_symlink_escapes,
    with_canonical_config_id,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SKILL_LINT_FIXTURES = (
    REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "skill-lint"
)
CONFIG_FIXTURES = REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "config"
CONTRACT_FIXTURES = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block all Python socket calls in tests to guarantee offline execution."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _write_valid_skill(
    skill_dir: Path,
    *,
    name: str,
    body_extra: str = "",
    write_manifest: bool = True,
    manifest_root: Path | None = None,
) -> Path:
    skill_dir.mkdir(parents=True, exist_ok=True)
    refs_dir = skill_dir / "references"
    refs_dir.mkdir(exist_ok=True)
    (refs_dir / "checklist.md").write_text(
        "# Checklist\n\n- Verify output.\n", encoding="utf-8"
    )

    skill_md = (
        "---\n"
        f"name: {name}\n"
        f"description: Use when running deterministic {name} checks in Phase 1.\n"
        "---\n\n"
        f"# {name}\n\n"
        "Review `references/checklist.md` before executing.\n\n"
        "## Steps\n\n"
        "1. Run the verification command and confirm it exits 0.\n\n"
        "```bash\n"
        "uv run --frozen pytest\n"
        "```\n\n"
        "2. Verify that all checks pass before continuing.\n\n"
        "## Error recovery\n\n"
        "| Failure | Fix |\n"
        "| --- | --- |\n"
        "| Missing fixture | Restore the fixture directory from version control. |\n\n"
        "## Stop condition\n\n"
        "Stop and escalate to the maintainer if verification fails twice.\n"
        f"{body_extra}"
    )
    (skill_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")
    if write_manifest:
        root = manifest_root or skill_dir
        manifest = build_manifest(root)
        (root / "skills-manifest.sha256.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return skill_dir


def _collect_tree_snapshot(root: Path) -> dict[str, tuple[str, bytes | str]]:
    snapshot: dict[str, tuple[str, bytes | str]] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames.sort()
        filenames.sort()
        for dirname in dirnames:
            entry = current_path / dirname
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                snapshot[rel] = ("symlink", os.readlink(entry))
            else:
                snapshot[rel] = ("dir", b"")
        for filename in filenames:
            entry = current_path / filename
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                snapshot[rel] = ("symlink", os.readlink(entry))
            else:
                snapshot[rel] = ("file", entry.read_bytes())
    return snapshot


def test_compose_overlay_plane1_layout_readonly_and_eval_config_compatibility(
    tmp_path: Path,
) -> None:
    source_skill = (
        CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check"
    )
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "oap-safety.mdc").write_text(
        "# Safety rule\n\nAlways verify offline.\n",
        encoding="utf-8",
    )
    playbooks_dir = tmp_path / "playbooks-src"
    playbooks_dir.mkdir()
    (playbooks_dir / "triage.md").write_text(
        "# Triage playbook\n\n1. Inspect logs.\n",
        encoding="utf-8",
    )
    agents_src = tmp_path / "custom-agents.md"
    agents_src.write_text("# Overlay guide\n\nUse mounted skills.\n", encoding="utf-8")

    overlay_dir = tmp_path / "overlay-arm1"
    overlay = compose_overlay(
        [
            SkillSource(
                source_dir=source_skill,
                tier=SkillTier.CORE,
                git_sha="a" * 40,
            )
        ],
        output_dir=overlay_dir,
        activation_mode="passive",
        agents_md=agents_src,
        cursor_rules=[rules_dir],
        playbooks=[playbooks_dir],
    )

    try:
        assert overlay.host_dir == overlay_dir.resolve()
        assert SHA256_RE.match(overlay.skills_overlay_hash)
        assert (
            compute_skills_overlay_hash(overlay.host_dir) == overlay.skills_overlay_hash
        )
        assert overlay.turn0_tokens > 0
        assert overlay.has_agents_md
        assert overlay.cursor_rule_files == ("oap-safety.mdc",)
        assert overlay.playbook_files == ("triage.md",)
        assert verify_no_symlink_escapes(overlay.host_dir).ok

        # All Plane 1 paths exist and match source content.
        expected_skill_md = (source_skill / "SKILL.md").read_bytes()
        for rel_skill_root in OVERLAY_SKILL_DIRS:
            mounted_skill = overlay.host_dir / rel_skill_root / "release-check"
            assert (mounted_skill / "SKILL.md").read_bytes() == expected_skill_md
            assert (mounted_skill / "references" / "checklist.md").is_file()

        assert (
            (overlay.host_dir / OVERLAY_CURSOR_RULES_DIR / "oap-safety.mdc")
            .read_text(encoding="utf-8")
            .startswith("# Safety rule")
        )
        assert (
            (overlay.host_dir / OVERLAY_PLAYBOOKS_DIR / "triage.md")
            .read_text(encoding="utf-8")
            .startswith("# Triage playbook")
        )
        assert (overlay.host_dir / OVERLAY_AGENTS_MD).read_text(
            encoding="utf-8"
        ) == "# Overlay guide\n\nUse mounted skills.\n"

        # Read-only enforcement: modifying existing files, creating new files, and unlinking fail.
        target_file = (
            overlay.host_dir / ".agents" / "skills" / "release-check" / "SKILL.md"
        )
        with pytest.raises(PermissionError) as write_exc:
            target_file.write_text("tampered\n", encoding="utf-8")
        assert write_exc.value.errno == errno.EACCES

        with pytest.raises(PermissionError) as create_exc:
            (overlay.host_dir / "injected.txt").write_text("nope\n", encoding="utf-8")
        assert create_exc.value.errno == errno.EACCES

        with pytest.raises(PermissionError) as nested_create_exc:
            (
                overlay.host_dir / ".claude" / "skills" / "release-check" / "new.md"
            ).write_text("nope\n", encoding="utf-8")
        assert nested_create_exc.value.errno == errno.EACCES

        with pytest.raises(PermissionError) as unlink_exc:
            target_file.unlink()
        assert unlink_exc.value.errno == errno.EACCES

        # Contract dict and Eval V1 eval_configs schema compatibility.
        contract = overlay.to_contract_dict()
        assert contract == {
            "hostDir": overlay.host_dir.as_posix(),
            "skillsOverlayHash": overlay.skills_overlay_hash,
            "turn0Tokens": overlay.turn0_tokens,
        }
        base_cfg = json.loads(
            (
                CONTRACT_FIXTURES
                / "eval-configs-row-v1"
                / "valid"
                / "passive-arm-local-docker.json"
            ).read_text(encoding="utf-8")
        )
        updated_cfg = with_canonical_config_id(
            dict(
                base_cfg,
                skills_overlay_hash=overlay.skills_overlay_hash,
                skills_json=overlay.to_skill_refs(),
            )
        )
        validated = validate_eval_row("eval_configs", updated_cfg)
        assert validated["skills_overlay_hash"] == overlay.skills_overlay_hash
    finally:
        remove_readonly_overlay(overlay_dir)


def test_compose_overlay_is_deterministic_across_runs_and_input_order(
    tmp_path: Path,
) -> None:
    skill_alpha = _write_valid_skill(
        tmp_path / "src" / "alpha-check", name="alpha-check"
    )
    skill_beta = _write_valid_skill(tmp_path / "src" / "beta-check", name="beta-check")

    overlay_one_dir = tmp_path / "out-1" / "overlay"
    overlay_two_dir = tmp_path / "out-2" / "overlay"

    one = compose_overlay(
        [SkillSource(source_dir=skill_alpha), SkillSource(source_dir=skill_beta)],
        output_dir=overlay_one_dir,
    )
    two = compose_overlay(
        [SkillSource(source_dir=skill_beta), SkillSource(source_dir=skill_alpha)],
        output_dir=overlay_two_dir,
    )

    try:
        assert one.skills_overlay_hash == two.skills_overlay_hash
        assert one.turn0_tokens == two.turn0_tokens
        assert one.has_agents_md and two.has_agents_md
        assert _collect_tree_snapshot(one.host_dir) == _collect_tree_snapshot(
            two.host_dir
        )

        # Changing one byte changes skills_overlay_hash.
        skill_beta_v2 = _write_valid_skill(
            tmp_path / "src-v2" / "beta-check",
            name="beta-check",
            body_extra="\nExtra deterministic note.\n",
        )
        overlay_three_dir = tmp_path / "out-3" / "overlay"
        three = compose_overlay(
            [
                SkillSource(source_dir=skill_alpha),
                SkillSource(source_dir=skill_beta_v2),
            ],
            output_dir=overlay_three_dir,
        )
        try:
            assert three.skills_overlay_hash != one.skills_overlay_hash
        finally:
            remove_readonly_overlay(overlay_three_dir)
    finally:
        remove_readonly_overlay(overlay_one_dir)
        remove_readonly_overlay(overlay_two_dir)


def test_empty_skill_list_builds_deterministic_readonly_baseline_overlay(
    tmp_path: Path,
) -> None:
    dir_a = tmp_path / "baseline-a"
    dir_b = tmp_path / "baseline-b"

    first = compose_overlay([], output_dir=dir_a, activation_mode="baseline")
    second = compose_overlay([], output_dir=dir_b, activation_mode="baseline")

    try:
        assert first.skills_overlay_hash == second.skills_overlay_hash
        assert SHA256_RE.match(first.skills_overlay_hash)
        assert first.turn0_tokens == 0
        assert not first.has_agents_md
        assert not (first.host_dir / OVERLAY_AGENTS_MD).exists()

        for rel_dir in (
            *OVERLAY_SKILL_DIRS,
            OVERLAY_CURSOR_RULES_DIR,
            OVERLAY_PLAYBOOKS_DIR,
        ):
            target = first.host_dir / rel_dir
            assert target.is_dir()
            assert list(target.iterdir()) == []

        with pytest.raises(PermissionError) as exc_info:
            (first.host_dir / ".agents" / "skills" / "probe.txt").write_text(
                "x", encoding="utf-8"
            )
        assert exc_info.value.errno == errno.EACCES
    finally:
        remove_readonly_overlay(dir_a)
        remove_readonly_overlay(dir_b)


def test_compose_overlay_rejects_escaping_symlinks_and_accepts_internal_symlinks(
    tmp_path: Path,
) -> None:
    outside_secret = tmp_path / "hidden_tests" / "grader.sh"
    outside_secret.parent.mkdir(parents=True)
    outside_secret.write_text("SECRET_GRADER_CONTENT\n", encoding="utf-8")

    # 1. Direct outside symlink in source skill is rejected before copy.
    direct_skill = _write_valid_skill(
        tmp_path / "bad-direct" / "direct-skill",
        name="direct-skill",
        write_manifest=False,
    )
    (direct_skill / "leak.sh").symlink_to(outside_secret.resolve())
    direct_out = tmp_path / "out-direct"
    with pytest.raises(SymlinkEscapeError) as exc_direct:
        compose_overlay(
            [SkillSource(source_dir=direct_skill)],
            output_dir=direct_out,
            check_manifest=False,
        )
    assert "leak.sh" in str(exc_direct.value)
    assert not direct_out.exists()

    # 2. Relative escape symlink in source skill is rejected before copy.
    rel_skill = _write_valid_skill(
        tmp_path / "bad-rel" / "rel-skill",
        name="rel-skill",
        write_manifest=False,
    )
    (rel_skill / "references" / "escape.sh").symlink_to(
        "../../../hidden_tests/grader.sh"
    )
    rel_out = tmp_path / "out-rel"
    with pytest.raises(SymlinkEscapeError) as exc_rel:
        compose_overlay(
            [SkillSource(source_dir=rel_skill)],
            output_dir=rel_out,
            check_manifest=False,
        )
    assert "references/escape.sh" in str(exc_rel.value)
    assert not rel_out.exists()

    # 3. Escaping symlink inside playbooks asset is rejected.
    clean_skill = _write_valid_skill(
        tmp_path / "clean" / "clean-skill", name="clean-skill"
    )
    bad_playbooks = tmp_path / "bad-playbooks"
    bad_playbooks.mkdir()
    (bad_playbooks / "sneaky.md").symlink_to("../hidden_tests/grader.sh")
    playbook_out = tmp_path / "out-playbook"
    with pytest.raises(SymlinkEscapeError) as exc_pb:
        compose_overlay(
            [SkillSource(source_dir=clean_skill)],
            output_dir=playbook_out,
            playbooks=[bad_playbooks],
        )
    assert "sneaky.md" in str(exc_pb.value)
    assert not playbook_out.exists()

    # 4. Internal relative symlink and internal absolute symlink inside bundle are accepted,
    # rewritten safely, and verified inside the composed overlay.
    bundle_root = tmp_path / "pstack-bundle"
    alpha_dir = _write_valid_skill(
        bundle_root / "skills" / "alpha-skill",
        name="alpha-skill",
        write_manifest=False,
    )
    beta_dir = _write_valid_skill(
        bundle_root / "skills" / "beta-skill",
        name="beta-skill",
        write_manifest=False,
    )
    (alpha_dir / "references" / "alias.md").symlink_to("checklist.md")
    (alpha_dir / "peer-beta.md").symlink_to("../beta-skill/SKILL.md")
    (beta_dir / "references" / "abs-local.md").symlink_to(
        (beta_dir / "references" / "checklist.md").resolve()
    )

    manifest = build_manifest(bundle_root)
    (bundle_root / "skills-manifest.sha256.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    good_out = tmp_path / "out-internal-links"
    overlay = compose_overlay(
        [
            SkillSource(source_dir=alpha_dir, bundle_root=bundle_root),
            SkillSource(source_dir=beta_dir, bundle_root=bundle_root),
        ],
        output_dir=good_out,
    )
    try:
        assert verify_no_symlink_escapes(overlay.host_dir).ok
        mounted_alias = (
            overlay.host_dir
            / ".agents"
            / "skills"
            / "alpha-skill"
            / "references"
            / "alias.md"
        )
        assert mounted_alias.is_symlink()
        assert os.readlink(mounted_alias) == "checklist.md"
        assert mounted_alias.read_text(encoding="utf-8").startswith("# Checklist")

        mounted_peer = (
            overlay.host_dir / ".agents" / "skills" / "alpha-skill" / "peer-beta.md"
        )
        assert mounted_peer.is_symlink()
        assert os.readlink(mounted_peer) == "../beta-skill/SKILL.md"
        assert mounted_peer.read_text(encoding="utf-8").startswith("---")

        # Internal absolute symlink was rewritten to a relative symlink inside the overlay.
        mounted_abs = (
            overlay.host_dir
            / ".agents"
            / "skills"
            / "beta-skill"
            / "references"
            / "abs-local.md"
        )
        assert mounted_abs.is_symlink()
        assert not os.path.isabs(os.readlink(mounted_abs))
        assert mounted_abs.resolve().is_relative_to(overlay.host_dir)
    finally:
        remove_readonly_overlay(good_out)

    # 5. Composing only alpha without its sibling beta fails post-materialization check
    # because ../beta-skill/SKILL.md would be broken inside the overlay.
    orphan_out = tmp_path / "out-orphan-sibling"
    with pytest.raises(SymlinkEscapeError, match="peer-beta.md"):
        compose_overlay(
            [SkillSource(source_dir=alpha_dir, bundle_root=bundle_root)],
            output_dir=orphan_out,
        )
    assert not orphan_out.exists()

    # 6. Single-file escaping symlink passed via cursor_rules is rejected.
    rules_box = tmp_path / "rules-box"
    rules_box.mkdir()
    single_escape_rule = rules_box / "escape-rule.mdc"
    single_escape_rule.symlink_to(outside_secret.resolve())
    with pytest.raises(SymlinkEscapeError, match="escape-rule.mdc"):
        compose_overlay(
            [SkillSource(source_dir=clean_skill)],
            output_dir=tmp_path / "out-single-rule-escape",
            cursor_rules=[single_escape_rule],
        )


def test_compose_overlay_preserves_executable_bit_and_hashes_mode_changes(
    tmp_path: Path,
) -> None:
    skill_dir = _write_valid_skill(
        tmp_path / "exec-skill",
        name="exec-skill",
        write_manifest=False,
    )
    scripts_dir = skill_dir / "scripts"
    tests_dir = skill_dir / "tests"
    scripts_dir.mkdir()
    tests_dir.mkdir()
    script_file = scripts_dir / "check.sh"
    script_file.write_text(
        '#!/usr/bin/env bash\nset -euo pipefail\nif [[ "${1:-}" == "--help" ]]; then echo usage; exit 0; fi\n',
        encoding="utf-8",
    )
    (tests_dir / "test_check.sh").write_text(
        "#!/usr/bin/env bash\nset -euo pipefail\n", encoding="utf-8"
    )
    os.chmod(script_file, 0o755)
    manifest = build_manifest(skill_dir)
    (skill_dir / "skills-manifest.sha256.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    out_exec = tmp_path / "out-exec"
    out_noexec = tmp_path / "out-noexec"
    overlay_exec = compose_overlay(
        [SkillSource(source_dir=skill_dir)], output_dir=out_exec
    )
    try:
        mounted = (
            overlay_exec.host_dir
            / ".agents"
            / "skills"
            / "exec-skill"
            / "scripts"
            / "check.sh"
        )
        assert os.access(mounted, os.X_OK)
        with pytest.raises(PermissionError) as exc_info:
            mounted.write_text("tamper\n", encoding="utf-8")
        assert exc_info.value.errno == errno.EACCES

        os.chmod(script_file, 0o644)
        overlay_noexec = compose_overlay(
            [SkillSource(source_dir=skill_dir)],
            output_dir=out_noexec,
        )
        try:
            assert (
                overlay_noexec.skills_overlay_hash != overlay_exec.skills_overlay_hash
            )
        finally:
            remove_readonly_overlay(out_noexec)
    finally:
        remove_readonly_overlay(out_exec)


def test_compose_overlay_lifecycle_status_retired_and_deprecated(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    skill_dir = _write_valid_skill(tmp_path / "lifecycle-skill", name="lifecycle-skill")

    retired_out = tmp_path / "retired-out"
    with pytest.raises(RetiredSkillError) as exc_info:
        compose_overlay(
            [
                SkillSource(
                    source_dir=skill_dir,
                    skill_id="lifecycle-skill",
                    status="retired",
                )
            ],
            output_dir=retired_out,
        )
    assert exc_info.value.skill_id == "lifecycle-skill"
    assert not retired_out.exists()

    deprecated_out = tmp_path / "deprecated-out"
    with caplog.at_level(logging.WARNING, logger="oap_eval.bundle_composer"):
        overlay = compose_overlay(
            [
                SkillSource(
                    source_dir=skill_dir,
                    skill_id="lifecycle-skill",
                    status="deprecated",
                )
            ],
            output_dir=deprecated_out,
        )
    try:
        assert len(overlay.warnings) == 1
        assert overlay.warnings[0].code == "deprecated_skill"
        assert overlay.warnings[0].skill_id == "lifecycle-skill"
        assert any("deprecated" in rec.message for rec in caplog.records)
    finally:
        remove_readonly_overlay(deprecated_out)


def test_compose_overlay_reuses_pr6_skill_lint_and_enforces_policies(
    tmp_path: Path,
) -> None:
    # 1. PR #6 SL-001 violating fixture is rejected by lint_path reuse.
    sl001_root = SKILL_LINT_FIXTURES / "violating" / "SL-001-missing-trigger"
    sl001_skill = sl001_root / "plugins" / "core" / "release-check"
    with pytest.raises(OverlayLintError) as exc_sl001:
        compose_overlay(
            [SkillSource(source_dir=sl001_skill, bundle_root=sl001_root)],
            output_dir=tmp_path / "sl001-out",
        )
    assert any(f.rule_id == "SL-001" for f in exc_sl001.value.findings)
    assert not (tmp_path / "sl001-out").exists()

    # 2. PR #6 SL-G01 manifest drift fixture is rejected.
    slg01_root = SKILL_LINT_FIXTURES / "violating" / "SL-G01-manifest-drift"
    slg01_skill = slg01_root / "plugins" / "core" / "release-check"
    with pytest.raises(OverlayLintError) as exc_slg01:
        compose_overlay(
            [SkillSource(source_dir=slg01_skill, bundle_root=slg01_root)],
            output_dir=tmp_path / "slg01-out",
        )
    assert any(f.rule_id == "SL-G01" for f in exc_slg01.value.findings)

    # 3. .mcp.json in a temporary skill directory is rejected.
    mcp_skill = tmp_path / "mcp-skill"
    shutil.copytree(
        CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check",
        mcp_skill,
    )
    (mcp_skill / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    with pytest.raises(OverlayPolicyError, match=r"\.mcp\.json"):
        compose_overlay(
            [SkillSource(source_dir=mcp_skill)], output_dir=tmp_path / "mcp-out"
        )
    assert not (tmp_path / "mcp-out").exists()

    # 4. AGENTS.md at 100 lines is rejected.
    valid_skill = _write_valid_skill(tmp_path / "good-skill", name="good-skill")
    too_long_agents = "\n".join(f"line {i}" for i in range(100)) + "\n"
    with pytest.raises(OverlayPolicyError, match="fewer than 100"):
        compose_overlay(
            [SkillSource(source_dir=valid_skill)],
            output_dir=tmp_path / "long-agents-out",
            agents_md=too_long_agents,
        )

    # 5. Combined Always-on ceiling across two separate skill dirs (>5,000 tokens).
    filler = ("\n" + ("tokenword " * 120)) * 24
    ao_a = _write_valid_skill(
        tmp_path / "ao-a" / "guard-one",
        name="guard-one",
        body_extra=filler,
    )
    ao_b = _write_valid_skill(
        tmp_path / "ao-b" / "guard-two",
        name="guard-two",
        body_extra=filler,
    )
    with pytest.raises(OverlayLintError, match="5000"):
        compose_overlay(
            [
                SkillSource(source_dir=ao_a, tier=SkillTier.ALWAYS_ON),
                SkillSource(source_dir=ao_b, tier=SkillTier.ALWAYS_ON),
            ],
            output_dir=tmp_path / "ao-over-out",
        )

    # 6. Non-empty existing output_dir is refused without clobbering.
    existing_out = tmp_path / "existing-out"
    existing_out.mkdir()
    (existing_out / "keep.txt").write_text("do not delete\n", encoding="utf-8")
    with pytest.raises(OverlayOutputExistsError):
        compose_overlay([SkillSource(source_dir=valid_skill)], output_dir=existing_out)
    assert (existing_out / "keep.txt").read_text(encoding="utf-8") == "do not delete\n"

    # Zero staging leftovers in tmp_path.
    leftovers = list(tmp_path.glob(".oap-overlay-stage-*"))
    assert leftovers == []
