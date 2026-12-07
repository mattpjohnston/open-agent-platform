"""Offline integration tests for LocalSkillRegistryAdapter reusing PR #6, PR #7, and PR #9."""

from __future__ import annotations

import errno
import json
import socket
from pathlib import Path
from typing import Any

import pytest
from oap_adapter_local.eval_store import LocalDuckDBEvalStore
from oap_adapter_local.skill_registry import LocalSkillRegistryAdapter
from oap_core.config import (
    add_plugin,
    add_skill,
    init_repository_config,
    load_merged_config,
)
from oap_core.skill_lint import build_manifest
from oap_eval import (
    EvalRunBatch,
    RetiredSkillError,
    SkillRegistryAdapter,
    SymlinkEscapeError,
    UnknownSkillError,
    remove_readonly_overlay,
    with_canonical_config_id,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_FIXTURES = REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "config"
CONTRACT_FIXTURES = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block all Python socket calls in tests to guarantee offline execution."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _write_tiered_skill(
    root: Path,
    rel_dir: str,
    *,
    name: str,
    status: str | None = None,
) -> Path:
    skill_dir = root / rel_dir
    skill_dir.mkdir(parents=True, exist_ok=True)
    refs = skill_dir / "references"
    refs.mkdir(exist_ok=True)
    (refs / "checklist.md").write_text(
        "# Checklist\n\n- Confirm pass.\n", encoding="utf-8"
    )

    metadata_lines = f"metadata:\n  status: {status}\n" if status is not None else ""
    (skill_dir / "SKILL.md").write_text(
        (
            "---\n"
            f"name: {name}\n"
            f"description: Use when running {name} verification offline.\n"
            f"{metadata_lines}"
            "---\n\n"
            f"# {name}\n\n"
            "Check `references/checklist.md`.\n\n"
            "## Steps\n\n"
            "1. Run the check command and verify exit code 0.\n\n"
            "```bash\n"
            "uv run --frozen pytest\n"
            "```\n\n"
            "2. Confirm zero regressions.\n\n"
            "## Error recovery\n\n"
            "| Failure | Fix |\n"
            "| --- | --- |\n"
            "| Check failed | Inspect the failing assertion and fix the root cause. |\n\n"
            "## Stop condition\n\n"
            "Stop and report if verification fails twice.\n"
        ),
        encoding="utf-8",
    )
    return skill_dir


def test_local_skill_registry_reuses_pr7_install_and_merged_config(
    tmp_path: Path,
) -> None:
    isolated_home = tmp_path / "fake-home"
    isolated_home.mkdir()
    repo_dir = tmp_path / "sample-repo"
    (repo_dir / ".git").mkdir(parents=True)

    init_repository_config(repo_dir)

    skill_fixture = (
        CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check"
    )
    plugin_fixture = CONFIG_FIXTURES / "plugins" / "valid-domain-plugin"

    skill_install = add_skill(
        skill_fixture,
        scope="user",
        cwd=repo_dir,
        home=isolated_home,
    )
    plugin_install = add_plugin(
        plugin_fixture,
        scope="repository",
        cwd=repo_dir,
        home=isolated_home,
    )
    assert skill_install.status == "installed"
    assert plugin_install.status == "installed"

    merged = load_merged_config(cwd=repo_dir, home=isolated_home, env={})
    registry = LocalSkillRegistryAdapter.from_merged_config(
        merged,
        git_sha_by_skill={
            "release-check": "1" * 40,
            "triage-check": "2" * 40,
        },
    )
    assert isinstance(registry, SkillRegistryAdapter)
    assert registry.skill_ids == ("release-check", "triage-check")

    overlay_dir = tmp_path / "composed-overlay"
    overlay = registry.compose_overlay(
        ["release-check", "triage-check"],
        output_dir=overlay_dir,
        activation_mode="passive",
    )
    try:
        assert (
            overlay.host_dir / ".agents" / "skills" / "release-check" / "SKILL.md"
        ).is_file()
        assert (
            overlay.host_dir / ".claude" / "skills" / "triage-check" / "SKILL.md"
        ).is_file()
        assert (
            overlay.host_dir / ".github" / "skills" / "triage-check" / "SKILL.md"
        ).is_file()
        assert (overlay.host_dir / "AGENTS.md").is_file()

        with pytest.raises(PermissionError) as write_exc:
            (overlay.host_dir / "AGENTS.md").write_text("tamper\n", encoding="utf-8")
        assert write_exc.value.errno == errno.EACCES

        # Verify overlay hash roundtrips cleanly through PR #9 LocalDuckDBEvalStore.
        base_cfg = json.loads(
            (
                CONTRACT_FIXTURES
                / "eval-configs-row-v1"
                / "valid"
                / "passive-arm-local-docker.json"
            ).read_text(encoding="utf-8")
        )
        eval_cfg = with_canonical_config_id(
            dict(
                base_cfg,
                skills_overlay_hash=overlay.skills_overlay_hash,
                skills_json=overlay.to_skill_refs(),
            )
        )
        with LocalDuckDBEvalStore(":memory:") as store:
            sync = store.sync_run(EvalRunBatch(eval_configs=(eval_cfg,)))
            assert sync.tables["eval_configs"].inserted == 1
            rows = store.read_rows("eval_configs")
            assert rows[0]["skills_overlay_hash"] == overlay.skills_overlay_hash
    finally:
        remove_readonly_overlay(overlay_dir)


def test_local_skill_registry_plugins_tree_lifecycle_and_symlink_guard(
    tmp_path: Path,
) -> None:
    tree = tmp_path / "skills-catalog"
    _write_tiered_skill(
        tree, "plugins/core/active-one", name="active-one", status="active"
    )
    _write_tiered_skill(
        tree,
        "plugins/core/legacy-two",
        name="legacy-two",
        status="deprecated",
    )
    _write_tiered_skill(
        tree,
        "plugins/core/retired-three",
        name="retired-three",
        status="retired",
    )
    manifest = build_manifest(tree)
    (tree / "skills-manifest.sha256.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    registry = LocalSkillRegistryAdapter.from_plugins_tree(tree)
    assert registry.skill_ids == ("active-one", "legacy-two", "retired-three")

    with pytest.raises(UnknownSkillError, match="no-such-skill"):
        registry.compose_overlay(["no-such-skill"], output_dir=tmp_path / "unknown-out")

    with pytest.raises(RetiredSkillError, match="retired-three"):
        registry.compose_overlay(["retired-three"], output_dir=tmp_path / "retired-out")
    assert not (tmp_path / "retired-out").exists()

    dep_out = tmp_path / "deprecated-out"
    overlay = registry.compose_overlay(["active-one", "legacy-two"], output_dir=dep_out)
    try:
        assert len(overlay.warnings) == 1
        assert overlay.warnings[0].skill_id == "legacy-two"
        assert overlay.warnings[0].code == "deprecated_skill"
    finally:
        remove_readonly_overlay(dep_out)

    # Adding an escaping symlink into the catalog tree is blocked at discovery boundary.
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    (tree / "plugins" / "core" / "active-one" / "escape.txt").symlink_to(
        outside.resolve()
    )
    with pytest.raises(SymlinkEscapeError, match="escape.txt"):
        LocalSkillRegistryAdapter.from_plugins_tree(tree)
