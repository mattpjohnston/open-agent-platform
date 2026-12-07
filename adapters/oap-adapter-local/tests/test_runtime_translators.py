"""Golden-file, accounting, determinism, and safety tests for the five runtime translators."""

from __future__ import annotations

import difflib
import json
import shutil
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from oap_cli.runtime_protocol import (
    RuntimeAdapter,
    RuntimeRegistry,
    TranslationError,
    TranslationPlan,
    load_runtime_registry,
    write_translation_plan,
)
from oap_core.config import (
    CONFIG_SCHEMA_VERSION,
    LayerName,
    LoadedLayer,
    MergedConfig,
    merge_layer_documents,
    validate_config_document,
)
from regenerate_goldens import (
    GOLDENS_DIR,
    load_fixture_merged_config,
    render_golden_json,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_FIXTURES = REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "config"
REGENERATE_CMD = (
    "uv run --frozen --all-packages python "
    "adapters/oap-adapter-local/tests/regenerate_goldens.py"
)
EXPECTED_RUNTIMES = ("claude", "codex", "copilot", "opencode", "pi")


def _assert_all_runtimes_have_goldens(
    registry: RuntimeRegistry,
    goldens_dir: Path,
) -> None:
    missing = [
        adapter.runtime_id
        for adapter in registry.all()
        if not (goldens_dir / f"{adapter.runtime_id}.golden.json").is_file()
    ]
    assert not missing, (
        f"Missing golden file(s) for runtime(s): {missing}. "
        f"Regenerate with: {REGENERATE_CMD}"
    )


def _assert_golden_matches(
    runtime_id: str,
    actual_text: str,
    golden_path: Path,
) -> None:
    assert golden_path.is_file(), (
        f"Missing golden file {golden_path}. Regenerate with: {REGENERATE_CMD}"
    )
    expected_text = golden_path.read_text(encoding="utf-8")
    if actual_text != expected_text:
        diff = "".join(
            difflib.unified_diff(
                expected_text.splitlines(keepends=True),
                actual_text.splitlines(keepends=True),
                fromfile=str(golden_path),
                tofile=f"actual:{runtime_id}",
            )
        )
        raise AssertionError(
            f"Golden mismatch for runtime '{runtime_id}'.\n"
            f"If intentional, regenerate with:\n  {REGENERATE_CMD}\n\n{diff}"
        )


def _collect_expected_item_paths(merged: MergedConfig) -> set[str]:
    paths: set[str] = set()
    for plugin in merged.config.get("plugins", []):
        paths.add(f"plugins.{plugin['id']}")
    for skill in merged.config.get("skills", []):
        paths.add(f"skills.{skill['id']}")
    for key in merged.config.get("settings", {}):
        paths.add(f"settings.{key}")
    return paths


def _single_layer_merged(raw: dict[str, Any]) -> MergedConfig:
    doc = validate_config_document(raw, source="<test>")
    return merge_layer_documents(
        [LoadedLayer(layer=LayerName.REPOSITORY, source="<test>", document=doc)]
    )


@pytest.fixture(scope="module")
def fixture_merged_config() -> MergedConfig:
    merged = load_fixture_merged_config()
    assert [layer.status for layer in merged.layers] == ["loaded"] * 6
    return merged


class TestGoldenCoverageAndComparison:
    def test_all_five_runtimes_are_registered_via_entry_points(self) -> None:
        registry = load_runtime_registry()
        assert registry.list_ids() == EXPECTED_RUNTIMES

    def test_meta_every_registered_runtime_has_a_committed_golden_file(self) -> None:
        registry = load_runtime_registry()
        _assert_all_runtimes_have_goldens(registry, GOLDENS_DIR)
        committed = sorted(
            path.name.removesuffix(".golden.json")
            for path in GOLDENS_DIR.glob("*.golden.json")
        )
        assert tuple(committed) == registry.list_ids()

    def test_meta_check_fails_when_a_runtime_lacks_a_golden_file(
        self, tmp_path: Path
    ) -> None:
        class _UnbackedAdapter:
            runtime_id = "unbacked-runtime"
            display_name = "Unbacked"
            binary_name = "unbacked"

            def build_command(self, extra_args: Any = ()) -> tuple[str, ...]:
                return (self.binary_name, *extra_args)

            def translate(self, merged: MergedConfig) -> TranslationPlan:
                return TranslationPlan(
                    runtime_id=self.runtime_id,
                    files=(),
                    mapped=(),
                    unsupported=(),
                )

        adapter: RuntimeAdapter = _UnbackedAdapter()
        registry = RuntimeRegistry([adapter])
        with pytest.raises(AssertionError, match="unbacked-runtime"):
            _assert_all_runtimes_have_goldens(registry, tmp_path)

    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_translator_matches_committed_golden_file(
        self,
        runtime_id: str,
        fixture_merged_config: MergedConfig,
    ) -> None:
        actual = render_golden_json(runtime_id, fixture_merged_config)
        golden_path = GOLDENS_DIR / f"{runtime_id}.golden.json"
        _assert_golden_matches(runtime_id, actual, golden_path)

    def test_golden_mismatch_fails_with_diff_and_regenerate_hint(
        self,
        tmp_path: Path,
        fixture_merged_config: MergedConfig,
    ) -> None:
        stale_golden = tmp_path / "claude.golden.json"
        actual = render_golden_json("claude", fixture_merged_config)
        stale_golden.write_text(
            actual.replace("claude-sonnet-4-5", "stale-model-name"),
            encoding="utf-8",
        )
        with pytest.raises(AssertionError) as exc_info:
            _assert_golden_matches("claude", actual, stale_golden)
        message = str(exc_info.value)
        assert "Golden mismatch for runtime 'claude'" in message
        assert "stale-model-name" in message
        assert "regenerate_goldens.py" in message


class TestTranslatorInvariants:
    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_translation_is_deterministic_and_idempotent(
        self,
        runtime_id: str,
        fixture_merged_config: MergedConfig,
        tmp_path: Path,
    ) -> None:
        adapter = load_runtime_registry().get(runtime_id)
        plan_first = adapter.translate(fixture_merged_config)
        plan_second = adapter.translate(fixture_merged_config)
        assert plan_first == plan_second
        assert plan_first.to_snapshot_dict() == plan_second.to_snapshot_dict()

        target_dir = tmp_path / runtime_id
        target_dir.mkdir()
        first_written = write_translation_plan(plan_first, target_dir)
        snapshot_after_first = {
            rel: (target_dir / rel).read_bytes() for rel in first_written
        }
        mtimes_after_first = {
            rel: (target_dir / rel).stat().st_mtime_ns for rel in first_written
        }

        second_written = write_translation_plan(plan_second, target_dir)
        assert second_written == first_written
        snapshot_after_second = {
            rel: (target_dir / rel).read_bytes() for rel in second_written
        }
        mtimes_after_second = {
            rel: (target_dir / rel).stat().st_mtime_ns for rel in second_written
        }
        assert snapshot_after_second == snapshot_after_first
        assert mtimes_after_second == mtimes_after_first

    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_no_plugin_skill_or_setting_is_silently_dropped(
        self,
        runtime_id: str,
        fixture_merged_config: MergedConfig,
    ) -> None:
        adapter = load_runtime_registry().get(runtime_id)
        plan = adapter.translate(fixture_merged_config)

        expected = _collect_expected_item_paths(fixture_merged_config)
        mapped_paths = {item.path for item in plan.mapped}
        unsupported_paths = {item.path for item in plan.unsupported}

        assert not (mapped_paths & unsupported_paths), (
            f"Items cannot be both mapped and unsupported: "
            f"{mapped_paths & unsupported_paths}"
        )
        assert (mapped_paths | unsupported_paths) == expected, (
            f"Translator for '{runtime_id}' silently dropped or fabricated items. "
            f"Missing: {expected - (mapped_paths | unsupported_paths)}, "
            f"Extra: {(mapped_paths | unsupported_paths) - expected}"
        )

        # Verify every mapped target file actually exists in plan.files and references the item.
        files_map = {entry.relative_path: entry.content for entry in plan.files}
        for item in plan.mapped:
            target_file = item.target.split("#", 1)[0]
            assert target_file in files_map, (
                f"Mapped item {item.path} references missing file {target_file}"
            )
            if item.kind in ("plugin", "skill"):
                item_id = item.path.split(".", 1)[1]
                assert item_id in files_map[target_file]

    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_generated_native_files_parse_cleanly_and_never_emit_mcp_json(
        self,
        runtime_id: str,
        fixture_merged_config: MergedConfig,
    ) -> None:
        adapter = load_runtime_registry().get(runtime_id)
        plan = adapter.translate(fixture_merged_config)
        assert plan.files

        for entry in plan.files:
            assert not entry.relative_path.endswith(".mcp.json")
            assert entry.relative_path != "AGENTS.md"
            assert entry.content.endswith("\n")

            if entry.relative_path.endswith(".json"):
                parsed = json.loads(entry.content)
                assert isinstance(parsed, dict)
            elif entry.relative_path.endswith(".toml"):
                parsed_toml = tomllib.loads(entry.content)
                assert parsed_toml["model"] == "claude-sonnet-4-5"
                assert parsed_toml["model_provider"] == "anthropic"
                assert parsed_toml["model_reasoning_effort"] == "high"
                assert parsed_toml["sandbox_mode"] == "workspace-write"
                assert parsed_toml["approval_policy"] == "on-request"
                assert parsed_toml["project_doc_fallback_filenames"] == [
                    ".codex/oap-instructions.md"
                ]
                assert len(parsed_toml["skills"]["config"]) == 3
            elif entry.relative_path.endswith("SKILL.md"):
                assert entry.content.startswith("---\n")
                frontmatter_text = entry.content.split("---\n", 2)[1]
                frontmatter = yaml.safe_load(frontmatter_text)
                assert isinstance(frontmatter, dict)
                assert frontmatter["name"]
                assert frontmatter["description"]

    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_mcp_and_credential_like_settings_are_never_emitted(
        self,
        runtime_id: str,
    ) -> None:
        merged = _single_layer_merged(
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [],
                "skills": [],
                "settings": {
                    "mcpServers": {"github": {"command": "npx"}},
                    "apiKey": "fake-never-emit-value",
                    "model": "claude-sonnet-4-5",
                },
            }
        )
        adapter = load_runtime_registry().get(runtime_id)
        plan = adapter.translate(merged)

        for entry in plan.files:
            assert not entry.relative_path.endswith(".mcp.json")
            assert "fake-never-emit-value" not in entry.content
            assert "mcpServers" not in entry.content

        unsupported_by_path = {item.path: item.reason for item in plan.unsupported}
        assert "settings.mcpServers" in unsupported_by_path
        assert "P1-21a" in unsupported_by_path["settings.mcpServers"]
        assert "settings.apiKey" in unsupported_by_path
        assert "refused" in unsupported_by_path["settings.apiKey"]

    def test_installed_skill_copies_files_and_rejects_unsafe_install_dirs(
        self,
        tmp_path: Path,
    ) -> None:
        fixture_skill = (
            CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check"
        )
        merged = _single_layer_merged(
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [],
                "skills": [
                    {
                        "id": "release-check",
                        "installPath": fixture_skill.as_posix(),
                        "tier": "standalone",
                    },
                    {
                        "id": "missing-skill",
                        "installPath": (tmp_path / "does-not-exist").as_posix(),
                    },
                ],
                "settings": {},
            }
        )
        adapter = load_runtime_registry().get("claude")
        plan = adapter.translate(merged)
        files_map = {entry.relative_path: entry.content for entry in plan.files}

        assert ".claude/skills/release-check/SKILL.md" in files_map
        assert ".claude/skills/release-check/references/checklist.md" in files_map
        assert "Verify release readiness" in files_map[
            ".claude/skills/release-check/SKILL.md"
        ]
        assert any(
            item.path == "skills.missing-skill" for item in plan.unsupported
        )

        # Escaping symlink inside installPath is rejected.
        outside = tmp_path / "outside.txt"
        outside.write_text("nope\n", encoding="utf-8")
        symlink_skill = tmp_path / "symlink-skill"
        shutil.copytree(fixture_skill, symlink_skill)
        (symlink_skill / "escape.txt").symlink_to(outside)

        bad_merged = _single_layer_merged(
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [],
                "skills": [
                    {
                        "id": "symlink-skill",
                        "installPath": symlink_skill.as_posix(),
                    }
                ],
                "settings": {},
            }
        )
        with pytest.raises(TranslationError, match="escapes directory"):
            adapter.translate(bad_merged)

        # Disallowed .mcp.json inside installPath is rejected.
        mcp_skill = tmp_path / "mcp-skill"
        shutil.copytree(fixture_skill, mcp_skill)
        (mcp_skill / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
        mcp_merged = _single_layer_merged(
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [],
                "skills": [
                    {
                        "id": "mcp-skill",
                        "installPath": mcp_skill.as_posix(),
                    }
                ],
                "settings": {},
            }
        )
        with pytest.raises(TranslationError, match=r"\.mcp\.json"):
            adapter.translate(mcp_merged)
