"""Claude Code runtime translator and launcher adapter."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from oap_cli.runtime_protocol import (
    GeneratedFile,
    MappedItem,
    TranslationPlan,
    UnsupportedItem,
)
from oap_core.config import MergedConfig

from ._common import (
    classify_unhandled_setting,
    extract_instructions,
    extract_permissions,
    materialize_plugin_bundled_skills,
    materialize_skill_entry,
    render_json,
    render_markdown_instructions,
)

CLAUDE_SETTINGS_PATH = ".claude/settings.json"
CLAUDE_INSTRUCTIONS_PATH = ".claude/CLAUDE.md"
CLAUDE_SKILLS_DIR = ".claude/skills"


class ClaudeRuntimeAdapter:
    """Translates merged oap/config/v1 into project-local Claude Code files."""

    @property
    def runtime_id(self) -> str:
        return "claude"

    @property
    def display_name(self) -> str:
        return "Claude Code"

    @property
    def binary_name(self) -> str:
        return "claude"

    def build_command(self, extra_args: Sequence[str] = ()) -> tuple[str, ...]:
        return (self.binary_name, *extra_args)

    def translate(self, merged: MergedConfig) -> TranslationPlan:
        files_by_path: dict[str, GeneratedFile] = {}
        mapped: list[MappedItem] = []
        unsupported: list[UnsupportedItem] = []

        settings_doc: dict[str, Any] = {}

        plugins = merged.config.get("plugins", [])
        if plugins:
            enabled_plugins: dict[str, bool] = {}
            for entry in plugins:
                plugin_id = str(entry["id"])
                enabled_plugins[plugin_id] = True
                mapped.append(
                    MappedItem(
                        kind="plugin",
                        path=f"plugins.{plugin_id}",
                        target=f"{CLAUDE_SETTINGS_PATH}#enabledPlugins.{plugin_id}",
                    )
                )
            settings_doc["enabledPlugins"] = enabled_plugins

        for entry in merged.config.get("skills", []):
            mapped_item, unsupported_item = materialize_skill_entry(
                entry,
                skills_root_rel=CLAUDE_SKILLS_DIR,
                files_by_path=files_by_path,
            )
            if mapped_item is not None:
                mapped.append(mapped_item)
            if unsupported_item is not None:
                unsupported.append(unsupported_item)

        # Materialize plugin-bundled skills after standalone skills so standalone installs take precedence.
        for entry in plugins:
            materialize_plugin_bundled_skills(
                entry,
                skills_root_rel=CLAUDE_SKILLS_DIR,
                files_by_path=files_by_path,
            )

        raw_settings = merged.config.get("settings", {})
        for key in sorted(raw_settings):
            value = raw_settings[key]
            if key == "model" and isinstance(value, str) and value.strip():
                settings_doc["model"] = value.strip()
                mapped.append(
                    MappedItem(
                        kind="setting",
                        path="settings.model",
                        target=f"{CLAUDE_SETTINGS_PATH}#model",
                    )
                )
                continue

            if key == "permissions":
                parsed_perms = extract_permissions(value)
                if parsed_perms is not None:
                    settings_doc["permissions"] = parsed_perms
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.permissions",
                            target=f"{CLAUDE_SETTINGS_PATH}#permissions",
                        )
                    )
                    continue

            if key == "instructions":
                instructions = extract_instructions(value)
                if instructions is not None:
                    files_by_path[CLAUDE_INSTRUCTIONS_PATH] = GeneratedFile(
                        relative_path=CLAUDE_INSTRUCTIONS_PATH,
                        content=render_markdown_instructions(
                            "Claude Code Project Instructions", instructions
                        ),
                    )
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.instructions",
                            target=CLAUDE_INSTRUCTIONS_PATH,
                        )
                    )
                    continue

            unsupported.append(classify_unhandled_setting(key, self.display_name))

        files_by_path[CLAUDE_SETTINGS_PATH] = GeneratedFile(
            relative_path=CLAUDE_SETTINGS_PATH,
            content=render_json(settings_doc),
        )

        return TranslationPlan(
            runtime_id=self.runtime_id,
            files=tuple(files_by_path.values()),
            mapped=tuple(mapped),
            unsupported=tuple(unsupported),
        )
