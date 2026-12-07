"""Pi coding agent runtime translator and launcher adapter."""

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
    extract_string_list,
    materialize_skill_entry,
    render_json,
    render_markdown_instructions,
    report_unsupported_plugins,
)

PI_SETTINGS_PATH = ".pi/settings.json"
PI_INSTRUCTIONS_PATH = ".pi/APPEND_SYSTEM.md"
PI_SKILLS_DIR = ".pi/skills"
PI_SCHEMA_URL = "https://pi.dev/schemas/settings.schema.json"
_PI_THINKING_LEVELS = frozenset(
    {"off", "minimal", "low", "medium", "high", "xhigh", "max"}
)


class PiRuntimeAdapter:
    """Translates merged oap/config/v1 into project-local Pi files."""

    @property
    def runtime_id(self) -> str:
        return "pi"

    @property
    def display_name(self) -> str:
        return "Pi"

    @property
    def binary_name(self) -> str:
        return "pi"

    def build_command(self, extra_args: Sequence[str] = ()) -> tuple[str, ...]:
        return (self.binary_name, *extra_args)

    def translate(self, merged: MergedConfig) -> TranslationPlan:
        files_by_path: dict[str, GeneratedFile] = {}
        mapped: list[MappedItem] = []
        unsupported: list[UnsupportedItem] = []

        settings_doc: dict[str, Any] = {
            "$schema": PI_SCHEMA_URL,
        }

        unsupported.extend(
            report_unsupported_plugins(
                merged.config.get("plugins", []),
                reason=(
                    "Pi packages use npm or git specs and do not accept local OAP "
                    "plugin contracts; declare standalone skills under config.skills"
                ),
            )
        )

        mapped_any_skill = False
        for entry in merged.config.get("skills", []):
            mapped_item, unsupported_item = materialize_skill_entry(
                entry,
                skills_root_rel=PI_SKILLS_DIR,
                files_by_path=files_by_path,
            )
            if mapped_item is not None:
                mapped.append(mapped_item)
                mapped_any_skill = True
            if unsupported_item is not None:
                unsupported.append(unsupported_item)

        if mapped_any_skill:
            settings_doc["enableSkillCommands"] = True
            settings_doc["skills"] = [f"./{PI_SKILLS_DIR}"]

        raw_settings = merged.config.get("settings", {})
        for key in sorted(raw_settings):
            value = raw_settings[key]
            if key == "model" and isinstance(value, str) and value.strip():
                settings_doc["defaultModel"] = value.strip()
                mapped.append(
                    MappedItem(
                        kind="setting",
                        path="settings.model",
                        target=f"{PI_SETTINGS_PATH}#defaultModel",
                    )
                )
                continue

            if key == "provider" and isinstance(value, str) and value.strip():
                settings_doc["defaultProvider"] = value.strip()
                mapped.append(
                    MappedItem(
                        kind="setting",
                        path="settings.provider",
                        target=f"{PI_SETTINGS_PATH}#defaultProvider",
                    )
                )
                continue

            if (
                key == "reasoningEffort"
                and isinstance(value, str)
                and value.strip().lower() in _PI_THINKING_LEVELS
            ):
                settings_doc["defaultThinkingLevel"] = value.strip().lower()
                mapped.append(
                    MappedItem(
                        kind="setting",
                        path="settings.reasoningEffort",
                        target=f"{PI_SETTINGS_PATH}#defaultThinkingLevel",
                    )
                )
                continue

            if key == "tools":
                tools = extract_string_list(value)
                if tools is not None:
                    settings_doc["defaultTools"] = list(tools)
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.tools",
                            target=f"{PI_SETTINGS_PATH}#defaultTools",
                        )
                    )
                    continue

            if key == "instructions":
                instructions = extract_instructions(value)
                if instructions is not None:
                    files_by_path[PI_INSTRUCTIONS_PATH] = GeneratedFile(
                        relative_path=PI_INSTRUCTIONS_PATH,
                        content=render_markdown_instructions(
                            "Pi Project Instructions", instructions
                        ),
                    )
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.instructions",
                            target=PI_INSTRUCTIONS_PATH,
                        )
                    )
                    continue

            unsupported.append(classify_unhandled_setting(key, self.display_name))

        files_by_path[PI_SETTINGS_PATH] = GeneratedFile(
            relative_path=PI_SETTINGS_PATH,
            content=render_json(settings_doc),
        )

        return TranslationPlan(
            runtime_id=self.runtime_id,
            files=tuple(files_by_path.values()),
            mapped=tuple(mapped),
            unsupported=tuple(unsupported),
        )
