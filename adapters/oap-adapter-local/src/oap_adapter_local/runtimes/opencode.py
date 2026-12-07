"""OpenCode runtime translator and launcher adapter."""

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
    materialize_skill_entry,
    render_json,
    render_markdown_instructions,
    report_unsupported_plugins,
)

OPENCODE_CONFIG_PATH = "opencode.json"
OPENCODE_INSTRUCTIONS_PATH = ".opencode/instructions.md"
OPENCODE_SKILLS_DIR = ".opencode/skills"
OPENCODE_SCHEMA_URL = "https://opencode.ai/config.json"


class OpenCodeRuntimeAdapter:
    """Translates merged oap/config/v1 into project-local OpenCode files."""

    @property
    def runtime_id(self) -> str:
        return "opencode"

    @property
    def display_name(self) -> str:
        return "OpenCode"

    @property
    def binary_name(self) -> str:
        return "opencode"

    def build_command(self, extra_args: Sequence[str] = ()) -> tuple[str, ...]:
        return (self.binary_name, *extra_args)

    def translate(self, merged: MergedConfig) -> TranslationPlan:
        files_by_path: dict[str, GeneratedFile] = {}
        mapped: list[MappedItem] = []
        unsupported: list[UnsupportedItem] = []

        config_doc: dict[str, Any] = {
            "$schema": OPENCODE_SCHEMA_URL,
        }

        unsupported.extend(
            report_unsupported_plugins(
                merged.config.get("plugins", []),
                reason=(
                    "OpenCode's opencode.json plugin array installs npm packages via Bun "
                    "and does not accept local OAP plugin contracts"
                ),
            )
        )

        mapped_any_skill = False
        for entry in merged.config.get("skills", []):
            mapped_item, unsupported_item = materialize_skill_entry(
                entry,
                skills_root_rel=OPENCODE_SKILLS_DIR,
                files_by_path=files_by_path,
            )
            if mapped_item is not None:
                mapped.append(mapped_item)
                mapped_any_skill = True
            if unsupported_item is not None:
                unsupported.append(unsupported_item)

        if mapped_any_skill:
            config_doc["skills"] = [OPENCODE_SKILLS_DIR]

        raw_settings = merged.config.get("settings", {})
        for key in sorted(raw_settings):
            value = raw_settings[key]
            if key == "model" and isinstance(value, str) and value.strip():
                config_doc["model"] = value.strip()
                mapped.append(
                    MappedItem(
                        kind="setting",
                        path="settings.model",
                        target=f"{OPENCODE_CONFIG_PATH}#model",
                    )
                )
                continue

            if key == "permissions":
                parsed_perms = extract_permissions(value)
                if parsed_perms is not None:
                    # OpenCode permission rules map pattern -> "allow" | "ask" | "deny".
                    # Apply in order allow -> ask -> deny so stricter rules win on overlap.
                    permission_map: dict[str, str] = {}
                    for effect in ("allow", "ask", "deny"):
                        for rule in parsed_perms.get(effect, ()):
                            permission_map[rule] = effect
                    config_doc["permission"] = permission_map
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.permissions",
                            target=f"{OPENCODE_CONFIG_PATH}#permission",
                        )
                    )
                    continue

            if key == "instructions":
                instructions = extract_instructions(value)
                if instructions is not None:
                    files_by_path[OPENCODE_INSTRUCTIONS_PATH] = GeneratedFile(
                        relative_path=OPENCODE_INSTRUCTIONS_PATH,
                        content=render_markdown_instructions(
                            "OpenCode Project Instructions", instructions
                        ),
                    )
                    config_doc["instructions"] = [OPENCODE_INSTRUCTIONS_PATH]
                    mapped.append(
                        MappedItem(
                            kind="setting",
                            path="settings.instructions",
                            target=OPENCODE_INSTRUCTIONS_PATH,
                        )
                    )
                    continue

            unsupported.append(classify_unhandled_setting(key, self.display_name))

        files_by_path[OPENCODE_CONFIG_PATH] = GeneratedFile(
            relative_path=OPENCODE_CONFIG_PATH,
            content=render_json(config_doc),
        )

        return TranslationPlan(
            runtime_id=self.runtime_id,
            files=tuple(files_by_path.values()),
            mapped=tuple(mapped),
            unsupported=tuple(unsupported),
        )
