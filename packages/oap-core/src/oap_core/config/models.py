"""Typed models and errors for the OAP six-layer additive YAML configuration."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CONFIG_SCHEMA_VERSION: Literal["oap/config/v1"] = "oap/config/v1"
SLUG_PATTERN = r"\A[a-z0-9][a-z0-9._-]{0,63}\Z"
SHA256_PATTERN = r"\A[0-9a-f]{64}\Z"
_SLUG_RE = re.compile(SLUG_PATTERN)


class LayerName(str, Enum):
    """The six OAP configuration layers ordered from broadest (1) to most specific (6).

    Higher rank means higher scalar precedence:
    local_override > user > working_dir > repository > group > company.
    """

    COMPANY = "company"
    GROUP = "group"
    REPOSITORY = "repository"
    WORKING_DIR = "working_dir"
    USER = "user"
    LOCAL_OVERRIDE = "local_override"

    @property
    def rank(self) -> int:
        return LAYER_RANKS[self]


LAYER_ORDER: tuple[LayerName, ...] = (
    LayerName.COMPANY,
    LayerName.GROUP,
    LayerName.REPOSITORY,
    LayerName.WORKING_DIR,
    LayerName.USER,
    LayerName.LOCAL_OVERRIDE,
)

LAYER_RANKS: dict[LayerName, int] = {
    layer: index for index, layer in enumerate(LAYER_ORDER, start=1)
}


class ConfigError(Exception):
    """Base error for OAP configuration loading, validation, and merging."""

    def __init__(self, message: str, *, path: Path | str | None = None) -> None:
        super().__init__(message)
        self.path = Path(path) if path is not None else None


class ConfigParseError(ConfigError):
    """Raised when a layer file cannot be read or contains invalid YAML syntax."""


class ConfigValidationError(ConfigError):
    """Raised when a layer file fails oap/config/v1 schema or value rules."""


class ConfigMergeError(ConfigError):
    """Raised when merging two layers would violate additive merge invariants."""


class _StrictConfigModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        regex_engine="python-re",
    )


def _validate_settings_value(value: Any, path: str) -> Any:
    """Validate that a settings subtree contains only YAML primitives, lists, and dicts with no nulls."""
    if value is None:
        raise ValueError(
            f"{path}: null values are not allowed in oap/config/v1 "
            "(layers are additive and cannot clear another layer's entry)"
        )
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"{path}: non-finite float values are not allowed")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return [
            _validate_settings_value(item, f"{path}[{idx}]")
            for idx, item in enumerate(value)
        ]
    if isinstance(value, dict):
        validated: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise ValueError(
                    f"{path}: mapping keys must be non-empty strings, got {key!r}"
                )
            validated[key] = _validate_settings_value(item, f"{path}.{key}")
        return validated
    raise ValueError(f"{path}: unsupported YAML value type {type(value).__name__!r}")


class ConfigPluginEntry(_StrictConfigModel):
    """Plugin declaration or install record inside an oap/config/v1 layer."""

    id: str = Field(pattern=SLUG_PATTERN)
    source: str | None = Field(default=None, min_length=1)
    installPath: str | None = Field(default=None, min_length=1)
    contractKind: Literal["coding-agent", "domain-pack"] | None = None
    contractPath: str | None = Field(default=None, min_length=1)
    skills: tuple[str, ...] | None = None
    sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)

    @field_validator("skills", mode="before")
    @classmethod
    def _coerce_skills_list(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)):
            raise TypeError("skills must be a list of non-empty skill ids")
        for idx, item in enumerate(value):
            if not isinstance(item, str) or not _SLUG_RE.match(item):
                raise ValueError(
                    f"skills[{idx}] must be a valid skill slug matching {SLUG_PATTERN}, got {item!r}"
                )
        if len(value) != len(set(value)):
            raise ValueError(f"duplicate skill ids in plugin skills list: {value}")
        return tuple(value)

    def to_yaml_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"id": self.id}
        if self.source is not None:
            payload["source"] = self.source
        if self.installPath is not None:
            payload["installPath"] = self.installPath
        if self.contractKind is not None:
            payload["contractKind"] = self.contractKind
        if self.contractPath is not None:
            payload["contractPath"] = self.contractPath
        if self.skills is not None:
            payload["skills"] = list(self.skills)
        if self.sha256 is not None:
            payload["sha256"] = self.sha256
        return payload


class ConfigSkillEntry(_StrictConfigModel):
    """Skill declaration or install record inside an oap/config/v1 layer."""

    id: str = Field(pattern=SLUG_PATTERN)
    source: str | None = Field(default=None, min_length=1)
    installPath: str | None = Field(default=None, min_length=1)
    tier: Literal["always-on", "core", "domain", "standalone"] | None = None
    sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)

    def to_yaml_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"id": self.id}
        if self.source is not None:
            payload["source"] = self.source
        if self.installPath is not None:
            payload["installPath"] = self.installPath
        if self.tier is not None:
            payload["tier"] = self.tier
        if self.sha256 is not None:
            payload["sha256"] = self.sha256
        return payload


class ConfigLayerDocument(_StrictConfigModel):
    """Validated oap/config/v1 YAML configuration layer document."""

    schemaVersion: Literal["oap/config/v1"]
    plugins: tuple[ConfigPluginEntry, ...] = ()
    skills: tuple[ConfigSkillEntry, ...] = ()
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("plugins", mode="before")
    @classmethod
    def _validate_plugins_sequence(cls, value: Any) -> Any:
        if not isinstance(value, (list, tuple)):
            raise TypeError("plugins must be a YAML list")
        return tuple(value)

    @field_validator("skills", mode="before")
    @classmethod
    def _validate_skills_sequence(cls, value: Any) -> Any:
        if not isinstance(value, (list, tuple)):
            raise TypeError("skills must be a YAML list")
        return tuple(value)

    @field_validator("settings", mode="before")
    @classmethod
    def _validate_settings_mapping(cls, value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise TypeError("settings must be a YAML mapping")
        validated = _validate_settings_value(value, "settings")
        assert isinstance(validated, dict)
        return validated

    @model_validator(mode="after")
    def _check_unique_ids_in_layer(self) -> ConfigLayerDocument:
        plugin_ids = [item.id for item in self.plugins]
        if len(plugin_ids) != len(set(plugin_ids)):
            raise ValueError(f"duplicate plugin ids within layer: {plugin_ids}")
        skill_ids = [item.id for item in self.skills]
        if len(skill_ids) != len(set(skill_ids)):
            raise ValueError(f"duplicate skill ids within layer: {skill_ids}")
        return self

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schemaVersion,
            "plugins": [item.to_yaml_dict() for item in self.plugins],
            "skills": [item.to_yaml_dict() for item in self.skills],
            "settings": _deep_copy_plain(self.settings),
        }


def _deep_copy_plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _deep_copy_plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_deep_copy_plain(item) for item in value]
    return value


@dataclass(frozen=True)
class LayerLocation:
    """Resolved location of one of the six configuration layers."""

    layer: LayerName
    path: Path | None
    deduplicated_with: LayerName | None = None
    uses_builtin_when_absent: bool = False


@dataclass(frozen=True)
class LayerStatus:
    """Observed load status for a single layer in a merge result."""

    layer: LayerName
    rank: int
    source: str | None
    status: Literal["loaded", "builtin", "absent", "deduplicated"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer.value,
            "rank": self.rank,
            "source": self.source,
            "status": self.status,
        }


@dataclass(frozen=True)
class LoadedLayer:
    """A validated layer document ready to be merged."""

    layer: LayerName
    source: str
    document: ConfigLayerDocument
    is_builtin: bool = False


@dataclass(frozen=True)
class ScalarConflict:
    """Records a conflicting scalar resolved by layer precedence."""

    path: str
    winning_layer: LayerName
    winning_value: Any
    winning_source: str
    overridden_layer: LayerName
    overridden_value: Any
    overridden_source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "winningLayer": self.winning_layer.value,
            "winningValue": self.winning_value,
            "winningSource": self.winning_source,
            "overriddenLayer": self.overridden_layer.value,
            "overriddenValue": self.overridden_value,
            "overriddenSource": self.overridden_source,
        }


@dataclass(frozen=True)
class MergedConfig:
    """Output of the six-layer additive YAML configuration merger."""

    schema_version: str
    config: dict[str, Any]
    layers: tuple[LayerStatus, ...]
    provenance: dict[str, tuple[LayerName, ...]]
    conflicts: tuple[ScalarConflict, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "precedenceOrder": [layer.value for layer in LAYER_ORDER],
            "precedenceDirection": "higher_rank_wins_scalars",
            "layers": [item.to_dict() for item in self.layers],
            "config": _deep_copy_plain(self.config),
            "provenance": {
                key: [layer.value for layer in layers]
                for key, layers in sorted(self.provenance.items())
            },
            "conflicts": [conflict.to_dict() for conflict in self.conflicts],
        }
