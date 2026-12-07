"""Six-layer additive YAML configuration loader and pure merger."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from .models import (
    CONFIG_SCHEMA_VERSION,
    LAYER_ORDER,
    ConfigLayerDocument,
    ConfigMergeError,
    ConfigParseError,
    ConfigValidationError,
    LayerLocation,
    LayerName,
    LayerStatus,
    LoadedLayer,
    MergedConfig,
    ScalarConflict,
)

ENV_COMPANY_CONFIG = "OAP_COMPANY_CONFIG"
ENV_GROUP_CONFIG = "OAP_GROUP_CONFIG"
REPO_CONFIG_REL = Path(".oap") / "config.yaml"
LOCAL_OVERRIDE_FILENAME = ".oap.local.yaml"
USER_CONFIG_FILENAME = ".oap.yaml"
DEFAULT_GROUP_CONFIG_REL = Path(".config") / "oap" / "group.yaml"

BUILTIN_COMPANY_DOCUMENT = ConfigLayerDocument(
    schemaVersion=CONFIG_SCHEMA_VERSION,
    plugins=(),
    skills=(),
    settings={},
)


def canonical_empty_config() -> ConfigLayerDocument:
    """Return the canonical empty oap/config/v1 document."""
    return ConfigLayerDocument(
        schemaVersion=CONFIG_SCHEMA_VERSION,
        plugins=(),
        skills=(),
        settings={},
    )


def render_config_yaml(document: ConfigLayerDocument | Mapping[str, Any]) -> str:
    """Render an oap/config/v1 document deterministically as YAML."""
    payload = (
        document.to_yaml_dict()
        if isinstance(document, ConfigLayerDocument)
        else dict(document)
    )
    rendered = yaml.safe_dump(
        payload,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=False,
    )
    return rendered if rendered.endswith("\n") else f"{rendered}\n"


def _reject_nulls_in_raw_mapping(raw: Mapping[str, Any], source_label: str) -> None:
    """Reject explicit null entries on top-level or entry fields with clear paths."""
    for key, val in raw.items():
        if val is None:
            raise ConfigValidationError(
                f"{source_label}: field '{key}' must not be null "
                "(layers are additive and cannot clear another layer's entry)",
                path=source_label,
            )
        if key in ("plugins", "skills") and isinstance(val, list):
            for idx, entry in enumerate(val):
                if isinstance(entry, Mapping):
                    for field_name, field_val in entry.items():
                        if field_val is None:
                            raise ConfigValidationError(
                                f"{source_label}: field '{key}[{idx}].{field_name}' "
                                "must not be null",
                                path=source_label,
                            )


def validate_config_document(
    raw: Any,
    *,
    source: Path | str = "<memory>",
) -> ConfigLayerDocument:
    """Validate an already-parsed YAML value against oap/config/v1."""
    source_label = str(source)
    if not isinstance(raw, dict):
        kind = "empty document" if raw is None else type(raw).__name__
        raise ConfigValidationError(
            f"{source_label}: top-level YAML value must be a mapping, got {kind}",
            path=source,
        )

    for key in raw:
        if not isinstance(key, str):
            raise ConfigValidationError(
                f"{source_label}: top-level keys must be strings, got {key!r}",
                path=source,
            )

    if "schemaVersion" not in raw:
        raise ConfigValidationError(
            f"{source_label}: missing required field 'schemaVersion' "
            f"(expected {CONFIG_SCHEMA_VERSION!r})",
            path=source,
        )

    schema_version = raw["schemaVersion"]
    if schema_version != CONFIG_SCHEMA_VERSION:
        raise ConfigValidationError(
            f"{source_label}: unknown schemaVersion {schema_version!r} "
            f"(expected {CONFIG_SCHEMA_VERSION!r})",
            path=source,
        )

    _reject_nulls_in_raw_mapping(raw, source_label)

    try:
        return ConfigLayerDocument.model_validate(raw)
    except PydanticValidationError as exc:
        parts = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"]) or "<root>"
            parts.append(f"{loc}: {err['msg']}")
        detail = "; ".join(parts)
        raise ConfigValidationError(
            f"{source_label}: invalid oap/config/v1 document: {detail}",
            path=source,
        ) from exc


def load_layer_file(path: Path) -> ConfigLayerDocument:
    """Read, safely parse, and validate one YAML configuration layer file."""
    if not path.exists():
        raise ConfigParseError(f"{path}: file not found", path=path)
    if not path.is_file():
        raise ConfigParseError(f"{path}: path is not a regular file", path=path)

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigParseError(
            f"{path}: could not read file: {exc}", path=path
        ) from exc

    if not raw_text.strip():
        raise ConfigValidationError(
            f"{path}: empty YAML file (expected an oap/config/v1 mapping)",
            path=path,
        )

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigParseError(
            f"{path}: invalid YAML syntax: {exc}",
            path=path,
        ) from exc

    return validate_config_document(parsed, source=path)


def validate_config_file(path: str | Path) -> ConfigLayerDocument:
    """Public validator for a single oap/config/v1 YAML file."""
    return load_layer_file(Path(path))


def find_git_root(start_dir: Path) -> Path | None:
    """Walk upward from start_dir to locate the nearest git repository root.

    Matches both standard repositories (.git directory) and git worktrees/submodules
    (.git file).
    """
    current = start_dir.resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def resolve_home_dir(
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the user home directory from explicit argument or HOME environment variable."""
    if home is not None:
        return home.resolve()
    environ = env if env is not None else os.environ
    home_env = environ.get("HOME", "").strip()
    if home_env:
        return Path(home_env).resolve()
    return Path.home().resolve()


def _path_from_option_or_env(
    explicit: Path | str | None,
    env_key: str,
    environ: Mapping[str, str],
) -> Path | None:
    if explicit is not None:
        return Path(explicit).expanduser()
    raw_env = environ.get(env_key, "").strip()
    if raw_env:
        return Path(raw_env).expanduser()
    return None


def resolve_layer_paths(
    *,
    cwd: Path | None = None,
    home: Path | None = None,
    company_config: Path | str | None = None,
    group_config: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[LayerLocation, ...]:
    """Resolve file paths for all six configuration layers in rank order (1 to 6)."""
    environ = env if env is not None else os.environ
    resolved_cwd = (cwd if cwd is not None else Path.cwd()).resolve()
    resolved_home = resolve_home_dir(home=home, env=environ)

    company_path = _path_from_option_or_env(company_config, ENV_COMPANY_CONFIG, environ)
    if company_path is not None and not company_path.is_absolute():
        company_path = (resolved_cwd / company_path).resolve()

    group_path = _path_from_option_or_env(group_config, ENV_GROUP_CONFIG, environ)
    if group_path is not None and not group_path.is_absolute():
        group_path = (resolved_cwd / group_path).resolve()
    elif group_path is None:
        group_path = resolved_home / DEFAULT_GROUP_CONFIG_REL

    git_root = find_git_root(resolved_cwd)
    repo_path = (git_root / REPO_CONFIG_REL) if git_root is not None else None

    working_dir_path = resolved_cwd / REPO_CONFIG_REL
    working_dir_dedup: LayerName | None = None
    if repo_path is not None and working_dir_path.resolve() == repo_path.resolve():
        working_dir_dedup = LayerName.REPOSITORY

    user_path = resolved_home / USER_CONFIG_FILENAME
    local_override_path = resolved_cwd / LOCAL_OVERRIDE_FILENAME

    return (
        LayerLocation(
            layer=LayerName.COMPANY,
            path=company_path,
            uses_builtin_when_absent=True,
        ),
        LayerLocation(layer=LayerName.GROUP, path=group_path),
        LayerLocation(layer=LayerName.REPOSITORY, path=repo_path),
        LayerLocation(
            layer=LayerName.WORKING_DIR,
            path=working_dir_path,
            deduplicated_with=working_dir_dedup,
        ),
        LayerLocation(layer=LayerName.USER, path=user_path),
        LayerLocation(layer=LayerName.LOCAL_OVERRIDE, path=local_override_path),
    )


def _value_kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return type(value).__name__


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (bool, int, float, str))


def _same_typed_value(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _same_typed_value(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same_typed_value(left[k], right[k]) for k in left
        )
    return bool(left == right)


def _dedup_key(value: Any) -> tuple[str, Any]:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float, str)):
        return (type(value).__name__, value)
    if isinstance(value, list):
        return ("list", tuple(_dedup_key(item) for item in value))
    if isinstance(value, dict):
        return (
            "dict",
            tuple(sorted((k, _dedup_key(v)) for k, v in value.items())),
        )
    return (type(value).__name__, value)


def _deep_copy_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _deep_copy_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_deep_copy_value(item) for item in value]
    return value


class _MergeState:
    """Tracks provenance, scalar origins, and recorded conflicts during a pure merge."""

    def __init__(self) -> None:
        self.provenance: dict[str, list[LayerName]] = {}
        self.scalar_origin: dict[str, tuple[LayerName, str, Any]] = {}
        self.container_origin: dict[str, tuple[LayerName, str, str]] = {}
        self.conflicts: list[ScalarConflict] = []

    def record_provenance(self, path: str, layer: LayerName) -> None:
        owners = self.provenance.setdefault(path, [])
        if layer not in owners:
            owners.append(layer)

    def record_scalar(
        self,
        path: str,
        value: Any,
        layer: LayerName,
        source: str,
    ) -> Any:
        self.record_provenance(path, layer)
        previous = self.scalar_origin.get(path)
        if previous is not None:
            prev_layer, prev_source, prev_value = previous
            if not _same_typed_value(prev_value, value):
                self.conflicts.append(
                    ScalarConflict(
                        path=path,
                        winning_layer=layer,
                        winning_value=value,
                        winning_source=source,
                        overridden_layer=prev_layer,
                        overridden_value=prev_value,
                        overridden_source=prev_source,
                    )
                )
        self.scalar_origin[path] = (layer, source, value)
        return value

    def record_container_kind(
        self,
        path: str,
        kind: str,
        layer: LayerName,
        source: str,
    ) -> None:
        self.container_origin[path] = (layer, source, kind)


def _is_keyed_mapping_list(items: Sequence[Any]) -> bool:
    return bool(items) and all(
        isinstance(item, dict) and isinstance(item.get("id"), str) and bool(item["id"])
        for item in items
    )


def _merge_mapping_additive(
    target: dict[str, Any],
    incoming: Mapping[str, Any],
    *,
    prefix: str,
    layer: LayerName,
    source: str,
    state: _MergeState,
) -> dict[str, Any]:
    for key, inc_val in incoming.items():
        field_path = f"{prefix}.{key}" if prefix else key
        if key not in target:
            target[key] = _adopt_new_value(
                inc_val, path=field_path, layer=layer, source=source, state=state
            )
            continue

        cur_val = target[key]
        cur_kind = _value_kind(cur_val)
        inc_kind = _value_kind(inc_val)

        if cur_kind == "dict" and inc_kind == "dict":
            state.record_provenance(field_path, layer)
            _merge_mapping_additive(
                cur_val,
                inc_val,
                prefix=field_path,
                layer=layer,
                source=source,
                state=state,
            )
            continue

        if cur_kind == "list" and inc_kind == "list":
            target[key] = _merge_list_additive(
                cur_val,
                inc_val,
                path=field_path,
                layer=layer,
                source=source,
                state=state,
            )
            continue

        if _is_scalar(cur_val) and _is_scalar(inc_val):
            target[key] = state.record_scalar(field_path, inc_val, layer, source)
            continue

        prev_layer, prev_source, prev_kind = state.container_origin.get(
            field_path,
            (
                state.scalar_origin[field_path][0],
                state.scalar_origin[field_path][1],
                cur_kind,
            )
            if field_path in state.scalar_origin
            else (LayerName.COMPANY, "<unknown>", cur_kind),
        )
        raise ConfigMergeError(
            f"additive type conflict at '{field_path}': layer '{layer.value}' "
            f"({source}) provides {inc_kind}, which would strip {prev_kind} from "
            f"layer '{prev_layer.value}' ({prev_source})",
            path=source,
        )
    return target


def _adopt_new_value(
    value: Any,
    *,
    path: str,
    layer: LayerName,
    source: str,
    state: _MergeState,
) -> Any:
    if isinstance(value, dict):
        state.record_provenance(path, layer)
        state.record_container_kind(path, "dict", layer, source)
        adopted: dict[str, Any] = {}
        for key, item in value.items():
            adopted[key] = _adopt_new_value(
                item,
                path=f"{path}.{key}",
                layer=layer,
                source=source,
                state=state,
            )
        return adopted

    if isinstance(value, list):
        state.record_provenance(path, layer)
        state.record_container_kind(path, "list", layer, source)
        if _is_keyed_mapping_list(value):
            adopted_keyed: list[dict[str, Any]] = []
            seen_ids: dict[str, dict[str, Any]] = {}
            for entry in value:
                entry_id = entry["id"]
                item_path = f"{path}.{entry_id}"
                if entry_id in seen_ids:
                    _merge_mapping_additive(
                        seen_ids[entry_id],
                        entry,
                        prefix=item_path,
                        layer=layer,
                        source=source,
                        state=state,
                    )
                else:
                    copied = _adopt_new_value(
                        entry,
                        path=item_path,
                        layer=layer,
                        source=source,
                        state=state,
                    )
                    seen_ids[entry_id] = copied
                    adopted_keyed.append(copied)
            return adopted_keyed

        deduped: list[Any] = []
        seen_keys: set[tuple[str, Any]] = set()
        for item in value:
            key = _dedup_key(item)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped.append(_deep_copy_value(item))
        return deduped

    return state.record_scalar(path, value, layer, source)


def _merge_list_additive(
    existing: list[Any],
    incoming: list[Any],
    *,
    path: str,
    layer: LayerName,
    source: str,
    state: _MergeState,
) -> list[Any]:
    state.record_provenance(path, layer)
    if not incoming:
        return existing

    if _is_keyed_mapping_list(existing) and _is_keyed_mapping_list(incoming):
        by_id: dict[str, dict[str, Any]] = {entry["id"]: entry for entry in existing}
        for entry in incoming:
            entry_id = entry["id"]
            item_path = f"{path}.{entry_id}"
            if entry_id in by_id:
                state.record_provenance(item_path, layer)
                _merge_mapping_additive(
                    by_id[entry_id],
                    entry,
                    prefix=item_path,
                    layer=layer,
                    source=source,
                    state=state,
                )
            else:
                adopted = _adopt_new_value(
                    entry,
                    path=item_path,
                    layer=layer,
                    source=source,
                    state=state,
                )
                by_id[entry_id] = adopted
                existing.append(adopted)
        return existing

    if not existing and _is_keyed_mapping_list(incoming):
        return _adopt_new_value(
            incoming, path=path, layer=layer, source=source, state=state
        )

    seen_keys = {_dedup_key(item) for item in existing}
    for item in incoming:
        key = _dedup_key(item)
        if key not in seen_keys:
            seen_keys.add(key)
            existing.append(_deep_copy_value(item))
    return existing


def _merge_id_section(
    existing: list[dict[str, Any]],
    incoming: Sequence[dict[str, Any]],
    *,
    section: str,
    layer: LayerName,
    source: str,
    state: _MergeState,
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {item["id"]: item for item in existing}
    for raw_entry in incoming:
        entry_id = raw_entry["id"]
        entry_path = f"{section}.{entry_id}"
        if entry_id not in by_id:
            adopted = _adopt_new_value(
                raw_entry,
                path=entry_path,
                layer=layer,
                source=source,
                state=state,
            )
            by_id[entry_id] = adopted
            existing.append(adopted)
        else:
            state.record_provenance(entry_path, layer)
            _merge_mapping_additive(
                by_id[entry_id],
                raw_entry,
                prefix=entry_path,
                layer=layer,
                source=source,
                state=state,
            )
    return existing


def merge_layer_documents(
    loaded_layers: Sequence[LoadedLayer],
    *,
    layer_statuses: Sequence[LayerStatus] | None = None,
) -> MergedConfig:
    """Pure additive merge over validated oap/config/v1 layers ordered by rank (1 to 6)."""
    ordered = sorted(loaded_layers, key=lambda item: item.layer.rank)
    seen_layers: set[LayerName] = set()
    for item in ordered:
        if item.layer in seen_layers:
            raise ConfigMergeError(
                f"duplicate layer passed to merger: {item.layer.value}",
                path=item.source,
            )
        seen_layers.add(item.layer)

    state = _MergeState()
    merged_plugins: list[dict[str, Any]] = []
    merged_skills: list[dict[str, Any]] = []
    merged_settings: dict[str, Any] = {}

    for item in ordered:
        payload = item.document.to_yaml_dict()
        if payload["plugins"]:
            state.record_provenance("plugins", item.layer)
            _merge_id_section(
                merged_plugins,
                payload["plugins"],
                section="plugins",
                layer=item.layer,
                source=item.source,
                state=state,
            )
        if payload["skills"]:
            state.record_provenance("skills", item.layer)
            _merge_id_section(
                merged_skills,
                payload["skills"],
                section="skills",
                layer=item.layer,
                source=item.source,
                state=state,
            )
        if payload["settings"]:
            state.record_provenance("settings", item.layer)
            _merge_mapping_additive(
                merged_settings,
                payload["settings"],
                prefix="settings",
                layer=item.layer,
                source=item.source,
                state=state,
            )

    if layer_statuses is None:
        by_layer = {item.layer: item for item in ordered}
        statuses = tuple(
            LayerStatus(
                layer=layer,
                rank=layer.rank,
                source=by_layer[layer].source if layer in by_layer else None,
                status=(
                    "builtin"
                    if layer in by_layer and by_layer[layer].is_builtin
                    else "loaded"
                    if layer in by_layer
                    else "absent"
                ),
            )
            for layer in LAYER_ORDER
        )
    else:
        statuses = tuple(layer_statuses)

    merged_config = {
        "schemaVersion": CONFIG_SCHEMA_VERSION,
        "plugins": merged_plugins,
        "skills": merged_skills,
        "settings": merged_settings,
    }
    provenance = {
        key: tuple(owners) for key, owners in sorted(state.provenance.items())
    }
    return MergedConfig(
        schema_version=CONFIG_SCHEMA_VERSION,
        config=merged_config,
        layers=statuses,
        provenance=provenance,
        conflicts=tuple(state.conflicts),
    )


def load_merged_config(
    *,
    cwd: Path | None = None,
    home: Path | None = None,
    company_config: Path | str | None = None,
    group_config: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> MergedConfig:
    """Discover, validate, and additively merge all six OAP configuration layers."""
    locations = resolve_layer_paths(
        cwd=cwd,
        home=home,
        company_config=company_config,
        group_config=group_config,
        env=env,
    )

    loaded: list[LoadedLayer] = []
    statuses: list[LayerStatus] = []

    for loc in locations:
        if loc.deduplicated_with is not None:
            statuses.append(
                LayerStatus(
                    layer=loc.layer,
                    rank=loc.layer.rank,
                    source=str(loc.path) if loc.path is not None else None,
                    status="deduplicated",
                )
            )
            continue

        if loc.path is None or not loc.path.exists():
            if loc.uses_builtin_when_absent:
                loaded.append(
                    LoadedLayer(
                        layer=loc.layer,
                        source="builtin",
                        document=BUILTIN_COMPANY_DOCUMENT,
                        is_builtin=True,
                    )
                )
                statuses.append(
                    LayerStatus(
                        layer=loc.layer,
                        rank=loc.layer.rank,
                        source="builtin",
                        status="builtin",
                    )
                )
            else:
                statuses.append(
                    LayerStatus(
                        layer=loc.layer,
                        rank=loc.layer.rank,
                        source=str(loc.path) if loc.path is not None else None,
                        status="absent",
                    )
                )
            continue

        doc = load_layer_file(loc.path)
        loaded.append(
            LoadedLayer(
                layer=loc.layer,
                source=str(loc.path),
                document=doc,
                is_builtin=False,
            )
        )
        statuses.append(
            LayerStatus(
                layer=loc.layer,
                rank=loc.layer.rank,
                source=str(loc.path),
                status="loaded",
            )
        )

    return merge_layer_documents(loaded, layer_statuses=statuses)
