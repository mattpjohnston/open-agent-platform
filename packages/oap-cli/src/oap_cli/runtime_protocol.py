"""Vendor-neutral runtime adapter protocol, registry, and atomic plan writer."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol, runtime_checkable

from oap_core.config import MergedConfig

RUNTIME_ENTRY_POINT_GROUP = "oap.runtimes"
DISALLOWED_GENERATED_FILENAMES = frozenset({".mcp.json"})

ItemKind = Literal["plugin", "skill", "setting"]


class RuntimeRegistryError(Exception):
    """Base error for runtime registration and discovery."""


class UnknownRuntimeError(RuntimeRegistryError):
    """Raised when a caller requests a runtime identifier that is not registered."""

    def __init__(self, runtime_id: str, valid_choices: Sequence[str]) -> None:
        self.runtime_id = runtime_id
        self.valid_choices = tuple(sorted(valid_choices))
        choices_text = ", ".join(self.valid_choices) if self.valid_choices else "(none)"
        super().__init__(
            f"unknown runtime {runtime_id!r}; valid choices: {choices_text}"
        )


class TranslationError(Exception):
    """Raised when a translation plan violates safety or structural invariants."""


def validate_generated_relative_path(raw_path: str) -> str:
    """Validate and normalize a relative POSIX output path inside a target directory."""
    if not raw_path or not raw_path.strip():
        raise TranslationError("generated file path must not be empty")
    if "\\" in raw_path:
        raise TranslationError(
            f"generated file path must use POSIX '/' separators: {raw_path!r}"
        )
    if raw_path.startswith("/"):
        raise TranslationError(
            f"generated file path must be relative, got absolute path: {raw_path!r}"
        )
    posix = PurePosixPath(raw_path)
    parts = posix.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise TranslationError(
            f"generated file path contains disallowed path segment: {raw_path!r}"
        )
    if posix.name in DISALLOWED_GENERATED_FILENAMES:
        raise TranslationError(
            f"generated file name {posix.name!r} is forbidden in Phase 1: {raw_path!r}"
        )
    return posix.as_posix()


@dataclass(frozen=True)
class GeneratedFile:
    """A single native configuration file produced by a runtime translator."""

    relative_path: str
    content: str

    def __post_init__(self) -> None:
        normalized = validate_generated_relative_path(self.relative_path)
        object.__setattr__(self, "relative_path", normalized)


@dataclass(frozen=True)
class MappedItem:
    """Records one merged config item mapped into native runtime configuration."""

    kind: ItemKind
    path: str
    target: str

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "path": self.path,
            "target": self.target,
        }


@dataclass(frozen=True)
class UnsupportedItem:
    """Records one merged config item not supported by the target runtime."""

    kind: ItemKind
    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "path": self.path,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class TranslationPlan:
    """Deterministic, pure translation output ready for materialisation or inspection."""

    runtime_id: str
    files: tuple[GeneratedFile, ...]
    mapped: tuple[MappedItem, ...]
    unsupported: tuple[UnsupportedItem, ...]

    def __post_init__(self) -> None:
        seen_paths: set[str] = set()
        for item in self.files:
            if item.relative_path in seen_paths:
                raise TranslationError(
                    f"duplicate generated file path in translation plan: {item.relative_path}"
                )
            seen_paths.add(item.relative_path)
        object.__setattr__(
            self,
            "files",
            tuple(sorted(self.files, key=lambda entry: entry.relative_path)),
        )
        object.__setattr__(
            self,
            "mapped",
            tuple(sorted(self.mapped, key=lambda entry: (entry.path, entry.target))),
        )
        object.__setattr__(
            self,
            "unsupported",
            tuple(sorted(self.unsupported, key=lambda entry: entry.path)),
        )

    def to_snapshot_dict(self) -> dict[str, Any]:
        """Serialize the plan deterministically for golden-file comparison."""
        return {
            "runtime": self.runtime_id,
            "files": {entry.relative_path: entry.content for entry in self.files},
            "mapped": [entry.to_dict() for entry in self.mapped],
            "unsupported": [entry.to_dict() for entry in self.unsupported],
        }


@runtime_checkable
class RuntimeAdapter(Protocol):
    """Adapter contract implemented by vendor-specific runtime translators."""

    @property
    def runtime_id(self) -> str:
        """Canonical lowercase CLI identifier for this runtime."""

    @property
    def display_name(self) -> str:
        """Human-readable runtime name."""

    @property
    def binary_name(self) -> str:
        """Executable name resolved on PATH when launching the runtime."""

    def build_command(self, extra_args: Sequence[str] = ()) -> tuple[str, ...]:
        """Return the argv vector used to launch this runtime."""

    def translate(self, merged: MergedConfig) -> TranslationPlan:
        """Translate a merged six-layer config into native files without side effects."""


class RuntimeRegistry:
    """Registry mapping runtime identifiers to RuntimeAdapter instances."""

    def __init__(self, adapters: Iterable[RuntimeAdapter] = ()) -> None:
        self._adapters: dict[str, RuntimeAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: RuntimeAdapter) -> None:
        runtime_id = adapter.runtime_id.strip()
        if not runtime_id:
            raise RuntimeRegistryError("runtime_id must not be empty")
        if runtime_id in self._adapters:
            raise RuntimeRegistryError(f"duplicate runtime registration: {runtime_id}")
        self._adapters[runtime_id] = adapter

    def get(self, runtime_id: str) -> RuntimeAdapter:
        adapter = self._adapters.get(runtime_id)
        if adapter is None:
            raise UnknownRuntimeError(runtime_id, self.list_ids())
        return adapter

    def list_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._adapters))

    def all(self) -> tuple[RuntimeAdapter, ...]:
        return tuple(self._adapters[key] for key in self.list_ids())

    def __len__(self) -> int:
        return len(self._adapters)


def load_runtime_registry(
    *,
    entry_point_group: str = RUNTIME_ENTRY_POINT_GROUP,
) -> RuntimeRegistry:
    """Discover registered runtime adapters via installed Python entry points."""
    registry = RuntimeRegistry()
    discovered = sorted(
        importlib_metadata.entry_points(group=entry_point_group),
        key=lambda ep: (ep.name, ep.value),
    )
    for ep in discovered:
        provider = ep.load()
        adapters = provider() if callable(provider) else provider
        if isinstance(adapters, RuntimeAdapter):
            registry.register(adapters)
        else:
            for adapter in adapters:
                registry.register(adapter)
    return registry


def _atomic_write_if_changed(target: Path, content: str) -> bool:
    """Atomically write UTF-8 content to target if missing or different.

    Returns True if the file was written, False if existing bytes already matched.
    """
    encoded = content.encode("utf-8")
    if target.is_symlink():
        raise TranslationError(f"refusing to overwrite symlink target: {target}")
    if target.is_file() and target.read_bytes() == encoded:
        return False

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return True


def write_translation_plan(
    plan: TranslationPlan,
    target_dir: Path,
) -> tuple[str, ...]:
    """Materialise a TranslationPlan inside target_dir atomically and idempotently.

    Returns the sorted tuple of relative POSIX paths in the plan.
    """
    resolved_root = target_dir.resolve()
    if not resolved_root.exists():
        raise TranslationError(f"target directory does not exist: {target_dir}")
    if not resolved_root.is_dir():
        raise TranslationError(f"target path is not a directory: {target_dir}")

    # Validate all destination paths before touching disk.
    resolved_targets: list[tuple[GeneratedFile, Path]] = []
    for entry in plan.files:
        destination = (resolved_root / entry.relative_path).resolve(strict=False)
        if not destination.is_relative_to(resolved_root):
            raise TranslationError(
                f"generated file escapes target directory: {entry.relative_path}"
            )
        # Ensure no intermediate parent component is a symlink escaping target_dir.
        current = resolved_root
        for part in PurePosixPath(entry.relative_path).parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise TranslationError(
                    f"refusing to traverse symlink directory while writing: {current}"
                )
        resolved_targets.append((entry, destination))

    for entry, destination in resolved_targets:
        _atomic_write_if_changed(destination, entry.content)

    return tuple(entry.relative_path for entry in plan.files)
