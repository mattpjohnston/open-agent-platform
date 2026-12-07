"""Atomic, idempotent operations for oap init, oap plugin add, and oap skill add."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from oap_contracts.models.coding_agent import CodingAgentContract
from oap_contracts.models.domain_pack import DomainPackContract
from oap_contracts.validators import (
    ContractLoadError,
    ValidationIssue,
    validate_coding_agent,
    validate_domain_pack,
)

from oap_core.skill_lint import (
    LintFinding,
    SkillLintInputError,
    SkillTier,
    lint_path,
)
from oap_core.skill_lint.discovery import discover_skills

from .merger import (
    LOCAL_OVERRIDE_FILENAME,
    REPO_CONFIG_REL,
    USER_CONFIG_FILENAME,
    canonical_empty_config,
    find_git_root,
    load_layer_file,
    render_config_yaml,
    resolve_home_dir,
    validate_config_document,
)
from .models import (
    CONFIG_SCHEMA_VERSION,
    ConfigLayerDocument,
    ConfigPluginEntry,
    ConfigSkillEntry,
)

InstallScope = Literal["user", "repository", "local"]
ContractKind = Literal["coding-agent", "domain-pack"]

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_SCP_GIT_RE = re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+:")
_IGNORED_COPY_DIRS = frozenset({".git", "__pycache__", ".pytest_cache"})
_IGNORED_COPY_FILES = frozenset({".DS_Store"})

_CONTRACT_CANDIDATES: tuple[tuple[str, ContractKind], ...] = (
    ("coding-agent.yaml", "coding-agent"),
    ("coding-agent.yml", "coding-agent"),
    ("coding-agent.json", "coding-agent"),
    ("domain-pack.yaml", "domain-pack"),
    ("domain-pack.yml", "domain-pack"),
    ("domain-pack.json", "domain-pack"),
)


class OperationInputError(Exception):
    """Raised on invalid CLI inputs, rejected remote URLs, or I/O errors (exit 2)."""


class OperationValidationError(Exception):
    """Raised when a fixture fails validation, skill-lint, or safety checks (exit 1)."""

    def __init__(
        self,
        message: str,
        *,
        source_path: Path | None = None,
        validation_issues: tuple[ValidationIssue, ...] = (),
        lint_findings: tuple[LintFinding, ...] = (),
    ) -> None:
        super().__init__(message)
        self.source_path = source_path
        self.validation_issues = validation_issues
        self.lint_findings = lint_findings


class InitConflictError(Exception):
    """Raised when oap init finds an existing config file with differing content (exit 1)."""

    def __init__(self, path: Path, message: str) -> None:
        super().__init__(message)
        self.path = path


@dataclass(frozen=True)
class InitResult:
    """Result of running oap init."""

    status: Literal["created", "unchanged", "overwritten"]
    config_path: Path
    layer: Literal["repository", "working_dir"]


@dataclass(frozen=True)
class InstallResult:
    """Result of running oap plugin add or oap skill add."""

    kind: Literal["plugin", "skill"]
    status: Literal["installed", "unchanged"]
    item_id: str
    scope: InstallScope
    install_path: Path
    config_path: Path
    sha256: str
    contract_kind: ContractKind | None = None
    contract_path: Path | None = None
    skills: tuple[str, ...] = ()
    tier: str | None = None


def _is_remote_or_url(raw: str) -> bool:
    return bool(_URL_SCHEME_RE.match(raw) or _SCP_GIT_RE.match(raw))


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _check_no_escaping_symlinks(root: Path) -> None:
    resolved_root = root.resolve()
    for current, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
        for name in [*dirnames, *sorted(filenames)]:
            candidate = current_path / name
            if candidate.is_symlink():
                target = candidate.resolve(strict=False)
                if not target.is_relative_to(resolved_root):
                    rel = candidate.relative_to(resolved_root).as_posix()
                    raise OperationValidationError(
                        f"symlink '{rel}' in {root} escapes source directory",
                        source_path=candidate,
                    )
                if not target.exists():
                    rel = candidate.relative_to(resolved_root).as_posix()
                    raise OperationValidationError(
                        f"broken symlink '{rel}' in {root}",
                        source_path=candidate,
                    )


def _validate_local_source_dir(raw_source: str | Path) -> Path:
    raw_text = str(raw_source).strip()
    if not raw_text:
        raise OperationInputError("source path must not be empty")
    if _is_remote_or_url(raw_text):
        raise OperationInputError(
            "remote or URL install sources are not supported in Phase 1; "
            f"pass a local directory path instead: {raw_text}"
        )
    candidate = Path(raw_text)
    if not candidate.exists():
        raise OperationInputError(f"source directory does not exist: {candidate}")
    if not candidate.is_dir():
        raise OperationInputError(
            f"source path must be a local directory, got file: {candidate}"
        )
    resolved = candidate.resolve()
    _check_no_escaping_symlinks(resolved)
    return resolved


def _compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def compute_tree_sha256(root: Path) -> str:
    """Compute a deterministic SHA-256 digest over all regular files in a directory tree."""
    resolved_root = root.resolve()
    entries: list[tuple[str, str]] = []
    for current, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
        for filename in sorted(filenames):
            if filename in _IGNORED_COPY_FILES or filename.endswith(".pyc"):
                continue
            file_path = current_path / filename
            if not file_path.is_file():
                continue
            rel_posix = file_path.relative_to(resolved_root).as_posix()
            entries.append((rel_posix, _compute_file_sha256(file_path)))

    entries.sort(key=lambda pair: pair[0])
    digest = hashlib.sha256()
    for rel_posix, file_hash in entries:
        digest.update(f"{rel_posix}\t{file_hash}\n".encode())
    return digest.hexdigest()


def _copy_tree_filtered(source: Path, destination: Path) -> None:
    resolved_source = source.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    for current, dirnames, filenames in os.walk(resolved_source, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_COPY_DIRS)
        rel_dir = current_path.relative_to(resolved_source)
        dest_dir = destination / rel_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        for filename in sorted(filenames):
            if filename in _IGNORED_COPY_FILES or filename.endswith(".pyc"):
                continue
            src_file = current_path / filename
            if src_file.is_file():
                shutil.copy2(src_file, dest_dir / filename)


def _discover_and_validate_contract(
    source_dir: Path,
    *,
    required: bool,
) -> tuple[ContractKind, Path, CodingAgentContract | DomainPackContract] | None:
    found: list[tuple[ContractKind, Path]] = []
    for filename, kind in _CONTRACT_CANDIDATES:
        candidate = source_dir / filename
        if candidate.is_file():
            found.append((kind, candidate))

    if len(found) > 1:
        names = ", ".join(path.name for _, path in found)
        raise OperationValidationError(
            f"{source_dir}: multiple contract files found ({names}); "
            "provide exactly one coding-agent or domain-pack contract",
            source_path=source_dir,
        )

    if not found:
        if required:
            raise OperationValidationError(
                f"{source_dir}: missing Layer 4 contract file "
                "(expected coding-agent.yaml/.json or domain-pack.yaml/.json)",
                source_path=source_dir,
            )
        return None

    kind, contract_path = found[0]
    try:
        result = (
            validate_coding_agent(contract_path)
            if kind == "coding-agent"
            else validate_domain_pack(contract_path)
        )
    except ContractLoadError as exc:
        raise OperationInputError(str(exc)) from exc

    if not result.valid or result.model is None:
        raise OperationValidationError(
            f"contract validation failed for {contract_path}",
            source_path=contract_path,
            validation_issues=result.issues,
        )

    return (kind, contract_path, result.model)


def _resolve_scope_targets(
    *,
    scope: InstallScope,
    cwd: Path,
    home: Path,
) -> tuple[Path, Path]:
    if scope == "user":
        return (home / USER_CONFIG_FILENAME, home / ".oap")
    if scope == "repository":
        git_root = find_git_root(cwd)
        if git_root is None:
            raise OperationInputError(
                f"cannot install with --scope repository outside a git repository: {cwd}"
            )
        return (git_root / REPO_CONFIG_REL, git_root / ".oap")
    if scope == "local":
        return (cwd / LOCAL_OVERRIDE_FILENAME, cwd / ".oap" / "local")
    raise OperationInputError(f"unsupported scope: {scope!r}")


def _load_or_empty_target_config(config_path: Path) -> ConfigLayerDocument:
    if not config_path.exists():
        return canonical_empty_config()
    return load_layer_file(config_path)


def _atomic_install_dir_and_config(
    *,
    source_dir: Path,
    install_dir: Path,
    config_path: Path,
    updated_config: ConfigLayerDocument,
) -> None:
    install_parent = install_dir.parent
    install_parent.mkdir(parents=True, exist_ok=True)
    config_path.parent.mkdir(parents=True, exist_ok=True)

    token = uuid.uuid4().hex[:10]
    staging_dir = install_parent / f".oap-stage-{install_dir.name}-{token}"
    backup_dir = install_parent / f".oap-backup-{install_dir.name}-{token}"
    tmp_config: Path | None = None
    moved_new_into_place = False
    moved_old_to_backup = False

    rendered_yaml = render_config_yaml(updated_config)

    try:
        _copy_tree_filtered(source_dir, staging_dir)

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=config_path.parent,
            prefix=f".{config_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_config = Path(handle.name)
            handle.write(rendered_yaml)
            handle.flush()
            os.fsync(handle.fileno())

        if install_dir.exists():
            os.replace(install_dir, backup_dir)
            moved_old_to_backup = True

        os.replace(staging_dir, install_dir)
        moved_new_into_place = True

        os.replace(tmp_config, config_path)
        tmp_config = None
    except BaseException:
        if tmp_config is not None and tmp_config.exists():
            tmp_config.unlink(missing_ok=True)
        if moved_new_into_place and install_dir.exists():
            shutil.rmtree(install_dir, ignore_errors=True)
        if moved_old_to_backup and backup_dir.exists():
            try:
                os.replace(backup_dir, install_dir)
            except OSError:
                pass
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    else:
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)


def init_repository_config(
    target_dir: str | Path | None = None,
    *,
    working_dir_only: bool = False,
    force: bool = False,
) -> InitResult:
    """Create the repository (or working-dir) .oap/config.yaml idempotently."""
    base_dir = Path(target_dir) if target_dir is not None else Path.cwd()
    if not base_dir.exists():
        raise OperationInputError(f"target directory does not exist: {base_dir}")
    if not base_dir.is_dir():
        raise OperationInputError(
            f"target path must be a directory, got file: {base_dir}"
        )

    resolved_base = base_dir.resolve()
    git_root = None if working_dir_only else find_git_root(resolved_base)
    if git_root is not None:
        root_dir = git_root
        layer_kind: Literal["repository", "working_dir"] = "repository"
    else:
        root_dir = resolved_base
        layer_kind = "working_dir"

    oap_dir = root_dir / ".oap"
    if oap_dir.exists() and not oap_dir.is_dir():
        raise OperationInputError(
            f"cannot initialize {oap_dir / 'config.yaml'}: {oap_dir} exists and is not a directory"
        )

    config_path = root_dir / REPO_CONFIG_REL
    if config_path.exists() and not config_path.is_file():
        raise OperationInputError(
            f"cannot initialize {config_path}: path exists and is not a regular file"
        )

    canonical_text = render_config_yaml(canonical_empty_config())

    if config_path.is_file():
        try:
            existing_text = config_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise OperationInputError(
                f"could not read existing config {config_path}: {exc}"
            ) from exc

        if existing_text == canonical_text:
            return InitResult(
                status="unchanged",
                config_path=config_path,
                layer=layer_kind,
            )

        if not force:
            raise InitConflictError(
                config_path,
                f"{config_path}: file already exists with different content; "
                "refusing to overwrite silently (re-run with --force to replace it)",
            )

        _atomic_write_text(config_path, canonical_text)
        return InitResult(
            status="overwritten",
            config_path=config_path,
            layer=layer_kind,
        )

    _atomic_write_text(config_path, canonical_text)
    return InitResult(
        status="created",
        config_path=config_path,
        layer=layer_kind,
    )


def _skill_id_from_doc(doc_metadata: Mapping[str, Any], skill_dir: Path) -> str:
    raw_name = doc_metadata.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        return raw_name.strip()
    return skill_dir.name


def add_plugin(
    source_path: str | Path,
    *,
    scope: InstallScope = "user",
    cwd: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> InstallResult:
    """Validate and atomically install a local plugin fixture, recording it in config."""
    resolved_source = _validate_local_source_dir(source_path)
    resolved_cwd = (cwd if cwd is not None else Path.cwd()).resolve()
    resolved_home = resolve_home_dir(home=home, env=env)

    contract_info = _discover_and_validate_contract(resolved_source, required=True)
    assert contract_info is not None
    contract_kind, contract_file, contract_model = contract_info

    try:
        lint_report = lint_path(resolved_source, check_manifest=True)
    except SkillLintInputError as exc:
        raise OperationValidationError(
            f"skill-lint failed for plugin {resolved_source}: {exc}",
            source_path=resolved_source,
        ) from exc

    if not lint_report.ok:
        raise OperationValidationError(
            f"skill-lint failed for plugin {resolved_source}",
            source_path=resolved_source,
            lint_findings=lint_report.findings,
        )

    plugin_id = (
        contract_model.workflowId
        if isinstance(contract_model, CodingAgentContract)
        else contract_model.domainId
    )
    skill_docs = discover_skills(resolved_source)
    skill_ids = tuple(
        sorted({_skill_id_from_doc(doc.metadata, doc.skill_dir) for doc in skill_docs})
    )

    config_path, install_root = _resolve_scope_targets(
        scope=scope,
        cwd=resolved_cwd,
        home=resolved_home,
    )
    existing_doc = _load_or_empty_target_config(config_path)

    install_dir = install_root / "plugins" / plugin_id
    source_digest = compute_tree_sha256(resolved_source)
    contract_rel = contract_file.relative_to(resolved_source).as_posix()

    new_entry = ConfigPluginEntry(
        id=plugin_id,
        source=resolved_source.as_posix(),
        installPath=install_dir.as_posix(),
        contractKind=contract_kind,
        contractPath=contract_rel,
        skills=skill_ids,
        sha256=source_digest,
    )

    existing_entry = next(
        (entry for entry in existing_doc.plugins if entry.id == plugin_id),
        None,
    )
    if (
        existing_entry == new_entry
        and install_dir.is_dir()
        and compute_tree_sha256(install_dir) == source_digest
    ):
        return InstallResult(
            kind="plugin",
            status="unchanged",
            item_id=plugin_id,
            scope=scope,
            install_path=install_dir,
            config_path=config_path,
            sha256=source_digest,
            contract_kind=contract_kind,
            contract_path=install_dir / contract_rel,
            skills=skill_ids,
        )

    updated_plugins: list[dict[str, Any]] = []
    replaced = False
    for entry in existing_doc.plugins:
        if entry.id == plugin_id:
            updated_plugins.append(new_entry.to_yaml_dict())
            replaced = True
        else:
            updated_plugins.append(entry.to_yaml_dict())
    if not replaced:
        updated_plugins.append(new_entry.to_yaml_dict())

    updated_doc = validate_config_document(
        {
            "schemaVersion": CONFIG_SCHEMA_VERSION,
            "plugins": updated_plugins,
            "skills": [entry.to_yaml_dict() for entry in existing_doc.skills],
            "settings": existing_doc.to_yaml_dict()["settings"],
        },
        source=config_path,
    )

    _atomic_install_dir_and_config(
        source_dir=resolved_source,
        install_dir=install_dir,
        config_path=config_path,
        updated_config=updated_doc,
    )

    return InstallResult(
        kind="plugin",
        status="installed",
        item_id=plugin_id,
        scope=scope,
        install_path=install_dir,
        config_path=config_path,
        sha256=source_digest,
        contract_kind=contract_kind,
        contract_path=install_dir / contract_rel,
        skills=skill_ids,
    )


def _infer_standalone_skill_tier(
    source_dir: Path,
    override: SkillTier | None,
) -> Literal["always-on", "core", "domain", "standalone"]:
    if override is not None:
        return override.value
    parent_name = source_dir.parent.name
    if parent_name == "always-on":
        return "always-on"
    if parent_name == "core":
        return "core"
    if parent_name == "domain":
        return "domain"
    return "standalone"


def add_skill(
    source_path: str | Path,
    *,
    scope: InstallScope = "user",
    tier_override: SkillTier | None = None,
    cwd: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> InstallResult:
    """Validate and atomically install a local single-skill fixture, recording it in config."""
    resolved_source = _validate_local_source_dir(source_path)
    resolved_cwd = (cwd if cwd is not None else Path.cwd()).resolve()
    resolved_home = resolve_home_dir(home=home, env=env)

    has_root_skill_md = (resolved_source / "SKILL.md").is_file() or (
        resolved_source / "skill.md"
    ).is_file()
    if not has_root_skill_md:
        raise OperationValidationError(
            f"{resolved_source}: expected a single skill directory containing SKILL.md "
            "(for multi-skill bundles with a contract, use 'oap plugin add')",
            source_path=resolved_source,
        )

    contract_info = _discover_and_validate_contract(resolved_source, required=False)

    try:
        lint_report = lint_path(
            resolved_source,
            check_manifest=True,
            tier_override=tier_override,
        )
    except SkillLintInputError as exc:
        raise OperationValidationError(
            f"skill-lint failed for skill {resolved_source}: {exc}",
            source_path=resolved_source,
        ) from exc

    if not lint_report.ok:
        raise OperationValidationError(
            f"skill-lint failed for skill {resolved_source}",
            source_path=resolved_source,
            lint_findings=lint_report.findings,
        )

    skill_docs = discover_skills(resolved_source, tier_override=tier_override)
    if len(skill_docs) != 1:
        raise OperationValidationError(
            f"{resolved_source}: expected exactly 1 skill, found {len(skill_docs)}",
            source_path=resolved_source,
        )

    skill_doc = skill_docs[0]
    skill_id = _skill_id_from_doc(skill_doc.metadata, resolved_source)
    tier_value = _infer_standalone_skill_tier(resolved_source, tier_override)

    config_path, install_root = _resolve_scope_targets(
        scope=scope,
        cwd=resolved_cwd,
        home=resolved_home,
    )
    existing_doc = _load_or_empty_target_config(config_path)

    install_dir = install_root / "skills" / skill_id
    source_digest = compute_tree_sha256(resolved_source)

    new_entry = ConfigSkillEntry(
        id=skill_id,
        source=resolved_source.as_posix(),
        installPath=install_dir.as_posix(),
        tier=tier_value,
        sha256=source_digest,
    )

    existing_entry = next(
        (entry for entry in existing_doc.skills if entry.id == skill_id),
        None,
    )
    contract_kind = contract_info[0] if contract_info is not None else None
    contract_rel = (
        contract_info[1].relative_to(resolved_source).as_posix()
        if contract_info is not None
        else None
    )

    if (
        existing_entry == new_entry
        and install_dir.is_dir()
        and compute_tree_sha256(install_dir) == source_digest
    ):
        return InstallResult(
            kind="skill",
            status="unchanged",
            item_id=skill_id,
            scope=scope,
            install_path=install_dir,
            config_path=config_path,
            sha256=source_digest,
            contract_kind=contract_kind,
            contract_path=(install_dir / contract_rel) if contract_rel else None,
            tier=tier_value,
        )

    updated_skills: list[dict[str, Any]] = []
    replaced = False
    for entry in existing_doc.skills:
        if entry.id == skill_id:
            updated_skills.append(new_entry.to_yaml_dict())
            replaced = True
        else:
            updated_skills.append(entry.to_yaml_dict())
    if not replaced:
        updated_skills.append(new_entry.to_yaml_dict())

    updated_doc = validate_config_document(
        {
            "schemaVersion": CONFIG_SCHEMA_VERSION,
            "plugins": [entry.to_yaml_dict() for entry in existing_doc.plugins],
            "skills": updated_skills,
            "settings": existing_doc.to_yaml_dict()["settings"],
        },
        source=config_path,
    )

    _atomic_install_dir_and_config(
        source_dir=resolved_source,
        install_dir=install_dir,
        config_path=config_path,
        updated_config=updated_doc,
    )

    return InstallResult(
        kind="skill",
        status="installed",
        item_id=skill_id,
        scope=scope,
        install_path=install_dir,
        config_path=config_path,
        sha256=source_digest,
        contract_kind=contract_kind,
        contract_path=(install_dir / contract_rel) if contract_rel else None,
        tier=tier_value,
    )
