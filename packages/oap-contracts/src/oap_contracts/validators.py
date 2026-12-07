"""Draft 2020-12 JSON Schema, semantic, and Pydantic validators for Layer 4 contracts."""

from __future__ import annotations

import functools
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from pydantic import BaseModel
from pydantic import ValidationError as PydanticValidationError
from referencing import Registry, Resource

from oap_contracts.models.coding_agent import CodingAgentContract
from oap_contracts.models.domain_pack import DomainPackContract, PolicyRow

SCHEMA_FILENAMES: tuple[str, ...] = (
    "common-defs-v1.schema.json",
    "coding-agent-v1.schema.json",
    "domain-pack-v1.schema.json",
)
CODING_AGENT_SCHEMA_ID = (
    "https://schemas.oap.example/oap/v1/coding-agent-v1.schema.json"
)
DOMAIN_PACK_SCHEMA_ID = "https://schemas.oap.example/oap/v1/domain-pack-v1.schema.json"
POLICY_ROW_SCHEMA: dict[str, str] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$ref": f"{DOMAIN_PACK_SCHEMA_ID}#/$defs/PolicyRow",
}


class ContractLoadError(Exception):
    """Raised when a contract file cannot be read or parsed."""


@dataclass(frozen=True)
class ValidationIssue:
    kind: Literal["schema", "semantic", "model"]
    path: str
    validator_or_rule: str
    message: str


@dataclass(frozen=True)
class ValidationResult[ModelT: BaseModel]:
    valid: bool
    model: ModelT | None = None
    issues: tuple[ValidationIssue, ...] = ()


@functools.lru_cache(maxsize=1)
def _load_bundled_schema_docs() -> dict[str, dict[str, Any]]:
    schema_root = resources.files("oap_contracts.schemas")
    loaded: dict[str, dict[str, Any]] = {}
    for filename in SCHEMA_FILENAMES:
        raw = schema_root.joinpath(filename).read_text(encoding="utf-8")
        loaded[filename] = json.loads(raw)
    return loaded


def load_bundled_schemas() -> dict[str, dict[str, Any]]:
    """Return a copy of the bundled schema documents keyed by filename."""
    return {name: dict(doc) for name, doc in _load_bundled_schema_docs().items()}


@functools.lru_cache(maxsize=1)
def _schema_registry() -> Registry[Any]:
    pairs: list[tuple[str, Resource[Any]]] = []
    for doc in _load_bundled_schema_docs().values():
        schema_id = doc.get("$id")
        if isinstance(schema_id, str):
            pairs.append((schema_id, Resource.from_contents(doc)))
    return Registry().with_resources(pairs)


@functools.lru_cache(maxsize=4)
def _validator_for_schema(schema_key: str) -> Draft202012Validator:
    registry = _schema_registry()
    if schema_key == "policy-row":
        return Draft202012Validator(POLICY_ROW_SCHEMA, registry=registry)
    docs = _load_bundled_schema_docs()
    return Draft202012Validator(docs[schema_key], registry=registry)


def _load_document(data_or_path: Any) -> Any:
    if not isinstance(data_or_path, (str, os.PathLike)):
        return data_or_path

    path = Path(data_or_path)
    if not path.exists():
        raise ContractLoadError(f"file not found: {path}")
    if not path.is_file():
        raise ContractLoadError(f"path is not a file: {path}")

    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ContractLoadError(f"could not read {path}: {exc}") from exc

    if not raw.strip():
        raise ContractLoadError(f"empty contract document: {path}")

    if path.suffix.lower() == ".json":
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractLoadError(f"invalid JSON in {path}: {exc}") from exc

    try:
        return yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ContractLoadError(f"invalid YAML in {path}: {exc}") from exc


def _format_error_path(err: JsonSchemaValidationError) -> str:
    if not err.absolute_path:
        return "<root>"
    return ".".join(str(part) for part in err.absolute_path)


def _format_pydantic_loc(loc: tuple[str | int, ...]) -> str:
    if not loc:
        return "<root>"
    return ".".join(str(part) for part in loc)


def _check_posix_subpath(path_str: str, prefix: str) -> bool:
    if "\\" in path_str or path_str.startswith("/"):
        return False
    parts = PurePosixPath(path_str).parts
    return bool(parts) and parts[0] == prefix and ".." not in parts


def _check_coding_agent_semantics(data: Mapping[str, Any]) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    ids = [stage["id"] for stage in data["stages"]]
    if len(ids) != len(set(ids)):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="stages",
                validator_or_rule="unique_stage_ids",
                message=f"duplicate stage ids in {ids}",
            )
        )
    return issues


def _check_domain_pack_semantics(data: Mapping[str, Any]) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    owners = [value.strip().lower() for value in data["codeowners"].values()]
    if len(owners) != len(set(owners)):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="codeowners",
                validator_or_rule="distinct_codeowners",
                message=f"non-distinct normalized codeowners {owners}",
            )
        )

    gold_sets = data["goldSets"]
    if PurePosixPath(gold_sets["devJsonlPath"]) == PurePosixPath(
        gold_sets["lockedHoldoutJsonlPath"]
    ):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="goldSets",
                validator_or_rule="distinct_dev_and_holdout",
                message=(
                    f"devJsonlPath == lockedHoldoutJsonlPath "
                    f"({gold_sets['devJsonlPath']})"
                ),
            )
        )

    sop_ids = {sop["sopId"] for sop in data["sops"]}
    saga_ids = {saga["sagaId"] for saga in data["sagas"]}
    for index, row in enumerate(data["intents"]["policyRows"]):
        if row["sopId"] not in sop_ids:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path=f"intents.policyRows.{index}.sopId",
                    validator_or_rule="policy_row_refs_exist",
                    message=f"unknown sopId {row['sopId']!r}",
                )
            )
        if row["sagaId"] is not None and row["sagaId"] not in saga_ids:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path=f"intents.policyRows.{index}.sagaId",
                    validator_or_rule="policy_row_refs_exist",
                    message=f"unknown sagaId {row['sagaId']!r}",
                )
            )

    path_checks: list[tuple[str, str, str]] = [
        (
            "intents.confusionCostsPath",
            data["intents"]["confusionCostsPath"],
            "intents",
        ),
        ("goldSets.rubricPath", gold_sets["rubricPath"], "gold-sets"),
        ("goldSets.devJsonlPath", gold_sets["devJsonlPath"], "gold-sets"),
        (
            "goldSets.lockedHoldoutJsonlPath",
            gold_sets["lockedHoldoutJsonlPath"],
            "gold-sets",
        ),
        ("goldSets.kappaReportPath", gold_sets["kappaReportPath"], "gold-sets"),
    ]
    path_checks.extend(
        (f"sops.{index}.markdownPath", sop["markdownPath"], "sops")
        for index, sop in enumerate(data["sops"])
    )
    path_checks.extend(
        (f"connectors.{index}.manifestPath", conn["manifestPath"], "connectors")
        for index, conn in enumerate(data["connectors"])
    )
    path_checks.extend(
        (f"connectors.{index}.offlineMockPath", conn["offlineMockPath"], "connectors")
        for index, conn in enumerate(data["connectors"])
    )
    path_checks.extend(
        (f"sagas.{index}.writeIntentSchemaPath", saga["writeIntentSchemaPath"], "sagas")
        for index, saga in enumerate(data["sagas"])
    )
    for field_path, path_str, prefix in path_checks:
        if not _check_posix_subpath(path_str, prefix):
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path=field_path,
                    validator_or_rule="domain_path_containment",
                    message=f"path {path_str!r} escapes {prefix}/",
                )
            )

    return issues


def _validate_contract[ModelT: BaseModel](
    data_or_path: Any,
    *,
    schema_key: str,
    model_cls: type[ModelT],
    semantic_checker: Callable[[Mapping[str, Any]], list[ValidationIssue]] | None,
) -> ValidationResult[ModelT]:
    document = _load_document(data_or_path)
    validator = _validator_for_schema(schema_key)

    schema_errors = sorted(
        validator.iter_errors(document),
        key=lambda err: (_format_error_path(err), err.validator, err.message),
    )
    if schema_errors:
        issues = tuple(
            ValidationIssue(
                kind="schema",
                path=_format_error_path(err),
                validator_or_rule=err.validator,
                message=err.message,
            )
            for err in schema_errors
        )
        return ValidationResult(valid=False, model=None, issues=issues)

    if semantic_checker is not None:
        semantic_issues = semantic_checker(document)
        if semantic_issues:
            return ValidationResult(
                valid=False,
                model=None,
                issues=tuple(semantic_issues),
            )

    try:
        parsed = model_cls.model_validate(document)
    except PydanticValidationError as exc:
        model_issues = tuple(
            ValidationIssue(
                kind="model",
                path=_format_pydantic_loc(err["loc"]),
                validator_or_rule=err["type"],
                message=err["msg"],
            )
            for err in exc.errors()
        )
        return ValidationResult(valid=False, model=None, issues=model_issues)

    return ValidationResult(valid=True, model=parsed, issues=())


def validate_coding_agent(
    data_or_path: Mapping[str, Any] | str | Path,
) -> ValidationResult[CodingAgentContract]:
    """Validate a coding-agent contract document or file path."""
    return _validate_contract(
        data_or_path,
        schema_key="coding-agent-v1.schema.json",
        model_cls=CodingAgentContract,
        semantic_checker=_check_coding_agent_semantics,
    )


def validate_domain_pack(
    data_or_path: Mapping[str, Any] | str | Path,
) -> ValidationResult[DomainPackContract]:
    """Validate a domain-pack contract document or file path."""
    return _validate_contract(
        data_or_path,
        schema_key="domain-pack-v1.schema.json",
        model_cls=DomainPackContract,
        semantic_checker=_check_domain_pack_semantics,
    )


def validate_policy_row(
    data_or_path: Mapping[str, Any] | str | Path,
) -> ValidationResult[PolicyRow]:
    """Validate a standalone PolicyRow document or file path."""
    return _validate_contract(
        data_or_path,
        schema_key="policy-row",
        model_cls=PolicyRow,
        semantic_checker=None,
    )
