"""Draft 2020-12 JSON Schema, semantic, and Pydantic validators for OAP contracts."""

from __future__ import annotations

import functools
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from pydantic import BaseModel
from pydantic import ValidationError as PydanticValidationError
from referencing import Registry, Resource

from oap_contracts.canonical_json import (
    compute_canonical_trial_id,
    compute_eval_config_id,
    compute_run_config_id,
)
from oap_contracts.models.coding_agent import CodingAgentContract
from oap_contracts.models.domain_pack import DomainPackContract, PolicyRow

CONTRACT_SCHEMA_NAMES: tuple[str, ...] = (
    "allowed-mcp-servers-v1",
    "audit-record-v1",
    "coding-agent-v1",
    "domain-pack-v1",
    "eval-configs-row-v1",
    "eval-grades-row-v1",
    "eval-runs-row-v1",
    "eval-summary-metrics-row-v1",
    "eval-tasks-row-v1",
    "eval-trials-row-v1",
    "model-gateway-invoke-v1",
    "model-pricing-history-row-v1",
    "orchestrator-start-v1",
    "otel-span-attributes-v1",
    "run-record-v1",
    "sandbox-spec-v1",
    "tool-call-request-v1",
    "write-intent-v1",
)
SCHEMA_FILENAMES: tuple[str, ...] = (
    "common-defs-v1.schema.json",
    *(f"{name}.schema.json" for name in CONTRACT_SCHEMA_NAMES),
)
CODING_AGENT_SCHEMA_ID = (
    "https://schemas.oap.example/oap/v1/coding-agent-v1.schema.json"
)
DOMAIN_PACK_SCHEMA_ID = "https://schemas.oap.example/oap/v1/domain-pack-v1.schema.json"
POLICY_ROW_SCHEMA: dict[str, str] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$ref": f"{DOMAIN_PACK_SCHEMA_ID}#/$defs/PolicyRow",
}

_DATETIME_FIELDS: tuple[str, ...] = (
    "created_at",
    "started_at",
    "finished_at",
    "graded_at",
    "effective_from",
    "effective_to",
    "startedAtIso",
    "finishedAtIso",
    "recordedAtIso",
)


class ContractLoadError(Exception):
    """Raised when a contract file cannot be read or parsed."""


@dataclass(frozen=True)
class ValidationIssue:
    kind: Literal["schema", "semantic", "model"]
    path: str
    validator_or_rule: str
    message: str


@dataclass(frozen=True)
class ValidationResult[ModelT]:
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


@functools.lru_cache(maxsize=32)
def _validator_for_schema(schema_key: str) -> Draft202012Validator:
    registry = _schema_registry()
    if schema_key == "policy-row":
        return Draft202012Validator(POLICY_ROW_SCHEMA, registry=registry)
    docs = _load_bundled_schema_docs()
    if schema_key not in docs:
        raise ValueError(f"Unknown contract schema: {schema_key!r}")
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


def parse_utc_datetime(value: str) -> datetime:
    """Parse an RFC 3339 UTC timestamp ending in Z."""
    return datetime.fromisoformat(value)


def _check_calendar_dates(
    data: Mapping[str, Any],
) -> tuple[list[ValidationIssue], dict[str, datetime]]:
    issues: list[ValidationIssue] = []
    parsed_dts: dict[str, datetime] = {}
    for field in _DATETIME_FIELDS:
        val = data.get(field)
        if isinstance(val, str):
            try:
                parsed_dts[field] = parse_utc_datetime(val)
            except ValueError as exc:
                issues.append(
                    ValidationIssue(
                        kind="semantic",
                        path=field,
                        validator_or_rule="valid_calendar_dates",
                        message=f"{field}={val!r}: {exc}",
                    )
                )
    suite_date = data.get("suite_date")
    if isinstance(suite_date, str):
        try:
            date.fromisoformat(suite_date)
        except ValueError as exc:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="suite_date",
                    validator_or_rule="valid_calendar_dates",
                    message=f"suite_date={suite_date!r}: {exc}",
                )
            )
    if (
        "started_at" in parsed_dts
        and "finished_at" in parsed_dts
        and parsed_dts["finished_at"] < parsed_dts["started_at"]
    ):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="finished_at",
                validator_or_rule="valid_calendar_dates",
                message="finished_at precedes started_at",
            )
        )
    if (
        "startedAtIso" in parsed_dts
        and "finishedAtIso" in parsed_dts
        and parsed_dts["finishedAtIso"] < parsed_dts["startedAtIso"]
    ):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="finishedAtIso",
                validator_or_rule="valid_calendar_dates",
                message="finishedAtIso precedes startedAtIso",
            )
        )
    return issues, parsed_dts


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


def _check_allowed_mcp_servers_semantics(
    data: Mapping[str, Any],
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    names = [server["serverName"] for server in data["servers"]]
    if len(names) != len(set(names)):
        issues.append(
            ValidationIssue(
                kind="semantic",
                path="servers",
                validator_or_rule="unique_server_names",
                message=f"duplicate serverName values in {names}",
            )
        )
    for srv_idx, srv in enumerate(data["servers"]):
        tool_names = [tool["toolName"] for tool in srv["tools"]]
        if len(tool_names) != len(set(tool_names)):
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path=f"servers.{srv_idx}.tools",
                    validator_or_rule="unique_tool_names_per_server",
                    message=(
                        f"duplicate toolName in server {srv['serverName']}: "
                        f"{tool_names}"
                    ),
                )
            )
        for tool_idx, tool in enumerate(srv["tools"]):
            norm_approvers = [a.strip().lower() for a in tool["appSecApprovers"]]
            if len(norm_approvers) != len(set(norm_approvers)) or (
                tool["mode"] == "interactive_write" and len(set(norm_approvers)) < 2
            ):
                issues.append(
                    ValidationIssue(
                        kind="semantic",
                        path=f"servers.{srv_idx}.tools.{tool_idx}.appSecApprovers",
                        validator_or_rule="distinct_normalized_approvers",
                        message=(
                            f"server {srv['serverName']} tool {tool['toolName']} has "
                            f"non-distinct normalized approvers "
                            f"{tool['appSecApprovers']}"
                        ),
                    )
                )
    return issues


def check_semantic_invariants(
    schema_name: str,
    data: Mapping[str, Any],
) -> list[ValidationIssue]:
    """Enforce cross-field, canonical-digest, real-calendar, and uniqueness invariants."""
    issues, parsed_dts = _check_calendar_dates(data)

    if schema_name == "eval-trials-row-v1":
        expected = compute_canonical_trial_id(
            data["run_id"], data["config_id"], data["task_id"], data["trial_index"]
        )
        if data["trial_id"] != expected:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="trial_id",
                    validator_or_rule="trial_id_sha256",
                    message=(
                        f"trial_id {data['trial_id']} != canonical "
                        f"sha256(run_id|config_id|task_id|int(trial_index)) {expected}"
                    ),
                )
            )
    elif schema_name == "eval-configs-row-v1":
        expected = compute_eval_config_id(data)
        if data["config_id"] != expected:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="config_id",
                    validator_or_rule="config_id_sha256",
                    message=(
                        f"config_id {data['config_id']} != unified 25-field "
                        f"RFC 8785 digest {expected}"
                    ),
                )
            )
    elif schema_name == "run-record-v1":
        cfg = data["config"]
        expected = compute_run_config_id(cfg)
        if cfg["configId"] != expected:
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="config.configId",
                    validator_or_rule="config_id_sha256",
                    message=(
                        f"config.configId {cfg['configId']} != unified 25-field "
                        f"RFC 8785 digest {expected}"
                    ),
                )
            )
    elif schema_name == "model-pricing-history-row-v1":
        if (
            "effective_from" in parsed_dts
            and "effective_to" in parsed_dts
            and not (parsed_dts["effective_to"] > parsed_dts["effective_from"])
        ):
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="effective_to",
                    validator_or_rule="effective_to_after_effective_from",
                    message=(
                        f"effective_to ({data['effective_to']}) <= "
                        f"effective_from ({data['effective_from']})"
                    ),
                )
            )
    elif schema_name == "eval-summary-metrics-row-v1":
        if (
            data["ci95_low"] is not None
            and data["ci95_high"] is not None
            and data["ci95_low"] > data["ci95_high"]
        ):
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="ci95_low",
                    validator_or_rule="valid_ci_intervals",
                    message=(
                        f"ci95_low ({data['ci95_low']}) > ci95_high ({data['ci95_high']})"
                    ),
                )
            )
        if (
            data["ppi_ci_low"] is not None
            and data["ppi_ci_high"] is not None
            and data["ppi_ci_low"] > data["ppi_ci_high"]
        ):
            issues.append(
                ValidationIssue(
                    kind="semantic",
                    path="ppi_ci_low",
                    validator_or_rule="valid_ci_intervals",
                    message=(
                        f"ppi_ci_low ({data['ppi_ci_low']}) > "
                        f"ppi_ci_high ({data['ppi_ci_high']})"
                    ),
                )
            )
    elif schema_name == "coding-agent-v1":
        issues.extend(_check_coding_agent_semantics(data))
    elif schema_name == "domain-pack-v1":
        issues.extend(_check_domain_pack_semantics(data))
    elif schema_name == "allowed-mcp-servers-v1":
        issues.extend(_check_allowed_mcp_servers_semantics(data))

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


def validate_contract(
    schema_name: str,
    data_or_path: Mapping[str, Any] | str | Path,
) -> ValidationResult[Any]:
    """Validate any bundled OAP contract schema (Draft 2020-12 + semantic invariants)."""
    normalized = schema_name.removesuffix(".schema.json")
    if normalized == "coding-agent-v1":
        return validate_coding_agent(data_or_path)
    if normalized == "domain-pack-v1":
        return validate_domain_pack(data_or_path)
    if normalized not in CONTRACT_SCHEMA_NAMES:
        raise ValueError(f"Unknown contract schema: {schema_name!r}")

    document = _load_document(data_or_path)
    validator = _validator_for_schema(f"{normalized}.schema.json")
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

    semantic_issues = check_semantic_invariants(normalized, document)
    if semantic_issues:
        return ValidationResult(
            valid=False,
            model=None,
            issues=tuple(semantic_issues),
        )

    return ValidationResult(valid=True, model=document, issues=())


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
