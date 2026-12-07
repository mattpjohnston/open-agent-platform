"""Storage-neutral Eval V1 store interface, table metadata, and boundary validation."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Protocol, Self, runtime_checkable

from oap_contracts.canonical_json import (
    compute_canonical_trial_id,
    compute_eval_config_id,
)
from oap_contracts.validators import (
    ValidationIssue,
    load_bundled_schemas,
    parse_utc_datetime,
    validate_contract,
)

EvalTableName = Literal[
    "eval_tasks",
    "eval_configs",
    "eval_runs",
    "eval_trials",
    "eval_grades",
    "model_pricing_history",
    "eval_summary_metrics",
]

EvalRow = dict[str, Any]

EVAL_V1_TABLES: tuple[EvalTableName, ...] = (
    "eval_tasks",
    "eval_configs",
    "eval_runs",
    "eval_trials",
    "eval_grades",
    "model_pricing_history",
    "eval_summary_metrics",
)

_SUMMARY_MUTABLE_COLUMNS: frozenset[str] = frozenset(
    {
        "n_tasks",
        "operational_pass_at_1",
        "operational_pass_pow_3",
        "ci95_low",
        "ci95_high",
        "infra_crash_rate",
        "false_done_rate",
        "as_run_cpvs_usd",
        "constant_rate_cpvs_usd",
        "rg_corrected_rate",
        "ppi_ci_low",
        "ppi_ci_high",
        "expected_error_cost_per_1k_usd",
        "cross_model_skill_delta",
        "avg_patch_bloat_ratio",
    }
)

_QUOTED_FIELD_RE = re.compile(r"'([^']+)'")


@dataclass(frozen=True)
class EvalTableSpec:
    """Canonical schema, identity key, mutability, and column type metadata for one Eval V1 table."""

    table_name: EvalTableName
    schema_name: str
    columns: tuple[str, ...]
    key_columns: tuple[str, ...]
    mutable_columns: frozenset[str] = frozenset()
    json_columns: frozenset[str] = frozenset()
    timestamp_columns: frozenset[str] = frozenset()
    date_columns: frozenset[str] = frozenset()
    list_columns: frozenset[str] = frozenset()


def _build_table_specs() -> dict[EvalTableName, EvalTableSpec]:
    schemas = load_bundled_schemas()
    definitions: tuple[
        tuple[
            EvalTableName,
            str,
            tuple[str, ...],
            frozenset[str],
            frozenset[str],
            frozenset[str],
            frozenset[str],
            frozenset[str],
        ],
        ...,
    ] = (
        (
            "eval_tasks",
            "eval-tasks-row-v1",
            ("task_id", "task_version"),
            frozenset(),
            frozenset(),
            frozenset({"created_at"}),
            frozenset(),
            frozenset(),
        ),
        (
            "eval_configs",
            "eval-configs-row-v1",
            ("config_id",),
            frozenset(),
            frozenset({"skills_json", "context_files_json", "mcp_servers_json"}),
            frozenset(),
            frozenset(),
            frozenset(),
        ),
        (
            "eval_runs",
            "eval-runs-row-v1",
            ("run_id",),
            frozenset({"status", "finished_at"}),
            frozenset(),
            frozenset({"started_at", "finished_at"}),
            frozenset(),
            frozenset(),
        ),
        (
            "eval_trials",
            "eval-trials-row-v1",
            ("trial_id",),
            frozenset(),
            frozenset(),
            frozenset({"created_at"}),
            frozenset({"suite_date"}),
            frozenset({"triggered_skills"}),
        ),
        (
            "eval_grades",
            "eval-grades-row-v1",
            ("grade_id",),
            frozenset(),
            frozenset(),
            frozenset({"graded_at"}),
            frozenset(),
            frozenset(),
        ),
        (
            "model_pricing_history",
            "model-pricing-history-row-v1",
            ("model_snapshot", "effective_from"),
            frozenset(),
            frozenset(),
            frozenset({"effective_from", "effective_to"}),
            frozenset(),
            frozenset(),
        ),
        (
            "eval_summary_metrics",
            "eval-summary-metrics-row-v1",
            (
                "run_id",
                "suite_id",
                "suite_version",
                "is_anchor_task",
                "domain_id",
                "config_id",
            ),
            _SUMMARY_MUTABLE_COLUMNS,
            frozenset(),
            frozenset(),
            frozenset(),
            frozenset(),
        ),
    )

    specs: dict[EvalTableName, EvalTableSpec] = {}
    for (
        table_name,
        schema_name,
        key_columns,
        mutable_columns,
        json_columns,
        timestamp_columns,
        date_columns,
        list_columns,
    ) in definitions:
        schema_doc = schemas[f"{schema_name}.schema.json"]
        columns = tuple(schema_doc["properties"].keys())
        specs[table_name] = EvalTableSpec(
            table_name=table_name,
            schema_name=schema_name,
            columns=columns,
            key_columns=key_columns,
            mutable_columns=mutable_columns,
            json_columns=json_columns,
            timestamp_columns=timestamp_columns,
            date_columns=date_columns,
            list_columns=list_columns,
        )
    return specs


EVAL_TABLE_SPECS: Mapping[EvalTableName, EvalTableSpec] = _build_table_specs()
_TABLE_SPECS_BY_NAME: dict[str, EvalTableSpec] = dict(EVAL_TABLE_SPECS)


class EvalStoreError(Exception):
    """Base error for Eval V1 store operations."""


class EvalRowValidationError(EvalStoreError):
    """Raised when a row fails Eval V1 JSON Schema or semantic contract validation."""

    def __init__(
        self,
        *,
        table: EvalTableName,
        row_index: int,
        field: str,
        rule: str,
        message: str,
        issues: tuple[ValidationIssue, ...] = (),
    ) -> None:
        self.table = table
        self.row_index = row_index
        self.field = field
        self.rule = rule
        self.issues = issues
        super().__init__(
            f"Validation failed for {table}[{row_index}].{field} ({rule}): {message}"
        )


class EvalStoreConflictError(EvalStoreError):
    """Raised when an incoming row conflicts with an immutable column of an existing key."""

    def __init__(
        self,
        *,
        table: EvalTableName,
        column: str,
        key: tuple[Any, ...],
        existing_value: Any,
        incoming_value: Any,
    ) -> None:
        self.table = table
        self.column = column
        self.key = key
        self.existing_value = existing_value
        self.incoming_value = incoming_value
        super().__init__(
            f"Immutable column conflict on {table}.{column} for key {key!r}: "
            f"existing={existing_value!r}, incoming={incoming_value!r}"
        )


class EvalStoreIntegrityError(EvalStoreError):
    """Raised when a referential integrity or storage constraint prevents a sync."""


class EvalParquetError(EvalStoreError):
    """Raised when a Parquet export or import directory or file is invalid."""


@dataclass(frozen=True)
class EvalRunBatch:
    """Atomic batch of Eval V1 rows across any subset of the seven canonical tables."""

    eval_tasks: tuple[Mapping[str, Any], ...] = ()
    eval_configs: tuple[Mapping[str, Any], ...] = ()
    eval_runs: tuple[Mapping[str, Any], ...] = ()
    eval_trials: tuple[Mapping[str, Any], ...] = ()
    eval_grades: tuple[Mapping[str, Any], ...] = ()
    model_pricing_history: tuple[Mapping[str, Any], ...] = ()
    eval_summary_metrics: tuple[Mapping[str, Any], ...] = ()

    def rows_for(self, table: EvalTableName) -> tuple[Mapping[str, Any], ...]:
        """Return the incoming rows for table."""
        return getattr(self, table)


@dataclass(frozen=True)
class TableSyncCounts:
    """Per-table outcome counts for a single sync operation."""

    inserted: int = 0
    updated: int = 0
    unchanged: int = 0


@dataclass(frozen=True)
class SyncResult:
    """Summary of an atomic sync or Parquet import across all seven Eval V1 tables."""

    tables: Mapping[EvalTableName, TableSyncCounts]

    @property
    def total_inserted(self) -> int:
        return sum(counts.inserted for counts in self.tables.values())

    @property
    def total_updated(self) -> int:
        return sum(counts.updated for counts in self.tables.values())

    @property
    def total_unchanged(self) -> int:
        return sum(counts.unchanged for counts in self.tables.values())


@dataclass(frozen=True)
class ParquetExportResult:
    """Summary of an atomic Parquet export covering all seven Eval V1 tables."""

    output_dir: Path
    files: Mapping[EvalTableName, Path]
    row_counts: Mapping[EvalTableName, int]


def get_table_spec(table: str) -> EvalTableSpec:
    """Return the EvalTableSpec for table, rejecting unknown table names."""
    spec = _TABLE_SPECS_BY_NAME.get(table)
    if spec is None:
        raise ValueError(
            f"Unknown Eval V1 table {table!r}; expected one of {EVAL_V1_TABLES}"
        )
    return spec


def format_utc_timestamp(value: datetime | str) -> str:
    """Normalize a UTC timestamp string or aware datetime to RFC 3339 Z format."""
    dt = parse_utc_datetime(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        raise ValueError(f"Expected timezone-aware datetime, got naive {value!r}")
    utc_dt = dt.astimezone(UTC)
    base = utc_dt.strftime("%Y-%m-%dT%H:%M:%S")
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z"
    return f"{base}Z"


def format_iso_date(value: date | str) -> str:
    """Normalize a date or ISO date string to YYYY-MM-DD."""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return date.fromisoformat(value).isoformat()


def normalize_eval_row(table: EvalTableName, row: Mapping[str, Any]) -> EvalRow:
    """Normalize storage or incoming values into canonical JSON-compatible Eval V1 row shape."""
    spec = get_table_spec(table)
    normalized: EvalRow = {}
    for col in spec.columns:
        val = row[col]
        if val is None:
            normalized[col] = None
        elif col in spec.json_columns:
            parsed = json.loads(val) if isinstance(val, str) else val
            normalized[col] = copy.deepcopy(parsed)
        elif col in spec.timestamp_columns:
            normalized[col] = format_utc_timestamp(val)
        elif col in spec.date_columns:
            normalized[col] = format_iso_date(val)
        elif col in spec.list_columns:
            normalized[col] = list(val)
        else:
            normalized[col] = copy.deepcopy(val)
    return normalized


def eval_values_equal(left: Any, right: Any) -> bool:
    """Compare two normalized Eval V1 cell values without conflating bool and int."""
    if left is None or right is None:
        return left is right
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return float(left) == float(right)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            eval_values_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            eval_values_equal(left[k], right[k]) for k in left
        )
    return bool(left == right)


def with_canonical_config_id(row: Mapping[str, Any]) -> EvalRow:
    """Return a copy of an eval_configs mapping with config_id computed via RFC 8785 JCS."""
    updated = copy.deepcopy(dict(row))
    updated["config_id"] = compute_eval_config_id(updated)
    return updated


def with_canonical_trial_id(row: Mapping[str, Any]) -> EvalRow:
    """Return a copy of an eval_trials mapping with trial_id computed via canonical SHA-256."""
    updated = copy.deepcopy(dict(row))
    updated["trial_id"] = compute_canonical_trial_id(
        updated["run_id"],
        updated["config_id"],
        updated["task_id"],
        updated["trial_index"],
    )
    return updated


def _extract_issue_field(issue: ValidationIssue) -> str:
    if issue.path != "<root>":
        return issue.path
    if issue.validator_or_rule in {"required", "additionalProperties"}:
        match = _QUOTED_FIELD_RE.search(issue.message)
        if match is not None:
            return match.group(1)
    return issue.path


def validate_eval_row(
    table: EvalTableName,
    row: Mapping[str, Any],
    *,
    row_index: int = 0,
) -> EvalRow:
    """Validate one row against its bundled Eval V1 schema and semantic invariants."""
    spec = get_table_spec(table)
    if not isinstance(row, Mapping):
        raise EvalRowValidationError(
            table=table,
            row_index=row_index,
            field="<root>",
            rule="type",
            message=f"expected mapping row, got {type(row).__name__}",
        )

    payload = dict(row)
    result = validate_contract(spec.schema_name, payload)
    if not result.valid:
        primary = result.issues[0]
        field = _extract_issue_field(primary)
        raise EvalRowValidationError(
            table=table,
            row_index=row_index,
            field=field,
            rule=primary.validator_or_rule,
            message=primary.message,
            issues=result.issues,
        )

    return normalize_eval_row(table, payload)


def validate_eval_batch(
    batch: EvalRunBatch,
) -> dict[EvalTableName, tuple[EvalRow, ...]]:
    """Validate every row across all seven tables before any storage write begins."""
    validated: dict[EvalTableName, tuple[EvalRow, ...]] = {}
    for table in EVAL_V1_TABLES:
        raw_rows = batch.rows_for(table)
        validated[table] = tuple(
            validate_eval_row(table, row, row_index=index)
            for index, row in enumerate(raw_rows)
        )
    return validated


@runtime_checkable
class EvalStoreAdapter(Protocol):
    """Storage-neutral adapter interface for Eval V1 longitudinal run history."""

    def sync_run(self, batch: EvalRunBatch) -> SyncResult:
        """Atomically validate and idempotently upsert a batch into the seven Eval V1 tables."""
        ...

    def read_rows(
        self,
        table: EvalTableName,
        *,
        filters: Mapping[str, Any] | None = None,
    ) -> list[EvalRow]:
        """Return normalized rows from table in deterministic key order."""
        ...

    def table_counts(self) -> dict[EvalTableName, int]:
        """Return exact row counts for all seven Eval V1 tables."""
        ...

    def export_parquet(self, output_dir: Path) -> ParquetExportResult:
        """Atomically export all seven Eval V1 tables to Parquet files in output_dir."""
        ...

    def import_parquet(self, input_dir: Path) -> SyncResult:
        """Atomically validate and idempotently import all seven Parquet tables from input_dir."""
        ...

    def close(self) -> None:
        """Close underlying storage resources."""
        ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...
