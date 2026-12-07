"""Local DuckDB and Parquet EvalStoreAdapter implementation for Eval V1."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Self
from uuid import uuid4

import duckdb
from oap_contracts.canonical_json import jcs_serialize
from oap_contracts.ddl import apply_eval_v1_duckdb_ddl
from oap_eval.store import (
    EVAL_TABLE_SPECS,
    EVAL_V1_TABLES,
    EvalParquetError,
    EvalRow,
    EvalRunBatch,
    EvalStoreConflictError,
    EvalStoreError,
    EvalStoreIntegrityError,
    EvalTableName,
    EvalTableSpec,
    ParquetExportResult,
    SyncResult,
    TableSyncCounts,
    eval_values_equal,
    format_iso_date,
    format_utc_timestamp,
    get_table_spec,
    normalize_eval_row,
    validate_eval_batch,
)

_UpsertOutcome = Literal["inserted", "updated", "unchanged"]


def _sql_string_literal(value: str) -> str:
    """Quote value as a SQL single-quoted string literal."""
    return "'" + value.replace("'", "''") + "'"


def _order_by_key_clause(spec: EvalTableSpec) -> str:
    """Return a deterministic ORDER BY expression across spec.key_columns."""
    return ", ".join(
        f"COALESCE(CAST({col} AS VARCHAR), '')" for col in spec.key_columns
    )


def _to_storage_value(spec: EvalTableSpec, column: str, value: Any) -> Any:
    """Convert a validated EvalRow value to a DuckDB bind parameter."""
    if value is None:
        return None
    if column in spec.json_columns:
        return jcs_serialize(value)
    return value


def _to_filter_value(spec: EvalTableSpec, column: str, value: Any) -> Any:
    """Normalize a read_rows filter value for comparison against DuckDB storage."""
    if value is None:
        return None
    if column in spec.json_columns:
        return value if isinstance(value, str) else jcs_serialize(value)
    if column in spec.timestamp_columns:
        return format_utc_timestamp(value)
    if column in spec.date_columns:
        return format_iso_date(value)
    return value


def _record_to_eval_row(spec: EvalTableSpec, record: Sequence[Any]) -> EvalRow:
    """Convert a DuckDB result tuple into a normalized storage-neutral EvalRow."""
    raw = dict(zip(spec.columns, record, strict=True))
    return normalize_eval_row(spec.table_name, raw)


class LocalDuckDBEvalStore:
    """Local DuckDB and Parquet implementation of EvalStoreAdapter for Eval V1."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        if database_path == ":memory:":
            db_target = ":memory:"
            self._database_path: Path | None = None
        else:
            path = Path(database_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            db_target = str(path)
            self._database_path = path

        self._con = duckdb.connect(db_target)
        self._closed = False
        try:
            self._con.execute("SET TimeZone = 'UTC'")
            apply_eval_v1_duckdb_ddl(self._con)
        except Exception:
            self._con.close()
            self._closed = True
            raise

    @property
    def database_path(self) -> Path | None:
        """Return the DuckDB file path, or None for an in-memory store."""
        return self._database_path

    def _require_open(self) -> duckdb.DuckDBPyConnection:
        if self._closed:
            raise EvalStoreError("LocalDuckDBEvalStore connection is closed")
        return self._con

    def _rollback_quietly(self) -> None:
        try:
            self._con.rollback()
        except duckdb.Error:
            pass

    def close(self) -> None:
        """Close the underlying DuckDB connection."""
        if not self._closed:
            self._con.close()
            self._closed = True

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _upsert_row(
        self,
        con: duckdb.DuckDBPyConnection,
        spec: EvalTableSpec,
        row: EvalRow,
    ) -> _UpsertOutcome:
        col_list = ", ".join(spec.columns)
        where_clause = " AND ".join(
            f"{col} IS NOT DISTINCT FROM ?" for col in spec.key_columns
        )
        key_params = [
            _to_storage_value(spec, col, row[col]) for col in spec.key_columns
        ]

        existing_record = con.execute(
            f"SELECT {col_list} FROM {spec.table_name} WHERE {where_clause}",
            key_params,
        ).fetchone()

        if existing_record is not None:
            existing_row = _record_to_eval_row(spec, existing_record)
            key_tuple = tuple(row[col] for col in spec.key_columns)
            for col in spec.columns:
                if col not in spec.mutable_columns and not eval_values_equal(
                    existing_row[col], row[col]
                ):
                    raise EvalStoreConflictError(
                        table=spec.table_name,
                        column=col,
                        key=key_tuple,
                        existing_value=existing_row[col],
                        incoming_value=row[col],
                    )

            changed_mutable = [
                col
                for col in spec.columns
                if col in spec.mutable_columns
                and not eval_values_equal(existing_row[col], row[col])
            ]
            if not changed_mutable:
                return "unchanged"

            set_clause = ", ".join(f"{col} = ?" for col in changed_mutable)
            set_params = [
                _to_storage_value(spec, col, row[col]) for col in changed_mutable
            ]
            con.execute(
                f"UPDATE {spec.table_name} SET {set_clause} WHERE {where_clause}",
                set_params + key_params,
            )
            return "updated"

        src_select = ", ".join(f"? AS {col}" for col in spec.columns)
        on_clause = " AND ".join(
            f"t.{col} IS NOT DISTINCT FROM s.{col}" for col in spec.key_columns
        )
        insert_vals = ", ".join(f"s.{col}" for col in spec.columns)
        row_params = [_to_storage_value(spec, col, row[col]) for col in spec.columns]
        con.execute(
            f"MERGE INTO {spec.table_name} AS t "
            f"USING (SELECT {src_select}) AS s "
            f"ON {on_clause} "
            f"WHEN NOT MATCHED THEN INSERT ({col_list}) VALUES ({insert_vals})",
            row_params,
        )
        return "inserted"

    def sync_run(self, batch: EvalRunBatch) -> SyncResult:
        """Atomically validate and idempotently upsert a batch into all seven tables."""
        con = self._require_open()
        validated = validate_eval_batch(batch)

        con.begin()
        try:
            counts: dict[EvalTableName, TableSyncCounts] = {}
            for table in EVAL_V1_TABLES:
                spec = EVAL_TABLE_SPECS[table]
                inserted = 0
                updated = 0
                unchanged = 0
                for row in validated[table]:
                    outcome = self._upsert_row(con, spec, row)
                    if outcome == "inserted":
                        inserted += 1
                    elif outcome == "updated":
                        updated += 1
                    else:
                        unchanged += 1
                counts[table] = TableSyncCounts(
                    inserted=inserted,
                    updated=updated,
                    unchanged=unchanged,
                )
            con.commit()
        except BaseException as exc:
            self._rollback_quietly()
            if isinstance(exc, EvalStoreError):
                raise
            if isinstance(exc, duckdb.ConstraintException):
                raise EvalStoreIntegrityError(str(exc)) from exc
            if isinstance(exc, duckdb.Error):
                raise EvalStoreError(str(exc)) from exc
            raise

        return SyncResult(tables=counts)

    def read_rows(
        self,
        table: EvalTableName,
        *,
        filters: Mapping[str, Any] | None = None,
    ) -> list[EvalRow]:
        """Return normalized rows from table in deterministic key order."""
        con = self._require_open()
        spec = get_table_spec(table)
        col_list = ", ".join(spec.columns)
        order_expr = _order_by_key_clause(spec)

        where_parts: list[str] = []
        params: list[Any] = []
        if filters:
            valid_cols = set(spec.columns)
            for col, value in filters.items():
                if col not in valid_cols:
                    raise ValueError(
                        f"Unknown column {col!r} for table {spec.table_name}"
                    )
                where_parts.append(f"{col} IS NOT DISTINCT FROM ?")
                params.append(_to_filter_value(spec, col, value))

        where_sql = f" WHERE {' AND '.join(where_parts)}" if where_parts else ""
        records = con.execute(
            f"SELECT {col_list} FROM {spec.table_name}{where_sql} ORDER BY {order_expr}",
            params,
        ).fetchall()
        return [_record_to_eval_row(spec, record) for record in records]

    def table_counts(self) -> dict[EvalTableName, int]:
        """Return exact row counts for each of the seven Eval V1 tables."""
        con = self._require_open()
        counts: dict[EvalTableName, int] = {}
        for table in EVAL_V1_TABLES:
            row = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            counts[table] = int(row[0]) if row is not None else 0
        return counts

    def export_parquet(self, output_dir: Path) -> ParquetExportResult:
        """Atomically export all seven Eval V1 tables as deterministic Parquet files."""
        con = self._require_open()
        target_dir = Path(output_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        files: dict[EvalTableName, Path] = {}
        row_counts: dict[EvalTableName, int] = {}
        for table in EVAL_V1_TABLES:
            spec = EVAL_TABLE_SPECS[table]
            col_list = ", ".join(spec.columns)
            order_expr = _order_by_key_clause(spec)
            final_path = target_dir / f"{table}.parquet"
            tmp_path = target_dir / f".{table}.parquet.tmp.{os.getpid()}.{uuid4().hex}"
            try:
                con.execute(
                    f"COPY (SELECT {col_list} FROM {table} ORDER BY {order_expr}) "
                    f"TO {_sql_string_literal(str(tmp_path))} (FORMAT PARQUET)"
                )
                os.replace(tmp_path, final_path)
            except BaseException as exc:
                if tmp_path.exists():
                    tmp_path.unlink()
                if isinstance(exc, duckdb.Error):
                    raise EvalParquetError(
                        f"Failed to export {table} to {final_path}: {exc}"
                    ) from exc
                raise

            count_row = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            files[table] = final_path
            row_counts[table] = int(count_row[0]) if count_row is not None else 0

        return ParquetExportResult(
            output_dir=target_dir,
            files=files,
            row_counts=row_counts,
        )

    def import_parquet(self, input_dir: Path) -> SyncResult:
        """Atomically validate and idempotently import all seven Parquet files."""
        con = self._require_open()
        source_dir = Path(input_dir)
        if not source_dir.is_dir():
            raise EvalParquetError(f"Parquet input directory not found: {source_dir}")

        missing = [
            f"{table}.parquet"
            for table in EVAL_V1_TABLES
            if not (source_dir / f"{table}.parquet").is_file()
        ]
        if missing:
            raise EvalParquetError(
                f"Missing Parquet table file(s) in {source_dir}: {', '.join(missing)}"
            )

        loaded_tables: dict[EvalTableName, tuple[EvalRow, ...]] = {}
        for table in EVAL_V1_TABLES:
            spec = EVAL_TABLE_SPECS[table]
            parquet_path = source_dir / f"{table}.parquet"
            quoted_path = _sql_string_literal(str(parquet_path))
            try:
                described = con.execute(
                    f"DESCRIBE SELECT * FROM read_parquet({quoted_path})"
                ).fetchall()
            except duckdb.Error as exc:
                raise EvalParquetError(
                    f"Could not read Parquet schema from {parquet_path}: {exc}"
                ) from exc

            actual_cols = [str(row[0]) for row in described]
            expected_cols = list(spec.columns)
            if set(actual_cols) != set(expected_cols):
                missing_cols = sorted(set(expected_cols) - set(actual_cols))
                extra_cols = sorted(set(actual_cols) - set(expected_cols))
                raise EvalParquetError(
                    f"Parquet column mismatch for {table} in {parquet_path}: "
                    f"missing={missing_cols}, extra={extra_cols}"
                )

            col_list = ", ".join(spec.columns)
            order_expr = _order_by_key_clause(spec)
            try:
                records = con.execute(
                    f"SELECT {col_list} FROM read_parquet({quoted_path}) "
                    f"ORDER BY {order_expr}"
                ).fetchall()
            except duckdb.Error as exc:
                raise EvalParquetError(
                    f"Could not read Parquet rows from {parquet_path}: {exc}"
                ) from exc

            rows: list[EvalRow] = []
            for idx, record in enumerate(records):
                try:
                    rows.append(_record_to_eval_row(spec, record))
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    raise EvalParquetError(
                        f"Malformed Parquet cell in {table}[{idx}] ({parquet_path}): {exc}"
                    ) from exc
            loaded_tables[table] = tuple(rows)

        batch = EvalRunBatch(
            eval_tasks=loaded_tables["eval_tasks"],
            eval_configs=loaded_tables["eval_configs"],
            eval_runs=loaded_tables["eval_runs"],
            eval_trials=loaded_tables["eval_trials"],
            eval_grades=loaded_tables["eval_grades"],
            model_pricing_history=loaded_tables["model_pricing_history"],
            eval_summary_metrics=loaded_tables["eval_summary_metrics"],
        )
        return self.sync_run(batch)
