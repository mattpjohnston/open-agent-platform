"""Cross-package contract conformance checks for Slice P1-12b."""

from __future__ import annotations

import duckdb
from oap_contracts import (
    CONTRACT_SCHEMA_NAMES,
    apply_eval_v1_duckdb_ddl,
    load_bundled_schemas,
)
from oap_contracts.ts_codegen import DEFAULT_OUT_DIR, check_generated_files

EVAL_TABLE_TO_SCHEMA: tuple[tuple[str, str], ...] = (
    ("eval_tasks", "eval-tasks-row-v1.schema.json"),
    ("eval_configs", "eval-configs-row-v1.schema.json"),
    ("eval_runs", "eval-runs-row-v1.schema.json"),
    ("eval_trials", "eval-trials-row-v1.schema.json"),
    ("eval_grades", "eval-grades-row-v1.schema.json"),
    ("model_pricing_history", "model-pricing-history-row-v1.schema.json"),
    ("eval_summary_metrics", "eval-summary-metrics-row-v1.schema.json"),
)


def test_all_18_contract_schemas_have_unique_ids_and_clean_ts_types() -> None:
    schemas = load_bundled_schemas()
    ids = [doc["$id"] for doc in schemas.values()]
    assert len(ids) == len(set(ids)) == 19

    for name in CONTRACT_SCHEMA_NAMES:
        filename = f"{name}.schema.json"
        assert filename in schemas
        assert schemas[filename]["$id"].endswith(f"/{filename}")

    auth_mode_enum = schemas["run-record-v1.schema.json"]["$defs"]["AuthMode"]["enum"]
    assert auth_mode_enum == ["gateway_api", "vendor_seat"]
    assert check_generated_files(DEFAULT_OUT_DIR) == []


def test_eval_v1_duckdb_columns_match_row_schemas_verbatim() -> None:
    schemas = load_bundled_schemas()
    with duckdb.connect(":memory:") as con:
        apply_eval_v1_duckdb_ddl(con)
        apply_eval_v1_duckdb_ddl(con)

        for table_name, schema_filename in EVAL_TABLE_TO_SCHEMA:
            sql_cols = [
                row[0]
                for row in con.execute(
                    """
                    SELECT column_name
                    FROM information_schema.columns
                    WHERE table_schema = 'main' AND table_name = ?
                    ORDER BY ordinal_position
                    """,
                    [table_name],
                ).fetchall()
            ]
            schema_cols = list(schemas[schema_filename]["properties"].keys())
            assert sql_cols == schema_cols, (
                f"Column drift between DuckDB {table_name} and {schema_filename}"
            )
