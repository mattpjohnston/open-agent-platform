"""Eval V1 DuckDB DDL idempotency, 2-pass FK replay, Parquet, and SQL CHECK tests."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import duckdb
import pytest
from oap_contracts.canonical_json import compute_canonical_trial_id
from oap_contracts.ddl import apply_eval_v1_duckdb_ddl, load_eval_v1_duckdb_ddl
from oap_contracts.validators import parse_utc_datetime

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"
TS_COLS = frozenset(
    {
        "created_at",
        "started_at",
        "finished_at",
        "graded_at",
        "effective_from",
        "effective_to",
    }
)
JSON_COLS = frozenset({"skills_json", "context_files_json", "mcp_servers_json"})
SUMMARY_MUTABLE = frozenset(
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
TABLE_SPECS: tuple[tuple[str, str, list[str], set[str]], ...] = (
    ("eval_tasks", "eval-tasks-row-v1", ["task_id", "task_version"], set()),
    ("eval_configs", "eval-configs-row-v1", ["config_id"], set()),
    ("eval_runs", "eval-runs-row-v1", ["run_id"], {"status", "finished_at"}),
    ("eval_trials", "eval-trials-row-v1", ["trial_id"], set()),
    ("eval_grades", "eval-grades-row-v1", ["grade_id"], set()),
    (
        "model_pricing_history",
        "model-pricing-history-row-v1",
        ["model_snapshot", "effective_from"],
        set(),
    ),
    (
        "eval_summary_metrics",
        "eval-summary-metrics-row-v1",
        [
            "run_id",
            "suite_id",
            "suite_version",
            "is_anchor_task",
            "domain_id",
            "config_id",
        ],
        set(SUMMARY_MUTABLE),
    ),
)


def _normalize_cell(val: Any, col_name: str) -> Any:
    if col_name.endswith("_json") and isinstance(val, str):
        return json.loads(val)
    if isinstance(val, datetime):
        return val.astimezone(UTC).isoformat()
    if col_name in TS_COLS and isinstance(val, str):
        return parse_utc_datetime(val).astimezone(UTC).isoformat()
    if isinstance(val, date):
        return val.isoformat()
    return val


def _fetch_sorted_rows(
    con: duckdb.DuckDBPyConnection,
    table_name: str,
    cols: list[str],
    key_cols: list[str],
) -> list[tuple[Any, ...]]:
    order_expr = ", ".join(f"COALESCE(CAST({k} AS VARCHAR), '')" for k in key_cols)
    raw_rows = con.execute(
        f"SELECT {', '.join(cols)} FROM {table_name} ORDER BY {order_expr}"
    ).fetchall()
    return [
        tuple(_normalize_cell(v, c) for v, c in zip(row, cols, strict=True))
        for row in raw_rows
    ]


def _merge_row(
    con: duckdb.DuckDBPyConnection,
    table_name: str,
    cols: list[str],
    vals: list[Any],
    key_cols: list[str],
    mutable_cols: set[str],
) -> str:
    where_clause = " AND ".join(f"{k} IS NOT DISTINCT FROM ?" for k in key_cols)
    key_vals = [vals[cols.index(k)] for k in key_cols]
    existing = con.execute(
        f"SELECT {', '.join(cols)} FROM {table_name} WHERE {where_clause}",
        key_vals,
    ).fetchone()
    if existing is not None:
        norm_existing = {
            c: _normalize_cell(v, c) for c, v in zip(cols, existing, strict=True)
        }
        norm_incoming = {
            c: _normalize_cell(v, c) for c, v in zip(cols, vals, strict=True)
        }
        for col in cols:
            if col not in mutable_cols and norm_existing[col] != norm_incoming[col]:
                raise ValueError(
                    f"Immutable column conflict on {table_name}.{col} for keys {key_vals}"
                )
        changed_mutable = [
            col
            for col in cols
            if col in mutable_cols and norm_existing[col] != norm_incoming[col]
        ]
        if not changed_mutable:
            return "unchanged"
        set_clause = ", ".join(f"{col} = ?" for col in changed_mutable)
        set_vals = [vals[cols.index(col)] for col in changed_mutable]
        con.execute(
            f"UPDATE {table_name} SET {set_clause} WHERE {where_clause}",
            set_vals + key_vals,
        )
        return "updated"

    src_select = ", ".join(f"? AS {col}" for col in cols)
    on_clause = " AND ".join(f"t.{k} IS NOT DISTINCT FROM s.{k}" for k in key_cols)
    col_list = ", ".join(cols)
    insert_vals = ", ".join(f"s.{col}" for col in cols)
    merge_sql = (
        f"MERGE INTO {table_name} AS t "
        f"USING (SELECT {src_select}) AS s "
        f"ON {on_clause} "
        f"WHEN NOT MATCHED THEN INSERT ({col_list}) VALUES ({insert_vals})"
    )
    con.execute(merge_sql, vals)
    return "inserted"


def _catalog_snapshot(
    con: duckdb.DuckDBPyConnection,
) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
    columns = con.execute(
        """
        SELECT table_name, column_name, data_type, is_nullable
        FROM information_schema.columns
        WHERE table_schema = 'main'
        ORDER BY table_name, ordinal_position
        """
    ).fetchall()
    indexes = con.execute(
        """
        SELECT index_name, table_name, is_unique, sql
        FROM duckdb_indexes()
        ORDER BY index_name
        """
    ).fetchall()
    return columns, indexes


def _load_fixture_payloads() -> list[
    tuple[str, list[str], list[str], set[str], list[list[Any]]]
]:
    loaded: list[tuple[str, list[str], list[str], set[str], list[list[Any]]]] = []
    for table_name, schema_name, key_cols, mutable_cols in TABLE_SPECS:
        valid_files = sorted((FIXTURES_ROOT / schema_name / "valid").glob("*.json"))
        rows_vals: list[list[Any]] = []
        cols: list[str] = []
        for vf in valid_files:
            row = json.loads(vf.read_text(encoding="utf-8"))
            cols = list(row.keys())
            vals = [json.dumps(row[c]) if c in JSON_COLS else row[c] for c in cols]
            rows_vals.append(vals)
        loaded.append((table_name, cols, key_cols, mutable_cols, rows_vals))
    return loaded


def test_eval_v1_ddl_applies_to_empty_duckdb_and_second_apply_is_noop() -> None:
    ddl_sql = load_eval_v1_duckdb_ddl()
    assert "auth_mode" in ddl_sql

    with duckdb.connect(":memory:") as con:
        apply_eval_v1_duckdb_ddl(con)
        first_columns, first_indexes = _catalog_snapshot(con)

        tables = sorted({row[0] for row in first_columns})
        assert tables == sorted(spec[0] for spec in TABLE_SPECS)
        assert len(first_columns) == 136
        assert any(
            row[0] == "eval_configs" and row[1] == "auth_mode" for row in first_columns
        )
        assert any(row[0] == "eval_summary_metrics_uniq_idx" for row in first_indexes)

        apply_eval_v1_duckdb_ddl(con)
        second_columns, second_indexes = _catalog_snapshot(con)
        assert second_columns == first_columns
        assert second_indexes == first_indexes


def test_eval_v1_duckdb_two_pass_fk_replay_and_parquet_roundtrip(
    tmp_path: Path,
) -> None:
    loaded_payloads = _load_fixture_payloads()
    with duckdb.connect(":memory:") as con:
        apply_eval_v1_duckdb_ddl(con)

        snapshots: dict[int, dict[str, list[tuple[Any, ...]]]] = {}
        for pass_no in (1, 2):
            for table_name, cols, key_cols, mutable_cols, rows_vals in loaded_payloads:
                for vals in rows_vals:
                    _merge_row(con, table_name, cols, vals, key_cols, mutable_cols)
            snapshots[pass_no] = {
                table_name: _fetch_sorted_rows(con, table_name, cols, key_cols)
                for table_name, cols, key_cols, _, _ in loaded_payloads
            }

        for table_name, cols, key_cols, _, rows_vals in loaded_payloads:
            pass1 = snapshots[1][table_name]
            pass2 = snapshots[2][table_name]
            assert len(pass1) == len(rows_vals)
            assert pass1 == pass2

            pq_file = tmp_path / f"{table_name}.parquet"
            con.execute(f"COPY {table_name} TO '{pq_file}' (FORMAT PARQUET)")
            order_expr = ", ".join(
                f"COALESCE(CAST({k} AS VARCHAR), '')" for k in key_cols
            )
            pq_raw = con.execute(
                f"SELECT {', '.join(cols)} FROM read_parquet('{pq_file}') "
                f"ORDER BY {order_expr}"
            ).fetchall()
            pq_rows = [
                tuple(_normalize_cell(v, c) for v, c in zip(row, cols, strict=True))
                for row in pq_raw
            ]
            assert pq_rows == pass2


def test_eval_v1_duckdb_ablation_arms_mutable_merges_and_sql_checks() -> None:
    loaded_payloads = _load_fixture_payloads()
    cfg_baseline = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "baseline-arm-local-docker.json"
        ).read_text(encoding="utf-8")
    )
    cfg_passive = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "passive-arm-local-docker.json"
        ).read_text(encoding="utf-8")
    )
    cfg_forced = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "forced-arm-local-docker.json"
        ).read_text(encoding="utf-8")
    )
    cfg_iter40 = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "passive-arm-max-iterations-40.json"
        ).read_text(encoding="utf-8")
    )
    cfg_out32k = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "passive-arm-max-output-tokens-32768.json"
        ).read_text(encoding="utf-8")
    )
    arm_cids = [
        cfg_baseline["config_id"],
        cfg_passive["config_id"],
        cfg_forced["config_id"],
        cfg_iter40["config_id"],
        cfg_out32k["config_id"],
    ]
    assert len(set(arm_cids)) == 5
    arm_tids = [
        compute_canonical_trial_id("run-20261206-0001", cid, "task-pr-review-001", 0)
        for cid in arm_cids
    ]
    assert len(set(arm_tids)) == 5

    run_base = json.loads(
        (FIXTURES_ROOT / "eval-runs-row-v1" / "valid" / "harbor-pr-run.json").read_text(
            encoding="utf-8"
        )
    )
    trial_pass = json.loads(
        (
            FIXTURES_ROOT / "eval-trials-row-v1" / "valid" / "passing-trial.json"
        ).read_text(encoding="utf-8")
    )
    sum_base = json.loads(
        (
            FIXTURES_ROOT
            / "eval-summary-metrics-row-v1"
            / "valid"
            / "suite-wide-null-domain-summary.json"
        ).read_text(encoding="utf-8")
    )
    base_price = json.loads(
        (
            FIXTURES_ROOT
            / "model-pricing-history-row-v1"
            / "semantic-invalid"
            / "effective-to-before-effective-from.json"
        ).read_text(encoding="utf-8")
    )

    with duckdb.connect(":memory:") as con:
        apply_eval_v1_duckdb_ddl(con)
        for table_name, cols, key_cols, mutable_cols, rows_vals in loaded_payloads:
            for vals in rows_vals:
                _merge_row(con, table_name, cols, vals, key_cols, mutable_cols)

        cfg_cols = list(cfg_passive.keys())
        cfg_conflict = dict(cfg_passive, model_snapshot="conflicting-snapshot")
        cfg_conflict_vals = [
            json.dumps(cfg_conflict[c]) if c in JSON_COLS else cfg_conflict[c]
            for c in cfg_cols
        ]
        with pytest.raises(ValueError, match="Immutable column conflict"):
            _merge_row(
                con, "eval_configs", cfg_cols, cfg_conflict_vals, ["config_id"], set()
            )

        rcols = list(run_base.keys())
        run_running = dict(
            run_base, run_id="run-mutable-test", status="running", finished_at=None
        )
        st1 = _merge_row(
            con,
            "eval_runs",
            rcols,
            [run_running[c] for c in rcols],
            ["run_id"],
            {"status", "finished_at"},
        )
        tcols = list(trial_pass.keys())
        child_tid = compute_canonical_trial_id(
            "run-mutable-test", cfg_passive["config_id"], trial_pass["task_id"], 0
        )
        child_trial = dict(trial_pass, run_id="run-mutable-test", trial_id=child_tid)
        _merge_row(
            con,
            "eval_trials",
            tcols,
            [child_trial[c] for c in tcols],
            ["trial_id"],
            set(),
        )
        run_done = dict(
            run_running, status="completed", finished_at="2026-12-06T12:25:00Z"
        )
        st2 = _merge_row(
            con,
            "eval_runs",
            rcols,
            [run_done[c] for c in rcols],
            ["run_id"],
            {"status", "finished_at"},
        )
        persisted = con.execute(
            "SELECT status FROM eval_runs WHERE run_id = 'run-mutable-test'"
        ).fetchone()
        assert st1 == "inserted"
        assert st2 == "updated"
        assert persisted == ("completed",)

        scols = list(sum_base.keys())
        sum_changed = dict(sum_base, avg_patch_bloat_ratio=1.25)
        st_sum = _merge_row(
            con,
            "eval_summary_metrics",
            scols,
            [sum_changed[c] for c in scols],
            [
                "run_id",
                "suite_id",
                "suite_version",
                "is_anchor_task",
                "domain_id",
                "config_id",
            ],
            set(SUMMARY_MUTABLE),
        )
        bloat_row = con.execute(
            "SELECT avg_patch_bloat_ratio FROM eval_summary_metrics "
            "WHERE run_id = ? AND domain_id IS NULL",
            [sum_base["run_id"]],
        ).fetchone()
        assert st_sum == "updated"
        assert bloat_row is not None
        assert abs(bloat_row[0] - 1.25) < 1e-9

        pcols = list(base_price.keys())
        p_sql = (
            f"INSERT INTO model_pricing_history ({', '.join(pcols)}) "
            f"VALUES ({', '.join(['?'] * len(pcols))})"
        )
        for snap, end_ts in (
            ("check-test-reversed", "2026-09-01T00:00:00Z"),
            ("check-test-equal", base_price["effective_from"]),
        ):
            bad_price = dict(base_price, model_snapshot=snap, effective_to=end_ts)
            with pytest.raises(
                duckdb.ConstraintException, match="effective_to > effective_from"
            ):
                con.execute(p_sql, [bad_price[c] for c in pcols])
        valid_closed = dict(
            base_price,
            model_snapshot="check-test-later",
            effective_to="2027-01-01T00:00:00Z",
        )
        con.execute(p_sql, [valid_closed[c] for c in pcols])

        bad_net = dict(cfg_passive, config_id="0" * 64, network_mode="private_vpc")
        with pytest.raises(duckdb.ConstraintException, match="CHECK constraint failed"):
            con.execute(
                f"INSERT INTO eval_configs ({', '.join(cfg_cols)}) "
                f"VALUES ({', '.join(['?'] * len(cfg_cols))})",
                [
                    json.dumps(bad_net[c]) if c in JSON_COLS else bad_net[c]
                    for c in cfg_cols
                ],
            )

        bad_dom = dict(sum_base, suite_id="check-test-empty-domain", domain_id="")
        with pytest.raises(duckdb.ConstraintException, match="CHECK constraint failed"):
            con.execute(
                f"INSERT INTO eval_summary_metrics ({', '.join(scols)}) "
                f"VALUES ({', '.join(['?'] * len(scols))})",
                [bad_dom[c] for c in scols],
            )
