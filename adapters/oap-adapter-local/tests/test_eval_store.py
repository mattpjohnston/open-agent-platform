"""Unit tests for LocalDuckDBEvalStore persistence, Parquet edge cases, and error boundaries."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import duckdb
import pytest
from oap_adapter_local.eval_store import LocalDuckDBEvalStore
from oap_eval import (
    EVAL_V1_TABLES,
    EvalParquetError,
    EvalRowValidationError,
    EvalRunBatch,
    EvalStoreConflictError,
    EvalStoreError,
    with_canonical_trial_id,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_ROOT = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block socket creation so adapter tests prove zero network dependency."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _load_json(rel_path: str) -> dict[str, Any]:
    return json.loads((FIXTURES_ROOT / rel_path).read_text(encoding="utf-8"))


def _sample_harbor_batch() -> EvalRunBatch:
    return EvalRunBatch(
        eval_tasks=(
            _load_json("eval-tasks-row-v1/valid/anchor-skill-ablation-task.json"),
        ),
        eval_configs=(
            _load_json("eval-configs-row-v1/valid/passive-arm-local-docker.json"),
        ),
        eval_runs=(_load_json("eval-runs-row-v1/valid/harbor-pr-run.json"),),
        eval_trials=(_load_json("eval-trials-row-v1/valid/passing-trial.json"),),
        eval_grades=(
            _load_json("eval-grades-row-v1/valid/deterministic-verifier-grade.json"),
        ),
        model_pricing_history=(
            _load_json(
                "model-pricing-history-row-v1/valid/active-snapshot-pricing.json"
            ),
        ),
        eval_summary_metrics=(
            _load_json(
                "eval-summary-metrics-row-v1/valid/domain-sliced-anchor-summary.json"
            ),
            _load_json(
                "eval-summary-metrics-row-v1/valid/suite-wide-null-domain-summary.json"
            ),
        ),
    )


def test_file_backed_store_persists_across_reopen_and_double_sync(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "nested" / "eval-history.duckdb"
    batch = _sample_harbor_batch()

    with LocalDuckDBEvalStore(db_file) as store:
        assert store.database_path == db_file
        first = store.sync_run(batch)
        assert first.total_inserted == 8
        assert first.total_updated == 0
        counts_after_first = store.table_counts()
        rows_after_first = {table: store.read_rows(table) for table in EVAL_V1_TABLES}

    with LocalDuckDBEvalStore(db_file) as reopened:
        assert reopened.table_counts() == counts_after_first
        second = reopened.sync_run(batch)
        assert second.total_inserted == 0
        assert second.total_updated == 0
        assert second.total_unchanged == 8
        assert reopened.table_counts() == counts_after_first
        for table in EVAL_V1_TABLES:
            assert reopened.read_rows(table) == rows_after_first[table]


def test_closed_store_rejects_operations() -> None:
    store = LocalDuckDBEvalStore(":memory:")
    store.close()
    store.close()

    with pytest.raises(EvalStoreError, match="closed"):
        store.table_counts()
    with pytest.raises(EvalStoreError, match="closed"):
        store.sync_run(EvalRunBatch())
    with pytest.raises(EvalStoreError, match="closed"):
        store.read_rows("eval_tasks")


def test_parquet_export_layout_special_path_and_no_temp_leftovers(
    tmp_path: Path,
) -> None:
    export_dir = tmp_path / "export dir with 'quote'"
    batch = _sample_harbor_batch()

    with LocalDuckDBEvalStore(":memory:") as source:
        source.sync_run(batch)
        exported = source.export_parquet(export_dir)
        assert exported.output_dir == export_dir
        assert set(exported.files.keys()) == set(EVAL_V1_TABLES)
        assert exported.row_counts == source.table_counts()

        written_files = sorted(p.name for p in export_dir.iterdir())
        assert written_files == sorted(f"{table}.parquet" for table in EVAL_V1_TABLES)

        with LocalDuckDBEvalStore(":memory:") as target:
            imported = target.import_parquet(export_dir)
            assert imported.total_inserted == 8
            for table in EVAL_V1_TABLES:
                assert target.read_rows(table) == source.read_rows(table)


def test_parquet_import_errors_leave_store_untouched(tmp_path: Path) -> None:
    batch = _sample_harbor_batch()

    with LocalDuckDBEvalStore(":memory:") as store:
        with pytest.raises(EvalParquetError, match="not found"):
            store.import_parquet(tmp_path / "does-not-exist")

        incomplete_dir = tmp_path / "incomplete"
        incomplete_dir.mkdir()
        with pytest.raises(EvalParquetError, match="Missing Parquet"):
            store.import_parquet(incomplete_dir)

        good_dir = tmp_path / "good"
        store.sync_run(batch)
        store.export_parquet(good_dir)

    with LocalDuckDBEvalStore(":memory:") as fresh:
        bad_cols_dir = tmp_path / "bad-cols"
        bad_cols_dir.mkdir()
        for table in EVAL_V1_TABLES:
            src = good_dir / f"{table}.parquet"
            dst = bad_cols_dir / f"{table}.parquet"
            dst.write_bytes(src.read_bytes())

        with duckdb.connect(":memory:") as con:
            con.execute(
                f"COPY (SELECT 1 AS bogus_col) TO '{bad_cols_dir / 'eval_tasks.parquet'}' "
                "(FORMAT PARQUET)"
            )
        with pytest.raises(EvalParquetError, match="column mismatch"):
            fresh.import_parquet(bad_cols_dir)
        assert all(count == 0 for count in fresh.table_counts().values())

    with LocalDuckDBEvalStore(":memory:") as fresh:
        tampered_dir = tmp_path / "tampered"
        tampered_dir.mkdir()
        for table in EVAL_V1_TABLES:
            (tampered_dir / f"{table}.parquet").write_bytes(
                (good_dir / f"{table}.parquet").read_bytes()
            )
        cfg_pq = tampered_dir / "eval_configs.parquet"
        with duckdb.connect(":memory:") as con:
            con.execute(
                f"COPY (SELECT * REPLACE ('tampered-snapshot' AS model_snapshot) "
                f"FROM read_parquet('{cfg_pq}')) TO '{cfg_pq}' (FORMAT PARQUET)"
            )
        with pytest.raises(EvalRowValidationError) as exc_info:
            fresh.import_parquet(tampered_dir)
        assert exc_info.value.table == "eval_configs"
        assert exc_info.value.field == "config_id"
        assert all(count == 0 for count in fresh.table_counts().values())


def test_single_batch_duplicate_and_conflict_atomicity() -> None:
    batch = _sample_harbor_batch()
    dup_task = batch.eval_tasks[0]
    with LocalDuckDBEvalStore(":memory:") as store:
        result = store.sync_run(EvalRunBatch(eval_tasks=(dup_task, dup_task)))
        assert result.tables["eval_tasks"].inserted == 1
        assert result.tables["eval_tasks"].unchanged == 1
        assert store.table_counts()["eval_tasks"] == 1

    conflicting_task = dict(dup_task, difficulty="hard")
    with LocalDuckDBEvalStore(":memory:") as store:
        with pytest.raises(EvalStoreConflictError) as exc_info:
            store.sync_run(
                EvalRunBatch(
                    eval_tasks=(dup_task, conflicting_task),
                    eval_configs=batch.eval_configs,
                )
            )
        assert exc_info.value.table == "eval_tasks"
        assert exc_info.value.column == "difficulty"
        assert store.table_counts()["eval_tasks"] == 0
        assert store.table_counts()["eval_configs"] == 0


def test_config_logged_model_id_conflict_is_rejected_without_overwrite() -> None:
    cfg = _load_json("eval-configs-row-v1/valid/passive-arm-local-docker.json")
    cfg_with_logged_id = dict(cfg, logged_model_id="registry-model-123")

    with LocalDuckDBEvalStore(":memory:") as store:
        store.sync_run(EvalRunBatch(eval_configs=(cfg,)))
        with pytest.raises(EvalStoreConflictError) as exc_info:
            store.sync_run(EvalRunBatch(eval_configs=(cfg_with_logged_id,)))
        assert exc_info.value.table == "eval_configs"
        assert exc_info.value.column == "logged_model_id"
        stored = store.read_rows("eval_configs")
        assert len(stored) == 1
        assert stored[0]["logged_model_id"] is None


def test_read_rows_filters_and_empty_triggered_skills_roundtrip(
    tmp_path: Path,
) -> None:
    batch = _sample_harbor_batch()
    trial_empty_skills = with_canonical_trial_id(
        dict(batch.eval_trials[0], trial_index=2, triggered_skills=[])
    )
    with LocalDuckDBEvalStore(":memory:") as store:
        store.sync_run(batch)
        store.sync_run(EvalRunBatch(eval_trials=(trial_empty_skills,)))

        null_domain_rows = store.read_rows(
            "eval_summary_metrics", filters={"domain_id": None}
        )
        assert len(null_domain_rows) == 1
        assert null_domain_rows[0]["domain_id"] is None

        with pytest.raises(ValueError, match="Unknown column"):
            store.read_rows("eval_tasks", filters={"nonexistent": "x"})

        pq_dir = tmp_path / "pq"
        store.export_parquet(pq_dir)
        with LocalDuckDBEvalStore(":memory:") as target:
            target.import_parquet(pq_dir)
            imported_trial = target.read_rows(
                "eval_trials", filters={"trial_id": trial_empty_skills["trial_id"]}
            )
            assert len(imported_trial) == 1
            assert imported_trial[0]["triggered_skills"] == []
