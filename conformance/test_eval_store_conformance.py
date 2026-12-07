"""Conformance suite for any EvalStoreAdapter implementation and layering invariants."""

from __future__ import annotations

import ast
import json
import socket
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from oap_adapter_local.eval_store import LocalDuckDBEvalStore
from oap_contracts.canonical_json import compute_eval_config_id
from oap_contracts.validators import validate_contract
from oap_eval import (
    EVAL_TABLE_SPECS,
    EVAL_V1_TABLES,
    EvalRowValidationError,
    EvalRunBatch,
    EvalStoreAdapter,
    EvalStoreConflictError,
    EvalStoreIntegrityError,
    with_canonical_config_id,
    with_canonical_trial_id,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_ROOT = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"
FORBIDDEN_VENDOR_MODULES = frozenset({"duckdb", "pyarrow"})


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any conformance test attempts a network socket call."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 conformance tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _load_fixture(rel_path: str) -> dict[str, Any]:
    return json.loads((FIXTURES_ROOT / rel_path).read_text(encoding="utf-8"))


def _harbor_fixture_batch() -> EvalRunBatch:
    """Build one complete Harbor-style Eval V1 run populating all seven tables."""
    return EvalRunBatch(
        eval_tasks=(
            _load_fixture("eval-tasks-row-v1/valid/anchor-skill-ablation-task.json"),
        ),
        eval_configs=(
            _load_fixture("eval-configs-row-v1/valid/passive-arm-local-docker.json"),
        ),
        eval_runs=(_load_fixture("eval-runs-row-v1/valid/harbor-pr-run.json"),),
        eval_trials=(_load_fixture("eval-trials-row-v1/valid/passing-trial.json"),),
        eval_grades=(
            _load_fixture("eval-grades-row-v1/valid/deterministic-verifier-grade.json"),
        ),
        model_pricing_history=(
            _load_fixture(
                "model-pricing-history-row-v1/valid/active-snapshot-pricing.json"
            ),
        ),
        eval_summary_metrics=(
            _load_fixture(
                "eval-summary-metrics-row-v1/valid/domain-sliced-anchor-summary.json"
            ),
            _load_fixture(
                "eval-summary-metrics-row-v1/valid/suite-wide-null-domain-summary.json"
            ),
        ),
    )


@pytest.fixture(params=["local-duckdb-memory", "local-duckdb-file"])
def eval_store_factory(
    request: pytest.FixtureRequest,
    tmp_path: Path,
) -> Callable[[str], EvalStoreAdapter]:
    """Return a factory creating isolated EvalStoreAdapter instances."""
    mode = str(request.param)

    def _factory(name: str = "primary") -> EvalStoreAdapter:
        if mode == "local-duckdb-memory":
            return LocalDuckDBEvalStore(":memory:")
        return LocalDuckDBEvalStore(tmp_path / f"{name}.duckdb")

    return _factory


def test_e5_double_sync_idempotence_and_partial_resync(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
) -> None:
    batch = _harbor_fixture_batch()
    expected_counts = {
        "eval_tasks": 1,
        "eval_configs": 1,
        "eval_runs": 1,
        "eval_trials": 1,
        "eval_grades": 1,
        "model_pricing_history": 1,
        "eval_summary_metrics": 2,
    }

    with eval_store_factory("e5") as store:
        assert isinstance(store, EvalStoreAdapter)

        sync1 = store.sync_run(batch)
        counts_after_sync1 = store.table_counts()
        assert counts_after_sync1 == expected_counts
        assert sync1.total_inserted == sum(expected_counts.values())
        assert sync1.total_updated == 0
        assert sync1.total_unchanged == 0

        snapshot_after_sync1 = {
            table: store.read_rows(table) for table in EVAL_V1_TABLES
        }
        for table, rows in snapshot_after_sync1.items():
            schema_name = EVAL_TABLE_SPECS[table].schema_name
            for row in rows:
                validation = validate_contract(schema_name, row)
                assert validation.valid, (
                    f"Stored row in {table} failed schema {schema_name}: {validation.issues}"
                )

        sync2 = store.sync_run(batch)
        counts_after_sync2 = store.table_counts()
        assert counts_after_sync2 == counts_after_sync1
        assert sync2.total_inserted == 0
        assert sync2.total_updated == 0
        assert sync2.total_unchanged == sum(expected_counts.values())
        for table in EVAL_V1_TABLES:
            assert store.read_rows(table) == snapshot_after_sync1[table]

        second_trial = _load_fixture(
            "eval-trials-row-v1/valid/infra-error-trial-retained.json"
        )
        second_grade = dict(
            batch.eval_grades[0],
            grade_id="grade-20261206-0002",
            trial_id=second_trial["trial_id"],
            passed=False,
            raw_score=0.0,
            rationale="Trial aborted due to container infrastructure error.",
        )
        updated_null_summary = dict(
            batch.eval_summary_metrics[1],
            avg_patch_bloat_ratio=1.24,
        )
        partial_batch = EvalRunBatch(
            eval_tasks=batch.eval_tasks,
            eval_configs=batch.eval_configs,
            eval_runs=batch.eval_runs,
            eval_trials=(batch.eval_trials[0], second_trial),
            eval_grades=(batch.eval_grades[0], second_grade),
            model_pricing_history=batch.model_pricing_history,
            eval_summary_metrics=(batch.eval_summary_metrics[0], updated_null_summary),
        )
        sync3 = store.sync_run(partial_batch)
        assert sync3.tables["eval_tasks"].inserted == 0
        assert sync3.tables["eval_configs"].inserted == 0
        assert sync3.tables["eval_runs"].inserted == 0
        assert sync3.tables["eval_trials"].inserted == 1
        assert sync3.tables["eval_trials"].unchanged == 1
        assert sync3.tables["eval_grades"].inserted == 1
        assert sync3.tables["eval_grades"].unchanged == 1
        assert sync3.tables["model_pricing_history"].inserted == 0
        assert sync3.tables["eval_summary_metrics"].inserted == 0
        assert sync3.tables["eval_summary_metrics"].updated == 1
        assert sync3.tables["eval_summary_metrics"].unchanged == 1

        counts_after_sync3 = store.table_counts()
        assert counts_after_sync3 == {
            "eval_tasks": 1,
            "eval_configs": 1,
            "eval_runs": 1,
            "eval_trials": 2,
            "eval_grades": 2,
            "model_pricing_history": 1,
            "eval_summary_metrics": 2,
        }
        null_summary = store.read_rows(
            "eval_summary_metrics", filters={"domain_id": None}
        )
        assert len(null_summary) == 1
        assert null_summary[0]["avg_patch_bloat_ratio"] == pytest.approx(1.24)


def test_eval_run_mutable_status_transition_with_child_trials(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
) -> None:
    batch = _harbor_fixture_batch()
    running_run = dict(batch.eval_runs[0], status="running", finished_at=None)
    completed_run = dict(
        running_run, status="completed", finished_at="2026-12-06T12:25:00Z"
    )

    with eval_store_factory("run-transition") as store:
        first = store.sync_run(
            EvalRunBatch(
                eval_tasks=batch.eval_tasks,
                eval_configs=batch.eval_configs,
                eval_runs=(running_run,),
                eval_trials=batch.eval_trials,
            )
        )
        assert first.tables["eval_runs"].inserted == 1

        second = store.sync_run(EvalRunBatch(eval_runs=(completed_run,)))
        assert second.tables["eval_runs"].inserted == 0
        assert second.tables["eval_runs"].updated == 1
        stored_runs = store.read_rows("eval_runs")
        assert len(stored_runs) == 1
        assert stored_runs[0]["status"] == "completed"
        assert stored_runs[0]["finished_at"] == "2026-12-06T12:25:00Z"


def test_parquet_roundtrip_and_reimport_idempotence(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
    tmp_path: Path,
) -> None:
    batch = _harbor_fixture_batch()
    export_dir = tmp_path / "parquet-export"

    with eval_store_factory("source") as source:
        source.sync_run(batch)
        source_snapshot = {table: source.read_rows(table) for table in EVAL_V1_TABLES}
        export_result = source.export_parquet(export_dir)
        assert set(export_result.files.keys()) == set(EVAL_V1_TABLES)
        assert export_result.row_counts == source.table_counts()

    with eval_store_factory("fresh-target") as target:
        first_import = target.import_parquet(export_dir)
        assert first_import.total_inserted == 8
        assert first_import.total_updated == 0
        for table in EVAL_V1_TABLES:
            assert target.read_rows(table) == source_snapshot[table]

        second_import = target.import_parquet(export_dir)
        assert second_import.total_inserted == 0
        assert second_import.total_updated == 0
        assert second_import.total_unchanged == 8
        for table in EVAL_V1_TABLES:
            assert target.read_rows(table) == source_snapshot[table]


def test_empty_store_parquet_roundtrip(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
    tmp_path: Path,
) -> None:
    export_dir = tmp_path / "empty-parquet"
    with eval_store_factory("empty-src") as source:
        exported = source.export_parquet(export_dir)
        assert all(count == 0 for count in exported.row_counts.values())

    with eval_store_factory("empty-dst") as target:
        imported = target.import_parquet(export_dir)
        assert imported.total_inserted == 0
        assert imported.total_updated == 0
        assert imported.total_unchanged == 0
        assert all(count == 0 for count in target.table_counts().values())


def test_config_identity_new_row_on_change_and_rejects_mismatched_config_id(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
) -> None:
    base_cfg = _load_fixture("eval-configs-row-v1/valid/passive-arm-local-docker.json")
    assert base_cfg["config_id"] == compute_eval_config_id(base_cfg)

    changed_cfg = with_canonical_config_id(dict(base_cfg, max_iterations=40))
    assert changed_cfg["config_id"] == compute_eval_config_id(changed_cfg)
    assert changed_cfg["config_id"] != base_cfg["config_id"]

    with eval_store_factory("configs") as store:
        r1 = store.sync_run(EvalRunBatch(eval_configs=(base_cfg,)))
        assert r1.tables["eval_configs"].inserted == 1

        r_same = store.sync_run(EvalRunBatch(eval_configs=(dict(base_cfg),)))
        assert r_same.tables["eval_configs"].inserted == 0
        assert r_same.tables["eval_configs"].unchanged == 1
        assert store.table_counts()["eval_configs"] == 1

        r_changed = store.sync_run(EvalRunBatch(eval_configs=(changed_cfg,)))
        assert r_changed.tables["eval_configs"].inserted == 1
        assert store.table_counts()["eval_configs"] == 2

        by_id = {row["config_id"]: row for row in store.read_rows("eval_configs")}
        assert by_id[base_cfg["config_id"]]["max_iterations"] == 20
        assert by_id[changed_cfg["config_id"]]["max_iterations"] == 40

        semantic_invalid_dir = (
            FIXTURES_ROOT / "eval-configs-row-v1" / "semantic-invalid"
        )
        semantic_files = sorted(semantic_invalid_dir.glob("*.json"))
        assert len(semantic_files) >= 4
        for invalid_file in semantic_files:
            bad_cfg = json.loads(invalid_file.read_text(encoding="utf-8"))
            with pytest.raises(EvalRowValidationError) as exc_info:
                store.sync_run(EvalRunBatch(eval_configs=(bad_cfg,)))
            assert exc_info.value.table == "eval_configs"
            assert exc_info.value.field == "config_id"
            assert exc_info.value.rule == "config_id_sha256"

        assert store.table_counts()["eval_configs"] == 2


def test_composite_keys_coexist_and_double_sync_cleanly(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
) -> None:
    task_v1 = _load_fixture("eval-tasks-row-v1/valid/anchor-skill-ablation-task.json")
    task_v2 = dict(task_v1, task_version="2" * 64)
    price_v1 = _load_fixture(
        "model-pricing-history-row-v1/valid/active-snapshot-pricing.json"
    )
    price_v2 = dict(
        price_v1,
        effective_from="2026-11-01T00:00:00Z",
        input_per_1m_usd=2.5,
    )
    batch = EvalRunBatch(
        eval_tasks=(task_v1, task_v2),
        model_pricing_history=(price_v1, price_v2),
    )

    with eval_store_factory("composite-keys") as store:
        first = store.sync_run(batch)
        assert first.tables["eval_tasks"].inserted == 2
        assert first.tables["model_pricing_history"].inserted == 2

        second = store.sync_run(batch)
        assert second.total_inserted == 0
        assert second.total_updated == 0
        assert second.total_unchanged == 4
        assert store.table_counts()["eval_tasks"] == 2
        assert store.table_counts()["model_pricing_history"] == 2


def test_boundary_validation_and_atomic_sync_rollback(
    eval_store_factory: Callable[[str], EvalStoreAdapter],
) -> None:
    batch = _harbor_fixture_batch()
    bad_summary = _load_fixture(
        "eval-summary-metrics-row-v1/invalid/pass-rate-above-one.json"
    )
    bad_batch = EvalRunBatch(
        eval_tasks=batch.eval_tasks,
        eval_configs=batch.eval_configs,
        eval_runs=batch.eval_runs,
        eval_trials=batch.eval_trials,
        eval_grades=batch.eval_grades,
        model_pricing_history=batch.model_pricing_history,
        eval_summary_metrics=(bad_summary,),
    )

    with eval_store_factory("atomic-validation") as store:
        with pytest.raises(EvalRowValidationError) as exc_info:
            store.sync_run(bad_batch)
        assert exc_info.value.table == "eval_summary_metrics"
        assert exc_info.value.field == "operational_pass_at_1"
        assert all(count == 0 for count in store.table_counts().values())

    orphan_trial = with_canonical_trial_id(
        dict(batch.eval_trials[0], run_id="run-does-not-exist", trial_index=0)
    )
    fk_bad_batch = EvalRunBatch(
        eval_tasks=batch.eval_tasks,
        eval_configs=batch.eval_configs,
        eval_runs=batch.eval_runs,
        eval_trials=(orphan_trial,),
    )
    with eval_store_factory("atomic-fk") as store:
        with pytest.raises(EvalStoreIntegrityError):
            store.sync_run(fk_bad_batch)
        assert all(count == 0 for count in store.table_counts().values())

    with eval_store_factory("atomic-conflict") as store:
        store.sync_run(batch)
        snapshot_before = {table: store.read_rows(table) for table in EVAL_V1_TABLES}
        new_task = dict(batch.eval_tasks[0], task_id="task-rollback-check")
        conflicting_grade = dict(
            batch.eval_grades[0], rationale="Conflicting immutable rationale."
        )
        with pytest.raises(EvalStoreConflictError) as conflict_exc:
            store.sync_run(
                EvalRunBatch(
                    eval_tasks=(new_task,),
                    eval_grades=(conflicting_grade,),
                )
            )
        assert conflict_exc.value.table == "eval_grades"
        assert conflict_exc.value.column == "rationale"
        for table in EVAL_V1_TABLES:
            assert store.read_rows(table) == snapshot_before[table]


def _scan_forbidden_imports(root: Path) -> list[str]:
    violations: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_level = alias.name.split(".", 1)[0]
                    if top_level in FORBIDDEN_VENDOR_MODULES:
                        rel = py_file.relative_to(REPO_ROOT).as_posix()
                        violations.append(f"{rel}:{node.lineno} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level = node.module.split(".", 1)[0]
                if top_level in FORBIDDEN_VENDOR_MODULES:
                    rel = py_file.relative_to(REPO_ROOT).as_posix()
                    violations.append(f"{rel}:{node.lineno} imports {node.module}")
    return violations


def test_layering_forbids_duckdb_and_pyarrow_outside_adapters() -> None:
    checked_roots = (
        REPO_ROOT / "packages" / "oap-core",
        REPO_ROOT / "packages" / "oap-contracts" / "src",
        REPO_ROOT / "packages" / "oap-eval",
    )
    violations: list[str] = []
    for root in checked_roots:
        violations.extend(_scan_forbidden_imports(root))
    assert not violations, f"Forbidden vendor imports found: {violations}"

    for pkg in ("oap-core", "oap-contracts", "oap-eval"):
        pyproject = REPO_ROOT / "packages" / pkg / "pyproject.toml"
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        deps = [
            dep.split(">=", 1)[0].split("==", 1)[0].split("<", 1)[0].strip().lower()
            for dep in data.get("project", {}).get("dependencies", [])
        ]
        bad_deps = sorted(FORBIDDEN_VENDOR_MODULES.intersection(deps))
        assert not bad_deps, f"{pkg} declares forbidden vendor dependencies: {bad_deps}"

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, oap_contracts, oap_core, oap_eval; "
                "assert 'duckdb' not in sys.modules; "
                "assert 'pyarrow' not in sys.modules"
            ),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
