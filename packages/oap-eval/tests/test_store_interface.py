"""Unit tests for the storage-neutral oap_eval.store contract and validation boundary."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from oap_contracts.canonical_json import (
    compute_canonical_trial_id,
    compute_eval_config_id,
)
from oap_eval import (
    EVAL_TABLE_SPECS,
    EVAL_V1_TABLES,
    EvalRowValidationError,
    EvalRunBatch,
    EvalTableName,
    eval_values_equal,
    format_utc_timestamp,
    get_table_spec,
    validate_eval_batch,
    validate_eval_row,
    with_canonical_config_id,
    with_canonical_trial_id,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_ROOT = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"

SCHEMA_TO_TABLE: dict[str, EvalTableName] = {
    spec.schema_name: table for table, spec in EVAL_TABLE_SPECS.items()
}


def _invalid_fixture_cases() -> list[tuple[EvalTableName, Path]]:
    cases: list[tuple[EvalTableName, Path]] = []
    for table in EVAL_V1_TABLES:
        schema_name = EVAL_TABLE_SPECS[table].schema_name
        for category in ("invalid", "semantic-invalid"):
            folder = FIXTURES_ROOT / schema_name / category
            if folder.is_dir():
                for path in sorted(folder.glob("*.json")):
                    cases.append((table, path))
    return cases


def test_table_specs_cover_exactly_seven_eval_v1_tables() -> None:
    assert len(EVAL_V1_TABLES) == 7
    assert tuple(EVAL_TABLE_SPECS.keys()) == EVAL_V1_TABLES
    assert sum(len(spec.columns) for spec in EVAL_TABLE_SPECS.values()) == 136
    with pytest.raises(ValueError, match="Unknown Eval V1 table"):
        get_table_spec("execution_ledger")


def test_canonical_helpers_reuse_oap_contracts_digests() -> None:
    cfg_path = (
        FIXTURES_ROOT
        / "eval-configs-row-v1"
        / "valid"
        / "passive-arm-local-docker.json"
    )
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    modified = dict(cfg, max_iterations=50)
    rebuilt = with_canonical_config_id(modified)
    assert rebuilt["config_id"] == compute_eval_config_id(modified)
    assert rebuilt["config_id"] != cfg["config_id"]
    assert modified["config_id"] == cfg["config_id"]

    trial_path = FIXTURES_ROOT / "eval-trials-row-v1" / "valid" / "passing-trial.json"
    trial = json.loads(trial_path.read_text(encoding="utf-8"))
    trial_next = dict(trial, trial_index=7)
    rebuilt_trial = with_canonical_trial_id(trial_next)
    assert rebuilt_trial["trial_id"] == compute_canonical_trial_id(
        trial_next["run_id"],
        trial_next["config_id"],
        trial_next["task_id"],
        7,
    )
    assert rebuilt_trial["trial_id"] != trial["trial_id"]


def test_timestamp_and_value_equality_normalization() -> None:
    offset_tz = timezone(timedelta(hours=2))
    dt = datetime(2026, 12, 6, 14, 0, 0, 500000, tzinfo=offset_tz)
    assert format_utc_timestamp(dt) == "2026-12-06T12:00:00.5Z"
    assert format_utc_timestamp(datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)) == (
        "2026-12-06T12:00:00Z"
    )
    assert format_utc_timestamp("2026-12-06T12:00:00.000Z") == "2026-12-06T12:00:00Z"

    with pytest.raises(ValueError, match="timezone-aware"):
        format_utc_timestamp(datetime(2026, 12, 6, 12, 0, 0))

    assert eval_values_equal(3, 3.0)
    assert not eval_values_equal(True, 1)
    assert not eval_values_equal(False, 0)
    assert not eval_values_equal(None, 0)
    assert eval_values_equal({"a": [1, 2.0]}, {"a": [1.0, 2]})


@pytest.mark.parametrize(("table", "fixture_path"), _invalid_fixture_cases())
def test_validate_eval_row_rejects_all_pr5_invalid_fixtures(
    table: EvalTableName,
    fixture_path: Path,
) -> None:
    payload: dict[str, Any] = json.loads(fixture_path.read_text(encoding="utf-8"))
    with pytest.raises(EvalRowValidationError) as exc_info:
        validate_eval_row(table, payload, row_index=2)

    err = exc_info.value
    assert err.table == table
    assert err.row_index == 2
    assert err.field != ""
    assert table in str(err)
    assert err.field in str(err)


def test_validate_eval_row_names_missing_required_and_extra_fields() -> None:
    task_path = (
        FIXTURES_ROOT
        / "eval-tasks-row-v1"
        / "valid"
        / "anchor-skill-ablation-task.json"
    )
    valid_task = json.loads(task_path.read_text(encoding="utf-8"))

    missing_field = dict(valid_task)
    del missing_field["verifier_sha"]
    with pytest.raises(EvalRowValidationError) as missing_exc:
        validate_eval_row("eval_tasks", missing_field)
    assert missing_exc.value.table == "eval_tasks"
    assert missing_exc.value.field == "verifier_sha"
    assert "eval_tasks" in str(missing_exc.value)
    assert "verifier_sha" in str(missing_exc.value)

    extra_field = dict(valid_task, unexpected_column="nope")
    with pytest.raises(EvalRowValidationError) as extra_exc:
        validate_eval_row("eval_tasks", extra_field)
    assert extra_exc.value.table == "eval_tasks"
    assert extra_exc.value.field == "unexpected_column"


def test_validate_eval_batch_rejects_non_mapping_row() -> None:
    bad_rows: Any = ("not-a-mapping",)
    bad_batch = EvalRunBatch(eval_tasks=bad_rows)
    with pytest.raises(EvalRowValidationError) as exc_info:
        validate_eval_batch(bad_batch)
    assert exc_info.value.table == "eval_tasks"
    assert exc_info.value.field == "<root>"
