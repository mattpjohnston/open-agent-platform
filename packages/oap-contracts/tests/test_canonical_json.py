"""Cross-language RFC 8785 JCS canonical JSON and config_id tests."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest
from oap_contracts.canonical_json import (
    compute_canonical_trial_id,
    compute_eval_config_id,
    compute_run_config_id,
    format_jcs_number,
    jcs_bytes,
    jcs_serialize,
    run_vectors,
)
from oap_contracts.generate_vectors import main as generate_vectors_main
from oap_contracts.validators import check_semantic_invariants

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = PACKAGE_ROOT / "tests" / "testdata" / "canonical-json" / "vectors.json"
TS_CANONICAL_PATH = PACKAGE_ROOT / "ts" / "canonical_json.ts"
TS_BUILTINS_PATH = PACKAGE_ROOT / "ts" / "node-builtins.d.ts"
FIXTURES_ROOT = PACKAGE_ROOT / "tests" / "fixtures"


def test_vectors_json_matches_generator_with_zero_drift() -> None:
    assert generate_vectors_main(["--vectors", str(VECTORS_PATH), "--check"]) == 0


def test_canonical_json_ts_passes_strict_tsc() -> None:
    res = subprocess.run(
        [
            "tsc",
            "--strict",
            "--noEmit",
            "--target",
            "ES2022",
            "--module",
            "ES2022",
            str(TS_CANONICAL_PATH),
            str(TS_BUILTINS_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"tsc failed:\n{res.stdout}\n{res.stderr}"


def test_python_and_node_canonical_json_byte_identical() -> None:
    py_out = subprocess.check_output(
        [
            sys.executable,
            "-B",
            "-m",
            "oap_contracts.canonical_json",
            str(VECTORS_PATH),
        ],
        text=True,
    )
    node_out = subprocess.check_output(
        ["node", str(TS_CANONICAL_PATH), str(VECTORS_PATH)],
        text=True,
    )
    assert py_out == node_out

    parsed = json.loads(py_out)
    vectors_doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    jcs_expected = {c["id"]: c for c in vectors_doc["jcs_vectors"]}
    assert len(parsed["jcs"]) == len(jcs_expected) == 16
    for item in parsed["jcs"]:
        exp = jcs_expected[item["id"]]
        assert item["canonical"] == exp["expected_canonical"]
        assert item["sha256"] == exp["expected_sha256"]

    cfg_expected = {c["id"]: c for c in vectors_doc["config_vectors"]}
    assert len(parsed["configs"]) == len(cfg_expected) == 7
    cfg_map: dict[str, str] = {}
    for item in parsed["configs"]:
        exp = cfg_expected[item["id"]]
        assert item["canonical"] == exp["expected_canonical"]
        assert item["sha256"] == exp["expected_config_id"]
        cfg_map[item["id"]] = item["sha256"]

    assert cfg_map["passive_arm_eval_row"] == cfg_map["passive_arm_run_config"]
    assert cfg_map["temp_1e_minus_6_eval_row"] == cfg_map["temp_0_000001_run_config"]
    assert cfg_map["vendor_seat_eval_row"] == cfg_map["vendor_seat_run_config"]
    assert cfg_map["passive_arm_eval_row"] != cfg_map["temp_1e_minus_6_eval_row"]
    assert cfg_map["passive_arm_eval_row"] != cfg_map["vendor_seat_eval_row"]


def test_run_vectors_matches_direct_python_api() -> None:
    direct = run_vectors(VECTORS_PATH)
    assert len(direct["jcs"]) == 16
    assert len(direct["configs"]) == 7
    assert jcs_bytes({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_five_field_config_id_sensitivity_and_parity() -> None:
    cfg_passive = json.loads(
        (
            FIXTURES_ROOT
            / "eval-configs-row-v1"
            / "valid"
            / "passive-arm-local-docker.json"
        ).read_text(encoding="utf-8")
    )
    rr_eval = json.loads(
        (
            FIXTURES_ROOT / "run-record-v1" / "valid" / "eval-offline-gateway-wire.json"
        ).read_text(encoding="utf-8")
    )

    mode_only_cids = {
        compute_eval_config_id(dict(cfg_passive, activation_mode=mode))
        for mode in ("baseline", "passive", "forced")
    }
    assert len(mode_only_cids) == 3

    for eval_field, rr_field, val in (
        ("activation_mode", "activationMode", "forced"),
        ("auth_mode", "authMode", "vendor_seat"),
        ("cpu_limit", "cpuLimit", 4.0),
        ("memory_mb", "memoryMb", 8192),
        ("max_iterations", "maxIterations", 40),
        ("max_output_tokens", "maxOutputTokens", 32768),
    ):
        mut_ec = dict(cfg_passive, **{eval_field: val})
        mut_rr = copy.deepcopy(rr_eval)
        mut_rr["config"][rr_field] = val

        ec_issues = check_semantic_invariants("eval-configs-row-v1", mut_ec)
        rr_issues = check_semantic_invariants("run-record-v1", mut_rr)
        assert any(i.validator_or_rule == "config_id_sha256" for i in ec_issues)
        assert any(i.validator_or_rule == "config_id_sha256" for i in rr_issues)
        assert compute_eval_config_id(mut_ec) == compute_run_config_id(mut_rr["config"])


def test_canonical_trial_id_handles_int_and_integral_float() -> None:
    trial_pass = json.loads(
        (
            FIXTURES_ROOT / "eval-trials-row-v1" / "valid" / "passing-trial.json"
        ).read_text(encoding="utf-8")
    )
    trial0_float = dict(trial_pass, trial_index=0.0)
    assert check_semantic_invariants("eval-trials-row-v1", trial0_float) == []

    bad_float_hash = hashlib.sha256(
        f"{trial_pass['run_id']}|{trial_pass['config_id']}|{trial_pass['task_id']}|0.0".encode()
    ).hexdigest()
    issues = check_semantic_invariants(
        "eval-trials-row-v1", dict(trial0_float, trial_id=bad_float_hash)
    )
    assert any(i.validator_or_rule == "trial_id_sha256" for i in issues)

    with pytest.raises(ValueError, match="Non-integer"):
        compute_canonical_trial_id("r", "c", "t", 0.5)


def test_jcs_rejects_non_finite_and_bool_numbers() -> None:
    assert format_jcs_number(-0.0) == "0"
    assert jcs_serialize(True) == "true"
    with pytest.raises(TypeError):
        format_jcs_number(True)
    with pytest.raises(ValueError, match="Non-finite"):
        format_jcs_number(math.nan)
    with pytest.raises(ValueError, match="Non-finite"):
        format_jcs_number(math.inf)
