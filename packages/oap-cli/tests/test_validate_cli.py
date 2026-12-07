"""Subprocess CLI tests for oap validate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_ROOT = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"
OAP_BIN = Path(sys.executable).parent / "oap"


def _run_oap(*args: str) -> subprocess.CompletedProcess[str]:
    assert OAP_BIN.is_file(), f"oap console script not installed at {OAP_BIN}"
    return subprocess.run(
        [str(OAP_BIN), *args],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("contract", "rel_path"),
    [
        ("coding-agent", "coding-agent-v1/valid/coding-agent-assist.json"),
        ("domain-pack", "domain-pack-v1/valid/workflow-invoice-disputes.json"),
    ],
)
def test_validate_valid_json_and_yaml_exits_zero(
    contract: str, rel_path: str, tmp_path: Path
) -> None:
    fixture = FIXTURES_ROOT / rel_path
    json_proc = _run_oap("validate", contract, str(fixture))
    assert json_proc.returncode == 0, json_proc.stderr
    assert json_proc.stderr == ""

    raw_data = json.loads(fixture.read_text(encoding="utf-8"))
    yaml_path = tmp_path / f"{fixture.stem}.yaml"
    yaml_path.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")

    yaml_proc = _run_oap("validate", contract, str(yaml_path))
    assert yaml_proc.returncode == 0, yaml_proc.stderr
    assert yaml_proc.stderr == ""


@pytest.mark.parametrize(
    ("contract", "rel_path", "expected_tokens"),
    [
        (
            "coding-agent",
            "coding-agent-v1/invalid/worker-holds-forge-credentials.json",
            ("publish.workerHoldsForgeCredentials", "const"),
        ),
        (
            "coding-agent",
            "coding-agent-v1/semantic-invalid/duplicate-stage-id.json",
            ("unique_stage_ids",),
        ),
        (
            "domain-pack",
            "domain-pack-v1/invalid/connector-not-read-only.json",
            ("connectors.0.readOnly", "const"),
        ),
        (
            "domain-pack",
            "domain-pack-v1/semantic-invalid/holdout-equals-dev.json",
            ("distinct_dev_and_holdout",),
        ),
    ],
)
def test_validate_invalid_fixtures_exit_one_with_structured_stderr(
    contract: str,
    rel_path: str,
    expected_tokens: tuple[str, ...],
) -> None:
    fixture = FIXTURES_ROOT / rel_path
    proc = _run_oap("validate", contract, str(fixture))
    assert proc.returncode == 1
    for token in expected_tokens:
        assert token in proc.stderr, f"Expected {token!r} in stderr: {proc.stderr!r}"


def test_validate_missing_file_exits_two(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    proc = _run_oap("validate", "coding-agent", str(missing))
    assert proc.returncode == 2
    assert proc.stderr.strip() != ""


def test_validate_parse_errors_exit_two(tmp_path: Path) -> None:
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{broken", encoding="utf-8")
    proc_json = _run_oap("validate", "coding-agent", str(bad_json))
    assert proc_json.returncode == 2
    assert proc_json.stderr.strip() != ""

    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("domainId: [broken\n", encoding="utf-8")
    proc_yaml = _run_oap("validate", "domain-pack", str(bad_yaml))
    assert proc_yaml.returncode == 2
    assert proc_yaml.stderr.strip() != ""


def test_validate_usage_errors_exit_two() -> None:
    proc_unknown = _run_oap("validate", "unknown-contract", "file.json")
    assert proc_unknown.returncode == 2

    proc_missing_arg = _run_oap("validate", "coding-agent")
    assert proc_missing_arg.returncode == 2
