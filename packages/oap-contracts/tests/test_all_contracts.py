"""Full ASK-002 contract schema, fixture, semantic invariant, and cross-fixture join tests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from oap_contracts.validators import (
    CONTRACT_SCHEMA_NAMES,
    SCHEMA_FILENAMES,
    load_bundled_schemas,
    validate_contract,
)

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"
EXPECT_SCHEMA_RE = re.compile(r"^expect:\s+(\S+)\s+(\S+)(?:\s+'([^']+)')?\s+\|\s+.+$")
EXPECT_SEMANTIC_RE = re.compile(r"^expect-semantic:\s+(\S+)\s+\|\s+.+$")


def _collect_all_fixtures(kind: str) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for schema_name in CONTRACT_SCHEMA_NAMES:
        directory = FIXTURES_ROOT / schema_name / kind
        if directory.is_dir():
            for path in sorted(directory.glob("*.json")):
                items.append((schema_name, path))
    return items


ALL_VALID_FIXTURES = _collect_all_fixtures("valid")
ALL_INVALID_FIXTURES = _collect_all_fixtures("invalid")
ALL_SEMANTIC_INVALID_FIXTURES = _collect_all_fixtures("semantic-invalid")


def _fixture_id(item: tuple[str, Path]) -> str:
    schema_name, path = item
    return f"{schema_name}/{path.stem}"


def _get_prefixed(doc: dict[str, Any], suffix: str) -> Any:
    for key, value in doc.items():
        if key.endswith("." + suffix) and not key.startswith("gen_ai."):
            return value
    raise KeyError(f"Missing *.{suffix}")


def test_all_19_bundled_schemas_present_and_valid_draft_2020_12() -> None:
    schemas = load_bundled_schemas()
    assert len(CONTRACT_SCHEMA_NAMES) == 18
    assert len(SCHEMA_FILENAMES) == 19
    assert set(schemas) == set(SCHEMA_FILENAMES)
    for filename, doc in schemas.items():
        Draft202012Validator.check_schema(doc)
        assert isinstance(doc.get("$id"), str), f"{filename} missing $id"


def test_full_ask002_fixture_inventory_and_no_orphans() -> None:
    assert len(ALL_VALID_FIXTURES) == 31
    assert len(ALL_INVALID_FIXTURES) == 64
    assert len(ALL_SEMANTIC_INVALID_FIXTURES) == 19

    for schema_name in CONTRACT_SCHEMA_NAMES:
        valid_files = list((FIXTURES_ROOT / schema_name / "valid").glob("*.json"))
        invalid_files = list((FIXTURES_ROOT / schema_name / "invalid").glob("*.json"))
        assert valid_files, f"{schema_name} missing valid fixtures"
        assert invalid_files, f"{schema_name} missing invalid fixtures"

    fixture_dirs = {d.name for d in FIXTURES_ROOT.iterdir() if d.is_dir()}
    assert fixture_dirs == set(CONTRACT_SCHEMA_NAMES)

    why_files = sorted(FIXTURES_ROOT.rglob("*.why"))
    assert len(why_files) == len(ALL_INVALID_FIXTURES) + len(
        ALL_SEMANTIC_INVALID_FIXTURES
    )


@pytest.mark.parametrize("item", ALL_VALID_FIXTURES, ids=_fixture_id)
def test_all_valid_fixtures_pass_schema_and_semantics(
    item: tuple[str, Path],
) -> None:
    schema_name, fixture_path = item
    result = validate_contract(schema_name, fixture_path)
    assert result.valid is True, f"{fixture_path.name}: {result.issues}"
    assert result.issues == ()


@pytest.mark.parametrize("item", ALL_INVALID_FIXTURES, ids=_fixture_id)
def test_all_invalid_fixtures_match_why_expectations(
    item: tuple[str, Path],
) -> None:
    schema_name, fixture_path = item
    why_path = fixture_path.with_suffix(".why")
    assert why_path.is_file(), f"Missing .why file for {fixture_path}"

    first_line = why_path.read_text(encoding="utf-8").strip().splitlines()[0]
    match = EXPECT_SCHEMA_RE.match(first_line)
    assert match is not None, f"Unexpected .why format in {why_path}: {first_line}"

    expected_path, expected_validator, expected_prop = (
        match.group(1),
        match.group(2),
        match.group(3),
    )
    if expected_validator in ("required", "additionalProperties"):
        assert expected_prop is not None

    result = validate_contract(schema_name, fixture_path)
    assert result.valid is False
    assert result.issues
    assert all(issue.kind == "schema" for issue in result.issues)

    matched = any(
        issue.path == expected_path
        and issue.validator_or_rule == expected_validator
        and (expected_prop is None or f"'{expected_prop}'" in issue.message)
        for issue in result.issues
    )
    assert matched, (
        f"{schema_name}/{fixture_path.name}: expected "
        f"({expected_path}, {expected_validator}, {expected_prop!r}), "
        f"got {result.issues}"
    )


@pytest.mark.parametrize("item", ALL_SEMANTIC_INVALID_FIXTURES, ids=_fixture_id)
def test_all_semantic_invalid_fixtures_match_why_rule(
    item: tuple[str, Path],
) -> None:
    schema_name, fixture_path = item
    why_path = fixture_path.with_suffix(".why")
    assert why_path.is_file(), f"Missing .why file for {fixture_path}"

    first_line = why_path.read_text(encoding="utf-8").strip().splitlines()[0]
    match = EXPECT_SEMANTIC_RE.match(first_line)
    assert match is not None, f"Unexpected semantic .why format: {first_line}"
    expected_rule = match.group(1)

    result = validate_contract(schema_name, fixture_path)
    assert result.valid is False
    assert result.issues
    assert all(issue.kind == "semantic" for issue in result.issues), (
        f"{schema_name}/{fixture_path.name} failed schema instead of semantic rule: "
        f"{result.issues}"
    )
    assert expected_rule in {issue.validator_or_rule for issue in result.issues}, (
        f"{schema_name}/{fixture_path.name}: expected {expected_rule}, got {result.issues}"
    )


def test_cross_fixture_single_id_joins() -> None:
    rr_eval = json.loads(
        (
            FIXTURES_ROOT / "run-record-v1" / "valid" / "eval-offline-gateway-wire.json"
        ).read_text(encoding="utf-8")
    )
    rr_seat = json.loads(
        (
            FIXTURES_ROOT
            / "run-record-v1"
            / "valid"
            / "skills-interactive-seat-track.json"
        ).read_text(encoding="utf-8")
    )
    rr_coding_agent = json.loads(
        (
            FIXTURES_ROOT / "run-record-v1" / "valid" / "coding-agent-dry-run.json"
        ).read_text(encoding="utf-8")
    )
    otel_eval = json.loads(
        (
            FIXTURES_ROOT
            / "otel-span-attributes-v1"
            / "valid"
            / "inference-span-eval.json"
        ).read_text(encoding="utf-8")
    )
    otel_seat = json.loads(
        (
            FIXTURES_ROOT
            / "otel-span-attributes-v1"
            / "valid"
            / "cli-reported-inference-omits-turn0.json"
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
    audit_dry = json.loads(
        (
            FIXTURES_ROOT / "audit-record-v1" / "valid" / "local-dry-run-audit.json"
        ).read_text(encoding="utf-8")
    )

    eval_cids = {
        rr_eval["config"]["configId"],
        _get_prefixed(otel_eval, "config_id"),
        cfg_passive["config_id"],
        trial_pass["config_id"],
        sum_base["config_id"],
    }
    assert len(eval_cids) == 1
    assert _get_prefixed(otel_eval, "trial_id") == trial_pass["trial_id"]
    assert rr_seat["config"]["configId"] == _get_prefixed(otel_seat, "config_id")
    assert rr_seat["config"]["authMode"] == "vendor_seat"
    assert _get_prefixed(otel_seat, "auth_mode") == "vendor_seat"
    assert (rr_coding_agent["runId"], rr_coding_agent["config"]["configId"]) == (
        audit_dry["runId"],
        audit_dry["configId"],
    )


def test_unknown_schema_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Unknown contract schema"):
        validate_contract("does-not-exist-v1", {})
