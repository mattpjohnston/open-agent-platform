"""Layer 4 contract schema, semantic, and Pydantic validation tests."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from oap_contracts.models import CodingAgentContract, DomainPackContract, PolicyRow
from oap_contracts.validators import (
    ContractLoadError,
    load_bundled_schemas,
    validate_coding_agent,
    validate_domain_pack,
    validate_policy_row,
)
from pydantic import ValidationError as PydanticValidationError

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"
EXPECT_SCHEMA_RE = re.compile(r"^expect:\s+(\S+)\s+(\S+)(?:\s+'([^']+)')?\s+\|\s+.+$")
EXPECT_SEMANTIC_RE = re.compile(r"^expect-semantic:\s+(\S+)\s+\|\s+.+$")

VALIDATORS = {
    "coding-agent-v1": validate_coding_agent,
    "domain-pack-v1": validate_domain_pack,
}
MODEL_CLASSES = {
    "coding-agent-v1": CodingAgentContract,
    "domain-pack-v1": DomainPackContract,
}


def _collect_fixtures(kind: str) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for contract in ("coding-agent-v1", "domain-pack-v1"):
        directory = FIXTURES_ROOT / contract / kind
        for path in sorted(directory.glob("*.json")):
            items.append((contract, path))
    return items


VALID_FIXTURES = _collect_fixtures("valid")
INVALID_FIXTURES = _collect_fixtures("invalid")
SEMANTIC_INVALID_FIXTURES = _collect_fixtures("semantic-invalid")


def _fixture_id(item: tuple[str, Path]) -> str:
    contract, path = item
    return f"{contract}/{path.stem}"


def test_fixture_inventory_counts() -> None:
    assert len(VALID_FIXTURES) == 2
    assert len(INVALID_FIXTURES) == 13
    assert len(SEMANTIC_INVALID_FIXTURES) == 4
    why_files = sorted(
        path
        for contract in ("coding-agent-v1", "domain-pack-v1")
        for path in (FIXTURES_ROOT / contract).rglob("*.why")
    )
    assert len(why_files) == 17


def test_bundled_schemas_are_valid_draft_2020_12() -> None:
    schemas = load_bundled_schemas()
    assert {
        "common-defs-v1.schema.json",
        "coding-agent-v1.schema.json",
        "domain-pack-v1.schema.json",
    } <= set(schemas)
    for doc in schemas.values():
        Draft202012Validator.check_schema(doc)


@pytest.mark.parametrize("item", VALID_FIXTURES, ids=_fixture_id)
def test_valid_fixtures_pass_as_json_and_yaml(
    item: tuple[str, Path], tmp_path: Path
) -> None:
    contract, fixture_path = item
    validate = VALIDATORS[contract]
    model_cls = MODEL_CLASSES[contract]

    json_result = validate(fixture_path)
    assert json_result.valid is True
    assert json_result.issues == ()
    assert isinstance(json_result.model, model_cls)

    raw_data = json.loads(fixture_path.read_text(encoding="utf-8"))
    yaml_path = tmp_path / f"{fixture_path.stem}.yaml"
    yaml_path.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")

    yaml_result = validate(yaml_path)
    assert yaml_result.valid is True
    assert yaml_result.issues == ()
    assert yaml_result.model == json_result.model


@pytest.mark.parametrize("item", INVALID_FIXTURES, ids=_fixture_id)
def test_schema_invalid_fixtures_match_why_expectations(
    item: tuple[str, Path],
) -> None:
    contract, fixture_path = item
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

    result = VALIDATORS[contract](fixture_path)
    assert result.valid is False
    assert result.model is None
    assert result.issues
    assert all(issue.kind == "schema" for issue in result.issues)

    matched = any(
        issue.path == expected_path
        and issue.validator_or_rule == expected_validator
        and (expected_prop is None or f"'{expected_prop}'" in issue.message)
        for issue in result.issues
    )
    assert matched, (
        f"{fixture_path.name}: expected ({expected_path}, {expected_validator}, "
        f"{expected_prop!r}), got {result.issues}"
    )


@pytest.mark.parametrize("item", SEMANTIC_INVALID_FIXTURES, ids=_fixture_id)
def test_semantic_invalid_fixtures_pass_schema_and_match_why_rule(
    item: tuple[str, Path],
) -> None:
    contract, fixture_path = item
    why_path = fixture_path.with_suffix(".why")
    assert why_path.is_file(), f"Missing .why file for {fixture_path}"

    first_line = why_path.read_text(encoding="utf-8").strip().splitlines()[0]
    match = EXPECT_SEMANTIC_RE.match(first_line)
    assert match is not None, f"Unexpected semantic .why format: {first_line}"
    expected_rule = match.group(1)

    result = VALIDATORS[contract](fixture_path)
    assert result.valid is False
    assert result.model is None
    assert result.issues
    assert all(issue.kind == "semantic" for issue in result.issues)
    assert expected_rule in {issue.validator_or_rule for issue in result.issues}


def test_semantic_rules_catch_dangling_saga_and_normalized_holdout() -> None:
    valid_path = (
        FIXTURES_ROOT / "domain-pack-v1" / "valid" / "workflow-invoice-disputes.json"
    )
    base = json.loads(valid_path.read_text(encoding="utf-8"))

    dangling_saga = copy.deepcopy(base)
    dangling_saga["intents"]["policyRows"][0]["sagaId"] = "saga-does-not-exist"
    saga_result = validate_domain_pack(dangling_saga)
    assert saga_result.valid is False
    assert any(
        issue.kind == "semantic"
        and issue.validator_or_rule == "policy_row_refs_exist"
        and issue.path == "intents.policyRows.0.sagaId"
        for issue in saga_result.issues
    )

    null_saga = copy.deepcopy(base)
    null_saga["intents"]["policyRows"][0]["sagaId"] = None
    assert validate_domain_pack(null_saga).valid is True

    normalized_holdout = copy.deepcopy(base)
    normalized_holdout["goldSets"]["devJsonlPath"] = "gold-sets/./dev.jsonl"
    normalized_holdout["goldSets"]["lockedHoldoutJsonlPath"] = "gold-sets/dev.jsonl"
    holdout_result = validate_domain_pack(normalized_holdout)
    assert holdout_result.valid is False
    assert any(
        issue.kind == "semantic"
        and issue.validator_or_rule == "distinct_dev_and_holdout"
        for issue in holdout_result.issues
    )


def test_validate_policy_row_accepts_valid_and_rejects_invalid(
    tmp_path: Path,
) -> None:
    valid_pack_path = (
        FIXTURES_ROOT / "domain-pack-v1" / "valid" / "workflow-invoice-disputes.json"
    )
    valid_pack = json.loads(valid_pack_path.read_text(encoding="utf-8"))
    policy_row = valid_pack["intents"]["policyRows"][0]

    accepted = validate_policy_row(policy_row)
    assert accepted.valid is True
    assert isinstance(accepted.model, PolicyRow)
    assert accepted.issues == ()

    yaml_row_path = tmp_path / "policy-row.yaml"
    yaml_row_path.write_text(
        yaml.safe_dump(policy_row, sort_keys=False), encoding="utf-8"
    )
    accepted_yaml = validate_policy_row(yaml_row_path)
    assert accepted_yaml.valid is True
    assert accepted_yaml.model == accepted.model

    invalid_demote = copy.deepcopy(policy_row)
    invalid_demote["circuitBreaker"]["demoteToTier"] = "assist"
    rejected_demote = validate_policy_row(invalid_demote)
    assert rejected_demote.valid is False
    assert any(
        issue.kind == "schema"
        and issue.path == "circuitBreaker.demoteToTier"
        and issue.validator_or_rule == "const"
        for issue in rejected_demote.issues
    )

    invalid_tier = copy.deepcopy(policy_row)
    invalid_tier["autonomyTier"] = "autonomous"
    rejected_tier = validate_policy_row(invalid_tier)
    assert rejected_tier.valid is False
    assert any(
        issue.kind == "schema"
        and issue.path == "autonomyTier"
        and issue.validator_or_rule == "enum"
        for issue in rejected_tier.issues
    )


def test_models_forbid_extra_fields() -> None:
    coding_path = (
        FIXTURES_ROOT / "coding-agent-v1" / "valid" / "coding-agent-assist.json"
    )
    coding_data = json.loads(coding_path.read_text(encoding="utf-8"))
    coding_data["unexpectedField"] = True
    with pytest.raises(PydanticValidationError):
        CodingAgentContract.model_validate(coding_data)

    domain_path = (
        FIXTURES_ROOT / "domain-pack-v1" / "valid" / "workflow-invoice-disputes.json"
    )
    domain_data = json.loads(domain_path.read_text(encoding="utf-8"))
    domain_data["unexpectedField"] = True
    with pytest.raises(PydanticValidationError):
        DomainPackContract.model_validate(domain_data)

    policy_row = domain_data["intents"]["policyRows"][0]
    policy_row["unexpectedField"] = True
    with pytest.raises(PydanticValidationError):
        PolicyRow.model_validate(policy_row)


def test_load_errors_raise_contract_load_error(tmp_path: Path) -> None:
    with pytest.raises(ContractLoadError):
        validate_coding_agent(tmp_path / "does-not-exist.json")

    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ContractLoadError):
        validate_coding_agent(bad_json)

    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("stages: [unclosed\n", encoding="utf-8")
    with pytest.raises(ContractLoadError):
        validate_domain_pack(bad_yaml)

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("   \n", encoding="utf-8")
    with pytest.raises(ContractLoadError):
        validate_domain_pack(empty_file)
