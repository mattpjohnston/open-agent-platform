"""Command-line entrypoint for Open Agent Platform."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from oap_contracts.validators import (
    ContractLoadError,
    ValidationIssue,
    ValidationResult,
    validate_coding_agent,
    validate_domain_pack,
)

CONTRACT_VALIDATORS: dict[str, Callable[[str | Path], ValidationResult[Any]]] = {
    "coding-agent": validate_coding_agent,
    "domain-pack": validate_domain_pack,
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oap",
        description="Open Agent Platform command-line interface.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate a Layer 4 contract document.",
    )
    validate_parser.add_argument(
        "contract",
        choices=tuple(CONTRACT_VALIDATORS),
        help="Contract type to validate.",
    )
    validate_parser.add_argument(
        "path",
        type=Path,
        help="Path to the JSON or YAML contract file.",
    )
    return parser


def _format_issue(issue: ValidationIssue) -> str:
    label = "rule" if issue.kind == "semantic" else "validator"
    return (
        f"{issue.kind} error: path={issue.path} "
        f"{label}={issue.validator_or_rule}: {issue.message}"
    )


def _run_validate(contract: str, path: Path) -> int:
    validator = CONTRACT_VALIDATORS[contract]
    try:
        result = validator(path)
    except ContractLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if result.valid:
        print(f"ok: {contract} {path}")
        return 0

    for issue in result.issues:
        print(_format_issue(issue), file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _run_validate(args.contract, args.path)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
