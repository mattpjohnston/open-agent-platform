"""Command-line entrypoint for Open Agent Platform."""

from __future__ import annotations

import argparse
import json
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
from oap_core.skill_lint import (
    ALL_RULES,
    GUARD_RULES,
    STRUCTURAL_RULES,
    UPSTREAM_SPEC_RULE,
    LintFinding,
    SkillLintInputError,
    SkillTier,
    lint_path,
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

    skill_lint_parser = subparsers.add_parser(
        "skill-lint",
        help=(
            "Lint skills against the 15 Phase 1 structural rules, manifest pin, "
            ".mcp.json ban, 500-line cap, Always-on 5,000-token ceiling, and "
            "skills-ref validate."
        ),
    )
    skill_lint_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        help="Path to a skill directory or tiered plugins root.",
    )
    skill_lint_parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Explicit path to a skills-manifest.sha256.json file.",
    )
    skill_lint_parser.add_argument(
        "--skip-manifest",
        action="store_true",
        help="Skip SHA-256 manifest pin verification for local drafting.",
    )
    skill_lint_parser.add_argument(
        "--tier",
        choices=tuple(tier.value for tier in SkillTier),
        default=None,
        help="Override automatic path-based tier detection.",
    )
    skill_lint_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    skill_lint_parser.add_argument(
        "--with-snyk-scan",
        action="store_true",
        help=(
            "Optionally invoke snyk-agent-scan if installed and SNYK_TOKEN is set "
            "(never required in Phase 1; reports skipped rather than PASS)."
        ),
    )
    skill_lint_parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all Phase 1 skill-lint rules and guards and exit 0.",
    )
    return parser


def _format_issue(issue: ValidationIssue) -> str:
    label = "rule" if issue.kind == "semantic" else "validator"
    return (
        f"{issue.kind} error: path={issue.path} "
        f"{label}={issue.validator_or_rule}: {issue.message}"
    )


def _format_lint_finding(finding: LintFinding) -> str:
    location = (
        f"{finding.path}:{finding.line}" if finding.line is not None else finding.path
    )
    return f"violation: rule={finding.rule_id} path={location}: {finding.message}"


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


def _run_list_rules(output_format: str) -> int:
    catalog = (*ALL_RULES, UPSTREAM_SPEC_RULE)
    if output_format == "json":
        payload = [
            {
                "ruleId": rule.rule_id,
                "category": rule.category.value,
                "title": rule.title,
                "summary": rule.summary,
            }
            for rule in catalog
        ]
        print(json.dumps(payload, indent=2))
        return 0

    for rule in catalog:
        print(f"{rule.rule_id}\t{rule.category.value}\t{rule.title}: {rule.summary}")
    return 0


def _run_skill_lint(args: argparse.Namespace) -> int:
    if args.list_rules:
        return _run_list_rules(args.format)

    if args.path is None:
        print(
            "error: path is required unless --list-rules is specified",
            file=sys.stderr,
        )
        return 2

    tier_override = SkillTier(args.tier) if args.tier is not None else None
    try:
        report = lint_path(
            args.path,
            manifest_path=args.manifest,
            check_manifest=not args.skip_manifest,
            tier_override=tier_override,
            with_snyk_scan=args.with_snyk_scan,
        )
    except SkillLintInputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.ok else 1

    if report.snyk_scan.state == "skipped":
        print(
            f"snyk-agent-scan: skipped ({report.snyk_scan.reason})",
            file=sys.stderr,
        )
    elif report.snyk_scan.state == "failed":
        print(
            f"snyk-agent-scan: failed ({report.snyk_scan.reason})",
            file=sys.stderr,
        )
        for line in report.snyk_scan.findings:
            print(f"snyk-agent-scan: {line}", file=sys.stderr)

    if report.ok:
        print(
            f"ok: skill-lint {args.path} "
            f"(skills={len(report.skills)}, "
            f"always_on_tokens={report.always_on_tokens}, "
            f"rules={len(STRUCTURAL_RULES)}, "
            f"guards={len(GUARD_RULES)})"
        )
        return 0

    for finding in report.findings:
        print(_format_lint_finding(finding), file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _run_validate(args.contract, args.path)
    if args.command == "skill-lint":
        return _run_skill_lint(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
