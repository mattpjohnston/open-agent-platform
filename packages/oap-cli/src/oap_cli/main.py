"""Command-line entrypoint for Open Agent Platform."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml
from oap_contracts.validators import (
    ContractLoadError,
    ValidationIssue,
    ValidationResult,
    validate_coding_agent,
    validate_domain_pack,
)
from oap_core.config import (
    ConfigMergeError,
    ConfigParseError,
    ConfigValidationError,
    InitConflictError,
    MergedConfig,
    OperationInputError,
    OperationValidationError,
    add_plugin,
    add_skill,
    init_repository_config,
    load_merged_config,
    render_config_yaml,
    validate_config_file,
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

from .agent_runner import run_agent
from .results import DEFAULT_MAX_OUTPUT_BYTES, ResultError, ResultValidationError
from .runtime_protocol import (
    RuntimeRegistryError,
    TranslationError,
    UnknownRuntimeError,
)

CONTRACT_VALIDATORS: dict[str, Callable[[str | Path], ValidationResult[Any]]] = {
    "coding-agent": validate_coding_agent,
    "domain-pack": validate_domain_pack,
}
VALIDATE_TARGETS: tuple[str, ...] = (*CONTRACT_VALIDATORS, "config")
INSTALL_SCOPES: tuple[str, ...] = ("user", "repository", "local")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oap",
        description="Open Agent Platform command-line interface.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate a Layer 4 contract document or oap/config/v1 YAML file.",
    )
    validate_parser.add_argument(
        "contract",
        choices=VALIDATE_TARGETS,
        help="Document type to validate.",
    )
    validate_parser.add_argument(
        "path",
        type=Path,
        help="Path to the JSON or YAML document.",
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

    init_parser = subparsers.add_parser(
        "init",
        help="Create the repository (.oap/config.yaml) configuration layer idempotently.",
    )
    init_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="Target directory (default: current working directory, resolving to git root).",
    )
    init_parser.add_argument(
        "--working-dir",
        action="store_true",
        help="Initialize .oap/config.yaml in the target directory instead of the git root.",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .oap/config.yaml whose content differs.",
    )

    plugin_parser = subparsers.add_parser(
        "plugin",
        help="Manage locally installed OAP plugins.",
    )
    plugin_subparsers = plugin_parser.add_subparsers(
        dest="plugin_command",
        required=True,
    )
    plugin_add_parser = plugin_subparsers.add_parser(
        "add",
        help="Validate and install a local plugin directory.",
    )
    plugin_add_parser.add_argument(
        "source",
        type=str,
        help="Local directory path to the plugin fixture.",
    )
    plugin_add_parser.add_argument(
        "--scope",
        choices=INSTALL_SCOPES,
        default="user",
        help="Target configuration layer to update (default: user).",
    )
    plugin_add_parser.add_argument(
        "--cwd",
        type=Path,
        default=None,
        help="Working directory used when resolving repository or local scopes.",
    )

    skill_parser = subparsers.add_parser(
        "skill",
        help="Manage locally installed OAP skills.",
    )
    skill_subparsers = skill_parser.add_subparsers(
        dest="skill_command",
        required=True,
    )
    skill_add_parser = skill_subparsers.add_parser(
        "add",
        help="Lint and install a local single-skill directory.",
    )
    skill_add_parser.add_argument(
        "source",
        type=str,
        help="Local directory path to the skill directory containing SKILL.md.",
    )
    skill_add_parser.add_argument(
        "--scope",
        choices=INSTALL_SCOPES,
        default="user",
        help="Target configuration layer to update (default: user).",
    )
    skill_add_parser.add_argument(
        "--tier",
        choices=tuple(tier.value for tier in SkillTier),
        default=None,
        help="Explicit skill tier override.",
    )
    skill_add_parser.add_argument(
        "--cwd",
        type=Path,
        default=None,
        help="Working directory used when resolving repository or local scopes.",
    )

    config_parser = subparsers.add_parser(
        "config",
        help="Inspect the merged six-layer additive YAML configuration.",
    )
    config_subparsers = config_parser.add_subparsers(
        dest="config_command",
        required=True,
    )
    config_show_parser = config_subparsers.add_parser(
        "show",
        help="Merge all six layers and print the result, provenance, and scalar conflicts.",
    )
    config_show_parser.add_argument(
        "--format",
        choices=("text", "yaml", "json"),
        default="text",
        help="Output format (default: text).",
    )
    config_show_parser.add_argument(
        "--company-config",
        type=Path,
        default=None,
        help="Explicit path to the Company layer YAML file.",
    )
    config_show_parser.add_argument(
        "--group-config",
        type=Path,
        default=None,
        help="Explicit path to the Group/Domain layer YAML file.",
    )
    config_show_parser.add_argument(
        "--cwd",
        type=Path,
        default=None,
        help="Working directory for repository, working_dir, and local_override discovery.",
    )

    agent_parser = subparsers.add_parser(
        "agent",
        help="Translate six-layer config and run a configured agent runtime.",
    )
    agent_subparsers = agent_parser.add_subparsers(
        dest="agent_command",
        required=True,
    )
    agent_run_parser = agent_subparsers.add_parser(
        "run",
        help=(
            "Merge six-layer config, write native runtime config files, run the "
            "runtime binary, and record a bounded result JSON file."
        ),
    )
    agent_run_parser.add_argument(
        "runtime",
        type=str,
        help="Target runtime identifier (registered by installed runtime adapters).",
    )
    agent_run_parser.add_argument(
        "--cwd",
        type=Path,
        default=None,
        help="Working directory for layer discovery and child execution.",
    )
    agent_run_parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Directory where native translated config files are written (default: --cwd).",
    )
    agent_run_parser.add_argument(
        "--company-config",
        type=Path,
        default=None,
        help="Explicit path to the Company layer YAML file.",
    )
    agent_run_parser.add_argument(
        "--group-config",
        type=Path,
        default=None,
        help="Explicit path to the Group/Domain layer YAML file.",
    )
    agent_run_parser.add_argument(
        "--results-dir",
        type=Path,
        default=None,
        help="Directory for result JSON files (default: OAP_RESULTS_DIR or /tmp/oap-results).",
    )
    agent_run_parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=(
            "Maximum bytes retained per stream (stdout/stderr) in the result file "
            f"(default: {DEFAULT_MAX_OUTPUT_BYTES})."
        ),
    )
    agent_run_parser.add_argument(
        "runtime_args",
        nargs="*",
        help="Extra arguments forwarded to the runtime binary (place after '--').",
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
    if contract == "config":
        try:
            validate_config_file(path)
        except ConfigParseError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except ConfigValidationError as exc:
            print(f"config error: {exc}", file=sys.stderr)
            return 1
        print(f"ok: config {path}")
        return 0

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


def _run_init(args: argparse.Namespace) -> int:
    try:
        result = init_repository_config(
            args.path,
            working_dir_only=args.working_dir,
            force=args.force,
        )
    except InitConflictError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OperationInputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"{result.status}: {result.layer} config {result.config_path}")
    return 0


def _print_operation_validation_error(exc: OperationValidationError) -> None:
    print(f"error: {exc}", file=sys.stderr)
    for issue in exc.validation_issues:
        print(_format_issue(issue), file=sys.stderr)
    for finding in exc.lint_findings:
        print(_format_lint_finding(finding), file=sys.stderr)


def _run_plugin_add(args: argparse.Namespace) -> int:
    try:
        result = add_plugin(
            args.source,
            scope=args.scope,
            cwd=args.cwd,
        )
    except OperationValidationError as exc:
        _print_operation_validation_error(exc)
        return 1
    except (OperationInputError, ConfigParseError, ConfigValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(
        f"{result.status}: plugin {result.item_id} -> {result.install_path} "
        f"(contract={result.contract_kind}, skills={len(result.skills)}, "
        f"config={result.config_path})"
    )
    return 0


def _run_skill_add(args: argparse.Namespace) -> int:
    tier_override = SkillTier(args.tier) if args.tier is not None else None
    try:
        result = add_skill(
            args.source,
            scope=args.scope,
            tier_override=tier_override,
            cwd=args.cwd,
        )
    except OperationValidationError as exc:
        _print_operation_validation_error(exc)
        return 1
    except (OperationInputError, ConfigParseError, ConfigValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(
        f"{result.status}: skill {result.item_id} -> {result.install_path} "
        f"(tier={result.tier}, config={result.config_path})"
    )
    return 0


def _format_merged_config_text(merged: MergedConfig) -> str:
    lines: list[str] = [
        "# Layers (rank 1 broadest to rank 6 most specific; higher rank wins conflicting scalars)",
    ]
    for status in merged.layers:
        src = status.source if status.source is not None else "<none>"
        lines.append(f"{status.rank}. {status.layer.value} [{status.status}] {src}")

    lines.append("")
    lines.append("# Merged configuration")
    lines.append(render_config_yaml(merged.config).rstrip("\n"))

    lines.append("")
    lines.append("# Provenance")
    if merged.provenance:
        for path, owners in sorted(merged.provenance.items()):
            owner_list = ", ".join(layer.value for layer in owners)
            lines.append(f"{path}: {owner_list}")
    else:
        lines.append("(none)")

    lines.append("")
    lines.append(f"# Scalar conflicts ({len(merged.conflicts)})")
    if merged.conflicts:
        for conflict in merged.conflicts:
            lines.append(
                f"{conflict.path}: {conflict.winning_layer.value}={conflict.winning_value!r} "
                f"overrode {conflict.overridden_layer.value}={conflict.overridden_value!r}"
            )
    else:
        lines.append("(none)")

    return "\n".join(lines)


def _run_config_show(args: argparse.Namespace) -> int:
    try:
        merged = load_merged_config(
            cwd=args.cwd,
            company_config=args.company_config,
            group_config=args.group_config,
        )
    except ConfigParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ConfigValidationError, ConfigMergeError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(merged.to_dict(), indent=2))
        return 0

    if args.format == "yaml":
        print(
            yaml.safe_dump(
                merged.to_dict(),
                sort_keys=False,
                default_flow_style=False,
                allow_unicode=False,
            ).rstrip("\n")
        )
        return 0

    print(_format_merged_config_text(merged))
    return 0


def _run_agent_run(args: argparse.Namespace) -> int:
    if args.max_output_bytes < 1:
        print(
            "error: --max-output-bytes must be a positive integer",
            file=sys.stderr,
        )
        return 2

    try:
        outcome = run_agent(
            args.runtime,
            runtime_args=args.runtime_args,
            cwd=args.cwd,
            target_dir=args.target_dir,
            company_config=args.company_config,
            group_config=args.group_config,
            results_dir=args.results_dir,
            max_output_bytes=args.max_output_bytes,
        )
    except (
        UnknownRuntimeError,
        RuntimeRegistryError,
        ConfigParseError,
        ResultValidationError,
        TranslationError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ConfigValidationError, ConfigMergeError, ResultError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 1

    for item in outcome.plan.unsupported:
        print(
            f"warning: unsupported for {outcome.runtime_id}: {item.path} ({item.reason})",
            file=sys.stderr,
        )

    if outcome.result.error is not None:
        print(f"error: {outcome.result.error}", file=sys.stderr)

    print(f"runtime: {outcome.runtime_id}")
    print(f"status: {outcome.result.status}")
    print(f"exit_code: {outcome.result.exit_code}")
    print(f"translated_files: {len(outcome.written_files)}")
    print(f"unsupported_items: {len(outcome.plan.unsupported)}")
    print(f"result_file: {outcome.result_path}")
    return outcome.result.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return _run_validate(args.contract, args.path)
    if args.command == "skill-lint":
        return _run_skill_lint(args)
    if args.command == "init":
        return _run_init(args)
    if args.command == "plugin" and args.plugin_command == "add":
        return _run_plugin_add(args)
    if args.command == "skill" and args.skill_command == "add":
        return _run_skill_add(args)
    if args.command == "config" and args.config_command == "show":
        return _run_config_show(args)
    if args.command == "agent" and args.agent_command == "run":
        return _run_agent_run(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
