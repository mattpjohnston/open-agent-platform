"""Command-line entrypoint for the oap-coding-agent dry-run stage runner."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .orchestrator import (
    CiRoundLimitExceededError,
    OrchestratorError,
    UnknownOrchestratorError,
    load_orchestrator,
)
from .runner import (
    CodingAgentDryRunRunner,
    DryRunResult,
    StageExecutionError,
    file_patch_propose_standin,
)
from .validation import RepoFoundationsError, WorkflowValidationError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m oap_coding_agent",
        description=(
            "Phase 1 deterministic dry-run stage runner for oap/coding-agent/v1 "
            "workflows backed by an OrchestratorAdapter."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Validate a coding-agent.yaml via `oap validate` and execute dry-run stages.",
    )
    run_parser.add_argument(
        "workflow",
        type=Path,
        help="Path to the coding-agent.yaml or .json workflow document.",
    )
    run_parser.add_argument(
        "--idempotency-key",
        required=True,
        help="Stable idempotencyKey (8..256 chars) for durable start/resume.",
    )
    run_parser.add_argument(
        "--db",
        type=Path,
        required=True,
        help="Path to the local SQLite ledger file.",
    )
    run_parser.add_argument(
        "--repo-dir",
        type=Path,
        required=True,
        help="Working repository directory where deterministic stage commands run.",
    )
    run_parser.add_argument(
        "--artifact-dir",
        type=Path,
        required=True,
        help="Directory where local patch artifacts and dry-run audit records are written.",
    )
    run_parser.add_argument(
        "--orchestrator",
        default="sqlite",
        help="Registered oap.orchestrators entry-point name (default: sqlite).",
    )
    run_parser.add_argument(
        "--actor",
        default="local-dry-run",
        help="Actor or requester identifier written into the dry-run AuditRecord.",
    )
    run_parser.add_argument(
        "--source-commit",
        default=None,
        help="Optional source commit SHA or case identifier for AuditRecord provenance.",
    )
    run_parser.add_argument(
        "--patch-file",
        type=Path,
        default=None,
        help="Optional local unified diff fixture file used by the propose stand-in.",
    )
    run_parser.add_argument(
        "--verify-repo-foundations",
        action="store_true",
        help="Verify repoFoundations paths and AGENTS.md line cap on disk before running.",
    )
    run_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    return parser


def _result_to_dict(result: DryRunResult) -> dict[str, object]:
    return {
        "runId": result.run_id,
        "idempotencyKey": result.idempotency_key,
        "workflowId": result.workflow_id,
        "state": result.state,
        "resumed": result.resumed,
        "executedStageIds": list(result.executed_stage_ids),
        "skippedStageIds": list(result.skipped_stage_ids),
        "stages": [
            {
                "stageIndex": stage.stage_index,
                "stageId": stage.stage_id,
                "stageKind": stage.stage_kind,
                "state": stage.state,
                "attemptCount": stage.attempt_count,
                "completionCount": stage.completion_count,
            }
            for stage in result.stages
        ],
        "patchArtifactPath": (
            str(result.patch_artifact_path)
            if result.patch_artifact_path is not None
            else None
        ),
        "patchSha256": result.patch_sha256,
        "auditRecordPath": (
            str(result.audit_record_path)
            if result.audit_record_path is not None
            else None
        ),
    }


def _print_result_text(result: DryRunResult) -> None:
    print(f"run_id: {result.run_id}")
    print(f"idempotency_key: {result.idempotency_key}")
    print(f"workflow_id: {result.workflow_id}")
    print(f"state: {result.state}")
    print(f"resumed: {str(result.resumed).lower()}")
    print(f"executed_stages: {', '.join(result.executed_stage_ids) or '(none)'}")
    print(f"skipped_stages: {', '.join(result.skipped_stage_ids) or '(none)'}")
    if result.patch_artifact_path is not None:
        print(f"patch_artifact: {result.patch_artifact_path}")
    if result.audit_record_path is not None:
        print(f"audit_record: {result.audit_record_path}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command != "run":
        parser.error(f"unknown command: {args.command}")
        return 2

    propose_handler = (
        file_patch_propose_standin(args.patch_file)
        if args.patch_file is not None
        else None
    )

    try:
        orchestrator = load_orchestrator(args.orchestrator, database_path=args.db)
    except UnknownOrchestratorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    with orchestrator:
        runner = CodingAgentDryRunRunner(
            orchestrator,
            propose_handler=propose_handler,
        )
        try:
            result = runner.run(
                args.workflow,
                idempotency_key=args.idempotency_key,
                repo_dir=args.repo_dir,
                artifact_dir=args.artifact_dir,
                actor=args.actor,
                source_commit=args.source_commit,
                verify_foundations=args.verify_repo_foundations,
            )
        except WorkflowValidationError as exc:
            if exc.stderr.strip():
                print(exc.stderr.rstrip(), file=sys.stderr)
            else:
                print(f"error: {exc}", file=sys.stderr)
            return exc.exit_code
        except (
            RepoFoundationsError,
            StageExecutionError,
            CiRoundLimitExceededError,
            OrchestratorError,
        ) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.format == "json":
        print(json.dumps(_result_to_dict(result), indent=2))
    else:
        _print_result_text(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
