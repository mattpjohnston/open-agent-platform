"""Deterministic Phase 1 dry-run stage runner for oap/coding-agent/v1 workflows."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from oap_contracts.canonical_json import jcs_bytes, jcs_serialize
from oap_contracts.models.coding_agent import CodingAgentContract, Stage, StageKind
from oap_contracts.validators import validate_contract

from .orchestrator import (
    CiRoundLimitExceededError,
    OrchestratorAdapter,
    OrchestratorError,
    OrchestratorStartRequest,
    RunState,
    StageRecord,
    utc_now_iso,
)
from .validation import validate_workflow_file, verify_repo_foundations

STRIPPED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "FORGE_TOKEN",
        "BITBUCKET_TOKEN",
        "AZURE_DEVOPS_EXT_PAT",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    }
)
FORBIDDEN_PATCH_MARKERS: tuple[str, ...] = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "ghp_",
    "github_pat_",
)


class StageExecutionError(Exception):
    """Raised when a coding-agent stage fails during dry-run execution."""

    def __init__(
        self,
        *,
        run_id: str,
        stage_id: str,
        stage_kind: StageKind,
        detail: str,
        exit_code: int | None = None,
    ) -> None:
        super().__init__(
            f"Stage {stage_id!r} ({stage_kind}) failed for run {run_id!r}: {detail}"
        )
        self.run_id = run_id
        self.stage_id = stage_id
        self.stage_kind = stage_kind
        self.detail = detail
        self.exit_code = exit_code


@dataclass(frozen=True)
class ProposedPatch:
    """Deterministic patch output returned by a local propose stand-in."""

    diff_text: str
    summary: str = "deterministic dry-run patch"


@dataclass(frozen=True)
class CommandResult:
    """Result of executing a local deterministic stage command."""

    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class StageExecutionContext:
    """Immutable context supplied to stage handlers."""

    run_id: str
    idempotency_key: str
    contract: CodingAgentContract
    stage: Stage
    stage_index: int
    repo_dir: Path
    run_artifact_dir: Path
    stage_artifact_dir: Path


@dataclass(frozen=True)
class DryRunResult:
    """Observable outcome of a coding-agent dry-run invocation."""

    run_id: str
    idempotency_key: str
    workflow_id: str
    state: RunState
    resumed: bool
    executed_stage_ids: tuple[str, ...]
    skipped_stage_ids: tuple[str, ...]
    stages: tuple[StageRecord, ...]
    patch_artifact_path: Path | None
    patch_sha256: str | None
    audit_record_path: Path | None
    audit_record: dict[str, Any] | None


ProposeHandler = Callable[[StageExecutionContext], ProposedPatch]
CommandRunner = Callable[
    [Sequence[str], Path, int, Mapping[str, str]],
    CommandResult,
]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_bytes_atomic(target: Path, data: bytes) -> None:
    """Write data to a temporary sibling file and atomically replace target."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.tmp.{os.getpid()}.{uuid4().hex}"
    try:
        with tmp_path.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _sanitized_stage_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in STRIPPED_ENV_KEYS}
    env["OAP_DRY_RUN"] = "1"
    env["OAP_WORKER_HOLDS_FORGE_CREDENTIALS"] = "false"
    return env


def default_command_runner(
    command: Sequence[str],
    cwd: Path,
    timeout_seconds: int,
    env: Mapping[str, str],
) -> CommandResult:
    """Execute a local deterministic stage command with explicit timeout."""
    try:
        proc = subprocess.run(
            list(command),
            cwd=cwd,
            env=dict(env),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            exit_code=124,
            stdout=exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or ""),
            stderr=f"command timed out after {timeout_seconds}s: {list(command)}",
        )
    except OSError as exc:
        return CommandResult(
            exit_code=127,
            stdout="",
            stderr=f"failed to execute command {list(command)}: {exc}",
        )
    return CommandResult(
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def deterministic_propose_standin(ctx: StageExecutionContext) -> ProposedPatch:
    """Pure local deterministic stand-in for propose_patch_or_triage (zero model calls)."""
    lines = [
        "--- a/dry-run-placeholder.txt",
        "+++ b/dry-run-placeholder.txt",
        "@@ -0,0 +1,4 @@",
        f"+workflow_id: {ctx.contract.workflowId}",
        f"+owner_team: {ctx.contract.ownerTeam}",
        f"+stage_id: {ctx.stage.id}",
        f"+idempotency_key: {ctx.idempotency_key}",
        "",
    ]
    return ProposedPatch(
        diff_text="\n".join(lines),
        summary=f"deterministic local dry-run patch for {ctx.contract.workflowId}",
    )


def file_patch_propose_standin(patch_file: str | Path) -> ProposeHandler:
    """Return a ProposeHandler that reads a local unified diff fixture file."""
    source = Path(patch_file)

    def _propose(ctx: StageExecutionContext) -> ProposedPatch:
        diff_text = source.read_text(encoding="utf-8")
        return ProposedPatch(
            diff_text=diff_text,
            summary=f"local fixture patch {source.name} for {ctx.contract.workflowId}",
        )

    return _propose


def _compute_coding_agent_config_id(contract: CodingAgentContract) -> str:
    canonical = jcs_bytes(contract.model_dump(mode="json"))
    return _sha256_hex(b"coding-agent:v1\n" + canonical)


def _compute_skills_overlay_hash(contract: CodingAgentContract) -> str:
    refs = sorted(
        {
            ref
            for stage in contract.stages
            if stage.skillRefs
            for ref in stage.skillRefs
        }
    )
    return _sha256_hex(b"skills-refs:v1\n" + jcs_bytes(refs))


def _scan_patch_bytes(patch_bytes: bytes) -> None:
    if not patch_bytes.strip():
        raise ValueError("proposed patch artifact is empty")
    try:
        text = patch_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"proposed patch is not valid UTF-8: {exc}") from exc
    for marker in FORBIDDEN_PATCH_MARKERS:
        if marker in text:
            raise ValueError(
                f"proposed patch failed dry-run scan: found forbidden marker {marker!r}"
            )


class CodingAgentDryRunRunner:
    """Executes oap/coding-agent/v1 stages in declared order with durable SQLite resume."""

    def __init__(
        self,
        orchestrator: OrchestratorAdapter,
        *,
        propose_handler: ProposeHandler | None = None,
        command_runner: CommandRunner | None = None,
        oap_executable: Path | str | None = None,
    ) -> None:
        self._orchestrator = orchestrator
        self._propose_handler = propose_handler or deterministic_propose_standin
        self._command_runner = command_runner or default_command_runner
        self._oap_executable = oap_executable

    def run(
        self,
        contract_path: str | Path,
        *,
        idempotency_key: str,
        repo_dir: str | Path,
        artifact_dir: str | Path,
        actor: str = "local-dry-run",
        source_commit: str | None = None,
        verify_foundations: bool = False,
    ) -> DryRunResult:
        """Validate a coding-agent.yaml via `oap validate` and run its stages idempotently."""
        # Boundary validation runs BEFORE any orchestrator/SQLite write.
        contract = validate_workflow_file(
            contract_path,
            oap_executable=self._oap_executable,
        )
        repo_root = Path(repo_dir).resolve()
        if not repo_root.is_dir():
            raise FileNotFoundError(f"Repository directory does not exist: {repo_dir}")

        if verify_foundations:
            verify_repo_foundations(contract, repo_root)

        config_id = _compute_coding_agent_config_id(contract)
        start_request = OrchestratorStartRequest(
            plane="coding_agent",
            idempotency_key=idempotency_key,
            max_ci_rounds=contract.limits.maxCiRounds,
            max_run_usd=contract.limits.maxRunUsd,
            payload={
                "workflowId": contract.workflowId,
                "configId": config_id,
                "stageIds": [stage.id for stage in contract.stages],
                "publishMode": contract.publish.mode,
            },
        )
        handle = self._orchestrator.start_or_resume(start_request)
        resumed = not handle.created

        if handle.state == "completed":
            stages = self._orchestrator.list_stages(handle.run_id)
            return self._build_completed_result(
                handle_run_id=handle.run_id,
                idempotency_key=idempotency_key,
                workflow_id=contract.workflowId,
                state=handle.state,
                resumed=True,
                executed_stage_ids=(),
                skipped_stage_ids=tuple(stage.id for stage in contract.stages),
                stages=stages,
            )

        if handle.state != "running":
            raise OrchestratorError(
                f"Cannot execute coding-agent stages for run {handle.run_id!r} "
                f"in state {handle.state!r}"
            )

        run_artifact_dir = Path(artifact_dir).resolve() / handle.run_id
        run_artifact_dir.mkdir(parents=True, exist_ok=True)

        existing_by_id = {
            record.stage_id: record
            for record in self._orchestrator.list_stages(handle.run_id)
        }
        executed_stage_ids: list[str] = []
        skipped_stage_ids: list[str] = []

        for stage_index, stage in enumerate(contract.stages):
            existing = existing_by_id.get(stage.id)
            if existing is not None and existing.state == "completed":
                skipped_stage_ids.append(stage.id)
                continue

            self._orchestrator.begin_stage(
                handle.run_id,
                stage_index=stage_index,
                stage_id=stage.id,
                stage_kind=stage.kind,
            )
            ctx = StageExecutionContext(
                run_id=handle.run_id,
                idempotency_key=idempotency_key,
                contract=contract,
                stage=stage,
                stage_index=stage_index,
                repo_dir=repo_root,
                run_artifact_dir=run_artifact_dir,
                stage_artifact_dir=run_artifact_dir / "stages" / stage.id,
            )

            try:
                stage_output = self._execute_stage(
                    ctx,
                    config_id=config_id,
                    actor=actor,
                    source_commit=source_commit,
                )
            except (StageExecutionError, CiRoundLimitExceededError) as exc:
                self._orchestrator.fail_stage(
                    handle.run_id,
                    stage_id=stage.id,
                    error_message=str(exc),
                )
                self._orchestrator.fail_run(
                    handle.run_id,
                    error_message=str(exc),
                )
                raise

            self._orchestrator.complete_stage(
                handle.run_id,
                stage_id=stage.id,
                output=stage_output,
            )
            executed_stage_ids.append(stage.id)

        final_handle = self._orchestrator.complete_run(handle.run_id)
        final_stages = self._orchestrator.list_stages(handle.run_id)
        return self._build_completed_result(
            handle_run_id=final_handle.run_id,
            idempotency_key=idempotency_key,
            workflow_id=contract.workflowId,
            state=final_handle.state,
            resumed=resumed,
            executed_stage_ids=tuple(executed_stage_ids),
            skipped_stage_ids=tuple(skipped_stage_ids),
            stages=final_stages,
        )

    def _build_completed_result(
        self,
        *,
        handle_run_id: str,
        idempotency_key: str,
        workflow_id: str,
        state: RunState,
        resumed: bool,
        executed_stage_ids: tuple[str, ...],
        skipped_stage_ids: tuple[str, ...],
        stages: tuple[StageRecord, ...],
    ) -> DryRunResult:
        patch_artifact_path: Path | None = None
        patch_sha256: str | None = None
        audit_record_path: Path | None = None
        for stage in stages:
            if stage.stage_kind == "publish_dry_run" and stage.output is not None:
                raw_patch_path = stage.output.get("patchArtifactPath")
                raw_patch_sha = stage.output.get("patchSha256")
                raw_audit_path = stage.output.get("auditRecordPath")
                if isinstance(raw_patch_path, str):
                    patch_artifact_path = Path(raw_patch_path)
                if isinstance(raw_patch_sha, str):
                    patch_sha256 = raw_patch_sha
                if isinstance(raw_audit_path, str):
                    audit_record_path = Path(raw_audit_path)

        audits = self._orchestrator.list_audit_records(handle_run_id)
        audit_record = audits[-1].record if audits else None

        return DryRunResult(
            run_id=handle_run_id,
            idempotency_key=idempotency_key,
            workflow_id=workflow_id,
            state=state,
            resumed=resumed,
            executed_stage_ids=executed_stage_ids,
            skipped_stage_ids=skipped_stage_ids,
            stages=stages,
            patch_artifact_path=patch_artifact_path,
            patch_sha256=patch_sha256,
            audit_record_path=audit_record_path,
            audit_record=audit_record,
        )

    def _execute_stage(
        self,
        ctx: StageExecutionContext,
        *,
        config_id: str,
        actor: str,
        source_commit: str | None,
    ) -> dict[str, Any]:
        kind = ctx.stage.kind
        if kind == "propose_patch_or_triage":
            return self._execute_propose(ctx)
        if kind in {"deterministic_lint", "repo_verify"}:
            return self._execute_command_stage(ctx)
        if kind == "ci_loop":
            return self._execute_ci_loop(ctx)
        if kind == "calibrated_check":
            return self._execute_calibrated_check(ctx)
        if kind == "publish_dry_run":
            return self._execute_publish_dry_run(
                ctx,
                config_id=config_id,
                actor=actor,
                source_commit=source_commit,
            )
        raise StageExecutionError(
            run_id=ctx.run_id,
            stage_id=ctx.stage.id,
            stage_kind=kind,
            detail=f"unsupported stage kind {kind!r}",
        )

    def _execute_propose(self, ctx: StageExecutionContext) -> dict[str, Any]:
        proposed = self._propose_handler(ctx)
        patch_bytes = proposed.diff_text.encode("utf-8")
        patch_sha = _sha256_hex(patch_bytes)
        patch_path = ctx.stage_artifact_dir / "proposed.patch"
        _write_bytes_atomic(patch_path, patch_bytes)
        return {
            "mode": "local_deterministic_standin",
            "proposedPatchPath": str(patch_path),
            "proposedPatchSha256": patch_sha,
            "byteLength": len(patch_bytes),
            "summary": proposed.summary,
        }

    def _execute_command_stage(self, ctx: StageExecutionContext) -> dict[str, Any]:
        command = ctx.stage.command
        if not command:
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail="stage missing required command argv",
            )
        result = self._command_runner(
            command,
            ctx.repo_dir,
            ctx.stage.timeoutSeconds,
            _sanitized_stage_env(),
        )
        log_payload = {
            "stageId": ctx.stage.id,
            "stageKind": ctx.stage.kind,
            "command": list(command),
            "exitCode": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
        log_path = ctx.stage_artifact_dir / "command-output.json"
        _write_bytes_atomic(
            log_path,
            (json.dumps(log_payload, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        if result.exit_code != 0:
            detail = (
                result.stderr.strip()
                or result.stdout.strip()
                or f"command exited with code {result.exit_code}"
            )
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                exit_code=result.exit_code,
                detail=detail,
            )
        return {
            "command": list(command),
            "exitCode": result.exit_code,
            "stdoutSha256": _sha256_hex(result.stdout.encode("utf-8")),
            "stderrSha256": _sha256_hex(result.stderr.encode("utf-8")),
            "logPath": str(log_path),
        }

    def _execute_ci_loop(self, ctx: StageExecutionContext) -> dict[str, Any]:
        round_number = self._orchestrator.record_ci_round(ctx.run_id)
        if ctx.stage.command:
            cmd_output = self._execute_command_stage(ctx)
            cmd_output["ciRound"] = round_number
            return cmd_output
        return {
            "ciRound": round_number,
            "mode": "local_dry_run_noop",
            "exitCode": 0,
        }

    def _execute_calibrated_check(self, ctx: StageExecutionContext) -> dict[str, Any]:
        if ctx.stage.command:
            return self._execute_command_stage(ctx)
        return {
            "mode": "local_dry_run_calibrated_check",
            "passed": True,
        }

    def _execute_publish_dry_run(
        self,
        ctx: StageExecutionContext,
        *,
        config_id: str,
        actor: str,
        source_commit: str | None,
    ) -> dict[str, Any]:
        if ctx.contract.publish.mode != "local_patch_artifact":
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail=f"unsupported publish mode {ctx.contract.publish.mode!r}",
            )
        if ctx.contract.publish.workerHoldsForgeCredentials:
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail="workerHoldsForgeCredentials must remain false",
            )

        completed_stages = self._orchestrator.list_stages(ctx.run_id)
        propose_stage = next(
            (
                stage
                for stage in reversed(completed_stages)
                if stage.stage_kind == "propose_patch_or_triage"
                and stage.state == "completed"
                and stage.output is not None
            ),
            None,
        )
        if propose_stage is None or propose_stage.output is None:
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail="no completed propose_patch_or_triage stage found in ledger",
            )

        proposed_path = Path(str(propose_stage.output["proposedPatchPath"]))
        expected_sha = str(propose_stage.output["proposedPatchSha256"])
        if not proposed_path.is_file():
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail=f"proposed patch file missing: {proposed_path}",
            )

        patch_bytes = proposed_path.read_bytes()
        actual_sha = _sha256_hex(patch_bytes)
        if actual_sha != expected_sha:
            raise StageExecutionError(
                run_id=ctx.run_id,
                stage_id=ctx.stage.id,
                stage_kind=ctx.stage.kind,
                detail=(
                    f"proposed patch digest mismatch: expected {expected_sha}, "
                    f"got {actual_sha}"
                ),
            )

        if ctx.contract.publish.requireScanPass:
            try:
                _scan_patch_bytes(patch_bytes)
            except ValueError as exc:
                raise StageExecutionError(
                    run_id=ctx.run_id,
                    stage_id=ctx.stage.id,
                    stage_kind=ctx.stage.kind,
                    detail=str(exc),
                ) from exc

        verifier_stages = [
            stage
            for stage in completed_stages
            if stage.stage_kind == "repo_verify" and stage.state == "completed"
        ]
        verifier_passed = bool(verifier_stages)

        patch_artifact_path = ctx.run_artifact_dir / "patch.diff"
        _write_bytes_atomic(patch_artifact_path, patch_bytes)

        authorized_tools = sorted(
            {
                stage.kind
                for stage in ctx.contract.stages
                if stage.kind != "propose_patch_or_triage"
            }
        )
        existing_audits = self._orchestrator.list_audit_records(ctx.run_id)
        if existing_audits:
            persisted = existing_audits[-1].record
            if (
                persisted.get("outputDigest") == actual_sha
                and persisted.get("configId") == config_id
            ):
                audit_record = persisted
            else:
                raise StageExecutionError(
                    run_id=ctx.run_id,
                    stage_id=ctx.stage.id,
                    stage_kind=ctx.stage.kind,
                    detail=(
                        "persisted audit record conflicts with current patch digest "
                        "or workflow configId"
                    ),
                )
        else:
            audit_record = {
                "schemaVersion": "oap/audit-record/v1",
                "auditId": f"audit-{ctx.run_id}",
                "retentionTier": "audit_worm",
                "runId": ctx.run_id,
                "plane": "coding_agent",
                "actorOrRequester": actor,
                "configId": config_id,
                "promptSha256": _sha256_hex(
                    f"dry-run-no-model:{ctx.contract.workflowId}:{ctx.idempotency_key}".encode()
                ),
                "skillsOverlayHash": _compute_skills_overlay_hash(ctx.contract),
                "sourceCommitOrCaseId": source_commit,
                "authorizedToolNames": authorized_tools,
                "eligibilitySnapshotHash": None,
                "policyRowVersion": None,
                "approverId": None,
                "verifierPassed": verifier_passed,
                "billedCostUsd": 0.0,
                "estimatedListUsd": 0.0,
                "modelSystem": "local_dry_run",
                "modelSnapshot": "deterministic-standin-v1",
                "outputDigest": actual_sha,
                "recordedAtIso": utc_now_iso(),
            }
            validation = validate_contract("audit-record-v1", audit_record)
            if not validation.valid:
                raise StageExecutionError(
                    run_id=ctx.run_id,
                    stage_id=ctx.stage.id,
                    stage_kind=ctx.stage.kind,
                    detail=f"dry-run AuditRecord failed schema check: {validation.issues}",
                )
            self._orchestrator.record_audit(ctx.run_id, audit_record)

        audit_record_path = ctx.run_artifact_dir / "audit-record.json"
        _write_bytes_atomic(
            audit_record_path,
            (jcs_serialize(audit_record) + "\n").encode("utf-8"),
        )

        return {
            "publishMode": ctx.contract.publish.mode,
            "scanPassed": True,
            "patchArtifactPath": str(patch_artifact_path),
            "patchSha256": actual_sha,
            "auditRecordPath": str(audit_record_path),
            "auditId": audit_record["auditId"],
        }
