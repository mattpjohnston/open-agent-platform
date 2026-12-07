"""Unit tests for the Phase 1 in-process SQLite OrchestratorAdapter."""

from __future__ import annotations

import socket
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from oap_adapter_local.orchestrator import LocalSQLiteOrchestrator
from oap_coding_agent.orchestrator import (
    CiRoundLimitExceededError,
    HumanDecision,
    HumanDecisionNotFoundError,
    OrchestratorAdapter,
    OrchestratorConflictError,
    OrchestratorError,
    OrchestratorStartRequest,
    OrchestratorValidationError,
    StageAlreadyCompletedError,
    StageOrderViolationError,
    load_orchestrator,
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is forbidden in Phase 1 orchestrator tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _sample_request(
    *,
    plane: str = "coding_agent",
    idempotency_key: str = "idem:coding-agent:payments-core:run-001",
    max_ci_rounds: int = 2,
    max_run_usd: float = 5.0,
    payload: Any = None,
) -> dict[str, Any]:
    return {
        "schemaVersion": "oap/orchestrator-start/v1",
        "plane": plane,
        "idempotencyKey": idempotency_key,
        "maxCiRounds": max_ci_rounds,
        "maxRunUsd": max_run_usd,
        "payload": payload if payload is not None else {"workflowId": "coding-agent-demo"},
    }


def _sample_audit_record(run_id: str) -> dict[str, Any]:
    return {
        "schemaVersion": "oap/audit-record/v1",
        "auditId": f"audit-{run_id}",
        "retentionTier": "audit_worm",
        "runId": run_id,
        "plane": "coding_agent",
        "actorOrRequester": "local-dry-run",
        "configId": "a" * 64,
        "promptSha256": "b" * 64,
        "skillsOverlayHash": "c" * 64,
        "sourceCommitOrCaseId": None,
        "authorizedToolNames": ["deterministic_lint", "repo_verify", "publish_dry_run"],
        "eligibilitySnapshotHash": None,
        "policyRowVersion": None,
        "approverId": None,
        "verifierPassed": True,
        "billedCostUsd": 0.0,
        "estimatedListUsd": 0.0,
        "modelSystem": "local_dry_run",
        "modelSnapshot": "deterministic-standin-v1",
        "outputDigest": "d" * 64,
        "recordedAtIso": "2026-12-07T18:30:00Z",
    }


def test_entry_point_discovery_and_protocol_satisfaction(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.sqlite3"
    with load_orchestrator("sqlite", database_path=db_path) as orchestrator:
        assert isinstance(orchestrator, OrchestratorAdapter)
        assert isinstance(orchestrator, LocalSQLiteOrchestrator)
        assert orchestrator.database_path == db_path


def test_start_or_resume_validates_contract_and_idempotently_resumes(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "runs.sqlite3"
    req = OrchestratorStartRequest(
        plane="coding_agent",
        idempotency_key="idem:coding-agent:demo:0001",
        max_ci_rounds=2,
        max_run_usd=5.0,
        payload={"workflowId": "coding-agent-demo", "attempt": "initial"},
    )

    with LocalSQLiteOrchestrator(db_path) as orch:
        handle1 = orch.start_or_resume(req)
        assert handle1.created is True
        assert handle1.state == "running"
        assert handle1.resume_count == 0
        assert orch.table_counts()["orchestrator_runs"] == 1

        handle2 = orch.start_or_resume(req)
        assert handle2.created is False
        assert handle2.run_id == handle1.run_id
        assert handle2.state == "running"
        assert handle2.resume_count == 1
        assert orch.table_counts()["orchestrator_runs"] == 1

        with pytest.raises(OrchestratorConflictError) as exc_info:
            orch.start_or_resume(_sample_request(idempotency_key=req.idempotency_key, max_ci_rounds=1))
        assert exc_info.value.field == "maxCiRounds"

        completed = orch.complete_run(handle1.run_id)
        assert completed.state == "completed"

        handle3 = orch.start_or_resume(req)
        assert handle3.created is False
        assert handle3.run_id == handle1.run_id
        assert handle3.state == "completed"
        assert handle3.resume_count == 1
        assert orch.table_counts()["orchestrator_runs"] == 1


@pytest.mark.parametrize(
    "bad_request",
    [
        _sample_request(max_ci_rounds=3),
        _sample_request(max_ci_rounds=-1),
        _sample_request(max_run_usd=0.0),
        _sample_request(idempotency_key="short"),
        _sample_request(plane="unknown_plane"),
        {**_sample_request(), "extraField": True},
    ],
)
def test_start_or_resume_rejects_invalid_requests_without_writing_rows(
    bad_request: dict[str, Any],
) -> None:
    with LocalSQLiteOrchestrator(":memory:") as orch:
        with pytest.raises(OrchestratorValidationError):
            orch.start_or_resume(bad_request)
        assert orch.table_counts()["orchestrator_runs"] == 0


def test_stage_ordering_completion_guard_and_crash_reconciliation(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "stages.sqlite3"
    req = _sample_request(idempotency_key="idem:coding-agent:stages:0001")

    with LocalSQLiteOrchestrator(db_path) as orch:
        handle = orch.start_or_resume(req)

        # Out-of-order start before stage 0 completes must fail.
        with pytest.raises(StageOrderViolationError) as order_err:
            orch.begin_stage(
                handle.run_id,
                stage_index=1,
                stage_id="lint",
                stage_kind="deterministic_lint",
            )
        assert order_err.value.incomplete_index == 0

        s0 = orch.begin_stage(
            handle.run_id,
            stage_index=0,
            stage_id="propose",
            stage_kind="propose_patch_or_triage",
        )
        assert s0.state == "running"
        assert s0.attempt_count == 1
        assert s0.completion_count == 0

        s0_done = orch.complete_stage(
            handle.run_id,
            stage_id="propose",
            output={"patchSha256": "a" * 64},
        )
        assert s0_done.state == "completed"
        assert s0_done.completion_count == 1

        # Re-starting or re-completing a completed stage must fail.
        with pytest.raises(StageAlreadyCompletedError):
            orch.begin_stage(
                handle.run_id,
                stage_index=0,
                stage_id="propose",
                stage_kind="propose_patch_or_triage",
            )
        with pytest.raises(StageAlreadyCompletedError):
            orch.complete_stage(handle.run_id, stage_id="propose")

        # Begin stage 1 then simulate an abrupt process crash by closing the connection.
        s1_crashed = orch.begin_stage(
            handle.run_id,
            stage_index=1,
            stage_id="lint",
            stage_kind="deterministic_lint",
        )
        assert s1_crashed.state == "running"
        assert s1_crashed.attempt_count == 1

    # Reopen on-disk SQLite ledger after simulated crash.
    with LocalSQLiteOrchestrator(db_path) as reopened:
        resumed = reopened.start_or_resume(req)
        assert resumed.run_id == handle.run_id
        assert resumed.created is False

        stages_before = reopened.list_stages(resumed.run_id)
        assert [(s.stage_id, s.state, s.attempt_count, s.completion_count) for s in stages_before] == [
            ("propose", "completed", 1, 1),
            ("lint", "running", 1, 0),
        ]

        # Reconcile stale running stage 1: increments attempt_count, does not add a second row.
        s1_retry = reopened.begin_stage(
            resumed.run_id,
            stage_index=1,
            stage_id="lint",
            stage_kind="deterministic_lint",
        )
        assert s1_retry.state == "running"
        assert s1_retry.attempt_count == 2
        assert s1_retry.completion_count == 0

        s1_done = reopened.complete_stage(
            resumed.run_id, stage_id="lint", output={"exitCode": 0}
        )
        assert s1_done.state == "completed"
        assert s1_done.completion_count == 1
        assert reopened.table_counts()["orchestrator_stages"] == 2


def test_ci_round_cap_persists_across_redrives(tmp_path: Path) -> None:
    db_path = tmp_path / "ci-rounds.sqlite3"
    req = _sample_request(idempotency_key="idem:coding-agent:ci-cap:0001", max_ci_rounds=2)

    with LocalSQLiteOrchestrator(db_path) as orch:
        handle = orch.start_or_resume(req)
        assert orch.record_ci_round(handle.run_id) == 1

    with LocalSQLiteOrchestrator(db_path) as reopened:
        resumed = reopened.start_or_resume(req)
        assert resumed.ci_rounds_used == 1
        assert reopened.record_ci_round(resumed.run_id) == 2

        with pytest.raises(CiRoundLimitExceededError) as exc_info:
            reopened.record_ci_round(resumed.run_id)
        assert exc_info.value.ci_rounds_used == 2
        assert exc_info.value.max_ci_rounds == 2

        run_row = reopened.get_run(resumed.run_id)
        assert run_row is not None
        assert run_row.ci_rounds_used == 2


def test_signal_human_decision_approve_reject_unknown_and_idempotency(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "human-gate.sqlite3"
    with LocalSQLiteOrchestrator(db_path) as orch:
        with pytest.raises(HumanDecisionNotFoundError):
            orch.signal_human_decision(
                "tok-missing-0001",
                HumanDecision(approved=True, approver_id="alice", rule_id="rule-1"),
            )

        # Approval flow + idempotent replay + conflict rejection.
        h1 = orch.start_or_resume(
            _sample_request(idempotency_key="idem:workflow:gate-approve:0001", plane="workflow")
        )
        paused1 = orch.pause_for_human_decision(h1.run_id, "tok-approve-0001")
        assert paused1.state == "waiting_human"

        dec1 = HumanDecision(approved=True, approver_id="reviewer-1", rule_id="rule-pr-42")
        rec1 = orch.signal_human_decision("tok-approve-0001", dec1)
        assert rec1.approved is True
        assert rec1.run_id == h1.run_id
        run1 = orch.get_run(h1.run_id)
        assert run1 is not None and run1.state == "running"
        assert run1.waiting_task_token is None

        # Identical replay is idempotent.
        rec1_replay = orch.signal_human_decision("tok-approve-0001", dec1)
        assert rec1_replay == rec1
        assert orch.table_counts()["orchestrator_human_decisions"] == 1

        # Conflicting replay raises OrchestratorConflictError.
        with pytest.raises(OrchestratorConflictError):
            orch.signal_human_decision(
                "tok-approve-0001",
                HumanDecision(approved=False, approver_id="reviewer-1", rule_id="rule-pr-42"),
            )

        # Rejection flow transitions run to failed.
        h2 = orch.start_or_resume(
            _sample_request(idempotency_key="idem:workflow:gate-reject:0002", plane="workflow")
        )
        orch.pause_for_human_decision(h2.run_id, "tok-reject-0002")
        rec2 = orch.signal_human_decision(
            "tok-reject-0002",
            HumanDecision(approved=False, approver_id="reviewer-2", rule_id="rule-pr-99"),
        )
        assert rec2.approved is False
        run2 = orch.get_run(h2.run_id)
        assert run2 is not None and run2.state == "failed"
        assert run2.error_message is not None and "reviewer-2" in run2.error_message


def test_record_audit_validates_and_is_idempotent() -> None:
    with LocalSQLiteOrchestrator(":memory:") as orch:
        handle = orch.start_or_resume(
            _sample_request(idempotency_key="idem:coding-agent:audit:0001")
        )
        audit = _sample_audit_record(handle.run_id)

        entry1 = orch.record_audit(handle.run_id, audit)
        entry2 = orch.record_audit(handle.run_id, audit)
        assert entry1 == entry2
        assert orch.table_counts()["orchestrator_audit_records"] == 1

        bad_audit = dict(audit, retentionTier="not_worm")
        with pytest.raises(OrchestratorValidationError):
            orch.record_audit(handle.run_id, bad_audit)

        conflicting_audit = dict(audit, outputDigest="e" * 64)
        with pytest.raises(OrchestratorConflictError):
            orch.record_audit(handle.run_id, conflicting_audit)


def test_sqlite_check_constraints_and_demote_run(tmp_path: Path) -> None:
    db_path = tmp_path / "constraints.sqlite3"
    with LocalSQLiteOrchestrator(db_path) as orch:
        handle = orch.start_or_resume(
            _sample_request(idempotency_key="idem:coding-agent:demote:0001")
        )
        demoted = orch.demote_run(handle.run_id, reason="circuit breaker tripped")
        assert demoted.state == "demoted_off"
        with pytest.raises(OrchestratorError):
            orch.begin_stage(
                handle.run_id,
                stage_index=0,
                stage_id="propose",
                stage_kind="propose_patch_or_triage",
            )

    # Verify SQLite itself enforces max_ci_rounds <= 2 and completion_count in (0, 1).
    raw_con = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            raw_con.execute(
                """
                INSERT INTO orchestrator_runs (
                    run_id, idempotency_key, plane, state, max_ci_rounds,
                    ci_rounds_used, max_run_usd_micros, spent_usd_micros,
                    payload_json, payload_sha256, resume_count,
                    created_at_iso, updated_at_iso
                )
                VALUES (
                    'run-bad-1', 'idem:bad:0001', 'coding_agent', 'running', 3,
                    0, 1000000, 0, '{}', '0', 0,
                    '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z'
                )
                """
            )
    finally:
        raw_con.close()
