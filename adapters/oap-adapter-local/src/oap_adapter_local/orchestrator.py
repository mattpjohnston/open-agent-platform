"""In-process SQLite OrchestratorAdapter implementation for Phase 1."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, Self, cast

from oap_coding_agent.orchestrator import (
    TERMINAL_RUN_STATES,
    VALID_STAGE_KINDS,
    AuditRecordEntry,
    CiRoundLimitExceededError,
    HumanDecision,
    HumanDecisionNotFoundError,
    HumanDecisionRecord,
    OrchestratorConflictError,
    OrchestratorError,
    OrchestratorPlane,
    OrchestratorRunHandle,
    OrchestratorStartRequest,
    OrchestratorValidationError,
    RunNotFoundError,
    RunRecord,
    RunState,
    StageAlreadyCompletedError,
    StageOrderViolationError,
    StageRecord,
    StageState,
    derive_run_id,
    micros_to_usd,
    usd_to_micros,
    utc_now_iso,
    validate_orchestrator_start_request,
)
from oap_contracts.canonical_json import jcs_serialize
from oap_contracts.models.coding_agent import StageKind
from oap_contracts.validators import validate_contract

ORCHESTRATOR_SQLITE_TABLES: tuple[str, ...] = (
    "orchestrator_runs",
    "orchestrator_stages",
    "orchestrator_human_decisions",
    "orchestrator_audit_records",
)

_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS orchestrator_runs (
        run_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL UNIQUE,
        plane TEXT NOT NULL CHECK (plane IN ('coding_agent', 'workflow')),
        state TEXT NOT NULL CHECK (
            state IN (
                'pending',
                'running',
                'waiting_human',
                'completed',
                'failed',
                'demoted_off'
            )
        ),
        max_ci_rounds INTEGER NOT NULL CHECK (
            max_ci_rounds >= 0 AND max_ci_rounds <= 2
        ),
        ci_rounds_used INTEGER NOT NULL DEFAULT 0 CHECK (
            ci_rounds_used >= 0 AND ci_rounds_used <= max_ci_rounds
        ),
        max_run_usd_micros INTEGER NOT NULL CHECK (max_run_usd_micros > 0),
        spent_usd_micros INTEGER NOT NULL DEFAULT 0 CHECK (spent_usd_micros >= 0),
        payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        resume_count INTEGER NOT NULL DEFAULT 0 CHECK (resume_count >= 0),
        waiting_task_token TEXT UNIQUE,
        error_message TEXT,
        created_at_iso TEXT NOT NULL,
        updated_at_iso TEXT NOT NULL,
        finished_at_iso TEXT,
        CHECK (state != 'waiting_human' OR waiting_task_token IS NOT NULL)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS orchestrator_stages (
        run_id TEXT NOT NULL REFERENCES orchestrator_runs(run_id) ON DELETE CASCADE,
        stage_index INTEGER NOT NULL CHECK (stage_index >= 0),
        stage_id TEXT NOT NULL CHECK (length(stage_id) > 0),
        stage_kind TEXT NOT NULL CHECK (
            stage_kind IN (
                'propose_patch_or_triage',
                'deterministic_lint',
                'repo_verify',
                'ci_loop',
                'calibrated_check',
                'publish_dry_run'
            )
        ),
        state TEXT NOT NULL CHECK (
            state IN ('pending', 'running', 'completed', 'failed')
        ),
        attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
        completion_count INTEGER NOT NULL DEFAULT 0 CHECK (completion_count IN (0, 1)),
        started_at_iso TEXT,
        finished_at_iso TEXT,
        output_json TEXT,
        error_message TEXT,
        PRIMARY KEY (run_id, stage_id),
        UNIQUE (run_id, stage_index),
        CHECK (
            (state = 'completed' AND completion_count = 1)
            OR (state != 'completed' AND completion_count = 0)
        )
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS orchestrator_human_decisions (
        task_token TEXT PRIMARY KEY CHECK (length(task_token) > 0),
        run_id TEXT NOT NULL REFERENCES orchestrator_runs(run_id) ON DELETE CASCADE,
        approved INTEGER NOT NULL CHECK (approved IN (0, 1)),
        approver_id TEXT NOT NULL CHECK (length(approver_id) > 0),
        rule_id TEXT NOT NULL CHECK (length(rule_id) > 0),
        recorded_at_iso TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_orchestrator_human_decisions_run_id
    ON orchestrator_human_decisions (run_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS orchestrator_audit_records (
        audit_id TEXT PRIMARY KEY CHECK (length(audit_id) > 0),
        run_id TEXT NOT NULL REFERENCES orchestrator_runs(run_id) ON DELETE CASCADE,
        idempotency_key TEXT NOT NULL UNIQUE,
        record_json TEXT NOT NULL,
        recorded_at_iso TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_orchestrator_audit_records_run_id
    ON orchestrator_audit_records (run_id)
    """,
)

_RUN_COLUMNS = (
    "run_id, idempotency_key, plane, state, max_ci_rounds, ci_rounds_used, "
    "max_run_usd_micros, spent_usd_micros, payload_json, payload_sha256, "
    "resume_count, waiting_task_token, error_message, created_at_iso, "
    "updated_at_iso, finished_at_iso"
)

_STAGE_COLUMNS = (
    "run_id, stage_index, stage_id, stage_kind, state, attempt_count, "
    "completion_count, started_at_iso, finished_at_iso, output_json, error_message"
)


def _row_to_run_record(row: sqlite3.Row) -> RunRecord:
    return RunRecord(
        run_id=str(row["run_id"]),
        idempotency_key=str(row["idempotency_key"]),
        plane=cast(OrchestratorPlane, row["plane"]),
        state=cast(RunState, row["state"]),
        max_ci_rounds=int(row["max_ci_rounds"]),
        ci_rounds_used=int(row["ci_rounds_used"]),
        max_run_usd_micros=int(row["max_run_usd_micros"]),
        spent_usd_micros=int(row["spent_usd_micros"]),
        payload=json.loads(str(row["payload_json"])),
        payload_sha256=str(row["payload_sha256"]),
        resume_count=int(row["resume_count"]),
        waiting_task_token=(
            str(row["waiting_task_token"])
            if row["waiting_task_token"] is not None
            else None
        ),
        error_message=(
            str(row["error_message"]) if row["error_message"] is not None else None
        ),
        created_at_iso=str(row["created_at_iso"]),
        updated_at_iso=str(row["updated_at_iso"]),
        finished_at_iso=(
            str(row["finished_at_iso"]) if row["finished_at_iso"] is not None else None
        ),
    )


def _run_record_to_handle(record: RunRecord, *, created: bool) -> OrchestratorRunHandle:
    return OrchestratorRunHandle(
        run_id=record.run_id,
        idempotency_key=record.idempotency_key,
        plane=record.plane,
        state=record.state,
        created=created,
        resume_count=record.resume_count,
        max_ci_rounds=record.max_ci_rounds,
        ci_rounds_used=record.ci_rounds_used,
        max_run_usd=micros_to_usd(record.max_run_usd_micros),
    )


def _row_to_stage_record(row: sqlite3.Row) -> StageRecord:
    raw_output = row["output_json"]
    parsed_output = json.loads(str(raw_output)) if raw_output is not None else None
    return StageRecord(
        run_id=str(row["run_id"]),
        stage_index=int(row["stage_index"]),
        stage_id=str(row["stage_id"]),
        stage_kind=cast(StageKind, row["stage_kind"]),
        state=cast(StageState, row["state"]),
        attempt_count=int(row["attempt_count"]),
        completion_count=int(row["completion_count"]),
        started_at_iso=(
            str(row["started_at_iso"]) if row["started_at_iso"] is not None else None
        ),
        finished_at_iso=(
            str(row["finished_at_iso"]) if row["finished_at_iso"] is not None else None
        ),
        output=parsed_output,
        error_message=(
            str(row["error_message"]) if row["error_message"] is not None else None
        ),
    )


def _row_to_decision_record(row: sqlite3.Row) -> HumanDecisionRecord:
    return HumanDecisionRecord(
        task_token=str(row["task_token"]),
        run_id=str(row["run_id"]),
        approved=bool(row["approved"]),
        approver_id=str(row["approver_id"]),
        rule_id=str(row["rule_id"]),
        recorded_at_iso=str(row["recorded_at_iso"]),
    )


def _row_to_audit_entry(row: sqlite3.Row) -> AuditRecordEntry:
    return AuditRecordEntry(
        audit_id=str(row["audit_id"]),
        run_id=str(row["run_id"]),
        idempotency_key=str(row["idempotency_key"]),
        record=json.loads(str(row["record_json"])),
        recorded_at_iso=str(row["recorded_at_iso"]),
    )


class LocalSQLiteOrchestrator:
    """Phase 1 in-process SQLite state machine implementing OrchestratorAdapter."""

    def __init__(self, database_path: str | Path = ":memory:") -> None:
        if database_path == ":memory:":
            db_target = ":memory:"
            self._database_path: Path | None = None
        else:
            path = Path(database_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            db_target = str(path)
            self._database_path = path

        self._con = sqlite3.connect(db_target, isolation_level=None)
        self._con.row_factory = sqlite3.Row
        self._closed = False
        try:
            self._con.execute("PRAGMA foreign_keys = ON")
            self._con.execute("PRAGMA busy_timeout = 5000")
            if self._database_path is not None:
                self._con.execute("PRAGMA journal_mode = WAL")
                self._con.execute("PRAGMA synchronous = FULL")
            with self._transaction() as con:
                for stmt in _DDL_STATEMENTS:
                    con.execute(stmt)
        except Exception:
            self._con.close()
            self._closed = True
            raise

    @property
    def database_path(self) -> Path | None:
        """Return the SQLite file path, or None for an in-memory ledger."""
        return self._database_path

    def _require_open(self) -> sqlite3.Connection:
        if self._closed:
            raise OrchestratorError("LocalSQLiteOrchestrator connection is closed")
        return self._con

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        con = self._require_open()
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        else:
            if con.in_transaction:
                con.execute("COMMIT")

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        if not self._closed:
            self._con.close()
            self._closed = True

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _fetch_run_row(self, con: sqlite3.Connection, run_id: str) -> sqlite3.Row:
        row = con.execute(
            f"SELECT {_RUN_COLUMNS} FROM orchestrator_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise RunNotFoundError(run_id)
        return row

    def start_or_resume(
        self,
        request: OrchestratorStartRequest | Mapping[str, Any],
    ) -> OrchestratorRunHandle:
        """Start a new run or idempotently resume an existing run (plan 4.3 startOrResume)."""
        normalized, payload_json, payload_sha256 = validate_orchestrator_start_request(
            request
        )
        max_run_usd_micros = usd_to_micros(normalized.max_run_usd)
        now = utc_now_iso()

        with self._transaction() as con:
            existing_row = con.execute(
                f"SELECT {_RUN_COLUMNS} FROM orchestrator_runs WHERE idempotency_key = ?",
                (normalized.idempotency_key,),
            ).fetchone()

            if existing_row is not None:
                existing = _row_to_run_record(existing_row)
                if existing.plane != normalized.plane:
                    raise OrchestratorConflictError(
                        key=normalized.idempotency_key,
                        field="plane",
                        existing=existing.plane,
                        incoming=normalized.plane,
                    )
                if existing.max_ci_rounds != normalized.max_ci_rounds:
                    raise OrchestratorConflictError(
                        key=normalized.idempotency_key,
                        field="maxCiRounds",
                        existing=existing.max_ci_rounds,
                        incoming=normalized.max_ci_rounds,
                    )
                if existing.max_run_usd_micros != max_run_usd_micros:
                    raise OrchestratorConflictError(
                        key=normalized.idempotency_key,
                        field="maxRunUsd",
                        existing=existing.max_run_usd,
                        incoming=normalized.max_run_usd,
                    )
                if existing.payload_sha256 != payload_sha256:
                    raise OrchestratorConflictError(
                        key=normalized.idempotency_key,
                        field="payload",
                        existing=existing.payload_sha256,
                        incoming=payload_sha256,
                    )

                if existing.state in TERMINAL_RUN_STATES:
                    return _run_record_to_handle(existing, created=False)

                next_state: RunState = (
                    "waiting_human" if existing.state == "waiting_human" else "running"
                )
                con.execute(
                    """
                    UPDATE orchestrator_runs
                    SET state = ?,
                        resume_count = resume_count + 1,
                        error_message = NULL,
                        finished_at_iso = NULL,
                        updated_at_iso = ?
                    WHERE run_id = ?
                    """,
                    (next_state, now, existing.run_id),
                )
                updated_row = self._fetch_run_row(con, existing.run_id)
                return _run_record_to_handle(
                    _row_to_run_record(updated_row),
                    created=False,
                )

            run_id = derive_run_id(normalized.plane, normalized.idempotency_key)
            con.execute(
                """
                INSERT INTO orchestrator_runs (
                    run_id,
                    idempotency_key,
                    plane,
                    state,
                    max_ci_rounds,
                    ci_rounds_used,
                    max_run_usd_micros,
                    spent_usd_micros,
                    payload_json,
                    payload_sha256,
                    resume_count,
                    waiting_task_token,
                    error_message,
                    created_at_iso,
                    updated_at_iso,
                    finished_at_iso
                )
                VALUES (?, ?, ?, 'running', ?, 0, ?, 0, ?, ?, 0, NULL, NULL, ?, ?, NULL)
                """,
                (
                    run_id,
                    normalized.idempotency_key,
                    normalized.plane,
                    normalized.max_ci_rounds,
                    max_run_usd_micros,
                    payload_json,
                    payload_sha256,
                    now,
                    now,
                ),
            )
            created_row = self._fetch_run_row(con, run_id)
            return _run_record_to_handle(_row_to_run_record(created_row), created=True)

    def pause_for_human_decision(
        self,
        run_id: str,
        task_token: str,
    ) -> OrchestratorRunHandle:
        """Pause a running workflow in waiting_human state bound to task_token."""
        token = task_token.strip()
        if not token:
            raise OrchestratorValidationError(
                "task_token must be a non-empty string",
                field="taskToken",
                rule="minLength",
            )
        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.state == "waiting_human" and run.waiting_task_token == token:
                return _run_record_to_handle(run, created=False)
            if run.state != "running":
                raise OrchestratorError(
                    f"Cannot pause run {run_id!r} for human decision from state {run.state!r}"
                )
            try:
                con.execute(
                    """
                    UPDATE orchestrator_runs
                    SET state = 'waiting_human',
                        waiting_task_token = ?,
                        updated_at_iso = ?
                    WHERE run_id = ?
                    """,
                    (token, now, run_id),
                )
            except sqlite3.IntegrityError as exc:
                raise OrchestratorConflictError(
                    key=token,
                    field="waiting_task_token",
                    existing="already-bound",
                    incoming=run_id,
                ) from exc
            updated = _row_to_run_record(self._fetch_run_row(con, run_id))
            return _run_record_to_handle(updated, created=False)

    def signal_human_decision(
        self,
        task_token: str,
        decision: HumanDecision,
    ) -> HumanDecisionRecord:
        """Record an external human decision for a paused run (plan 4.3 signalHumanDecision)."""
        token = task_token.strip()
        if not token:
            raise OrchestratorValidationError(
                "task_token must be a non-empty string",
                field="taskToken",
                rule="minLength",
            )
        if not isinstance(decision.approved, bool):
            raise OrchestratorValidationError(
                "decision.approved must be a boolean",
                field="approved",
                rule="type",
            )
        approver_id = decision.approver_id.strip()
        rule_id = decision.rule_id.strip()
        if not approver_id:
            raise OrchestratorValidationError(
                "decision.approver_id must be non-empty",
                field="approverId",
                rule="minLength",
            )
        if not rule_id:
            raise OrchestratorValidationError(
                "decision.rule_id must be non-empty",
                field="ruleId",
                rule="minLength",
            )

        now = utc_now_iso()
        with self._transaction() as con:
            existing_decision_row = con.execute(
                """
                SELECT task_token, run_id, approved, approver_id, rule_id, recorded_at_iso
                FROM orchestrator_human_decisions
                WHERE task_token = ?
                """,
                (token,),
            ).fetchone()
            if existing_decision_row is not None:
                existing_decision = _row_to_decision_record(existing_decision_row)
                if (
                    existing_decision.approved == decision.approved
                    and existing_decision.approver_id == approver_id
                    and existing_decision.rule_id == rule_id
                ):
                    return existing_decision
                raise OrchestratorConflictError(
                    key=token,
                    field="decision",
                    existing=(
                        existing_decision.approved,
                        existing_decision.approver_id,
                        existing_decision.rule_id,
                    ),
                    incoming=(decision.approved, approver_id, rule_id),
                )

            waiting_run_row = con.execute(
                f"""
                SELECT {_RUN_COLUMNS}
                FROM orchestrator_runs
                WHERE waiting_task_token = ? AND state = 'waiting_human'
                """,
                (token,),
            ).fetchone()
            if waiting_run_row is None:
                raise HumanDecisionNotFoundError(token)

            run_id = str(waiting_run_row["run_id"])
            con.execute(
                """
                INSERT INTO orchestrator_human_decisions (
                    task_token, run_id, approved, approver_id, rule_id, recorded_at_iso
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (token, run_id, int(decision.approved), approver_id, rule_id, now),
            )
            if decision.approved:
                con.execute(
                    """
                    UPDATE orchestrator_runs
                    SET state = 'running',
                        waiting_task_token = NULL,
                        updated_at_iso = ?
                    WHERE run_id = ?
                    """,
                    (now, run_id),
                )
            else:
                reason = (
                    f"human decision rejected by {approver_id} under rule {rule_id}"
                )
                con.execute(
                    """
                    UPDATE orchestrator_runs
                    SET state = 'failed',
                        waiting_task_token = NULL,
                        error_message = ?,
                        updated_at_iso = ?,
                        finished_at_iso = ?
                    WHERE run_id = ?
                    """,
                    (reason, now, now, run_id),
                )
            saved_row = con.execute(
                """
                SELECT task_token, run_id, approved, approver_id, rule_id, recorded_at_iso
                FROM orchestrator_human_decisions
                WHERE task_token = ?
                """,
                (token,),
            ).fetchone()
            assert saved_row is not None
            return _row_to_decision_record(saved_row)

    def get_run(self, run_id: str) -> RunRecord | None:
        con = self._require_open()
        row = con.execute(
            f"SELECT {_RUN_COLUMNS} FROM orchestrator_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return _row_to_run_record(row) if row is not None else None

    def get_run_by_idempotency_key(self, idempotency_key: str) -> RunRecord | None:
        con = self._require_open()
        row = con.execute(
            f"SELECT {_RUN_COLUMNS} FROM orchestrator_runs WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        return _row_to_run_record(row) if row is not None else None

    def list_stages(self, run_id: str) -> tuple[StageRecord, ...]:
        con = self._require_open()
        rows = con.execute(
            f"""
            SELECT {_STAGE_COLUMNS}
            FROM orchestrator_stages
            WHERE run_id = ?
            ORDER BY stage_index ASC, stage_id ASC
            """,
            (run_id,),
        ).fetchall()
        return tuple(_row_to_stage_record(row) for row in rows)

    def get_stage(self, run_id: str, stage_id: str) -> StageRecord | None:
        con = self._require_open()
        row = con.execute(
            f"""
            SELECT {_STAGE_COLUMNS}
            FROM orchestrator_stages
            WHERE run_id = ? AND stage_id = ?
            """,
            (run_id, stage_id),
        ).fetchone()
        return _row_to_stage_record(row) if row is not None else None

    def begin_stage(
        self,
        run_id: str,
        *,
        stage_index: int,
        stage_id: str,
        stage_kind: StageKind,
    ) -> StageRecord:
        """Start or reconcile a stage in declared order, refusing completed stages."""
        if stage_index < 0:
            raise OrchestratorValidationError(
                f"stage_index must be >= 0, got {stage_index}",
                field="stage_index",
                rule="minimum",
            )
        if not stage_id:
            raise OrchestratorValidationError(
                "stage_id must be non-empty",
                field="stage_id",
                rule="minLength",
            )
        if stage_kind not in VALID_STAGE_KINDS:
            raise OrchestratorValidationError(
                f"Invalid stage_kind {stage_kind!r}",
                field="stage_kind",
                rule="enum",
            )

        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.state in TERMINAL_RUN_STATES:
                raise OrchestratorError(
                    f"Cannot begin stage {stage_id!r} on terminal run {run_id!r} "
                    f"(state={run.state!r})"
                )
            if run.state != "running":
                raise OrchestratorError(
                    f"Cannot begin stage {stage_id!r} while run {run_id!r} is in state "
                    f"{run.state!r}"
                )

            existing_row = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()

            if existing_row is not None:
                existing = _row_to_stage_record(existing_row)
                if existing.state == "completed":
                    raise StageAlreadyCompletedError(run_id=run_id, stage_id=stage_id)
                if existing.stage_index != stage_index:
                    raise OrchestratorConflictError(
                        key=f"{run_id}:{stage_id}",
                        field="stage_index",
                        existing=existing.stage_index,
                        incoming=stage_index,
                    )
                if existing.stage_kind != stage_kind:
                    raise OrchestratorConflictError(
                        key=f"{run_id}:{stage_id}",
                        field="stage_kind",
                        existing=existing.stage_kind,
                        incoming=stage_kind,
                    )

            prior_rows = con.execute(
                """
                SELECT stage_index, state
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_index < ?
                ORDER BY stage_index ASC
                """,
                (run_id, stage_index),
            ).fetchall()
            prior_states = {int(r["stage_index"]): str(r["state"]) for r in prior_rows}
            for expected_prev in range(stage_index):
                if prior_states.get(expected_prev) != "completed":
                    raise StageOrderViolationError(
                        run_id=run_id,
                        stage_id=stage_id,
                        stage_index=stage_index,
                        incomplete_index=expected_prev,
                    )

            if existing_row is None:
                try:
                    con.execute(
                        """
                        INSERT INTO orchestrator_stages (
                            run_id,
                            stage_index,
                            stage_id,
                            stage_kind,
                            state,
                            attempt_count,
                            completion_count,
                            started_at_iso,
                            finished_at_iso,
                            output_json,
                            error_message
                        )
                        VALUES (?, ?, ?, ?, 'running', 1, 0, ?, NULL, NULL, NULL)
                        """,
                        (run_id, stage_index, stage_id, stage_kind, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise OrchestratorConflictError(
                        key=f"{run_id}:{stage_index}",
                        field="stage_index",
                        existing="occupied",
                        incoming=stage_id,
                    ) from exc
            else:
                con.execute(
                    """
                    UPDATE orchestrator_stages
                    SET state = 'running',
                        attempt_count = attempt_count + 1,
                        started_at_iso = ?,
                        finished_at_iso = NULL,
                        error_message = NULL
                    WHERE run_id = ? AND stage_id = ?
                    """,
                    (now, run_id, stage_id),
                )

            con.execute(
                "UPDATE orchestrator_runs SET updated_at_iso = ? WHERE run_id = ?",
                (now, run_id),
            )
            saved = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()
            assert saved is not None
            return _row_to_stage_record(saved)

    def complete_stage(
        self,
        run_id: str,
        *,
        stage_id: str,
        output: Mapping[str, Any] | None = None,
    ) -> StageRecord:
        """Durably commit completion of a running stage (at most once)."""
        output_json = jcs_serialize(dict(output)) if output is not None else None
        now = utc_now_iso()
        with self._transaction() as con:
            self._fetch_run_row(con, run_id)
            row = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()
            if row is None:
                raise OrchestratorError(
                    f"Stage {stage_id!r} not found for run {run_id!r}"
                )
            existing = _row_to_stage_record(row)
            if existing.state == "completed":
                raise StageAlreadyCompletedError(run_id=run_id, stage_id=stage_id)
            if existing.state != "running":
                raise OrchestratorError(
                    f"Cannot complete stage {stage_id!r} in state {existing.state!r}"
                )

            con.execute(
                """
                UPDATE orchestrator_stages
                SET state = 'completed',
                    completion_count = 1,
                    finished_at_iso = ?,
                    output_json = ?,
                    error_message = NULL
                WHERE run_id = ? AND stage_id = ? AND state = 'running' AND completion_count = 0
                """,
                (now, output_json, run_id, stage_id),
            )
            con.execute(
                "UPDATE orchestrator_runs SET updated_at_iso = ? WHERE run_id = ?",
                (now, run_id),
            )
            saved = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()
            assert saved is not None
            return _row_to_stage_record(saved)

    def fail_stage(
        self,
        run_id: str,
        *,
        stage_id: str,
        error_message: str,
    ) -> StageRecord:
        """Durably mark a non-completed stage as failed."""
        now = utc_now_iso()
        with self._transaction() as con:
            self._fetch_run_row(con, run_id)
            row = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()
            if row is None:
                raise OrchestratorError(
                    f"Stage {stage_id!r} not found for run {run_id!r}"
                )
            existing = _row_to_stage_record(row)
            if existing.state == "completed":
                raise StageAlreadyCompletedError(run_id=run_id, stage_id=stage_id)

            con.execute(
                """
                UPDATE orchestrator_stages
                SET state = 'failed',
                    finished_at_iso = ?,
                    error_message = ?
                WHERE run_id = ? AND stage_id = ?
                """,
                (now, error_message, run_id, stage_id),
            )
            con.execute(
                "UPDATE orchestrator_runs SET updated_at_iso = ? WHERE run_id = ?",
                (now, run_id),
            )
            saved = con.execute(
                f"""
                SELECT {_STAGE_COLUMNS}
                FROM orchestrator_stages
                WHERE run_id = ? AND stage_id = ?
                """,
                (run_id, stage_id),
            ).fetchone()
            assert saved is not None
            return _row_to_stage_record(saved)

    def record_ci_round(self, run_id: str) -> int:
        """Increment cumulative CI repair rounds persisted in SQLite, capping at maxCiRounds."""
        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.ci_rounds_used >= run.max_ci_rounds:
                raise CiRoundLimitExceededError(
                    run_id=run_id,
                    ci_rounds_used=run.ci_rounds_used,
                    max_ci_rounds=run.max_ci_rounds,
                )
            next_rounds = run.ci_rounds_used + 1
            con.execute(
                """
                UPDATE orchestrator_runs
                SET ci_rounds_used = ?, updated_at_iso = ?
                WHERE run_id = ?
                """,
                (next_rounds, now, run_id),
            )
            return next_rounds

    def record_audit(
        self,
        run_id: str,
        audit_record: Mapping[str, Any],
    ) -> AuditRecordEntry:
        """Validate and persist an oap/audit-record/v1 dry-run record (at most once per run)."""
        payload = dict(audit_record)
        validation = validate_contract("audit-record-v1", payload)
        if not validation.valid:
            primary = validation.issues[0]
            raise OrchestratorValidationError(
                f"Invalid audit-record-v1 payload at {primary.path} "
                f"({primary.validator_or_rule}): {primary.message}",
                field=primary.path,
                rule=primary.validator_or_rule,
                issues=validation.issues,
            )
        if payload["runId"] != run_id:
            raise OrchestratorValidationError(
                f"audit_record.runId {payload['runId']!r} does not match run_id {run_id!r}",
                field="runId",
                rule="run_id_match",
            )
        record_json = jcs_serialize(payload)
        audit_id = str(payload["auditId"])
        recorded_at_iso = str(payload["recordedAtIso"])

        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            existing = con.execute(
                """
                SELECT audit_id, run_id, idempotency_key, record_json, recorded_at_iso
                FROM orchestrator_audit_records
                WHERE idempotency_key = ?
                """,
                (run.idempotency_key,),
            ).fetchone()
            if existing is not None:
                if str(existing["record_json"]) == record_json:
                    return _row_to_audit_entry(existing)
                raise OrchestratorConflictError(
                    key=run.idempotency_key,
                    field="audit_record",
                    existing=str(existing["audit_id"]),
                    incoming=audit_id,
                )

            con.execute(
                """
                INSERT INTO orchestrator_audit_records (
                    audit_id, run_id, idempotency_key, record_json, recorded_at_iso
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (audit_id, run_id, run.idempotency_key, record_json, recorded_at_iso),
            )
            saved = con.execute(
                """
                SELECT audit_id, run_id, idempotency_key, record_json, recorded_at_iso
                FROM orchestrator_audit_records
                WHERE audit_id = ?
                """,
                (audit_id,),
            ).fetchone()
            assert saved is not None
            return _row_to_audit_entry(saved)

    def list_audit_records(
        self,
        run_id: str | None = None,
    ) -> tuple[AuditRecordEntry, ...]:
        con = self._require_open()
        if run_id is None:
            rows = con.execute(
                """
                SELECT audit_id, run_id, idempotency_key, record_json, recorded_at_iso
                FROM orchestrator_audit_records
                ORDER BY recorded_at_iso ASC, audit_id ASC
                """
            ).fetchall()
        else:
            rows = con.execute(
                """
                SELECT audit_id, run_id, idempotency_key, record_json, recorded_at_iso
                FROM orchestrator_audit_records
                WHERE run_id = ?
                ORDER BY recorded_at_iso ASC, audit_id ASC
                """,
                (run_id,),
            ).fetchall()
        return tuple(_row_to_audit_entry(row) for row in rows)

    def complete_run(self, run_id: str) -> OrchestratorRunHandle:
        """Mark a run completed (idempotent if already completed)."""
        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.state == "completed":
                return _run_record_to_handle(run, created=False)
            if run.state != "running":
                raise OrchestratorError(
                    f"Cannot complete run {run_id!r} from state {run.state!r}"
                )
            con.execute(
                """
                UPDATE orchestrator_runs
                SET state = 'completed',
                    waiting_task_token = NULL,
                    error_message = NULL,
                    updated_at_iso = ?,
                    finished_at_iso = ?
                WHERE run_id = ?
                """,
                (now, now, run_id),
            )
            updated = _row_to_run_record(self._fetch_run_row(con, run_id))
            return _run_record_to_handle(updated, created=False)

    def fail_run(self, run_id: str, *, error_message: str) -> OrchestratorRunHandle:
        """Mark a non-terminal run failed."""
        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.state in TERMINAL_RUN_STATES:
                raise OrchestratorError(
                    f"Cannot fail terminal run {run_id!r} in state {run.state!r}"
                )
            con.execute(
                """
                UPDATE orchestrator_runs
                SET state = 'failed',
                    waiting_task_token = NULL,
                    error_message = ?,
                    updated_at_iso = ?,
                    finished_at_iso = ?
                WHERE run_id = ?
                """,
                (error_message, now, now, run_id),
            )
            updated = _row_to_run_record(self._fetch_run_row(con, run_id))
            return _run_record_to_handle(updated, created=False)

    def demote_run(self, run_id: str, *, reason: str) -> OrchestratorRunHandle:
        """Transition a run to demoted_off (circuit-breaker demotion)."""
        now = utc_now_iso()
        with self._transaction() as con:
            run = _row_to_run_record(self._fetch_run_row(con, run_id))
            if run.state == "demoted_off":
                return _run_record_to_handle(run, created=False)
            if run.state == "completed":
                raise OrchestratorError(
                    f"Cannot demote already-completed run {run_id!r}"
                )
            con.execute(
                """
                UPDATE orchestrator_runs
                SET state = 'demoted_off',
                    waiting_task_token = NULL,
                    error_message = ?,
                    updated_at_iso = ?,
                    finished_at_iso = ?
                WHERE run_id = ?
                """,
                (reason, now, now, run_id),
            )
            updated = _row_to_run_record(self._fetch_run_row(con, run_id))
            return _run_record_to_handle(updated, created=False)

    def table_counts(self) -> dict[str, int]:
        """Return exact row counts for every SQLite orchestrator ledger table."""
        con = self._require_open()
        counts: dict[str, int] = {}
        for table in ORCHESTRATOR_SQLITE_TABLES:
            row = con.execute(f"SELECT COUNT(*) AS cnt FROM {table}").fetchone()
            counts[table] = int(row["cnt"]) if row is not None else 0
        return counts


def create_sqlite_orchestrator(
    *,
    database_path: str | Path = ":memory:",
) -> LocalSQLiteOrchestrator:
    """Entry-point factory for the `oap.orchestrators` `sqlite` adapter."""
    return LocalSQLiteOrchestrator(database_path=database_path)
