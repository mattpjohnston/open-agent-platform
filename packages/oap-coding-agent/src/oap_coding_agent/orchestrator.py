"""Storage-neutral Layer 5 OrchestratorAdapter interface, models, and boundary checks."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from importlib.metadata import entry_points
from types import TracebackType
from typing import Any, Literal, Protocol, Self, runtime_checkable

from oap_contracts.canonical_json import jcs_serialize
from oap_contracts.models.coding_agent import StageKind
from oap_contracts.validators import ValidationIssue, validate_contract

ORCHESTRATOR_START_SCHEMA_VERSION: Literal["oap/orchestrator-start/v1"] = (
    "oap/orchestrator-start/v1"
)
MAX_CI_ROUNDS_CEILING = 2
USD_MICROS_SCALE = Decimal(1000000)
ORCHESTRATOR_ENTRY_POINT_GROUP = "oap.orchestrators"

OrchestratorPlane = Literal["coding_agent", "workflow"]
RunState = Literal[
    "pending",
    "running",
    "waiting_human",
    "completed",
    "failed",
    "demoted_off",
]
StageState = Literal["pending", "running", "completed", "failed"]

VALID_RUN_STATES: frozenset[str] = frozenset(
    {"pending", "running", "waiting_human", "completed", "failed", "demoted_off"}
)
TERMINAL_RUN_STATES: frozenset[RunState] = frozenset({"completed", "demoted_off"})
VALID_STAGE_STATES: frozenset[str] = frozenset(
    {"pending", "running", "completed", "failed"}
)
VALID_STAGE_KINDS: frozenset[str] = frozenset(
    {
        "propose_patch_or_triage",
        "deterministic_lint",
        "repo_verify",
        "ci_loop",
        "calibrated_check",
        "publish_dry_run",
    }
)


class OrchestratorError(Exception):
    """Base error for Layer 5 orchestrator ledger operations."""


class OrchestratorValidationError(OrchestratorError):
    """Raised when an orchestrator boundary payload fails schema or contract validation."""

    def __init__(
        self,
        message: str,
        *,
        field: str = "<root>",
        rule: str = "validation",
        issues: tuple[ValidationIssue, ...] = (),
    ) -> None:
        super().__init__(message)
        self.field = field
        self.rule = rule
        self.issues = issues


class OrchestratorConflictError(OrchestratorError):
    """Raised when an idempotency key or task token is reused with conflicting data."""

    def __init__(
        self,
        *,
        key: str,
        field: str,
        existing: Any,
        incoming: Any,
    ) -> None:
        super().__init__(
            f"Conflict for key={key!r} on field {field!r}: "
            f"existing={existing!r}, incoming={incoming!r}"
        )
        self.key = key
        self.field = field
        self.existing = existing
        self.incoming = incoming


class RunNotFoundError(OrchestratorError):
    """Raised when an operation references an unknown run_id."""

    def __init__(self, run_id: str) -> None:
        super().__init__(f"Orchestrator run not found: {run_id!r}")
        self.run_id = run_id


class StageOrderViolationError(OrchestratorError):
    """Raised when a stage starts before every earlier stage has completed."""

    def __init__(
        self,
        *,
        run_id: str,
        stage_id: str,
        stage_index: int,
        incomplete_index: int,
    ) -> None:
        super().__init__(
            f"Cannot start stage {stage_id!r} (index {stage_index}) for run {run_id!r}: "
            f"predecessor stage at index {incomplete_index} is not completed"
        )
        self.run_id = run_id
        self.stage_id = stage_id
        self.stage_index = stage_index
        self.incomplete_index = incomplete_index


class StageAlreadyCompletedError(OrchestratorError):
    """Raised when an operation attempts to re-start or re-complete a completed stage."""

    def __init__(self, *, run_id: str, stage_id: str) -> None:
        super().__init__(
            f"Stage {stage_id!r} for run {run_id!r} is already completed"
        )
        self.run_id = run_id
        self.stage_id = stage_id


class CiRoundLimitExceededError(OrchestratorError):
    """Raised when a run attempts to exceed its persisted maxCiRounds cap."""

    def __init__(
        self,
        *,
        run_id: str,
        ci_rounds_used: int,
        max_ci_rounds: int,
    ) -> None:
        super().__init__(
            f"Run {run_id!r} exhausted maxCiRounds cap "
            f"({ci_rounds_used}/{max_ci_rounds})"
        )
        self.run_id = run_id
        self.ci_rounds_used = ci_rounds_used
        self.max_ci_rounds = max_ci_rounds


class HumanDecisionNotFoundError(OrchestratorError):
    """Raised when signal_human_decision targets a task token with no waiting run."""

    def __init__(self, task_token: str) -> None:
        super().__init__(
            f"No orchestrator run is waiting for human decision task_token={task_token!r}"
        )
        self.task_token = task_token


class UnknownOrchestratorError(OrchestratorError):
    """Raised when a requested orchestrator adapter entry point is not registered."""


@dataclass(frozen=True)
class OrchestratorStartRequest:
    """Typed boundary request matching oap/orchestrator-start/v1 (plan 4.3)."""

    plane: OrchestratorPlane
    idempotency_key: str
    max_ci_rounds: int
    max_run_usd: float
    payload: Any
    schema_version: Literal["oap/orchestrator-start/v1"] = (
        ORCHESTRATOR_START_SCHEMA_VERSION
    )

    def to_contract_dict(self) -> dict[str, Any]:
        """Serialize to the canonical oap/orchestrator-start/v1 camelCase mapping."""
        return {
            "schemaVersion": self.schema_version,
            "plane": self.plane,
            "idempotencyKey": self.idempotency_key,
            "maxCiRounds": self.max_ci_rounds,
            "maxRunUsd": self.max_run_usd,
            "payload": self.payload,
        }


@dataclass(frozen=True)
class OrchestratorRunHandle:
    """Return handle from OrchestratorAdapter.start_or_resume (plan 4.3)."""

    run_id: str
    idempotency_key: str
    plane: OrchestratorPlane
    state: RunState
    created: bool
    resume_count: int
    max_ci_rounds: int
    ci_rounds_used: int
    max_run_usd: float


@dataclass(frozen=True)
class RunRecord:
    """Complete durable snapshot of a single orchestrator run row."""

    run_id: str
    idempotency_key: str
    plane: OrchestratorPlane
    state: RunState
    max_ci_rounds: int
    ci_rounds_used: int
    max_run_usd_micros: int
    spent_usd_micros: int
    payload: Any
    payload_sha256: str
    resume_count: int
    waiting_task_token: str | None
    error_message: str | None
    created_at_iso: str
    updated_at_iso: str
    finished_at_iso: str | None

    @property
    def max_run_usd(self) -> float:
        return micros_to_usd(self.max_run_usd_micros)

    @property
    def spent_usd(self) -> float:
        return micros_to_usd(self.spent_usd_micros)


@dataclass(frozen=True)
class StageRecord:
    """Durable snapshot of one stage row in a run."""

    run_id: str
    stage_index: int
    stage_id: str
    stage_kind: StageKind
    state: StageState
    attempt_count: int
    completion_count: int
    started_at_iso: str | None
    finished_at_iso: str | None
    output: dict[str, Any] | None
    error_message: str | None


@dataclass(frozen=True)
class HumanDecision:
    """External human decision payload matching plan 4.3 signalHumanDecision."""

    approved: bool
    approver_id: str
    rule_id: str


@dataclass(frozen=True)
class HumanDecisionRecord:
    """Persisted record of a human decision applied to a paused run."""

    task_token: str
    run_id: str
    approved: bool
    approver_id: str
    rule_id: str
    recorded_at_iso: str


@dataclass(frozen=True)
class AuditRecordEntry:
    """Persisted dry-run AuditRecord ledger row."""

    audit_id: str
    run_id: str
    idempotency_key: str
    record: dict[str, Any]
    recorded_at_iso: str


def utc_now_iso() -> str:
    """Return the current UTC instant in strict RFC 3339 Z format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def usd_to_micros(amount: float | Decimal) -> int:
    """Convert a positive USD amount into integer micro-USD minor units."""
    if isinstance(amount, bool):
        raise OrchestratorValidationError(
            "maxRunUsd must be a positive number, not bool",
            field="maxRunUsd",
            rule="type",
        )
    if isinstance(amount, float) and (math.isnan(amount) or math.isinf(amount)):
        raise OrchestratorValidationError(
            "maxRunUsd must be a finite positive number",
            field="maxRunUsd",
            rule="exclusiveMinimum",
        )
    try:
        dec = Decimal(str(amount))
    except InvalidOperation as exc:
        raise OrchestratorValidationError(
            f"Invalid USD amount {amount!r}: {exc}",
            field="maxRunUsd",
            rule="type",
        ) from exc
    if dec <= 0:
        raise OrchestratorValidationError(
            f"maxRunUsd must be strictly positive, got {amount!r}",
            field="maxRunUsd",
            rule="exclusiveMinimum",
        )
    micros = int((dec * USD_MICROS_SCALE).quantize(Decimal(1), rounding=ROUND_HALF_UP))
    if micros <= 0:
        raise OrchestratorValidationError(
            f"maxRunUsd {amount!r} rounds below 1 micro-USD",
            field="maxRunUsd",
            rule="exclusiveMinimum",
        )
    return micros


def micros_to_usd(micros: int) -> float:
    """Convert integer micro-USD minor units to USD float for display/contract fields."""
    return float(Decimal(micros) / USD_MICROS_SCALE)


def derive_run_id(plane: OrchestratorPlane, idempotency_key: str) -> str:
    """Derive a deterministic RunId conforming to run-record-v1#/$defs/RunId."""
    digest = hashlib.sha256(f"{plane}:{idempotency_key}".encode()).hexdigest()[:20]
    plane_slug = plane.replace("_", "-")
    return f"run-{plane_slug}-{digest}"


def validate_orchestrator_start_request(
    request: OrchestratorStartRequest | Mapping[str, Any],
) -> tuple[OrchestratorStartRequest, str, str]:
    """Validate a start/resume request against oap/orchestrator-start/v1."""
    if isinstance(request, OrchestratorStartRequest):
        contract_dict = request.to_contract_dict()
    elif isinstance(request, Mapping):
        contract_dict = dict(request)
    else:
        raise OrchestratorValidationError(
            f"Expected OrchestratorStartRequest or mapping, got {type(request).__name__}",
            field="<root>",
            rule="type",
        )

    result = validate_contract("orchestrator-start-v1", contract_dict)
    if not result.valid:
        primary = result.issues[0]
        raise OrchestratorValidationError(
            f"Invalid orchestrator-start-v1 request at {primary.path} "
            f"({primary.validator_or_rule}): {primary.message}",
            field=primary.path,
            rule=primary.validator_or_rule,
            issues=result.issues,
        )

    try:
        payload_json = jcs_serialize(contract_dict["payload"])
    except (TypeError, ValueError) as exc:
        raise OrchestratorValidationError(
            f"Orchestrator payload is not canonical-JSON serializable: {exc}",
            field="payload",
            rule="canonical_json",
        ) from exc

    # Ensure maxRunUsd converts cleanly into micro-USD minor units.
    usd_to_micros(contract_dict["maxRunUsd"])

    payload_sha256 = hashlib.sha256(payload_json.encode()).hexdigest()
    normalized = OrchestratorStartRequest(
        schema_version=ORCHESTRATOR_START_SCHEMA_VERSION,
        plane=contract_dict["plane"],
        idempotency_key=contract_dict["idempotencyKey"],
        max_ci_rounds=contract_dict["maxCiRounds"],
        max_run_usd=float(contract_dict["maxRunUsd"]),
        payload=contract_dict["payload"],
    )
    return normalized, payload_json, payload_sha256


@runtime_checkable
class OrchestratorAdapter(Protocol):
    """Storage-neutral Layer 5 OrchestratorAdapter interface (plan 4.3).

    Python method names map directly to the plan 4.3 interface:
    - ``start_or_resume`` implements plan 4.3 ``startOrResume``.
    - ``signal_human_decision`` implements plan 4.3 ``signalHumanDecision``.
    """

    def start_or_resume(
        self,
        request: OrchestratorStartRequest | Mapping[str, Any],
    ) -> OrchestratorRunHandle:
        """Start a new run or idempotently resume an existing run by idempotencyKey."""
        ...

    def signal_human_decision(
        self,
        task_token: str,
        decision: HumanDecision,
    ) -> HumanDecisionRecord:
        """Record an external human decision for a run paused on task_token."""
        ...

    def pause_for_human_decision(
        self,
        run_id: str,
        task_token: str,
    ) -> OrchestratorRunHandle:
        """Transition a running workflow into waiting_human bound to task_token."""
        ...

    def get_run(self, run_id: str) -> RunRecord | None:
        """Return the persisted RunRecord for run_id, or None if absent."""
        ...

    def get_run_by_idempotency_key(self, idempotency_key: str) -> RunRecord | None:
        """Return the persisted RunRecord for idempotency_key, or None if absent."""
        ...

    def list_stages(self, run_id: str) -> tuple[StageRecord, ...]:
        """Return all stage rows for run_id ordered by stage_index ascending."""
        ...

    def get_stage(self, run_id: str, stage_id: str) -> StageRecord | None:
        """Return one stage row for (run_id, stage_id), or None if absent."""
        ...

    def begin_stage(
        self,
        run_id: str,
        *,
        stage_index: int,
        stage_id: str,
        stage_kind: StageKind,
    ) -> StageRecord:
        """Start or reconcile a stage, enforcing ordered completion and once-only finish."""
        ...

    def complete_stage(
        self,
        run_id: str,
        *,
        stage_id: str,
        output: Mapping[str, Any] | None = None,
    ) -> StageRecord:
        """Durably mark a running stage as completed (completion_count = 1)."""
        ...

    def fail_stage(
        self,
        run_id: str,
        *,
        stage_id: str,
        error_message: str,
    ) -> StageRecord:
        """Durably record a stage failure."""
        ...

    def record_ci_round(self, run_id: str) -> int:
        """Increment cumulative CI rounds used, enforcing maxCiRounds <= 2."""
        ...

    def record_audit(
        self,
        run_id: str,
        audit_record: Mapping[str, Any],
    ) -> AuditRecordEntry:
        """Validate and durably persist one dry-run oap/audit-record/v1 entry."""
        ...

    def list_audit_records(
        self,
        run_id: str | None = None,
    ) -> tuple[AuditRecordEntry, ...]:
        """Return persisted dry-run audit records, optionally filtered by run_id."""
        ...

    def complete_run(self, run_id: str) -> OrchestratorRunHandle:
        """Mark a run completed."""
        ...

    def fail_run(self, run_id: str, *, error_message: str) -> OrchestratorRunHandle:
        """Mark a run failed with an error message."""
        ...

    def demote_run(self, run_id: str, *, reason: str) -> OrchestratorRunHandle:
        """Demote a run to demoted_off (circuit-breaker demotion)."""
        ...

    def close(self) -> None:
        """Release underlying ledger resources."""
        ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...


def load_orchestrator(name: str = "sqlite", **kwargs: Any) -> OrchestratorAdapter:
    """Instantiate a registered OrchestratorAdapter via Python entry points."""
    selected = entry_points(group=ORCHESTRATOR_ENTRY_POINT_GROUP)
    factories = {ep.name: ep for ep in selected}
    ep = factories.get(name)
    if ep is None:
        available = sorted(factories)
        raise UnknownOrchestratorError(
            f"Unknown orchestrator adapter {name!r}; registered adapters: {available}"
        )
    factory = ep.load()
    adapter = factory(**kwargs)
    if not isinstance(adapter, OrchestratorAdapter):
        raise OrchestratorError(
            f"Entry point {name!r} returned object that does not satisfy OrchestratorAdapter"
        )
    return adapter
