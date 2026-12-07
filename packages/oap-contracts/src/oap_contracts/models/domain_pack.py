"""Strict Pydantic v2 models for oap/domain-pack/v1."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

INT32_MAX = 2_147_483_647

NonEmptyStr = Annotated[str, Field(min_length=1)]
AutonomyTier = Literal["off", "shadow", "assist", "contain", "transact"]
ContentSha256 = Annotated[
    str,
    Field(min_length=64, max_length=64, pattern=r"\A[0-9a-f]{64}\Z"),
]
ApprovalGate = Literal["auto_approved_bounded", "human_supervisor"]


class _StrictDomainModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        regex_engine="python-re",
    )


class WorkerRuntime(_StrictDomainModel):
    zeroCredentials: Literal[True]
    oneShotStateless: Literal[True]
    handoffAtTokenPct: Literal[85]


class Codeowners(_StrictDomainModel):
    ops: NonEmptyStr
    qaDs: NonEmptyStr
    finance: NonEmptyStr
    legalCompliance: NonEmptyStr
    platform: NonEmptyStr


class CircuitBreaker(_StrictDomainModel):
    enabled: Literal[True]
    maxErrorCostPer1kUsd: float = Field(gt=0)
    demoteToTier: Literal["off"]


class ExceptionQueues(_StrictDomainModel):
    HARD_NO: NonEmptyStr
    MAYBE_SUPERVISOR: NonEmptyStr
    SYSTEM_FAILURE_IT: NonEmptyStr


class PolicyRow(_StrictDomainModel):
    intentId: str = Field(pattern=r"\A[a-z0-9][a-z0-9._-]{1,63}\Z")
    policyRowVersion: NonEmptyStr
    autonomyTier: AutonomyTier
    sopId: NonEmptyStr
    sagaId: NonEmptyStr | None
    dailySpendCapUsd: float | None = Field(default=None, gt=0)
    circuitBreaker: CircuitBreaker
    exceptionQueues: ExceptionQueues


class IntentsConfig(_StrictDomainModel):
    confusionCostsPath: str = Field(
        pattern=r"\A(?!.*(^|/)\.\.(/|$))intents/[^\\]+\.ya?ml\Z"
    )
    policyRows: list[PolicyRow] = Field(min_length=1)


class SopEntry(_StrictDomainModel):
    sopId: NonEmptyStr
    version: NonEmptyStr
    markdownPath: str = Field(pattern=r"\A(?!.*(^|/)\.\.(/|$))sops/[^\\]+\.md\Z")
    maxTokens: int = Field(ge=1, le=INT32_MAX)
    declineCodes: list[NonEmptyStr] = Field(min_length=1)


class GoldSets(_StrictDomainModel):
    rubricPath: str = Field(pattern=r"\A(?!.*(^|/)\.\.(/|$))gold-sets/[^\\]+\Z")
    devJsonlPath: str = Field(
        pattern=r"\A(?!.*(^|/)\.\.(/|$))gold-sets/[^\\]+\.jsonl\Z"
    )
    lockedHoldoutJsonlPath: str = Field(
        pattern=r"\A(?!.*(^|/)\.\.(/|$))gold-sets/[^\\]+\.jsonl\Z"
    )
    kappaReportPath: str = Field(pattern=r"\A(?!.*(^|/)\.\.(/|$))gold-sets/[^\\]+\Z")
    requireJudgeKappaAtLeastHuman: Literal[True]


class ConnectorEntry(_StrictDomainModel):
    connectorId: NonEmptyStr
    readOnly: Literal[True]
    manifestPath: str = Field(pattern=r"\A(?!.*(^|/)\.\.(/|$))connectors/[^\\]+\Z")
    manifestSha256: ContentSha256
    offlineMockPath: str = Field(pattern=r"\A(?!.*(^|/)\.\.(/|$))connectors/[^\\]+\Z")
    tokenizeEgressPii: Literal[True]


class SagaEntry(_StrictDomainModel):
    sagaId: NonEmptyStr
    actionType: NonEmptyStr
    writeIntentSchemaPath: str = Field(
        pattern=r"\A(?!.*(^|/)\.\.(/|$))sagas/[^\\]+\.json\Z"
    )
    eligibilityCheckRef: NonEmptyStr
    idempotencyTupleFields: list[NonEmptyStr] = Field(min_length=1)
    approvalGate: ApprovalGate
    readBackCheckRef: NonEmptyStr
    compensationRef: NonEmptyStr


class DomainPackContract(_StrictDomainModel):
    schemaVersion: Literal["oap/domain-pack/v1"]
    domainId: str = Field(pattern=r"\A[a-z0-9][a-z0-9-]{1,62}[a-z0-9]\Z")
    governanceProfile: Literal["workflow_mrm_5_party"]
    privacyMode: Literal["tokenize_reversible_vault"]
    workerRuntime: WorkerRuntime
    codeowners: Codeowners
    intents: IntentsConfig
    sops: list[SopEntry] = Field(min_length=1)
    goldSets: GoldSets
    connectors: list[ConnectorEntry] = Field(min_length=1)
    sagas: list[SagaEntry] = Field(min_length=1)
