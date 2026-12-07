"""Strict Pydantic v2 models for oap/coding-agent/v1."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

INT32_MAX = 2_147_483_647

NonEmptyStr = Annotated[str, Field(min_length=1)]
CodingAgentAutonomyTier = Literal["off", "shadow", "assist", "contain"]
StageKind = Literal[
    "propose_patch_or_triage",
    "deterministic_lint",
    "repo_verify",
    "ci_loop",
    "calibrated_check",
    "publish_dry_run",
]

REQUIRED_STAGE_KINDS = frozenset(
    {
        "propose_patch_or_triage",
        "deterministic_lint",
        "repo_verify",
        "publish_dry_run",
    }
)
DETERMINISTIC_COMMAND_STAGE_KINDS = frozenset({"deterministic_lint", "repo_verify"})


class _StrictContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class RepoFoundations(_StrictContractModel):
    verifyCommand: list[NonEmptyStr] = Field(min_length=1)
    lintCommand: list[NonEmptyStr] = Field(min_length=1)
    featureMapPath: NonEmptyStr
    agentsMdPath: NonEmptyStr
    agentsMdMaxLines: int = Field(ge=1, le=99)
    banStaleWorkaroundComments: Literal[True]


class Limits(_StrictContractModel):
    maxCiRounds: int = Field(ge=0, le=2)
    maxRunUsd: float = Field(gt=0)
    maxIterations: int = Field(ge=1, le=INT32_MAX)
    maxOutputTokens: int = Field(ge=1, le=INT32_MAX)
    timeoutSeconds: int = Field(ge=1, le=INT32_MAX)
    maxOpenDraftPrsPerTeam: int | None = Field(default=None, ge=1, le=INT32_MAX)


class Stage(_StrictContractModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    kind: StageKind
    command: list[NonEmptyStr] | None = Field(default=None, min_length=1)
    skillRefs: list[NonEmptyStr] | None = None
    timeoutSeconds: int = Field(ge=1, le=INT32_MAX)

    @model_validator(mode="after")
    def _require_command_for_deterministic_stages(self) -> Stage:
        if self.kind in DETERMINISTIC_COMMAND_STAGE_KINDS and self.command is None:
            raise ValueError(f"stage kind {self.kind!r} requires a non-empty command")
        return self


class PublishConfig(_StrictContractModel):
    mode: Literal["local_patch_artifact"]
    workerHoldsForgeCredentials: Literal[False]
    requireScanPass: Literal[True]


class CodingAgentContract(_StrictContractModel):
    schemaVersion: Literal["oap/coding-agent/v1"]
    workflowId: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
    ownerTeam: NonEmptyStr
    governanceProfile: Literal["coding_agent_risk_classified"]
    autonomyTier: CodingAgentAutonomyTier
    repoFoundations: RepoFoundations
    limits: Limits
    stages: list[Stage] = Field(min_length=4)
    publish: PublishConfig

    @model_validator(mode="after")
    def _require_mandatory_stage_kinds(self) -> CodingAgentContract:
        present = {stage.kind for stage in self.stages}
        missing = sorted(REQUIRED_STAGE_KINDS - present)
        if missing:
            raise ValueError(f"stages missing required kinds: {missing}")
        return self
