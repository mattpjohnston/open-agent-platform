"""Typed domain models for Open Agent Platform skill linting."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal


class RuleCategory(StrEnum):
    """Logical group for a skill-lint check."""

    STRUCTURAL = "structural"
    GUARD = "guard"
    UPSTREAM_SPEC = "upstream-spec"


class SkillTier(StrEnum):
    """Three-tier marketplace classification plus standalone skill mode."""

    ALWAYS_ON = "always-on"
    CORE = "core"
    DOMAIN = "domain"
    STANDALONE = "standalone"


class SkillLintInputError(ValueError):
    """Raised when CLI inputs or target paths cannot be read."""


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """Metadata describing a single skill-lint rule or guard."""

    rule_id: str
    category: RuleCategory
    title: str
    summary: str


@dataclass(frozen=True, slots=True)
class LintFinding:
    """Single deterministic lint violation."""

    rule_id: str
    path: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "ruleId": self.rule_id,
            "path": self.path,
            "message": self.message,
        }
        if self.line is not None:
            data["line"] = self.line
        return data


@dataclass(frozen=True, slots=True)
class SkillDocument:
    """Parsed skill directory loaded at the discovery boundary."""

    root: Path
    skill_dir: Path
    skill_md: Path
    rel_dir: str
    rel_skill_md: str
    tier: SkillTier
    raw_text: str
    frontmatter_raw: str
    metadata: dict[str, object]
    body: str
    line_count: int
    frontmatter_tokens: int
    total_tokens: int
    spec_errors: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SkillSummary:
    """Public summary metrics for one linted skill."""

    rel_dir: str
    tier: SkillTier
    line_count: int
    frontmatter_tokens: int
    total_tokens: int

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.rel_dir,
            "tier": self.tier.value,
            "lineCount": self.line_count,
            "frontmatterTokens": self.frontmatter_tokens,
            "totalTokens": self.total_tokens,
        }


@dataclass(frozen=True, slots=True)
class SnykScanStatus:
    """Status of the optional snyk-agent-scan integration point."""

    state: Literal["not_requested", "skipped", "passed", "failed"]
    reason: str
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "reason": self.reason,
            "findings": list(self.findings),
        }


@dataclass(frozen=True, slots=True)
class LintReport:
    """Immutable aggregate outcome of a skill-lint run."""

    root: str
    skills: tuple[SkillSummary, ...]
    findings: tuple[LintFinding, ...]
    always_on_tokens: int
    snyk_scan: SnykScanStatus

    @property
    def ok(self) -> bool:
        return len(self.findings) == 0 and self.snyk_scan.state != "failed"

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "root": self.root,
            "alwaysOnTokens": self.always_on_tokens,
            "skills": [skill.to_dict() for skill in self.skills],
            "findings": [finding.to_dict() for finding in self.findings],
            "snykScan": self.snyk_scan.to_dict(),
        }
