"""Orchestrator for running skill-lint checks on a skill directory or plugins root."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .discovery import discover_skills
from .manifest import verify_manifest
from .models import (
    LintFinding,
    LintReport,
    SkillLintInputError,
    SkillSummary,
    SkillTier,
    SnykScanStatus,
)
from .rules import (
    STRUCTURAL_RULE_CHECKS,
    UPSTREAM_SPEC_RULE,
    check_always_on_token_ceiling,
    check_no_mcp_json,
    check_skill_line_limit,
)

SNYK_SCAN_TIMEOUT_SECONDS = 120


def run_optional_snyk_scan(root: Path, enabled: bool) -> SnykScanStatus:
    """Invoke snyk-agent-scan only when explicitly enabled and configured.

    Never required in Phase 1 (zero cloud accounts). Never reports 'passed'
    when skipped.
    """
    if not enabled:
        return SnykScanStatus(
            state="not_requested",
            reason="optional snyk-agent-scan not requested",
        )

    binary = shutil.which("snyk-agent-scan")
    if binary is None:
        return SnykScanStatus(
            state="skipped",
            reason="snyk-agent-scan binary not found on PATH; skipped (unverified)",
        )

    if not os.environ.get("SNYK_TOKEN", "").strip():
        return SnykScanStatus(
            state="skipped",
            reason=(
                "SNYK_TOKEN is not set; Phase 1 uses zero cloud accounts, so "
                "snyk-agent-scan was skipped (unverified)"
            ),
        )

    try:
        proc = subprocess.run(
            [binary, "scan", str(root)],
            capture_output=True,
            text=True,
            check=False,
            timeout=SNYK_SCAN_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return SnykScanStatus(
            state="failed",
            reason=f"snyk-agent-scan failed to execute: {exc}",
        )

    if proc.returncode == 0:
        return SnykScanStatus(
            state="passed",
            reason="snyk-agent-scan scan exited 0",
        )

    output_lines = tuple(
        line.strip()
        for line in (proc.stdout + "\n" + proc.stderr).splitlines()
        if line.strip()
    )
    return SnykScanStatus(
        state="failed",
        reason=f"snyk-agent-scan scan exited {proc.returncode}",
        findings=output_lines,
    )


def lint_path(
    path: str | Path,
    *,
    manifest_path: Path | None = None,
    check_manifest: bool = True,
    tier_override: SkillTier | None = None,
    with_snyk_scan: bool = False,
) -> LintReport:
    """Lint a single skill directory or a tiered plugins root."""
    raw_target = Path(path)
    if not raw_target.exists():
        raise SkillLintInputError(f"path does not exist: {raw_target}")
    if not raw_target.is_dir():
        raise SkillLintInputError(
            f"expected a skill directory or plugins root, got file: {raw_target}"
        )

    resolved_root = raw_target.resolve()
    findings: list[LintFinding] = []

    findings.extend(check_no_mcp_json(resolved_root))
    skills = discover_skills(resolved_root, tier_override=tier_override)

    if not skills and not findings:
        raise SkillLintInputError(f"no SKILL.md files found under {raw_target}")

    for skill in skills:
        for spec_error in skill.spec_errors:
            findings.append(
                LintFinding(
                    rule_id=UPSTREAM_SPEC_RULE.rule_id,
                    path=skill.rel_skill_md,
                    message=spec_error,
                )
            )
        findings.extend(check_skill_line_limit(skill))
        for _rule_id, check_fn in STRUCTURAL_RULE_CHECKS:
            findings.extend(check_fn(skill))

    always_on_tokens, tier_findings = check_always_on_token_ceiling(skills)
    findings.extend(tier_findings)

    if check_manifest and skills:
        findings.extend(
            verify_manifest(
                resolved_root,
                skills,
                manifest_path=manifest_path,
            )
        )

    snyk_status = run_optional_snyk_scan(resolved_root, enabled=with_snyk_scan)

    findings.sort(
        key=lambda item: (item.rule_id, item.path, item.line or 0, item.message)
    )
    summaries = tuple(
        SkillSummary(
            rel_dir=skill.rel_dir,
            tier=skill.tier,
            line_count=skill.line_count,
            frontmatter_tokens=skill.frontmatter_tokens,
            total_tokens=skill.total_tokens,
        )
        for skill in skills
    )

    return LintReport(
        root=raw_target.as_posix(),
        skills=summaries,
        findings=tuple(findings),
        always_on_tokens=always_on_tokens,
        snyk_scan=snyk_status,
    )
