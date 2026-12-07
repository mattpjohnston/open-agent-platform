"""Workflow contract validation via oap validate and repo-foundation checks."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from oap_contracts.models.coding_agent import CodingAgentContract
from oap_contracts.validators import ContractLoadError, validate_coding_agent

DEFAULT_VALIDATE_TIMEOUT_SECONDS = 30.0


class WorkflowValidationError(Exception):
    """Raised when oap validate coding-agent rejects a workflow file."""

    def __init__(
        self,
        *,
        path: Path,
        exit_code: int,
        command: tuple[str, ...],
        stdout: str,
        stderr: str,
    ) -> None:
        detail = stderr.strip() or stdout.strip() or f"exit code {exit_code}"
        super().__init__(
            f"oap validate coding-agent rejected {path} (exit={exit_code}): {detail}"
        )
        self.path = path
        self.exit_code = exit_code
        self.command = command
        self.stdout = stdout
        self.stderr = stderr


class RepoFoundationsError(Exception):
    """Raised when declared repoFoundations paths or line caps fail on disk."""


def resolve_oap_command(oap_executable: Path | str | None = None) -> tuple[str, ...]:
    """Locate the installed oap console script or module invocation."""
    if oap_executable is not None:
        return (str(oap_executable),)

    venv_oap = Path(sys.executable).parent / "oap"
    if venv_oap.is_file():
        return (str(venv_oap),)

    on_path = shutil.which("oap")
    if on_path is not None:
        return (on_path,)

    return (sys.executable, "-m", "oap_cli.main")


def validate_workflow_file(
    contract_path: str | Path,
    *,
    oap_executable: Path | str | None = None,
    timeout_seconds: float = DEFAULT_VALIDATE_TIMEOUT_SECONDS,
) -> CodingAgentContract:
    """Validate a coding-agent workflow via `oap validate coding-agent <path>`.

    Runs the real PR #4 console script first so every schema, semantic, parse,
    and missing-file rejection goes through `oap validate` without duplicating
    schema validation logic. Only after exit 0 does it materialize the typed
    `CodingAgentContract` via the same `validate_coding_agent` contract loader.
    """
    path = Path(contract_path)
    command = (*resolve_oap_command(oap_executable), "validate", "coding-agent", str(path))
    try:
        proc = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except OSError as exc:
        raise WorkflowValidationError(
            path=path,
            exit_code=2,
            command=command,
            stdout="",
            stderr=f"failed to invoke oap validate: {exc}",
        ) from exc

    if proc.returncode != 0:
        raise WorkflowValidationError(
            path=path,
            exit_code=proc.returncode,
            command=command,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )

    try:
        result = validate_coding_agent(path)
    except ContractLoadError as exc:
        raise WorkflowValidationError(
            path=path,
            exit_code=2,
            command=command,
            stdout=proc.stdout,
            stderr=str(exc),
        ) from exc

    if not result.valid or result.model is None:
        issues_text = "\n".join(
            f"{issue.kind} error: path={issue.path} "
            f"{'rule' if issue.kind == 'semantic' else 'validator'}={issue.validator_or_rule}: "
            f"{issue.message}"
            for issue in result.issues
        )
        raise WorkflowValidationError(
            path=path,
            exit_code=1,
            command=command,
            stdout=proc.stdout,
            stderr=issues_text,
        )

    return result.model


def _resolve_contained_file(repo_root: Path, rel_path_str: str, field_name: str) -> Path:
    rel = Path(rel_path_str)
    if rel.is_absolute() or ".." in rel.parts or "\\" in rel_path_str:
        raise RepoFoundationsError(
            f"repoFoundations.{field_name} must be a repo-relative path without '..': "
            f"{rel_path_str!r}"
        )
    candidate = (repo_root / rel).resolve()
    if not candidate.is_relative_to(repo_root):
        raise RepoFoundationsError(
            f"repoFoundations.{field_name} escapes repository root {repo_root}: "
            f"{rel_path_str!r}"
        )
    if not candidate.is_file():
        raise RepoFoundationsError(
            f"repoFoundations.{field_name} does not exist on disk: {candidate}"
        )
    return candidate


def verify_repo_foundations(
    contract: CodingAgentContract,
    repo_dir: str | Path,
) -> None:
    """Verify declared repoFoundations files exist and AGENTS.md respects its line cap."""
    root = Path(repo_dir).resolve()
    if not root.is_dir():
        raise RepoFoundationsError(f"Repository directory does not exist: {repo_dir}")

    _resolve_contained_file(
        root, contract.repoFoundations.featureMapPath, "featureMapPath"
    )
    agents_path = _resolve_contained_file(
        root, contract.repoFoundations.agentsMdPath, "agentsMdPath"
    )

    line_count = len(agents_path.read_text(encoding="utf-8").splitlines())
    max_lines = contract.repoFoundations.agentsMdMaxLines
    if line_count > max_lines:
        raise RepoFoundationsError(
            f"repoFoundations.agentsMdPath ({contract.repoFoundations.agentsMdPath}) "
            f"has {line_count} lines, exceeding declared agentsMdMaxLines={max_lines}"
        )
