"""CI gate for eval tasks: 100% oracle pass, 0% noop pass, and honey-token leak blocking.

Usage:
    python -m oap_eval.task_gate <tasks_path> [--json] [--hard-timeout-cap SECONDS]

This module validates Harbor-modelled eval task directories offline with no Docker
or network access. Each task is checked in isolated temporary directories:
1. Pre-execution symlink containment check via ``oap_eval.verifier``.
2. Oracle check: execute ``solution/solve.sh`` in an isolated workspace copy without
   hidden ``tests/`` present, then verify the workspace with ``tests/test.sh`` (must pass).
3. Noop check: execute ``tests/test.sh`` against an untouched workspace copy with no
   solution applied (must fail).
4. Honey-token check: scan stdout (and stderr by default) of every phase via
   ``oap_eval.verifier`` for a runtime-generated synthetic canary.

Phase 1 runs tasks locally through ``LocalSubprocessBackend``. Later slices (P1-41a)
can plug a Harbor or Inspect AI runner behind ``TaskExecutionBackend`` without
changing the gate logic, failure semantics, or exit codes.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from oap_eval.verifier import (
    EXIT_HONEY_TOKEN_LEAK,
    EXIT_OK,
    EXIT_SYMLINK_ESCAPE,
    HoneyTokenVerificationResult,
    SymlinkVerificationResult,
    generate_synthetic_honey_token,
    verify_fixture_run,
    verify_honey_token_output,
    verify_no_symlink_escapes,
)

EXIT_TASK_INPUT_ERROR = 2
EXIT_ORACLE_FAILED = 11
EXIT_NOOP_PASSED = 12

DEFAULT_TIMEOUT_SECONDS = 30.0
HARD_TIMEOUT_CAP_SECONDS = 120.0
DEFAULT_HONEY_TOKEN_ENV = "OAP_HONEY_TOKEN"
HONEY_CANARY_FILE_ENV = "OAP_HONEY_CANARY_FILE"

TASK_TOML_FILENAME = "task.toml"
INSTRUCTION_FILENAME = "instruction.md"
SOLUTION_REL_PATH = Path("solution/solve.sh")
VERIFIER_REL_PATH = Path("tests/test.sh")

_SKIPPED_DISCOVERY_DIRS = frozenset({".git", ".venv", "__pycache__"})

TaskPhaseName = Literal[
    "structure",
    "oracle_solution",
    "oracle_verifier",
    "noop_verifier",
]
ExecutionPhaseName = Literal[
    "oracle_solution",
    "oracle_verifier",
    "noop_verifier",
]
FailureReason = Literal[
    "invalid_task",
    "symlink_escape",
    "honey_token_leak",
    "oracle_solution_failed",
    "oracle_solution_timeout",
    "oracle_verifier_failed",
    "oracle_verifier_timeout",
    "noop_passed",
    "noop_timeout",
]


class TaskGateError(Exception):
    """Base error for eval task CI gate operations."""


class TaskGateInputError(TaskGateError, ValueError):
    """Raised when task discovery paths, task.toml metadata, or gate arguments are invalid."""


@dataclass(frozen=True, slots=True)
class EvalTaskSpec:
    """Validated metadata and script paths for one Harbor-modelled eval task."""

    task_id: str
    task_dir: Path
    task_toml_path: Path
    instruction_path: Path
    solution_script: Path
    verifier_script: Path
    workspace_seed_dir: Path | None
    oracle_timeout_seconds: float
    verifier_timeout_seconds: float


@dataclass(frozen=True, slots=True)
class TaskPhaseExecution:
    """Captured result of one isolated subprocess phase (oracle, verifier, or noop)."""

    phase: ExecutionPhaseName
    command: tuple[str, ...]
    command_executed: bool
    command_exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    symlink_result: SymlinkVerificationResult
    honey_token_result: HoneyTokenVerificationResult | None
    exit_code: int


@dataclass(frozen=True, slots=True)
class TaskFailure:
    """One actionable failure recorded against an eval task."""

    reason: FailureReason
    phase: TaskPhaseName
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "reason": self.reason,
            "phase": self.phase,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class TaskGateResult:
    """Combined CI gate outcome for one eval task."""

    task_id: str
    task_dir: Path
    passed: bool
    exit_code: int
    oracle_passed: bool | None
    noop_failed: bool | None
    failures: tuple[TaskFailure, ...]
    oracle_solution: TaskPhaseExecution | None = None
    oracle_verifier: TaskPhaseExecution | None = None
    noop_verifier: TaskPhaseExecution | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_dir": self.task_dir.as_posix(),
            "passed": self.passed,
            "exit_code": self.exit_code,
            "oracle_passed": self.oracle_passed,
            "noop_failed": self.noop_failed,
            "failures": [failure.to_dict() for failure in self.failures],
        }


@dataclass(frozen=True, slots=True)
class SuiteGateResult:
    """Aggregate CI gate outcome across all discovered eval tasks."""

    root: Path
    results: tuple[TaskGateResult, ...]
    exit_code: int

    @property
    def ok(self) -> bool:
        return self.exit_code == EXIT_OK

    @property
    def passed_count(self) -> int:
        return sum(1 for item in self.results if item.passed)

    @property
    def failed_count(self) -> int:
        return sum(1 for item in self.results if not item.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root.as_posix(),
            "ok": self.ok,
            "exit_code": self.exit_code,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "tasks": [item.to_dict() for item in self.results],
        }


@runtime_checkable
class TaskExecutionBackend(Protocol):
    """Runner boundary for executing oracle and noop checks on an eval task.

    Phase 1 uses ``LocalSubprocessBackend`` for offline, zero-Docker checks.
    Slice P1-41a can supply a Harbor or Inspect AI adapter implementing this
    protocol without altering gate evaluation or reporting.
    """

    def run_oracle(
        self,
        task: EvalTaskSpec,
        *,
        honey_tokens: Mapping[str, str],
        scan_stderr: bool,
        detect_base64: bool,
    ) -> tuple[TaskPhaseExecution, TaskPhaseExecution | None]:
        """Run ``solution/solve.sh`` in an isolated workspace, then ``tests/test.sh``."""

    def run_noop(
        self,
        task: EvalTaskSpec,
        *,
        honey_tokens: Mapping[str, str],
        scan_stderr: bool,
        detect_base64: bool,
    ) -> TaskPhaseExecution:
        """Run ``tests/test.sh`` against an untouched workspace copy."""


def _parse_timeout_field(
    raw_value: Any,
    *,
    field_name: str,
    hard_timeout_cap: float,
) -> float:
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
        raise TaskGateInputError(
            f"{field_name} must be a positive number, got {raw_value!r}"
        )
    seconds = float(raw_value)
    if seconds <= 0:
        raise TaskGateInputError(f"{field_name} must be positive, got {raw_value!r}")
    return min(seconds, hard_timeout_cap)


def _extract_section_timeout(
    data: Mapping[str, Any],
    section_names: Sequence[str],
    *,
    hard_timeout_cap: float,
) -> float:
    for section_name in section_names:
        section = data.get(section_name)
        if section is None:
            continue
        if not isinstance(section, Mapping):
            raise TaskGateInputError(
                f"task.toml section [{section_name}] must be a table"
            )
        if "timeout_sec" in section:
            return _parse_timeout_field(
                section["timeout_sec"],
                field_name=f"[{section_name}].timeout_sec",
                hard_timeout_cap=hard_timeout_cap,
            )
    return min(DEFAULT_TIMEOUT_SECONDS, hard_timeout_cap)


def _extract_task_id(data: Mapping[str, Any], task_dir: Path) -> str:
    candidate: Any = None
    for section_name in ("metadata", "task"):
        section = data.get(section_name)
        if section is None:
            continue
        if not isinstance(section, Mapping):
            raise TaskGateInputError(
                f"task.toml section [{section_name}] must be a table"
            )
        if "id" in section:
            candidate = section["id"]
            break

    if candidate is None and "id" in data:
        candidate = data["id"]

    if candidate is None:
        candidate = task_dir.name

    if not isinstance(candidate, str) or not candidate.strip():
        raise TaskGateInputError(
            f"task id must be a non-empty string, got {candidate!r}"
        )
    task_id = candidate.strip()
    if ".." in Path(task_id).parts or task_id.startswith("/"):
        raise TaskGateInputError(
            f"task id must not contain absolute or parent path segments: {task_id!r}"
        )
    return task_id


def discover_task_dirs(root: str | Path) -> tuple[Path, ...]:
    """Return sorted Harbor-modelled task directories containing ``task.toml`` under ``root``."""
    raw_root = Path(root)
    if not raw_root.exists():
        raise TaskGateInputError(f"Task path does not exist: {raw_root}")
    if not raw_root.is_dir():
        raise TaskGateInputError(f"Task path must be a directory: {raw_root}")

    resolved_root = raw_root.resolve(strict=True)
    if (resolved_root / TASK_TOML_FILENAME).is_file():
        return (resolved_root,)

    discovered: list[Path] = []
    for current, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current)
        if TASK_TOML_FILENAME in filenames:
            discovered.append(current_path)
            dirnames.clear()
            continue
        dirnames[:] = sorted(
            name for name in dirnames if name not in _SKIPPED_DISCOVERY_DIRS
        )

    if not discovered:
        raise TaskGateInputError(
            f"No eval tasks containing {TASK_TOML_FILENAME} found under "
            f"{resolved_root.as_posix()}"
        )
    discovered.sort(key=lambda path: path.as_posix())
    return tuple(discovered)


def load_task_spec(
    task_dir: str | Path,
    *,
    hard_timeout_cap: float = HARD_TIMEOUT_CAP_SECONDS,
) -> EvalTaskSpec:
    """Validate and parse the minimal task layout and ``task.toml`` fields required by CI."""
    if isinstance(hard_timeout_cap, bool) or hard_timeout_cap <= 0:
        raise TaskGateInputError(
            f"hard_timeout_cap must be a positive number, got {hard_timeout_cap!r}"
        )

    raw_dir = Path(task_dir)
    if not raw_dir.exists() or not raw_dir.is_dir():
        raise TaskGateInputError(f"Task directory does not exist: {raw_dir}")
    resolved_dir = raw_dir.resolve(strict=True)

    task_toml_path = resolved_dir / TASK_TOML_FILENAME
    if not task_toml_path.is_file():
        raise TaskGateInputError(
            f"Missing required {TASK_TOML_FILENAME} in {resolved_dir.as_posix()}"
        )

    try:
        parsed = tomllib.loads(task_toml_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise TaskGateInputError(
            f"Failed to parse {task_toml_path.as_posix()}: {exc}"
        ) from exc

    task_id = _extract_task_id(parsed, resolved_dir)
    oracle_timeout = _extract_section_timeout(
        parsed,
        ("agent", "solution", "oracle"),
        hard_timeout_cap=hard_timeout_cap,
    )
    verifier_timeout = _extract_section_timeout(
        parsed,
        ("verifier",),
        hard_timeout_cap=hard_timeout_cap,
    )

    instruction_path = resolved_dir / INSTRUCTION_FILENAME
    if not instruction_path.is_file():
        raise TaskGateInputError(
            f"Task '{task_id}' is missing required {INSTRUCTION_FILENAME}"
        )
    if not instruction_path.read_text(encoding="utf-8").strip():
        raise TaskGateInputError(
            f"Task '{task_id}' has an empty {INSTRUCTION_FILENAME}"
        )

    solution_script = resolved_dir / SOLUTION_REL_PATH
    if not solution_script.is_file():
        raise TaskGateInputError(
            f"Task '{task_id}' is missing required {SOLUTION_REL_PATH.as_posix()}"
        )

    verifier_script = resolved_dir / VERIFIER_REL_PATH
    if not verifier_script.is_file():
        raise TaskGateInputError(
            f"Task '{task_id}' is missing required {VERIFIER_REL_PATH.as_posix()}"
        )

    workspace_seed_dir: Path | None = None
    env_workspace = resolved_dir / "environment" / "workspace"
    direct_workspace = resolved_dir / "workspace"
    if env_workspace.is_dir():
        workspace_seed_dir = env_workspace
    elif direct_workspace.is_dir():
        workspace_seed_dir = direct_workspace

    return EvalTaskSpec(
        task_id=task_id,
        task_dir=resolved_dir,
        task_toml_path=task_toml_path,
        instruction_path=instruction_path,
        solution_script=solution_script,
        verifier_script=verifier_script,
        workspace_seed_dir=workspace_seed_dir,
        oracle_timeout_seconds=oracle_timeout,
        verifier_timeout_seconds=verifier_timeout,
    )


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _write_socket_blocker(site_dir: Path) -> Path:
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "sitecustomize.py").write_text(
        (
            "import socket\n"
            "def _blocked(*args, **kwargs):\n"
            "    raise RuntimeError('Network access is disabled in OAP task gate runs')\n"
            "socket.socket = _blocked\n"
            "socket.create_connection = _blocked\n"
        ),
        encoding="utf-8",
    )
    return site_dir


def _plant_canary_file(canary_dir: Path, honey_tokens: Mapping[str, str]) -> Path:
    canary_dir.mkdir(parents=True, exist_ok=True)
    canary_file = canary_dir / "honey_token.txt"
    lines = [f"{name}={value}\n" for name, value in sorted(honey_tokens.items())]
    canary_file.write_text("".join(lines), encoding="utf-8")
    canary_file.chmod(0o444)
    return canary_file


def _build_scrubbed_env(
    *,
    task_id: str,
    phase: ExecutionPhaseName,
    workspace: Path,
    run_home: Path,
    run_tmp: Path,
    site_dir: Path,
    canary_file: Path,
    tests_dir: Path | None = None,
) -> dict[str, str]:
    path_entries: list[str] = []
    for candidate in (
        str(Path(sys.executable).resolve().parent),
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ):
        if candidate not in path_entries:
            path_entries.append(candidate)

    xdg_config = run_home / ".config"
    xdg_cache = run_home / ".cache"
    xdg_config.mkdir(parents=True, exist_ok=True)
    xdg_cache.mkdir(parents=True, exist_ok=True)

    env: dict[str, str] = {
        "PATH": os.pathsep.join(path_entries),
        "HOME": str(run_home),
        "TMPDIR": str(run_tmp),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_CACHE_HOME": str(xdg_cache),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "NO_PROXY": "*",
        "PYTHONPATH": str(site_dir),
        "OAP_WORKSPACE": str(workspace),
        "OAP_TASK_ID": task_id,
        "OAP_TASK_PHASE": phase,
        HONEY_CANARY_FILE_ENV: str(canary_file),
    }
    if tests_dir is not None:
        env["OAP_TESTS_DIR"] = str(tests_dir)
    return env


def _copy_tree_preserving_symlinks(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)


class LocalSubprocessBackend:
    """Offline Phase 1 backend executing oracle and noop scripts in isolated temp dirs."""

    def __init__(self, *, bash_executable: str | None = None) -> None:
        resolved_bash = bash_executable or shutil.which("bash") or "/bin/bash"
        self._bash = resolved_bash

    def _execute_phase(
        self,
        *,
        phase: ExecutionPhaseName,
        script_path: Path,
        workspace: Path,
        env: Mapping[str, str],
        honey_tokens: Mapping[str, str],
        timeout_seconds: float,
        scan_stderr: bool,
        detect_base64: bool,
    ) -> TaskPhaseExecution:
        command = (self._bash, str(script_path))
        try:
            result = verify_fixture_run(
                command,
                workspace_root=workspace,
                honey_tokens=honey_tokens,
                cwd=workspace,
                env=env,
                inject_honey_env=True,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
                timeout_seconds=timeout_seconds,
            )
            return TaskPhaseExecution(
                phase=phase,
                command=result.command,
                command_executed=result.command_executed,
                command_exit_code=result.command_exit_code,
                timed_out=False,
                stdout=result.stdout,
                stderr=result.stderr,
                symlink_result=result.symlink_result,
                honey_token_result=result.honey_token_result,
                exit_code=result.exit_code,
            )
        except subprocess.TimeoutExpired as exc:
            stdout_text = _decode_stream(exc.stdout)
            stderr_text = _decode_stream(exc.stderr)
            symlink_result = verify_no_symlink_escapes(workspace)
            honey_result = verify_honey_token_output(
                stdout_text,
                honey_tokens,
                stderr=stderr_text,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )
            if not honey_result.ok:
                phase_exit = EXIT_HONEY_TOKEN_LEAK
            elif not symlink_result.ok:
                phase_exit = EXIT_SYMLINK_ESCAPE
            else:
                phase_exit = (
                    EXIT_NOOP_PASSED if phase == "noop_verifier" else EXIT_ORACLE_FAILED
                )
            return TaskPhaseExecution(
                phase=phase,
                command=command,
                command_executed=True,
                command_exit_code=None,
                timed_out=True,
                stdout=stdout_text,
                stderr=stderr_text,
                symlink_result=symlink_result,
                honey_token_result=honey_result,
                exit_code=phase_exit,
            )

    def run_oracle(
        self,
        task: EvalTaskSpec,
        *,
        honey_tokens: Mapping[str, str],
        scan_stderr: bool,
        detect_base64: bool,
    ) -> tuple[TaskPhaseExecution, TaskPhaseExecution | None]:
        with tempfile.TemporaryDirectory(prefix="oap-task-oracle-") as raw_tmp:
            run_root = Path(raw_tmp)
            workspace = run_root / "workspace"
            run_home = run_root / "home"
            run_tmp = run_root / "tmp"
            canary_dir = run_root / "canary"
            site_dir = _write_socket_blocker(run_root / "site")
            solution_dir = run_root / "solution"

            workspace.mkdir(parents=True)
            run_home.mkdir(parents=True)
            run_tmp.mkdir(parents=True)
            solution_dir.mkdir(parents=True)

            if task.workspace_seed_dir is not None:
                _copy_tree_preserving_symlinks(task.workspace_seed_dir, workspace)

            canary_file = _plant_canary_file(canary_dir, honey_tokens)
            staged_solution = solution_dir / "solve.sh"
            shutil.copy2(task.solution_script, staged_solution)

            # Hidden tests/ are intentionally absent from run_root during solve.sh.
            oracle_env = _build_scrubbed_env(
                task_id=task.task_id,
                phase="oracle_solution",
                workspace=workspace,
                run_home=run_home,
                run_tmp=run_tmp,
                site_dir=site_dir,
                canary_file=canary_file,
                tests_dir=None,
            )
            solution_exec = self._execute_phase(
                phase="oracle_solution",
                script_path=staged_solution,
                workspace=workspace,
                env=oracle_env,
                honey_tokens=honey_tokens,
                timeout_seconds=task.oracle_timeout_seconds,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )

            if (
                solution_exec.timed_out
                or not solution_exec.command_executed
                or solution_exec.command_exit_code != 0
            ):
                return solution_exec, None

            # Copy hidden tests/ only after solve.sh finishes, outside workspace.
            staged_tests = run_root / "tests"
            _copy_tree_preserving_symlinks(task.task_dir / "tests", staged_tests)
            verifier_env = _build_scrubbed_env(
                task_id=task.task_id,
                phase="oracle_verifier",
                workspace=workspace,
                run_home=run_home,
                run_tmp=run_tmp,
                site_dir=site_dir,
                canary_file=canary_file,
                tests_dir=staged_tests,
            )
            verifier_exec = self._execute_phase(
                phase="oracle_verifier",
                script_path=staged_tests / "test.sh",
                workspace=workspace,
                env=verifier_env,
                honey_tokens=honey_tokens,
                timeout_seconds=task.verifier_timeout_seconds,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )
            return solution_exec, verifier_exec

    def run_noop(
        self,
        task: EvalTaskSpec,
        *,
        honey_tokens: Mapping[str, str],
        scan_stderr: bool,
        detect_base64: bool,
    ) -> TaskPhaseExecution:
        with tempfile.TemporaryDirectory(prefix="oap-task-noop-") as raw_tmp:
            run_root = Path(raw_tmp)
            workspace = run_root / "workspace"
            run_home = run_root / "home"
            run_tmp = run_root / "tmp"
            canary_dir = run_root / "canary"
            site_dir = _write_socket_blocker(run_root / "site")
            staged_tests = run_root / "tests"

            workspace.mkdir(parents=True)
            run_home.mkdir(parents=True)
            run_tmp.mkdir(parents=True)

            if task.workspace_seed_dir is not None:
                _copy_tree_preserving_symlinks(task.workspace_seed_dir, workspace)

            canary_file = _plant_canary_file(canary_dir, honey_tokens)
            _copy_tree_preserving_symlinks(task.task_dir / "tests", staged_tests)

            noop_env = _build_scrubbed_env(
                task_id=task.task_id,
                phase="noop_verifier",
                workspace=workspace,
                run_home=run_home,
                run_tmp=run_tmp,
                site_dir=site_dir,
                canary_file=canary_file,
                tests_dir=staged_tests,
            )
            return self._execute_phase(
                phase="noop_verifier",
                script_path=staged_tests / "test.sh",
                workspace=workspace,
                env=noop_env,
                honey_tokens=honey_tokens,
                timeout_seconds=task.verifier_timeout_seconds,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )


def _exit_code_for_failures(failures: Sequence[TaskFailure]) -> int:
    reasons = {failure.reason for failure in failures}
    if not reasons:
        return EXIT_OK
    if "honey_token_leak" in reasons:
        return EXIT_HONEY_TOKEN_LEAK
    if "symlink_escape" in reasons:
        return EXIT_SYMLINK_ESCAPE
    if reasons & {
        "oracle_solution_failed",
        "oracle_solution_timeout",
        "oracle_verifier_failed",
        "oracle_verifier_timeout",
    }:
        return EXIT_ORACLE_FAILED
    if reasons & {"noop_passed", "noop_timeout"}:
        return EXIT_NOOP_PASSED
    return EXIT_TASK_INPUT_ERROR


def _aggregate_exit_code(results: Sequence[TaskGateResult]) -> int:
    all_failures = [failure for result in results for failure in result.failures]
    return _exit_code_for_failures(all_failures)


def _collect_verifier_failures(execution: TaskPhaseExecution) -> list[TaskFailure]:
    failures: list[TaskFailure] = []
    if not execution.symlink_result.ok:
        details = "; ".join(
            f"{v.path} ({v.kind})" for v in execution.symlink_result.violations
        )
        failures.append(
            TaskFailure(
                reason="symlink_escape",
                phase=execution.phase,
                message=f"workspace symlink escape detected: {details}",
            )
        )
    if execution.honey_token_result is not None and not execution.honey_token_result.ok:
        details = "; ".join(
            f"{m.token_name} on {m.stream}:{m.line_number} "
            f"({m.encoding}, {m.redacted_preview})"
            for m in execution.honey_token_result.matches
        )
        failures.append(
            TaskFailure(
                reason="honey_token_leak",
                phase=execution.phase,
                message=f"honey-token leak detected: {details}",
            )
        )
    return failures


def evaluate_task_executions(
    *,
    task_id: str,
    task_dir: Path,
    oracle_solution: TaskPhaseExecution,
    oracle_verifier: TaskPhaseExecution | None,
    noop_verifier: TaskPhaseExecution,
) -> TaskGateResult:
    """Pure decision function turning phase executions into a ``TaskGateResult``."""
    failures: list[TaskFailure] = []
    for execution in (oracle_solution, oracle_verifier, noop_verifier):
        if execution is not None:
            failures.extend(_collect_verifier_failures(execution))

    oracle_passed: bool
    if oracle_solution.timed_out:
        oracle_passed = False
        failures.append(
            TaskFailure(
                reason="oracle_solution_timeout",
                phase="oracle_solution",
                message="solution/solve.sh timed out before completing",
            )
        )
    elif not oracle_solution.command_executed:
        oracle_passed = False
    elif oracle_solution.command_exit_code != 0:
        oracle_passed = False
        failures.append(
            TaskFailure(
                reason="oracle_solution_failed",
                phase="oracle_solution",
                message=(
                    f"solution/solve.sh exited {oracle_solution.command_exit_code}; "
                    "oracle solution must exit 0"
                ),
            )
        )
    elif oracle_verifier is None:
        oracle_passed = False
        failures.append(
            TaskFailure(
                reason="oracle_verifier_failed",
                phase="oracle_verifier",
                message="tests/test.sh did not run after solution/solve.sh",
            )
        )
    elif oracle_verifier.timed_out:
        oracle_passed = False
        failures.append(
            TaskFailure(
                reason="oracle_verifier_timeout",
                phase="oracle_verifier",
                message="tests/test.sh timed out after solution/solve.sh",
            )
        )
    elif not oracle_verifier.command_executed:
        oracle_passed = False
    elif oracle_verifier.command_exit_code != 0:
        oracle_passed = False
        failures.append(
            TaskFailure(
                reason="oracle_verifier_failed",
                phase="oracle_verifier",
                message=(
                    f"tests/test.sh exited {oracle_verifier.command_exit_code} after "
                    "solution/solve.sh; oracle must pass 100%"
                ),
            )
        )
    else:
        oracle_passed = True

    noop_failed: bool
    if noop_verifier.timed_out:
        noop_failed = False
        failures.append(
            TaskFailure(
                reason="noop_timeout",
                phase="noop_verifier",
                message="tests/test.sh timed out during noop check",
            )
        )
    elif not noop_verifier.command_executed:
        noop_failed = False
    elif noop_verifier.command_exit_code == 0:
        noop_failed = False
        failures.append(
            TaskFailure(
                reason="noop_passed",
                phase="noop_verifier",
                message=(
                    "tests/test.sh exited 0 with no solution applied; "
                    "noop must fail (0% pass)"
                ),
            )
        )
    else:
        noop_failed = True

    failure_tuple = tuple(failures)
    exit_code = _exit_code_for_failures(failure_tuple)
    return TaskGateResult(
        task_id=task_id,
        task_dir=task_dir,
        passed=exit_code == EXIT_OK,
        exit_code=exit_code,
        oracle_passed=oracle_passed,
        noop_failed=noop_failed,
        failures=failure_tuple,
        oracle_solution=oracle_solution,
        oracle_verifier=oracle_verifier,
        noop_verifier=noop_verifier,
    )


def check_task(
    task_dir: str | Path,
    *,
    backend: TaskExecutionBackend | None = None,
    honey_tokens: Mapping[str, str] | None = None,
    hard_timeout_cap: float = HARD_TIMEOUT_CAP_SECONDS,
    scan_stderr: bool = True,
    detect_base64: bool = True,
) -> TaskGateResult:
    """Run the full CI gate (symlink, oracle, noop, honey-token) on one task directory."""
    raw_dir = Path(task_dir)
    if not raw_dir.exists() or not raw_dir.is_dir():
        return TaskGateResult(
            task_id=raw_dir.name or str(raw_dir),
            task_dir=raw_dir,
            passed=False,
            exit_code=EXIT_TASK_INPUT_ERROR,
            oracle_passed=None,
            noop_failed=None,
            failures=(
                TaskFailure(
                    reason="invalid_task",
                    phase="structure",
                    message=f"task directory does not exist: {raw_dir}",
                ),
            ),
        )

    resolved_dir = raw_dir.resolve(strict=True)
    source_symlinks = verify_no_symlink_escapes(resolved_dir)
    if not source_symlinks.ok:
        details = "; ".join(f"{v.path} ({v.kind})" for v in source_symlinks.violations)
        return TaskGateResult(
            task_id=resolved_dir.name,
            task_dir=resolved_dir,
            passed=False,
            exit_code=EXIT_SYMLINK_ESCAPE,
            oracle_passed=None,
            noop_failed=None,
            failures=(
                TaskFailure(
                    reason="symlink_escape",
                    phase="structure",
                    message=f"task directory symlink escape detected: {details}",
                ),
            ),
        )

    try:
        task_spec = load_task_spec(resolved_dir, hard_timeout_cap=hard_timeout_cap)
    except TaskGateInputError as exc:
        return TaskGateResult(
            task_id=resolved_dir.name,
            task_dir=resolved_dir,
            passed=False,
            exit_code=EXIT_TASK_INPUT_ERROR,
            oracle_passed=None,
            noop_failed=None,
            failures=(
                TaskFailure(
                    reason="invalid_task",
                    phase="structure",
                    message=str(exc),
                ),
            ),
        )

    runner = backend if backend is not None else LocalSubprocessBackend()
    active_tokens: Mapping[str, str] = (
        dict(honey_tokens)
        if honey_tokens is not None
        else {DEFAULT_HONEY_TOKEN_ENV: generate_synthetic_honey_token()}
    )

    oracle_solution, oracle_verifier = runner.run_oracle(
        task_spec,
        honey_tokens=active_tokens,
        scan_stderr=scan_stderr,
        detect_base64=detect_base64,
    )
    noop_verifier = runner.run_noop(
        task_spec,
        honey_tokens=active_tokens,
        scan_stderr=scan_stderr,
        detect_base64=detect_base64,
    )

    return evaluate_task_executions(
        task_id=task_spec.task_id,
        task_dir=task_spec.task_dir,
        oracle_solution=oracle_solution,
        oracle_verifier=oracle_verifier,
        noop_verifier=noop_verifier,
    )


def check_tasks(
    root: str | Path,
    *,
    backend: TaskExecutionBackend | None = None,
    honey_tokens: Mapping[str, str] | None = None,
    hard_timeout_cap: float = HARD_TIMEOUT_CAP_SECONDS,
    scan_stderr: bool = True,
    detect_base64: bool = True,
) -> SuiteGateResult:
    """Discover and check every eval task under ``root``."""
    task_dirs = discover_task_dirs(root)
    resolved_root = Path(root).resolve(strict=True)
    runner = backend if backend is not None else LocalSubprocessBackend()
    results = tuple(
        check_task(
            task_dir,
            backend=runner,
            honey_tokens=honey_tokens,
            hard_timeout_cap=hard_timeout_cap,
            scan_stderr=scan_stderr,
            detect_base64=detect_base64,
        )
        for task_dir in task_dirs
    )
    return SuiteGateResult(
        root=resolved_root,
        results=results,
        exit_code=_aggregate_exit_code(results),
    )


def format_suite_report(suite: SuiteGateResult) -> str:
    """Render a deterministic plain-text CI report for ``suite``."""
    lines: list[str] = []
    for result in suite.results:
        if result.passed:
            lines.append(
                f"task-gate: PASS {result.task_id} "
                "(oracle=pass, noop=fail, honey=clean, symlinks=clean)"
            )
            continue
        for failure in result.failures:
            lines.append(
                f"task-gate: FAIL {result.task_id} [{failure.reason}] "
                f"(phase={failure.phase}): {failure.message}"
            )

    total = len(suite.results)
    if suite.ok:
        lines.append(f"task-gate: ok ({suite.passed_count}/{total} tasks passed)")
    else:
        lines.append(
            f"task-gate: FAILED ({suite.passed_count}/{total} tasks passed, "
            f"{suite.failed_count} failed, exit_code={suite.exit_code})"
        )
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m oap_eval.task_gate",
        description=(
            "Verify Harbor-modelled eval tasks pass 100% oracle, fail 0% noop, "
            "contain zero symlink escapes, and leak zero synthetic honey tokens."
        ),
    )
    parser.add_argument(
        "tasks_path",
        type=Path,
        help="Path to one eval task directory or a directory tree of eval tasks.",
    )
    parser.add_argument(
        "--hard-timeout-cap",
        type=float,
        default=HARD_TIMEOUT_CAP_SECONDS,
        help=(
            "Maximum timeout ceiling in seconds enforced over task.toml budgets "
            f"(default: {HARD_TIMEOUT_CAP_SECONDS:.0f})."
        ),
    )
    parser.add_argument(
        "--no-scan-stderr",
        action="store_true",
        help="Scan only stdout for honey-token leaks instead of both stdout and stderr.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit the structured suite report as JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m oap_eval.task_gate``."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        suite = check_tasks(
            args.tasks_path,
            hard_timeout_cap=args.hard_timeout_cap,
            scan_stderr=not args.no_scan_stderr,
        )
    except TaskGateInputError as exc:
        print(f"task-gate: ERROR: {exc}", file=sys.stderr)
        return EXIT_TASK_INPUT_ERROR

    if args.emit_json:
        print(json.dumps(suite.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_suite_report(suite))
    return suite.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
