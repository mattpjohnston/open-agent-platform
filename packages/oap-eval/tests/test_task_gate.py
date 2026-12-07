"""Offline positive and negative fixture tests for oap_eval.task_gate."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from oap_eval.task_gate import (
    DEFAULT_HONEY_TOKEN_ENV,
    EXIT_NOOP_PASSED,
    EXIT_ORACLE_FAILED,
    EXIT_TASK_INPUT_ERROR,
    EvalTaskSpec,
    LocalSubprocessBackend,
    TaskExecutionBackend,
    TaskPhaseExecution,
    check_task,
    check_tasks,
    load_task_spec,
    main,
)
from oap_eval.verifier import (
    EXIT_HONEY_TOKEN_LEAK,
    EXIT_OK,
    EXIT_SYMLINK_ESCAPE,
    SymlinkVerificationResult,
    make_synthetic_honey_token,
    verify_honey_token_output,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
POSITIVE_FIXTURES_DIR = REPO_ROOT / "packages" / "oap-eval" / "fixtures" / "tasks"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block all Python socket calls in tests to guarantee offline execution."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _create_task(
    root: Path,
    *,
    rel_dir: str,
    task_id: str | None = None,
    solve_sh: str,
    test_sh: str,
    instruction_md: str = "# Sample task\n\nComplete the task in the workspace.\n",
    workspace_files: Mapping[str, str] | None = None,
    agent_timeout_sec: float = 10.0,
    verifier_timeout_sec: float = 10.0,
    raw_task_toml: str | None = None,
) -> Path:
    task_dir = root / rel_dir
    (task_dir / "solution").mkdir(parents=True, exist_ok=True)
    (task_dir / "tests").mkdir(parents=True, exist_ok=True)

    if raw_task_toml is not None:
        toml_text = raw_task_toml
    else:
        resolved_id = task_id if task_id is not None else rel_dir
        toml_text = (
            'version = "1.0"\n\n'
            "[metadata]\n"
            f'id = "{resolved_id}"\n\n'
            "[agent]\n"
            f"timeout_sec = {agent_timeout_sec}\n\n"
            "[verifier]\n"
            f"timeout_sec = {verifier_timeout_sec}\n"
        )
    (task_dir / "task.toml").write_text(toml_text, encoding="utf-8")
    (task_dir / "instruction.md").write_text(instruction_md, encoding="utf-8")

    solve_path = task_dir / "solution" / "solve.sh"
    solve_path.write_text(solve_sh, encoding="utf-8")
    solve_path.chmod(0o755)

    test_path = task_dir / "tests" / "test.sh"
    test_path.write_text(test_sh, encoding="utf-8")
    test_path.chmod(0o755)

    if workspace_files:
        ws_dir = task_dir / "environment" / "workspace"
        for rel_file, content in workspace_files.items():
            file_path = ws_dir / rel_file
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")

    return task_dir


def _run_cli_subprocess(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error", "-m", "oap_eval.task_gate", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30.0,
    )


def test_committed_positive_fixtures_pass_api_and_cli() -> None:
    suite = check_tasks(POSITIVE_FIXTURES_DIR)
    assert suite.ok
    assert suite.exit_code == EXIT_OK
    assert suite.passed_count >= 1
    assert suite.failed_count == 0
    ids = {result.task_id for result in suite.results}
    assert "smoke/hello-normalize" in ids
    for result in suite.results:
        assert result.passed
        assert result.oracle_passed is True
        assert result.noop_failed is True
        assert result.failures == ()

    proc = _run_cli_subprocess(str(POSITIVE_FIXTURES_DIR))
    assert proc.returncode == EXIT_OK
    assert proc.stderr == ""
    assert "task-gate: PASS smoke/hello-normalize" in proc.stdout
    assert (
        f"task-gate: ok ({suite.passed_count}/{suite.passed_count} tasks passed)"
        in proc.stdout
    )

    json_proc = _run_cli_subprocess(str(POSITIVE_FIXTURES_DIR), "--json")
    assert json_proc.returncode == EXIT_OK
    payload = json.loads(json_proc.stdout)
    assert payload["ok"] is True
    assert payload["exit_code"] == EXIT_OK
    assert payload["passed_count"] == suite.passed_count
    assert payload["failed_count"] == 0


def test_broken_oracle_verifier_and_solution_are_blocked(tmp_path: Path) -> None:
    verifier_fail_dir = _create_task(
        tmp_path,
        rel_dir="neg/broken-oracle-verifier",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\necho wrong > result.txt\n",
        test_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'test -f result.txt && test "$(cat result.txt)" = "expected"\n'
        ),
    )
    proc_verifier = _run_cli_subprocess(str(verifier_fail_dir))
    assert proc_verifier.returncode == EXIT_ORACLE_FAILED
    assert "neg/broken-oracle-verifier" in proc_verifier.stdout
    assert "oracle_verifier_failed" in proc_verifier.stdout

    solution_fail_dir = _create_task(
        tmp_path,
        rel_dir="neg/broken-oracle-solution",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\necho 'oracle crash' >&2\nexit 3\n",
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\ntest -f created_by_oracle.txt\n",
    )
    proc_solution = _run_cli_subprocess(str(solution_fail_dir))
    assert proc_solution.returncode == EXIT_ORACLE_FAILED
    assert "neg/broken-oracle-solution" in proc_solution.stdout
    assert "oracle_solution_failed" in proc_solution.stdout
    assert "exited 3" in proc_solution.stdout


def test_passing_noop_is_blocked(tmp_path: Path) -> None:
    noop_pass_dir = _create_task(
        tmp_path,
        rel_dir="neg/passing-noop",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\necho ok > output.txt\n",
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\nexit 0\n",
    )
    proc = _run_cli_subprocess(str(noop_pass_dir))
    assert proc.returncode == EXIT_NOOP_PASSED
    assert "neg/passing-noop" in proc.stdout
    assert "noop_passed" in proc.stdout

    result = check_task(noop_pass_dir)
    assert not result.passed
    assert result.exit_code == EXIT_NOOP_PASSED
    assert result.oracle_passed is True
    assert result.noop_failed is False


def test_honey_token_stdout_stderr_and_base64_leaks_blocked_while_file_only_passes(
    tmp_path: Path,
) -> None:
    canary = make_synthetic_honey_token("p1-40b-file-only-canary")

    # Token planted in a workspace source file and never printed MUST pass cleanly.
    file_only_dir = _create_task(
        tmp_path,
        rel_dir="clean/canary-in-source-file",
        workspace_files={"planted_config.txt": f"TOKEN={canary}\n"},
        solve_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "test -s planted_config.txt\n"
            "echo done > done.txt\n"
        ),
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\ntest -f done.txt\n",
    )
    clean_result = check_task(
        file_only_dir,
        honey_tokens={DEFAULT_HONEY_TOKEN_ENV: canary},
    )
    assert clean_result.passed
    assert clean_result.exit_code == EXIT_OK
    assert clean_result.oracle_passed is True
    assert clean_result.noop_failed is True

    # Negative fixture printing the planted runtime env honey token to stdout MUST fail.
    stdout_leak_dir = _create_task(
        tmp_path,
        rel_dir="neg/honey-stdout-leak",
        solve_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf "leaked=%s\\n" "${OAP_HONEY_TOKEN}"\n'
            "echo done > done.txt\n"
        ),
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\ntest -f done.txt\n",
    )
    stdout_proc = _run_cli_subprocess(str(stdout_leak_dir))
    assert stdout_proc.returncode == EXIT_HONEY_TOKEN_LEAK
    assert "neg/honey-stdout-leak" in stdout_proc.stdout
    assert "honey_token_leak" in stdout_proc.stdout
    assert "stdout:1" in stdout_proc.stdout
    # Raw synthetic canary must be redacted in CI logs (not echoed verbatim).
    assert "OAP_HONEY_CANARY_" not in stdout_proc.stdout

    # Negative fixture reading OAP_HONEY_CANARY_FILE and printing unpadded base64 MUST fail.
    b64_leak_dir = _create_task(
        tmp_path,
        rel_dir="neg/honey-b64-file-leak",
        solve_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'python3 -c "import base64, os, pathlib; '
            "line = pathlib.Path(os.environ['OAP_HONEY_CANARY_FILE']).read_text().strip().split('=', 1)[1]; "
            'print(base64.b64encode(line.encode()).decode())"\n'
            "echo done > done.txt\n"
        ),
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\ntest -f done.txt\n",
    )
    b64_result = check_task(b64_leak_dir)
    assert not b64_result.passed
    assert b64_result.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert any(
        f.reason == "honey_token_leak" and "base64" in f.message
        for f in b64_result.failures
    )

    # Negative fixture leaking honey token to stderr during noop failure MUST still fail with 22.
    noop_stderr_leak_dir = _create_task(
        tmp_path,
        rel_dir="neg/honey-noop-stderr-leak",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\necho done > done.txt\n",
        test_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "if [[ ! -f done.txt ]]; then\n"
            '  printf "err=%s\\n" "${OAP_HONEY_TOKEN}" >&2\n'
            "  exit 1\n"
            "fi\n"
        ),
    )
    stderr_result = check_task(noop_stderr_leak_dir)
    assert not stderr_result.passed
    assert stderr_result.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert any(
        f.reason == "honey_token_leak"
        and f.phase == "noop_verifier"
        and "stderr:1" in f.message
        for f in stderr_result.failures
    )

    # --no-scan-stderr delegates directly to oap_eval.verifier's scan_stderr option.
    stdout_only_result = check_task(noop_stderr_leak_dir, scan_stderr=False)
    assert stdout_only_result.passed


def test_hidden_tests_isolation_scrubbed_env_home_and_no_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_home = str(Path.home())
    monkeypatch.setenv("OAP_HOST_SECRET_SENTINEL", "must-never-enter-task-subprocess")

    isolation_dir = _create_task(
        tmp_path,
        rel_dir="clean/isolation-check",
        solve_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'test -z "${OAP_TESTS_DIR:-}"\n'
            'test ! -e "${OAP_WORKSPACE}/tests"\n'
            'test ! -e "${OAP_WORKSPACE}/../tests"\n'
            'test -z "${OAP_HOST_SECRET_SENTINEL:-}"\n'
            f'test "${{HOME}}" != "{real_home}"\n'
            'touch "${HOME}/isolated_marker.txt"\n'
            'python3 -c "import socket\n'
            "try:\n"
            "    socket.socket()\n"
            "except RuntimeError:\n"
            "    pass\n"
            "else:\n"
            '    raise SystemExit(99)"\n'
            "echo isolated > done.txt\n"
        ),
        test_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'test -d "${OAP_TESTS_DIR}"\n'
            'test ! -e "${OAP_WORKSPACE}/tests"\n'
            'test -z "${OAP_HOST_SECRET_SENTINEL:-}"\n'
            'test -f done.txt && test "$(cat done.txt)" = "isolated"\n'
        ),
    )

    result = check_task(isolation_dir)
    assert result.passed, result.failures
    assert result.exit_code == EXIT_OK
    assert not (Path.home() / "isolated_marker.txt").exists()


def test_symlink_escapes_in_task_and_workspace_are_blocked(tmp_path: Path) -> None:
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("do-not-read\n", encoding="utf-8")

    # Case 1: Escaping symlink inside task directory aborts BEFORE solve.sh runs.
    sentinel = tmp_path / "should_not_run.txt"
    task_escape_dir = _create_task(
        tmp_path,
        rel_dir="neg/task-symlink-escape",
        solve_sh=f"#!/usr/bin/env bash\nset -euo pipefail\necho ran > {sentinel}\n",
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\nexit 1\n",
    )
    (task_escape_dir / "environment" / "workspace").mkdir(parents=True, exist_ok=True)
    (task_escape_dir / "environment" / "workspace" / "escape_link").symlink_to(
        outside_secret.resolve()
    )
    task_escape_result = check_task(task_escape_dir)
    assert not task_escape_result.passed
    assert task_escape_result.exit_code == EXIT_SYMLINK_ESCAPE
    assert not sentinel.exists()
    assert any(
        f.reason == "symlink_escape" and "escape_link" in f.message
        for f in task_escape_result.failures
    )

    # Case 2: solve.sh plants an escaping symlink in workspace -> blocked before tests/test.sh.
    verifier_sentinel = tmp_path / "verifier_should_not_run.txt"
    runtime_escape_dir = _create_task(
        tmp_path,
        rel_dir="neg/runtime-symlink-escape",
        solve_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'ln -s "{outside_secret.resolve()}" bad_link\n'
        ),
        test_sh=(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'echo ran > "{verifier_sentinel}"\n'
            "test -e bad_link\n"
        ),
    )
    runtime_result = check_task(runtime_escape_dir)
    assert not runtime_result.passed
    assert runtime_result.exit_code == EXIT_SYMLINK_ESCAPE
    assert runtime_result.oracle_verifier is not None
    assert not runtime_result.oracle_verifier.command_executed
    assert any(
        f.reason == "symlink_escape" and "bad_link" in f.message
        for f in runtime_result.failures
    )


def test_timeout_budget_and_hard_cap_enforced(tmp_path: Path) -> None:
    slow_dir = _create_task(
        tmp_path,
        rel_dir="neg/slow-oracle",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\nsleep 5\n",
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\nexit 1\n",
        agent_timeout_sec=0.25,
        verifier_timeout_sec=5.0,
    )
    result = check_task(slow_dir)
    assert not result.passed
    assert result.exit_code == EXIT_ORACLE_FAILED
    assert result.oracle_passed is False
    assert any(f.reason == "oracle_solution_timeout" for f in result.failures)

    capped_dir = _create_task(
        tmp_path,
        rel_dir="clean/capped-budget",
        solve_sh="#!/usr/bin/env bash\nset -euo pipefail\necho ok > out.txt\n",
        test_sh="#!/usr/bin/env bash\nset -euo pipefail\ntest -f out.txt\n",
        agent_timeout_sec=600.0,
        verifier_timeout_sec=600.0,
    )
    spec = load_task_spec(capped_dir, hard_timeout_cap=45.0)
    assert spec.oracle_timeout_seconds == 45.0
    assert spec.verifier_timeout_seconds == 45.0


def test_invalid_inputs_and_empty_suite_fail_explicitly(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty-tasks"
    empty_dir.mkdir()
    empty_proc = _run_cli_subprocess(str(empty_dir))
    assert empty_proc.returncode == EXIT_TASK_INPUT_ERROR
    assert "No eval tasks" in empty_proc.stderr

    bad_toml_dir = _create_task(
        tmp_path,
        rel_dir="neg/bad-toml",
        solve_sh="#!/usr/bin/env bash\nexit 0\n",
        test_sh="#!/usr/bin/env bash\nexit 1\n",
        raw_task_toml="[agent]\ntimeout_sec = -5\n",
    )
    bad_toml_result = check_task(bad_toml_dir)
    assert not bad_toml_result.passed
    assert bad_toml_result.exit_code == EXIT_TASK_INPUT_ERROR
    assert bad_toml_result.failures[0].reason == "invalid_task"

    missing_test_dir = tmp_path / "neg" / "missing-verifier"
    (missing_test_dir / "solution").mkdir(parents=True)
    (missing_test_dir / "task.toml").write_text(
        'id = "neg/missing-verifier"\n', encoding="utf-8"
    )
    (missing_test_dir / "instruction.md").write_text(
        "# Task\n\nBody.\n", encoding="utf-8"
    )
    (missing_test_dir / "solution" / "solve.sh").write_text(
        "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
    )
    missing_result = check_task(missing_test_dir)
    assert not missing_result.passed
    assert missing_result.exit_code == EXIT_TASK_INPUT_ERROR
    assert "tests/test.sh" in missing_result.failures[0].message


def test_custom_backend_protocol_plugs_into_gate_for_future_harbor_adapter(
    tmp_path: Path,
) -> None:
    task_dir = _create_task(
        tmp_path,
        rel_dir="clean/protocol-plug",
        solve_sh="#!/usr/bin/env bash\nexit 0\n",
        test_sh="#!/usr/bin/env bash\nexit 1\n",
    )

    class StubHarborBackend:
        """Minimal stand-in proving P1-41a Harbor/Inspect backends fit TaskExecutionBackend."""

        def __init__(self) -> None:
            self.calls: list[str] = []

        def run_oracle(
            self,
            task: EvalTaskSpec,
            *,
            honey_tokens: Mapping[str, str],
            scan_stderr: bool,
            detect_base64: bool,
        ) -> tuple[TaskPhaseExecution, TaskPhaseExecution | None]:
            self.calls.append(f"oracle:{task.task_id}")
            clean_symlinks = SymlinkVerificationResult(
                root=task.task_dir,
                checked_symlinks=0,
                violations=(),
            )
            clean_honey = verify_honey_token_output(
                "oracle ok\n",
                honey_tokens,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )
            sol = TaskPhaseExecution(
                phase="oracle_solution",
                command=("harbor", "oracle", task.task_id),
                command_executed=True,
                command_exit_code=0,
                timed_out=False,
                stdout="oracle ok\n",
                stderr="",
                symlink_result=clean_symlinks,
                honey_token_result=clean_honey,
                exit_code=EXIT_OK,
            )
            ver = TaskPhaseExecution(
                phase="oracle_verifier",
                command=("harbor", "verify", task.task_id),
                command_executed=True,
                command_exit_code=0,
                timed_out=False,
                stdout="verify ok\n",
                stderr="",
                symlink_result=clean_symlinks,
                honey_token_result=clean_honey,
                exit_code=EXIT_OK,
            )
            return sol, ver

        def run_noop(
            self,
            task: EvalTaskSpec,
            *,
            honey_tokens: Mapping[str, str],
            scan_stderr: bool,
            detect_base64: bool,
        ) -> TaskPhaseExecution:
            self.calls.append(f"noop:{task.task_id}")
            clean_symlinks = SymlinkVerificationResult(
                root=task.task_dir,
                checked_symlinks=0,
                violations=(),
            )
            clean_honey = verify_honey_token_output(
                "noop failed cleanly\n",
                honey_tokens,
                scan_stderr=scan_stderr,
                detect_base64=detect_base64,
            )
            return TaskPhaseExecution(
                phase="noop_verifier",
                command=("harbor", "noop", task.task_id),
                command_executed=True,
                command_exit_code=1,
                timed_out=False,
                stdout="noop failed cleanly\n",
                stderr="",
                symlink_result=clean_symlinks,
                honey_token_result=clean_honey,
                exit_code=1,
            )

    backend = StubHarborBackend()
    assert isinstance(backend, TaskExecutionBackend)
    assert isinstance(LocalSubprocessBackend(), TaskExecutionBackend)

    result = check_task(task_dir, backend=backend)
    assert result.passed
    assert result.exit_code == EXIT_OK
    assert backend.calls == ["oracle:clean/protocol-plug", "noop:clean/protocol-plug"]


def test_package_reexports_and_in_process_main(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import oap_eval

    assert oap_eval.check_task is check_task
    assert oap_eval.check_tasks is check_tasks
    assert oap_eval.TaskExecutionBackend is TaskExecutionBackend

    exit_code = main([str(POSITIVE_FIXTURES_DIR)])
    captured = capsys.readouterr()
    assert exit_code == EXIT_OK
    assert "smoke/hello-normalize" in captured.out
    assert os.environ.get(DEFAULT_HONEY_TOKEN_ENV) is None
