"""Unit and CLI tests for the oap-coding-agent dry-run stage runner."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml
from oap_adapter_local.orchestrator import LocalSQLiteOrchestrator
from oap_coding_agent import (
    CiRoundLimitExceededError,
    CodingAgentDryRunRunner,
    CommandResult,
    ProposedPatch,
    RepoFoundationsError,
    StageExecutionContext,
    StageExecutionError,
    WorkflowValidationError,
    default_command_runner,
    deterministic_propose_standin,
    file_patch_propose_standin,
)
from oap_contracts.validators import validate_contract

REPO_ROOT = Path(__file__).resolve().parents[3]
CODING_AGENT_FIXTURES = (
    REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures" / "coding-agent-v1"
)


class SimulatedCrashError(BaseException):
    """Test-only hard crash exception simulating abrupt mid-stage process termination."""


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any test attempts a network socket call."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 dry-run tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _make_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _create_temp_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create an isolated temp repo with lint/verify scripts and an append-only side-effect log."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    side_effect_log = tmp_path / "side-effects.log"

    (repo_dir / "docs").mkdir(parents=True, exist_ok=True)
    (repo_dir / "docs" / "feature-map.md").write_text(
        "# Feature map\n\n- Payments API dry-run check\n",
        encoding="utf-8",
    )
    (repo_dir / "AGENTS.md").write_text(
        "# Temp Repo Guide\n\nUse ./scripts/lint and ./scripts/verify.\n",
        encoding="utf-8",
    )

    _make_executable(
        repo_dir / "scripts" / "lint",
        f"""#!/usr/bin/env python3
import os
from pathlib import Path

assert "GITHUB_TOKEN" not in os.environ, "GITHUB_TOKEN leaked into worker stage"
assert "GH_TOKEN" not in os.environ, "GH_TOKEN leaked into worker stage"
assert "OPENAI_API_KEY" not in os.environ, "OPENAI_API_KEY leaked into worker stage"
assert os.environ.get("OAP_WORKER_HOLDS_FORGE_CREDENTIALS") == "false"

with Path({str(side_effect_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write("lint\\n")
print("lint-ok")
""",
    )
    _make_executable(
        repo_dir / "scripts" / "verify",
        f"""#!/usr/bin/env python3
import os
from pathlib import Path

assert "GITHUB_TOKEN" not in os.environ, "GITHUB_TOKEN leaked into worker stage"
assert os.environ.get("OAP_DRY_RUN") == "1"

with Path({str(side_effect_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write("verify\\n")
print("verify-ok")
""",
    )
    return repo_dir, side_effect_log


def _write_yaml_from_fixture(rel_fixture_path: str, dest: Path) -> Path:
    raw = json.loads((CODING_AGENT_FIXTURES / rel_fixture_path).read_text(encoding="utf-8"))
    dest.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return dest


def test_network_guard_triggers_if_socket_is_opened() -> None:
    with pytest.raises(RuntimeError, match="Network access is disabled"):
        socket.socket()


def test_ordered_dry_run_records_sqlite_and_writes_local_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Seed sensitive tokens in parent env to prove they are stripped from worker commands.
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-test-token-do-not-leak")
    monkeypatch.setenv("GH_TOKEN", "synthetic-gh-token-do-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-model-key-do-not-leak")

    repo_dir, side_effect_log = _create_temp_repo(tmp_path)
    workflow_yaml = _write_yaml_from_fixture(
        "valid/coding-agent-assist.json",
        tmp_path / "coding-agent.yaml",
    )
    db_path = tmp_path / "ledger.sqlite3"
    artifact_dir = tmp_path / "artifacts"

    def _recording_propose(ctx: StageExecutionContext) -> ProposedPatch:
        with side_effect_log.open("a", encoding="utf-8") as fh:
            fh.write("propose\n")
        return deterministic_propose_standin(ctx)

    with LocalSQLiteOrchestrator(db_path) as orch:
        runner = CodingAgentDryRunRunner(orch, propose_handler=_recording_propose)
        result = runner.run(
            workflow_yaml,
            idempotency_key="idem:coding-agent:ordered-dry-run:0001",
            repo_dir=repo_dir,
            artifact_dir=artifact_dir,
            source_commit="0123456789abcdef0123456789abcdef01234567",
            verify_foundations=True,
        )

        assert result.state == "completed"
        assert result.resumed is False
        assert result.executed_stage_ids == ("propose", "lint", "verify", "publish")
        assert result.skipped_stage_ids == ()
        assert [(s.stage_index, s.stage_id, s.stage_kind, s.state, s.completion_count) for s in result.stages] == [
            (0, "propose", "propose_patch_or_triage", "completed", 1),
            (1, "lint", "deterministic_lint", "completed", 1),
            (2, "verify", "repo_verify", "completed", 1),
            (3, "publish", "publish_dry_run", "completed", 1),
        ]
        assert orch.table_counts() == {
            "orchestrator_runs": 1,
            "orchestrator_stages": 4,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 1,
        }

    # Execution order observed on disk matches declared YAML stage order.
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
        "propose",
        "lint",
        "verify",
    ]

    # Local patch artifact and validated oap/audit-record/v1 were written atomically.
    assert result.patch_artifact_path is not None and result.patch_artifact_path.is_file()
    assert result.audit_record_path is not None and result.audit_record_path.is_file()
    patch_bytes = result.patch_artifact_path.read_bytes()
    expected_sha = hashlib.sha256(patch_bytes).hexdigest()
    assert result.patch_sha256 == expected_sha

    audit_on_disk = json.loads(result.audit_record_path.read_text(encoding="utf-8"))
    validation = validate_contract("audit-record-v1", audit_on_disk)
    assert validation.valid, validation.issues
    assert audit_on_disk["runId"] == result.run_id
    assert audit_on_disk["outputDigest"] == expected_sha
    assert audit_on_disk["verifierPassed"] is True
    assert audit_on_disk["billedCostUsd"] == 0.0
    assert audit_on_disk["estimatedListUsd"] == 0.0
    assert audit_on_disk["modelSystem"] == "local_dry_run"


def test_crash_mid_stage_and_resume_idempotency(tmp_path: Path) -> None:
    repo_dir, side_effect_log = _create_temp_repo(tmp_path)
    workflow_yaml = _write_yaml_from_fixture(
        "valid/coding-agent-assist.json",
        tmp_path / "coding-agent.yaml",
    )
    db_path = tmp_path / "crash-resume.sqlite3"
    artifact_dir = tmp_path / "artifacts"
    idem_key = "idem:coding-agent:crash-resume:0001"

    propose_calls = 0

    def _counted_propose(ctx: StageExecutionContext) -> ProposedPatch:
        nonlocal propose_calls
        propose_calls += 1
        with side_effect_log.open("a", encoding="utf-8") as fh:
            fh.write("propose\n")
        return deterministic_propose_standin(ctx)

    def _crashing_verify_runner(
        command: Sequence[str],
        cwd: Path,
        timeout_seconds: int,
        env: Mapping[str, str],
    ) -> CommandResult:
        if any("verify" in part for part in command):
            raise SimulatedCrashError("simulated SIGKILL mid-stage during repo_verify")
        return default_command_runner(command, cwd, timeout_seconds, env)

    # Attempt 1: completes propose and lint, then crashes mid-stage inside verify.
    with LocalSQLiteOrchestrator(db_path) as orch1:
        runner1 = CodingAgentDryRunRunner(
            orch1,
            propose_handler=_counted_propose,
            command_runner=_crashing_verify_runner,
        )
        with pytest.raises(SimulatedCrashError):
            runner1.run(
                workflow_yaml,
                idempotency_key=idem_key,
                repo_dir=repo_dir,
                artifact_dir=artifact_dir,
            )

        mid_run = orch1.get_run_by_idempotency_key(idem_key)
        assert mid_run is not None
        assert mid_run.state == "running"
        mid_stages = orch1.list_stages(mid_run.run_id)
        assert [(s.stage_id, s.state, s.attempt_count, s.completion_count) for s in mid_stages] == [
            ("propose", "completed", 1, 1),
            ("lint", "completed", 1, 1),
            ("verify", "running", 1, 0),
        ]

    # Attempt 2: fresh orchestrator + runner on the same SQLite DB resumes without re-running completed stages.
    with LocalSQLiteOrchestrator(db_path) as orch2:
        runner2 = CodingAgentDryRunRunner(
            orch2,
            propose_handler=_counted_propose,
        )
        resumed = runner2.run(
            workflow_yaml,
            idempotency_key=idem_key,
            repo_dir=repo_dir,
            artifact_dir=artifact_dir,
        )

        assert resumed.state == "completed"
        assert resumed.resumed is True
        assert resumed.skipped_stage_ids == ("propose", "lint")
        assert resumed.executed_stage_ids == ("verify", "publish")
        assert [(s.stage_id, s.state, s.attempt_count, s.completion_count) for s in resumed.stages] == [
            ("propose", "completed", 1, 1),
            ("lint", "completed", 1, 1),
            ("verify", "completed", 2, 1),
            ("publish", "completed", 1, 1),
        ]
        # Proof (a): SQLite row counts match a clean run and do not grow on retry.
        assert orch2.table_counts() == {
            "orchestrator_runs": 1,
            "orchestrator_stages": 4,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 1,
        }
        # Proof (b): Observable side effects for completed stages occurred exactly once.
        assert propose_calls == 1
        assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
            "propose",
            "lint",
            "verify",
        ]

        # Attempt 3: second run on an already-finished key creates zero runs and zero side effects.
        replay = runner2.run(
            workflow_yaml,
            idempotency_key=idem_key,
            repo_dir=repo_dir,
            artifact_dir=artifact_dir,
        )
        assert replay.run_id == resumed.run_id
        assert replay.state == "completed"
        assert replay.resumed is True
        assert replay.executed_stage_ids == ()
        assert replay.skipped_stage_ids == ("propose", "lint", "verify", "publish")
        assert orch2.table_counts() == {
            "orchestrator_runs": 1,
            "orchestrator_stages": 4,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 1,
        }
        assert propose_calls == 1
        assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
            "propose",
            "lint",
            "verify",
        ]


@pytest.mark.parametrize(
    ("fixture_rel", "expected_exit", "expected_tokens"),
    [
        (
            "invalid/worker-holds-forge-credentials.json",
            1,
            ("publish.workerHoldsForgeCredentials", "const"),
        ),
        (
            "invalid/ci-rounds-exceeds-2.json",
            1,
            ("limits.maxCiRounds", "maximum"),
        ),
        (
            "semantic-invalid/duplicate-stage-id.json",
            1,
            ("unique_stage_ids",),
        ),
    ],
)
def test_invalid_workflow_rejected_by_oap_validate_before_any_stage(
    tmp_path: Path,
    fixture_rel: str,
    expected_exit: int,
    expected_tokens: tuple[str, ...],
) -> None:
    repo_dir, side_effect_log = _create_temp_repo(tmp_path)
    invalid_yaml = _write_yaml_from_fixture(fixture_rel, tmp_path / "invalid.yaml")
    db_path = tmp_path / "reject.sqlite3"

    with LocalSQLiteOrchestrator(db_path) as orch:
        runner = CodingAgentDryRunRunner(orch)
        with pytest.raises(WorkflowValidationError) as exc_info:
            runner.run(
                invalid_yaml,
                idempotency_key="idem:coding-agent:invalid-doc:0001",
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
            )

        err = exc_info.value
        assert err.exit_code == expected_exit
        assert "validate" in err.command and "coding-agent" in err.command
        for token in expected_tokens:
            assert token in err.stderr, f"Expected {token!r} in oap validate stderr: {err.stderr!r}"
        # Zero rows written to SQLite and zero stage scripts executed.
        assert orch.table_counts() == {
            "orchestrator_runs": 0,
            "orchestrator_stages": 0,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 0,
        }
        assert not side_effect_log.exists()


def test_ci_loop_respects_persisted_max_ci_rounds_across_redrives(
    tmp_path: Path,
) -> None:
    repo_dir, _ = _create_temp_repo(tmp_path)
    raw = json.loads(
        (CODING_AGENT_FIXTURES / "valid" / "coding-agent-assist.json").read_text(
            encoding="utf-8"
        )
    )
    raw["limits"]["maxCiRounds"] = 2
    raw["stages"].insert(
        3,
        {
            "id": "ci_repair",
            "kind": "ci_loop",
            "command": ["./scripts/ci-check"],
            "timeoutSeconds": 60,
        },
    )
    workflow_yaml = tmp_path / "coding-agent-ci.yaml"
    workflow_yaml.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    attempts_file = tmp_path / "ci-attempts.txt"
    _make_executable(
        repo_dir / "scripts" / "ci-check",
        f"""#!/usr/bin/env python3
from pathlib import Path
import sys

p = Path({str(attempts_file)!r})
count = int(p.read_text(encoding="utf-8")) if p.exists() else 0
count += 1
p.write_text(str(count), encoding="utf-8")
sys.stderr.write(f"ci-check failed on round {{count}}\\n")
sys.exit(1)
""",
    )

    db_path = tmp_path / "ci-rounds.sqlite3"
    idem_key = "idem:coding-agent:ci-loop-cap:0001"

    with LocalSQLiteOrchestrator(db_path) as orch:
        runner = CodingAgentDryRunRunner(orch)
        # Round 1 fails.
        with pytest.raises(StageExecutionError):
            runner.run(
                workflow_yaml,
                idempotency_key=idem_key,
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
            )
        # Round 2 fails.
        with pytest.raises(StageExecutionError):
            runner.run(
                workflow_yaml,
                idempotency_key=idem_key,
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
            )
        # Round 3 is blocked by the persisted maxCiRounds=2 cap before running the command.
        with pytest.raises(CiRoundLimitExceededError) as exc_info:
            runner.run(
                workflow_yaml,
                idempotency_key=idem_key,
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
            )
        assert exc_info.value.ci_rounds_used == 2
        assert exc_info.value.max_ci_rounds == 2
        assert attempts_file.read_text(encoding="utf-8") == "2"


def test_repo_foundations_check_and_publish_scan_guard(tmp_path: Path) -> None:
    repo_dir, _ = _create_temp_repo(tmp_path)
    workflow_yaml = _write_yaml_from_fixture(
        "valid/coding-agent-assist.json",
        tmp_path / "coding-agent.yaml",
    )

    # Inflate temp AGENTS.md beyond agentsMdMaxLines=80; verify zero SQLite writes.
    (repo_dir / "AGENTS.md").write_text("line\n" * 85, encoding="utf-8")
    with LocalSQLiteOrchestrator(":memory:") as orch:
        runner = CodingAgentDryRunRunner(orch)
        with pytest.raises(RepoFoundationsError, match="agentsMdMaxLines=80"):
            runner.run(
                workflow_yaml,
                idempotency_key="idem:coding-agent:foundations:0001",
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
                verify_foundations=True,
            )
        assert orch.table_counts()["orchestrator_runs"] == 0

    # Restore temp AGENTS.md and test dry-run publish scan rejects secret-like patch marker.
    (repo_dir / "AGENTS.md").write_text("# ok\n", encoding="utf-8")
    bad_patch = tmp_path / "bad.patch"
    bad_patch.write_text("+token = ghp_not_a_real_token_12345\n", encoding="utf-8")
    with LocalSQLiteOrchestrator(":memory:") as orch:
        runner = CodingAgentDryRunRunner(
            orch,
            propose_handler=file_patch_propose_standin(bad_patch),
        )
        with pytest.raises(StageExecutionError, match="dry-run scan"):
            runner.run(
                workflow_yaml,
                idempotency_key="idem:coding-agent:scan-fail:0001",
                repo_dir=repo_dir,
                artifact_dir=tmp_path / "artifacts",
            )


def test_cli_entrypoint_valid_resume_and_invalid_rejection(tmp_path: Path) -> None:
    repo_dir, side_effect_log = _create_temp_repo(tmp_path)
    valid_yaml = _write_yaml_from_fixture(
        "valid/coding-agent-assist.json",
        tmp_path / "coding-agent.yaml",
    )
    invalid_yaml = _write_yaml_from_fixture(
        "semantic-invalid/duplicate-stage-id.json",
        tmp_path / "invalid-coding-agent.yaml",
    )
    db_path = tmp_path / "cli.sqlite3"
    artifact_dir = tmp_path / "cli-artifacts"

    # Invalid YAML rejected via oap validate with exit 1 and zero SQLite rows.
    bad_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "oap_coding_agent",
            "run",
            str(invalid_yaml),
            "--idempotency-key",
            "idem:coding-agent:cli-invalid:0001",
            "--db",
            str(db_path),
            "--repo-dir",
            str(repo_dir),
            "--artifact-dir",
            str(artifact_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    assert "unique_stage_ids" in bad_proc.stderr
    con = sqlite3.connect(db_path)
    try:
        stage_count = con.execute("SELECT COUNT(*) FROM orchestrator_stages").fetchone()[0]
        run_count = con.execute("SELECT COUNT(*) FROM orchestrator_runs").fetchone()[0]
        assert run_count == 0
        assert stage_count == 0
    finally:
        con.close()

    # Valid YAML executes all stages and exits 0 with JSON summary.
    ok_cmd = [
        sys.executable,
        "-m",
        "oap_coding_agent",
        "run",
        str(valid_yaml),
        "--idempotency-key",
        "idem:coding-agent:cli-valid:0001",
        "--db",
        str(db_path),
        "--repo-dir",
        str(repo_dir),
        "--artifact-dir",
        str(artifact_dir),
        "--format",
        "json",
    ]
    proc1 = subprocess.run(ok_cmd, capture_output=True, text=True, check=False)
    assert proc1.returncode == 0, proc1.stderr
    summary1 = json.loads(proc1.stdout)
    assert summary1["state"] == "completed"
    assert summary1["resumed"] is False
    assert summary1["executedStageIds"] == ["propose", "lint", "verify", "publish"]
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == ["lint", "verify"]

    # Second CLI invocation with same idempotency key does not re-run stages or repeat side effects.
    proc2 = subprocess.run(ok_cmd, capture_output=True, text=True, check=False)
    assert proc2.returncode == 0, proc2.stderr
    summary2 = json.loads(proc2.stdout)
    assert summary2["runId"] == summary1["runId"]
    assert summary2["resumed"] is True
    assert summary2["executedStageIds"] == []
    assert summary2["skippedStageIds"] == ["propose", "lint", "verify", "publish"]
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == ["lint", "verify"]
    assert os.path.isfile(summary1["patchArtifactPath"])
    assert os.path.isfile(summary1["auditRecordPath"])


def test_crash_between_audit_write_and_publish_complete_reconciles_idempotently(
    tmp_path: Path,
) -> None:
    """Crashing after record_audit but before complete_stage converges cleanly on retry."""
    repo_dir, _ = _create_temp_repo(tmp_path)
    workflow_yaml = _write_yaml_from_fixture(
        "valid/coding-agent-assist.json",
        tmp_path / "coding-agent.yaml",
    )
    db_path = tmp_path / "publish-crash.sqlite3"
    artifact_dir = tmp_path / "artifacts"
    idem_key = "idem:coding-agent:publish-crash:0001"

    with LocalSQLiteOrchestrator(db_path) as orch1:
        original_complete = orch1.complete_stage

        def _crash_on_publish_complete(
            run_id: str,
            *,
            stage_id: str,
            output: Mapping[str, Any] | None = None,
        ) -> Any:
            if stage_id == "publish":
                raise SimulatedCrashError("crash right after record_audit")
            return original_complete(run_id, stage_id=stage_id, output=output)

        orch1.complete_stage = _crash_on_publish_complete  # type: ignore[method-assign]
        runner1 = CodingAgentDryRunRunner(orch1)
        with pytest.raises(SimulatedCrashError):
            runner1.run(
                workflow_yaml,
                idempotency_key=idem_key,
                repo_dir=repo_dir,
                artifact_dir=artifact_dir,
            )
        assert orch1.table_counts()["orchestrator_audit_records"] == 1

    with LocalSQLiteOrchestrator(db_path) as orch2:
        runner2 = CodingAgentDryRunRunner(orch2)
        resumed = runner2.run(
            workflow_yaml,
            idempotency_key=idem_key,
            repo_dir=repo_dir,
            artifact_dir=artifact_dir,
        )
        assert resumed.state == "completed"
        assert resumed.skipped_stage_ids == ("propose", "lint", "verify")
        assert resumed.executed_stage_ids == ("publish",)
        assert orch2.table_counts() == {
            "orchestrator_runs": 1,
            "orchestrator_stages": 4,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 1,
        }

