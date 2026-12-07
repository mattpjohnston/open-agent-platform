"""Cross-package conformance suite for OrchestratorAdapter and coding-agent dry runs."""

from __future__ import annotations

import ast
import json
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from oap_adapter_local.orchestrator import LocalSQLiteOrchestrator
from oap_coding_agent import (
    CodingAgentDryRunRunner,
    HumanDecision,
    HumanDecisionNotFoundError,
    OrchestratorAdapter,
    WorkflowValidationError,
    load_orchestrator,
)
from oap_contracts.validators import validate_contract

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_ROOT = REPO_ROOT / "packages" / "oap-contracts" / "tests" / "fixtures"
CODING_AGENT_FIXTURES = FIXTURES_ROOT / "coding-agent-v1"
ORCHESTRATOR_FIXTURES = FIXTURES_ROOT / "orchestrator-start-v1" / "valid"

FORBIDDEN_CODING_AGENT_IMPORTS = frozenset(
    {
        "sqlite3",
        "oap_adapter_local",
        "temporalio",
        "duckdb",
        "pyarrow",
        "harbor",
        "inspect_ai",
    }
)
FORBIDDEN_CODING_AGENT_DEPS = frozenset(
    {
        "oap-adapter-local",
        "temporalio",
        "duckdb",
        "pyarrow",
        "harbor",
        "inspect-ai",
    }
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any conformance test attempts network socket access."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError(
            "Network access is disabled in Phase 1 orchestrator conformance tests"
        )

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _make_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _create_conformance_repo(
    tmp_path: Path,
    *,
    crash_flag: Path | None = None,
) -> tuple[Path, Path]:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    side_effect_log = tmp_path / "conformance-side-effects.log"

    _make_executable(
        repo_dir / "scripts" / "lint",
        f"""#!/usr/bin/env python3
from pathlib import Path
with Path({str(side_effect_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write("lint\\n")
print("lint-ok")
""",
    )
    verify_crash_snippet = ""
    if crash_flag is not None:
        verify_crash_snippet = f"""
flag = Path({str(crash_flag)!r})
if flag.exists():
    flag.unlink()
    os.kill(os.getppid(), signal.SIGKILL)
    raise SystemExit(137)
"""
    _make_executable(
        repo_dir / "scripts" / "verify",
        f"""#!/usr/bin/env python3
import os
import signal
from pathlib import Path
{verify_crash_snippet}
with Path({str(side_effect_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write("verify\\n")
print("verify-ok")
""",
    )
    return repo_dir, side_effect_log


@pytest.fixture(params=["sqlite-memory", "sqlite-file"])
def orchestrator_factory(
    request: pytest.FixtureRequest,
    tmp_path: Path,
) -> Callable[[str], OrchestratorAdapter]:
    mode = str(request.param)

    def _factory(name: str = "primary") -> OrchestratorAdapter:
        if mode == "sqlite-memory":
            return load_orchestrator("sqlite", database_path=":memory:")
        return load_orchestrator("sqlite", database_path=tmp_path / f"{name}.sqlite3")

    return _factory


def test_orchestrator_conformance_accepts_contract_fixtures(
    orchestrator_factory: Callable[[str], OrchestratorAdapter],
) -> None:
    coding_agent_req = json.loads(
        (ORCHESTRATOR_FIXTURES / "coding-agent-local-sqlite.json").read_text(
            encoding="utf-8"
        )
    )
    workflow_req = json.loads(
        (ORCHESTRATOR_FIXTURES / "workflow-mock-saga.json").read_text(encoding="utf-8")
    )

    with orchestrator_factory("fixtures") as orch:
        assert isinstance(orch, OrchestratorAdapter)

        h1 = orch.start_or_resume(coding_agent_req)
        assert h1.plane == "coding_agent"
        assert h1.created is True
        assert h1.max_ci_rounds == 2

        h1_again = orch.start_or_resume(coding_agent_req)
        assert h1_again.run_id == h1.run_id
        assert h1_again.created is False

        h2 = orch.start_or_resume(workflow_req)
        assert h2.plane == "workflow"
        assert h2.created is True
        assert h2.max_ci_rounds == 0

        with pytest.raises(HumanDecisionNotFoundError):
            orch.signal_human_decision(
                "tok-nonexistent",
                HumanDecision(approved=True, approver_id="reviewer", rule_id="r1"),
            )

        orch.pause_for_human_decision(h2.run_id, "tok-workflow-1")
        decision_rec = orch.signal_human_decision(
            "tok-workflow-1",
            HumanDecision(approved=True, approver_id="reviewer", rule_id="r1"),
        )
        assert decision_rec.approved is True
        resumed = orch.get_run(h2.run_id)
        assert resumed is not None and resumed.state == "running"


def test_ordered_dry_run_conformance(
    orchestrator_factory: Callable[[str], OrchestratorAdapter],
    tmp_path: Path,
) -> None:
    repo_dir, side_effect_log = _create_conformance_repo(tmp_path)
    raw = json.loads(
        (CODING_AGENT_FIXTURES / "valid" / "coding-agent-assist.json").read_text(
            encoding="utf-8"
        )
    )
    raw["stages"].insert(
        3,
        {
            "id": "calibrated",
            "kind": "calibrated_check",
            "timeoutSeconds": 60,
        },
    )
    workflow_yaml = tmp_path / "coding-agent.yaml"
    workflow_yaml.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    with orchestrator_factory("ordered") as orch:
        runner = CodingAgentDryRunRunner(orch)
        result = runner.run(
            workflow_yaml,
            idempotency_key="idem:coding-agent:conformance-ordered:0001",
            repo_dir=repo_dir,
            artifact_dir=tmp_path / "artifacts",
        )
        assert result.state == "completed"
        assert result.executed_stage_ids == (
            "propose",
            "lint",
            "verify",
            "calibrated",
            "publish",
        )
        assert [s.stage_id for s in orch.list_stages(result.run_id)] == [
            "propose",
            "lint",
            "verify",
            "calibrated",
            "publish",
        ]
        assert all(
            s.state == "completed" and s.completion_count == 1
            for s in orch.list_stages(result.run_id)
        )
        assert result.patch_artifact_path is not None and result.patch_artifact_path.is_file()
        assert result.audit_record is not None
        assert validate_contract("audit-record-v1", result.audit_record).valid
        assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
            "lint",
            "verify",
        ]


def test_subprocess_sigkill_mid_stage_crash_and_resume_idempotency(
    tmp_path: Path,
) -> None:
    """Kill the runner process with SIGKILL mid-stage, then resume on disk SQLite."""
    crash_flag = tmp_path / "crash-once.flag"
    crash_flag.write_text("armed\n", encoding="utf-8")

    repo_dir, side_effect_log = _create_conformance_repo(
        tmp_path,
        crash_flag=crash_flag,
    )
    raw = json.loads(
        (CODING_AGENT_FIXTURES / "valid" / "coding-agent-assist.json").read_text(
            encoding="utf-8"
        )
    )
    workflow_yaml = tmp_path / "coding-agent.yaml"
    workflow_yaml.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    db_path = tmp_path / "sigkill-ledger.sqlite3"
    artifact_dir = tmp_path / "artifacts"
    idem_key = "idem:coding-agent:sigkill-resume:0001"
    cmd = [
        sys.executable,
        "-m",
        "oap_coding_agent",
        "run",
        str(workflow_yaml),
        "--idempotency-key",
        idem_key,
        "--db",
        str(db_path),
        "--repo-dir",
        str(repo_dir),
        "--artifact-dir",
        str(artifact_dir),
        "--format",
        "json",
    ]

    # Run 1: killed mid-stage inside verify by SIGKILL.
    crashed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert crashed.returncode == -signal.SIGKILL
    assert not crash_flag.exists()

    # Inspect raw SQLite on disk right after hard process death.
    con = sqlite3.connect(db_path)
    try:
        run_rows = con.execute(
            "SELECT state, resume_count FROM orchestrator_runs"
        ).fetchall()
        assert run_rows == [("running", 0)]
        stage_rows = con.execute(
            """
            SELECT stage_index, stage_id, state, attempt_count, completion_count
            FROM orchestrator_stages
            ORDER BY stage_index ASC
            """
        ).fetchall()
        assert stage_rows == [
            (0, "propose", "completed", 1, 1),
            (1, "lint", "completed", 1, 1),
            (2, "verify", "running", 1, 0),
        ]
    finally:
        con.close()
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == ["lint"]

    # Run 2: resume from SQLite; completed stages (propose, lint) are not re-executed.
    resumed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert resumed.returncode == 0, resumed.stderr
    summary2 = json.loads(resumed.stdout)
    assert summary2["state"] == "completed"
    assert summary2["resumed"] is True
    assert summary2["skippedStageIds"] == ["propose", "lint"]
    assert summary2["executedStageIds"] == ["verify", "publish"]

    con = sqlite3.connect(db_path)
    try:
        assert con.execute("SELECT COUNT(*) FROM orchestrator_runs").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM orchestrator_stages").fetchone()[0] == 4
        assert con.execute("SELECT COUNT(*) FROM orchestrator_audit_records").fetchone()[0] == 1
        final_stages = con.execute(
            """
            SELECT stage_index, stage_id, state, attempt_count, completion_count
            FROM orchestrator_stages
            ORDER BY stage_index ASC
            """
        ).fetchall()
        assert final_stages == [
            (0, "propose", "completed", 1, 1),
            (1, "lint", "completed", 1, 1),
            (2, "verify", "completed", 2, 1),
            (3, "publish", "completed", 1, 1),
        ]
    finally:
        con.close()

    # Completed stage side effect ("lint") happened once, never twice.
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
        "lint",
        "verify",
    ]

    # Run 3: redrive on already-completed key is a strict no-op.
    redrive = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert redrive.returncode == 0, redrive.stderr
    summary3 = json.loads(redrive.stdout)
    assert summary3["runId"] == summary2["runId"]
    assert summary3["executedStageIds"] == []
    assert summary3["skippedStageIds"] == ["propose", "lint", "verify", "publish"]
    assert side_effect_log.read_text(encoding="utf-8").splitlines() == [
        "lint",
        "verify",
    ]


def test_all_pr4_invalid_and_semantic_invalid_fixtures_rejected_via_oap_validate(
    tmp_path: Path,
) -> None:
    repo_dir, side_effect_log = _create_conformance_repo(tmp_path)
    invalid_files = sorted(
        [
            *(CODING_AGENT_FIXTURES / "invalid").glob("*.json"),
            *(CODING_AGENT_FIXTURES / "semantic-invalid").glob("*.json"),
        ]
    )
    assert len(invalid_files) == 9

    with LocalSQLiteOrchestrator(tmp_path / "invalid-check.sqlite3") as orch:
        runner = CodingAgentDryRunRunner(orch)
        for index, fixture in enumerate(invalid_files):
            raw = json.loads(fixture.read_text(encoding="utf-8"))
            yaml_path = tmp_path / f"bad-{index}-{fixture.stem}.yaml"
            yaml_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

            with pytest.raises(WorkflowValidationError) as exc_info:
                runner.run(
                    yaml_path,
                    idempotency_key=f"idem:coding-agent:invalid-{index:02d}:0001",
                    repo_dir=repo_dir,
                    artifact_dir=tmp_path / "artifacts",
                )
            assert exc_info.value.exit_code == 1
            assert "validate" in exc_info.value.command
            assert exc_info.value.stderr.strip() != ""

        assert orch.table_counts() == {
            "orchestrator_runs": 0,
            "orchestrator_stages": 0,
            "orchestrator_human_decisions": 0,
            "orchestrator_audit_records": 0,
        }
    assert not side_effect_log.exists()


def _scan_forbidden_imports(root: Path, forbidden: frozenset[str]) -> list[str]:
    violations: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_level = alias.name.split(".", 1)[0]
                    if top_level in forbidden:
                        rel = py_file.relative_to(REPO_ROOT).as_posix()
                        violations.append(f"{rel}:{node.lineno} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level = node.module.split(".", 1)[0]
                if top_level in forbidden:
                    rel = py_file.relative_to(REPO_ROOT).as_posix()
                    violations.append(f"{rel}:{node.lineno} imports {node.module}")
    return violations


def test_layering_forbids_storage_and_vendor_imports_in_oap_coding_agent() -> None:
    coding_agent_src = REPO_ROOT / "packages" / "oap-coding-agent" / "src"
    violations = _scan_forbidden_imports(coding_agent_src, FORBIDDEN_CODING_AGENT_IMPORTS)
    assert not violations, f"Forbidden imports in oap-coding-agent: {violations}"

    pyproject = REPO_ROOT / "packages" / "oap-coding-agent" / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = [
        dep.split(">=", 1)[0].split("==", 1)[0].split("<", 1)[0].strip().lower()
        for dep in data.get("project", {}).get("dependencies", [])
    ]
    bad_deps = sorted(FORBIDDEN_CODING_AGENT_DEPS.intersection(deps))
    assert not bad_deps, f"oap-coding-agent declares forbidden dependencies: {bad_deps}"

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, oap_coding_agent; "
                "assert 'sqlite3' not in sys.modules; "
                "assert 'oap_adapter_local' not in sys.modules; "
                "assert 'temporalio' not in sys.modules"
            ),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
