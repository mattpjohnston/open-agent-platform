"""Behavioral tests for repo invariants: .mcp.json ban, zero cloud/SSH/PII imports, zero secrets."""

from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path

from oap.evidence import SecretRedactor, contains_unredacted_secret
from oap.evidence.redaction import DEFAULT_SECRET_RULES

REPO_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "boto3",
        "botocore",
        "google",
        "azure",
        "databricks",
        "paramiko",
        "fabric",
        "asyncssh",
        "presidio_analyzer",
        "presidio_anonymizer",
        "spacy",
        "urllib",
        "urllib3",
        "http",
        "httpx",
        "requests",
        "aiohttp",
        "socket",
    }
)


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)


def test_scripts_test_rejects_committed_root_and_nested_mcp_json(tmp_path: Path) -> None:
    for rel in (Path(".mcp.json"), Path("nested/sub/.mcp.json")):
        repo = tmp_path / rel.as_posix().replace("/", "_")
        repo.mkdir(parents=True)
        _init_git_repo(repo)
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        subprocess.run(["git", "add", rel.as_posix()], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add mcp"], cwd=repo, check=True)

        env = {**os.environ, "OAP_REPO_ROOT": str(repo)}
        proc = subprocess.run(
            [str(REPO_ROOT / "scripts" / "test")],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert ".mcp.json" in proc.stderr


def test_repo_has_no_committed_mcp_json_files() -> None:
    result = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = result.stdout.splitlines()
    offending = [p for p in tracked if p == ".mcp.json" or p.endswith("/.mcp.json")]
    assert offending == []


def test_src_oap_imports_zero_cloud_ssh_network_or_presidio_packages() -> None:
    violations: list[str] = []
    for py_file in sorted((REPO_ROOT / "src" / "oap").rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top in FORBIDDEN_IMPORTS:
                        violations.append(f"{py_file}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                if top in FORBIDDEN_IMPORTS:
                    violations.append(f"{py_file}: from {node.module}")
    assert violations == []


def test_fixtures_and_code_contain_no_secret_shaped_literals() -> None:
    for path in sorted((REPO_ROOT / "tests" / "fixtures").rglob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not contains_unredacted_secret(text), f"Secret-shaped literal found in {path}"

    token_only_redactor = SecretRedactor(
        rules=(*DEFAULT_SECRET_RULES[:2], *DEFAULT_SECRET_RULES[5:12])
    )
    for root in (REPO_ROOT / "src", REPO_ROOT / "tests"):
        for path in sorted(root.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            assert not contains_unredacted_secret(text, token_only_redactor), (
                f"Token-shaped literal found in {path}"
            )
