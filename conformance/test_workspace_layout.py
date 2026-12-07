"""Workspace layout conformance checks for Open Agent Platform."""

from __future__ import annotations

import importlib
import os
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TOP_LEVEL_DIRS = ("packages", "adapters", "conformance", "docs")
PHASE1_MODULES = (
    "oap_contracts",
    "oap_core",
    "oap_cli",
    "oap_eval",
    "oap_coding_agent",
    "oap_workflow",
    "oap_adapter_local",
)
AGENTS_MAX_LINES = 100
SKIPPED_WALK_DIRS = frozenset({".git", ".venv"})


def _workspace_member_pyprojects() -> list[Path]:
    root_pyproject = tomllib.loads(
        (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    member_globs: list[str] = root_pyproject["tool"]["uv"]["workspace"]["members"]
    member_paths: set[Path] = set()
    for pattern in member_globs:
        for candidate in REPO_ROOT.glob(pattern):
            pyproject = candidate / "pyproject.toml"
            if candidate.is_dir() and pyproject.is_file():
                member_paths.add(pyproject)
    return sorted(member_paths)


def test_top_level_directories_exist() -> None:
    missing = [name for name in TOP_LEVEL_DIRS if not (REPO_ROOT / name).is_dir()]
    assert not missing, f"Missing required top-level directories: {missing}"


@pytest.mark.parametrize("module_name", PHASE1_MODULES)
def test_phase1_workspace_package_imports(module_name: str) -> None:
    module = importlib.import_module(module_name)
    assert module.__file__ is not None, f"{module_name} has no __file__ attribute"
    module_path = Path(module.__file__).resolve()
    assert module_path.is_relative_to(REPO_ROOT), (
        f"{module_name} imported from outside workspace: {module_path}"
    )


def test_workspace_members_declare_apache_2_0_licence() -> None:
    members = _workspace_member_pyprojects()
    assert len(members) >= len(PHASE1_MODULES), (
        f"Expected at least {len(PHASE1_MODULES)} workspace members, found {len(members)}"
    )
    bad_licences: dict[str, object] = {}
    for pyproject_path in members:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        licence = data.get("project", {}).get("license")
        if licence != "Apache-2.0":
            rel_path = pyproject_path.relative_to(REPO_ROOT).as_posix()
            bad_licences[rel_path] = licence
    assert not bad_licences, (
        f"Workspace members must declare license = 'Apache-2.0': {bad_licences}"
    )


def test_agents_md_exists_and_under_100_lines() -> None:
    agents_md = REPO_ROOT / "AGENTS.md"
    assert agents_md.is_file(), "AGENTS.md is missing from repository root"
    line_count = len(agents_md.read_text(encoding="utf-8").splitlines())
    assert line_count < AGENTS_MAX_LINES, (
        f"AGENTS.md has {line_count} lines; must be strictly fewer than {AGENTS_MAX_LINES}"
    )


def test_no_mcp_json_files_in_repository() -> None:
    found: list[str] = []
    for root, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIPPED_WALK_DIRS)
        if ".mcp.json" in filenames:
            rel_path = (Path(root) / ".mcp.json").relative_to(REPO_ROOT).as_posix()
            found.append(rel_path)
    assert not found, f"Disallowed .mcp.json files found in repository: {found}"
