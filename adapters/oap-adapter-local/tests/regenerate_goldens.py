"""Explicit manual tool to regenerate translator golden snapshots.

Never invoked automatically during pytest or CI runs.
Usage:
    uv run --frozen --all-packages python adapters/oap-adapter-local/tests/regenerate_goldens.py
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from oap_cli.runtime_protocol import load_runtime_registry
from oap_core.config import MergedConfig, load_merged_config

TESTS_DIR = Path(__file__).resolve().parent
SIX_LAYER_FIXTURE_DIR = TESTS_DIR / "fixtures" / "six-layer"
GOLDENS_DIR = TESTS_DIR / "fixtures" / "goldens"


def load_fixture_merged_config(scratch_dir: Path | None = None) -> MergedConfig:
    """Copy six-layer YAML fixtures into an isolated workspace and run the real merger."""
    if scratch_dir is not None:
        return _merge_in_dir(scratch_dir)
    with tempfile.TemporaryDirectory(prefix="oap-golden-merge-") as tmp_str:
        return _merge_in_dir(Path(tmp_str))


def _merge_in_dir(base: Path) -> MergedConfig:
    workspace = base / "six-layer"
    shutil.copytree(SIX_LAYER_FIXTURE_DIR, workspace)
    repo_root = workspace / "repo"
    # Mark repo_root as a git root so repository vs working_dir layers are distinct.
    (repo_root / ".git").mkdir(exist_ok=True)
    subproject = repo_root / "services" / "api"
    home_dir = workspace / "home"
    return load_merged_config(
        cwd=subproject,
        home=home_dir,
        company_config=workspace / "company.yaml",
        group_config=workspace / "group.yaml",
        env={"HOME": str(home_dir)},
    )


def render_golden_json(runtime_id: str, merged: MergedConfig) -> str:
    """Render canonical golden snapshot JSON for one registered runtime."""
    registry = load_runtime_registry()
    adapter = registry.get(runtime_id)
    plan = adapter.translate(merged)
    return json.dumps(plan.to_snapshot_dict(), indent=2, ensure_ascii=True) + "\n"


def main() -> int:
    GOLDENS_DIR.mkdir(parents=True, exist_ok=True)
    merged = load_fixture_merged_config()
    registry = load_runtime_registry()
    for adapter in registry.all():
        target = GOLDENS_DIR / f"{adapter.runtime_id}.golden.json"
        rendered = render_golden_json(adapter.runtime_id, merged)
        target.write_text(rendered, encoding="utf-8")
        print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
