"""Subprocess CLI tests for oap skill-lint."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_ROOT = (
    REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "skill-lint"
)
PASSING_DIR = FIXTURES_ROOT / "passing"
VIOLATING_DIR = FIXTURES_ROOT / "violating"
OAP_BIN = Path(sys.executable).parent / "oap"


def _run_oap(
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    assert OAP_BIN.is_file(), f"oap console script not installed at {OAP_BIN}"
    return subprocess.run(
        [str(OAP_BIN), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _materialize_fixture(fixture_dir: Path, tmp_path: Path) -> Path:
    meta_file = fixture_dir / "fixture.json"
    if not meta_file.is_file():
        return fixture_dir
    dest = tmp_path / fixture_dir.name
    shutil.copytree(fixture_dir, dest)
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    for src_rel, dst_rel in meta.get("materializeRenames", {}).items():
        (dest / src_rel).rename(dest / dst_rel)
    (dest / "fixture.json").unlink()
    return dest


def _rule_id_from_dir(fixture_dir: Path) -> str:
    parts = fixture_dir.name.split("-")
    return f"{parts[0]}-{parts[1]}"


@pytest.mark.parametrize(
    "fixture_name",
    [
        "SL-001-trigger-phrase",
        "SL-009-clean-code-comments",
        "SL-011-script-with-tests",
        "SL-G01-valid-manifest-pin",
        "SL-G03-skill-499-lines",
        "SL-G04-always-on-under-ceiling",
    ],
)
def test_skill_lint_clean_fixtures_exit_zero(fixture_name: str) -> None:
    fixture = PASSING_DIR / fixture_name
    proc = _run_oap("skill-lint", str(fixture))
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    assert "ok: skill-lint" in proc.stdout


@pytest.mark.parametrize(
    "fixture_dir",
    sorted(p for p in VIOLATING_DIR.iterdir() if p.is_dir()),
    ids=lambda path: path.name,
)
def test_skill_lint_violating_fixtures_exit_one_and_name_rule_id_on_stderr(
    fixture_dir: Path,
    tmp_path: Path,
) -> None:
    expected_rule = _rule_id_from_dir(fixture_dir)
    target = _materialize_fixture(fixture_dir, tmp_path)
    proc = _run_oap("skill-lint", str(target))
    assert proc.returncode == 1, f"Expected exit 1, got {proc.returncode}: {proc.stdout}"
    assert f"rule={expected_rule}" in proc.stderr, (
        f"Expected rule={expected_rule} in stderr, got: {proc.stderr!r}"
    )


def test_skill_lint_json_output_format() -> None:
    clean_proc = _run_oap(
        "skill-lint",
        str(PASSING_DIR / "SL-G04-always-on-under-ceiling"),
        "--format",
        "json",
    )
    assert clean_proc.returncode == 0, clean_proc.stderr
    clean_data = json.loads(clean_proc.stdout)
    assert clean_data["ok"] is True
    assert clean_data["findings"] == []
    assert clean_data["alwaysOnTokens"] > 0

    bad_proc = _run_oap(
        "skill-lint",
        str(VIOLATING_DIR / "SL-009-stale-workaround-comment"),
        "--format",
        "json",
    )
    assert bad_proc.returncode == 1
    bad_data = json.loads(bad_proc.stdout)
    assert bad_data["ok"] is False
    assert {item["ruleId"] for item in bad_data["findings"]} == {"SL-009"}


def test_skill_lint_list_rules_outputs_all_rules() -> None:
    proc = _run_oap("skill-lint", "--list-rules", "--format", "json")
    assert proc.returncode == 0, proc.stderr
    rules = json.loads(proc.stdout)
    rule_ids = {item["ruleId"] for item in rules}
    assert len(rules) == 20
    assert "SL-001" in rule_ids
    assert "SL-015" in rule_ids
    assert {"SL-G01", "SL-G02", "SL-G03", "SL-G04", "SL-REF"}.issubset(rule_ids)


def test_skill_lint_with_snyk_scan_reports_skipped_without_token() -> None:
    env = {k: v for k, v in os.environ.items() if k != "SNYK_TOKEN"}
    proc = _run_oap(
        "skill-lint",
        str(PASSING_DIR / "SL-001-trigger-phrase"),
        "--with-snyk-scan",
        env=env,
    )
    assert proc.returncode == 0
    assert "snyk-agent-scan: skipped" in proc.stderr
    assert "PASS" not in proc.stderr


def test_skill_lint_standalone_single_skill_with_skip_manifest() -> None:
    single_skill = (
        PASSING_DIR
        / "SL-001-trigger-phrase"
        / "plugins"
        / "core"
        / "release-check"
    )
    proc = _run_oap("skill-lint", str(single_skill), "--skip-manifest")
    assert proc.returncode == 0, proc.stderr
    assert "ok: skill-lint" in proc.stdout


def test_skill_lint_input_and_usage_errors_exit_two(tmp_path: Path) -> None:
    missing_proc = _run_oap("skill-lint", str(tmp_path / "does-not-exist"))
    assert missing_proc.returncode == 2
    assert missing_proc.stderr.strip() != ""

    file_target = tmp_path / "not-a-dir.txt"
    file_target.write_text("hello", encoding="utf-8")
    file_proc = _run_oap("skill-lint", str(file_target))
    assert file_proc.returncode == 2

    empty_dir = tmp_path / "empty-dir"
    empty_dir.mkdir()
    empty_proc = _run_oap("skill-lint", str(empty_dir))
    assert empty_proc.returncode == 2

    missing_manifest_proc = _run_oap(
        "skill-lint",
        str(PASSING_DIR / "SL-001-trigger-phrase"),
        "--manifest",
        str(tmp_path / "no-such-manifest.json"),
    )
    assert missing_manifest_proc.returncode == 2

    missing_arg_proc = _run_oap("skill-lint")
    assert missing_arg_proc.returncode == 2
