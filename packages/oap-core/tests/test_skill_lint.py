"""Unit tests, boundary checks, and fixture meta-tests for oap_core.skill_lint."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from oap_core.skill_lint import (
    ALL_RULES,
    GUARD_RULES,
    MANIFEST_FILENAME,
    STRUCTURAL_RULES,
    UPSTREAM_SPEC_RULE,
    SkillTier,
    build_manifest,
    estimate_tokens,
    lint_path,
    run_optional_snyk_scan,
)

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures" / "skill-lint"
PASSING_DIR = FIXTURES_ROOT / "passing"
VIOLATING_DIR = FIXTURES_ROOT / "violating"


def _rule_id_from_fixture_dir(fixture_dir: Path) -> str:
    parts = fixture_dir.name.split("-")
    assert len(parts) >= 2, f"Unexpected fixture directory name: {fixture_dir.name}"
    return f"{parts[0]}-{parts[1]}"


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


def _passing_fixture_dirs() -> list[Path]:
    return sorted(p for p in PASSING_DIR.iterdir() if p.is_dir())


def _violating_fixture_dirs() -> list[Path]:
    return sorted(p for p in VIOLATING_DIR.iterdir() if p.is_dir())


def test_rule_catalog_counts_match_phase1_scope() -> None:
    assert len(STRUCTURAL_RULES) == 15
    assert len(GUARD_RULES) == 4
    assert len(ALL_RULES) == 19
    rule_ids = [rule.rule_id for rule in ALL_RULES]
    assert len(set(rule_ids)) == 19


def test_every_rule_and_guard_has_passing_and_violating_fixtures() -> None:
    expected_ids = {rule.rule_id for rule in ALL_RULES}
    allowed_violating_ids = expected_ids | {UPSTREAM_SPEC_RULE.rule_id}

    passing_by_rule: dict[str, list[Path]] = {}
    for fixture_dir in _passing_fixture_dirs():
        rule_id = _rule_id_from_fixture_dir(fixture_dir)
        assert rule_id in expected_ids, f"Unknown passing fixture rule: {fixture_dir.name}"
        passing_by_rule.setdefault(rule_id, []).append(fixture_dir)

    violating_by_rule: dict[str, list[Path]] = {}
    for fixture_dir in _violating_fixture_dirs():
        rule_id = _rule_id_from_fixture_dir(fixture_dir)
        assert rule_id in allowed_violating_ids, (
            f"Unknown violating fixture rule: {fixture_dir.name}"
        )
        violating_by_rule.setdefault(rule_id, []).append(fixture_dir)

    missing_passing = sorted(expected_ids - set(passing_by_rule))
    missing_violating = sorted(expected_ids - set(violating_by_rule))
    assert not missing_passing, f"Rules missing passing fixtures: {missing_passing}"
    assert not missing_violating, f"Rules missing violating fixtures: {missing_violating}"
    assert UPSTREAM_SPEC_RULE.rule_id in violating_by_rule, (
        "Missing SL-REF violating fixture proving skills-ref validate reuse"
    )


@pytest.mark.parametrize(
    "fixture_dir",
    _passing_fixture_dirs(),
    ids=lambda path: path.name,
)
def test_passing_fixture_produces_zero_findings(fixture_dir: Path) -> None:
    report = lint_path(fixture_dir)
    assert report.ok, f"Unexpected findings for {fixture_dir.name}: {report.findings}"
    assert report.findings == ()
    assert len(report.skills) >= 1


@pytest.mark.parametrize(
    "fixture_dir",
    _violating_fixture_dirs(),
    ids=lambda path: path.name,
)
def test_violating_fixture_triggers_exact_expected_rule_id(
    fixture_dir: Path,
    tmp_path: Path,
) -> None:
    expected_rule_id = _rule_id_from_fixture_dir(fixture_dir)
    target = _materialize_fixture(fixture_dir, tmp_path)
    report = lint_path(target)
    assert not report.ok, f"Expected violation {expected_rule_id} for {fixture_dir.name}"
    observed_ids = {finding.rule_id for finding in report.findings}
    assert observed_ids == {expected_rule_id}, (
        f"{fixture_dir.name}: expected only {{{expected_rule_id}}}, "
        f"got {observed_ids} ({report.findings})"
    )


def _copy_clean_fixture(tmp_path: Path) -> Path:
    dest = tmp_path / "clean-copy"
    shutil.copytree(PASSING_DIR / "SL-001-trigger-phrase", dest)
    return dest


def _rewrite_manifest(root: Path) -> None:
    manifest = build_manifest(root)
    (root / MANIFEST_FILENAME).write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )


def test_sl_002_rejects_traversal_absolute_and_missing_references(tmp_path: Path) -> None:
    root = _copy_clean_fixture(tmp_path)
    skill_md = root / "plugins" / "core" / "release-check" / "SKILL.md"
    text = skill_md.read_text(encoding="utf-8").replace(
        "references/checklist.md",
        "../outside.md",
    )
    text += "\nSee [missing](references/does-not-exist.md) and [abs](/etc/hosts).\n"
    skill_md.write_text(text, encoding="utf-8")
    _rewrite_manifest(root)

    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-002"}
    assert len(report.findings) == 3


def test_sl_003_rejects_single_core_skill_over_5000_tokens(tmp_path: Path) -> None:
    root = _copy_clean_fixture(tmp_path)
    skill_md = root / "plugins" / "core" / "release-check" / "SKILL.md"
    dense_line = " ".join(f"tokenword{i:03d}" for i in range(60))
    extra = "\n## Dense reference\n\n" + "\n".join(
        f"- {dense_line}" for _ in range(35)
    )
    updated = skill_md.read_text(encoding="utf-8") + extra + "\n"
    assert len(updated.splitlines()) < 500
    assert estimate_tokens(updated) > 5000
    skill_md.write_text(updated, encoding="utf-8")
    _rewrite_manifest(root)

    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-003"}


def test_sl_006_rejects_missing_recovery_table(tmp_path: Path) -> None:
    root = _copy_clean_fixture(tmp_path)
    skill_md = root / "plugins" / "core" / "release-check" / "SKILL.md"
    lines = skill_md.read_text(encoding="utf-8").splitlines()
    kept = [line for line in lines if not line.startswith("|") and line != "## Error recovery"]
    skill_md.write_text("\n".join(kept) + "\n", encoding="utf-8")
    _rewrite_manifest(root)

    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-006"}


def test_sl_009_suppressions_and_string_literals(tmp_path: Path) -> None:
    root = tmp_path / "sl009"
    shutil.copytree(PASSING_DIR / "SL-009-clean-code-comments", root)
    script = root / "plugins" / "core" / "release-check" / "scripts" / "check_release.py"

    safe_addition = (
        '\nLABEL = "HACK literal inside string"\n'
        "VALUE = 1  # noqa: E501 OAP-123\n"
    )
    script.write_text(script.read_text(encoding="utf-8") + safe_addition, encoding="utf-8")
    _rewrite_manifest(root)
    assert lint_path(root).ok

    script.write_text(
        script.read_text(encoding="utf-8") + "OTHER = 2  # type: ignore\n",
        encoding="utf-8",
    )
    _rewrite_manifest(root)
    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-009"}


def test_sl_012_shell_script_strict_mode_and_python_bare_except(tmp_path: Path) -> None:
    root = tmp_path / "sl012-shell"
    shutil.copytree(PASSING_DIR / "SL-009-clean-code-comments", root)
    skill_dir = root / "plugins" / "core" / "release-check"

    good_sh = skill_dir / "scripts" / "good.sh"
    good_sh.write_text(
        '#!/usr/bin/env bash\nset -euo pipefail\nif [[ "${1:-}" == "--help" ]]; then echo "usage"; exit 0; fi\necho ok\n',
        encoding="utf-8",
    )
    _rewrite_manifest(root)
    assert lint_path(root).ok

    bad_sh = skill_dir / "scripts" / "bad.sh"
    bad_sh.write_text("#!/usr/bin/env bash\necho missing strict mode and help\n", encoding="utf-8")
    _rewrite_manifest(root)
    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-012"}

    bad_sh.unlink()
    bad_py = skill_dir / "scripts" / "bare_except.py"
    bad_py.write_text(
        "import argparse\ndef run() -> None:\n    try:\n        int('1')\n    except:\n        raise\n",
        encoding="utf-8",
    )
    _rewrite_manifest(root)
    py_report = lint_path(root)
    assert {f.rule_id for f in py_report.findings} == {"SL-012"}


@pytest.mark.parametrize(
    "synthetic_secret",
    [
        "AKIA" + "0" * 16,
        "ghp_" + "a" * 36,
        "sk-" + "b" * 32,
        "-----BEGIN " + "PRIVATE KEY-----",
    ],
)
def test_sl_013_detects_provider_token_formats(
    tmp_path: Path,
    synthetic_secret: str,
) -> None:
    root = _copy_clean_fixture(tmp_path)
    note = root / "plugins" / "core" / "release-check" / "references" / "checklist.md"
    note.write_text(f"# Checklist\n\nLeak: {synthetic_secret}\n", encoding="utf-8")
    _rewrite_manifest(root)

    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-013"}


def test_sl_014_detects_hidden_unicode_controls(tmp_path: Path) -> None:
    root = _copy_clean_fixture(tmp_path)
    note = root / "plugins" / "core" / "release-check" / "references" / "checklist.md"
    note.write_text("# Checklist\n\nHidden\u202eoverride.\n", encoding="utf-8")
    _rewrite_manifest(root)

    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-014"}


def test_sl_015_allows_loopback_and_rejects_unallowlisted_shell_curl(tmp_path: Path) -> None:
    root = tmp_path / "sl015"
    shutil.copytree(PASSING_DIR / "SL-009-clean-code-comments", root)
    skill_dir = root / "plugins" / "core" / "release-check"

    loopback_sh = skill_dir / "scripts" / "ping_local.sh"
    loopback_sh.write_text(
        '#!/usr/bin/env bash\nset -euo pipefail\nif [[ "${1:-}" == "--help" ]]; then exit 0; fi\ncurl -fsS http://127.0.0.1:8080/health\n',
        encoding="utf-8",
    )
    _rewrite_manifest(root)
    assert lint_path(root).ok

    remote_sh = skill_dir / "scripts" / "fetch_remote.sh"
    remote_sh.write_text(
        '#!/usr/bin/env bash\nset -euo pipefail\nif [[ "${1:-}" == "--help" ]]; then exit 0; fi\ncurl -fsS https://blocked.example.invalid/feed\n',
        encoding="utf-8",
    )
    _rewrite_manifest(root)
    report = lint_path(root)
    assert {f.rule_id for f in report.findings} == {"SL-015"}


def test_sl_g01_manifest_missing_file_extra_file_and_missing_manifest(tmp_path: Path) -> None:
    root = _copy_clean_fixture(tmp_path)
    (root / MANIFEST_FILENAME).unlink()
    missing_manifest_report = lint_path(root)
    assert {f.rule_id for f in missing_manifest_report.findings} == {"SL-G01"}

    _rewrite_manifest(root)
    extra_file = root / "plugins" / "core" / "release-check" / "references" / "extra.md"
    extra_file.write_text("# Extra\n", encoding="utf-8")
    extra_report = lint_path(root)
    assert {f.rule_id for f in extra_report.findings} == {"SL-G01"}
    assert any("Unpinned" in f.message for f in extra_report.findings)

    _rewrite_manifest(root)
    extra_file.unlink()
    missing_file_report = lint_path(root)
    assert {f.rule_id for f in missing_file_report.findings} == {"SL-G01"}
    assert any("missing on disk" in f.message for f in missing_file_report.findings)


def test_sl_g04_ignores_core_tier_and_respects_tier_override(tmp_path: Path) -> None:
    root = tmp_path / "mixed-tiers"
    shutil.copytree(VIOLATING_DIR / "SL-G04-always-on-over-ceiling", root)
    always_on = root / "plugins" / "always-on"
    core = root / "plugins" / "core"
    always_on.rename(core)
    _rewrite_manifest(root)

    core_report = lint_path(root)
    assert core_report.ok
    assert core_report.always_on_tokens == 0

    override_report = lint_path(root, tier_override=SkillTier.ALWAYS_ON)
    assert {f.rule_id for f in override_report.findings} == {"SL-G04"}
    assert override_report.always_on_tokens > 5000


def test_optional_snyk_scan_reports_skipped_never_pass_when_no_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SNYK_TOKEN", raising=False)
    status = run_optional_snyk_scan(tmp_path, enabled=True)
    assert status.state == "skipped"
    assert status.state != "passed"


def test_estimate_tokens_is_deterministic_and_offline() -> None:
    assert estimate_tokens("") == 0
    sample = "Verify release readiness. Use when preparing a tagged release."
    first = estimate_tokens(sample)
    second = estimate_tokens(sample)
    assert first == second
    assert first > 0
    assert estimate_tokens(sample * 2) >= first
