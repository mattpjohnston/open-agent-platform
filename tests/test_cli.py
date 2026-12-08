"""Behavioral CLI tests for `oap collect` and `oap diff`."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING

from oap.evidence import AuditLog, FactStore
from oap.models import Fact, Provenance
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _run_oap(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "oap.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _collect_ok(
    *,
    role: str,
    instance: str,
    input_path: Path,
    bundle: Path,
    collector: str = "dns-capture",
    target: str = "storage-client",
    extra: tuple[str, ...] = (),
) -> dict[str, object]:
    proc = _run_oap(
        "collect",
        "--lease",
        "lease-test",
        "--role",
        role,
        "--collector",
        collector,
        "--target",
        target,
        "--instance",
        instance,
        "--input",
        str(input_path),
        "--bundle",
        str(bundle),
        "--now-epoch",
        "1000",
        *extra,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert isinstance(out, dict)
    return out


def test_cli_collect_and_diff_end_to_end_on_committed_fixtures(tmp_path: Path) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    ctrl_bundle = tmp_path / "control"
    var_bundle = tmp_path / "variable"

    for role, bundle, instance, name in (
        ("control", ctrl_bundle, "ctrl-1", "control_1.txt"),
        ("control", ctrl_bundle, "ctrl-2", "control_2.txt"),
        ("variable", var_bundle, "var-1", "variable_1.txt"),
        ("variable", var_bundle, "var-2", "variable_2.txt"),
    ):
        out = _collect_ok(role=role, instance=instance, input_path=dns_dir / name, bundle=bundle)
        assert out["allowed"] is True
        fact = out["fact"]
        assert isinstance(fact, dict)
        assert fact["role"] == role
        assert fact["provenance"]["redaction_applied"] is True

    with FactStore(ctrl_bundle) as cs, FactStore(var_bundle) as vs:
        assert cs.verify_integrity() == 2
        assert vs.verify_integrity() == 2
    assert len(AuditLog(ctrl_bundle / "audit.jsonl").entries()) == 2
    assert len(AuditLog(var_bundle / "audit.jsonl").entries()) == 2

    diff_proc = _run_oap("diff", "--control", str(ctrl_bundle), "--variable", str(var_bundle))
    assert diff_proc.returncode == 0, diff_proc.stderr
    report = json.loads(diff_proc.stdout)
    assert report["summary"] == {
        "high_fidelity_signal": 2,
        "inconclusive": 0,
        "noise": 3,
        "total_metrics": 5,
        "warning_count": 0,
    }
    signals = {
        d["metric_key"]: d for d in report["diffs"] if d["classification"] == "high_fidelity_signal"
    }
    assert set(signals) == {"dns_addresses_returned", "dns_max_addresses_per_query"}
    assert signals["dns_max_addresses_per_query"]["control_value"] == 5
    assert signals["dns_max_addresses_per_query"]["variable_median"] == 21.0
    assert signals["dns_max_addresses_per_query"]["ratio"] == 4.2


def test_cli_collect_drops_secrets_and_enforces_lease_bounds(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    dirty_log = tmp_path / "service.log"
    dirty_log.write_text(
        f"2026-12-07T18:00:01Z ERROR auth failed token={fake_secrets.github_pat}\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "allowlisted"
    proc = _run_oap(
        "collect",
        "--lease",
        "lease-allowlist",
        "--role",
        "variable",
        "--collector",
        "local-log",
        "--target",
        "auth-svc",
        "--instance",
        "auth-1",
        "--input",
        str(dirty_log),
        "--bundle",
        str(bundle),
        "--now-epoch",
        "1000",
    )
    assert proc.returncode == 0, proc.stderr
    assert fake_secrets.github_pat not in proc.stdout
    out = json.loads(proc.stdout)
    assert out["fact"]["raw_artifact_ref"] is None
    assert out["fact"]["metrics"] == {
        "error_count": 1,
        "info_count": 0,
        "line_count": 1,
        "warn_count": 0,
    }
    assert not (bundle / "artifacts").exists()
    assert fake_secrets.github_pat not in (bundle / "facts.jsonl").read_text(encoding="utf-8")
    with FactStore(bundle) as store:
        assert store.verify_integrity() == 1

    for idx, (extra_flags, expected_reason) in enumerate(
        (
            (("--max-layer", "1"), "layer_exceeds_lease"),
            (("--lease-target", "other-svc"), "target_out_of_scope"),
            (("--expires-at", "500"), "lease_expired"),
            (("--max-bytes", "10"), "byte_cap_exceeded"),
        )
    ):
        denied = _run_oap(
            "collect",
            "--lease",
            f"lease-deny-{idx}",
            "--role",
            "variable",
            "--collector",
            "dns-capture",
            "--target",
            "storage-client",
            "--instance",
            "var-1",
            "--input",
            str(FIXTURES_DIR / "diff_dns" / "variable_1.txt"),
            "--bundle",
            str(tmp_path / f"denied-{idx}"),
            "--now-epoch",
            "1000",
            *extra_flags,
        )
        assert denied.returncode == 1
        denied_json = json.loads(denied.stdout)
        assert denied_json["allowed"] is False
        assert denied_json["fact"] is None
        assert denied_json["audit"]["reason"] == expected_reason


def test_cli_diff_enforces_roles_on_separate_bundles(tmp_path: Path) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    ctrl_bundle = tmp_path / "control"
    var_bundle = tmp_path / "variable"
    repro_bundle = tmp_path / "repro"
    _collect_ok(
        role="control", instance="c1", input_path=dns_dir / "control_1.txt", bundle=ctrl_bundle
    )
    _collect_ok(
        role="variable", instance="v1", input_path=dns_dir / "variable_1.txt", bundle=var_bundle
    )
    _collect_ok(
        role="repro", instance="r1", input_path=dns_dir / "variable_1.txt", bundle=repro_bundle
    )

    swapped = _run_oap("diff", "--control", str(var_bundle), "--variable", str(ctrl_bundle))
    assert swapped.returncode == 1
    assert "requires role='control'" in json.loads(swapped.stderr)["error"]

    repro_as_ctrl = _run_oap("diff", "--control", str(repro_bundle), "--variable", str(var_bundle))
    assert repro_as_ctrl.returncode == 1
    assert "requires role='control'" in json.loads(repro_as_ctrl.stderr)["error"]

    repro_as_var = _run_oap("diff", "--control", str(ctrl_bundle), "--variable", str(repro_bundle))
    assert repro_as_var.returncode == 1
    assert "requires role='variable'" in json.loads(repro_as_var.stderr)["error"]

    _collect_ok(
        role="variable", instance="v2", input_path=dns_dir / "variable_2.txt", bundle=ctrl_bundle
    )
    polluted = _run_oap("diff", "--control", str(ctrl_bundle), "--variable", str(var_bundle))
    assert polluted.returncode == 1
    assert "requires role='control'" in json.loads(polluted.stderr)["error"]


def test_cli_diff_same_store_and_read_only_jsonl(tmp_path: Path) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    shared = tmp_path / "shared"
    _collect_ok(role="control", instance="c1", input_path=dns_dir / "control_1.txt", bundle=shared)
    _collect_ok(
        role="variable", instance="v1", input_path=dns_dir / "variable_1.txt", bundle=shared
    )

    same_store = _run_oap("diff", "--control", str(shared), "--variable", str(shared))
    assert same_store.returncode == 0, same_store.stderr
    assert json.loads(same_store.stdout)["summary"]["high_fidelity_signal"] == 2

    zero_tol = _run_oap(
        "diff", "--control", str(shared), "--variable", str(shared), "--tolerance", "0"
    )
    assert zero_tol.returncode == 0, zero_tol.stderr
    assert json.loads(zero_tol.stdout)["summary"]["high_fidelity_signal"] == 3

    jsonl_ctrl = tmp_path / "jsonl_ctrl"
    jsonl_var = tmp_path / "jsonl_var"
    jsonl_ctrl.mkdir()
    jsonl_var.mkdir()
    lines = (shared / "facts.jsonl").read_text(encoding="utf-8").splitlines()
    (jsonl_ctrl / "facts.jsonl").write_text(lines[0] + "\n", encoding="utf-8")
    (jsonl_var / "facts.jsonl").write_text(lines[1] + "\n", encoding="utf-8")
    ro_diff = _run_oap(
        "diff", "--control", str(jsonl_ctrl), "--variable", str(jsonl_var / "facts.jsonl")
    )
    assert ro_diff.returncode == 0, ro_diff.stderr
    assert not (jsonl_ctrl / "facts.sqlite3").exists()


def test_cli_diff_window_mismatch_and_shared_bug_warning(tmp_path: Path) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    short_win = tmp_path / "short_win"
    long_win = tmp_path / "long_win"
    _collect_ok(
        role="control",
        instance="c1",
        input_path=dns_dir / "control_1.txt",
        bundle=short_win,
        extra=("--window-start", "2026-12-07T18:00:00Z", "--window-end", "2026-12-07T18:01:00Z"),
    )
    _collect_ok(
        role="variable",
        instance="v1",
        input_path=dns_dir / "variable_1.txt",
        bundle=long_win,
        extra=("--window-start", "2026-12-07T18:00:00Z", "--window-end", "2026-12-07T18:10:00Z"),
    )
    mismatch = _run_oap("diff", "--control", str(short_win), "--variable", str(long_win))
    assert mismatch.returncode == 0, mismatch.stderr
    mm_report = json.loads(mismatch.stdout)
    assert mm_report["summary"]["inconclusive"] == 5
    assert all(w["code"] == "window_duration_mismatch" for w in mm_report["warnings"])

    broken_ctrl = tmp_path / "broken_ctrl"
    broken_var = tmp_path / "broken_var"
    _collect_ok(
        role="control", instance="var-1", input_path=dns_dir / "variable_1.txt", bundle=broken_ctrl
    )
    _collect_ok(
        role="variable", instance="var-2", input_path=dns_dir / "variable_2.txt", bundle=broken_var
    )
    all_noise = _run_oap("diff", "--control", str(broken_ctrl), "--variable", str(broken_var))
    assert all_noise.returncode == 0, all_noise.stderr
    noise_report = json.loads(all_noise.stdout)
    assert noise_report["summary"]["high_fidelity_signal"] == 0
    assert noise_report["summary"]["noise"] == 5
    assert [w["code"] for w in noise_report["warnings"]] == ["shared_bug_all_noise"]


def test_cli_diff_rejects_missing_corrupt_sqlite_malformed_jsonl_and_unredacted(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    valid_var = tmp_path / "valid_var"
    _collect_ok(
        role="variable", instance="v1", input_path=dns_dir / "variable_1.txt", bundle=valid_var
    )

    missing_dir = tmp_path / "does_not_exist"
    err = _run_oap("diff", "--control", str(missing_dir), "--variable", str(valid_var))
    assert err.returncode == 1
    assert "error" in json.loads(err.stderr)
    assert not missing_dir.exists()

    corrupt_db = tmp_path / "corrupt_db"
    corrupt_db.mkdir()
    (corrupt_db / "facts.sqlite3").write_text("not sqlite", encoding="utf-8")
    db_err = _run_oap("diff", "--control", str(corrupt_db), "--variable", str(valid_var))
    assert db_err.returncode == 1
    assert "Traceback" not in db_err.stderr
    assert "error" in json.loads(db_err.stderr)

    corrupt_jsonl = tmp_path / "corrupt.jsonl"
    corrupt_jsonl.write_text("{bad json\n", encoding="utf-8")
    bad_diff = _run_oap("diff", "--control", str(corrupt_jsonl), "--variable", str(valid_var))
    assert bad_diff.returncode == 1
    assert "Malformed JSONL" in json.loads(bad_diff.stderr)["error"]

    tampered = tmp_path / "tampered.jsonl"
    valid_line = (valid_var / "facts.jsonl").read_text(encoding="utf-8").splitlines()[0]
    rec = json.loads(valid_line)
    rebuilt = Fact.create(
        role="control",
        instance_id="c1",
        provenance=Provenance.from_dict(rec["provenance"]),
        metrics=rec["metrics"],
        summary=f"leaked {fake_secrets.github_pat}",
        redactions_count=0,
    )
    tampered.write_text(json.dumps(rebuilt.to_dict()) + "\n", encoding="utf-8")
    secret_diff = _run_oap("diff", "--control", str(tampered), "--variable", str(valid_var))
    assert secret_diff.returncode == 1
    assert "detected secret" in json.loads(secret_diff.stderr)["error"]

    prov = Provenance.from_dict(rec["provenance"])
    huge_ctrl, huge_var = tmp_path / "huge_ctrl.jsonl", tmp_path / "huge_var.jsonl"
    huge_ctrl.write_text(
        json.dumps(
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=prov,
                metrics={"allocation_calls": 10**400},
                summary="heaptrack: allocation_calls=huge",
            ).to_dict()
        )
        + "\n",
        encoding="utf-8",
    )
    huge_var.write_text(
        json.dumps(
            Fact.create(
                role="variable",
                instance_id="h2",
                provenance=prov,
                metrics={"allocation_calls": 5},
                summary="heaptrack: allocation_calls=5",
            ).to_dict()
        )
        + "\n",
        encoding="utf-8",
    )
    overflow_diff = _run_oap("diff", "--control", str(huge_ctrl), "--variable", str(huge_var))
    assert overflow_diff.returncode == 1
    assert "Traceback" not in overflow_diff.stderr
    assert "too large" in json.loads(overflow_diff.stderr)["error"]
