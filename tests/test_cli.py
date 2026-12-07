"""Behavioral CLI tests for `oap collect` and `oap diff`."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING

from oap import cli
from oap.evidence import REDACTED, AuditLog, FactStore
from oap.models import Fact, Provenance
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _run_oap(*args: str) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("oap")
    cmd = [exe, *args] if exe is not None else [sys.executable, "-m", "oap.cli", *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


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
        proc = _run_oap(
            "collect",
            "--lease",
            "lease-demo",
            "--role",
            role,
            "--collector",
            "dns-capture",
            "--target",
            "storage-client",
            "--instance",
            instance,
            "--input",
            str(dns_dir / name),
            "--bundle",
            str(bundle),
            "--now-epoch",
            "1000",
        )
        assert proc.returncode == 0, proc.stderr
        out = json.loads(proc.stdout)
        assert out["allowed"] is True
        assert out["fact"]["role"] == role
        assert out["fact"]["provenance"]["redaction_applied"] is True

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


def test_cli_collect_scrubs_secrets_and_enforces_lease_bounds(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    dirty_log = tmp_path / "service.log"
    dirty_log.write_text(
        f"2026-12-07T18:00:01Z ERROR auth failed token={fake_secrets.github_pat}\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "scrubbed"
    proc = _run_oap(
        "collect",
        "--lease",
        "lease-scrub",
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
    assert out["fact"]["redactions_count"] >= 1
    with FactStore(bundle) as store:
        raw_ref = out["fact"]["raw_artifact_ref"]
        assert raw_ref is not None
        raw = store.read_raw_artifact(raw_ref)
        assert REDACTED in raw
        assert fake_secrets.github_pat not in raw

    denied = _run_oap(
        "collect",
        "--lease",
        "lease-l1-only",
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
        str(tmp_path / "denied"),
        "--max-layer",
        "1",
        "--now-epoch",
        "1000",
    )
    assert denied.returncode == 1
    denied_json = json.loads(denied.stdout)
    assert denied_json["allowed"] is False
    assert denied_json["fact"] is None
    assert denied_json["audit"]["reason"] == "layer_exceeds_lease"


def test_cli_diff_shared_store_jsonl_provenance_warning_and_errors(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    dns_dir = FIXTURES_DIR / "diff_dns"
    shared = tmp_path / "shared"
    assert (
        cli.main(
            [
                "collect",
                "--lease",
                "l1",
                "--role",
                "control",
                "--collector",
                "dns-capture",
                "--target",
                "storage-client",
                "--instance",
                "c1",
                "--input",
                str(dns_dir / "control_1.txt"),
                "--bundle",
                str(shared),
                "--now-epoch",
                "1000",
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "collect",
                "--lease",
                "l1",
                "--role",
                "variable",
                "--collector",
                "dns-capture",
                "--target",
                "storage-client",
                "--instance",
                "v1",
                "--input",
                str(dns_dir / "variable_1.txt"),
                "--bundle",
                str(shared),
                "--now-epoch",
                "1000",
            ]
        )
        == 0
    )

    same_store = _run_oap("diff", "--control", str(shared), "--variable", str(shared))
    assert same_store.returncode == 0
    same_report = json.loads(same_store.stdout)
    assert same_report["summary"]["high_fidelity_signal"] == 2

    jsonl_only_ctrl = tmp_path / "jsonl_ctrl"
    jsonl_only_var = tmp_path / "jsonl_var"
    jsonl_only_ctrl.mkdir()
    jsonl_only_var.mkdir()
    lines = (shared / "facts.jsonl").read_text(encoding="utf-8").splitlines()
    (jsonl_only_ctrl / "facts.jsonl").write_text(lines[0] + "\n", encoding="utf-8")
    (jsonl_only_var / "facts.jsonl").write_text(lines[1] + "\n", encoding="utf-8")
    ro_diff = _run_oap(
        "diff", "--control", str(jsonl_only_ctrl), "--variable", str(jsonl_only_var / "facts.jsonl")
    )
    assert ro_diff.returncode == 0
    assert not (jsonl_only_ctrl / "facts.sqlite3").exists()

    short_win = tmp_path / "short_win"
    long_win = tmp_path / "long_win"
    _run_oap(
        "collect",
        "--lease",
        "l1",
        "--role",
        "control",
        "--collector",
        "dns-capture",
        "--target",
        "storage-client",
        "--instance",
        "c1",
        "--input",
        str(dns_dir / "control_1.txt"),
        "--bundle",
        str(short_win),
        "--window-start",
        "2026-12-07T18:00:00Z",
        "--window-end",
        "2026-12-07T18:01:00Z",
        "--now-epoch",
        "1000",
    )
    _run_oap(
        "collect",
        "--lease",
        "l1",
        "--role",
        "variable",
        "--collector",
        "dns-capture",
        "--target",
        "storage-client",
        "--instance",
        "v1",
        "--input",
        str(dns_dir / "variable_1.txt"),
        "--bundle",
        str(long_win),
        "--window-start",
        "2026-12-07T18:00:00Z",
        "--window-end",
        "2026-12-07T18:10:00Z",
        "--now-epoch",
        "1000",
    )
    mismatch = _run_oap("diff", "--control", str(short_win), "--variable", str(long_win))
    assert mismatch.returncode == 0
    mm_report = json.loads(mismatch.stdout)
    assert mm_report["summary"]["inconclusive"] == 5
    assert all(w["code"] == "window_duration_mismatch" for w in mm_report["warnings"])

    missing_dir = tmp_path / "does_not_exist"
    err = _run_oap("diff", "--control", str(missing_dir), "--variable", str(short_win))
    assert err.returncode == 1
    assert "error" in json.loads(err.stderr)
    assert not missing_dir.exists()

    broken_a = tmp_path / "broken_a"
    broken_b = tmp_path / "broken_b"
    for bundle, instance, name in (
        (broken_a, "var-1", "variable_1.txt"),
        (broken_b, "var-2", "variable_2.txt"),
    ):
        res = _run_oap(
            "collect",
            "--lease",
            "l1",
            "--role",
            "control",
            "--collector",
            "dns-capture",
            "--target",
            "storage-client",
            "--instance",
            instance,
            "--input",
            str(dns_dir / name),
            "--bundle",
            str(bundle),
            "--now-epoch",
            "1000",
        )
        assert res.returncode == 0
    all_noise = _run_oap("diff", "--control", str(broken_a), "--variable", str(broken_b))
    assert all_noise.returncode == 0
    noise_report = json.loads(all_noise.stdout)
    assert noise_report["summary"]["high_fidelity_signal"] == 0
    assert noise_report["summary"]["noise"] == 5
    assert [w["code"] for w in noise_report["warnings"]] == ["shared_bug_all_noise"]

    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text("{bad json\n", encoding="utf-8")
    bad_diff = _run_oap("diff", "--control", str(corrupt), "--variable", str(short_win))
    assert bad_diff.returncode == 1
    assert "Malformed JSONL" in json.loads(bad_diff.stderr)["error"]

    tampered = tmp_path / "tampered.jsonl"
    tampered_line = (short_win / "facts.jsonl").read_text(encoding="utf-8").splitlines()[0]
    rec = json.loads(tampered_line)
    rebuilt = Fact.create(
        role="control",
        instance_id="c1",
        provenance=Provenance.from_dict(rec["provenance"]),
        metrics=rec["metrics"],
        summary=f"leaked {fake_secrets.github_pat}",
        redactions_count=0,
    )
    tampered.write_text(json.dumps(rebuilt.to_dict()) + "\n", encoding="utf-8")
    secret_diff = _run_oap("diff", "--control", str(tampered), "--variable", str(short_win))
    assert secret_diff.returncode == 1
    assert "unredacted secret" in json.loads(secret_diff.stderr)["error"]
