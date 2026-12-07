"""Behavioral CLI tests for `oap matrix check`, `oap matrix challenge`, and `oap repro check`."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING

from oap.models import Fact, Provenance
from oap.verify import validate_challenge_bundle
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets

S3_FIXTURES = FIXTURES_DIR / "s3"


def _run_oap(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "oap.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_matrix_check_isolates_strong_signal_and_enforces_multi_cause_necessity() -> None:
    lat = _run_oap(
        "matrix",
        "check",
        "--facts",
        str(S3_FIXTURES / "latency" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
    )
    assert lat.returncode == 0, lat.stderr
    lat_json = json.loads(lat.stdout)
    ev = lat_json["matrix_evaluation"]
    assert ev["surviving_hypotheses"] == ["hyp_client_routing"]
    assert ev["next_action"] == "validate_repro"
    strengths: dict[int, list[str]] = {s["layer"]: [] for s in ev["signal_scores"]}
    for s in ev["signal_scores"]:
        strengths[s["layer"]].append(s["strength"])
    assert strengths[1] == ["weak"]
    assert "strong" in strengths[2]

    ml_init = _run_oap(
        "matrix",
        "check",
        "--facts",
        str(S3_FIXTURES / "memory_leak" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "memory_leak" / "hypotheses_initial.json"),
    )
    assert ml_init.returncode == 0, ml_init.stderr
    init_ev = json.loads(ml_init.stdout)["matrix_evaluation"]
    assert init_ev["surviving_hypotheses"] == []
    assert init_ev["next_action"] == "refine_hypotheses"
    assert len(init_ev["recommended_tactics"]) == 5

    ml_comb = _run_oap(
        "matrix",
        "check",
        "--facts",
        str(S3_FIXTURES / "memory_leak" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "memory_leak" / "hypotheses_combined.json"),
    )
    assert ml_comb.returncode == 0, ml_comb.stderr
    comb_json = json.loads(ml_comb.stdout)
    assert comb_json["matrix_evaluation"]["surviving_hypotheses"] == ["hyp_cache_reentry_combined"]
    rules = [f["rule"] for f in comb_json["deterministic_elimination"]["findings"]]
    assert "non_necessary_cause" in rules


def test_cli_matrix_challenge_exports_schema_valid_json_and_blocks_same_model_family() -> None:
    proc = _run_oap(
        "matrix",
        "challenge",
        "--facts",
        str(S3_FIXTURES / "latency" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
        "--primary-model-family",
        "claude",
    )
    assert proc.returncode == 0, proc.stderr
    bundle = json.loads(proc.stdout)
    validate_challenge_bundle(bundle)
    assert bundle["model_family"] is None
    assert bundle["primary_model_family"] == "claude"
    assert bundle["reviewer_slot"]["model_family"] is None
    assert bundle["reviewer_slot"]["must_differ_from"] == "claude"

    same = _run_oap(
        "matrix",
        "challenge",
        "--facts",
        str(S3_FIXTURES / "latency" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
        "--primary-model-family",
        "claude",
        "--reviewer-model-family",
        "claude",
    )
    assert same.returncode == 1
    assert "Traceback" not in same.stderr
    assert "must differ" in json.loads(same.stderr)["error"]


def test_cli_matrix_rejects_blank_citations_and_unredacted_facts(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    facts_path = S3_FIXTURES / "latency" / "facts.jsonl"
    first_fact = json.loads(facts_path.read_text(encoding="utf-8").splitlines()[0])

    blank_cite = tmp_path / "blank_citation.json"
    blank_cite.write_text(
        json.dumps(
            [
                {
                    "hypothesis_id": "h_blank",
                    "title": "Uncited claim",
                    "causes": [{"cause_id": "c1", "description": "desc"}],
                    "checks": [
                        {
                            "fact_id": first_fact["fact_id"],
                            "verdict": "satisfies",
                            "citation": "   ",
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    err = _run_oap("matrix", "check", "--facts", str(facts_path), "--hypotheses", str(blank_cite))
    assert err.returncode == 1
    assert "Traceback" not in err.stderr
    assert "citation" in json.loads(err.stderr)["error"]

    tampered = tmp_path / "unredacted_facts.jsonl"
    rebuilt = Fact.create(
        role="variable",
        instance_id="v1",
        provenance=Provenance.from_dict(first_fact["provenance"]),
        metrics=first_fact["metrics"],
        summary=f"leaked {fake_secrets.github_pat}",
        redactions_count=0,
    )
    tampered.write_text(json.dumps(rebuilt.to_dict()) + "\n", encoding="utf-8")
    sec_err = _run_oap(
        "matrix",
        "check",
        "--facts",
        str(tampered),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
    )
    assert sec_err.returncode == 1
    assert "unredacted secret" in json.loads(sec_err.stderr)["error"]


def test_cli_repro_check_rejects_false_repro_and_verifies_true_repro(tmp_path: Path) -> None:
    hang = S3_FIXTURES / "hang"
    false_proc = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "false_repro.jsonl"),
        "--facts",
        str(hang / "factual_facts.jsonl"),
    )
    assert false_proc.returncode == 1
    false_json = json.loads(false_proc.stdout)
    assert false_json["verdict"] == "unmatched_repro"
    assert false_json["observed_value"] == 0

    bare_false = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "false_repro.jsonl"),
    )
    assert bare_false.returncode == 1
    assert json.loads(bare_false.stdout)["verdict"] == "unmatched_repro"

    true_proc = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "true_repro.jsonl"),
        "--facts",
        str(hang / "factual_facts.jsonl"),
    )
    assert true_proc.returncode == 0, true_proc.stderr
    true_json = json.loads(true_proc.stdout)
    assert true_json["verdict"] == "verified_repro"
    assert true_json["observed_value"] == 2

    repro_store = tmp_path / "collected_repro"
    col = _run_oap(
        "collect",
        "--lease",
        "lease-repro-cli",
        "--role",
        "repro",
        "--collector",
        "sysdiagnose",
        "--target",
        "vfs-daemon",
        "--instance",
        "repro-cli-1",
        "--input",
        str(FIXTURES_DIR / "sysdiagnose_bundle"),
        "--bundle",
        str(repro_store),
        "--now-epoch",
        "1000",
    )
    assert col.returncode == 0, col.stderr
    e2e = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(repro_store),
        "--facts",
        str(hang / "factual_facts.jsonl"),
    )
    assert e2e.returncode == 0, e2e.stderr
    assert json.loads(e2e.stdout)["verdict"] == "verified_repro"

    wrong_role = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "factual_facts.jsonl"),
    )
    assert wrong_role.returncode == 1
    assert "requires role='repro'" in json.loads(wrong_role.stderr)["error"]
