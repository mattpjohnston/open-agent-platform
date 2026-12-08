"""Behavioral CLI tests for `oap matrix check`, `oap matrix challenge`, and `oap repro check`."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import TYPE_CHECKING

from oap.evidence import DEFAULT_SECRET_BACKSTOP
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
    ev = json.loads(lat.stdout)["matrix_evaluation"]
    assert ev["surviving_hypotheses"] == ["hyp_client_routing"]
    assert ev["next_layer"] is None
    strengths = [v["strength"] for v in ev["signal_strength_by_fact"].values()]
    assert strengths.count("strong") == 1
    assert strengths.count("weak") == 2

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

    bad_tol = _run_oap(
        "matrix",
        "check",
        "--facts",
        str(S3_FIXTURES / "latency" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
        "--tolerance",
        "-1",
    )
    assert bad_tol.returncode == 1
    assert "Traceback" not in bad_tol.stderr
    assert "non-negative" in json.loads(bad_tol.stderr)["error"]


def test_cli_matrix_challenge_exports_schema_valid_json_and_blocks_invalid_reviewers() -> None:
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

    unspec = _run_oap(
        "matrix",
        "challenge",
        "--facts",
        str(S3_FIXTURES / "latency" / "facts.jsonl"),
        "--hypotheses",
        str(S3_FIXTURES / "latency" / "hypotheses.json"),
        "--reviewer-model-family",
        "unspecified",
    )
    assert unspec.returncode == 1
    assert "unspecified" in json.loads(unspec.stderr)["error"]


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
    assert "detected secret" in json.loads(sec_err.stderr)["error"]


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

    combined = tmp_path / "combined_case.jsonl"
    combined.write_text(
        (hang / "factual_facts.jsonl").read_text(encoding="utf-8")
        + (hang / "true_repro.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    two_flag = _run_oap(
        "repro", "check", "--signal", "unanswered_mach_reply_tickets", "--repro", str(combined)
    )
    assert two_flag.returncode == 0, two_flag.stderr
    assert json.loads(two_flag.stdout)["verdict"] == "verified_repro"

    empty_facts = tmp_path / "empty.jsonl"
    empty_facts.write_text("", encoding="utf-8")
    empty_err = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "true_repro.jsonl"),
        "--facts",
        str(empty_facts),
    )
    assert empty_err.returncode == 1
    assert "non-empty" in json.loads(empty_err.stderr)["error"]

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
        "--window-start",
        "2026-12-07T18:00:00Z",
        "--window-end",
        "2026-12-07T18:05:00Z",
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
    assert "role='repro'" in json.loads(wrong_role.stderr)["error"]

    empty_ctrl = _run_oap(
        "repro",
        "check",
        "--signal",
        "unanswered_mach_reply_tickets",
        "--repro",
        str(hang / "true_repro.jsonl"),
        "--facts",
        str(hang / "factual_facts.jsonl"),
        "--control",
        str(empty_facts),
    )
    assert empty_ctrl.returncode == 1
    assert "--control" in json.loads(empty_ctrl.stderr)["error"]


def test_cli_s3_blocks_secrets_in_non_fact_inputs_and_never_echoes_values(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    lat_facts = S3_FIXTURES / "latency" / "facts.jsonl"
    lat_hyps = S3_FIXTURES / "latency" / "hypotheses.json"
    hang_facts = S3_FIXTURES / "hang" / "factual_facts.jsonl"
    hang_repro = S3_FIXTURES / "hang" / "true_repro.jsonl"
    first_fid: str = json.loads(lat_facts.read_text(encoding="utf-8").splitlines()[0])["fact_id"]

    bearer_hdr = f"Bearer {fake_secrets.bearer}"
    kv_pair = f"api_key={fake_secrets.kv}"
    secrets = (
        fake_secrets.github_pat,
        fake_secrets.akia,
        bearer_hdr,
        fake_secrets.bearer,
        fake_secrets.pem_full,
        fake_secrets.jwt,
        fake_secrets.ghp,
        fake_secrets.sk_live,
        kv_pair,
        fake_secrets.kv,
    )
    untrusted_marker = "untrusted_probe_value_99421"

    def _assert_clean_failure(proc: subprocess.CompletedProcess[str], label: str) -> None:
        assert proc.returncode != 0, f"{label} unexpectedly succeeded"
        assert "Traceback" not in proc.stderr, f"{label} produced traceback"
        for stream_name, text in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            for tok in (*secrets, untrusted_marker):
                assert tok not in text, f"{label} leaked token on {stream_name}"
            assert not DEFAULT_SECRET_BACKSTOP.contains_secret(text), (
                f"{label} triggered backstop on {stream_name}"
            )

    def _hyp(
        *,
        hid: str = "h_clean",
        title: str = "Clean title",
        origin: str = "initial",
        cid: str = "c_clean",
        desc: str = "Clean description",
        efids: list[str] | None = None,
        cfid: str = first_fid,
        verdict: str = "contradicts",
        citation: str = "Clean citation",
    ) -> dict[str, object]:
        return {
            "hypothesis_id": hid,
            "title": title,
            "origin_tactic": origin,
            "causes": [
                {
                    "cause_id": cid,
                    "description": desc,
                    "explained_fact_ids": [first_fid] if efids is None else efids,
                }
            ],
            "checks": [{"fact_id": cfid, "verdict": verdict, "citation": citation}],
        }

    one_fact = tmp_path / "one_fact.jsonl"
    one_fact.write_text(
        lat_facts.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8"
    )

    hyp_cases: tuple[tuple[str, dict[str, object]], ...] = (
        ("hypothesis_id", _hyp(hid=f"h_{fake_secrets.akia}")),
        ("title", _hyp(title=f"Leak {fake_secrets.github_pat}")),
        ("origin_tactic_secret", _hyp(origin=fake_secrets.github_pat)),
        ("origin_tactic_bogus", _hyp(origin=untrusted_marker)),
        ("cause_id", _hyp(cid=f"c_{fake_secrets.sk_live}")),
        ("description", _hyp(desc=f"desc {kv_pair}")),
        ("explained_fact_ids", _hyp(efids=[fake_secrets.ghp])),
        ("check_fact_id", _hyp(cfid=fake_secrets.ghp)),
        ("verdict_secret", _hyp(verdict=fake_secrets.github_pat)),
        ("verdict_bogus", _hyp(verdict=untrusted_marker)),
        ("citation_bearer", _hyp(citation=f"saw {bearer_hdr}")),
        ("citation_pem", _hyp(citation=fake_secrets.pem_full)),
    )
    for label, obj in hyp_cases:
        hpath = tmp_path / f"hyp_{label}.json"
        hpath.write_text(json.dumps([obj]), encoding="utf-8")
        for action in ("check", "challenge"):
            res = _run_oap("matrix", action, "--facts", str(one_fact), "--hypotheses", str(hpath))
            _assert_clean_failure(res, f"matrix_{action}_{label}")

    malformed = tmp_path / "malformed.json"
    malformed.write_text(
        f'{{"hypotheses": [{{"title": "{fake_secrets.github_pat}"', encoding="utf-8"
    )
    _assert_clean_failure(
        _run_oap("matrix", "check", "--facts", str(one_fact), "--hypotheses", str(malformed)),
        "malformed_hyps_json",
    )

    secret_repro = tmp_path / f"{fake_secrets.ghp}.jsonl"
    secret_repro.write_text(hang_repro.read_text(encoding="utf-8"), encoding="utf-8")

    cli_cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        (
            "challenge_primary_secret",
            (
                "matrix",
                "challenge",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(lat_hyps),
                "--primary-model-family",
                fake_secrets.ghp,
            ),
        ),
        (
            "challenge_reviewer_secret",
            (
                "matrix",
                "challenge",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(lat_hyps),
                "--reviewer-model-family",
                fake_secrets.sk_live,
            ),
        ),
        (
            "challenge_same_secret",
            (
                "matrix",
                "challenge",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(lat_hyps),
                "--primary-model-family",
                fake_secrets.ghp,
                "--reviewer-model-family",
                fake_secrets.ghp,
            ),
        ),
        (
            "challenge_same_untrusted",
            (
                "matrix",
                "challenge",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(lat_hyps),
                "--primary-model-family",
                untrusted_marker,
                "--reviewer-model-family",
                untrusted_marker,
            ),
        ),
        (
            "repro_signal_secret",
            (
                "repro",
                "check",
                "--signal",
                fake_secrets.github_pat,
                "--repro",
                str(hang_repro),
                "--facts",
                str(hang_facts),
            ),
        ),
        (
            "repro_signal_missing_untrusted",
            (
                "repro",
                "check",
                "--signal",
                untrusted_marker,
                "--repro",
                str(hang_repro),
                "--facts",
                str(hang_facts),
            ),
        ),
        (
            "repro_secret_stem",
            (
                "repro",
                "check",
                "--signal",
                "unanswered_mach_reply_tickets",
                "--repro",
                str(secret_repro),
                "--facts",
                str(hang_facts),
            ),
        ),
        (
            "matrix_missing_facts_secret_path",
            (
                "matrix",
                "check",
                "--facts",
                str(tmp_path / f"{fake_secrets.ghp}.jsonl"),
                "--hypotheses",
                str(lat_hyps),
            ),
        ),
        (
            "matrix_missing_hyps_secret_path",
            (
                "matrix",
                "check",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(tmp_path / f"{fake_secrets.ghp}.json"),
            ),
        ),
        (
            "matrix_bad_tolerance_secret",
            (
                "matrix",
                "check",
                "--facts",
                str(lat_facts),
                "--hypotheses",
                str(lat_hyps),
                "--tolerance",
                fake_secrets.ghp,
            ),
        ),
        (
            "repro_bad_window_tolerance_secret",
            (
                "repro",
                "check",
                "--signal",
                "unanswered_mach_reply_tickets",
                "--repro",
                str(hang_repro),
                "--facts",
                str(hang_facts),
                "--window-tolerance",
                fake_secrets.sk_live,
            ),
        ),
    )
    for label, argv in cli_cases:
        _assert_clean_failure(_run_oap(*argv), label)
