"""Behavioral tests for hypotheses-by-fact matrix, multi-cause necessity, and elimination rules."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from oap.evidence import UnredactedWriteError
from oap.models import Fact, FactId, FactRole, MetricValue, Provenance, SignalLayer
from oap.verify import (
    Cause,
    ConstraintVerdict,
    EliminationRuleCode,
    EliminationStep,
    FactConstraintCheck,
    Hypothesis,
    HypothesisId,
    RefinementTactic,
    SignalStrength,
    build_challenge_bundle,
    evaluate_hypothesis_matrix,
    load_hypotheses,
    run_elimination_rules,
    score_signal_strength,
    validate_challenge_bundle,
    validate_reviewer_model_family,
)
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from tests.conftest import FakeSecrets

S3_FIXTURES = FIXTURES_DIR / "s3"
EXPECTED_CHALLENGE_KEYS = frozenset(
    {
        "schema_version",
        "objective",
        "primary_model_family",
        "model_family",
        "require_distinct_model_family",
        "facts",
        "hypotheses",
        "matrix_evaluation",
        "deterministic_elimination",
        "challenge_prompts",
    }
)


def _load_facts_jsonl(path: Path) -> tuple[Fact, ...]:
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return tuple(Fact.from_dict(json.loads(ln)) for ln in lines)


def _make_fact(
    *,
    role: FactRole = "variable",
    instance_id: str = "inst-1",
    layer: SignalLayer = SignalLayer.L1_DEFAULT,
    target: str = "svc-a",
    collector: str = "local-log",
    tool_version: str = "oap-0.1.0",
    window_start: str = "2026-12-07T18:00:00Z",
    window_end: str = "2026-12-07T18:05:00Z",
    metrics: Mapping[str, MetricValue] | None = None,
    summary: str = "observed metric",
) -> Fact:
    prov = Provenance(
        f"{collector}.txt", layer, target, window_start, window_end, tool_version, collector, True
    )
    return Fact.create(
        role=role,
        instance_id=instance_id,
        provenance=prov,
        metrics=metrics or {"count": 1},
        summary=summary,
        redactions_count=0,
    )


def _assert_challenge_schema(bundle: dict[str, object]) -> None:
    assert set(bundle) == EXPECTED_CHALLENGE_KEYS
    assert bundle["schema_version"] == "oap.elimination_challenge.v1"
    assert bundle["objective"] == "adversarial_elimination_only"
    assert bundle["require_distinct_model_family"] is True
    assert isinstance(bundle["primary_model_family"], str)
    assert bundle["primary_model_family"].strip()
    assert bundle["model_family"] is None or isinstance(bundle["model_family"], str)
    for list_key, min_items in (("facts", 1), ("hypotheses", 1), ("challenge_prompts", 3)):
        val = bundle[list_key]
        assert isinstance(val, list)
        assert len(val) >= min_items
    for obj_key in ("matrix_evaluation", "deterministic_elimination"):
        assert isinstance(bundle[obj_key], dict)
    validate_challenge_bundle(bundle)


def test_latency_bug_strong_single_signal_beats_weak_p99() -> None:
    facts = _load_facts_jsonl(S3_FIXTURES / "latency" / "facts.jsonl")
    hyps = load_hypotheses(S3_FIXTURES / "latency" / "hypotheses.json")
    p99_fact, dns_fact, tcp_noise_fact = facts

    ev = evaluate_hypothesis_matrix(facts=facts, hypotheses=hyps)
    strengths = ev.signal_strength_by_fact
    assert strengths[p99_fact.fact_id] == (7, SignalStrength.WEAK)
    assert strengths[dns_fact.fact_id] == (1, SignalStrength.STRONG)
    assert strengths[tcp_noise_fact.fact_id] == (6, SignalStrength.WEAK)
    assert ev.surviving_hypotheses == (HypothesisId("hyp_client_routing"),)
    assert ev.recommended_tactics == ()
    assert ev.next_layer is None

    by_id = {f.hypothesis_id: f for f in ev.elimination_findings}
    assert not by_id[HypothesisId("hyp_client_routing")].eliminated
    assert "contradicted_or_unexplained" in by_id[HypothesisId("hyp_tcp_regression")].issue_codes

    l1_only_hyps = tuple(
        Hypothesis(
            h.hypothesis_id,
            h.title,
            (Cause(h.causes[0].cause_id, h.causes[0].description, (p99_fact.fact_id,)),),
            (h.checks[0],),
        )
        for h in hyps
    )
    l1_ev = evaluate_hypothesis_matrix(facts=(p99_fact,), hypotheses=l1_only_hyps)
    assert len(l1_ev.surviving_hypotheses) == 7
    assert l1_ev.next_layer is SignalLayer.L2_BOUNDARY
    l1_elim = run_elimination_rules(facts=(p99_fact,), hypotheses=l1_only_hyps, evaluation=l1_ev)
    assert not l1_elim.step_passed(EliminationStep.STEP_2_SIGNAL_AND_TACTICS)
    assert any(f.rule is EliminationRuleCode.WEAK_SIGNALS_ONLY for f in l1_elim.findings)


def test_memory_leak_tactics_and_strict_multi_cause_necessity() -> None:
    facts = _load_facts_jsonl(S3_FIXTURES / "memory_leak" / "facts.jsonl")
    initial_hyps = load_hypotheses(S3_FIXTURES / "memory_leak" / "hypotheses_initial.json")
    combined_hyps = load_hypotheses(S3_FIXTURES / "memory_leak" / "hypotheses_combined.json")

    ev_init = evaluate_hypothesis_matrix(facts=facts, hypotheses=initial_hyps)
    assert ev_init.surviving_hypotheses == ()
    assert ev_init.recommended_tactics == (
        RefinementTactic.REVERIFY_PROVENANCE,
        RefinementTactic.SPLIT_COARSE,
        RefinementTactic.MERGE_FINE,
        RefinementTactic.COMBINE_COMPLEMENTARY,
        RefinementTactic.FORM_NEW_HYPOTHESIS,
    )
    assert ev_init.next_layer is SignalLayer.L4_KERNEL

    ev_comb = evaluate_hypothesis_matrix(facts=facts, hypotheses=combined_hyps)
    assert ev_comb.surviving_hypotheses == (HypothesisId("hyp_cache_reentry_combined"),)
    by_id = {f.hypothesis_id: f for f in ev_comb.elimination_findings}
    padded = by_id[HypothesisId("hyp_cache_reentry_padded")]
    assert padded.eliminated
    assert "non_necessary_cause" in padded.issue_codes

    elim = run_elimination_rules(facts=facts, hypotheses=combined_hyps, evaluation=ev_comb)
    assert any(
        f.rule is EliminationRuleCode.NON_NECESSARY_CAUSE
        and f.hypothesis_id == HypothesisId("hyp_cache_reentry_padded")
        for f in elim.findings
    )

    valid = combined_hyps[0]
    incomplete = Hypothesis(
        HypothesisId("hyp_missing_second_cause"),
        "Only cache cause, missing state machine cause",
        (valid.causes[0], Cause("noop_cause", "Explains nothing new", ())),
        valid.checks,
        RefinementTactic.COMBINE_COMPLEMENTARY,
    )
    ev_inc = evaluate_hypothesis_matrix(facts=facts, hypotheses=(incomplete,))
    assert ev_inc.surviving_hypotheses == ()
    assert "incomplete_cause_coverage" in ev_inc.elimination_findings[0].issue_codes
    assert "non_necessary_cause" in ev_inc.elimination_findings[0].issue_codes

    single_uncovered = Hypothesis(
        HypothesisId("hyp_single_empty"),
        "Single cause with empty explained_fact_ids",
        (Cause("empty_cause", "No mapped facts", ()),),
        valid.checks,
    )
    ev_single = evaluate_hypothesis_matrix(facts=facts, hypotheses=(single_uncovered,))
    assert ev_single.surviving_hypotheses == ()
    assert "incomplete_cause_coverage" in ev_single.elimination_findings[0].issue_codes


def test_citation_role_and_type_boundary_enforcement() -> None:
    f1 = _make_fact(metrics={"errors": 5}, summary="fact 1")
    f2 = _make_fact(metrics={"latency_ms": 900}, summary="fact 2")

    with pytest.raises(ValueError, match="citation"):
        FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "   ")

    with pytest.raises(ValueError, match="Cause"):
        Hypothesis(HypothesisId("h0"), "No causes", (), ())

    with pytest.raises(ValueError, match="Duplicate"):
        Hypothesis(
            HypothesisId("h_dup"),
            "Dup checks",
            (Cause("c1", "desc", (f1.fact_id,)),),
            (
                FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "cited once"),
                FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "cited twice"),
            ),
        )

    repro_fact = _make_fact(role="repro", metrics={"errors": 5}, summary="repro")
    h_repro = Hypothesis(
        HypothesisId("h_rep"),
        "Uses repro fact",
        (Cause("c1", "desc", (repro_fact.fact_id,)),),
        (FactConstraintCheck(repro_fact.fact_id, ConstraintVerdict.SATISFIES, "repro"),),
    )
    with pytest.raises(ValueError, match="factual tier"):
        evaluate_hypothesis_matrix(facts=(repro_fact,), hypotheses=(h_repro,))

    good_hyp = Hypothesis(
        HypothesisId("hyp_good"),
        "Valid full citation",
        (Cause("c1", "full cause", (f1.fact_id, f2.fact_id)),),
        (
            FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "matches f1"),
            FactConstraintCheck(f2.fact_id, ConstraintVerdict.SATISFIES, "matches f2"),
        ),
    )
    uncited_hyp = Hypothesis(
        HypothesisId("hyp_uncited"),
        "Skips first fact",
        (Cause("c2", "partial cause", (f2.fact_id,)),),
        (FactConstraintCheck(f2.fact_id, ConstraintVerdict.SATISFIES, "matches f2"),),
    )
    unknown_hyp = Hypothesis(
        HypothesisId("hyp_hallucinated_ref"),
        "Cites nonexistent fact ID",
        (Cause("c3", "hallucinated", (FactId("fact_0000000000000000"),)),),
        (
            FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "matches f1"),
            FactConstraintCheck(f2.fact_id, ConstraintVerdict.SATISFIES, "matches f2"),
            FactConstraintCheck(
                FactId("fact_0000000000000000"), ConstraintVerdict.SATISFIES, "bogus citation"
            ),
        ),
    )
    ev = evaluate_hypothesis_matrix(facts=(f1, f2), hypotheses=(good_hyp, uncited_hyp, unknown_hyp))
    assert ev.surviving_hypotheses == (HypothesisId("hyp_good"),)
    assert ev.signal_strength_by_fact[f2.fact_id] == (1, SignalStrength.STRONG)
    by_id = {f.hypothesis_id: f for f in ev.elimination_findings}
    assert "uncited_or_unknown_fact" in by_id[HypothesisId("hyp_uncited")].issue_codes
    assert "uncited_or_unknown_fact" in by_id[HypothesisId("hyp_hallucinated_ref")].issue_codes

    elim = run_elimination_rules(facts=(f1, f2), hypotheses=(good_hyp, uncited_hyp, unknown_hyp))
    s3_rules = {
        f.rule for f in elim.findings if f.step is EliminationStep.STEP_3_CONSTRAINT_VALIDATION
    }
    assert EliminationRuleCode.UNCITED_OR_UNKNOWN_FACT in s3_rules


def test_signal_strength_thresholds_and_l4_multi_survivor_guidance() -> None:
    assert score_signal_strength(0) is SignalStrength.WEAK
    assert score_signal_strength(1) is SignalStrength.STRONG
    assert score_signal_strength(2) is SignalStrength.MODERATE
    assert score_signal_strength(3) is SignalStrength.MODERATE
    assert score_signal_strength(4) is SignalStrength.WEAK

    l4_fact = _make_fact(layer=SignalLayer.L4_KERNEL, collector="sysdiagnose", metrics={"ports": 4})
    hyps = tuple(
        Hypothesis(
            HypothesisId(f"h{i}"),
            f"Candidate {i}",
            (Cause(f"c{i}", f"cause {i}", (l4_fact.fact_id,)),),
            (FactConstraintCheck(l4_fact.fact_id, ConstraintVerdict.SATISFIES, f"fits {i}"),),
        )
        for i in (1, 2)
    )
    ev = evaluate_hypothesis_matrix(facts=(l4_fact,), hypotheses=hyps)
    assert len(ev.surviving_hypotheses) == 2
    assert ev.next_layer is None
    assert ev.recommended_tactics == (RefinementTactic.REVERIFY_PROVENANCE,)


def test_elimination_step1_and_step2_rules_and_tolerance_validation() -> None:
    ctrl_short = _make_fact(
        role="control",
        instance_id="c1",
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:01:00Z",
        metrics={"errors": 10},
    )
    var_long = _make_fact(
        role="variable",
        instance_id="v1",
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:10:00Z",
        metrics={"errors": 50},
    )
    h_mm = Hypothesis(
        HypothesisId("h_mm"),
        "Error spike",
        (Cause("c1", "error cause", (ctrl_short.fact_id, var_long.fact_id)),),
        (
            FactConstraintCheck(ctrl_short.fact_id, ConstraintVerdict.SATISFIES, "control errors"),
            FactConstraintCheck(var_long.fact_id, ConstraintVerdict.SATISFIES, "variable errors"),
        ),
    )
    rep_mm = run_elimination_rules(facts=(ctrl_short, var_long), hypotheses=(h_mm,))
    assert not rep_mm.step_passed(EliminationStep.STEP_1_FACTUAL_PARITY)
    assert any(f.rule is EliminationRuleCode.PROVENANCE_MISMATCH for f in rep_mm.findings)

    ctrl_same = _make_fact(role="control", instance_id="c1", metrics={"errors": 50})
    var_same = _make_fact(role="variable", instance_id="v1", metrics={"errors": 50})
    h_same = Hypothesis(
        HypothesisId("h_same"),
        "Shared bug",
        (Cause("c1", "same", (ctrl_same.fact_id, var_same.fact_id)),),
        (
            FactConstraintCheck(ctrl_same.fact_id, ConstraintVerdict.SATISFIES, "c"),
            FactConstraintCheck(var_same.fact_id, ConstraintVerdict.SATISFIES, "v"),
        ),
    )
    rep_sb = run_elimination_rules(facts=(ctrl_same, var_same), hypotheses=(h_same,))
    assert not rep_sb.step_passed(EliminationStep.STEP_1_FACTUAL_PARITY)
    assert any(f.rule is EliminationRuleCode.SHARED_BUG_CONTROL for f in rep_sb.findings)

    l1_strong = _make_fact(layer=SignalLayer.L1_DEFAULT, metrics={"bad_cfg": True}, summary="L1")
    l3_extra = _make_fact(
        layer=SignalLayer.L3_PROCESS, collector="heaptrack", metrics={"allocs": 100}, summary="L3"
    )
    h_winner = Hypothesis(
        HypothesisId("h_win"),
        "Config bug",
        (Cause("cfg", "bad config", (l1_strong.fact_id, l3_extra.fact_id)),),
        (
            FactConstraintCheck(l1_strong.fact_id, ConstraintVerdict.SATISFIES, "matches L1"),
            FactConstraintCheck(l3_extra.fact_id, ConstraintVerdict.SATISFIES, "matches L3"),
        ),
        origin_tactic=RefinementTactic.FORM_NEW_HYPOTHESIS,
    )
    h_loser = Hypothesis(
        HypothesisId("h_lose"),
        "Other bug",
        (Cause("other", "other", (l3_extra.fact_id,)),),
        (
            FactConstraintCheck(l1_strong.fact_id, ConstraintVerdict.CONTRADICTS, "fails L1"),
            FactConstraintCheck(l3_extra.fact_id, ConstraintVerdict.SATISFIES, "matches L3"),
        ),
    )
    rep_s2 = run_elimination_rules(facts=(l1_strong, l3_extra), hypotheses=(h_winner, h_loser))
    s2_rules = {
        f.rule for f in rep_s2.findings if f.step is EliminationStep.STEP_2_SIGNAL_AND_TACTICS
    }
    assert EliminationRuleCode.PREMATURE_NEW_HYPOTHESIS in s2_rules
    assert EliminationRuleCode.PREMATURE_LAYER_DESCENT in s2_rules

    with pytest.raises(ValueError, match="non-negative"):
        run_elimination_rules(
            facts=(l1_strong,), hypotheses=(h_winner,), numeric_relative_tolerance=-1.0
        )


def test_challenge_bundle_schema_and_distinct_model_family_enforcement() -> None:
    facts = _load_facts_jsonl(S3_FIXTURES / "latency" / "facts.jsonl")
    hyps = load_hypotheses(S3_FIXTURES / "latency" / "hypotheses.json")

    bundle_open = build_challenge_bundle(
        facts=facts, hypotheses=hyps, primary_model_family="claude"
    )
    _assert_challenge_schema(bundle_open)
    assert bundle_open["model_family"] is None
    assert bundle_open["primary_model_family"] == "claude"

    bundle_assigned = build_challenge_bundle(
        facts=facts,
        hypotheses=hyps,
        primary_model_family="claude",
        reviewer_model_family="gemini",
    )
    _assert_challenge_schema(bundle_assigned)
    assert bundle_assigned["model_family"] == "gemini"

    with pytest.raises(ValueError, match="must differ"):
        validate_reviewer_model_family("claude", "CLAUDE")

    with pytest.raises(ValueError, match="unspecified"):
        validate_reviewer_model_family("unspecified", "unspecified")

    with pytest.raises(ValueError, match="must differ"):
        build_challenge_bundle(
            facts=facts,
            hypotheses=hyps,
            primary_model_family="gemini",
            reviewer_model_family="gemini",
        )

    tampered = dict(bundle_open)
    tampered["require_distinct_model_family"] = False
    with pytest.raises(ValueError, match="header"):
        validate_challenge_bundle(tampered)

    bad_prompt = json.loads(json.dumps(bundle_open))
    bad_prompt["challenge_prompts"][0]["question"] = "   "
    with pytest.raises(ValueError, match="challenge_prompts"):
        validate_challenge_bundle(bad_prompt)

    missing_key = {k: v for k, v in bundle_open.items() if k != "model_family"}
    with pytest.raises(ValueError, match="keys"):
        validate_challenge_bundle(missing_key)


def test_premature_descent_ignores_uncited_and_padded_hypotheses() -> None:
    f_l1 = _make_fact(layer=SignalLayer.L1_DEFAULT, metrics={"m1": 1}, summary="L1")
    f_l2 = _make_fact(
        layer=SignalLayer.L2_BOUNDARY, collector="dns-capture", metrics={"m2": 2}, summary="L2"
    )
    h_omit_l2 = Hypothesis(
        HypothesisId("h_omit_l2"),
        "Omits L2 citation",
        (Cause("c1", "l1 only", (f_l1.fact_id,)),),
        (FactConstraintCheck(f_l1.fact_id, ConstraintVerdict.SATISFIES, "fits L1"),),
    )
    h_other = Hypothesis(
        HypothesisId("h_other"),
        "Fails L1",
        (Cause("c2", "l2 only", (f_l2.fact_id,)),),
        (
            FactConstraintCheck(f_l1.fact_id, ConstraintVerdict.CONTRADICTS, "fails L1"),
            FactConstraintCheck(f_l2.fact_id, ConstraintVerdict.SATISFIES, "fits L2"),
        ),
    )
    rep_omit = run_elimination_rules(facts=(f_l1, f_l2), hypotheses=(h_omit_l2, h_other))
    assert not any(f.rule is EliminationRuleCode.PREMATURE_LAYER_DESCENT for f in rep_omit.findings)

    h_padded = Hypothesis(
        HypothesisId("h_padded"),
        "Padded redundant cause",
        (
            Cause("c1", "full", (f_l1.fact_id, f_l2.fact_id)),
            Cause("c2", "redundant", (f_l1.fact_id,)),
        ),
        (
            FactConstraintCheck(f_l1.fact_id, ConstraintVerdict.SATISFIES, "fits L1"),
            FactConstraintCheck(f_l2.fact_id, ConstraintVerdict.SATISFIES, "fits L2"),
        ),
    )
    rep_pad = run_elimination_rules(facts=(f_l1, f_l2), hypotheses=(h_padded, h_other))
    assert not any(f.rule is EliminationRuleCode.PREMATURE_LAYER_DESCENT for f in rep_pad.findings)


def test_matrix_and_challenge_api_enforce_secret_backstop_and_value_free_errors(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    f1 = _make_fact(metrics={"errors": 5}, summary="clean fact")
    secret_pat = fake_secrets.github_pat
    secret_bearer = f"Bearer {fake_secrets.bearer}"
    marker = "untrusted_api_marker_771"

    with pytest.raises(UnredactedWriteError) as e_hid:
        Hypothesis(
            HypothesisId(secret_pat),
            "Clean",
            (Cause("c1", "clean", (f1.fact_id,)),),
            (FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "ok"),),
        )
    assert secret_pat not in str(e_hid.value)

    with pytest.raises(UnredactedWriteError) as e_cite:
        FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, f"saw {secret_bearer}")
    assert secret_bearer not in str(e_cite.value)

    with pytest.raises(UnredactedWriteError) as e_desc:
        Cause("c1", f"leaked {secret_pat}", (f1.fact_id,))
    assert secret_pat not in str(e_desc.value)

    with pytest.raises(ValueError, match="Duplicate") as e_dup:
        Hypothesis(
            HypothesisId(marker),
            "Dup",
            (Cause("c1", "a", (f1.fact_id,)), Cause("c1", "b", (f1.fact_id,))),
            (FactConstraintCheck(f1.fact_id, ConstraintVerdict.SATISFIES, "ok"),),
        )
    assert marker not in str(e_dup.value)

    with pytest.raises(ValueError, match="must differ") as e_same_mf:
        validate_reviewer_model_family(marker, marker)
    assert marker not in str(e_same_mf.value)

    with pytest.raises(UnredactedWriteError) as e_sec_mf:
        validate_reviewer_model_family("claude", secret_pat)
    assert secret_pat not in str(e_sec_mf.value)

    bad_fact = _make_fact(metrics={"errors": 5}, summary=f"leaked {secret_pat}")
    clean_hyp = Hypothesis(
        HypothesisId("h_ok"),
        "Clean",
        (Cause("c1", "clean", (bad_fact.fact_id,)),),
        (FactConstraintCheck(bad_fact.fact_id, ConstraintVerdict.SATISFIES, "ok"),),
    )
    with pytest.raises(UnredactedWriteError) as e_mat:
        evaluate_hypothesis_matrix(facts=(bad_fact,), hypotheses=(clean_hyp,))
    assert secret_pat not in str(e_mat.value)

    with pytest.raises(UnredactedWriteError) as e_ch:
        build_challenge_bundle(facts=(bad_fact,), hypotheses=(clean_hyp,))
    assert secret_pat not in str(e_ch.value)

    facts = _load_facts_jsonl(S3_FIXTURES / "latency" / "facts.jsonl")
    hyps = load_hypotheses(S3_FIXTURES / "latency" / "hypotheses.json")
    bundle = build_challenge_bundle(facts=facts, hypotheses=hyps, primary_model_family="claude")
    tampered = json.loads(json.dumps(bundle))
    tampered["challenge_prompts"][0]["question"] = f"Check {secret_bearer}"
    with pytest.raises(UnredactedWriteError) as e_val:
        validate_challenge_bundle(tampered)
    assert secret_bearer not in str(e_val.value)

    bad_keys = dict(bundle)
    bad_keys[marker] = "extra"
    with pytest.raises(ValueError, match="keys") as e_keys:
        validate_challenge_bundle(bad_keys)
    assert marker not in str(e_keys.value)

    missing_path = tmp_path / f"{secret_pat}.json"
    with pytest.raises(FileNotFoundError) as e_miss:
        load_hypotheses(missing_path)
    assert secret_pat not in str(e_miss.value)
