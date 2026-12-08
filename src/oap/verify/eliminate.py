"""Deterministic Step 1 to 3 elimination rules and second-model challenge JSON export."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, Literal

from oap.evidence import UnredactedWriteError, assert_fact_safe, contains_detected_secret
from oap.verify import diff as _diff
from oap.verify import investigate as _inv

if TYPE_CHECKING:
    from collections.abc import Sequence

    from oap.models import Fact, FactId

CHALLENGE_SCHEMA_VERSION = "oap.elimination_challenge.v1"
CHALLENGE_OBJECTIVE = "adversarial_elimination_only"
_SB = {_diff.WarningCode.SHARED_BUG_ALL_NOISE, _diff.WarningCode.SHARED_BUG_FAILURE_INDICATOR}
_RT = _inv.RefinementTactic
_T24 = {_RT.SPLIT_COARSE, _RT.MERGE_FINE, _RT.COMBINE_COMPLEMENTARY}
_PROMPTS = (
    (1, "Step 1: Check control parity, shared-bug controls, and provenance."),
    (2, "Step 2: Check weak signals, tactics 2-4 order, and layer descent."),
    (3, "Step 3: Check citations, contradictions, and strict cause necessity."),
)
_KEYS = (
    {"schema_version", "objective", "primary_model_family", "model_family"}
    | {"require_distinct_model_family", "facts", "hypotheses"}
    | {"matrix_evaluation", "deterministic_elimination", "challenge_prompts"}
)


class EliminationStep(IntEnum):
    STEP_1_FACTUAL_PARITY = 1
    STEP_2_SIGNAL_AND_TACTICS = 2
    STEP_3_CONSTRAINT_VALIDATION = 3


class EliminationRuleCode(StrEnum):
    PROVENANCE_MISMATCH = "provenance_mismatch"
    SHARED_BUG_CONTROL = "shared_bug_control"
    NO_HIGH_FIDELITY_SIGNALS = "no_high_fidelity_signals"
    WEAK_SIGNALS_ONLY = "weak_signals_only"
    PREMATURE_NEW_HYPOTHESIS = "premature_new_hypothesis"
    PREMATURE_LAYER_DESCENT = "premature_layer_descent"
    UNCITED_OR_UNKNOWN_FACT = "uncited_or_unknown_fact"
    CONTRADICTED_OR_UNEXPLAINED = "contradicted_or_unexplained"
    NON_NECESSARY_CAUSE = "non_necessary_cause"
    INCOMPLETE_CAUSE_COVERAGE = "incomplete_cause_coverage"


@dataclass(frozen=True, slots=True)
class RuleFinding:
    step: EliminationStep
    rule: EliminationRuleCode
    severity: Literal["error", "warning"]
    message: str
    hypothesis_id: _inv.HypothesisId | None = None
    fact_ids: tuple[FactId, ...] = ()


@dataclass(frozen=True, slots=True)
class EliminationReport:
    evaluation: _inv.MatrixEvaluation
    diff_report: _diff.DiffReport | None
    findings: tuple[RuleFinding, ...]

    def step_passed(self, step: EliminationStep) -> bool:
        return not any(f.step is step and f.severity == "error" for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        fs = self.findings
        sums = [
            {
                "finding_count": sum(f.step is s for f in fs),
                "name": s.name.lower(),
                "passed": self.step_passed(s),
                "step": int(s),
            }
            for s in EliminationStep
        ]
        return {
            "diff_report": self.diff_report.to_dict() if self.diff_report is not None else None,
            "findings": [_diff._plain(asdict(f)) for f in fs],
            "step_summaries": sums,
        }


def _premature_descent(
    facts: tuple[Fact, ...], hyps: tuple[_inv.Hypothesis, ...], ev: _inv.MatrixEvaluation
) -> RuleFinding | None:
    layers = sorted({f.provenance.layer for f in facts})
    sv, ss = _inv.ConstraintVerdict.SATISFIES, _inv.SignalStrength.STRONG
    bad_c, bad_n = set[_inv.HypothesisId](), set[_inv.HypothesisId]()
    for ef in ev.elimination_findings:
        if "uncited_or_unknown_fact" in ef.issue_codes:
            bad_c.add(ef.hypothesis_id)
        if "non_necessary_cause" in ef.issue_codes:
            bad_n.add(ef.hypothesis_id)
    valid_hyps = tuple(h for h in hyps if h.hypothesis_id not in bad_c)
    for layer in layers[:-1]:
        sids = {f.fact_id for f in facts if f.provenance.layer <= layer}
        sat = {
            k: sum(c.verdict is sv for h in valid_hyps for c in h.checks if c.fact_id == k)
            for k in sids
        }
        surv = [
            h.hypothesis_id
            for h in valid_hyps
            if h.hypothesis_id not in bad_n
            and {c.fact_id for c in h.checks if c.verdict is sv and c.fact_id in sids} == sids
        ]
        strong = tuple(k for k, n in sorted(sat.items()) if _inv.score_signal_strength(n) is ss)
        if len(surv) == 1 and strong:
            msg = f"L{int(layer)} isolated {surv[0]} via {list(strong)} before L{int(layers[-1])}"
            s2, rc = EliminationStep.STEP_2_SIGNAL_AND_TACTICS, EliminationRuleCode
            return RuleFinding(s2, rc.PREMATURE_LAYER_DESCENT, "warning", msg, surv[0], strong)
    return None


def run_elimination_rules(
    *,
    facts: Sequence[Fact],
    hypotheses: Sequence[_inv.Hypothesis],
    evaluation: _inv.MatrixEvaluation | None = None,
    diff_report: _diff.DiffReport | None = None,
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
) -> EliminationReport:
    """Run deterministic Step 1 to 3 adversarial elimination checks with zero LLM calls."""
    ntol = _diff._tol(numeric_relative_tolerance, "numeric_relative_tolerance")
    wtol = _diff._tol(window_duration_tolerance, "window_duration_tolerance")
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
    if evaluation is not None:
        for fact in f_tup:
            assert_fact_safe(fact)
    ev = evaluation or _inv.evaluate_hypothesis_matrix(facts=f_tup, hypotheses=h_tup)
    out: list[RuleFinding] = []
    s1, s2, s3 = EliminationStep
    rc, rf = EliminationRuleCode, RuleFinding
    rep = diff_report
    if rep is None:
        ctrls = [f for f in f_tup if f.role == "control"]
        vars_ = [f for f in f_tup if f.role == "variable"]
        if ctrls and vars_:
            rep = _diff.diff_control_vs_variable(
                ctrls, vars_, numeric_relative_tolerance=ntol, window_duration_tolerance=wtol
            )
    if rep is not None:
        shared = False
        for w in rep.warnings:
            is_sb = w.code in _SB
            shared = shared or is_sb
            c = rc.SHARED_BUG_CONTROL if is_sb else rc.PROVENANCE_MISMATCH
            out.append(rf(s1, c, "error", w.message, fact_ids=w.fact_ids))
        if not rep.signals and not shared:
            out.append(rf(s1, rc.NO_HIGH_FIDELITY_SIGNALS, "warning", "No signals."))
    scores = ev.signal_strength_by_fact
    has_strong = any(st is _inv.SignalStrength.STRONG for _, st in scores.values())
    all_weak = all(st is _inv.SignalStrength.WEAK for _, st in scores.values())
    if all_weak or (len(ev.surviving_hypotheses) > 1 and not has_strong):
        sev2: Literal["error", "warning"] = (
            "error" if len(ev.surviving_hypotheses) > 1 else "warning"
        )
        out.append(rf(s2, rc.WEAK_SIGNALS_ONLY, sev2, "Weak signals only.", fact_ids=tuple(scores)))
    origins = {h.origin_tactic for h in h_tup}
    if _RT.FORM_NEW_HYPOTHESIS in origins and not (origins & _T24):
        sevn: Literal["error", "warning"] = "error" if not ev.surviving_hypotheses else "warning"
        for h in h_tup:
            if h.origin_tactic is _RT.FORM_NEW_HYPOTHESIS:
                msg = f"{h.hypothesis_id} skipped tactics 2-4"
                out.append(rf(s2, rc.PREMATURE_NEW_HYPOTHESIS, sevn, msg, h.hypothesis_id))
    if descent := _premature_descent(f_tup, h_tup, ev):
        out.append(descent)
    for ef in ev.elimination_findings:
        msg = f"{ef.hypothesis_id}: {'; '.join(ef.reasons)}"
        out.extend(rf(s3, rc(code), "error", msg, ef.hypothesis_id) for code in ef.issue_codes)
    return EliminationReport(ev, rep, tuple(out))


def validate_reviewer_model_family(primary_model_family: str, reviewer_model_family: str) -> None:
    """Reject empty, unspecified, secret-bearing, or identical reviewer model_family."""
    p = _inv._req_id(primary_model_family, "primary_model_family").lower()
    r = _inv._req_id(reviewer_model_family, "reviewer_model_family").lower()
    if r == "unspecified":
        raise ValueError("Reviewer model_family must be concrete, not 'unspecified'.")
    if p != "unspecified" and r == p:
        raise ValueError("Reviewer model_family must differ from primary_model_family.")


def validate_challenge_bundle(bundle: Mapping[str, object]) -> None:
    """Validate an exported elimination challenge bundle contract."""
    if not isinstance(bundle, Mapping):
        raise ValueError("Challenge bundle must be a mapping.")
    if set(bundle) != _KEYS:
        raise ValueError("Challenge bundle keys do not match the required schema.")
    if (
        bundle["schema_version"] != CHALLENGE_SCHEMA_VERSION
        or bundle["objective"] != CHALLENGE_OBJECTIVE
        or bundle["require_distinct_model_family"] is not True
    ):
        raise ValueError("Challenge bundle header metadata is invalid.")
    primary = _inv._req_id(bundle["primary_model_family"], "primary_model_family")
    if (mf := bundle["model_family"]) is not None:
        validate_reviewer_model_family(primary, _inv._req_id(mf, "model_family"))
    bad_l = any(not isinstance(bundle[k], list) or not bundle[k] for k in ("facts", "hypotheses"))
    bad_d = any(
        not isinstance(bundle[k], dict) for k in ("matrix_evaluation", "deterministic_elimination")
    )
    if bad_l or bad_d:
        raise ValueError("Invalid facts, hypotheses, or evaluation payload types.")
    ps = bundle["challenge_prompts"]
    ok_p = isinstance(ps, list) and all(
        isinstance(p, dict)
        and type(p.get("step")) is int
        and isinstance(p.get("question"), str)
        and bool(p["question"].strip())
        for p in ps
    )
    if not ok_p or not isinstance(ps, list) or {p["step"] for p in ps} != {1, 2, 3}:
        raise ValueError("challenge_prompts must cover steps 1, 2, and 3 with non-empty questions.")
    try:
        encoded = json.dumps(dict(bundle), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        raise ValueError("Challenge bundle must be JSON-serializable.") from None
    if contains_detected_secret(encoded):
        raise UnredactedWriteError("Challenge bundle must not contain detected secrets.")


def build_challenge_bundle(
    *,
    facts: Sequence[Fact],
    hypotheses: Sequence[_inv.Hypothesis],
    primary_model_family: str = "unspecified",
    reviewer_model_family: str | None = None,
    elimination_report: EliminationReport | None = None,
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
) -> dict[str, object]:
    """Export a schema-valid JSON challenge bundle for an external second model family."""
    _inv._req_id(primary_model_family, "primary_model_family")
    if reviewer_model_family is not None:
        validate_reviewer_model_family(primary_model_family, reviewer_model_family)
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
    for fact in f_tup:
        assert_fact_safe(fact)
    elim = elimination_report or run_elimination_rules(
        facts=f_tup,
        hypotheses=h_tup,
        numeric_relative_tolerance=numeric_relative_tolerance,
        window_duration_tolerance=window_duration_tolerance,
    )
    bundle: dict[str, object] = {
        "challenge_prompts": [{"question": q, "step": st} for st, q in _PROMPTS],
        "deterministic_elimination": elim.to_dict(),
        "facts": [f.to_dict() for f in f_tup],
        "hypotheses": [h.to_dict() for h in h_tup],
        "matrix_evaluation": elim.evaluation.to_dict(),
        "model_family": reviewer_model_family,
        "objective": CHALLENGE_OBJECTIVE,
        "primary_model_family": primary_model_family,
        "require_distinct_model_family": True,
        "schema_version": CHALLENGE_SCHEMA_VERSION,
    }
    validate_challenge_bundle(bundle)
    return bundle
