"""Deterministic Step 1 to 3 elimination rules and second-model challenge JSON export."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, Literal

from oap.verify.diff import DiffReport, WarningCode, diff_control_vs_variable
from oap.verify.investigate import (
    ConstraintVerdict,
    Hypothesis,
    HypothesisId,
    MatrixEvaluation,
    RefinementTactic,
    SignalStrength,
    _plain,
    _req_str,
    evaluate_hypothesis_matrix,
    score_signal_strength,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from oap.models import Fact, FactId

CHALLENGE_SCHEMA_VERSION = "oap.elimination_challenge.v1"
CHALLENGE_OBJECTIVE = "adversarial_elimination_only"
_SHARED_BUG = frozenset(
    {WarningCode.SHARED_BUG_ALL_NOISE, WarningCode.SHARED_BUG_FAILURE_INDICATOR}
)
_TACTICS_2_4 = frozenset(
    {
        RefinementTactic.SPLIT_COARSE,
        RefinementTactic.MERGE_FINE,
        RefinementTactic.COMBINE_COMPLEMENTARY,
    }
)
_STEP_NAMES = {
    1: "step_1_factual_parity",
    2: "step_2_signal_and_tactics",
    3: "step_3_constraint_validation",
}
_SLOT_KEYS = frozenset(
    {
        "model_family",
        "must_differ_from",
        "verdict",
        "eliminated_hypotheses",
        "missing_constraints",
        "notes",
    }
)
_CHALLENGE_PROPS: dict[str, object] = {
    "schema_version": {"const": CHALLENGE_SCHEMA_VERSION},
    "objective": {"const": CHALLENGE_OBJECTIVE},
    "primary_model_family": {"type": "string", "minLength": 1},
    "model_family": {"type": ["string", "null"]},
    "require_distinct_model_family": {"const": True},
    "reviewer_slot": {"type": "object", "required": sorted(_SLOT_KEYS)},
    "facts": {"type": "array", "minItems": 1},
    "hypotheses": {"type": "array", "minItems": 1},
    "matrix_evaluation": {"type": "object"},
    "deterministic_elimination": {"type": "object"},
    "challenge_prompts": {"type": "array", "minItems": 3},
}
CHALLENGE_BUNDLE_SCHEMA: dict[str, object] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "OAP Elimination Challenge Bundle",
    "type": "object",
    "additionalProperties": False,
    "required": list(_CHALLENGE_PROPS),
    "properties": _CHALLENGE_PROPS,
}
_PROMPTS = (
    (1, "Step 1: Check control parity, shared-bug controls, and provenance."),
    (2, "Step 2: Check weak signals, tactics 2-4 order, and layer descent."),
    (3, "Step 3: Check citations, contradictions, and strict cause necessity."),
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
    hypothesis_id: HypothesisId | None = None
    fact_ids: tuple[FactId, ...] = ()


@dataclass(frozen=True, slots=True)
class EliminationReport:
    evaluation: MatrixEvaluation
    diff_report: DiffReport | None
    findings: tuple[RuleFinding, ...]

    def step_passed(self, step: EliminationStep) -> bool:
        return not any(f.step is step and f.severity == "error" for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "diff_report": self.diff_report.to_dict() if self.diff_report is not None else None,
            "findings": [_plain(asdict(f)) for f in self.findings],
            "step_summaries": [
                {
                    "finding_count": sum(f.step is st for f in self.findings),
                    "name": _STEP_NAMES[int(st)],
                    "passed": self.step_passed(st),
                    "step": int(st),
                }
                for st in EliminationStep
            ],
        }


def _premature_descent(facts: tuple[Fact, ...], hyps: tuple[Hypothesis, ...]) -> RuleFinding | None:
    layers = sorted({f.provenance.layer for f in facts})
    for layer in layers[:-1]:
        s_ids = {f.fact_id for f in facts if f.provenance.layer <= layer}
        sat, surv = dict.fromkeys(s_ids, 0), []
        for h in hyps:
            by_fid = {c.fact_id: c for c in h.checks if c.fact_id in s_ids}
            ok = len(by_fid) == len(s_ids)
            for fid, chk in by_fid.items():
                if chk.verdict is ConstraintVerdict.SATISFIES:
                    sat[fid] += 1
                else:
                    ok = False
            if ok:
                surv.append(h.hypothesis_id)
        strong = tuple(
            fid
            for fid, n in sorted(sat.items())
            if score_signal_strength(n) is SignalStrength.STRONG
        )
        if len(surv) == 1 and strong:
            msg = f"L{int(layer)} isolated {surv[0]} via {list(strong)} before L{int(layers[-1])}"
            return RuleFinding(
                EliminationStep.STEP_2_SIGNAL_AND_TACTICS,
                EliminationRuleCode.PREMATURE_LAYER_DESCENT,
                "warning",
                msg,
                surv[0],
                strong,
            )
    return None


def run_elimination_rules(
    *,
    facts: Sequence[Fact],
    hypotheses: Sequence[Hypothesis],
    evaluation: MatrixEvaluation | None = None,
    diff_report: DiffReport | None = None,
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
) -> EliminationReport:
    """Run deterministic Step 1 to 3 adversarial elimination checks with zero LLM calls."""
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
    ev = evaluation or evaluate_hypothesis_matrix(facts=f_tup, hypotheses=h_tup)
    out: list[RuleFinding] = []
    s1, s2, s3 = EliminationStep
    rc = EliminationRuleCode
    report = diff_report
    if report is None:
        ctrls = [f for f in f_tup if f.role == "control"]
        vars_ = [f for f in f_tup if f.role == "variable"]
        if ctrls and vars_:
            report = diff_control_vs_variable(
                ctrls,
                vars_,
                numeric_relative_tolerance=numeric_relative_tolerance,
                window_duration_tolerance=window_duration_tolerance,
            )
    if report is not None:
        shared = False
        for w in report.warnings:
            is_sb = w.code in _SHARED_BUG
            shared = shared or is_sb
            code = rc.SHARED_BUG_CONTROL if is_sb else rc.PROVENANCE_MISMATCH
            out.append(RuleFinding(s1, code, "error", w.message, fact_ids=w.fact_ids))
        if not report.signals and not shared:
            out.append(RuleFinding(s1, rc.NO_HIGH_FIDELITY_SIGNALS, "warning", "No signals."))
    if all(s.strength is SignalStrength.WEAK for s in ev.signal_scores) or (
        len(ev.surviving_hypotheses) > 1 and not ev.strong_signals
    ):
        sev2: Literal["error", "warning"] = (
            "error" if len(ev.surviving_hypotheses) > 1 else "warning"
        )
        fids2 = tuple(s.fact_id for s in ev.signal_scores)
        out.append(
            RuleFinding(s2, rc.WEAK_SIGNALS_ONLY, sev2, "Weak signals only.", fact_ids=fids2)
        )
    origins = {h.origin_tactic for h in h_tup}
    if RefinementTactic.FORM_NEW_HYPOTHESIS in origins and not (origins & _TACTICS_2_4):
        sev_n: Literal["error", "warning"] = "error" if not ev.surviving_hypotheses else "warning"
        for h in h_tup:
            if h.origin_tactic is RefinementTactic.FORM_NEW_HYPOTHESIS:
                msg = f"{h.hypothesis_id} used form_new_hypothesis before tactics 2 to 4"
                out.append(
                    RuleFinding(s2, rc.PREMATURE_NEW_HYPOTHESIS, sev_n, msg, h.hypothesis_id)
                )
    if descent := _premature_descent(f_tup, h_tup):
        out.append(descent)
    for ef in ev.elimination_findings:
        for code, fids_c, lbl in (
            (rc.UNCITED_OR_UNKNOWN_FACT, ef.citation_issue_fact_ids, "citation"),
            (rc.CONTRADICTED_OR_UNEXPLAINED, ef.failed_fact_ids, "constraint"),
            (rc.INCOMPLETE_CAUSE_COVERAGE, ef.uncovered_fact_ids, "coverage"),
        ):
            if fids_c:
                msg = f"{ef.hypothesis_id}: {lbl} {list(fids_c)}"
                out.append(RuleFinding(s3, code, "error", msg, ef.hypothesis_id, fids_c))
        if ef.redundant_cause_ids:
            msg = f"{ef.hypothesis_id}: redundant causes {list(ef.redundant_cause_ids)}"
            out.append(RuleFinding(s3, rc.NON_NECESSARY_CAUSE, "error", msg, ef.hypothesis_id))
    return EliminationReport(ev, report, tuple(out))


def validate_reviewer_model_family(primary_model_family: str, reviewer_model_family: str) -> None:
    """Reject empty or identical reviewer model_family to prevent same-model concurrence."""
    p = _req_str(primary_model_family, "primary_model_family").strip().lower()
    r = _req_str(reviewer_model_family, "reviewer_model_family").strip().lower()
    if p != "unspecified" and r == p:
        raise ValueError(f"Reviewer model_family {reviewer_model_family!r} must differ from {p!r}.")


def validate_challenge_bundle(bundle: Mapping[str, object]) -> None:
    """Validate an exported challenge bundle against CHALLENGE_BUNDLE_SCHEMA."""
    if set(bundle) != set(_CHALLENGE_PROPS):
        raise ValueError(f"Challenge bundle keys {sorted(bundle)} != {sorted(_CHALLENGE_PROPS)}.")
    if (
        bundle["schema_version"] != CHALLENGE_SCHEMA_VERSION
        or bundle["objective"] != CHALLENGE_OBJECTIVE
        or bundle["require_distinct_model_family"] is not True
    ):
        raise ValueError("Challenge bundle header metadata is invalid.")
    primary = _req_str(bundle["primary_model_family"], "primary_model_family")
    mf = bundle["model_family"]
    if mf is not None:
        validate_reviewer_model_family(primary, _req_str(mf, "model_family"))
    slot = bundle["reviewer_slot"]
    if (
        not isinstance(slot, dict)
        or set(slot) != _SLOT_KEYS
        or slot["model_family"] != mf
        or slot["must_differ_from"] != primary
    ):
        raise ValueError("reviewer_slot is missing fields or inconsistent with model_family.")
    if any(not isinstance(bundle[k], list) or not bundle[k] for k in ("facts", "hypotheses")):
        raise ValueError("facts and hypotheses must be non-empty lists.")
    if any(
        not isinstance(bundle[k], dict) for k in ("matrix_evaluation", "deterministic_elimination")
    ):
        raise ValueError("matrix_evaluation and deterministic_elimination must be JSON objects.")
    prompts = bundle["challenge_prompts"]
    steps = (
        {p.get("step") for p in prompts if isinstance(p, dict)}
        if isinstance(prompts, list)
        else set()
    )
    if steps != {1, 2, 3}:
        raise ValueError("challenge_prompts must cover elimination steps 1, 2, and 3.")


def build_challenge_bundle(
    *,
    facts: Sequence[Fact],
    hypotheses: Sequence[Hypothesis],
    primary_model_family: str = "unspecified",
    reviewer_model_family: str | None = None,
    elimination_report: EliminationReport | None = None,
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
) -> dict[str, object]:
    """Export a schema-valid JSON challenge bundle for an external second model family."""
    _req_str(primary_model_family, "primary_model_family")
    if reviewer_model_family is not None:
        validate_reviewer_model_family(primary_model_family, reviewer_model_family)
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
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
        "reviewer_slot": {
            "eliminated_hypotheses": [],
            "missing_constraints": [],
            "model_family": reviewer_model_family,
            "must_differ_from": primary_model_family,
            "notes": "",
            "verdict": None,
        },
        "schema_version": CHALLENGE_SCHEMA_VERSION,
    }
    validate_challenge_bundle(bundle)
    return bundle
