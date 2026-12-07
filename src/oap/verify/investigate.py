"""Hypotheses-by-fact matrix, signal strength scoring, five tactics, and multi-cause necessity."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, NewType

from oap.models import Fact, FactId, SignalLayer

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

HypothesisId = NewType("HypothesisId", str)


class ConstraintVerdict(StrEnum):
    SATISFIES = "satisfies"
    CONTRADICTS = "contradicts"
    UNEXPLAINED = "unexplained"


class SignalStrength(StrEnum):
    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"


class RefinementTactic(StrEnum):
    REVERIFY_PROVENANCE = "reverify_provenance"
    SPLIT_COARSE = "split_coarse"
    MERGE_FINE = "merge_fine"
    COMBINE_COMPLEMENTARY = "combine_complementary"
    FORM_NEW_HYPOTHESIS = "form_new_hypothesis"


OriginTactic = Literal["initial"] | RefinementTactic


class NextAction(StrEnum):
    VALIDATE_REPRO = "validate_repro"
    REFINE_HYPOTHESES = "refine_hypotheses"
    DESCEND_LAYER = "descend_layer"
    COLLECT_MORE_FACTS = "collect_more_facts"


def _plain(val: object) -> object:
    if isinstance(val, dict):
        return {k: _plain(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_plain(v) for v in val]
    if isinstance(val, StrEnum):
        return str(val)
    return int(val) if isinstance(val, int) and not isinstance(val, bool) else val


def _req_str(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _req_fids(raw: object, name: str) -> tuple[FactId, ...]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{name} must be a sequence of fact IDs.")
    out = tuple(FactId(_req_str(x, f"{name} entry")) for x in raw)
    if len(set(out)) != len(out):
        raise ValueError(f"Duplicate fact_id in {name}.")
    return out


@dataclass(frozen=True, slots=True)
class Cause:
    cause_id: str
    description: str
    explained_fact_ids: tuple[FactId, ...] = ()

    def __post_init__(self) -> None:
        _req_str(self.cause_id, "Cause.cause_id")
        _req_str(self.description, "Cause.description")
        _req_fids(self.explained_fact_ids, f"Cause({self.cause_id}).explained_fact_ids")

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Cause:
        return cls(
            _req_str(d.get("cause_id"), "cause_id"),
            _req_str(d.get("description"), "description"),
            _req_fids(d.get("explained_fact_ids", []), "explained_fact_ids"),
        )


@dataclass(frozen=True, slots=True)
class FactConstraintCheck:
    fact_id: FactId
    verdict: ConstraintVerdict
    citation: str

    def __post_init__(self) -> None:
        _req_str(self.fact_id, "FactConstraintCheck.fact_id")
        if not isinstance(self.verdict, ConstraintVerdict):
            raise ValueError("FactConstraintCheck.verdict must be a ConstraintVerdict.")
        _req_str(self.citation, "FactConstraintCheck.citation")

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> FactConstraintCheck:
        return cls(
            FactId(_req_str(d.get("fact_id"), "fact_id")),
            ConstraintVerdict(_req_str(d.get("verdict"), "verdict")),
            _req_str(d.get("citation"), "citation"),
        )


@dataclass(frozen=True, slots=True)
class Hypothesis:
    hypothesis_id: HypothesisId
    title: str
    causes: tuple[Cause, ...]
    checks: tuple[FactConstraintCheck, ...]
    origin_tactic: OriginTactic = "initial"

    def __post_init__(self) -> None:
        _req_str(self.hypothesis_id, "Hypothesis.hypothesis_id")
        _req_str(self.title, "Hypothesis.title")
        if not self.causes:
            raise ValueError("Hypothesis must name at least one Cause.")
        if self.origin_tactic != "initial" and not isinstance(self.origin_tactic, RefinementTactic):
            raise ValueError("Hypothesis.origin_tactic must be 'initial' or a RefinementTactic.")
        if len({c.cause_id for c in self.causes}) != len(self.causes) or len(
            {c.fact_id for c in self.checks}
        ) != len(self.checks):
            raise ValueError(f"Duplicate cause_id or fact_id in hypothesis {self.hypothesis_id!r}.")

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Hypothesis:
        rc, rk = d.get("causes"), d.get("checks")
        if (
            not isinstance(rc, list)
            or not isinstance(rk, list)
            or not all(isinstance(x, dict) for x in (*rc, *rk))
        ):
            raise ValueError("Hypothesis causes and checks must be lists of JSON objects.")
        o = _req_str(d.get("origin_tactic", "initial"), "origin_tactic")
        orig: OriginTactic = "initial" if o == "initial" else RefinementTactic(o)
        return cls(
            HypothesisId(_req_str(d.get("hypothesis_id"), "hypothesis_id")),
            _req_str(d.get("title"), "title"),
            tuple(Cause.from_dict(x) for x in rc),
            tuple(FactConstraintCheck.from_dict(x) for x in rk),
            orig,
        )


@dataclass(frozen=True, slots=True)
class FactSignalScore:
    fact_id: FactId
    layer: SignalLayer
    satisfying_count: int
    satisfying_hypothesis_ids: tuple[HypothesisId, ...]
    strength: SignalStrength


@dataclass(frozen=True, slots=True)
class EliminationFinding:
    hypothesis_id: HypothesisId
    eliminated: bool
    reasons: tuple[str, ...]
    citation_issue_fact_ids: tuple[FactId, ...] = ()
    failed_fact_ids: tuple[FactId, ...] = ()
    redundant_cause_ids: tuple[str, ...] = ()
    uncovered_fact_ids: tuple[FactId, ...] = ()


@dataclass(frozen=True, slots=True)
class MatrixEvaluation:
    signal_scores: tuple[FactSignalScore, ...]
    surviving_hypotheses: tuple[HypothesisId, ...]
    elimination_findings: tuple[EliminationFinding, ...]
    next_action: NextAction
    recommended_tactics: tuple[RefinementTactic, ...]
    next_layer: SignalLayer | None
    recommended_next_step: str

    @property
    def strong_signals(self) -> tuple[FactSignalScore, ...]:
        return tuple(s for s in self.signal_scores if s.strength is SignalStrength.STRONG)

    @property
    def signal_strength_by_fact(self) -> dict[FactId, tuple[int, SignalStrength]]:
        return {s.fact_id: (s.satisfying_count, s.strength) for s in self.signal_scores}

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}


def score_signal_strength(satisfying_count: int) -> SignalStrength:
    """Classify signal strength: 1=STRONG, 2..3=MODERATE, 0 or >=4=WEAK."""
    if satisfying_count == 1:
        return SignalStrength.STRONG
    return SignalStrength.MODERATE if 2 <= satisfying_count <= 3 else SignalStrength.WEAK


def _eval_row(
    hyp: Hypothesis, fids: frozenset[FactId], ordered: tuple[FactId, ...]
) -> tuple[EliminationFinding, set[FactId]]:
    cv = ConstraintVerdict
    reasons: list[str] = []
    by_fid = {c.fact_id: c for c in hyp.checks}
    unk, miss = set(by_fid) - fids, [fid for fid in ordered if fid not in by_fid]
    failed, sat, red, uncov = [], set(), [], []
    if unk:
        reasons.append(f"cites unknown fact_ids: {sorted(unk)}")
    if miss:
        reasons.append(f"fails to cite facts: {miss}")
    for fid in ordered:
        if (chk := by_fid.get(fid)) is None:
            continue
        if chk.verdict is cv.SATISFIES:
            sat.add(fid)
        else:
            failed.append(fid)
            verb = "contradicted by" if chk.verdict is cv.CONTRADICTS else "leaves unexplained"
            reasons.append(f"{verb} {fid}: {chk.citation}")
    for c in hyp.causes:
        if bad := sorted(set(c.explained_fact_ids) - fids):
            unk.update(bad)
            reasons.append(f"cause {c.cause_id!r} cites unknown fact_ids: {bad}")
        if bad_s := [fid for fid in c.explained_fact_ids if fid in fids - sat]:
            reasons.append(f"cause {c.cause_id!r} claims non-satisfied facts: {bad_s}")
    if len(hyp.causes) > 1:
        sets = [set(c.explained_fact_ids) & fids for c in hyp.causes]
        cov: set[FactId] = set().union(*sets)
        for i, c in enumerate(hyp.causes):
            if not (sets[i] - set().union(*(s for j, s in enumerate(sets) if j != i))):
                red.append(c.cause_id)
                reasons.append(f"redundant cause {c.cause_id!r} is not strictly necessary")
        if uncov := [fid for fid in ordered if fid not in cov]:
            reasons.append(f"combined causes do not cover facts: {uncov}")
    ef = EliminationFinding(
        hyp.hypothesis_id,
        bool(reasons),
        tuple(reasons),
        (*miss, *sorted(unk)),
        tuple(failed),
        tuple(red),
        tuple(uncov),
    )
    return ef, sat


def evaluate_hypothesis_matrix(
    *, facts: Sequence[Fact], hypotheses: Sequence[Hypothesis]
) -> MatrixEvaluation:
    """Score columns by signal strength and eliminate hypotheses violating constraints."""
    if not facts or not hypotheses:
        raise ValueError("At least one Fact and one Hypothesis are required.")
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
    ordered = tuple(f.fact_id for f in f_tup)
    if len(set(ordered)) != len(ordered) or len({h.hypothesis_id for h in h_tup}) != len(h_tup):
        raise ValueError("Duplicate fact_id or hypothesis_id entries in matrix input.")
    fids = frozenset(ordered)
    sat_by: dict[FactId, list[HypothesisId]] = {fid: [] for fid in ordered}
    findings, survivors = [], []
    for hyp in h_tup:
        ef, sat = _eval_row(hyp, fids, ordered)
        for fid in sat:
            sat_by[fid].append(hyp.hypothesis_id)
        findings.append(ef)
        if not ef.eliminated:
            survivors.append(hyp.hypothesis_id)
    scores = tuple(
        FactSignalScore(
            f.fact_id,
            f.provenance.layer,
            len(sat_by[f.fact_id]),
            tuple(sat_by[f.fact_id]),
            score_signal_strength(len(sat_by[f.fact_id])),
        )
        for f in f_tup
    )
    max_l = max(f.provenance.layer for f in f_tup)
    nxt = SignalLayer(int(max_l) + 1) if max_l < SignalLayer.L4_KERNEL else None
    tacs: tuple[RefinementTactic, ...] = ()
    if len(survivors) == 1:
        act, nxt = NextAction.VALIDATE_REPRO, None
        step = f"validate single surviving hypothesis {survivors[0]} with signal-parity repro"
    elif not survivors:
        act, tacs = NextAction.REFINE_HYPOTHESES, tuple(RefinementTactic)
        step = (
            f"no hypothesis fits all facts; apply 5 tactics{f' before L{int(nxt)}' if nxt else ''}"
        )
    elif nxt is not None:
        act = NextAction.DESCEND_LAYER
        step = f"{len(survivors)} hypotheses survive; descend to L{int(nxt)} for stronger signal"
    else:
        act, tacs = NextAction.COLLECT_MORE_FACTS, (RefinementTactic.REVERIFY_PROVENANCE,)
        step = f"{len(survivors)} hypotheses survive at L4; collect more control or instance facts"
    return MatrixEvaluation(scores, tuple(survivors), tuple(findings), act, tacs, nxt, step)


def load_hypotheses(path: Path) -> tuple[Hypothesis, ...]:
    """Parse and validate a JSON hypotheses file (list or {"hypotheses": [...]})."""
    if not path.is_file():
        raise FileNotFoundError(f"Hypotheses file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise ValueError(f"Malformed hypotheses JSON in {path}: {err}") from err
    items = raw.get("hypotheses") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items or not all(isinstance(x, dict) for x in items):
        raise ValueError(f"Hypotheses file {path} must contain a non-empty list of JSON objects.")
    hyps = tuple(Hypothesis.from_dict(x) for x in items)
    if len({h.hypothesis_id for h in hyps}) != len(hyps):
        raise ValueError(f"Duplicate hypothesis_id entries in {path}.")
    return hyps
