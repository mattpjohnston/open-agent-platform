"""Hypotheses-by-fact matrix, signal strength scoring, five tactics, and multi-cause necessity."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, NewType

from oap.evidence import (
    UnredactedWriteError,
    assert_fact_safe,
    contains_detected_secret,
    validate_identifier,
)
from oap.models import Fact, FactId, SignalLayer
from oap.verify.diff import _plain

if TYPE_CHECKING:
    from collections.abc import Sequence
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


def _req_str(val: object, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    if contains_detected_secret(val):
        raise UnredactedWriteError(f"{name} must not contain detected secrets.")
    return val


def _req_id(val: object, name: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"{name} must be a bounded identifier (1-64 safe chars).")
    return validate_identifier(val, name)


def _req_fids(raw: object, name: str) -> tuple[FactId, ...]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{name} must be a sequence of fact IDs.")
    out = tuple(FactId(_req_id(x, f"{name} entry")) for x in raw)
    if len(set(out)) != len(out):
        raise ValueError(f"Duplicate fact_id in {name}.")
    return out


def _req_enum[E: StrEnum](cls: type[E], raw: object, name: str) -> E:
    val = _req_str(raw, name)
    try:
        return cls(val)
    except ValueError:
        raise ValueError(f"{name} must be a valid {cls.__name__}.") from None


def _req_objs(raw: object, name: str) -> list[dict[str, object]]:
    if not isinstance(raw, list) or not all(isinstance(x, dict) for x in raw):
        raise ValueError(f"{name} must be a list of JSON objects.")
    return raw


@dataclass(frozen=True, slots=True)
class Cause:
    cause_id: str
    description: str
    explained_fact_ids: tuple[FactId, ...] = ()

    def __post_init__(self) -> None:
        _req_id(self.cause_id, "Cause.cause_id")
        _req_str(self.description, "Cause.description")
        _req_fids(self.explained_fact_ids, "Cause.explained_fact_ids")


@dataclass(frozen=True, slots=True)
class FactConstraintCheck:
    fact_id: FactId
    verdict: ConstraintVerdict
    citation: str

    def __post_init__(self) -> None:
        _req_id(self.fact_id, "FactConstraintCheck.fact_id")
        if not isinstance(self.verdict, ConstraintVerdict):
            raise ValueError("FactConstraintCheck.verdict must be a ConstraintVerdict.")
        _req_str(self.citation, "FactConstraintCheck.citation")


@dataclass(frozen=True, slots=True)
class Hypothesis:
    hypothesis_id: HypothesisId
    title: str
    causes: tuple[Cause, ...]
    checks: tuple[FactConstraintCheck, ...]
    origin_tactic: Literal["initial"] | RefinementTactic = "initial"

    def __post_init__(self) -> None:
        _req_id(self.hypothesis_id, "Hypothesis.hypothesis_id")
        _req_str(self.title, "Hypothesis.title")
        if not self.causes:
            raise ValueError("Hypothesis must name at least one Cause.")
        if self.origin_tactic != "initial" and not isinstance(self.origin_tactic, RefinementTactic):
            raise ValueError("Hypothesis.origin_tactic must be 'initial' or a RefinementTactic.")
        c_dup = len({c.cause_id for c in self.causes}) != len(self.causes)
        k_dup = len({c.fact_id for c in self.checks}) != len(self.checks)
        if c_dup or k_dup:
            raise ValueError("Duplicate cause_id or fact_id in Hypothesis.")

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Hypothesis:
        if not isinstance(d, Mapping):
            raise ValueError("Hypothesis data must be a mapping.")
        s, i = _req_str, _req_id
        o_raw = d.get("origin_tactic", "initial")
        orig: Literal["initial"] | RefinementTactic = (
            "initial" if o_raw == "initial" else _req_enum(RefinementTactic, o_raw, "origin_tactic")
        )
        cs = tuple(
            Cause(
                i(x.get("cause_id"), "cause_id"),
                s(x.get("description"), "description"),
                _req_fids(x.get("explained_fact_ids", []), "explained_fact_ids"),
            )
            for x in _req_objs(d.get("causes"), "causes")
        )
        ks = tuple(
            FactConstraintCheck(
                FactId(i(x.get("fact_id"), "fact_id")),
                _req_enum(ConstraintVerdict, x.get("verdict"), "verdict"),
                s(x.get("citation"), "citation"),
            )
            for x in _req_objs(d.get("checks"), "checks")
        )
        hid = HypothesisId(i(d.get("hypothesis_id"), "hypothesis_id"))
        return cls(hid, s(d.get("title"), "title"), cs, ks, orig)


@dataclass(frozen=True, slots=True)
class EliminationFinding:
    hypothesis_id: HypothesisId
    eliminated: bool
    reasons: tuple[str, ...]
    issue_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MatrixEvaluation:
    signal_strength_by_fact: dict[FactId, tuple[int, SignalStrength]]
    surviving_hypotheses: tuple[HypothesisId, ...]
    elimination_findings: tuple[EliminationFinding, ...]
    recommended_tactics: tuple[RefinementTactic, ...]
    next_layer: SignalLayer | None
    recommended_next_step: str

    def to_dict(self) -> dict[str, object]:
        out = {k: _plain(v) for k, v in asdict(self).items()}
        ss = self.signal_strength_by_fact.items()
        out["signal_strength_by_fact"] = {
            str(k): {"satisfying_count": n, "strength": str(s)} for k, (n, s) in ss
        }
        return out


def score_signal_strength(n: int) -> SignalStrength:
    """Classify signal strength: 1=STRONG, 2..3=MODERATE, 0 or >=4=WEAK."""
    if n == 1:
        return SignalStrength.STRONG
    return SignalStrength.MODERATE if 2 <= n <= 3 else SignalStrength.WEAK


def _eval_row(
    hyp: Hypothesis, fids: frozenset[FactId], ordered: tuple[FactId, ...]
) -> tuple[EliminationFinding, set[FactId], bool]:
    reasons, codes, failed, sat = [], [], [], set()
    by_fid = {c.fact_id: c for c in hyp.checks}
    unk, miss = set(by_fid) - fids, [fid for fid in ordered if fid not in by_fid]
    if unk:
        reasons.append(f"cites unknown fact_ids: {sorted(unk)}")
    if miss:
        reasons.append(f"fails to cite facts: {miss}")
    for fid in ordered:
        if (chk := by_fid.get(fid)) is None:
            continue
        if chk.verdict is ConstraintVerdict.SATISFIES:
            sat.add(fid)
        else:
            failed.append(fid)
            reasons.append(f"{chk.verdict} {fid}: {chk.citation}")
    for c in hyp.causes:
        if bad := sorted(set(c.explained_fact_ids) - fids):
            unk.update(bad)
            reasons.append(f"cause {c.cause_id!r} cites unknown fact_ids: {bad}")
        if bad_s := [fid for fid in c.explained_fact_ids if fid in fids - sat]:
            reasons.append(f"cause {c.cause_id!r} claims non-satisfied facts: {bad_s}")
    if cite_err := bool(unk or miss):
        codes.append("uncited_or_unknown_fact")
    if failed:
        codes.append("contradicted_or_unexplained")
    sets = [set(c.explained_fact_ids) & fids for c in hyp.causes]
    if len(hyp.causes) > 1:
        red = [
            c.cause_id
            for i, c in enumerate(hyp.causes)
            if not (sets[i] - set().union(*(s for j, s in enumerate(sets) if j != i)))
        ]
        if red:
            reasons.extend(f"redundant cause {cid!r} is not strictly necessary" for cid in red)
            codes.append("non_necessary_cause")
    if not failed and (uncov := [fid for fid in ordered if fid not in set().union(*sets)]):
        reasons.append(f"causes do not cover facts: {uncov}")
        codes.append("incomplete_cause_coverage")
    ef = EliminationFinding(hyp.hypothesis_id, bool(reasons), tuple(reasons), tuple(codes))
    return ef, sat, cite_err


def evaluate_hypothesis_matrix(
    *, facts: Sequence[Fact], hypotheses: Sequence[Hypothesis]
) -> MatrixEvaluation:
    """Score columns by signal strength and eliminate hypotheses violating constraints."""
    if not facts or not hypotheses:
        raise ValueError("At least one Fact and one Hypothesis are required.")
    f_tup, h_tup = tuple(facts), tuple(hypotheses)
    for fact in f_tup:
        assert_fact_safe(fact)
    if any(f.role == "repro" for f in f_tup):
        raise ValueError("Matrix facts must belong to the factual tier (control or variable).")
    ordered = tuple(f.fact_id for f in f_tup)
    if len(set(ordered)) != len(ordered) or len({h.hypothesis_id for h in h_tup}) != len(h_tup):
        raise ValueError("Duplicate fact_id or hypothesis_id entries in matrix input.")
    fids, counts = frozenset(ordered), dict.fromkeys(ordered, 0)
    findings, survivors = [], []
    for hyp in h_tup:
        ef, sat, cite_err = _eval_row(hyp, fids, ordered)
        if not cite_err:
            for fid in sat:
                counts[fid] += 1
        findings.append(ef)
        if not ef.eliminated:
            survivors.append(hyp.hypothesis_id)
    strength = {fid: (n, score_signal_strength(n)) for fid, n in counts.items()}
    max_l = max(f.provenance.layer for f in f_tup)
    nxt = SignalLayer(int(max_l) + 1) if max_l < SignalLayer.L4_KERNEL else None
    tacs: tuple[RefinementTactic, ...] = ()
    if len(survivors) == 1:
        nxt, step = None, f"validate {survivors[0]} with signal-parity repro"
    elif not survivors:
        tacs = tuple(RefinementTactic)
        step = f"apply 5 tactics{f' before L{int(nxt)}' if nxt else ''}"
    elif nxt is not None:
        step = f"{len(survivors)} survive; descend to L{int(nxt)}"
    else:
        tacs = (RefinementTactic.REVERIFY_PROVENANCE,)
        step = f"{len(survivors)} survive at L4; collect more facts"
    return MatrixEvaluation(strength, tuple(survivors), tuple(findings), tacs, nxt, step)


def load_hypotheses(path: Path) -> tuple[Hypothesis, ...]:
    """Parse and validate a JSON hypotheses file (list or {"hypotheses": [...]})."""
    try:
        is_file = path.is_file()
    except OSError:
        is_file = False
    if not is_file:
        raise FileNotFoundError("Hypotheses file not found.")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Malformed or unreadable hypotheses JSON.") from None
    items = raw.get("hypotheses") if isinstance(raw, dict) else raw
    hyps = tuple(Hypothesis.from_dict(x) for x in _req_objs(items, "hypotheses"))
    if not hyps or len({h.hypothesis_id for h in hyps}) != len(hyps):
        raise ValueError("Hypotheses must be non-empty with unique IDs.")
    return hyps
