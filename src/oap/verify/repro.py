"""Derivative-tier reproduction signal-parity gate."""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from oap.evidence import UnredactedWriteError, assert_fact_safe, contains_detected_secret
from oap.verify import diff as _diff
from oap.verify.investigate import _req_fids, _req_id, _req_str

if TYPE_CHECKING:
    from collections.abc import Sequence

    from oap.models import Fact, FactId, MetricValue


class ReproVerdict(StrEnum):
    VERIFIED_REPRO = "verified_repro"
    UNMATCHED_REPRO = "unmatched_repro"


@dataclass(frozen=True, slots=True)
class ReproAttempt:
    """Derivative-tier reproduction verdict gated on factual-tier strong signal parity."""

    repro_id: str
    strong_signal_key: str
    observed_value: MetricValue | None
    verdict: ReproVerdict
    reason: str
    repro_fact_ids: tuple[FactId, ...]
    factual_fact_ids: tuple[FactId, ...] = ()

    def __post_init__(self) -> None:
        _req_id(self.repro_id, "ReproAttempt.repro_id")
        _req_id(self.strong_signal_key, "ReproAttempt.strong_signal_key")
        _req_str(self.reason, "ReproAttempt.reason")
        if isinstance(self.observed_value, str) and contains_detected_secret(self.observed_value):
            raise UnredactedWriteError(
                "ReproAttempt.observed_value must not contain detected secrets."
            )
        _req_fids(self.repro_fact_ids, "ReproAttempt.repro_fact_ids")
        _req_fids(self.factual_fact_ids, "ReproAttempt.factual_fact_ids")
        if not isinstance(self.verdict, ReproVerdict):
            raise ValueError("ReproAttempt.verdict must be a ReproVerdict.")

    def to_dict(self) -> dict[str, object]:
        return {k: _diff._plain(v) for k, v in asdict(self).items()}


def _entries(facts: Sequence[Fact], key: str) -> list[tuple[Fact, MetricValue]]:
    return [(f, m[key]) for f in facts if key in (m := f.metrics_dict())]


def verify_repro_signal_parity(
    *,
    repro_facts: Sequence[Fact],
    factual_facts: Sequence[Fact],
    strong_signal_key: str,
    repro_id: str = "repro",
    control_facts: Sequence[Fact] = (),
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
) -> ReproAttempt:
    """Verify repro facts reproduce the factual tier's strong signal and provenance."""
    key = _req_id(strong_signal_key, "strong_signal_key")
    rid = _req_id(repro_id, "repro_id")
    tol = _diff._tol(numeric_relative_tolerance, "numeric_relative_tolerance")
    wtol = _diff._tol(window_duration_tolerance, "window_duration_tolerance")
    repros = tuple(repro_facts)
    if not repros or any(f.role != "repro" for f in repros):
        raise ValueError("repro_facts must be non-empty and contain only role='repro' facts.")
    if any(f.role == "repro" for f in factual_facts) or any(
        f.role != "control" for f in control_facts
    ):
        raise ValueError("factual_facts must be control/variable and control_facts role='control'.")
    v_f = tuple(f for f in factual_facts if f.role == "variable")
    c_f = (*control_facts, *(f for f in factual_facts if f.role == "control"))
    for fact in (*repros, *c_f, *v_f):
        assert_fact_safe(fact)
    f_ids = tuple(dict.fromkeys(f.fact_id for f in (*c_f, *v_f)))
    v_e, c_e, r_e = _entries(v_f, key), _entries(c_f, key), _entries(repros, key)
    if not v_e:
        raise ValueError("Factual variable facts do not contain the requested signal.")

    def _out(ok: bool, obs: MetricValue | None, msg: str, rids: tuple[FactId, ...]) -> ReproAttempt:
        v = ReproVerdict.VERIFIED_REPRO if ok else ReproVerdict.UNMATCHED_REPRO
        return ReproAttempt(rid, key, obs, v, msg, rids, f_ids)

    if not r_e:
        return _out(False, None, f"repro did not emit {key!r}", tuple(f.fact_id for f in repros))
    rids, rvals = tuple(f.fact_id for f, _ in r_e), tuple(v for _, v in r_e)
    vvals, cvals = tuple(v for _, v in v_e), tuple(v for _, v in c_e)
    vi = tuple(dict.fromkeys(f.instance_id for f, _ in v_e))
    ri = tuple(dict.fromkeys(f.instance_id for f, _ in r_e))
    ws = _diff._parity_warnings(key, v_e, r_e, vi, ri, wtol)
    errs = [w.message for w in ws if w.code is not _diff.WarningCode.TARGET_MISMATCH]
    vl = sorted({int(f.provenance.layer) for f, _ in v_e})
    rl = sorted({int(f.provenance.layer) for f, _ in r_e})
    if len(vl) != 1 or len(rl) != 1 or vl != rl:
        errs.append(f"layer mismatch for {key}: factual={vl} repro={rl}")
    if errs:
        return _out(False, rvals[0], "; ".join(errs), rids)
    if c_e:
        rep = _diff.diff_control_vs_variable(
            tuple(f for f, _ in c_e),
            tuple(f for f, _ in v_e),
            numeric_relative_tolerance=tol,
            window_duration_tolerance=wtol,
        )
        sig = next(d for d in rep.diffs if d.metric_key == key)
        if sig.classification is not _diff.SignalClassification.HIGH_FIDELITY_SIGNAL:
            return _out(False, rvals[0], f"factual {key} is {sig.classification}", rids)
    if len(vkinds := {_diff._kind(v) for v in vvals}) != 1:
        raise ValueError("Factual variable facts have mixed types for the requested signal.")
    if any(_diff._kind(v) != (vk := next(iter(vkinds))) for v in rvals):
        return _out(False, rvals[0], f"type mismatch for {key}: {list(rvals)!r}", rids)
    if vk != "num":
        if len(set(vvals)) != 1:
            return _out(False, rvals[0], f"inconsistent factual {key}: {list(vvals)!r}", rids)
        ok = all(v == vvals[0] for v in rvals) and (not cvals or vvals[0] not in cvals)
        msg = (
            f"matched {key}={vvals[0]!r}" if ok else f"observed {list(rvals)!r}, want {vvals[0]!r}"
        )
        return _out(ok, rvals[0], msg, rids)
    vmed = float(statistics.median(float(v) for v in vvals if _diff._is_num(v)))
    rnums = [float(v) for v in rvals if _diff._is_num(v)]
    ok, exp = all(_diff._within_tol(rn, vmed, tol) for rn in rnums), f"{key} ~= {vmed} ({tol:.0%})"
    if cvals:
        cnums = [float(v) for v in cvals if _diff._is_num(v)]
        cmed = float(statistics.median(cnums))
        up = vmed > cmed
        exp = f"{key} ~= {vmed} ({tol:.0%}, {'>' if up else '<'} control={cmed})"
        ok = (
            ok
            and all((rn > cmed) if up else (rn < cmed) for rn in rnums)
            and not any(_diff._within_tol(rn, cn, tol) for rn in rnums for cn in cnums)
        )
    msg = f"matched {key}={list(rvals)}" if ok else f"observed {key}={list(rvals)}, expected {exp}"
    return _out(ok, rvals[0], msg, rids)
