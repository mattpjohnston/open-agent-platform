"""Derivative-tier reproduction signal-parity gate."""

from __future__ import annotations

import math
import statistics
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, TypeIs

from oap.verify.investigate import _plain, _req_str

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from oap.models import Fact, FactId, MetricValue


class ReproVerdict(StrEnum):
    VERIFIED_REPRO = "verified_repro"
    UNMATCHED_REPRO = "unmatched_repro"


def _is_num(v: MetricValue) -> TypeIs[int | float]:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _kind(v: MetricValue) -> Literal["bool", "num", "str"]:
    return "bool" if isinstance(v, bool) else "num" if isinstance(v, (int, float)) else "str"


def _within(val: float, ref: float, tol: float) -> bool:
    if ref == 0.0:
        return val == 0.0
    return abs(val - ref) <= abs(ref) * tol + 1e-12 * max(1.0, abs(ref))


def _finite(v: float, name: str, *, non_neg: bool = False) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        raise ValueError(f"{name} must be a finite number.")
    if non_neg and float(v) < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number.")
    return float(v)


def _vals(facts: Sequence[Fact], key: str) -> tuple[MetricValue, ...]:
    return tuple(m[key] for f in facts if key in (m := f.metrics_dict()))


@dataclass(frozen=True, slots=True)
class ReproAttempt:
    """Derivative-tier reproduction verdict gated on factual-tier strong signal parity."""

    repro_id: str
    description: str
    strong_signal_key: str
    observed_value: MetricValue | None
    observed_values: tuple[MetricValue, ...]
    expected_description: str
    verdict: ReproVerdict
    reason: str
    repro_fact_ids: tuple[FactId, ...]
    factual_fact_ids: tuple[FactId, ...] = ()

    def __post_init__(self) -> None:
        for name in ("repro_id", "strong_signal_key", "expected_description", "reason"):
            _req_str(getattr(self, name), f"ReproAttempt.{name}")
        if not isinstance(self.verdict, ReproVerdict):
            raise ValueError("ReproAttempt.verdict must be a ReproVerdict.")

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}


def _check_factual(
    key: str,
    r_vals: tuple[MetricValue, ...],
    v_vals: tuple[MetricValue, ...],
    c_vals: tuple[MetricValue, ...],
    tol: float,
) -> tuple[bool, str, str]:
    v_kinds = {_kind(v) for v in v_vals}
    if len(v_kinds) != 1:
        raise ValueError(f"Factual variable facts have mixed types for {key!r}.")
    vk = next(iter(v_kinds))
    if any(_kind(v) != vk for v in r_vals):
        return False, f"factual {key} type={vk}", f"type mismatch for {key}: {list(r_vals)!r}"
    if vk != "num":
        if len(set(v_vals)) != 1:
            return False, f"consistent {key}", f"inconsistent factual {key}: {list(v_vals)!r}"
        tgt, exp = v_vals[0], f"{key} == {v_vals[0]!r}"
        if c_vals and tgt in c_vals:
            return False, exp, f"factual {key}={tgt!r} matches control; not a signal"
        ok = all(v == tgt for v in r_vals)
        return ok, exp, (f"repro matched {exp}" if ok else f"observed {list(r_vals)!r}, want {exp}")
    v_med = float(statistics.median(float(v) for v in v_vals if _is_num(v)))
    r_nums = [float(v) for v in r_vals if _is_num(v)]
    if c_vals:
        if any(_kind(v) != "num" for v in c_vals):
            raise ValueError(f"Control facts have non-numeric values for {key!r}.")
        c_nums = [float(v) for v in c_vals if _is_num(v)]
        c_med = float(statistics.median(c_nums))
        if _within(v_med, c_med, tol):
            return False, f"diverge from {c_med}", f"factual {v_med} matches control {c_med}"
        rising = v_med > c_med
        exp = f"{key} {'>' if rising else '<'} control_median={c_med} (factual_median={v_med})"
        ok = (
            all((rn > c_med) if rising else (rn < c_med) for rn in r_nums)
            and all(not _within(rn, c_med, tol) for rn in r_nums)
            and not any(_within(rn, cn, tol) for rn in r_nums for cn in c_nums)
        )
        msg = (
            f"repro matched {key}={list(r_vals)}"
            if ok
            else f"signal mismatch: observed {key}={list(r_vals)}, expected {exp}"
        )
        return ok, exp, msg
    exp = f"{key} ~= {v_med} (tol={tol:.0%})"
    ok = all(_within(rn, v_med, tol) for rn in r_nums)
    msg = (
        f"repro matched {key}={list(r_vals)}"
        if ok
        else f"signal mismatch: observed {key}={list(r_vals)}, expected {exp}"
    )
    return ok, exp, msg


def _match_value(v: MetricValue, target: MetricValue, tol: float) -> bool:
    if _kind(v) != _kind(target):
        return False
    return _within(float(v), float(target), tol) if _is_num(v) and _is_num(target) else v == target


def verify_repro_signal_parity(
    *,
    repro_facts: Sequence[Fact],
    strong_signal_key: str,
    repro_id: str = "repro",
    description: str = "",
    factual_facts: Sequence[Fact] = (),
    control_facts: Sequence[Fact] = (),
    expected_predicate: Callable[[MetricValue], bool] | None = None,
    expected_value: MetricValue | None = None,
    min_value: float | None = None,
    expected_description: str | None = None,
    numeric_relative_tolerance: float = 0.10,
) -> ReproAttempt:
    """Verify that derivative repro facts reproduce the factual tier's strong signal."""
    key = _req_str(strong_signal_key, "strong_signal_key")
    _req_str(repro_id, "repro_id")
    tol = _finite(numeric_relative_tolerance, "numeric_relative_tolerance", non_neg=True)
    lo = _finite(min_value, "min_value") if min_value is not None else None
    repros = tuple(repro_facts)
    if not repros or any(f.role != "repro" for f in repros):
        raise ValueError("repro_facts must be non-empty and contain only role='repro' facts.")
    if any(f.role == "repro" for f in factual_facts) or any(
        f.role != "control" for f in control_facts
    ):
        raise ValueError("factual_facts must be control/variable and control_facts role='control'.")
    v_facts = tuple(f for f in factual_facts if f.role == "variable")
    c_facts = (*control_facts, *(f for f in factual_facts if f.role == "control"))
    f_ids = tuple(dict.fromkeys(f.fact_id for f in (*c_facts, *v_facts)))
    v_vals, c_vals = _vals(v_facts, key), _vals(c_facts, key)
    if (v_facts or c_facts) and not v_vals:
        raise ValueError(f"Factual variable facts do not contain signal {key!r}.")
    matched = [(f.fact_id, m[key]) for f in repros if key in (m := f.metrics_dict())]
    if not matched:
        return ReproAttempt(
            repro_id,
            description,
            key,
            None,
            (),
            expected_description or f"presence of {key}",
            ReproVerdict.UNMATCHED_REPRO,
            f"repro did not emit factual strong signal {key!r}",
            tuple(f.fact_id for f in repros),
            f_ids,
        )
    m_fids, m_vals = tuple(fid for fid, _ in matched), tuple(v for _, v in matched)
    checks: list[tuple[bool, str, str]] = []
    if v_vals:
        checks.append(_check_factual(key, m_vals, v_vals, c_vals, tol))
    if expected_value is not None:
        ok = all(_match_value(v, expected_value, tol) for v in m_vals)
        checks.append((ok, f"{key} == {expected_value!r}", f"observed {list(m_vals)!r}"))
    if lo is not None:
        ok = all(_is_num(v) and float(v) >= lo for v in m_vals)
        checks.append((ok, f"{key} >= {lo}", f"observed {list(m_vals)!r}"))
    if expected_predicate is not None:
        exp_p = expected_description or f"predicate({key})"
        ok = all(expected_predicate(v) for v in m_vals)
        checks.append((ok, exp_p, f"{'matched' if ok else 'rejected'} {list(m_vals)!r}"))
    if not checks:
        ok = all(
            v is True
            if isinstance(v, bool)
            else (float(v) > 0.0 if _is_num(v) else bool(v.strip()))
            for v in m_vals
        )
        checks.append((ok, f"active {key}", f"{'active' if ok else 'inactive'} {list(m_vals)!r}"))
    passed = all(ok for ok, _, _ in checks)
    exp_text = expected_description or "; ".join(exp for _, exp, _ in checks)
    reason = "; ".join([m for ok, _, m in checks if not ok] or [m for _, _, m in checks])
    verdict = ReproVerdict.VERIFIED_REPRO if passed else ReproVerdict.UNMATCHED_REPRO
    return ReproAttempt(
        repro_id, description, key, m_vals[0], m_vals, exp_text, verdict, reason, m_fids, f_ids
    )
