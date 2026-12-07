"""Control-versus-variable arithmetic signal diffing with provenance parity checks."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, TypeIs

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from oap.models import Fact, FactId, MetricValue, Provenance, SignalLayer

    FailureIndicator = Callable[[MetricValue], bool]


class SignalClassification(StrEnum):
    HIGH_FIDELITY_SIGNAL = "high_fidelity_signal"
    NOISE = "noise"
    INCONCLUSIVE = "inconclusive"


class WarningCode(StrEnum):
    MISSING_SIDE = "missing_side"
    MISSING_INSTANCE = "missing_instance"
    DUPLICATE_INSTANCE = "duplicate_instance"
    COLLECTOR_MISMATCH = "collector_mismatch"
    TOOL_VERSION_MISMATCH = "tool_version_mismatch"
    TARGET_MISMATCH = "target_mismatch"
    WINDOW_DURATION_MISMATCH = "window_duration_mismatch"
    TYPE_MISMATCH = "type_mismatch"
    SHARED_BUG_ALL_NOISE = "shared_bug_all_noise"
    SHARED_BUG_FAILURE_INDICATOR = "shared_bug_failure_indicator"


def _plain(val: object) -> object:
    if isinstance(val, dict):
        return {k: _plain(v) for k, v in val.items()}
    if isinstance(val, tuple):
        return [_plain(v) for v in val]
    if isinstance(val, StrEnum):
        return str(val)
    return int(val) if isinstance(val, int) and not isinstance(val, bool) else val


@dataclass(frozen=True, slots=True)
class DiffWarning:
    code: WarningCode
    message: str
    metric_key: str | None = None
    fact_ids: tuple[FactId, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}


@dataclass(frozen=True, slots=True)
class SignalDiff:
    metric_key: str
    layer: SignalLayer
    control_value: MetricValue | None
    control_values: tuple[MetricValue, ...]
    variable_values: tuple[MetricValue, ...]
    classification: SignalClassification
    delta_summary: str
    control_fact_ids: tuple[FactId, ...]
    variable_fact_ids: tuple[FactId, ...]
    variable_median: float | None = None
    delta: float | None = None
    ratio: float | None = None
    warnings: tuple[DiffWarning, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {k: _plain(v) for k, v in asdict(self).items()}


@dataclass(frozen=True, slots=True)
class DiffReport:
    diffs: tuple[SignalDiff, ...]
    warnings: tuple[DiffWarning, ...]
    control_fact_ids: tuple[FactId, ...]
    variable_fact_ids: tuple[FactId, ...]
    control_instance_ids: tuple[str, ...]
    variable_instance_ids: tuple[str, ...]

    def _by(self, cls: SignalClassification) -> tuple[SignalDiff, ...]:
        return tuple(d for d in self.diffs if d.classification is cls)

    @property
    def signals(self) -> tuple[SignalDiff, ...]:
        return self._by(SignalClassification.HIGH_FIDELITY_SIGNAL)

    @property
    def noise(self) -> tuple[SignalDiff, ...]:
        return self._by(SignalClassification.NOISE)

    @property
    def inconclusive(self) -> tuple[SignalDiff, ...]:
        return self._by(SignalClassification.INCONCLUSIVE)

    def to_dict(self) -> dict[str, object]:
        base = {k: _plain(v) for k, v in asdict(self).items()}
        base["summary"] = {
            "high_fidelity_signal": len(self.signals),
            "inconclusive": len(self.inconclusive),
            "noise": len(self.noise),
            "total_metrics": len(self.diffs),
            "warning_count": len(self.warnings),
        }
        return base


def _tol(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a non-negative finite number.")
    if (num := float(value)) < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number.")
    return num


def _is_num(value: MetricValue) -> TypeIs[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _kind(v: MetricValue) -> Literal["bool", "num", "str"]:
    return "bool" if isinstance(v, bool) else "num" if isinstance(v, (int, float)) else "str"


def _within_tol(val: float, ref: float, tol: float) -> bool:
    if ref == 0.0:
        return val == 0.0
    return abs(val - ref) <= abs(ref) * tol + 1e-12 * max(1.0, abs(ref))


def _duration_s(p: Provenance) -> float:
    t0, t1 = datetime.fromisoformat(p.window_start), datetime.fromisoformat(p.window_end)
    return (t1 - t0).total_seconds()


def _index_metrics(facts: Sequence[Fact]) -> dict[str, list[tuple[Fact, MetricValue]]]:
    out: dict[str, list[tuple[Fact, MetricValue]]] = defaultdict(list)
    for fact in facts:
        for key, value in fact.metrics:
            out[key].append((fact, value))
    return out


_PROV_FIELDS: tuple[tuple[WarningCode, str], ...] = (
    (WarningCode.COLLECTOR_MISMATCH, "collector"),
    (WarningCode.TOOL_VERSION_MISMATCH, "tool_version"),
    (WarningCode.TARGET_MISMATCH, "target"),
)


def _parity_warnings(
    key: str,
    c_entries: list[tuple[Fact, MetricValue]],
    v_entries: list[tuple[Fact, MetricValue]],
    c_inst: tuple[str, ...],
    v_inst: tuple[str, ...],
    win_tol: float,
) -> tuple[DiffWarning, ...]:
    ids = tuple(f.fact_id for f, _ in (*c_entries, *v_entries))
    out: list[DiffWarning] = []
    for side, entries, exp in (("control", c_entries, c_inst), ("variable", v_entries, v_inst)):
        counts = Counter(f.instance_id for f, _ in entries)
        if missing := [i for i in exp if i not in counts]:
            msg = f"metric {key} missing from {side} instances {missing}"
            out.append(DiffWarning(WarningCode.MISSING_INSTANCE, msg, key, ids))
        if dups := sorted(i for i, n in counts.items() if n > 1):
            msg = f"duplicate {side} facts for {key} on instances {dups}"
            out.append(DiffWarning(WarningCode.DUPLICATE_INSTANCE, msg, key, ids))
    for code, field in _PROV_FIELDS:
        c_set = sorted({str(getattr(f.provenance, field)) for f, _ in c_entries})
        v_set = sorted({str(getattr(f.provenance, field)) for f, _ in v_entries})
        if len(c_set) != 1 or len(v_set) != 1 or c_set != v_set:
            msg = f"{field} mismatch for {key}: control={c_set} variable={v_set}"
            out.append(DiffWarning(code, msg, key, ids))
    c_durs = [_duration_s(f.provenance) for f, _ in c_entries]
    v_durs = [_duration_s(f.provenance) for f, _ in v_entries]
    c_med = float(statistics.median(c_durs))
    if any(not _within_tol(d, c_med, win_tol) for d in (*c_durs, *v_durs)):
        cs, vs = [round(d, 3) for d in c_durs], [round(d, 3) for d in v_durs]
        msg = f"window duration mismatch for {key}: control_s={cs} variable_s={vs}"
        out.append(DiffWarning(WarningCode.WINDOW_DURATION_MISMATCH, msg, key, ids))
    return tuple(out)


def _diff_metric(
    key: str,
    c_entries: list[tuple[Fact, MetricValue]],
    v_entries: list[tuple[Fact, MetricValue]],
    c_inst: tuple[str, ...],
    v_inst: tuple[str, ...],
    num_tol: float,
    win_tol: float,
) -> SignalDiff:
    c_ids, v_ids = tuple(f.fact_id for f, _ in c_entries), tuple(f.fact_id for f, _ in v_entries)
    c_vals, v_vals = tuple(v for _, v in c_entries), tuple(v for _, v in v_entries)
    layer = v_entries[0][0].provenance.layer if v_entries else c_entries[0][0].provenance.layer
    all_ids = (*c_ids, *v_ids)

    def _inc(ws: tuple[DiffWarning, ...]) -> SignalDiff:
        c0, msg = (c_vals[0] if c_vals else None), "; ".join(w.message for w in ws)
        cls = SignalClassification.INCONCLUSIVE
        return SignalDiff(key, layer, c0, c_vals, v_vals, cls, msg, c_ids, v_ids, warnings=ws)

    if not c_entries or not v_entries:
        side = "control" if not c_entries else "variable"
        return _inc(
            (
                DiffWarning(
                    WarningCode.MISSING_SIDE, f"metric {key} is missing from {side}", key, all_ids
                ),
            )
        )
    if ws := _parity_warnings(key, c_entries, v_entries, c_inst, v_inst, win_tol):
        return _inc(ws)
    if len(kinds := {_kind(v) for v in (*c_vals, *v_vals)}) != 1:
        msg = f"metric type mismatch for {key}: kinds={sorted(kinds)}"
        return _inc((DiffWarning(WarningCode.TYPE_MISMATCH, msg, key, all_ids),))

    if next(iter(kinds)) == "num":
        c_nums = [float(v) for v in c_vals if _is_num(v)]
        v_nums = [float(v) for v in v_vals if _is_num(v)]
        c_med, v_med = float(statistics.median(c_nums)), float(statistics.median(v_nums))
        v_r = round(v_med, 6)
        c_val: MetricValue = (
            c_vals[0]
            if len(c_vals) == 1
            else int(c_med)
            if c_med.is_integer() and all(type(v) is int for v in c_vals)
            else round(c_med, 6)
        )
        delta, ratio = round(v_med - c_med, 6), (round(v_med / c_med, 6) if c_med != 0.0 else None)
        matches_ctrl = any(_within_tol(vn, cn, num_tol) for vn in v_nums for cn in c_nums)
        outside = all(not _within_tol(vn, c_med, num_tol) for vn in v_nums)
        same_dir = all(vn > c_med for vn in v_nums) or all(vn < c_med for vn in v_nums)
        if outside and same_dir and not matches_ctrl:
            r_txt = f"{ratio:.2f}x" if ratio is not None else f"0 -> {v_r}"
            cls = SignalClassification.HIGH_FIDELITY_SIGNAL
            summary = f"control_median={c_val} variable={list(v_vals)} ({r_txt})"
        else:
            cls = SignalClassification.NOISE
            why = (
                "within tolerance"
                if not outside
                else ("matches control instance" if matches_ctrl else "inconsistent direction")
            )
            summary = f"{why}: control_median={c_val} variable={list(v_vals)}"
        return SignalDiff(
            key, layer, c_val, c_vals, v_vals, cls, summary, c_ids, v_ids, v_r, delta, ratio
        )

    c_val = c_vals[0]
    if len(set(c_vals)) == 1 and len(set(v_vals)) == 1 and v_vals[0] != c_val:
        cls = SignalClassification.HIGH_FIDELITY_SIGNAL
        summary = f"control={c_val!r} variable={v_vals[0]!r} across {len(v_vals)} instances"
    else:
        cls = SignalClassification.NOISE
        summary = f"inconsistent or equal: control={list(c_vals)!r} variable={list(v_vals)!r}"
    return SignalDiff(key, layer, c_val, c_vals, v_vals, cls, summary, c_ids, v_ids)


def check_shared_bug_control(
    diffs: Sequence[SignalDiff],
    *,
    control_facts: Sequence[Fact] = (),
    failure_indicators: Mapping[str, FailureIndicator] | None = None,
) -> tuple[DiffWarning, ...]:
    """Warn when all compared metrics collapse to noise or controls show failure indicators."""
    out: list[DiffWarning] = []
    if diffs and all(d.classification is SignalClassification.NOISE for d in diffs):
        msg = (
            "All compared metrics collapsed to noise; verify the control does not share "
            "the variable's bug or supply a sad-path control."
        )
        out.append(
            DiffWarning(
                WarningCode.SHARED_BUG_ALL_NOISE,
                msg,
                fact_ids=tuple(f.fact_id for f in control_facts),
            )
        )
    for fact in control_facts if failure_indicators else ():
        metrics = fact.metrics_dict()
        for key, is_broken in sorted((failure_indicators or {}).items()):
            if key in metrics and is_broken(metrics[key]):
                msg = (
                    f"Control fact {fact.fact_id} exhibits failure indicator "
                    f"{key}={metrics[key]!r}; pick an unaffected or sad-path control."
                )
                code = WarningCode.SHARED_BUG_FAILURE_INDICATOR
                out.append(DiffWarning(code, msg, key, (fact.fact_id,)))
    return tuple(out)


def diff_control_vs_variable(
    control_facts: Sequence[Fact],
    variable_facts: Sequence[Fact],
    *,
    numeric_relative_tolerance: float = 0.10,
    window_duration_tolerance: float = 0.10,
    failure_indicators: Mapping[str, FailureIndicator] | None = None,
) -> DiffReport:
    """Compare control and variable facts across instances, enforcing provenance parity."""
    num_tol = _tol(numeric_relative_tolerance, "numeric_relative_tolerance")
    win_tol = _tol(window_duration_tolerance, "window_duration_tolerance")
    controls, variables = tuple(control_facts), tuple(variable_facts)
    c_inst = tuple(dict.fromkeys(f.instance_id for f in controls))
    v_inst = tuple(dict.fromkeys(f.instance_id for f in variables))
    c_map, v_map = _index_metrics(controls), _index_metrics(variables)
    diffs = tuple(
        _diff_metric(key, c_map.get(key, []), v_map.get(key, []), c_inst, v_inst, num_tol, win_tol)
        for key in sorted(set(c_map) | set(v_map))
    )
    shared = check_shared_bug_control(
        diffs, control_facts=controls, failure_indicators=failure_indicators
    )
    warnings = (*(w for d in diffs for w in d.warnings), *shared)
    c_fids, v_fids = tuple(f.fact_id for f in controls), tuple(f.fact_id for f in variables)
    return DiffReport(diffs, warnings, c_fids, v_fids, c_inst, v_inst)
