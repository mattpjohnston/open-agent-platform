"""Behavioral tests for control-versus-variable signal diffing and provenance parity."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

import pytest

from oap.evidence import CollectionRequest, collect_evidence
from oap.models import AccessLease, Fact, FactRole, LeaseId, MetricValue, Provenance, SignalLayer
from oap.verify import (
    SignalClassification,
    WarningCode,
    check_shared_bug_control,
    diff_control_vs_variable,
)
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Mapping

    from oap.verify import SignalDiff


def _make_fact(
    *,
    role: FactRole,
    instance_id: str,
    metrics: Mapping[str, MetricValue],
    collector: str = "dns-capture",
    tool_version: str = "oap-0.1.0",
    target: str = "storage-client",
    layer: SignalLayer = SignalLayer.L2_BOUNDARY,
    window_start: str = "2026-12-07T18:00:00Z",
    window_end: str = "2026-12-07T18:01:00Z",
) -> Fact:
    prov = Provenance(
        source=f"{instance_id}.txt",
        layer=layer,
        target=target,
        window_start=window_start,
        window_end=window_end,
        tool_version=tool_version,
        collector=collector,
        redaction_applied=True,
    )
    return Fact.create(
        role=role,
        instance_id=instance_id,
        provenance=prov,
        metrics=metrics,
        summary=f"{role} {instance_id}",
        redactions_count=0,
    )


def _by_key(diffs: tuple[SignalDiff, ...]) -> dict[str, SignalDiff]:
    return {d.metric_key: d for d in diffs}


def test_multi_instance_control_median_and_variable_arithmetic() -> None:
    controls = (
        _make_fact(
            role="control",
            instance_id="ctrl-1",
            metrics={
                "dns_addresses": 5,
                "error_count": 0,
                "throughput_rps": 100.0,
                "jitter_ms": 10.0,
                "partial_spike": 10.0,
                "boundary_val": 1.0,
                "tls_reused": True,
                "pool_mode": "shared",
                "only_control": 1,
            },
        ),
        _make_fact(
            role="control",
            instance_id="ctrl-2",
            metrics={
                "dns_addresses": 5,
                "error_count": 0,
                "throughput_rps": 100.0,
                "jitter_ms": 10.0,
                "partial_spike": 10.0,
                "boundary_val": 1.0,
                "tls_reused": True,
                "pool_mode": "shared",
                "only_control": 1,
            },
        ),
        _make_fact(
            role="control",
            instance_id="ctrl-3",
            metrics={
                "dns_addresses": 500,
                "error_count": 0,
                "throughput_rps": 100.0,
                "jitter_ms": 10.0,
                "partial_spike": 10.0,
                "boundary_val": 1.0,
                "tls_reused": True,
                "pool_mode": "shared",
                "only_control": 1,
            },
        ),
    )
    variables = (
        _make_fact(
            role="variable",
            instance_id="var-1",
            metrics={
                "dns_addresses": 400,
                "error_count": 4,
                "throughput_rps": 40.0,
                "jitter_ms": 20.0,
                "partial_spike": 10.5,
                "boundary_val": 1.1,
                "tls_reused": False,
                "pool_mode": "isolated",
                "only_variable": 2,
            },
        ),
        _make_fact(
            role="variable",
            instance_id="var-2",
            metrics={
                "dns_addresses": 420,
                "error_count": 6,
                "throughput_rps": 45.0,
                "jitter_ms": 2.0,
                "partial_spike": 80.0,
                "boundary_val": 1.1,
                "tls_reused": False,
                "pool_mode": "isolated",
                "only_variable": 2,
            },
        ),
    )

    report = diff_control_vs_variable(controls, variables, numeric_relative_tolerance=0.10)
    by_key = _by_key(report.diffs)

    assert report.control_instance_ids == ("ctrl-1", "ctrl-2", "ctrl-3")
    assert report.variable_instance_ids == ("var-1", "var-2")

    dns = by_key["dns_addresses"]
    assert dns.classification is SignalClassification.HIGH_FIDELITY_SIGNAL
    assert dns.control_value == 5
    assert dns.control_values == (5, 5, 500)
    assert dns.variable_median == 410.0
    assert dns.delta == 405.0
    assert dns.ratio == 82.0

    err = by_key["error_count"]
    assert err.classification is SignalClassification.HIGH_FIDELITY_SIGNAL
    assert err.control_value == 0
    assert err.variable_median == 5.0
    assert err.delta == 5.0
    assert err.ratio is None

    tput = by_key["throughput_rps"]
    assert tput.classification is SignalClassification.HIGH_FIDELITY_SIGNAL
    assert tput.delta == -57.5
    assert tput.ratio == 0.425

    assert by_key["jitter_ms"].classification is SignalClassification.NOISE
    assert "inconsistent direction" in by_key["jitter_ms"].delta_summary
    assert by_key["partial_spike"].classification is SignalClassification.NOISE
    assert by_key["boundary_val"].classification is SignalClassification.NOISE
    assert by_key["tls_reused"].classification is SignalClassification.HIGH_FIDELITY_SIGNAL
    assert by_key["pool_mode"].classification is SignalClassification.HIGH_FIDELITY_SIGNAL

    for missing_key in ("only_control", "only_variable"):
        item = by_key[missing_key]
        assert item.classification is SignalClassification.INCONCLUSIVE
        assert [w.code for w in item.warnings] == [WarningCode.MISSING_SIDE]

    assert not any(w.code is WarningCode.SHARED_BUG_ALL_NOISE for w in report.warnings)


def test_type_mismatch_and_invalid_tolerances() -> None:
    ctrl = (_make_fact(role="control", instance_id="c1", metrics={"flag": 1, "mode": "ok"}),)
    var = (_make_fact(role="variable", instance_id="v1", metrics={"flag": True, "mode": 42}),)
    report = diff_control_vs_variable(ctrl, var)
    by_key = _by_key(report.diffs)
    for key in ("flag", "mode"):
        assert by_key[key].classification is SignalClassification.INCONCLUSIVE
        assert [w.code for w in by_key[key].warnings] == [WarningCode.TYPE_MISMATCH]

    for bad in (-0.01, math.nan, math.inf, True):
        with pytest.raises(ValueError, match="numeric_relative_tolerance"):
            diff_control_vs_variable(ctrl, var, numeric_relative_tolerance=bad)
        with pytest.raises(ValueError, match="window_duration_tolerance"):
            diff_control_vs_variable(ctrl, var, window_duration_tolerance=bad)


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"collector": "local-log"}, WarningCode.COLLECTOR_MISMATCH),
        ({"tool_version": "oap-0.2.0"}, WarningCode.TOOL_VERSION_MISMATCH),
        ({"target": "billing-client"}, WarningCode.TARGET_MISMATCH),
        ({"window_end": "2026-12-07T18:10:00Z"}, WarningCode.WINDOW_DURATION_MISMATCH),
    ],
)
def test_each_provenance_mismatch_flags_inconclusive_with_warning(
    overrides: dict[str, str], expected_code: WarningCode
) -> None:
    controls = (
        _make_fact(role="control", instance_id="c1", metrics={"dns_addresses_returned": 5}),
    )
    variables = (
        _make_fact(
            role="variable",
            instance_id="v1",
            metrics={"dns_addresses_returned": 400},
            collector=overrides.get("collector", "dns-capture"),
            tool_version=overrides.get("tool_version", "oap-0.1.0"),
            target=overrides.get("target", "storage-client"),
            window_end=overrides.get("window_end", "2026-12-07T18:01:00Z"),
        ),
    )

    report = diff_control_vs_variable(controls, variables)
    assert len(report.inconclusive) == 1
    assert report.signals == ()
    diff = report.inconclusive[0]
    assert diff.classification is SignalClassification.INCONCLUSIVE
    assert [w.code for w in diff.warnings] == [expected_code]
    assert [w.code for w in report.warnings] == [expected_code]


def test_multiple_provenance_mismatches_and_point_in_time_windows() -> None:
    ctrl = (_make_fact(role="control", instance_id="c1", metrics={"m": 10}),)
    var = (
        _make_fact(
            role="variable",
            instance_id="v1",
            metrics={"m": 90},
            collector="local-log",
            tool_version="oap-9.9.9",
            target="other-svc",
            window_end="2026-12-07T18:05:00Z",
        ),
    )
    report = diff_control_vs_variable(ctrl, var)
    assert {w.code for w in report.warnings} == {
        WarningCode.COLLECTOR_MISMATCH,
        WarningCode.TOOL_VERSION_MISMATCH,
        WarningCode.TARGET_MISMATCH,
        WarningCode.WINDOW_DURATION_MISMATCH,
    }

    snap_ctrl = (
        _make_fact(
            role="control",
            instance_id="c1",
            metrics={"leaked_bytes": 1000},
            collector="heaptrack",
            window_start="2026-12-07T18:02:00Z",
            window_end="2026-12-07T18:02:00Z",
        ),
    )
    snap_var = (
        _make_fact(
            role="variable",
            instance_id="v1",
            metrics={"leaked_bytes": 5000},
            collector="heaptrack",
            window_start="2026-12-07T18:05:00Z",
            window_end="2026-12-07T18:05:00Z",
        ),
    )
    snap_report = diff_control_vs_variable(snap_ctrl, snap_var)
    assert len(snap_report.signals) == 1
    assert snap_report.warnings == ()

    mixed_var = (
        _make_fact(role="variable", instance_id="v1", metrics={"m": 50}),
        _make_fact(role="variable", instance_id="v2", metrics={"m": 50}),
        _make_fact(
            role="variable",
            instance_id="v3",
            metrics={"m": 50},
            window_end="2026-12-07T18:10:00Z",
        ),
    )
    mixed_report = diff_control_vs_variable(ctrl, mixed_var)
    assert [w.code for w in mixed_report.warnings] == [WarningCode.WINDOW_DURATION_MISMATCH]
    assert "control_s=[60.0]" in mixed_report.warnings[0].message
    assert "variable_s=[60.0, 60.0, 600.0]" in mixed_report.warnings[0].message

    ctrl_drift = (
        _make_fact(role="control", instance_id="c1", metrics={"m": 10}),
        _make_fact(role="control", instance_id="c2", metrics={"m": 10}),
        _make_fact(
            role="control", instance_id="c3", metrics={"m": 10}, window_end="2026-12-07T18:10:00Z"
        ),
    )
    drift_report = diff_control_vs_variable(
        ctrl_drift, (_make_fact(role="variable", instance_id="v1", metrics={"m": 50}),)
    )
    assert [w.code for w in drift_report.warnings] == [WarningCode.WINDOW_DURATION_MISMATCH]
    assert "control_s=[60.0, 60.0, 600.0]" in drift_report.warnings[0].message
    assert "variable_s=[60.0]" in drift_report.warnings[0].message


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"collector": "local-log"}, WarningCode.COLLECTOR_MISMATCH),
        ({"tool_version": "oap-0.2.0"}, WarningCode.TOOL_VERSION_MISMATCH),
        ({"target": "billing-client"}, WarningCode.TARGET_MISMATCH),
    ],
)
def test_within_side_provenance_drift_flags_inconclusive(
    overrides: dict[str, str], expected_code: WarningCode
) -> None:
    def _pair(role: FactRole, prefix: str) -> tuple[Fact, Fact]:
        return (
            _make_fact(role=role, instance_id=f"{prefix}1", metrics={"m": 5}),
            _make_fact(
                role=role,
                instance_id=f"{prefix}2",
                metrics={"m": 5 if role == "control" else 50},
                collector=overrides.get("collector", "dns-capture"),
                tool_version=overrides.get("tool_version", "oap-0.1.0"),
                target=overrides.get("target", "storage-client"),
            ),
        )

    both_mixed = diff_control_vs_variable(_pair("control", "c"), _pair("variable", "v"))
    assert both_mixed.signals == ()
    assert [w.code for w in both_mixed.warnings] == [expected_code]

    ctrl_mixed = diff_control_vs_variable(
        _pair("control", "c"), (_make_fact(role="variable", instance_id="v1", metrics={"m": 50}),)
    )
    assert ctrl_mixed.signals == ()
    assert [w.code for w in ctrl_mixed.warnings] == [expected_code]


def test_disagreeing_non_numeric_controls_classify_as_noise() -> None:
    report = diff_control_vs_variable(
        (
            _make_fact(role="control", instance_id="c1", metrics={"mode": "a", "enabled": True}),
            _make_fact(role="control", instance_id="c2", metrics={"mode": "b", "enabled": False}),
        ),
        (_make_fact(role="variable", instance_id="v1", metrics={"mode": "c", "enabled": False}),),
    )
    assert report.signals == ()
    assert {d.metric_key for d in report.noise} == {"mode", "enabled"}


def test_shared_bug_control_all_noise_and_failure_indicator_warnings() -> None:
    controls = (
        _make_fact(
            role="control", instance_id="c1", metrics={"error_count": 50, "latency_ms": 200.0}
        ),
        _make_fact(
            role="control", instance_id="c2", metrics={"error_count": 52, "latency_ms": 205.0}
        ),
    )
    variables = (
        _make_fact(
            role="variable", instance_id="v1", metrics={"error_count": 51, "latency_ms": 203.0}
        ),
        _make_fact(
            role="variable", instance_id="v2", metrics={"error_count": 53, "latency_ms": 208.0}
        ),
    )
    report = diff_control_vs_variable(controls, variables)
    assert len(report.noise) == 2
    assert report.signals == ()
    assert [w.code for w in report.warnings] == [WarningCode.SHARED_BUG_ALL_NOISE]
    assert report.warnings[0].fact_ids == tuple(f.fact_id for f in controls)

    indicator_warnings = check_shared_bug_control(
        report.diffs,
        control_facts=controls,
        failure_indicators={"error_count": lambda v: isinstance(v, (int, float)) and v > 10},
    )
    codes = [w.code for w in indicator_warnings]
    assert WarningCode.SHARED_BUG_ALL_NOISE in codes
    assert codes.count(WarningCode.SHARED_BUG_FAILURE_INDICATOR) == 2


def test_signal_vs_noise_separation_on_committed_dns_fixtures() -> None:
    lease = AccessLease(
        lease_id=LeaseId("lease-s2-fixtures"),
        actor="test-runner",
        target="storage-client",
        max_layer=SignalLayer.L2_BOUNDARY,
        read_only=True,
        max_bytes=65_536,
        max_qps=10.0,
        expires_at_epoch=2000,
    )
    dns_dir = FIXTURES_DIR / "diff_dns"

    def _collect(role: FactRole, instance: str, filename: str) -> Fact:
        req = CollectionRequest(
            lease=lease,
            role=role,
            instance_id=instance,
            target="storage-client",
            now_epoch=1000,
            include_raw_artifact=False,
        )
        res = collect_evidence("dns-capture", dns_dir / filename, req)
        assert res.fact is not None
        return res.fact

    controls = (
        _collect("control", "ctrl-1", "control_1.txt"),
        _collect("control", "ctrl-2", "control_2.txt"),
    )
    variables = (
        _collect("variable", "var-1", "variable_1.txt"),
        _collect("variable", "var-2", "variable_2.txt"),
    )

    report = diff_control_vs_variable(controls, variables)
    assert {d.metric_key for d in report.signals} == {
        "dns_addresses_returned",
        "dns_max_addresses_per_query",
    }
    assert {d.metric_key for d in report.noise} == {
        "dns_error_count",
        "dns_max_query_ms",
        "dns_query_count",
    }
    assert report.inconclusive == ()
    assert report.warnings == ()

    shared_bug = diff_control_vs_variable((variables[0],), (variables[1],))
    assert shared_bug.signals == ()
    assert len(shared_bug.noise) == 5
    assert [w.code for w in shared_bug.warnings] == [WarningCode.SHARED_BUG_ALL_NOISE]


def test_variable_matching_individual_control_instance_is_noise() -> None:
    two_ctrl = (
        _make_fact(role="control", instance_id="c0", metrics={"m": 10}),
        _make_fact(role="control", instance_id="c1", metrics={"m": 100}),
    )
    rep_two = diff_control_vs_variable(
        two_ctrl, (_make_fact(role="variable", instance_id="v0", metrics={"m": 10}),)
    )
    assert rep_two.signals == ()
    assert [d.classification for d in rep_two.diffs] == [SignalClassification.NOISE]
    assert "matches control instance" in rep_two.diffs[0].delta_summary

    three_ctrl = (
        _make_fact(role="control", instance_id="c0", metrics={"m": 10}),
        _make_fact(role="control", instance_id="c1", metrics={"m": 50}),
        _make_fact(role="control", instance_id="c2", metrics={"m": 100}),
    )
    rep_three = diff_control_vs_variable(
        three_ctrl,
        (
            _make_fact(role="variable", instance_id="v0", metrics={"m": 100}),
            _make_fact(role="variable", instance_id="v1", metrics={"m": 100}),
        ),
    )
    assert rep_three.signals == ()
    assert [d.classification for d in rep_three.diffs] == [SignalClassification.NOISE]


def test_partial_missing_instance_mixed_collectors_and_duplicate_instance_flag_inconclusive() -> (
    None
):
    var_partial = diff_control_vs_variable(
        (_make_fact(role="control", instance_id="c0", metrics={"a": 5, "b": 5}),),
        (
            _make_fact(role="variable", instance_id="v0", metrics={"a": 5, "b": 50}),
            _make_fact(role="variable", instance_id="v1", metrics={"a": 5}),
        ),
    )
    by_key_v = _by_key(var_partial.diffs)
    assert by_key_v["a"].classification is SignalClassification.NOISE
    assert by_key_v["b"].classification is SignalClassification.INCONCLUSIVE
    assert [w.code for w in by_key_v["b"].warnings] == [WarningCode.MISSING_INSTANCE]

    ctrl_partial = diff_control_vs_variable(
        (
            _make_fact(role="control", instance_id="c0", metrics={"a": 5, "b": 5}),
            _make_fact(role="control", instance_id="c1", metrics={"a": 5}),
        ),
        (_make_fact(role="variable", instance_id="v0", metrics={"a": 5, "b": 50}),),
    )
    by_key_c = _by_key(ctrl_partial.diffs)
    assert by_key_c["b"].classification is SignalClassification.INCONCLUSIVE
    assert [w.code for w in by_key_c["b"].warnings] == [WarningCode.MISSING_INSTANCE]

    mixed_coll = diff_control_vs_variable(
        (
            _make_fact(role="control", instance_id="c0", metrics={"dns_addresses_returned": 5}),
            _make_fact(role="control", instance_id="c1", metrics={"dns_addresses_returned": 5}),
        ),
        (
            _make_fact(role="variable", instance_id="v0", metrics={"dns_addresses_returned": 50}),
            _make_fact(
                role="variable",
                instance_id="v1",
                metrics={"error_count": 3},
                collector="local-log",
                layer=SignalLayer.L1_DEFAULT,
            ),
        ),
    )
    assert mixed_coll.signals == ()
    by_key_m = _by_key(mixed_coll.diffs)
    assert by_key_m["dns_addresses_returned"].classification is SignalClassification.INCONCLUSIVE
    assert [w.code for w in by_key_m["dns_addresses_returned"].warnings] == [
        WarningCode.MISSING_INSTANCE
    ]
    assert [w.code for w in by_key_m["error_count"].warnings] == [WarningCode.MISSING_SIDE]

    dup_ctrl = diff_control_vs_variable(
        (
            _make_fact(role="control", instance_id="host-a", metrics={"m": 5}),
            _make_fact(
                role="control",
                instance_id="host-a",
                metrics={"m": 6},
                window_start="2026-12-07T18:01:00Z",
                window_end="2026-12-07T18:02:00Z",
            ),
            _make_fact(role="control", instance_id="host-b", metrics={"m": 50}),
        ),
        (_make_fact(role="variable", instance_id="host-v", metrics={"m": 50}),),
    )
    assert dup_ctrl.signals == ()
    assert [w.code for w in dup_ctrl.diffs[0].warnings] == [WarningCode.DUPLICATE_INSTANCE]
