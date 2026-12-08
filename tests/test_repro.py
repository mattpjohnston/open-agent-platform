"""Behavioral tests for derivative-tier reproduction signal-parity gating."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from oap.evidence import CollectionRequest, UnredactedWriteError, collect_evidence
from oap.models import AccessLease, Fact, FactRole, LeaseId, MetricValue, Provenance, SignalLayer
from oap.verify import ReproAttempt, ReproVerdict, verify_repro_signal_parity
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from tests.conftest import FakeSecrets

HANG_DIR = FIXTURES_DIR / "s3" / "hang"


def _load_facts(path: Path) -> tuple[Fact, ...]:
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return tuple(Fact.from_dict(json.loads(ln)) for ln in lines)


def _fact(
    role: FactRole,
    instance_id: str,
    metrics: Mapping[str, MetricValue],
    *,
    layer: SignalLayer = SignalLayer.L3_PROCESS,
    collector: str = "heaptrack",
    tool_version: str = "oap-0.1.0",
    target: str = "worker-svc",
    window_start: str = "2026-12-07T18:00:00Z",
    window_end: str = "2026-12-07T18:05:00Z",
) -> Fact:
    prov = Provenance(
        f"{collector}.txt", layer, target, window_start, window_end, tool_version, collector, True
    )
    return Fact.create(
        role=role,
        instance_id=instance_id,
        provenance=prov,
        metrics=metrics,
        summary=f"{role} {instance_id}",
        redactions_count=0,
    )


def test_hang_bug_rejects_symptom_only_clock_skew_repro_and_verifies_ipc_signal() -> None:
    factual = _load_facts(HANG_DIR / "factual_facts.jsonl")
    false_repro = _load_facts(HANG_DIR / "false_repro.jsonl")
    true_repro = _load_facts(HANG_DIR / "true_repro.jsonl")

    rejected = verify_repro_signal_parity(
        repro_facts=false_repro,
        factual_facts=factual,
        strong_signal_key="unanswered_mach_reply_tickets",
        repro_id="clock-skew-harness",
    )
    assert rejected.verdict is ReproVerdict.UNMATCHED_REPRO
    assert rejected.observed_value == 0
    assert rejected.repro_fact_ids == (false_repro[0].fact_id,)
    assert len(rejected.factual_fact_ids) == 2

    verified = verify_repro_signal_parity(
        repro_facts=true_repro,
        factual_facts=factual,
        strong_signal_key="unanswered_mach_reply_tickets",
        repro_id="ipc-reply-hold",
    )
    assert verified.verdict is ReproVerdict.VERIFIED_REPRO
    assert verified.observed_value == 2
    assert verified.to_dict()["verdict"] == "verified_repro"


def test_repro_rejects_wrong_magnitude_numeric_signals_with_control_facts() -> None:
    ctrl_dns = _fact(
        "control",
        "c1",
        {"dns_max_addresses_per_query": 5},
        layer=SignalLayer.L2_BOUNDARY,
        collector="dns-capture",
    )
    var_dns = _fact(
        "variable",
        "v1",
        {"dns_max_addresses_per_query": 400},
        layer=SignalLayer.L2_BOUNDARY,
        collector="dns-capture",
    )
    weak_repro = _fact(
        "repro",
        "r1",
        {"dns_max_addresses_per_query": 6},
        layer=SignalLayer.L2_BOUNDARY,
        collector="dns-capture",
        target="repro-env",
    )
    strong_repro = _fact(
        "repro",
        "r2",
        {"dns_max_addresses_per_query": 390},
        layer=SignalLayer.L2_BOUNDARY,
        collector="dns-capture",
        target="repro-env",
    )
    assert (
        verify_repro_signal_parity(
            repro_facts=(weak_repro,),
            factual_facts=(ctrl_dns, var_dns),
            strong_signal_key="dns_max_addresses_per_query",
        ).verdict
        is ReproVerdict.UNMATCHED_REPRO
    )
    assert (
        verify_repro_signal_parity(
            repro_facts=(strong_repro,),
            factual_facts=(ctrl_dns, var_dns),
            strong_signal_key="dns_max_addresses_per_query",
        ).verdict
        is ReproVerdict.VERIFIED_REPRO
    )

    factual_hang = _load_facts(HANG_DIR / "factual_facts.jsonl")
    tiny_hang = _fact(
        "repro",
        "r-tiny",
        {"unanswered_mach_reply_tickets": 0.001},
        layer=SignalLayer.L4_KERNEL,
        collector="sysdiagnose",
        target="vfs-daemon-repro",
    )
    assert (
        verify_repro_signal_parity(
            repro_facts=(tiny_hang,),
            factual_facts=factual_hang,
            strong_signal_key="unanswered_mach_reply_tickets",
        ).verdict
        is ReproVerdict.UNMATCHED_REPRO
    )

    ctrl_fall = _fact("control", "cf1", {"throughput": 100})
    var_fall = _fact("variable", "vf1", {"throughput": 10})
    barely_fall = _fact("repro", "rf1", {"throughput": 89}, target="repro-env")
    true_fall = _fact("repro", "rf2", {"throughput": 10.5}, target="repro-env")
    assert (
        verify_repro_signal_parity(
            repro_facts=(barely_fall,),
            factual_facts=(ctrl_fall, var_fall),
            strong_signal_key="throughput",
        ).verdict
        is ReproVerdict.UNMATCHED_REPRO
    )
    assert (
        verify_repro_signal_parity(
            repro_facts=(true_fall,),
            factual_facts=(ctrl_fall, var_fall),
            strong_signal_key="throughput",
        ).verdict
        is ReproVerdict.VERIFIED_REPRO
    )


def test_repro_enforces_collector_layer_tool_version_and_window_provenance_parity() -> None:
    factual = _load_facts(HANG_DIR / "factual_facts.jsonl")

    mismatches = (
        _fact(
            "repro",
            "r-col",
            {"unanswered_mach_reply_tickets": 2},
            layer=SignalLayer.L4_KERNEL,
            collector="local-log",
            target="vfs-daemon-repro",
        ),
        _fact(
            "repro",
            "r-layer",
            {"unanswered_mach_reply_tickets": 2},
            layer=SignalLayer.L1_DEFAULT,
            collector="sysdiagnose",
            target="vfs-daemon-repro",
        ),
        _fact(
            "repro",
            "r-tool",
            {"unanswered_mach_reply_tickets": 2},
            layer=SignalLayer.L4_KERNEL,
            collector="sysdiagnose",
            tool_version="different-tool-9.9",
            target="vfs-daemon-repro",
        ),
        _fact(
            "repro",
            "r-win",
            {"unanswered_mach_reply_tickets": 2},
            layer=SignalLayer.L4_KERNEL,
            collector="sysdiagnose",
            target="vfs-daemon-repro",
            window_start="2026-12-07T00:00:00Z",
            window_end="2026-12-07T23:00:00Z",
        ),
    )
    for bad_repro in mismatches:
        res = verify_repro_signal_parity(
            repro_facts=(bad_repro,),
            factual_facts=factual,
            strong_signal_key="unanswered_mach_reply_tickets",
        )
        assert res.verdict is ReproVerdict.UNMATCHED_REPRO, bad_repro.instance_id


def test_repro_handles_missing_signal_strings_and_multi_instance_flakiness() -> None:
    var_frame = _fact("variable", "v1", {"leak_frame": "run_state_machine", "leaked_bytes": 128000})
    ctrl_frame = _fact("control", "c1", {"leak_frame": "none", "leaked_bytes": 0})

    missing = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-miss", {"vfs_timeout_events": 3}),),
        factual_facts=(ctrl_frame, var_frame),
        strong_signal_key="leaked_bytes",
    )
    assert missing.verdict is ReproVerdict.UNMATCHED_REPRO
    assert missing.observed_value is None

    ok_str = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-ok", {"leak_frame": "run_state_machine"}),),
        factual_facts=(ctrl_frame, var_frame),
        strong_signal_key="leak_frame",
    )
    assert ok_str.verdict is ReproVerdict.VERIFIED_REPRO

    bad_str = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-bad", {"leak_frame": "other_alloc_site"}),),
        factual_facts=(ctrl_frame, var_frame),
        strong_signal_key="leak_frame",
    )
    assert bad_str.verdict is ReproVerdict.UNMATCHED_REPRO

    flaky = verify_repro_signal_parity(
        repro_facts=(
            _fact("repro", "r1", {"leaked_bytes": 128000}),
            _fact("repro", "r2", {"leaked_bytes": 0}),
        ),
        factual_facts=(ctrl_frame, var_frame),
        strong_signal_key="leaked_bytes",
    )
    assert flaky.verdict is ReproVerdict.UNMATCHED_REPRO


def test_repro_enforces_tier_roles_and_works_with_sysdiagnose_collector() -> None:
    var_fact = _fact("variable", "v1", {"unanswered_mach_reply_tickets": 2})
    repro_fact = _fact("repro", "r1", {"unanswered_mach_reply_tickets": 2})

    with pytest.raises(ValueError, match="role='repro'"):
        verify_repro_signal_parity(
            repro_facts=(var_fact,),
            factual_facts=(var_fact,),
            strong_signal_key="unanswered_mach_reply_tickets",
        )

    with pytest.raises(ValueError, match="control/variable"):
        verify_repro_signal_parity(
            repro_facts=(repro_fact,),
            factual_facts=(repro_fact,),
            strong_signal_key="unanswered_mach_reply_tickets",
        )

    lease = AccessLease(
        LeaseId("lease-repro"),
        "tester",
        "vfs-daemon",
        SignalLayer.L4_KERNEL,
        True,
        1_048_576,
        10.0,
        2000,
    )
    collected = collect_evidence(
        "sysdiagnose",
        FIXTURES_DIR / "sysdiagnose_bundle",
        CollectionRequest(
            lease,
            "repro",
            "repro-sysdiag-1",
            "vfs-daemon",
            now_epoch=1000,
            window_start="2026-12-07T18:00:00Z",
            window_end="2026-12-07T18:05:00Z",
        ),
    )
    assert collected.fact is not None
    factual = _load_facts(HANG_DIR / "factual_facts.jsonl")
    res = verify_repro_signal_parity(
        repro_facts=(collected.fact,),
        factual_facts=factual,
        strong_signal_key="unanswered_mach_reply_tickets",
    )
    assert res.verdict is ReproVerdict.VERIFIED_REPRO
    assert res.observed_value == 2


def test_repro_api_blocks_secrets_and_never_echoes_signal_values(
    fake_secrets: FakeSecrets,
) -> None:
    factual = _load_facts(HANG_DIR / "factual_facts.jsonl")
    true_repro = _load_facts(HANG_DIR / "true_repro.jsonl")
    secret = fake_secrets.github_pat
    marker = "untrusted_signal_key_8812"

    with pytest.raises(UnredactedWriteError) as e_sig:
        verify_repro_signal_parity(
            repro_facts=true_repro,
            factual_facts=factual,
            strong_signal_key=secret,
        )
    assert secret not in str(e_sig.value)

    with pytest.raises(UnredactedWriteError) as e_rid:
        verify_repro_signal_parity(
            repro_facts=true_repro,
            factual_facts=factual,
            strong_signal_key="unanswered_mach_reply_tickets",
            repro_id=secret,
        )
    assert secret not in str(e_rid.value)

    with pytest.raises(ValueError, match="requested signal") as e_miss:
        verify_repro_signal_parity(
            repro_facts=true_repro,
            factual_facts=factual,
            strong_signal_key=marker,
        )
    assert marker not in str(e_miss.value)

    v1 = _fact("variable", "v1", {marker: 1})
    v2 = _fact("variable", "v2", {marker: "one"})
    r1 = _fact("repro", "r1", {marker: 1}, target="repro-env")
    with pytest.raises(ValueError, match="mixed types") as e_mix:
        verify_repro_signal_parity(
            repro_facts=(r1,),
            factual_facts=(v1, v2),
            strong_signal_key=marker,
        )
    assert marker not in str(e_mix.value)

    bad_repro = Fact.create(
        role="repro",
        instance_id="r-sec",
        provenance=true_repro[0].provenance,
        metrics=true_repro[0].metrics_dict(),
        summary=f"token {secret}",
    )
    with pytest.raises(UnredactedWriteError) as e_fact:
        verify_repro_signal_parity(
            repro_facts=(bad_repro,),
            factual_facts=factual,
            strong_signal_key="unanswered_mach_reply_tickets",
        )
    assert secret not in str(e_fact.value)

    with pytest.raises(UnredactedWriteError) as e_obs:
        ReproAttempt(
            repro_id="r-1",
            strong_signal_key="signal_a",
            observed_value=secret,
            verdict=ReproVerdict.UNMATCHED_REPRO,
            reason="clean reason",
            repro_fact_ids=(true_repro[0].fact_id,),
        )
    assert secret not in str(e_obs.value)
