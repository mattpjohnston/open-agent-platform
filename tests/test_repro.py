"""Behavioral tests for derivative-tier reproduction signal-parity gating."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from oap.evidence import CollectionRequest, collect_evidence
from oap.models import AccessLease, Fact, FactRole, LeaseId, MetricValue, Provenance, SignalLayer
from oap.verify import ReproVerdict, verify_repro_signal_parity
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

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
) -> Fact:
    prov = Provenance(
        f"{collector}.txt",
        layer,
        "worker-svc",
        "2026-12-07T18:00:00Z",
        "2026-12-07T18:05:00Z",
        "oap-0.1.0",
        collector,
        True,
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
        strong_signal_key="unanswered_mach_reply_tickets",
        repro_id="clock-skew-harness",
        description="Simulated clock-skew timeout repro",
        factual_facts=factual,
    )
    assert rejected.verdict is ReproVerdict.UNMATCHED_REPRO
    assert rejected.observed_value == 0
    assert rejected.repro_fact_ids == (false_repro[0].fact_id,)
    assert len(rejected.factual_fact_ids) == 2

    rejected_standalone = verify_repro_signal_parity(
        repro_facts=false_repro,
        strong_signal_key="unanswered_mach_reply_tickets",
    )
    assert rejected_standalone.verdict is ReproVerdict.UNMATCHED_REPRO

    verified = verify_repro_signal_parity(
        repro_facts=true_repro,
        strong_signal_key="unanswered_mach_reply_tickets",
        repro_id="ipc-reply-hold",
        description="Real IPC reply-ticket hang repro",
        factual_facts=factual,
    )
    assert verified.verdict is ReproVerdict.VERIFIED_REPRO
    assert verified.observed_value == 2
    assert verified.to_dict()["verdict"] == "verified_repro"


def test_repro_signal_parity_handles_missing_signal_strings_multi_instance_and_predicates() -> None:
    var_frame = _fact("variable", "v1", {"leak_frame": "run_state_machine", "leaked_bytes": 128000})
    ctrl_frame = _fact("control", "c1", {"leak_frame": "none", "leaked_bytes": 0})

    missing = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-miss", {"vfs_timeout_events": 3}),),
        strong_signal_key="unanswered_mach_reply_tickets",
    )
    assert missing.verdict is ReproVerdict.UNMATCHED_REPRO
    assert missing.observed_value is None

    ok_str = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-ok", {"leak_frame": "run_state_machine"}),),
        strong_signal_key="leak_frame",
        factual_facts=(ctrl_frame, var_frame),
    )
    assert ok_str.verdict is ReproVerdict.VERIFIED_REPRO

    bad_str = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-bad", {"leak_frame": "other_alloc_site"}),),
        strong_signal_key="leak_frame",
        factual_facts=(ctrl_frame, var_frame),
    )
    assert bad_str.verdict is ReproVerdict.UNMATCHED_REPRO

    flaky = verify_repro_signal_parity(
        repro_facts=(
            _fact("repro", "r1", {"leaked_bytes": 128000}),
            _fact("repro", "r2", {"leaked_bytes": 0}),
        ),
        strong_signal_key="leaked_bytes",
        factual_facts=(ctrl_frame, var_frame),
    )
    assert flaky.verdict is ReproVerdict.UNMATCHED_REPRO

    pred_ok = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-dns", {"dns_max_addresses_per_query": 24}),),
        strong_signal_key="dns_max_addresses_per_query",
        expected_predicate=lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 20,
        expected_description="dns_max_addresses_per_query >= 20",
    )
    assert pred_ok.verdict is ReproVerdict.VERIFIED_REPRO

    min_fail = verify_repro_signal_parity(
        repro_facts=(_fact("repro", "r-low", {"dns_max_addresses_per_query": 5}),),
        strong_signal_key="dns_max_addresses_per_query",
        min_value=20.0,
    )
    assert min_fail.verdict is ReproVerdict.UNMATCHED_REPRO


def test_repro_enforces_tier_roles_and_works_with_sysdiagnose_collector() -> None:
    var_fact = _fact("variable", "v1", {"unanswered_mach_reply_tickets": 2})
    repro_fact = _fact("repro", "r1", {"unanswered_mach_reply_tickets": 2})

    with pytest.raises(ValueError, match="role='repro'"):
        verify_repro_signal_parity(
            repro_facts=(var_fact,), strong_signal_key="unanswered_mach_reply_tickets"
        )

    with pytest.raises(ValueError, match="control/variable"):
        verify_repro_signal_parity(
            repro_facts=(repro_fact,),
            strong_signal_key="unanswered_mach_reply_tickets",
            factual_facts=(repro_fact,),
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
        CollectionRequest(lease, "repro", "repro-sysdiag-1", "vfs-daemon", now_epoch=1000),
    )
    assert collected.fact is not None
    factual = _load_facts(HANG_DIR / "factual_facts.jsonl")
    res = verify_repro_signal_parity(
        repro_facts=(collected.fact,),
        strong_signal_key="unanswered_mach_reply_tickets",
        factual_facts=factual,
    )
    assert res.verdict is ReproVerdict.VERIFIED_REPRO
    assert res.observed_value == 2
