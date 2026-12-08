"""Behavioral tests for read-only leases, append-only audit logs, and immutable FactStore."""

from __future__ import annotations

import sqlite3
from dataclasses import FrozenInstanceError
from typing import TYPE_CHECKING

import pytest

from oap.evidence import (
    AuditLog,
    FactImmutabilityError,
    FactIntegrityError,
    FactStore,
    collect_fact,
)
from oap.models import AccessLease, AuditReason, Fact, LeaseId, Provenance, SignalLayer

if TYPE_CHECKING:
    from pathlib import Path


def _lease(
    *,
    target: str = "svc-a",
    max_layer: SignalLayer = SignalLayer.L2_BOUNDARY,
    max_bytes: int = 256,
    max_qps: float = 2.0,
    expires_at_epoch: int = 1500,
) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-test"),
        actor="agent-1",
        target=target,
        max_layer=max_layer,
        read_only=True,
        max_bytes=max_bytes,
        max_qps=max_qps,
        expires_at_epoch=expires_at_epoch,
    )


def _prov(
    *,
    source: str = "local-log:sha256:0123456789abcdef",
    target: str = "svc-a",
    layer: SignalLayer = SignalLayer.L1_DEFAULT,
    collector: str = "local-log",
) -> Provenance:
    return Provenance(
        source=source,
        layer=layer,
        target=target,
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:05:00Z",
        tool_version="oap-0.1.0",
        collector=collector,
        redaction_applied=True,
    )


def test_leases_enforce_all_five_denial_reasons_and_append_audit_log(tmp_path: Path) -> None:
    audit_log = AuditLog(tmp_path / "audit.jsonl")
    lease = _lease()
    prov = _prov()

    with FactStore(tmp_path / "store") as store:
        denials = [
            (
                collect_fact(
                    lease=lease,
                    now_epoch=1501,
                    current_qps=1.0,
                    role="control",
                    instance_id="h1",
                    provenance=prov,
                    metrics={"line_count": 1},
                    summary="ok",
                    audit_log=audit_log,
                    store=store,
                ),
                AuditReason.LEASE_EXPIRED,
            ),
            (
                collect_fact(
                    lease=lease,
                    now_epoch=1000,
                    current_qps=1.0,
                    role="control",
                    instance_id="h1",
                    provenance=_prov(target="svc-b"),
                    metrics={"line_count": 1},
                    summary="ok",
                    audit_log=audit_log,
                    store=store,
                ),
                AuditReason.TARGET_OUT_OF_SCOPE,
            ),
            (
                collect_fact(
                    lease=lease,
                    now_epoch=1000,
                    current_qps=1.0,
                    role="control",
                    instance_id="h1",
                    provenance=_prov(layer=SignalLayer.L3_PROCESS),
                    metrics={"line_count": 1},
                    summary="ok",
                    audit_log=audit_log,
                    store=store,
                ),
                AuditReason.LAYER_EXCEEDS_LEASE,
            ),
            (
                collect_fact(
                    lease=lease,
                    now_epoch=1000,
                    current_qps=2.5,
                    role="control",
                    instance_id="h1",
                    provenance=prov,
                    metrics={"line_count": 1},
                    summary="ok",
                    audit_log=audit_log,
                    store=store,
                ),
                AuditReason.LOAD_CAP_EXCEEDED,
            ),
            (
                collect_fact(
                    lease=lease,
                    now_epoch=1000,
                    current_qps=1.0,
                    role="control",
                    instance_id="h1",
                    provenance=prov,
                    metrics={"line_count": 1},
                    summary="x" * 300,
                    audit_log=audit_log,
                    store=store,
                ),
                AuditReason.BYTE_CAP_EXCEEDED,
            ),
        ]

        for res, expected in denials:
            assert res.fact is None
            assert res.audit.allowed is False
            assert res.audit.reason is expected
            assert res.audit.bytes_returned == 0
        assert store.all_facts() == ()
        assert [e.reason for e in audit_log.entries()] == [exp for _, exp in denials]


def test_store_immutability_sqlite_triggers_jsonl_rebuild_and_query(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    lease = _lease(max_bytes=1024)
    with FactStore(store_dir) as store:
        r1 = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=1.0,
            role="control",
            instance_id="ctrl-1",
            provenance=_prov(),
            metrics={"error_count": 0, "line_count": 10},
            summary="local-log: error_count=0 line_count=10",
            store=store,
        )
        r2 = collect_fact(
            lease=lease,
            now_epoch=1005,
            current_qps=1.0,
            role="variable",
            instance_id="var-1",
            provenance=_prov(layer=SignalLayer.L2_BOUNDARY, collector="dns-capture"),
            metrics={"dns_query_count": 4},
            summary="dns-capture: dns_query_count=4",
            store=store,
        )
        assert r1.fact is not None
        assert r2.fact is not None
        with pytest.raises(FrozenInstanceError):
            r1.fact.summary = "tamper"  # type: ignore[misc]

        # Idempotent duplicate append returns False; conflicting payload with same id fails.
        assert store.append(r1.fact) is False
        conflicting = Fact(
            fact_id=r1.fact.fact_id,
            role=r1.fact.role,
            instance_id=r1.fact.instance_id,
            provenance=r1.fact.provenance,
            metrics=r1.fact.metrics,
            summary=r1.fact.summary,
            redactions_count=99,
        )
        with pytest.raises(FactImmutabilityError):
            store.append(conflicting)

        assert store.get(r1.fact.fact_id) == r1.fact
        assert store.query(role="variable") == (r2.fact,)
        assert store.query(layer=SignalLayer.L1_DEFAULT, limit=1) == (r1.fact,)
        assert store.verify_integrity() == 2

    # SQLite triggers block UPDATE and DELETE directly.
    conn = sqlite3.connect(store_dir / "facts.sqlite3")
    try:
        for sql in ("UPDATE facts SET target = 'x'", "DELETE FROM facts"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(sql)
    finally:
        conn.close()

    # Deleting SQLite rebuilds cleanly from append-only JSONL.
    (store_dir / "facts.sqlite3").unlink()
    with FactStore(store_dir) as rebuilt:
        assert rebuilt.verify_integrity() == 2
        assert len(rebuilt.all_facts()) == 2


def test_store_blocks_artifact_traversal_and_symlink_escape(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-data", encoding="utf-8")

    with FactStore(store_dir) as store:
        ref = store.write_raw_artifact("clean structured summary\n")
        assert store.read_raw_artifact(ref) == "clean structured summary\n"
        (store_dir / "artifacts" / "sym.txt").symlink_to(outside)

        for bad_ref in (
            "../outside.txt",
            "/etc/passwd",
            "artifacts/sym.txt",
            "artifacts/../../outside.txt",
        ):
            with pytest.raises(FactIntegrityError):
                store.read_raw_artifact(bad_ref)

        escaping_fact = Fact.create(
            role="control",
            instance_id="h1",
            provenance=_prov(),
            metrics={"line_count": 1},
            summary="clean",
            raw_artifact_ref="../outside.txt",
        )
        with pytest.raises(FactIntegrityError):
            store.append(escaping_fact)
