"""Behavioral tests for graduated read-only leases, audit logs, and immutable FactStore."""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from typing import TYPE_CHECKING, Any, cast

import pytest

from oap.evidence import (
    AuditLog,
    FactIntegrityError,
    FactStore,
    UnredactedWriteError,
    collect_fact,
)
from oap.models import (
    AccessLease,
    AuditReason,
    Fact,
    FactId,
    LeaseId,
    Provenance,
    SignalLayer,
)

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _make_lease(
    *,
    target: str = "storage-client",
    max_layer: SignalLayer = SignalLayer.L2_BOUNDARY,
    max_bytes: int = 1024,
    max_qps: float = 2.0,
    expires_at_epoch: int = 1500,
) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-01"),
        actor="agent-investigator",
        target=target,
        max_layer=max_layer,
        read_only=True,
        max_bytes=max_bytes,
        max_qps=max_qps,
        expires_at_epoch=expires_at_epoch,
    )


def _make_prov(
    *,
    source: str = "service.log",
    layer: SignalLayer = SignalLayer.L1_DEFAULT,
    target: str = "storage-client",
) -> Provenance:
    return Provenance(
        source=source,
        layer=layer,
        target=target,
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:10:00Z",
        tool_version="oap-0.1.0",
        collector="local-log",
        redaction_applied=True,
    )


def test_type_and_boundary_invariants_reject_illegal_states() -> None:
    with pytest.raises(ValueError, match="redaction"):
        Provenance(
            source="log",
            layer=SignalLayer.L1_DEFAULT,
            target="svc",
            window_start="2026-12-07T18:00:00Z",
            window_end="2026-12-07T18:10:00Z",
            tool_version="oap-0.1.0",
            collector="local-log",
            redaction_applied=cast("Any", False),
        )

    with pytest.raises(ValueError, match="read_only"):
        AccessLease(
            lease_id=LeaseId("lease-bad"),
            actor="agent",
            target="svc",
            max_layer=SignalLayer.L1_DEFAULT,
            read_only=cast("Any", False),
            max_bytes=512,
            max_qps=1.0,
            expires_at_epoch=2000,
        )

    with pytest.raises(ValueError, match="timezone"):
        Provenance(
            source="log",
            layer=SignalLayer.L1_DEFAULT,
            target="svc",
            window_start="2026-12-07T18:00:00",
            window_end="2026-12-07T18:10:00Z",
            tool_version="oap-0.1.0",
            collector="local-log",
            redaction_applied=True,
        )

    with pytest.raises(ValueError, match="window_end"):
        Provenance(
            source="log",
            layer=SignalLayer.L1_DEFAULT,
            target="svc",
            window_start="2026-12-07T18:10:00Z",
            window_end="2026-12-07T18:00:00Z",
            tool_version="oap-0.1.0",
            collector="local-log",
            redaction_applied=True,
        )

    prov = _make_prov()
    with pytest.raises(ValueError, match="fact_id mismatch"):
        Fact(
            fact_id=FactId("fact_0000000000000000"),
            role="control",
            instance_id="host-1",
            provenance=prov,
            metrics=(("errors", 0),),
            summary="ok",
            redactions_count=0,
        )

    with pytest.raises(ValueError, match="Invalid metric"):
        Fact.create(
            role="control",
            instance_id="host-1",
            provenance=prov,
            metrics={"bad": float("nan")},
            summary="ok",
            redactions_count=0,
        )


def test_lease_rejections_and_append_only_audit_log(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    audit_log = AuditLog(audit_path)
    lease = _make_lease(max_layer=SignalLayer.L2_BOUNDARY, max_bytes=120, max_qps=2.0)

    with FactStore(tmp_path / "store") as store:
        expired = collect_fact(
            lease=lease,
            now_epoch=1501,
            current_qps=1.0,
            role="variable",
            instance_id="host-1",
            provenance=_make_prov(),
            metrics={"errors": 1},
            summary="expired check",
            audit_log=audit_log,
            store=store,
        )
        assert expired.fact is None
        assert not expired.audit.allowed
        assert expired.audit.reason is AuditReason.LEASE_EXPIRED

        wrong_target = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=1.0,
            role="variable",
            instance_id="host-1",
            provenance=_make_prov(target="other-service"),
            metrics={"errors": 1},
            summary="target check",
            audit_log=audit_log,
            store=store,
        )
        assert wrong_target.fact is None
        assert wrong_target.audit.reason is AuditReason.TARGET_OUT_OF_SCOPE

        too_deep = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=1.0,
            role="variable",
            instance_id="host-1",
            provenance=_make_prov(layer=SignalLayer.L3_PROCESS),
            metrics={"leaked_bytes": 1024},
            summary="layer escalation check",
            audit_log=audit_log,
            store=store,
        )
        assert too_deep.fact is None
        assert too_deep.audit.reason is AuditReason.LAYER_EXCEEDS_LEASE

        overloaded = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=2.5,
            role="variable",
            instance_id="host-1",
            provenance=_make_prov(),
            metrics={"errors": 1},
            summary="qps check",
            audit_log=audit_log,
            store=store,
        )
        assert overloaded.fact is None
        assert overloaded.audit.reason is AuditReason.LOAD_CAP_EXCEEDED

        oversized = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=1.0,
            role="variable",
            instance_id="host-1",
            provenance=_make_prov(),
            metrics={"errors": 1},
            summary="x" * 200,
            audit_log=audit_log,
            store=store,
        )
        assert oversized.fact is None
        assert oversized.audit.reason is AuditReason.BYTE_CAP_EXCEEDED

        assert store.all_facts() == ()

    reloaded = AuditLog(audit_path).entries()
    assert [entry.reason for entry in reloaded] == [
        AuditReason.LEASE_EXPIRED,
        AuditReason.TARGET_OUT_OF_SCOPE,
        AuditReason.LAYER_EXCEEDS_LEASE,
        AuditReason.LOAD_CAP_EXCEEDED,
        AuditReason.BYTE_CAP_EXCEEDED,
    ]
    assert all(not entry.allowed and entry.bytes_returned == 0 for entry in reloaded)


def test_store_rejects_unredacted_writes_across_all_fact_fields_and_encodings(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    prov = _make_prov()
    with FactStore(tmp_path / "store") as store:
        leaky_facts = [
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=prov,
                metrics={"errors": 1},
                summary=f"leaked {fake_secrets.github_pat}",
                redactions_count=0,
            ),
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=prov,
                metrics={"header": f"Bearer {fake_secrets.bearer_token}"},
                summary="clean summary",
                redactions_count=0,
            ),
            # P0-1: metadata fields and metric keys must also fail closed
            Fact.create(
                role="variable",
                instance_id=f"host-{fake_secrets.api_sk}",
                provenance=prov,
                metrics={"errors": 1},
                summary="clean",
                redactions_count=0,
            ),
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=_make_prov(source=f"log-{fake_secrets.github_pat}.log"),
                metrics={"errors": 1},
                summary="clean",
                redactions_count=0,
            ),
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=_make_prov(target=f"svc-{fake_secrets.api_sk}"),
                metrics={"errors": 1},
                summary="clean",
                redactions_count=0,
            ),
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=prov,
                metrics={f"key_{fake_secrets.github_pat}": 1},
                summary="clean",
                redactions_count=0,
            ),
            # Structural decoded-form boundary check (deeply escaped JSON)
            Fact.create(
                role="variable",
                instance_id="host-1",
                provenance=prov,
                metrics={"errors": 1},
                summary=json.dumps(
                    {"a": json.dumps({"b": json.dumps({"api_key": fake_secrets.kv_secret})})}
                ),
                redactions_count=0,
            ),
        ]
        for fact in leaky_facts:
            with pytest.raises(UnredactedWriteError):
                store.append(fact)

        with pytest.raises(UnredactedWriteError):
            store.write_raw_artifact(f"token={fake_secrets.oauth_ya29}")

        with pytest.raises(UnredactedWriteError):
            store.write_raw_artifact(
                f"https://cb.test/?next=https%3A%2F%2Fx%2F%3Fapi_key%3D{fake_secrets.kv_secret}"
            )

        with pytest.raises(UnredactedWriteError, match="raw_artifact_ref"):
            collect_fact(
                lease=_make_lease(),
                now_epoch=1000,
                current_qps=1.0,
                role="variable",
                instance_id="host-1",
                provenance=prov,
                metrics={"errors": 1},
                summary="clean",
                raw_artifact_ref=f"artifacts/{fake_secrets.github_pat}.txt",
            )

        bad_target = f"svc-{fake_secrets.api_sk}"
        with pytest.raises(UnredactedWriteError, match=r"provenance\.target"):
            collect_fact(
                lease=_make_lease(target=bad_target),
                now_epoch=1000,
                current_qps=1.0,
                role="variable",
                instance_id="host-1",
                provenance=_make_prov(target=bad_target),
                metrics={"errors": 1},
                summary="clean",
            )

        # P2-10: non-artifacts/ escaping ref rejected on append and on verify_integrity
        escaping_fact = Fact.create(
            role="control",
            instance_id="host-1",
            provenance=prov,
            metrics={"errors": 0},
            summary="clean",
            redactions_count=0,
            raw_artifact_ref="../outside.txt",
        )
        with pytest.raises(FactIntegrityError):
            store.append(escaping_fact)

        clean_fact = Fact.create(
            role="control",
            instance_id="host-1",
            provenance=prov,
            metrics={"errors": 0},
            summary="clean",
            redactions_count=0,
        )
        bad_dict = clean_fact.to_dict()
        bad_prov = dict(cast("dict[str, object]", bad_dict["provenance"]))
        bad_prov["redaction_applied"] = False
        bad_dict["provenance"] = bad_prov
        with pytest.raises(ValueError, match="redaction_applied"):
            Fact.from_dict(bad_dict)

        assert store.all_facts() == ()

    # P2-10: verify_integrity also rejects an escaping ref loaded from disk
    tamper_root = tmp_path / "tamper_store"
    tamper_root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("clean-but-outside", encoding="utf-8")
    tamper_fact = Fact.create(
        role="control",
        instance_id="host-1",
        provenance=prov,
        metrics={"errors": 0},
        summary="clean",
        redactions_count=0,
        raw_artifact_ref="../outside.txt",
    )
    (tamper_root / "facts.jsonl").write_text(
        json.dumps(tamper_fact.to_dict(), sort_keys=True) + "\n", encoding="utf-8"
    )
    with FactStore(tamper_root) as tamper_store, pytest.raises(FactIntegrityError):
        tamper_store.verify_integrity()

    conn = sqlite3.connect(tmp_path / "store" / "facts.sqlite3")
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO facts (fact_id, role, target, layer, instance_id, collector, "
                "redaction_applied, fact_json) VALUES "
                "('fact_bad', 'control', 't', 1, 'h1', 'c', 0, '{}')"
            )
    finally:
        conn.close()


def test_fact_store_immutability_idempotency_rebuild_and_query(tmp_path: Path) -> None:
    store_root = tmp_path / "store"
    lease = _make_lease(max_bytes=4096)

    with FactStore(store_root) as store:
        res1 = collect_fact(
            lease=lease,
            now_epoch=1000,
            current_qps=1.0,
            role="control",
            instance_id="host-ctrl-1",
            provenance=_make_prov(layer=SignalLayer.L1_DEFAULT),
            metrics={"error_count": 0},
            summary="control baseline",
            raw_text="2026-12-07T18:00:00Z INFO healthy\n",
            store=store,
        )
        res2 = collect_fact(
            lease=lease,
            now_epoch=1005,
            current_qps=1.0,
            role="variable",
            instance_id="host-var-1",
            provenance=_make_prov(layer=SignalLayer.L2_BOUNDARY),
            metrics={"dns_addresses_returned": 400},
            summary="variable dns spike",
            store=store,
        )
        assert res1.fact is not None
        assert res2.fact is not None

        with pytest.raises(dataclasses.FrozenInstanceError):
            cast("Any", res1.fact).summary = "mutated"

        assert store.append(res1.fact) is False
        assert len(store.all_facts()) == 2
        assert len(store.jsonl_path.read_text(encoding="utf-8").splitlines()) == 2

        assert store.get(res1.fact.fact_id) == res1.fact
        assert store.query(role="variable", layer=SignalLayer.L2_BOUNDARY) == (res2.fact,)
        assert store.query(limit=1) == (res1.fact,)
        assert res1.fact.raw_artifact_ref is not None
        assert "healthy" in store.read_raw_artifact(res1.fact.raw_artifact_ref)

        with pytest.raises(FactIntegrityError):
            store.read_raw_artifact("../facts.jsonl")

        assert store.verify_integrity() == 2

    conn = sqlite3.connect(store_root / "facts.sqlite3")
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE facts SET fact_json = '{}'")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("DELETE FROM facts")
    finally:
        conn.close()

    (store_root / "facts.sqlite3").unlink()
    with FactStore(store_root) as rebuilt:
        assert rebuilt.verify_integrity() == 2
        assert len(rebuilt.all_facts()) == 2
