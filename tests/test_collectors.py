"""Behavioral tests for local log, OTel JSONL, DNS, heaptrack, and sysdiagnose collectors."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from typing import TYPE_CHECKING

import pytest

from oap.evidence import (
    REDACTED,
    AuditLog,
    CollectionRequest,
    FactStore,
    collect_dns_capture,
    collect_heaptrack,
    collect_local_log,
    collect_otel_jsonl,
    collect_sysdiagnose,
)
from oap.models import AccessLease, AuditReason, LeaseId, SignalLayer
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _full_lease(
    *,
    target: str = "storage-client",
    max_layer: SignalLayer = SignalLayer.L4_KERNEL,
    max_bytes: int = 32_768,
    max_qps: float = 10.0,
    expires_at_epoch: int = 2000,
) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-collectors"),
        actor="agent-debugger",
        target=target,
        max_layer=max_layer,
        read_only=True,
        max_bytes=max_bytes,
        max_qps=max_qps,
        expires_at_epoch=expires_at_epoch,
    )


def test_collectors_parse_committed_fixtures_into_fact_store(tmp_path: Path) -> None:
    audit_log = AuditLog(tmp_path / "audit.jsonl")
    lease = _full_lease()

    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=lease,
            role="variable",
            instance_id="host-var-1",
            target="storage-client",
            now_epoch=1000,
            audit_log=audit_log,
            store=store,
        )

        log_res = collect_local_log(FIXTURES_DIR / "local_service.log", req)
        assert log_res.fact is not None
        assert log_res.fact.provenance.layer is SignalLayer.L1_DEFAULT
        assert log_res.fact.metrics_dict() == {
            "error_count": 2,
            "info_count": 2,
            "line_count": 5,
            "warn_count": 1,
        }

        otel_res = collect_otel_jsonl(FIXTURES_DIR / "otel_spans.jsonl", req)
        assert otel_res.fact is not None
        assert otel_res.fact.provenance.layer is SignalLayer.L1_DEFAULT
        assert otel_res.fact.metrics_dict()["span_count"] == 3
        assert otel_res.fact.metrics_dict()["error_span_count"] == 1
        assert otel_res.fact.metrics_dict()["unique_operations"] == 2
        assert otel_res.fact.metrics_dict()["max_duration_ms"] == 250.0

        dns_res = collect_dns_capture(FIXTURES_DIR / "dns_dig.txt", req)
        assert dns_res.fact is not None
        assert dns_res.fact.provenance.layer is SignalLayer.L2_BOUNDARY
        assert dns_res.fact.metrics_dict() == {
            "dns_addresses_returned": 5,
            "dns_error_count": 1,
            "dns_max_addresses_per_query": 5,
            "dns_max_query_ms": 82.0,
            "dns_query_count": 2,
        }

        heap_res = collect_heaptrack(FIXTURES_DIR / "heaptrack_summary.txt", req)
        assert heap_res.fact is not None
        assert heap_res.fact.provenance.layer is SignalLayer.L3_PROCESS
        assert heap_res.fact.metrics_dict()["allocation_calls"] == 184_200
        assert heap_res.fact.metrics_dict()["temporary_allocations"] == 41_200
        assert heap_res.fact.metrics_dict()["peak_heap_bytes"] == 512_500_000
        assert heap_res.fact.metrics_dict()["leaked_bytes"] == 128_000_000

        sys_res = collect_sysdiagnose(FIXTURES_DIR / "sysdiagnose_bundle", req)
        assert sys_res.fact is not None
        assert sys_res.fact.provenance.layer is SignalLayer.L4_KERNEL
        assert sys_res.fact.metrics_dict() == {
            "bundle_file_count": 2,
            "socket_error_events": 1,
            "total_mach_ports": 3,
            "unanswered_mach_reply_tickets": 2,
            "vfs_timeout_events": 1,
        }

        assert store.verify_integrity() == 5
        assert len(audit_log.entries()) == 5
        assert all(entry.allowed for entry in audit_log.entries())


def test_all_collectors_scrub_runtime_synthesized_secrets_from_fixtures(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    log_copy = tmp_path / "dirty.log"
    log_copy.write_text(
        (FIXTURES_DIR / "local_service.log").read_text(encoding="utf-8")
        + f"2026-12-07T18:00:12Z ERROR auth failed token={fake_secrets.github_pat}\n",
        encoding="utf-8",
    )

    otel_copy = tmp_path / "dirty_otel.jsonl"
    otel_copy.write_text(
        (FIXTURES_DIR / "otel_spans.jsonl").read_text(encoding="utf-8")
        + json.dumps(
            {
                "name": "auth.verify",
                "duration_ms": 15.0,
                "status": "ERROR",
                "attributes": {"authorization": f"Bearer {fake_secrets.bearer_token}"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    dns_copy = tmp_path / "dirty_dns.jsonl"
    dns_copy.write_text(
        json.dumps(
            {
                "query": "storage.internal",
                "answers": ["10.0.0.1", "10.0.0.2"],
                "status": "NOERROR",
                "latency_ms": 9.5,
                "debug_note": f"oauth={fake_secrets.oauth_ya29}",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    heap_copy = tmp_path / "dirty_heaptrack.txt"
    heap_copy.write_text(
        (FIXTURES_DIR / "heaptrack_summary.txt").read_text(encoding="utf-8")
        + f"env api_key={fake_secrets.api_sk}\n",
        encoding="utf-8",
    )

    sys_tar = tmp_path / "sysdiagnose.tar.gz"
    with tarfile.open(sys_tar, "w:gz") as arc:
        for file_path in sorted((FIXTURES_DIR / "sysdiagnose_bundle").iterdir()):
            data = file_path.read_bytes()
            if file_path.name == "kernel.log":
                data += f"\n{fake_secrets.pem_block}\n".encode()
            info = tarfile.TarInfo(name=f"bundle/{file_path.name}")
            info.size = len(data)
            arc.addfile(info, io.BytesIO(data))

    audit_log = AuditLog(tmp_path / "audit.jsonl")
    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=_full_lease(),
            role="variable",
            instance_id="host-dirty",
            target="storage-client",
            now_epoch=1000,
            audit_log=audit_log,
            store=store,
        )
        results = [
            collect_local_log(log_copy, req),
            collect_otel_jsonl(otel_copy, req),
            collect_dns_capture(dns_copy, req),
            collect_heaptrack(heap_copy, req),
            collect_sysdiagnose(sys_tar, req),
        ]

        injected_values = [
            fake_secrets.github_pat,
            fake_secrets.bearer_token,
            fake_secrets.oauth_ya29,
            fake_secrets.api_sk,
            "FAKEBASE64KEYBODY",
        ]
        for res in results:
            assert res.fact is not None
            assert res.fact.redactions_count >= 1
            assert res.fact.raw_artifact_ref is not None
            raw_artifact = store.read_raw_artifact(res.fact.raw_artifact_ref)
            assert REDACTED in raw_artifact
            for secret in injected_values:
                assert secret not in res.fact.summary
                assert secret not in json.dumps(res.fact.metrics_dict())
                assert secret not in raw_artifact

        jsonl_text = store.jsonl_path.read_text(encoding="utf-8")
        db_bytes = store.db_path.read_bytes()
        for secret in injected_values:
            assert secret not in jsonl_text
            assert secret.encode("utf-8") not in db_bytes

        assert store.verify_integrity() == 5


def test_collectors_enforce_lease_layer_target_expiry_qps_and_byte_caps(tmp_path: Path) -> None:
    audit_log = AuditLog(tmp_path / "audit.jsonl")
    with FactStore(tmp_path / "store") as store:
        l2_req = CollectionRequest(
            lease=_full_lease(max_layer=SignalLayer.L2_BOUNDARY),
            role="variable",
            instance_id="host-1",
            target="storage-client",
            now_epoch=1000,
            audit_log=audit_log,
            store=store,
        )
        res_layer = collect_sysdiagnose(FIXTURES_DIR / "sysdiagnose_bundle", l2_req)
        assert res_layer.fact is None
        assert res_layer.audit.reason is AuditReason.LAYER_EXCEEDS_LEASE

        res_target = collect_dns_capture(
            FIXTURES_DIR / "dns_dig.txt",
            CollectionRequest(
                lease=_full_lease(target="other-svc"),
                role="variable",
                instance_id="host-1",
                target="storage-client",
                now_epoch=1000,
                audit_log=audit_log,
                store=store,
            ),
        )
        assert res_target.fact is None
        assert res_target.audit.reason is AuditReason.TARGET_OUT_OF_SCOPE

        res_bytes = collect_heaptrack(
            FIXTURES_DIR / "heaptrack_summary.txt",
            CollectionRequest(
                lease=_full_lease(max_bytes=64),
                role="variable",
                instance_id="host-1",
                target="storage-client",
                now_epoch=1000,
                audit_log=audit_log,
                store=store,
            ),
        )
        assert res_bytes.fact is None
        assert res_bytes.audit.reason is AuditReason.BYTE_CAP_EXCEEDED

        res_expired = collect_local_log(
            FIXTURES_DIR / "local_service.log",
            CollectionRequest(
                lease=_full_lease(expires_at_epoch=500),
                role="variable",
                instance_id="host-1",
                target="storage-client",
                now_epoch=1000,
                audit_log=audit_log,
                store=store,
            ),
        )
        assert res_expired.fact is None
        assert res_expired.audit.reason is AuditReason.LEASE_EXPIRED

        res_qps = collect_otel_jsonl(
            FIXTURES_DIR / "otel_spans.jsonl",
            CollectionRequest(
                lease=_full_lease(max_qps=1.0),
                role="variable",
                instance_id="host-1",
                target="storage-client",
                now_epoch=1000,
                current_qps=3.0,
                audit_log=audit_log,
                store=store,
            ),
        )
        assert res_qps.fact is None
        assert res_qps.audit.reason is AuditReason.LOAD_CAP_EXCEEDED

        assert store.all_facts() == ()
    assert len(audit_log.entries()) == 5


def test_collectors_reject_malformed_inputs_and_archive_traversal(tmp_path: Path) -> None:
    req = CollectionRequest(
        lease=_full_lease(),
        role="variable",
        instance_id="host-1",
        target="storage-client",
        now_epoch=1000,
    )

    bad_otel = tmp_path / "bad_otel.jsonl"
    bad_otel.write_text("{not valid json}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed OTel JSONL"):
        collect_otel_jsonl(bad_otel, req)

    bad_zip = tmp_path / "escape.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.txt", "evil")
    with pytest.raises(ValueError, match="Unsafe archive member"):
        collect_sysdiagnose(bad_zip, req)

    bad_win_zip = tmp_path / "win_escape.zip"
    with zipfile.ZipFile(bad_win_zip, "w") as zf:
        zf.writestr("..\\escape.txt", "evil")
    with pytest.raises(ValueError, match="Unsafe archive member"):
        collect_sysdiagnose(bad_win_zip, req)

    good_zip = tmp_path / "sysdiagnose.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        for file_path in sorted((FIXTURES_DIR / "sysdiagnose_bundle").iterdir()):
            zf.writestr(f"bundle/{file_path.name}", file_path.read_text(encoding="utf-8"))
    zip_res = collect_sysdiagnose(good_zip, req)
    assert zip_res.fact is not None
    assert zip_res.fact.metrics_dict()["unanswered_mach_reply_tickets"] == 2

    single_res = collect_sysdiagnose(FIXTURES_DIR / "sysdiagnose_bundle" / "lsmp.txt", req)
    assert single_res.fact is not None
    assert single_res.fact.metrics_dict()["total_mach_ports"] == 3

    bad_dir = tmp_path / "symlink_bundle"
    bad_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret-outside", encoding="utf-8")
    (bad_dir / "link.txt").symlink_to(outside)
    with pytest.raises(ValueError, match="Symlink"):
        collect_sysdiagnose(bad_dir, req)
