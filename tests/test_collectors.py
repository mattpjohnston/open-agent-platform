"""Behavioral tests for local log, OTel JSONL, DNS, heaptrack, and sysdiagnose collectors."""

from __future__ import annotations

import io
import json
import os
import tarfile
import zipfile
from typing import TYPE_CHECKING

import pytest

from oap.evidence import (
    REDACTED,
    AuditLog,
    CollectionRequest,
    FactStore,
    collect_evidence,
)
from oap.models import AccessLease, AuditReason, LeaseId, SignalLayer
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Callable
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

        log_res = collect_evidence("local-log", FIXTURES_DIR / "local_service.log", req)
        assert log_res.fact is not None
        assert log_res.fact.provenance.layer is SignalLayer.L1_DEFAULT
        assert log_res.fact.metrics_dict() == {
            "error_count": 2,
            "info_count": 2,
            "line_count": 5,
            "warn_count": 1,
        }

        otel_res = collect_evidence("otel-jsonl", FIXTURES_DIR / "otel_spans.jsonl", req)
        assert otel_res.fact is not None
        assert otel_res.fact.provenance.layer is SignalLayer.L1_DEFAULT
        assert otel_res.fact.metrics_dict()["span_count"] == 3
        assert otel_res.fact.metrics_dict()["error_span_count"] == 1
        assert otel_res.fact.metrics_dict()["unique_operations"] == 2
        assert otel_res.fact.metrics_dict()["max_duration_ms"] == 250.0

        dns_res = collect_evidence("dns-capture", FIXTURES_DIR / "dns_dig.txt", req)
        assert dns_res.fact is not None
        assert dns_res.fact.provenance.layer is SignalLayer.L2_BOUNDARY
        assert dns_res.fact.metrics_dict() == {
            "dns_addresses_returned": 5,
            "dns_error_count": 1,
            "dns_max_addresses_per_query": 5,
            "dns_max_query_ms": 82.0,
            "dns_query_count": 2,
        }

        heap_res = collect_evidence("heaptrack", FIXTURES_DIR / "heaptrack_summary.txt", req)
        assert heap_res.fact is not None
        assert heap_res.fact.provenance.layer is SignalLayer.L3_PROCESS
        assert heap_res.fact.metrics_dict()["allocation_calls"] == 184_200
        assert heap_res.fact.metrics_dict()["temporary_allocations"] == 41_200
        assert heap_res.fact.metrics_dict()["peak_heap_bytes"] == 512_500_000
        assert heap_res.fact.metrics_dict()["leaked_bytes"] == 128_000_000

        sys_res = collect_evidence("sysdiagnose", FIXTURES_DIR / "sysdiagnose_bundle", req)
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


def test_all_collectors_scrub_runtime_secrets_including_encoded_nested_and_metadata(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    # Include a secret in the filename itself and in instance_id (P0-1)
    log_copy = tmp_path / f"dirty-{fake_secrets.github_pat}.log"
    log_copy.write_text(
        (FIXTURES_DIR / "local_service.log").read_text(encoding="utf-8")
        + f"2026-12-07T18:00:12Z ERROR auth failed token={fake_secrets.github_pat}\n",
        encoding="utf-8",
    )

    # Nested escaped JSON, JSON-escaped truncated PEM, and URL-encoded KV in OTel JSONL
    otel_copy = tmp_path / "dirty_otel.jsonl"
    otel_copy.write_text(
        (FIXTURES_DIR / "otel_spans.jsonl").read_text(encoding="utf-8")
        + json.dumps(
            {
                "name": "auth.verify",
                "duration_ms": 15.0,
                "status": "ERROR",
                "attributes": {
                    "authorization": f"Bearer {fake_secrets.bearer_token}",
                    "nested_log": json.dumps({"api_key": fake_secrets.kv_secret}),
                    "pem_err": fake_secrets.pem_truncated,
                    "callback": (
                        f"https://x.test/?next=https%3A%2F%2Fy%2F%3Fapi_key%3D{fake_secrets.kv_secret}"
                    ),
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    dns_copy = tmp_path / "dirty_dns.txt"
    dns_copy.write_text(
        (FIXTURES_DIR / "dns_dig.txt").read_text(encoding="utf-8")
        + f"; debug oauth={fake_secrets.oauth_ya29}\n",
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
                extra = (
                    f"\n{fake_secrets.pem_block}\n"
                    f"api_token={fake_secrets.kv_secret}\n"
                    f"Authorization%3A%20Bearer%20{fake_secrets.bearer_token}\n"
                    + json.dumps({"msg": json.dumps({"client_secret": fake_secrets.kv_secret})})
                    + "\n"
                )
                data += extra.encode()
            info = tarfile.TarInfo(name=f"bundle/{file_path.name}")
            info.size = len(data)
            arc.addfile(info, io.BytesIO(data))

    audit_log = AuditLog(tmp_path / "audit.jsonl")
    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=_full_lease(),
            role="variable",
            instance_id=f"host-{fake_secrets.api_sk}",
            target="storage-client",
            now_epoch=1000,
            audit_log=audit_log,
            store=store,
        )
        results = [
            collect_evidence("local-log", log_copy, req),
            collect_evidence("otel-jsonl", otel_copy, req),
            collect_evidence("dns-capture", dns_copy, req),
            collect_evidence("heaptrack", heap_copy, req),
            collect_evidence("sysdiagnose", sys_tar, req),
        ]

        injected_values = [
            fake_secrets.github_pat,
            fake_secrets.bearer_token,
            fake_secrets.oauth_ya29,
            fake_secrets.api_sk,
            fake_secrets.kv_secret,
            "FAKEBASE64KEYBODY",
        ]
        for res in results:
            assert res.fact is not None
            assert res.fact.redactions_count >= 1
            assert res.fact.raw_artifact_ref is not None
            raw_artifact = store.read_raw_artifact(res.fact.raw_artifact_ref)
            assert REDACTED in raw_artifact
            for secret in injected_values:
                assert secret not in res.fact.instance_id
                assert secret not in res.fact.provenance.source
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
        res_layer = collect_evidence("sysdiagnose", FIXTURES_DIR / "sysdiagnose_bundle", l2_req)
        assert res_layer.fact is None
        assert res_layer.audit.reason is AuditReason.LAYER_EXCEEDS_LEASE

        res_target = collect_evidence(
            "dns-capture",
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

        res_bytes = collect_evidence(
            "heaptrack",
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

        # P1-9: directory bundle rejects an oversized sparse file via stat before reading it
        sparse_dir = tmp_path / "sparse_bundle"
        sparse_dir.mkdir()
        huge = sparse_dir / "huge.log"
        with huge.open("wb") as fh:
            os.ftruncate(fh.fileno(), 512 * 1024 * 1024)
        res_sparse = collect_evidence(
            "sysdiagnose",
            sparse_dir,
            CollectionRequest(
                lease=_full_lease(max_bytes=4096),
                role="variable",
                instance_id="host-1",
                target="storage-client",
                now_epoch=1000,
                audit_log=audit_log,
                store=store,
            ),
        )
        assert res_sparse.fact is None
        assert res_sparse.audit.reason is AuditReason.BYTE_CAP_EXCEEDED

        res_expired = collect_evidence(
            "local-log",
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

        res_qps = collect_evidence(
            "otel-jsonl",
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
    assert len(audit_log.entries()) == 6


def test_collectors_reject_malformed_inputs_and_archive_security_escapes(tmp_path: Path) -> None:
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
        collect_evidence("otel-jsonl", bad_otel, req)

    # Zip traversal, backslash escape, and zip symlink (P2-13)
    for name, member in (("escape.zip", "../escape.txt"), ("win.zip", "..\\escape.txt")):
        zpath = tmp_path / name
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr(member, "evil")
        with pytest.raises(ValueError, match="Unsafe archive member"):
            collect_evidence("sysdiagnose", zpath, req)

    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("bundle/sym.txt")
        zi.external_attr = 0o120777 << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="Symlink"):
        collect_evidence("sysdiagnose", sym_zip, req)

    # Zip bomb bounded read
    zbomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zbomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bundle/big.txt", "A" * 200_000)
    res_bomb = collect_evidence("sysdiagnose", zbomb, req)
    assert res_bomb.fact is None
    assert res_bomb.audit.reason is AuditReason.BYTE_CAP_EXCEEDED

    # Tar traversal, absolute path, symlink, hardlink, and FIFO (P2-13)
    def _tar_link(arc: tarfile.TarFile, name: str, kind: bytes) -> None:
        ti = tarfile.TarInfo(name)
        ti.type = kind
        ti.linkname = "/etc/passwd"
        arc.addfile(ti)

    def _tar_fifo(arc: tarfile.TarFile, name: str) -> None:
        ti = tarfile.TarInfo(name)
        ti.type = tarfile.FIFOTYPE
        arc.addfile(ti)

    tar_cases: list[tuple[str, Callable[[tarfile.TarFile], None]]] = [
        ("dotdot.tar.gz", lambda a: a.addfile(tarfile.TarInfo("../evil.txt"), io.BytesIO(b"x"))),
        ("abs.tar.gz", lambda a: a.addfile(tarfile.TarInfo("/etc/evil.txt"), io.BytesIO(b"x"))),
        ("sym.tar.gz", lambda a: _tar_link(a, "bundle/sym.txt", tarfile.SYMTYPE)),
        ("lnk.tar.gz", lambda a: _tar_link(a, "bundle/hard.txt", tarfile.LNKTYPE)),
        ("fifo.tar.gz", lambda a: _tar_fifo(a, "bundle/pipe.txt")),
    ]
    for name, populate in tar_cases:
        tpath = tmp_path / name
        with tarfile.open(tpath, "w:gz") as arc:
            populate(arc)
        with pytest.raises(ValueError, match="Unsafe"):
            collect_evidence("sysdiagnose", tpath, req)

    good_zip = tmp_path / "sysdiagnose.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        for file_path in sorted((FIXTURES_DIR / "sysdiagnose_bundle").iterdir()):
            zf.writestr(f"bundle/{file_path.name}", file_path.read_text(encoding="utf-8"))
    zip_res = collect_evidence("sysdiagnose", good_zip, req)
    assert zip_res.fact is not None
    assert zip_res.fact.metrics_dict()["unanswered_mach_reply_tickets"] == 2

    single_res = collect_evidence(
        "sysdiagnose", FIXTURES_DIR / "sysdiagnose_bundle" / "lsmp.txt", req
    )
    assert single_res.fact is not None
    assert single_res.fact.metrics_dict()["total_mach_ports"] == 3

    bad_dir = tmp_path / "symlink_bundle"
    bad_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret-outside", encoding="utf-8")
    (bad_dir / "link.txt").symlink_to(outside)
    with pytest.raises(ValueError, match="Symlink"):
        collect_evidence("sysdiagnose", bad_dir, req)

    # OTLP lines with explicit null scopeSpans / spans must not raise TypeError
    null_otel = tmp_path / "null_spans.jsonl"
    null_otel.write_text(
        json.dumps({"resourceSpans": [{"scopeSpans": None}, {"scopeSpans": [{"spans": None}]}]})
        + "\n"
        + json.dumps({"name": "health.ping", "duration_ms": 1.0, "status": "OK"})
        + "\n",
        encoding="utf-8",
    )
    null_res = collect_evidence("otel-jsonl", null_otel, req)
    assert null_res.fact is not None
    assert null_res.fact.metrics_dict()["span_count"] == 1


def test_collect_evidence_stores_benign_english_logs_and_blocks_or_scrubs_r3_bypasses(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    benign_lines = [
        "2026-12-07T18:00:00Z ERROR basic authentication failed on worker 3",
        "2026-12-07T18:00:01Z INFO basic validation passed for config",
        "2026-12-07T18:00:02Z INFO Basic settings loaded cleanly",
        "2026-12-07T18:00:03Z INFO bearer checking completed",
        "2026-12-07T18:00:04Z INFO parsed token\n=count",
        "2026-12-07T18:00:05Z ERROR invalid token: Optional[str]",
        "2026-12-07T18:00:06Z INFO password: required for admin login",
        "2026-12-07T18:00:07Z WARN api_key: missing",
    ]
    benign_log = tmp_path / "benign.log"
    benign_log.write_text("\n".join(benign_lines) + "\n", encoding="utf-8")

    kv = fake_secrets.kv_secret
    ghp = fake_secrets.github_pat
    pem_open = fake_secrets.pem_truncated.splitlines()[0]
    bypass_log = tmp_path / "r3_bypasses.log"
    bypass_log.write_text(
        "\n".join(
            [
                f"err={pem_open}%0AFAKEBASE64KEYBODY0123456789ABCDEF",
                json.dumps({"a": json.dumps({"k": fake_secrets.pem_truncated})}),
                f"{fake_secrets.pem_truncated} \nSECONDLINEKEYBODY012345",
                f"{pem_open}\nProc-Type: 4,ENCRYPTED\n\nFAKEBASE64KEYBODY0123456789ABCDEF",
                "-----BEGIN "
                + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\n"
                + "FAKEBASE64KEYBODY0123456789ABCDEF\n-----END "
                + "PGP PRIVATE KEY BLOCK-----",
                f"https://x.test/?api_key%3Dpart1%20{kv}",
                f"https://x.test/?api_key%3Dpart1%26{kv}",
                f"https://x.test/?x={fake_secrets.oauth_ya29[:5]}abc%2F{kv}0123456789",
                f"Authorization: ApiKey {kv}",
                f'"{ghp[:10]}\n{ghp[10:]}"',
                f"val={ghp[:10]}\n{ghp[10:]},ok=1",
                json.dumps({"a": json.dumps({"b": json.dumps({"api_key": kv})})}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=_full_lease(),
            role="control",
            instance_id="host-1",
            target="storage-client",
            now_epoch=1000,
            store=store,
        )
        res_benign = collect_evidence("local-log", benign_log, req)
        assert res_benign.fact is not None
        assert res_benign.fact.redactions_count == 0
        assert res_benign.fact.raw_artifact_ref is not None
        stored_benign = store.read_raw_artifact(res_benign.fact.raw_artifact_ref)
        assert stored_benign == benign_log.read_text(encoding="utf-8")

        res_bypass = collect_evidence("local-log", bypass_log, req)
        assert res_bypass.fact is not None
        assert res_bypass.fact.redactions_count >= 12
        assert res_bypass.fact.raw_artifact_ref is not None
        stored_bypass = store.read_raw_artifact(res_bypass.fact.raw_artifact_ref)
        for leak in (kv, ghp[10:], "FAKEBASE64KEYBODY", "SECONDLINEKEYBODY"):
            assert leak not in stored_bypass
        assert store.verify_integrity() == 2
