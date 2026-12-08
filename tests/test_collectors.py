"""Behavioral tests for allowlist collectors, S1 fixtures, archive formats, and archive guards."""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
import zipfile
from typing import TYPE_CHECKING

import pytest

from oap.evidence import AuditLog, CollectionRequest, FactStore, collect_evidence
from oap.models import AccessLease, AuditReason, LeaseId, SignalLayer
from tests.conftest import FIXTURES_DIR

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _lease(
    *,
    target: str = "storage-client",
    max_layer: SignalLayer = SignalLayer.L4_KERNEL,
    max_bytes: int = 128_000,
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


def test_collectors_extract_allowlisted_structured_evidence_from_s1_fixtures(
    tmp_path: Path,
) -> None:
    audit_log = AuditLog(tmp_path / "audit.jsonl")
    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=_lease(),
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
        assert log_res.fact.raw_artifact_ref is None
        assert re.fullmatch(r"local-log:sha256:[0-9a-f]{16}", log_res.fact.provenance.source)
        assert log_res.fact.metrics_dict() == {
            "error_count": 2,
            "http_5xx_count": 1,
            "info_count": 2,
            "line_count": 5,
            "max_latency_ms": 210.0,
            "warn_count": 1,
        }
        # Free-text JSON keys ("msg", "attempt") were dropped at extraction.
        assert log_res.dropped_fields == 4

        otel_res = collect_evidence("otel-jsonl", FIXTURES_DIR / "otel_spans.jsonl", req)
        assert otel_res.fact is not None
        assert otel_res.fact.provenance.layer is SignalLayer.L1_DEFAULT
        assert otel_res.fact.raw_artifact_ref is None
        assert otel_res.fact.metrics_dict() == {
            "error_span_count": 1,
            "max_duration_ms": 250.0,
            "mean_duration_ms": 105.167,
            "span_count": 3,
            "unique_operations": 2,
        }

        dns_res = collect_evidence("dns-capture", FIXTURES_DIR / "dns_dig.txt", req)
        assert dns_res.fact is not None
        assert dns_res.fact.provenance.layer is SignalLayer.L2_BOUNDARY
        assert dns_res.fact.raw_artifact_ref is None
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
        assert heap_res.fact.raw_artifact_ref is None
        assert heap_res.fact.metrics_dict() == {
            "allocation_calls": 184_200,
            "leaked_bytes": 128_000_000,
            "peak_heap_bytes": 512_500_000,
            "peak_rss_bytes": 620_000_000,
            "temporary_allocations": 41_200,
            "total_runtime_seconds": 18.45,
        }

        sys_res = collect_evidence("sysdiagnose", FIXTURES_DIR / "sysdiagnose_bundle", req)
        assert sys_res.fact is not None
        assert sys_res.fact.provenance.layer is SignalLayer.L4_KERNEL
        assert sys_res.fact.raw_artifact_ref is None
        assert sys_res.fact.metrics_dict() == {
            "bundle_file_count": 2,
            "socket_error_events": 1,
            "total_mach_ports": 3,
            "unanswered_mach_reply_tickets": 2,
            "vfs_timeout_events": 1,
        }

        assert store.verify_integrity() == 5
        assert not (tmp_path / "store" / "artifacts").exists()
        assert len(audit_log.entries()) == 5
        assert all(entry.allowed for entry in audit_log.entries())


@pytest.mark.parametrize(
    ("suffix", "mode"),
    [(".tar", "w"), (".tar.gz", "w:gz"), (".tar.bz2", "w:bz2"), (".tar.xz", "w:xz")],
)
def test_sysdiagnose_supports_all_tar_variants_and_config_extensions(
    tmp_path: Path, suffix: str, mode: str
) -> None:
    archive = tmp_path / f"diag{suffix}"
    with tarfile.open(archive, mode) as tf:  # type: ignore[call-overload]
        for name, body in (
            ("kernel.log", b"2026-12-07T18:03:05Z kernel: VFS request timed out\n"),
            ("lsmp.txt", b"0x00001003 0xffff0001 receive - 0 --- 1 vfs-daemon\n"),
            ("config.yaml", b"timeout_s: 60\n"),
            ("app.conf", b"retries=3\n"),
            (".env", b"MODE=prod\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))

    req = CollectionRequest(
        lease=_lease(),
        role="control",
        instance_id="h1",
        target="storage-client",
        now_epoch=1000,
    )
    res = collect_evidence("sysdiagnose", archive, req)
    assert res.fact is not None
    assert res.fact.metrics_dict() == {
        "bundle_file_count": 5,
        "socket_error_events": 0,
        "total_mach_ports": 1,
        "unanswered_mach_reply_tickets": 0,
        "vfs_timeout_events": 1,
    }


def test_collectors_handle_null_otel_lists_and_dig_utc_when_dates(tmp_path: Path) -> None:
    req = CollectionRequest(
        lease=_lease(), role="control", instance_id="h1", target="storage-client", now_epoch=1000
    )
    otel = tmp_path / "null_spans.jsonl"
    otel.write_text(
        json.dumps({"resourceSpans": [{"scopeSpans": None}, {"scopeSpans": [{"spans": None}]}]})
        + "\n"
        + json.dumps({"name": "storage.read", "duration_ms": 5.0, "status": "OK"})
        + "\n",
        encoding="utf-8",
    )
    res_otel = collect_evidence("otel-jsonl", otel, req)
    assert res_otel.fact is not None
    assert res_otel.fact.metrics_dict()["span_count"] == 1

    dig = tmp_path / "dig_when.txt"
    dig.write_text(
        ";; Got answer:\n"
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        "storage.internal. 30 IN A 10.0.0.1\n"
        ";; Query time: 11 msec\n"
        ";; WHEN: Mon Dec 07 18:01:00 UTC 2026\n",
        encoding="utf-8",
    )
    res_dig = collect_evidence("dns-capture", dig, req)
    assert res_dig.fact is not None
    assert res_dig.fact.provenance.window_start == "2026-12-07T18:01:00Z"


def test_otel_collector_ignores_non_span_objects_and_handles_empty_status_and_falsy_names(
    tmp_path: Path,
) -> None:
    req = CollectionRequest(
        lease=_lease(), role="control", instance_id="h1", target="storage-client", now_epoch=1000
    )
    only_noise = tmp_path / "noise.jsonl"
    only_noise.write_text(json.dumps({"hello": "world"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="No valid OTel spans"):
        collect_evidence("otel-jsonl", only_noise, req)

    mixed = tmp_path / "mixed.jsonl"
    mixed.write_text(
        "\n".join(
            [
                json.dumps({"hello": "world"}),
                json.dumps({"name": 0, "duration_ms": 5.0, "status": {}}),
                json.dumps(
                    {"name": "", "duration_ms": 15.0, "status": {"code": 1, "message": "x"}}
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    res = collect_evidence("otel-jsonl", mixed, req)
    assert res.fact is not None
    assert res.fact.metrics_dict() == {
        "error_span_count": 0,
        "max_duration_ms": 15.0,
        "mean_duration_ms": 10.0,
        "span_count": 2,
        "unique_operations": 0,
    }
    # 1 non-span key + name=0 + name="" + status.message = 4 dropped fields; status={} is valid.
    assert res.dropped_fields == 4


def _add_tar_special(tf: tarfile.TarFile, name: str, kind: bytes, linkname: str = "") -> None:
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = linkname
    tf.addfile(ti)


@pytest.mark.parametrize(
    ("label", "builder"),
    [
        ("dotdot", lambda tf: tf.addfile(tarfile.TarInfo("../escape.txt"), io.BytesIO(b"x"))),
        ("abs", lambda tf: tf.addfile(tarfile.TarInfo("/etc/escape.txt"), io.BytesIO(b"x"))),
        ("backslash", lambda tf: tf.addfile(tarfile.TarInfo("a\\..\\x.txt"), io.BytesIO(b"x"))),
        ("symlink", lambda tf: _add_tar_special(tf, "b/sym.txt", tarfile.SYMTYPE, "/etc/passwd")),
        ("hardlink", lambda tf: _add_tar_special(tf, "b/lnk.txt", tarfile.LNKTYPE, "/etc/passwd")),
        ("fifo", lambda tf: _add_tar_special(tf, "b/pipe.txt", tarfile.FIFOTYPE)),
    ],
)
def test_sysdiagnose_tar_rejects_traversal_and_special_entries(
    tmp_path: Path, label: str, builder: Callable[[tarfile.TarFile], None]
) -> None:
    tpath = tmp_path / f"{label}.tar.gz"
    with tarfile.open(tpath, "w:gz") as tf:
        builder(tf)
    req = CollectionRequest(
        lease=_lease(), role="variable", instance_id="h1", target="storage-client", now_epoch=1000
    )
    with pytest.raises(ValueError, match="Unsafe"):
        collect_evidence("sysdiagnose", tpath, req)


def test_sysdiagnose_zip_dir_security_and_byte_caps(tmp_path: Path) -> None:
    req = CollectionRequest(
        lease=_lease(max_bytes=4096),
        role="variable",
        instance_id="h1",
        target="storage-client",
        now_epoch=1000,
    )
    for idx, bad_name in enumerate(("../evil.txt", "/etc/evil.txt", "..\\evil.txt")):
        zp = tmp_path / f"bad_{idx}.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr(bad_name, "x")
        with pytest.raises(ValueError, match="Unsafe"):
            collect_evidence("sysdiagnose", zp, req)

    zsym = tmp_path / "sym.zip"
    with zipfile.ZipFile(zsym, "w") as zf:
        zi = zipfile.ZipInfo("bundle/sym.txt")
        zi.external_attr = 0o120777 << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="Symlink"):
        collect_evidence("sysdiagnose", zsym, req)

    zbomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zbomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bundle/big.txt", "A" * 200_000)
    res_bomb = collect_evidence("sysdiagnose", zbomb, req)
    assert res_bomb.fact is None
    assert res_bomb.audit.reason is AuditReason.BYTE_CAP_EXCEEDED

    bdir = tmp_path / "sym_dir"
    bdir.mkdir()
    (bdir / "escape").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="Symlink"):
        collect_evidence("sysdiagnose", bdir, req)

    sparse_dir = tmp_path / "sparse_dir"
    sparse_dir.mkdir()
    with (sparse_dir / "huge.log").open("wb") as fh:
        os.ftruncate(fh.fileno(), 512 * 1024 * 1024)
    res_sparse = collect_evidence("sysdiagnose", sparse_dir, req)
    assert res_sparse.fact is None
    assert res_sparse.audit.reason is AuditReason.BYTE_CAP_EXCEEDED
