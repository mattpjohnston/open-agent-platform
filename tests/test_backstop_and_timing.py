"""Behavioral tests for FactStore secret backstop, zero benign false positives, and 1 MB timing."""

from __future__ import annotations

import base64
import io
import json
import sqlite3
import tarfile
import time
import urllib.parse
import zipfile
from typing import TYPE_CHECKING

import pytest

from oap.evidence import (
    DEFAULT_SECRET_BACKSTOP,
    CollectionRequest,
    CollectorKind,
    FactStore,
    UnredactedWriteError,
    collect_evidence,
    contains_detected_secret,
)
from oap.models import AccessLease, Fact, LeaseId, Provenance, SignalLayer

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _prov(
    *,
    source: str = "local-log:sha256:0123456789abcdef",
    target: str = "svc-a",
    collector: str = "local-log",
    tool_version: str = "oap-0.1.0",
) -> Provenance:
    return Provenance(
        source=source,
        layer=SignalLayer.L1_DEFAULT,
        target=target,
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:05:00Z",
        tool_version=tool_version,
        collector=collector,
        redaction_applied=True,
    )


def _lease(max_bytes: int = 2_000_000) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-bench"),
        actor="bench",
        target="svc-a",
        max_layer=SignalLayer.L4_KERNEL,
        read_only=True,
        max_bytes=max_bytes,
        max_qps=10.0,
        expires_at_epoch=2000,
    )


def test_store_backstop_refuses_detected_secrets_across_all_fields_and_classes(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    s = fake_secrets
    neutral = "abc123456"
    b64_uri = base64.b64encode(json.dumps({"api_key": neutral}).encode()).decode()
    secret_samples = [
        s.pem_full,
        s.pem_trunc,
        f"{s.pgp_open}\n{s.pem_body}\n{s.pgp_close}",
        f"{s.openssh_open}\n{s.pem_body}\n{s.openssh_close}",
        s.ghp,
        s.gho,
        s.github_pat,
        s.sk,
        s.sk_live,
        s.ya29,
        s.aiza,
        s.akia,
        s.asia,
        s.xoxb,
        s.jwt,
        f"Authorization: Bearer {s.bearer}",
        f'Authorization: Bearer "{s.kv}"',
        f"Authorization: ApiKey {s.kv}",
        f'Authorization: Digest username="u", response="{s.kv}"',
        f"Authorization: Bearer\n  {s.bearer}",
        f"Authorization:+Bearer+{s.bearer}",
        f"Bearer {s.bearer}",
        f"Basic {s.bearer}",
        "".join(["postgres", "://", "svc", ":", s.kv, "@db.internal/app"]),
        f"api_key={s.kv}",
        f'api_key="{s.kv}',
        f"api_key:\n{s.kv}",
        f"private-key={neutral}",
        json.dumps({"api_key": s.kv}),
        json.dumps({"msg": json.dumps({"api_token": s.kv})}),
        f"https://x.test/?api_key%3D{s.kv}",
        f"https://x.test/?q=api_key%253D{neutral}",
        f"gh%70_{s.ghp[4:]}",
        f"s%6b-{s.sk[3:]}",
        f"form={s.pem_open.replace(' ', '+')}%0A{s.pem_body}",
        f"data:application/json;base64,{b64_uri}",
        f"{s.ghp[:10]}\n{s.ghp[10:]}",
        urllib.parse.quote(s.pem_trunc, safe=""),
    ]
    for sample in secret_samples:
        assert contains_detected_secret(sample), f"Backstop missed secret sample: {sample[:40]!r}"

    with FactStore(tmp_path / "store") as store:
        bad_facts = [
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=_prov(),
                metrics={"a": 1},
                summary=f"leak {s.ghp}",
            ),
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=_prov(),
                metrics={"a": s.sk},
                summary="clean",
            ),
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=_prov(),
                metrics={f"k_{s.ghp}": 1},
                summary="clean",
            ),
            Fact.create(
                role="control",
                instance_id=f"host-{s.sk}",
                provenance=_prov(),
                metrics={"a": 1},
                summary="clean",
            ),
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=_prov(source=f"log-{s.ghp}.log"),
                metrics={"a": 1},
                summary="clean",
            ),
            Fact.create(
                role="control",
                instance_id="h1",
                provenance=_prov(target=f"svc-{s.akia}"),
                metrics={"a": 1},
                summary="clean",
            ),
        ]
        for bad in bad_facts:
            with pytest.raises(UnredactedWriteError):
                store.append(bad)

        with pytest.raises(UnredactedWriteError):
            store.write_raw_artifact(f"Authorization: Bearer {s.bearer}\n")
        assert store.all_facts() == ()


def test_store_backstop_enforced_on_populated_sqlite_reopen_and_reads(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    class _AllowAll:
        def contains_secret(self, _text: str) -> bool:
            return False

    bad_fact = Fact.create(
        role="control",
        instance_id="h1",
        provenance=_prov(),
        metrics={"a": 1},
        summary=f"leak {fake_secrets.ghp}",
    )
    store_dir = tmp_path / "reopen_store"
    with FactStore(store_dir, backstop=_AllowAll()) as permissive:
        permissive.append(bad_fact)

    # Reopening a populated SQLite store with DEFAULT_SECRET_BACKSTOP refuses the secret.
    with pytest.raises(UnredactedWriteError):
        FactStore(store_dir)

    # Tampering facts.jsonl on a populated store also fails closed on reopen.
    store2_dir = tmp_path / "tamper_jsonl_store"
    clean_fact = Fact.create(
        role="control", instance_id="h1", provenance=_prov(), metrics={"a": 1}, summary="clean"
    )
    with FactStore(store2_dir) as s2:
        s2.append(clean_fact)
    with (store2_dir / "facts.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(bad_fact.to_dict()) + "\n")
    with pytest.raises(UnredactedWriteError):
        FactStore(store2_dir)

    # Even if SQLite is mutated while the store is open, get/query/all_facts refuse secrets.
    store3_dir = tmp_path / "live_read_store"
    with FactStore(store3_dir) as s3:
        ref = s3.write_raw_artifact("clean artifact\n")
        (store3_dir / ref).write_text(f"api_key={fake_secrets.kv}\n", encoding="utf-8")
        with pytest.raises(UnredactedWriteError):
            s3.read_raw_artifact(ref)

        conn = sqlite3.connect(store3_dir / "facts.sqlite3")
        try:
            conn.execute(
                "INSERT INTO facts"
                " (fact_id,role,target,layer,instance_id,collector,redaction_applied,fact_json)"
                " VALUES (?,?,?,?,?,?,1,?)",
                (
                    str(bad_fact.fact_id),
                    bad_fact.role,
                    bad_fact.provenance.target,
                    int(bad_fact.provenance.layer),
                    bad_fact.instance_id,
                    bad_fact.provenance.collector,
                    json.dumps(bad_fact.to_dict()),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        with pytest.raises(UnredactedWriteError):
            s3.get(bad_fact.fact_id)
        with pytest.raises(UnredactedWriteError):
            s3.query(role="control")
        with pytest.raises(UnredactedWriteError):
            s3.all_facts()


def test_benign_r3_and_r4_logs_have_zero_false_positives(tmp_path: Path) -> None:
    benign = [
        "2026-12-07T18:00:00Z ERROR basic authentication failed on worker 3",
        "2026-12-07T18:00:00Z INFO basic validation passed for config",
        "Basic settings loaded cleanly",
        "2026-12-07T18:00:00Z INFO bearer checking completed",
        "2026-12-07T18:00:00Z INFO parsed token\n=count",
        "checking secret\n=disabled",
        "ERROR invalid token: Optional[str]",
        "2026-12-07T18:00:00Z INFO password: required for admin login",
        "2026-12-07T18:00:00Z WARN api_key: missing",
        "2026-12-07T18:00:00Z ERROR basic authentication failed for user alice; "
        "bearer token expired",
        "Basic configuration checks passed; Bearer header was absent",
        "Rotated secret cleanly and verified password policy compliance",
        "2026-12-07T18:00:00Z INFO token: expired after 300s",
        "2026-12-07T18:00:00Z WARN api_key: invalid format in request",
        "Authorization: required before calling endpoint",
        "Authorization: failed for user alice",
        'Traceback (most recent call last):\n  File "/app/auth/client.py", line 42, in verify\n'
        "    return parse_header(token=raw_value)\nValueError: invalid token: Optional[str]",
        "def validate(api_key: str | None = None, password: str = '') -> bool:\n"
        "    token = header.strip()\n    return bool(api_key and token)\n",
        "req=550e8400-e29b-41d4-a716-446655440000 commit=36b53c1022fc22ca47e0b531d5b679d40accc20c",
        "blob=SGVsbG8gd29ybGQsIHRoaXMgaXMgYSBiZW5pZ24gYmFzZTY0IHN0cmluZyB3aXRoIG5vIHNlY3JldHMh",
        "json_b64=eyJtZXNzYWdlIjogImhlbGxvIHdvcmxkIiwgImNvdW50IjogNDJ9",
        "GET https://example.com/search?q=basic%20auth%20token&page=2 200 OK",
        "pod=api-gateway-7d9f8b6c5-x9z2k secret_name=app-tls-cert token_ttl_seconds=3600",
    ]
    with FactStore(tmp_path / "store") as store:
        req = CollectionRequest(
            lease=_lease(),
            role="control",
            instance_id="h1",
            target="svc-a",
            now_epoch=1000,
            store=store,
        )
        for idx, sample in enumerate(benign):
            assert not contains_detected_secret(sample), (
                f"False positive on benign #{idx}: {sample!r}"
            )
            p = tmp_path / f"benign_{idx}.log"
            p.write_text(sample + "\n", encoding="utf-8")
            res = collect_evidence("local-log", p, req)
            assert res.fact is not None
        assert store.verify_integrity() == len(benign)


def test_1mb_inputs_complete_under_one_second_for_every_collector_and_backstop(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    target_bytes = 1_000_000
    s = fake_secrets
    backstop_cases: list[tuple[str, str, bool]] = [
        (
            "1mb_benign_log_lines",
            ("2026-12-07T18:00:00Z INFO worker=3 status=ok latency_ms=12\n" * 20_000)[
                :target_bytes
            ],
            False,
        ),
        (
            "1mb_pem_no_end_blank_lines",
            (s.pem_open + "\n" + ("   \n" * 250_000) + "not_base64!\n")[:target_bytes],
            True,
        ),
        (
            "1mb_pem_no_end_header_colons",
            (s.pem_open + "\n" + ("X-Header: " + "a" * 80 + "\n") * 12_000)[:target_bytes],
            True,
        ),
        ("1mb_tok_long_run_no_nl", ("tok=" + s.ghp + ("a" * target_bytes))[:target_bytes], True),
        (
            "1mb_tok_many_wrapped_lines",
            ("tok=" + s.ghp[:8] + "\n" + ("a" * 20 + "\n") * 48_000)[:target_bytes],
            True,
        ),
        ("1mb_tok_wrapped_nonmatch", ("tok=ghp_1\n!\n" * 90_000)[:target_bytes], False),
        (
            "1mb_pct_encoded_noise",
            ("https://x.test/?q=" + ("%41%42%43%44" * 85_000))[:target_bytes],
            False,
        ),
        ("1mb_pct_all_percent_20", ("%20" * 340_000)[:target_bytes], False),
        ("1mb_pct_double_percent_25", ("%2541" * 200_000)[:target_bytes], False),
        (
            "1mb_pct_encoded_many_tokens",
            (("https://x.test/?a=%20 " * 46_000) + f"https://x.test/?api_key%3D{s.kv}")[
                -target_bytes:
            ],
            True,
        ),
        (
            "1mb_plus_authorization_benign",
            ("Authorization:+failed+for+alice\n" * 32_000)[:target_bytes],
            False,
        ),
        (
            "1mb_b64_uri_benign",
            ("data:text/plain;base64,SGVsbG8gd29ybGQsIHRoaXMgaXMgYmVuaWduIQ==\n" * 16_000)[
                :target_bytes
            ],
            False,
        ),
        ("1mb_many_unclosed_braces", ("{ not json " * 95_000)[:target_bytes], False),
        (
            "1mb_json_objects_stream",
            ((json.dumps({"ts": "2026-12-07T18:00:00Z", "msg": "ok", "n": 1}) + "\n") * 20_000)[
                :target_bytes
            ],
            False,
        ),
        (
            "1mb_json_objects_with_secrets",
            ((json.dumps({"ts": "2026-12-07T18:00:00Z", "api_key": s.kv}) + "\n") * 18_000)[
                :target_bytes
            ],
            True,
        ),
        (
            "1mb_many_auth_colons",
            ("Authorization: failed for user alice\n" * 28_000)[:target_bytes],
            False,
        ),
        ("1mb_many_api_key_benign", ("api_key=required " * 60_000)[:target_bytes], False),
        ("1mb_many_bearer_benign", ("Bearer " * 150_000)[:target_bytes], False),
        (
            "1mb_eyj_repeat",
            (("eyJ" + "a" * 9) * (target_bytes // 12)).ljust(target_bytes, "a")[:target_bytes],
            False,
        ),
    ]

    for name, payload, expected in backstop_cases:
        assert len(payload) == target_bytes
        t0 = time.perf_counter()
        hit = DEFAULT_SECRET_BACKSTOP.contains_secret(payload)
        elapsed_s = time.perf_counter() - t0
        assert hit is expected, f"{name}: expected hit={expected}, got {hit}"
        assert elapsed_s < 1.0, f"Backstop {name} took {elapsed_s:.3f}s (>= 1.0s)"
        print(f"TIMING backstop {name}: {elapsed_s * 1000:.2f} ms (hit={hit})")

    # 1 MB timing through EVERY collector end-to-end into FactStore (including adversarial shapes)
    log_1mb = tmp_path / "one_mb.log"
    log_1mb.write_text(
        ((json.dumps({"ts": "2026-12-07T18:00:00Z", "api_key": s.kv}) + "\n") * 18_000)[
            :target_bytes
        ],
        encoding="utf-8",
    )

    wide_obj: dict[str, str] = {"ts": "2026-12-07T18:00:00Z", "level": "INFO"}
    for idx in range(42_000):
        wide_obj[f"k{idx:05d}"] = "x1234567890"
    log_wide = tmp_path / "one_mb_wide.log"
    log_wide.write_text(json.dumps(wide_obj), encoding="utf-8")

    log_ts = tmp_path / "one_mb_ts.log"
    log_ts.write_text(
        "\n".join(
            f"2026-12-07T{(i // 3600) % 24:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}Z"
            " INFO latency_ms=1"
            for i in range(30_000)
        )[:target_bytes],
        encoding="utf-8",
    )

    otel_line = (
        json.dumps(
            {
                "name": "storage.read",
                "duration_ms": 12.5,
                "status": "OK",
                "attributes": {"api_key": s.kv},
            }
        )
        + "\n"
    )
    otel_1mb = tmp_path / "one_mb.jsonl"
    otel_1mb.write_text(otel_line * (target_bytes // len(otel_line)), encoding="utf-8")

    dns_block = (
        ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        "storage.internal. 30 IN A 10.42.0.11\n;; Query time: 14 msec\n"
        ";; WHEN: 2026-12-07T18:01:00Z\n"
    )
    dns_1mb = tmp_path / "one_mb_dns.txt"
    dns_1mb.write_text(dns_block * (target_bytes // len(dns_block)), encoding="utf-8")

    dns_spaces = tmp_path / "one_mb_dns_spaces.txt"
    dns_spaces.write_text(";; Got answer:\nstatus: NOERROR\n" + (" " * 999_000), encoding="utf-8")

    heap_1mb = tmp_path / "one_mb_heap.txt"
    heap_head = (
        "total runtime: 18.45s.\n"
        "calls to allocation functions: 184200\n"
        "peak heap memory consumption: 512.5MB\n"
    )
    heap_1mb.write_text(
        (heap_head + (f"noise api_key={s.kv}\n" * 30_000))[:target_bytes], encoding="utf-8"
    )

    heap_digits = tmp_path / "one_mb_heap_digits.txt"
    heap_digits.write_text(
        "total runtime: 1.0s.\npeak heap memory consumption: " + ("9" * 999_900) + "\n",
        encoding="utf-8",
    )

    heap_rt_digits = tmp_path / "one_mb_heap_rt_digits.txt"
    heap_rt_digits.write_text(
        "total runtime: " + ("9" * 999_950) + "\ncalls to allocation functions: 1\n",
        encoding="utf-8",
    )

    heap_colons = tmp_path / "one_mb_heap_colons.txt"
    heap_colons.write_text(
        heap_head
        + (("calls to allocation functions" + (": " * 200) + "1\n") * 2_000)[
            : target_bytes - len(heap_head)
        ],
        encoding="utf-8",
    )

    sys_dir = tmp_path / "one_mb_sys"
    sys_dir.mkdir()
    (sys_dir / "kernel.log").write_text(
        ("2026-12-07T18:03:05Z kernel: VFS request timed out\n" * 10_000)[:500_000],
        encoding="utf-8",
    )
    (sys_dir / "lsmp.txt").write_text(
        ("0x00001003 0xffff0001 receive - 0 --- 1 vfs-daemon\n" * 10_000)[:500_000],
        encoding="utf-8",
    )
    sys_tar = tmp_path / "one_mb_sys.tar.gz"
    with tarfile.open(sys_tar, "w:gz") as tf:
        for nm in ("kernel.log", "lsmp.txt"):
            raw_b = (sys_dir / nm).read_bytes()
            ti = tarfile.TarInfo(nm)
            ti.size = len(raw_b)
            tf.addfile(ti, io.BytesIO(raw_b))
    sys_zip = tmp_path / "one_mb_sys.zip"
    with zipfile.ZipFile(sys_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for nm in ("kernel.log", "lsmp.txt"):
            zf.writestr(nm, (sys_dir / nm).read_bytes())

    with FactStore(tmp_path / "bench_store") as store:
        req = CollectionRequest(
            lease=_lease(max_bytes=2_000_000),
            role="variable",
            instance_id="bench-1",
            target="svc-a",
            now_epoch=1000,
            store=store,
        )
        cases: tuple[tuple[str, CollectorKind, Path], ...] = (
            ("local-log_json_secrets", "local-log", log_1mb),
            ("local-log_wide_json", "local-log", log_wide),
            ("local-log_30k_ts", "local-log", log_ts),
            ("otel-jsonl_spans", "otel-jsonl", otel_1mb),
            ("dns-capture_blocks", "dns-capture", dns_1mb),
            ("dns-capture_spaces", "dns-capture", dns_spaces),
            ("heaptrack_noise", "heaptrack", heap_1mb),
            ("heaptrack_1mb_digits", "heaptrack", heap_digits),
            ("heaptrack_1mb_rt_digits", "heaptrack", heap_rt_digits),
            ("heaptrack_colons", "heaptrack", heap_colons),
            ("sysdiagnose_dir", "sysdiagnose", sys_dir),
            ("sysdiagnose_tar_gz", "sysdiagnose", sys_tar),
            ("sysdiagnose_zip", "sysdiagnose", sys_zip),
        )
        for label, kind, path in cases:
            t0 = time.perf_counter()
            res = collect_evidence(kind, path, req)
            elapsed_s = time.perf_counter() - t0
            assert res.fact is not None
            assert elapsed_s < 1.0, f"Collector {label} took {elapsed_s:.3f}s (>= 1.0s)"
            print(f"TIMING collector {label}: {elapsed_s * 1000:.2f} ms")
        assert store.verify_integrity() >= 11
