"""Allowlist type enforcement and Round 1-4 attack-corpus tests across every collector."""

from __future__ import annotations

import base64
import io
import json
import sqlite3
import tarfile
import urllib.parse
import zipfile
from typing import TYPE_CHECKING, Any

import pytest

from oap.evidence import (
    AuditLog,
    CollectionRequest,
    FactStore,
    FieldKind,
    FieldSpec,
    UnredactedWriteError,
    collect_evidence,
    collect_fact,
    validate_output_metrics,
)
from oap.models import AccessLease, AuditEntry, AuditReason, LeaseId, Provenance, SignalLayer

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import FakeSecrets


def _lease(*, target: str = "svc-a", max_bytes: int = 2_000_000) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-attack"),
        actor="verifier",
        target=target,
        max_layer=SignalLayer.L4_KERNEL,
        read_only=True,
        max_bytes=max_bytes,
        max_qps=10.0,
        expires_at_epoch=2000,
    )


def _build_r1_to_r4_attacks(s: FakeSecrets) -> tuple[list[tuple[str, str]], list[str]]:
    """Rebuild Round 1 through Round 4 attack payloads at runtime (nothing secret committed)."""
    inner_json = json.dumps({"api_key": s.kv, "ok": True})
    arr_in_url = "https://x.test/cb?data=" + urllib.parse.quote(json.dumps([inner_json]), safe="")
    b64_json = base64.b64encode(json.dumps({"api_key": s.kv}).encode()).decode()
    b64_kv = base64.b64encode(f"Authorization: Bearer {s.bearer}".encode()).decode()
    deep_obj: Any = {"api_key": s.kv}
    for i in range(14):
        deep_obj = {f"d{i}": json.dumps(deep_obj)}

    attacks: list[tuple[str, str]] = [
        # Round 1: prefixed tokens, PEM, split lines, JSON escaping, URL encoding, KV prefixes
        ("r1_ghp", f"tok={s.ghp}"),
        ("r1_gho", f"tok={s.gho}"),
        ("r1_github_pat", f"tok={s.github_pat}"),
        ("r1_sk", f"tok={s.sk}"),
        ("r1_sk_live", f"tok={s.sk_live}"),
        ("r1_ya29", f"tok={s.ya29}"),
        ("r1_aiza", f"tok={s.aiza}"),
        ("r1_akia", f"tok={s.akia}"),
        ("r1_asia", f"tok={s.asia}"),
        ("r1_xoxb", f"tok={s.xoxb}"),
        ("r1_jwt", f"tok={s.jwt}"),
        ("r1_bearer", f"Authorization: Bearer {s.bearer}"),
        ("r1_pem_full", s.pem_full),
        ("r1_pem_trunc", s.pem_trunc),
        ("r1_openssh", f"{s.openssh_open}\n{s.pem_body}\n{s.openssh_close}"),
        ("r1_kv", f"api_key={s.kv}"),
        ("r1_split_bearer", f"Authorization: Bearer\n  {s.bearer}"),
        ("r1_split_kv_nl", f"api_key=\n{s.kv}"),
        ("r1_multiline_kv", f'api_key="line1\n{s.kv}"'),
        ("r1_pem_indented", "  " + s.pem_trunc.replace("\n", "\n  ")),
        ("r1_pem_short_line", f"{s.pem_open}\n{s.pem_body}\nSHORTKEY123="),
        ("r1_ghp_wrapped", s.ghp[:10] + "\n" + s.ghp[10:]),
        ("r1_ya29_wrapped", s.ya29[:12] + "\n" + s.ya29[12:]),
        ("r1_json_nested", json.dumps({"msg": json.dumps({"api_key": s.kv})})),
        ("r1_json_pem_trunc", json.dumps({"err": s.pem_trunc})),
        ("r1_json_apostrophe", json.dumps({"password": f"don't-{s.kv}"})),
        ("r1_json_esc_quote", json.dumps({"password": f'a"b-{s.kv}'})),
        ("r1_json_api_token", json.dumps({"api_token": s.kv})),
        ("r1_json_session_token", json.dumps({"session_token": s.kv})),
        ("r1_json_auth_token", json.dumps({"authorization": f"Token {s.bearer}"})),
        ("r1_json_short_bearer", json.dumps({"authorization": "Bearer short_tok_99"})),
        ("r1_url_kv_eq", f"https://app.internal/cb?next=https%3A%2F%2Fx%2F%3Fapi_key%3D{s.kv}"),
        ("r1_url_bearer_pct20", f"Authorization%3A%20Bearer%20{s.bearer}"),
        ("r1_url_bearer_plus", f"Authorization:+Bearer+{s.bearer}"),
        ("r1_url_ya29_pct2e", f"t={s.ya29.replace('.', '%2E')}"),
        ("r1_url_sk_pct2d", f"t={s.sk.replace('-', '%2D')}"),
        ("r1_url_ghp_pct5f", f"t={s.ghp.replace('_', '%5F')}"),
        ("r1_url_jwt_pct2e", f"t={s.jwt.replace('.', '%2E')}"),
        ("r1_url_pem_pct0a", urllib.parse.quote(s.pem_trunc, safe="")),
        (
            "r1_url_userinfo",
            urllib.parse.quote(
                "".join(["postgres", "://", "svc", ":", s.kv, "@db.internal/app"]), safe=""
            ),
        ),
        ("r1_kv_null_prefix", f"api_key=null-{s.kv}"),
        ("r1_kv_redacted_prefix", f"api_key=[REDACTED]{s.kv}"),
        # Round 3: truncated PEM variants, PGP, %20/%26 KV, ApiKey scheme, wrapped tokens
        ("r3_pem_space_pct0a", f"err={s.pem_open}%0A{s.pem_body}"),
        ("r3_pem_double_json", json.dumps({"a": json.dumps({"k": s.pem_trunc})})),
        ("r3_pem_trailing_space", f"{s.pem_open}\n{s.pem_body} \n{s.pem_body2}"),
        ("r3_pem_proc_blank", f"{s.pem_open}\nProc-Type: 4,ENCRYPTED\n\n{s.pem_body}"),
        ("r3_pgp_key", f"{s.pgp_open}\nVersion: GnuPG\n\n{s.pem_body}\n{s.pgp_close}"),
        ("r3_url_kv_pct20", f"https://x.test/?api_key%3Dpart1%20{s.kv}"),
        ("r3_url_kv_pct26", f"https://x.test/?api_key%3Dpart1%26{s.kv}"),
        ("r3_auth_apikey", f"Authorization: ApiKey {s.kv}"),
        ("r3_wrapped_quote", f'"{s.ghp[:10]}\n{s.ghp[10:]}"'),
        ("r3_wrapped_comma", f"val={s.ghp[:10]}\n{s.ghp[10:]},ok=1"),
        ("r3_ya29_pct2f", f"https://x.test/?x={s.ya29[:8]}%2F{s.kv}0123456789"),
        ("r3_triple_json", json.dumps({"a": json.dumps({"b": json.dumps({"api_key": s.kv})})})),
        # Round 4: quoted/Digest auth, truncated KV, colon newline, deep JSON, mixed encodings
        ("r4_auth_bearer_dquote", f'Authorization: Bearer "{s.kv}"'),
        ("r4_auth_bearer_squote", f"Authorization: Bearer '{s.kv}'"),
        ("r4_auth_apikey_dquote", f'Authorization: ApiKey "{s.kv}"'),
        ("r4_auth_digest_kv", f'Authorization: Digest username="u", response="{s.kv}"'),
        ("r4_trunc_quoted_kv", f'config api_key="{s.kv}'),
        ("r4_trunc_json_kv", f'{{"api_key": "{s.kv}'),
        ("r4_colon_kv_nl", f"api_key:\n{s.kv}"),
        ("r4_json_depth_14", json.dumps(deep_obj)),
        ("r4_json_arr_in_url_in_json", json.dumps({"msg": arr_in_url})),
        ("r4_json_arr_in_url_plain", arr_in_url),
        ("r4_dbl_pct_kv_pct26", f"https://x.test/?q=api_key%253Dpart1%2526{s.kv}"),
        ("r4_dbl_pct_auth_apikey", f"https://x.test/?h=Authorization%253A%2520ApiKey%2520{s.kv}"),
        (
            "r4_pem_plus_b64_plus",
            f"form={s.pem_open.replace(' ', '+')}%0AMIIEowIBAAKCAQEA+{s.pem_body}",
        ),
        ("r4_b64_data_uri", f"data:application/json;base64,{b64_json}"),
        ("r4_b64_payload", f"payload={b64_kv}"),
        ("r4_pgp_trunc_quotes", f'{s.pgp_open}\nComment: "signing key"\n\n{s.pem_body}'),
        ("r4_wrapped_after_prefix", f"tok={s.ghp[:4]}\n{s.ghp[4:]}"),
    ]

    needles = [
        s.ghp,
        s.ghp[4:],
        s.ghp[10:],
        s.gho,
        s.github_pat,
        s.sk,
        s.sk_live,
        s.ya29,
        s.aiza,
        s.akia,
        s.asia,
        s.xoxb,
        s.bearer,
        s.kv,
        s.jwt,
        "FAKEBASE64KEYBODY",
        "SECONDLINEKEYBODY",
        "SHORTKEY123=",
        "short_tok_99",
        "fake0fake0",
        "val998877",
        b64_json,
        b64_kv,
        "eyJaaaaaaaaaaaaaa",
        "PRIVATE KEY",
        "MIIEowIBAAKCAQEA",
        "a0ARrdaM",
    ]
    return attacks, needles


def test_field_spec_and_output_allowlist_enforce_types_and_drop_invalid(
    fake_secrets: FakeSecrets,
) -> None:
    int_spec = FieldSpec(FieldKind.INT, 0, 100)
    assert int_spec.parse(42) == 42
    assert int_spec.parse("42") == 42
    assert int_spec.parse(True) is None
    assert int_spec.parse(-1) is None
    assert int_spec.parse(101) is None
    assert int_spec.parse(fake_secrets.kv) is None

    flt_spec = FieldSpec(FieldKind.FLOAT, 0.0, 1000.0)
    assert flt_spec.parse(12.3456) == 12.346
    assert flt_spec.parse("9.5") == 9.5
    assert flt_spec.parse(float("inf")) is None
    assert flt_spec.parse(float("nan")) is None
    assert flt_spec.parse(10**400) is None
    assert flt_spec.parse(fake_secrets.ghp) is None

    enum_spec = FieldSpec(FieldKind.ENUM, allowed=frozenset({"OK", "ERROR"}))
    assert enum_spec.parse("OK") == "OK"
    assert enum_spec.parse(fake_secrets.kv) is None

    ts_spec = FieldSpec(FieldKind.TIMESTAMP)
    assert ts_spec.parse("2026-12-07T18:00:00Z") == "2026-12-07T18:00:00Z"
    assert ts_spec.parse("2026-12-07T18:00:00") is None
    assert ts_spec.parse("2026-99-99T99:99:99Z") is None

    hash_spec = FieldSpec(FieldKind.HASH)
    assert (
        hash_spec.parse("local-log:sha256:0123456789abcdef") == "local-log:sha256:0123456789abcdef"
    )
    assert hash_spec.parse("sha256:" + "0123456789abcdef" * 4) == (
        "sha256:" + "0123456789abcdef" * 4
    )
    assert hash_spec.parse("deadbeefcafe001122") is None
    assert hash_spec.parse("arbitrary-prefix:sha256:0123456789abcdef") is None
    assert hash_spec.parse("local-log:sha256:0123456789abcdef01") is None
    assert hash_spec.parse(f"log-{fake_secrets.ghp}.log") is None

    id_spec = FieldSpec(FieldKind.IDENTIFIER)
    assert id_spec.parse("storage.read") == "storage.read"
    assert id_spec.parse(fake_secrets.ghp) is None
    assert id_spec.parse("bad id with space") is None

    cleaned, dropped = validate_output_metrics(
        "local-log",
        {
            "line_count": 5,
            "error_count": "not-an-int",
            "api_key": fake_secrets.kv,
            "msg": fake_secrets.pem_full,
        },
    )
    assert cleaned == {"line_count": 5}
    assert dropped == 3


def test_round_1_to_4_attacks_never_reach_store_through_any_collector(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    attacks, needles = _build_r1_to_r4_attacks(fake_secrets)
    all_text = "\n".join(payload for _, payload in attacks)
    store_dir = tmp_path / "store"
    audit_path = tmp_path / "audit.jsonl"
    audit_log = AuditLog(audit_path)

    with FactStore(store_dir) as store:
        req = CollectionRequest(
            lease=_lease(),
            role="variable",
            instance_id="host-var-1",
            target="svc-a",
            now_epoch=1000,
            audit_log=audit_log,
            store=store,
        )

        # 1. local-log (including secret in filename and ill-typed allowlisted fields)
        log_path = tmp_path / f"dirty-{fake_secrets.ghp}.log"
        log_path.write_text(
            "2026-12-07T18:00:01Z INFO ok latency_ms=12 code=200\n"
            f"2026-12-07T18:00:02Z ERROR bad latency_ms={fake_secrets.ghp} code={fake_secrets.kv}\n"
            + json.dumps(
                {
                    "ts": "2026-12-07T18:00:03Z",
                    "level": fake_secrets.kv,
                    "latency_ms": fake_secrets.sk,
                    "api_key": fake_secrets.kv,
                    "msg": fake_secrets.pem_full,
                }
            )
            + "\n"
            + all_text
            + "\n",
            encoding="utf-8",
        )
        res_log = collect_evidence("local-log", log_path, req)
        assert res_log.fact is not None
        assert res_log.dropped_fields > 0

        # 2. otel-jsonl (all attacks in attributes/extra/ill-typed fields + split PEM)
        otel_lines = [
            json.dumps(
                {
                    "name": "storage.read",
                    "duration_ms": 10.0,
                    "status": "OK",
                    "attributes": {"payload": payload},
                    "extra_secret": payload,
                }
            )
            for _, payload in attacks
        ]
        otel_lines.extend(
            [
                json.dumps(
                    {
                        "name": fake_secrets.ghp,
                        "duration_ms": fake_secrets.kv,
                        "status": fake_secrets.bearer,
                        "start_time": fake_secrets.sk,
                    }
                ),
                json.dumps(
                    {"name": "op", "duration_ms": 1, "attributes": {"l": fake_secrets.pem_open}}
                ),
                json.dumps(
                    {"name": "op", "duration_ms": 1, "attributes": {"l": fake_secrets.pem_body}}
                ),
                json.dumps(
                    {"name": "op", "duration_ms": 1, "attributes": {"l": fake_secrets.pem_close}}
                ),
            ]
        )
        otel_path = tmp_path / f"otel-{fake_secrets.sk}.jsonl"
        otel_path.write_text("\n".join(otel_lines) + "\n", encoding="utf-8")
        res_otel = collect_evidence("otel-jsonl", otel_path, req)
        assert res_otel.fact is not None
        assert res_otel.dropped_fields >= len(attacks) * 2

        # 3. dns-capture (attacks in comments, TXT records, bad status, bad query time)
        dns_path = tmp_path / f"dns-{fake_secrets.kv}.txt"
        dns_path.write_text(
            ";; Got answer:\n"
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
            "storage.internal. 30 IN A 10.42.0.11\n"
            f'secret.internal. 30 IN TXT "api_key={fake_secrets.kv}"\n'
            f";; ->>HEADER<<- opcode: QUERY, status: {fake_secrets.kv}, id: 2\n"
            f";; Query time: {fake_secrets.ghp} msec\n"
            ";; Query time: 14 msec\n"
            ";; WHEN: 2026-12-07T18:01:00Z\n"
            + "\n".join(f"; {ln}" for ln in all_text.splitlines())
            + "\n",
            encoding="utf-8",
        )
        res_dns = collect_evidence("dns-capture", dns_path, req)
        assert res_dns.fact is not None
        assert res_dns.fact.metrics_dict()["dns_query_count"] == 1

        # 4. heaptrack (attacks in extra lines and out-of-range numbers)
        heap_path = tmp_path / f"heap-{fake_secrets.ya29}.txt"
        heap_path.write_text(
            "captured at 2026-12-07T18:02:00Z\n"
            "total runtime: 18.45s.\n"
            "calls to allocation functions: 184200\n"
            "peak heap memory consumption: 512.5MB\n"
            "total memory leaked: 999999999999999999999GB\n" + all_text + "\n",
            encoding="utf-8",
        )
        res_heap = collect_evidence("heaptrack", heap_path, req)
        assert res_heap.fact is not None
        assert "leaked_bytes" not in res_heap.fact.metrics_dict()

        # 5. sysdiagnose across .tar.gz, .zip, and directory with secret filenames and configs
        tar_path = tmp_path / f"sys-{fake_secrets.ghp}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            for name, text in (
                ("kernel.log", f"2026-12-07T18:03:05Z kernel: VFS request timed out\n{all_text}\n"),
                (f"logs/{fake_secrets.ghp}.log", f'api_key="{fake_secrets.kv}\n{all_text}\n'),
                (".env", f"API_KEY={fake_secrets.kv}\n"),
                ("config.yaml", f"api_key: {fake_secrets.kv}\n"),
            ):
                data = text.encode("utf-8")
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        res_tar = collect_evidence("sysdiagnose", tar_path, req)
        assert res_tar.fact is not None

        zip_path = tmp_path / f"sys-{fake_secrets.sk}.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr(f"logs/{fake_secrets.sk}.log", all_text + "\n")
            zf.writestr("lsmp.txt", "0x00001003 0xffff0001 receive - 0 --- 1 vfs-daemon\n")
        res_zip = collect_evidence("sysdiagnose", zip_path, req)
        assert res_zip.fact is not None

        # 6. Attempted smuggling via lease fields and denied target must not touch audit.jsonl
        bad_lease = AccessLease(
            lease_id=LeaseId(f"lease-{fake_secrets.sk}"),
            actor=f"actor-{fake_secrets.ghp}",
            target="svc-a",
            max_layer=SignalLayer.L4_KERNEL,
            read_only=True,
            max_bytes=2_000_000,
            max_qps=10.0,
            expires_at_epoch=2000,
        )
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=bad_lease,
                    role="variable",
                    instance_id="host-var-1",
                    target="svc-a",
                    now_epoch=1000,
                    audit_log=audit_log,
                    store=store,
                ),
            )
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=_lease(),
                    role="variable",
                    instance_id="host-var-1",
                    target=f"svc-{fake_secrets.akia} free text",
                    now_epoch=1000,
                    audit_log=audit_log,
                    store=store,
                ),
            )

        assert store.verify_integrity() == 6

    # Inspect EVERY persisted store artifact: JSONL, SQLite, artifacts dir, and audit log.
    jsonl_text = (store_dir / "facts.jsonl").read_text(encoding="utf-8")
    audit_text = audit_path.read_text(encoding="utf-8")
    conn = sqlite3.connect(store_dir / "facts.sqlite3")
    try:
        sqlite_text = "\n".join(
            str(col) for row in conn.execute("SELECT * FROM facts").fetchall() for col in row
        )
    finally:
        conn.close()

    artifacts_dir = store_dir / "artifacts"
    artifact_files = list(artifacts_dir.rglob("*")) if artifacts_dir.exists() else []
    assert artifact_files == [], f"Collectors must not write raw artifacts: {artifact_files}"

    combined = "\n".join((jsonl_text, sqlite_text, audit_text))
    leaked = [needle for needle in needles if needle in combined]
    assert leaked == [], f"Attack fragments reached persisted storage: {leaked}"


def test_caller_metadata_secrets_fail_closed_at_boundary(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    log_path = tmp_path / "clean.log"
    log_path.write_text("2026-12-07T18:00:00Z INFO ok\n", encoding="utf-8")
    with FactStore(tmp_path / "store") as store:
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=_lease(),
                    role="control",
                    instance_id=f"host-{fake_secrets.sk}",
                    target="svc-a",
                    now_epoch=1000,
                    store=store,
                ),
            )
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=_lease(target=f"svc-{fake_secrets.ghp}"),
                    role="control",
                    instance_id="host-1",
                    target=f"svc-{fake_secrets.ghp}",
                    now_epoch=1000,
                    store=store,
                ),
            )
        assert store.all_facts() == ()


def test_lease_and_audit_log_reject_secrets_and_free_text(
    tmp_path: Path, fake_secrets: FakeSecrets
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    audit_log = AuditLog(audit_path)
    log_path = tmp_path / "clean.log"
    log_path.write_text("2026-12-07T18:00:00Z INFO ok\n", encoding="utf-8")

    # Free text in AccessLease or AuditEntry is rejected at construction.
    with pytest.raises(ValueError, match="bounded identifier"):
        AccessLease(
            lease_id=LeaseId("lease with spaces"),
            actor="agent",
            target="svc-a",
            max_layer=SignalLayer.L1_DEFAULT,
            read_only=True,
            max_bytes=1024,
            max_qps=1.0,
            expires_at_epoch=2000,
        )
    with pytest.raises(ValueError, match="bounded identifier"):
        AuditEntry(
            1000,
            "actor with spaces",
            LeaseId("lease-1"),
            "svc-a",
            SignalLayer.L1_DEFAULT,
            None,
            0,
            False,
            AuditReason.TARGET_OUT_OF_SCOPE,
        )

    # Secrets in lease.actor, lease.lease_id, or denied target fail closed before audit write.
    bad_lease = AccessLease(
        lease_id=LeaseId(f"lease-{fake_secrets.sk}"),
        actor=f"actor-{fake_secrets.ghp}",
        target="svc-a",
        max_layer=SignalLayer.L1_DEFAULT,
        read_only=True,
        max_bytes=1024,
        max_qps=1.0,
        expires_at_epoch=2000,
    )
    with FactStore(tmp_path / "store") as store:
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=bad_lease,
                    role="control",
                    instance_id="h1",
                    target="svc-a",
                    now_epoch=1000,
                    audit_log=audit_log,
                    store=store,
                ),
            )
        with pytest.raises(UnredactedWriteError):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=_lease(),
                    role="control",
                    instance_id="h1",
                    target=f"svc-{fake_secrets.akia}-out-of-scope",
                    now_epoch=1000,
                    audit_log=audit_log,
                    store=store,
                ),
            )
        with pytest.raises(ValueError, match="bounded identifier"):
            collect_evidence(
                "local-log",
                log_path,
                CollectionRequest(
                    lease=_lease(),
                    role="control",
                    instance_id="h1",
                    target="free text denied target",
                    now_epoch=1000,
                    audit_log=audit_log,
                    store=store,
                ),
            )
        # Direct AuditLog.append refuses secret tokens in actor/lease_id/target.
        secret_entry = AuditEntry(
            1000,
            f"actor-{fake_secrets.ghp}",
            LeaseId("lease-ok"),
            "svc-a",
            SignalLayer.L1_DEFAULT,
            None,
            0,
            False,
            AuditReason.LEASE_EXPIRED,
        )
        with pytest.raises(UnredactedWriteError):
            audit_log.append(secret_entry)

        # Direct collect_fact rejects free-text source and string metrics.
        bad_prov = Provenance(
            source="attacker-free-text-source",
            layer=SignalLayer.L1_DEFAULT,
            target="svc-a",
            window_start="2026-12-07T18:00:00Z",
            window_end="2026-12-07T18:05:00Z",
            tool_version="oap-0.1.0",
            collector="local-log",
            redaction_applied=True,
        )
        with pytest.raises(ValueError, match="sha256"):
            collect_fact(
                lease=_lease(),
                now_epoch=1000,
                current_qps=1.0,
                role="control",
                instance_id="h1",
                provenance=bad_prov,
                metrics={"line_count": 1},
                summary="clean",
                audit_log=audit_log,
                store=store,
            )
        good_prov = Provenance(
            source="local-log:sha256:0123456789abcdef",
            layer=SignalLayer.L1_DEFAULT,
            target="svc-a",
            window_start="2026-12-07T18:00:00Z",
            window_end="2026-12-07T18:05:00Z",
            tool_version="oap-0.1.0",
            collector="local-log",
            redaction_applied=True,
        )
        with pytest.raises(ValueError, match="free text"):
            collect_fact(
                lease=_lease(),
                now_epoch=1000,
                current_qps=1.0,
                role="control",
                instance_id="h1",
                provenance=good_prov,
                metrics={"note": "free text"},
                summary="clean",
                audit_log=audit_log,
                store=store,
            )

        assert not audit_path.exists()
        assert store.all_facts() == ()

    # Tampered audit.jsonl on disk with a secret fails closed on read.
    tampered = secret_entry.to_dict()
    audit_path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
    with pytest.raises(UnredactedWriteError):
        audit_log.entries()


def test_collectors_drop_malformed_iso_timestamps_and_huge_json_ints(tmp_path: Path) -> None:
    req = CollectionRequest(
        lease=_lease(),
        role="control",
        instance_id="h1",
        target="svc-a",
        now_epoch=1000,
    )

    dns_bad = tmp_path / "dns_bad_ts.txt"
    dns_bad.write_text(
        ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        "a.internal. 30 IN A 1.2.3.4\n;; WHEN: 2026-99-99T99:99:99Z\n",
        encoding="utf-8",
    )
    res_dns = collect_evidence("dns-capture", dns_bad, req)
    assert res_dns.fact is not None
    assert res_dns.dropped_fields >= 1

    heap_bad = tmp_path / "heap_bad_ts.txt"
    heap_bad.write_text(
        "captured at 2026-99-99T99:99:99Z\ntotal runtime: 1.0s.\n", encoding="utf-8"
    )
    res_heap = collect_evidence("heaptrack", heap_bad, req)
    assert res_heap.fact is not None
    assert res_heap.dropped_fields >= 1

    sys_bad = tmp_path / "sys_bad_ts.log"
    sys_bad.write_text("2026-99-99T99:99:99Z kernel: VFS timeout\n", encoding="utf-8")
    res_sys = collect_evidence("sysdiagnose", sys_bad, req)
    assert res_sys.fact is not None
    assert res_sys.dropped_fields >= 1

    log_big = tmp_path / "log_big_int.log"
    log_big.write_text(
        json.dumps({"ts": "2026-12-07T18:00:00Z", "latency_ms": 10**400})
        + "\n"
        + '{"ts": "2026-12-07T18:00:01Z", "latency_ms": '
        + ("9" * 5000)
        + "}\n",
        encoding="utf-8",
    )
    res_log = collect_evidence("local-log", log_big, req)
    assert res_log.fact is not None
    assert "max_latency_ms" not in res_log.fact.metrics_dict()
    assert res_log.dropped_fields >= 1

    otel_big = tmp_path / "otel_big_int.jsonl"
    otel_big.write_text(
        json.dumps({"name": "bad.op", "duration_ms": 10**400, "status": "OK"})
        + "\n"
        + json.dumps({"name": "ok.op", "duration_ms": 12.5, "status": "OK"})
        + "\n",
        encoding="utf-8",
    )
    res_otel = collect_evidence("otel-jsonl", otel_big, req)
    assert res_otel.fact is not None
    assert res_otel.fact.metrics_dict()["span_count"] == 1
    assert res_otel.dropped_fields >= 1
