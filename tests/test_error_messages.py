"""Regression tests proving no S1b error message echoes secrets or untrusted values."""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
import traceback
import zipfile
from typing import TYPE_CHECKING, Any, cast

from oap.evidence.allowlist import CollectorKind, validate_output_metrics
from oap.evidence.backstop import UnredactedWriteError
from oap.evidence.collectors import CollectionRequest, collect_evidence
from oap.evidence.leases import AuditLog, collect_fact
from oap.evidence.store import FactIntegrityError, FactStore
from oap.models import (
    AccessLease,
    AuditEntry,
    AuditReason,
    Fact,
    FactId,
    LeaseId,
    Provenance,
    SignalLayer,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

NOW = 1_765_100_000
TS_START = "2026-12-07T00:00:00Z"
TS_END = "2026-12-07T00:05:00Z"
SOURCE_DIGEST = "local-log:sha256:" + ("a" * 16)
ALL_COLLECTORS: tuple[CollectorKind, ...] = (
    "local-log",
    "otel-jsonl",
    "dns-capture",
    "heaptrack",
    "sysdiagnose",
)


def _synthetic_secrets() -> tuple[str, str, str]:
    """Build synthetic token shapes at runtime without committing secret literals."""
    ghp = "".join(("gh", "p_")) + "".join(chr(ord("A") + (i % 26)) for i in range(36))
    pat = "".join(("github", "_pat_")) + "".join(f"{i:02x}" for i in range(20))
    sk = "".join(("s", "k-")) + "".join(chr(ord("a") + (i % 26)) for i in range(32))
    return ghp, pat, sk


def _leak_markers(secrets: tuple[str, str, str]) -> tuple[str, ...]:
    markers: list[str] = []
    for tok in secrets:
        body = tok.split("_", 1)[-1] if "_" in tok else tok.split("-", 1)[-1]
        markers.extend((tok, tok[:12], tok[-12:], body[:12], body[-12:]))
    return tuple(dict.fromkeys(markers))


def _assert_raises_cleanly(
    fn: Callable[[], object],
    secrets: tuple[str, str, str],
    expected: tuple[type[Exception], ...] = (ValueError, OSError),
) -> None:
    caught: Exception | None = None
    try:
        fn()
    except expected as err:
        caught = err
    assert caught is not None, f"Expected one of {expected}, but call succeeded without raising."
    rendered = "\n".join(
        (
            str(caught),
            repr(caught),
            repr(caught.args),
            repr(caught.__cause__),
            "".join(traceback.format_exception(type(caught), caught, caught.__traceback__)),
        )
    )
    for marker in _leak_markers(secrets):
        assert marker not in rendered, f"Secret fragment leaked in error output: {type(caught)}"


def _valid_fact() -> Fact:
    prov = Provenance(
        source=SOURCE_DIGEST,
        layer=SignalLayer.L1_DEFAULT,
        target="svc-demo",
        window_start=TS_START,
        window_end=TS_END,
        tool_version="oap-0.1.0",
        collector="local-log",
        redaction_applied=True,
    )
    return Fact.create(
        role="control",
        instance_id="inst-1",
        provenance=prov,
        metrics={"error_count": 1},
        summary="local-log: error_count=1",
    )


def _valid_lease(
    target: str = "svc-demo", max_layer: SignalLayer = SignalLayer.L4_KERNEL
) -> AccessLease:
    return AccessLease(
        lease_id=LeaseId("lease-err-test"),
        actor="tester",
        target=target,
        max_layer=max_layer,
        read_only=True,
        max_bytes=65_536,
        max_qps=10.0,
        expires_at_epoch=NOW + 3600,
    )


def _fact_field_mutations(secrets: tuple[str, str, str]) -> list[tuple[str, str | bytes]]:
    """Build tampered Fact payloads covering every Fact/Provenance field plus S2 gate cases."""
    ghp, pat, sk = secrets
    base = _valid_fact().to_dict()

    def mutate(**top: object) -> str:
        d = json.loads(json.dumps(base))
        d.update(top)
        return json.dumps(d)

    def mutate_prov(**prov: object) -> str:
        d = json.loads(json.dumps(base))
        d["provenance"].update(prov)
        return json.dumps(d)

    def mutate_valid_hash(**top: object) -> str:
        d = json.loads(json.dumps(base))
        d.update(top)
        prov = Provenance.from_dict(d["provenance"])
        d["fact_id"] = str(
            Fact.compute_id(
                d["role"],
                d["instance_id"],
                prov,
                d["metrics"],
                d["summary"],
                d["raw_artifact_ref"],
            )
        )
        return json.dumps(d)

    def mutate_prov_valid_hash(**prov_updates: object) -> str:
        d = json.loads(json.dumps(base))
        d["provenance"].update(prov_updates)
        prov = Provenance.from_dict(d["provenance"])
        d["fact_id"] = str(
            Fact.compute_id(
                d["role"],
                d["instance_id"],
                prov,
                d["metrics"],
                d["summary"],
                d["raw_artifact_ref"],
            )
        )
        return json.dumps(d)

    return [
        # Exact S2 gate findings (metrics non-scalar, malformed window_start, mismatched fact_id).
        ("s2_gate_metrics_list_ghp", mutate(metrics={"leak": [ghp]})),
        ("s2_gate_window_start_pat", mutate_prov(window_start=pat)),
        ("s2_gate_fact_id_sk", mutate(fact_id=sk)),
        # Remaining Fact top-level fields (bad type, invalid value, and valid-hash backstop).
        ("fact_id_list_ghp", mutate(fact_id=[ghp])),
        ("fact_id_empty", mutate(fact_id="")),
        ("role_secret_ghp", mutate(role=ghp)),
        ("role_unhashable_pat", mutate(role=[pat])),
        ("instance_id_secret_valid_hash", mutate_valid_hash(instance_id=ghp)),
        ("instance_id_invalid_ghp", mutate(instance_id=f"bad {ghp}")),
        ("instance_id_overlong_pat", mutate(instance_id=f"{pat}_" + ("x" * 40))),
        ("instance_id_list_sk", mutate(instance_id=[sk])),
        ("metrics_secret_key_list_val", mutate(metrics={ghp: [pat]})),
        ("metrics_secret_key_valid_hash", mutate_valid_hash(metrics={ghp: 1})),
        ("metrics_secret_str_val_valid_hash", mutate_valid_hash(metrics={"note": sk})),
        ("metrics_non_mapping_ghp", mutate(metrics=[ghp])),
        ("metrics_nested_dict_pat", mutate(metrics={"k": {"nested": pat}})),
        ("summary_secret_valid_hash", mutate_valid_hash(summary=ghp)),
        ("summary_non_str_sk", mutate(summary=[sk])),
        ("redactions_count_str_ghp", mutate(redactions_count=ghp)),
        ("redactions_count_list_pat", mutate(redactions_count=[pat])),
        (
            "raw_artifact_ref_secret_valid_hash",
            mutate_valid_hash(raw_artifact_ref=f"artifacts/{ghp}"),
        ),
        ("raw_artifact_ref_non_str_pat", mutate(raw_artifact_ref=[pat])),
        ("provenance_non_mapping_ghp", mutate(provenance=[ghp])),
        # Every Provenance subfield.
        ("prov_source_secret_valid_hash", mutate_prov_valid_hash(source=ghp)),
        ("prov_source_non_str_pat", mutate_prov(source=[pat])),
        ("prov_layer_str_ghp", mutate_prov(layer=ghp)),
        ("prov_layer_list_sk", mutate_prov(layer=[sk])),
        ("prov_layer_oob", mutate_prov(layer=99)),
        ("prov_target_secret_valid_hash", mutate_prov_valid_hash(target=ghp)),
        ("prov_target_invalid_chars_pat", mutate_prov(target=f"bad {pat}")),
        ("prov_target_non_str_sk", mutate_prov(target=[sk])),
        ("prov_window_start_non_str_ghp", mutate_prov(window_start=[ghp])),
        ("prov_window_end_secret_sk", mutate_prov(window_end=sk)),
        ("prov_window_end_non_str_pat", mutate_prov(window_end=[pat])),
        ("prov_tool_version_secret_valid_hash", mutate_prov_valid_hash(tool_version=ghp)),
        ("prov_tool_version_invalid_sk", mutate_prov(tool_version=f"bad {sk}")),
        ("prov_collector_secret_valid_hash", mutate_prov_valid_hash(collector=pat)),
        ("prov_collector_invalid_ghp", mutate_prov(collector=f"bad {ghp}")),
        ("prov_redaction_applied_sk", mutate_prov(redaction_applied=sk)),
        # Whole-record malformed payloads.
        ("json_scalar_str_ghp", json.dumps(ghp)),
        ("json_list_pat", json.dumps([pat])),
        ("malformed_json_ghp", '{"fact_id": "' + ghp),
        ("invalid_utf8_sk", b"\xff\xfe" + sk.encode("utf-8")),
    ]


def test_jsonl_fact_errors_never_leak_secrets(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    for name, payload in _fact_field_mutations(secrets):
        store_dir = tmp_path / f"jsonl_{name}"
        store_dir.mkdir()
        jsonl_path = store_dir / "facts.jsonl"
        if isinstance(payload, bytes):
            jsonl_path.write_bytes(payload)
        else:
            jsonl_path.write_text(payload + "\n", encoding="utf-8")
        _assert_raises_cleanly(
            lambda d=store_dir: FactStore(d),  # type: ignore[misc]
            secrets,
            expected=(FactIntegrityError, UnredactedWriteError),
        )


def test_sqlite_fact_errors_never_leak_secrets(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    seed = _valid_fact()
    for name, payload in _fact_field_mutations(secrets):
        if isinstance(payload, bytes):
            continue
        store_dir = tmp_path / f"sqlite_{name}"
        with FactStore(store_dir) as store:
            store.append(seed)
        (store_dir / "facts.jsonl").unlink()
        conn = sqlite3.connect(store_dir / "facts.sqlite3")
        try:
            conn.execute("DROP TRIGGER IF EXISTS trg_no_upd")
            conn.execute(
                "UPDATE facts SET fact_json = ? WHERE fact_id = ?", (payload, str(seed.fact_id))
            )
            conn.commit()
        finally:
            conn.close()
        _assert_raises_cleanly(
            lambda d=store_dir: FactStore(d),  # type: ignore[misc]
            secrets,
            expected=(FactIntegrityError, UnredactedWriteError),
        )


def test_fact_from_dict_and_store_artifact_errors_never_leak(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    ghp, pat, sk = secrets
    for name, payload in _fact_field_mutations(secrets):
        if isinstance(payload, bytes):
            continue
        try:
            loaded = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if "valid_hash" in name:
            continue
        _assert_raises_cleanly(
            lambda obj=loaded: Fact.from_dict(obj),  # type: ignore[misc]
            secrets,
            expected=(ValueError,),
        )

    with FactStore(tmp_path / "artifacts_store") as store:
        for bad_ref in (
            f"../{ghp}.txt",
            f"artifacts/{pat}.txt",
            f"artifacts/{sk}" + ("a" * 300),
            f"artifacts/{ghp}\x00.txt",
        ):
            _assert_raises_cleanly(
                lambda r=bad_ref: store.read_raw_artifact(r),  # type: ignore[misc]
                secrets,
                expected=(FactIntegrityError, FileNotFoundError),
            )

        _assert_raises_cleanly(
            lambda: store.write_raw_artifact(f"token={ghp}"),
            secrets,
            expected=(UnredactedWriteError,),
        )

        art_dir = store.root / "artifacts"
        art_dir.mkdir(parents=True, exist_ok=True)
        (art_dir / "tampered.txt").write_text(f"secret={pat}\n", encoding="utf-8")
        _assert_raises_cleanly(
            lambda: store.read_raw_artifact("artifacts/tampered.txt"),
            secrets,
            expected=(UnredactedWriteError,),
        )

        (art_dir / "bad_utf8.txt").write_bytes(b"\xff\xfe" + sk.encode("utf-8"))
        _assert_raises_cleanly(
            lambda: store.read_raw_artifact("artifacts/bad_utf8.txt"),
            secrets,
            expected=(FactIntegrityError,),
        )

        prov = _valid_fact().provenance
        esc_fact = Fact.create(
            role="control",
            instance_id="inst-1",
            provenance=prov,
            metrics={"error_count": 1},
            summary="local-log: error_count=1",
            raw_artifact_ref=f"../{sk}",
        )
        _assert_raises_cleanly(
            lambda: store.append(esc_fact),
            secrets,
            expected=(FactIntegrityError, UnredactedWriteError),
        )

        _assert_raises_cleanly(
            lambda: store.query(layer=cast("Any", ghp)),
            secrets,
            expected=(ValueError,),
        )


def test_audit_log_and_lease_errors_never_leak_secrets(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    ghp, pat, sk = secrets

    base_entry = AuditEntry(
        timestamp_epoch=NOW,
        actor="tester",
        lease_id=LeaseId("lease-1"),
        target="svc-demo",
        layer=SignalLayer.L1_DEFAULT,
        fact_id=FactId("fact_0123456789abcdef"),
        bytes_returned=64,
        allowed=True,
        reason=AuditReason.OK,
    ).to_dict()

    audit_cases: list[tuple[str, str | bytes]] = [
        ("reason_ghp", json.dumps({**base_entry, "reason": ghp})),
        ("actor_pat", json.dumps({**base_entry, "actor": pat})),
        ("lease_id_sk", json.dumps({**base_entry, "lease_id": sk})),
        ("target_ghp", json.dumps({**base_entry, "target": ghp})),
        ("fact_id_pat", json.dumps({**base_entry, "fact_id": pat})),
        ("layer_sk", json.dumps({**base_entry, "layer": sk})),
        ("malformed_json_ghp", '{"reason": "' + ghp),
        ("invalid_utf8_sk", b"\xff\xfe" + sk.encode("utf-8")),
    ]
    for name, payload in audit_cases:
        p = tmp_path / f"audit_{name}.jsonl"
        if isinstance(payload, bytes):
            p.write_bytes(payload)
        else:
            p.write_text(payload + "\n", encoding="utf-8")
        log = AuditLog(p)
        _assert_raises_cleanly(
            log.entries,
            secrets,
            expected=(ValueError, UnredactedWriteError),
        )

    for kwargs in (
        {"lease_id": LeaseId(f"bad {ghp}")},
        {"actor": f"bad {pat}"},
        {"target": f"bad {sk}"},
        {"max_layer": cast("Any", ghp)},
        {"max_bytes": cast("Any", pat)},
        {"max_qps": cast("Any", sk)},
        {"expires_at_epoch": cast("Any", ghp)},
    ):
        defaults: dict[str, Any] = {
            "lease_id": LeaseId("lease-1"),
            "actor": "tester",
            "target": "svc-demo",
            "max_layer": SignalLayer.L1_DEFAULT,
            "read_only": True,
            "max_bytes": 1024,
            "max_qps": 1.0,
            "expires_at_epoch": NOW + 60,
        }
        defaults.update(kwargs)
        _assert_raises_cleanly(
            lambda kw=defaults: AccessLease(**kw),  # type: ignore[misc]
            secrets,
            expected=(ValueError,),
        )

    valid_prov = _valid_fact().provenance
    lease = _valid_lease()
    collect_cases: list[dict[str, Any]] = [
        {
            "lease": AccessLease(
                LeaseId(ghp),
                "tester",
                "svc-demo",
                SignalLayer.L1_DEFAULT,
                True,
                1024,
                1.0,
                NOW + 60,
            )
        },
        {
            "lease": AccessLease(
                LeaseId("lease-1"),
                pat,
                "svc-demo",
                SignalLayer.L1_DEFAULT,
                True,
                1024,
                1.0,
                NOW + 60,
            )
        },
        {
            "lease": AccessLease(
                LeaseId("lease-1"), "tester", sk, SignalLayer.L1_DEFAULT, True, 1024, 1.0, NOW + 60
            )
        },
        {"instance_id": ghp},
        {"metrics": {ghp: pat}},
        {"metrics": {sk: 1}},
        {"metrics": {"metric_a": ghp}},
        {"metrics": {"metric_a": [pat]}},
        {"summary": sk},
        {
            "provenance": Provenance(
                source=ghp,
                layer=SignalLayer.L1_DEFAULT,
                target="svc-demo",
                window_start=TS_START,
                window_end=TS_END,
                tool_version="oap-0.1.0",
                collector="local-log",
                redaction_applied=True,
            )
        },
    ]
    for overrides in collect_cases:
        params: dict[str, Any] = {
            "lease": lease,
            "now_epoch": NOW,
            "current_qps": 1.0,
            "role": "control",
            "instance_id": "inst-1",
            "provenance": valid_prov,
            "metrics": {"error_count": 1},
            "summary": "ok",
        }
        params.update(overrides)
        _assert_raises_cleanly(
            lambda kw=params: collect_fact(**kw),  # type: ignore[misc]
            secrets,
            expected=(ValueError, UnredactedWriteError),
        )


def test_all_collector_errors_never_leak_secrets(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    ghp, pat, sk = secrets
    lease = _valid_lease()

    _assert_raises_cleanly(
        lambda: validate_output_metrics(cast("Any", ghp), {"error_count": 1}),
        secrets,
        expected=(ValueError,),
    )

    req_base = CollectionRequest(
        lease=lease,
        role="control",
        instance_id="inst-1",
        target="svc-demo",
        now_epoch=NOW,
    )
    _assert_raises_cleanly(
        lambda: collect_evidence(cast("Any", pat), tmp_path / "any.log", req_base),
        secrets,
        expected=(ValueError,),
    )

    # Every collector with missing secret-named paths, overlong paths, and bad request fields.
    for kind in ALL_COLLECTORS:
        for missing_path in (
            tmp_path / f"missing_{ghp}.log",
            tmp_path / f"missing_{pat}.jsonl",
            tmp_path / (f"{sk}_" + ("a" * 300)),
        ):
            _assert_raises_cleanly(
                lambda k=kind, p=missing_path: collect_evidence(k, p, req_base),  # type: ignore[misc]
                secrets,
                expected=(FileNotFoundError,),
            )

        dummy_file = tmp_path / f"dummy_{kind}.txt"
        dummy_file.write_text("2026-12-07T00:00:00Z INFO ok\n", encoding="utf-8")
        for bad_req in (
            CollectionRequest(
                lease=lease, role="control", instance_id=ghp, target="svc-demo", now_epoch=NOW
            ),
            CollectionRequest(
                lease=lease, role="control", instance_id="inst-1", target=pat, now_epoch=NOW
            ),
            CollectionRequest(
                lease=lease,
                role="control",
                instance_id="inst-1",
                target="svc-demo",
                now_epoch=NOW,
                window_start=sk,
            ),
            CollectionRequest(
                lease=lease,
                role="control",
                instance_id="inst-1",
                target="svc-demo",
                now_epoch=NOW,
                window_end=ghp,
            ),
            CollectionRequest(
                lease=AccessLease(
                    LeaseId("lease-1"),
                    pat,
                    "svc-demo",
                    SignalLayer.L4_KERNEL,
                    True,
                    65_536,
                    10.0,
                    NOW + 3600,
                ),
                role="control",
                instance_id="inst-1",
                target="svc-demo",
                now_epoch=NOW,
            ),
        ):
            _assert_raises_cleanly(
                lambda k=kind, f=dummy_file, r=bad_req: collect_evidence(k, f, r),  # type: ignore[misc]
                secrets,
                expected=(ValueError, UnredactedWriteError),
            )

    # Malformed OTel JSONL containing secrets.
    bad_otel = tmp_path / f"bad_{ghp}.jsonl"
    bad_otel.write_text('{"name": "' + ghp + "\n", encoding="utf-8")
    _assert_raises_cleanly(
        lambda: collect_evidence("otel-jsonl", bad_otel, req_base),
        secrets,
        expected=(ValueError,),
    )

    # Malformed tar and zip archives plus unsafe member names containing secrets.
    bad_tar = tmp_path / f"corrupt_{pat}.tar.gz"
    bad_tar.write_bytes(b"not-a-tar-" + pat.encode("utf-8"))
    _assert_raises_cleanly(
        lambda: collect_evidence("sysdiagnose", bad_tar, req_base),
        secrets,
        expected=(ValueError,),
    )

    bad_zip = tmp_path / f"corrupt_{sk}.zip"
    bad_zip.write_bytes(b"not-a-zip-" + sk.encode("utf-8"))
    _assert_raises_cleanly(
        lambda: collect_evidence("sysdiagnose", bad_zip, req_base),
        secrets,
        expected=(ValueError,),
    )

    esc_tar = tmp_path / "escape.tar.gz"
    with tarfile.open(esc_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name=f"../{ghp}.txt")
        data = b"hello"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    _assert_raises_cleanly(
        lambda: collect_evidence("sysdiagnose", esc_tar, req_base),
        secrets,
        expected=(ValueError,),
    )

    esc_zip = tmp_path / "escape.zip"
    with zipfile.ZipFile(esc_zip, "w") as zf:
        zf.writestr(f"../{pat}.txt", "hello")
    _assert_raises_cleanly(
        lambda: collect_evidence("sysdiagnose", esc_zip, req_base),
        secrets,
        expected=(ValueError,),
    )
