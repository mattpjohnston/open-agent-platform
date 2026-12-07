"""Behavioral tests for Phase 1 secret-only boundary redaction and Redactor protocol."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from oap.evidence import (
    DEFAULT_SECRET_REDACTOR,
    REDACTED,
    SecretRedactor,
    collect_fact,
    contains_unredacted_secret,
    redact_metrics,
)
from oap.models import AccessLease, LeaseId, Provenance, Redactor, SignalLayer

if TYPE_CHECKING:
    from tests.conftest import FakeSecrets


def test_secret_redactor_scrubs_all_required_secret_classes(fake_secrets: FakeSecrets) -> None:
    redactor = SecretRedactor()
    samples = [
        ("github", f"clone failed using {fake_secrets.github_pat}"),
        ("api_sk", f"upstream rejected {fake_secrets.api_sk}"),
        ("stripe_sk", f"billing rejected {fake_secrets.stripe_sk}"),
        ("oauth_ya29", f"oauth header had {fake_secrets.oauth_ya29}"),
        ("bearer", f"Authorization: Bearer {fake_secrets.bearer_token}"),
        ("bearer_lower", f"authorization: bearer {fake_secrets.bearer_token}"),
        ("auth_token", f"Authorization: Token {fake_secrets.bearer_token}"),
        ("basic", f"Authorization: Basic {fake_secrets.basic_token}"),
        ("aws", f"cred={fake_secrets.aws_key}"),
        ("slack", f"hook={fake_secrets.slack_token}"),
        ("jwt", f"assertion={fake_secrets.jwt_token}"),
        ("pem_block", f"dump:\n{fake_secrets.pem_block}\ndone"),
        ("pem_truncated", f"dump:\n{fake_secrets.pem_truncated}\nnext log line"),
        ("url_pw", f"dsn=postgres://svc:{fake_secrets.url_password}@db.internal:5432/app"),
        ("kv_unquoted", f"api_key={fake_secrets.kv_secret}&region=eu"),
        ("json_access", json.dumps({"access_token": fake_secrets.kv_secret, "ok": True})),
        ("json_refresh", json.dumps({"refresh_token": fake_secrets.kv_secret})),
        ("json_secret", json.dumps({"client_secret": fake_secrets.kv_secret})),
    ]

    for label, raw in samples:
        cleaned, count = redactor.redact(raw)
        assert count == 1, f"{label}: expected 1 redaction, got {count} -> {cleaned!r}"
        assert REDACTED in cleaned, f"{label}: placeholder missing"
        assert not contains_unredacted_secret(cleaned, redactor), f"{label}: still matched"
        again, second_count = redactor.redact(cleaned)
        assert again == cleaned, f"{label}: not idempotent"
        assert second_count == 0, f"{label}: second pass reported {second_count}"

    pem_clean, _ = redactor.redact(f"before\n{fake_secrets.pem_block}\nafter")
    assert "FAKEBASE64KEYBODY" not in pem_clean
    assert "before" in pem_clean
    assert "after" in pem_clean

    trunc_clean, _ = redactor.redact(f"{fake_secrets.pem_truncated}\nhealthy=true")
    assert "FAKEBASE64KEYBODY" not in trunc_clean
    assert "healthy=true" in trunc_clean

    json_clean, _ = redactor.redact(
        json.dumps({"access_token": fake_secrets.kv_secret, "ok": True})
    )
    parsed = json.loads(json_clean)
    assert parsed == {"access_token": REDACTED, "ok": True}

    url_clean, _ = redactor.redact(
        f"postgres://svc:{fake_secrets.url_password}@db.internal:5432/app"
    )
    assert fake_secrets.url_password not in url_clean
    assert url_clean == f"postgres://svc:{REDACTED}@db.internal:5432/app"

    kv_clean, _ = redactor.redact(f"api_key={fake_secrets.kv_secret}&region=eu")
    assert kv_clean == f"api_key={REDACTED}&region=eu"


def test_secret_redactor_preserves_benign_identifiers_and_json_nulls() -> None:
    benign = (
        "disk-utilization-metric-01 task-scheduler-worker-99 sk_buff_allocator_count "
        'token_count=42 max_tokens=100 {"api_key": null, "has_secret": false}'
    )
    cleaned, count = DEFAULT_SECRET_REDACTOR.redact(benign)
    assert cleaned == benign
    assert count == 0


def test_combined_key_and_token_redacts_once_without_double_count(
    fake_secrets: FakeSecrets,
) -> None:
    payload = json.dumps(
        {
            "access_token": fake_secrets.oauth_ya29,
            "authorization": f"Bearer {fake_secrets.bearer_token}",
        }
    )
    cleaned, count = DEFAULT_SECRET_REDACTOR.redact(payload)
    assert count == 2
    assert fake_secrets.oauth_ya29 not in cleaned
    assert fake_secrets.bearer_token not in cleaned
    assert json.loads(cleaned) == {
        "access_token": REDACTED,
        "authorization": f"Bearer {REDACTED}",
    }


def test_redact_metrics_scrubs_strings_and_preserves_scalars(fake_secrets: FakeSecrets) -> None:
    cleaned, count = redact_metrics(
        {
            "dns_addresses": 400,
            "latency_ms": 12.5,
            "ok": True,
            "header": f"Bearer {fake_secrets.bearer_token}",
        }
    )
    assert count == 1
    assert cleaned == {
        "dns_addresses": 400,
        "header": f"Bearer {REDACTED}",
        "latency_ms": 12.5,
        "ok": True,
    }


def test_custom_redactor_protocol_substitutes_cleanly() -> None:
    @dataclass(frozen=True)
    class TagRedactor:
        marker: str

        def redact(self, text: str) -> tuple[str, int]:
            count = text.count(self.marker)
            return text.replace(self.marker, REDACTED), count

    custom: Redactor = TagRedactor(marker="EMAIL_PLACEHOLDER")
    lease = AccessLease(
        lease_id=LeaseId("lease-custom"),
        actor="agent-test",
        target="svc-a",
        max_layer=SignalLayer.L1_DEFAULT,
        read_only=True,
        max_bytes=2048,
        max_qps=5.0,
        expires_at_epoch=2000,
    )
    prov = Provenance(
        source="trace",
        layer=SignalLayer.L1_DEFAULT,
        target="svc-a",
        window_start="2026-12-07T18:00:00Z",
        window_end="2026-12-07T18:05:00Z",
        tool_version="oap-0.1.0",
        collector="local-log",
        redaction_applied=True,
    )
    result = collect_fact(
        lease=lease,
        now_epoch=1000,
        current_qps=1.0,
        role="variable",
        instance_id="host-1",
        provenance=prov,
        metrics={"note": "contact EMAIL_PLACEHOLDER"},
        summary="seen EMAIL_PLACEHOLDER",
        redactor=custom,
    )
    assert result.fact is not None
    assert result.fact.redactions_count == 2
    assert "EMAIL_PLACEHOLDER" not in result.fact.summary
    assert "EMAIL_PLACEHOLDER" not in str(result.fact.metrics_dict()["note"])
