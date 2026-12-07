"""Behavioral tests for Phase 1 secret-only boundary redaction and Redactor protocol."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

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
    assert json.loads(json_clean) == {"access_token": REDACTED, "ok": True}

    url_clean, _ = redactor.redact(
        f"postgres://svc:{fake_secrets.url_password}@db.internal:5432/app"
    )
    assert url_clean == f"postgres://svc:{REDACTED}@db.internal:5432/app"

    kv_clean, _ = redactor.redact(f"api_key={fake_secrets.kv_secret}&region=eu")
    assert kv_clean == f"api_key={REDACTED}&region=eu"


def test_secret_redactor_closes_encoded_json_pem_key_and_multiline_bypasses(
    fake_secrets: FakeSecrets,
) -> None:
    kv = fake_secrets.kv_secret
    bearer = fake_secrets.bearer_token
    ghp = fake_secrets.github_pat
    sk = fake_secrets.api_sk
    ya29 = fake_secrets.oauth_ya29
    jwt = fake_secrets.jwt_token
    pem_trunc = fake_secrets.pem_truncated
    pem_pct = pem_trunc.replace(" ", "%20").replace("\n", "%0A").replace("-", "%2D")

    cases = [
        # P0-2: escaped JSON, apostrophes, escaped quotes
        ("json_nested_escaped", json.dumps({"msg": json.dumps({"api_key": kv})}), kv),
        ("json_apostrophe", json.dumps({"password": f"don't-{kv}"}), kv),
        ("json_escaped_quote", json.dumps({"password": f'a"b-{kv}'}), kv),
        # P0-3: JSON-escaped, indented, and short-lined truncated PEM
        ("json_pem_trunc", json.dumps({"err": pem_trunc}), "FAKEBASE64KEYBODY"),
        ("pem_indented", "  " + pem_trunc.replace("\n", "\n  "), "FAKEBASE64KEYBODY"),
        ("pem_short_last", f"{pem_trunc}\nSHORTKEY123=", "SHORTKEY123="),
        # P0-4: URL-encoded assignments, headers, tokens, PEM, userinfo
        ("url_kv_eq", f"https://app.internal/cb?next=https%3A%2F%2Fx%2F%3Fapi_key%3D{kv}", kv),
        ("url_bearer_pct20", f"Authorization%3A%20Bearer%20{bearer}", bearer),
        ("url_bearer_plus", f"Authorization:+Bearer+{bearer}", bearer),
        ("url_ya29_pct2e", f"t={ya29.replace('.', '%2E')}", "fake0fake0"),
        ("url_sk_pct2d", f"t={sk.replace('-', '%2D')}", "fake0fake0"),
        ("url_ghp_pct5f", f"t={ghp.replace('_', '%5F')}", "fake0fake0"),
        ("url_jwt_pct2e", f"t={jwt.replace('.', '%2E')}", "eyJaaaaaaaaaaaaaa"),
        ("url_pem_pct0a", pem_pct, "FAKEBASE64KEYBODY"),
        ("url_userinfo", f"postgres%3A%2F%2Fsvc%3A{kv}%40db.internal%2Fapp", kv),
        ("ya29_pct2b", f"token=ya29.a0%2B{kv}", kv),
        # P0-5: omitted keys, JSON Token/short Bearer, special chars, prefix lookaheads
        ("json_api_token", json.dumps({"api_token": kv}), kv),
        ("json_session_token", json.dumps({"session_token": kv}), kv),
        ("kv_api_token", f"api_token={kv}", kv),
        ("kv_secret_key", f"aws_secret_access_key={kv}", kv),
        ("basic_alpha_b64", "Basic " + "dXNl" + "cjpwYXNz", "dXNl" + "cjpwYXNz"),
        ("url_double_encoded", f"https://app.internal/?q=api_key%253D{kv}", kv),
        ("json_auth_token", json.dumps({"authorization": f"Token {bearer}"}), bearer),
        (
            "json_short_bearer",
            json.dumps({"authorization": "Bearer " + "short_" + "tok_99"}),
            "short_" + "tok_99",
        ),
        ("bearer_special_char", f"Authorization: Bearer tok!{bearer}", bearer),
        ("kv_null_prefix", f"api_key=null-{kv}", kv),
        ("kv_redacted_prefix", f"api_key={REDACTED}{kv}", kv),
        ("delimited_sk", f"host-{sk}", sk),
        ("delimited_ghp", f"key_{ghp}", ghp),
        # P0-6: multiline quoted KV and line-wrapped tokens
        ("split_bearer_nl", f"Authorization: Bearer\n  {bearer}", bearer),
        ("split_kv_nl", f"api_key=\n{kv}", kv),
        ("multiline_quoted_kv", f'api_key="line1\n{kv}"', kv),
        ("wrapped_ghp", ghp[:10] + "\n" + ghp[10:], ghp[10:]),
        ("wrapped_ya29", ya29[:12] + "\n" + ya29[12:], ya29[12:]),
        # Round-3 P0s: PEM/PGP edge cases, %20/%26 KV, ya29 %2F, wrapped delimiters, Auth schemes
        (
            "pem_space_hdr_pct0a",
            f"err={pem_trunc.splitlines()[0]}%0AFAKEBASE64KEYBODY",
            "FAKEBASE64KEYBODY",
        ),
        ("pem_double_json", json.dumps({"a": json.dumps({"k": pem_trunc})}), "FAKEBASE64KEYBODY"),
        (
            "pem_raw_double_esc",
            f'log="\\"{pem_trunc.splitlines()[0]}\\\\nFAKEBASE64KEYBODY\\""',
            "FAKEBASE64KEYBODY",
        ),
        ("pem_trailing_space", f"{pem_trunc} \nSECONDLINEKEYBODY012345", "SECONDLINEKEYBODY"),
        (
            "pem_proc_blank",
            f"{pem_trunc.splitlines()[0]}\nProc-Type: 4,ENCRYPTED\n\nFAKEBASE64KEYBODY",
            "FAKEBASE64KEYBODY",
        ),
        (
            "pem_space_flat",
            f"{pem_trunc.splitlines()[0]} FAKEBASE64KEYBODY0123456789ABCDEF next=ok",
            "FAKEBASE64KEYBODY",
        ),
        (
            "pgp_full",
            "-----BEGIN "
            + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\n"
            + "FAKEBASE64KEYBODY0123456789ABCDEF\n=ABCD\n-----END "
            + "PGP PRIVATE KEY BLOCK-----",
            "FAKEBASE64KEYBODY",
        ),
        (
            "pgp_trunc",
            "-----BEGIN "
            + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\n"
            + "FAKEBASE64KEYBODY0123456789ABCDEF",
            "FAKEBASE64KEYBODY",
        ),
        ("url_kv_pct20", f"https://x.test/?api_key%3Dpart1%20{kv}", kv),
        ("url_kv_pct26", f"https://x.test/?api_key%3Dpart1%26{kv}", kv),
        ("url_kv_eq_pct20", f"https://x.test/?api_key=part1%20{kv}", kv),
        ("url_kv_enc_key_pct20", f"https://x.test/?api%5Fkey%3Dpart1%20{kv}", kv),
        ("ya29_pct2f_no_key", f"https://x.test/?x={ya29[:5]}abc%2F{kv}0123456789", kv),
        ("ya29_long_pct2f", f"https://x.test/?x={ya29[:5]}{'0123456789' * 2}%2F{kv}", kv),
        ("auth_apikey_unquoted", f"Authorization: ApiKey {kv}", kv),
        ("auth_hmac_unquoted", f"Authorization: AWS4-HMAC-SHA256 {kv}", kv),
        ("auth_apikey_pct", f"Authorization%3A%20ApiKey%20{kv}", kv),
        ("wrapped_ghp_quote", f'"{ghp[:10]}\n{ghp[10:]}"', ghp[10:]),
        ("wrapped_ghp_comma", f"val={ghp[:10]}\n{ghp[10:]},ok=1", ghp[10:]),
        ("wrapped_ghp_space", f"val={ghp[:10]}\n{ghp[10:]} ok=1", ghp[10:]),
        (
            "triple_nested_json",
            json.dumps({"a": json.dumps({"b": json.dumps({"api_key": kv})})}),
            kv,
        ),
        ("json_array_nested", json.dumps([json.dumps({"api_key": kv})]), kv),
    ]

    for label, raw, leak_substr in cases:
        cleaned, count = DEFAULT_SECRET_REDACTOR.redact(raw)
        assert count >= 1, f"{label}: expected redaction"
        assert leak_substr not in cleaned, f"{label}: leaked in {cleaned!r}"
        assert not contains_unredacted_secret(cleaned), f"{label}: still matched {cleaned!r}"
        again, second = DEFAULT_SECRET_REDACTOR.redact(cleaned)
        assert again == cleaned, f"{label}: not idempotent"
        assert second == 0, f"{label}: second pass reported {second}"

    # Wrapped JWT fails closed at boundary detection even without in-place unwrap rule.
    wrapped_jwt = jwt[:20] + "\n" + jwt[20:]
    assert contains_unredacted_secret(wrapped_jwt)


def test_secret_redactor_preserves_benign_identifiers_types_and_json_nulls() -> None:
    benign_samples = [
        "disk-utilization-metric-01 task-scheduler-worker-99 sk_buff_allocator_count",
        'token_count=42 max_tokens=100 {"api_key": null, "has_secret": false}',
        "url_password: str token = line.lower() https://example.com/hello%20world",
        "2026-12-07T18:00:00Z ERROR basic authentication failed on worker 3",
        "2026-12-07T18:00:00Z INFO basic validation passed for config",
        "Basic settings loaded cleanly",
        "Basic Authentication enabled for admin",
        "ERROR basic misconfiguration detected in module",
        "2026-12-07T18:00:00Z INFO bearer checking completed",
        "2026-12-07T18:00:00Z INFO parsed token\n=count",
        "checking secret\n=disabled",
        "ERROR invalid token: Optional[str]",
        "DEBUG secret: dict[str, Any]",
        "2026-12-07T18:00:00Z INFO password: required for admin login",
        "2026-12-07T18:00:00Z WARN api_key: missing",
    ]
    for benign in benign_samples:
        cleaned, count = DEFAULT_SECRET_REDACTOR.redact(benign)
        assert cleaned == benign, f"corrupted benign text: {benign!r} -> {cleaned!r}"
        assert count == 0, f"false redaction count on {benign!r}"
        assert not contains_unredacted_secret(benign), f"false flag on {benign!r}"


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


def test_redact_metrics_scrubs_strings_and_rejects_secret_keys(fake_secrets: FakeSecrets) -> None:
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
    with pytest.raises(ValueError, match="Metric key"):
        redact_metrics({f"key_{fake_secrets.github_pat}": 1})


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
