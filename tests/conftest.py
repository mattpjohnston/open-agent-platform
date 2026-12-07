"""Shared test fixtures and runtime-synthesized fake credentials (no literal secrets in repo)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@dataclass(frozen=True, slots=True)
class FakeSecrets:
    """Obviously fake secret-shaped strings assembled only at runtime."""

    github_pat: str
    api_sk: str
    stripe_sk: str
    oauth_ya29: str
    bearer_token: str
    basic_token: str
    aws_key: str
    slack_token: str
    jwt_token: str
    pem_block: str
    pem_truncated: str
    url_password: str
    kv_secret: str


@pytest.fixture
def fake_secrets() -> FakeSecrets:
    pem_open = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_close = "-----END " + "RSA PRIVATE KEY-----"
    pem_body = "FAKEBASE64KEYBODY" + "0123456789ABCDEF"
    return FakeSecrets(
        github_pat="".join(["gh", "p_", "fake0" * 5]),
        api_sk="".join(["sk", "-", "fake0" * 5]),
        stripe_sk="".join(["sk", "_", "test", "_", "fake0" * 5]),
        oauth_ya29="".join(["ya", "29.", "c.b0", "fake0" * 5]),
        bearer_token="".join(["fake", "bearer", "0123456789abcdef"]),
        basic_token="".join(["RmFrZVVzZXI6RmFrZVBhc3M", "0123"]),
        aws_key="".join(["AK", "IA", "0123456789ABCDEF"]),
        slack_token="".join(["xox", "b-", "1234567890", "-", "fake01234567"]),
        jwt_token=".".join(
            [
                "eyJ" + "a" * 14,
                "eyJ" + "b" * 14,
                "sig" + "c" * 14,
            ]
        ),
        pem_block=f"{pem_open}\n{pem_body}\n{pem_close}",
        pem_truncated=f"{pem_open}\n{pem_body}",
        url_password="".join(["fake", "db", "pass", "9876"]),
        kv_secret="".join(["fake", "kv", "tok", "998877"]),
    )
