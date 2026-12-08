"""Shared test fixtures (zero secret-shaped literals committed; synthesized at runtime)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@dataclass(frozen=True, slots=True)
class FakeSecrets:
    ghp: str
    gho: str
    github_pat: str
    sk: str
    sk_live: str
    ya29: str
    aiza: str
    akia: str
    asia: str
    xoxb: str
    bearer: str
    kv: str
    jwt: str
    pem_open: str
    pem_close: str
    pem_body: str
    pem_body2: str
    pgp_open: str
    pgp_close: str
    openssh_open: str
    openssh_close: str
    pem_full: str
    pem_trunc: str


@pytest.fixture
def fake_secrets() -> FakeSecrets:
    pem_open = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_close = "-----END " + "RSA PRIVATE KEY-----"
    pgp_open = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"
    pgp_close = "-----END " + "PGP PRIVATE KEY BLOCK-----"
    openssh_open = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    openssh_close = "-----END " + "OPENSSH PRIVATE KEY-----"
    pem_body = "FAKEBASE64KEYBODY" + "0123456789ABCDEF"
    pem_body2 = "SECONDLINEKEYBODY" + "FEDCBA9876543210"
    return FakeSecrets(
        ghp="".join(["gh", "p_", "fake0" * 5]),
        gho="".join(["gh", "o_", "fake1" * 5]),
        github_pat="".join(["github", "_pat_", "fake0" * 6]),
        sk="".join(["sk", "-", "fake0" * 5]),
        sk_live="".join(["sk", "_live_", "fake0" * 5]),
        ya29="".join(["ya", "29.", "a0ARrdaM", "fake0" * 5]),
        aiza="".join(["AI", "za", "FakeKey0123456789abcdefghijkLMNOPQR"]),
        akia="".join(["AK", "IA", "FAKE0123456789AB"]),
        asia="".join(["AS", "IA", "FAKE0123456789CD"]),
        xoxb="".join(["xo", "xb-", "1234567890-abcdef1234"]),
        bearer="".join(["fake", "bearer", "0123456789abcdef"]),
        kv="".join(["fake", "secret", "val998877"]),
        jwt=".".join(["eyJ" + "a" * 14, "eyJ" + "b" * 14, "sig" + "c" * 14]),
        pem_open=pem_open,
        pem_close=pem_close,
        pem_body=pem_body,
        pem_body2=pem_body2,
        pgp_open=pgp_open,
        pgp_close=pgp_close,
        openssh_open=openssh_open,
        openssh_close=openssh_close,
        pem_full=f"{pem_open}\n{pem_body}\n{pem_close}",
        pem_trunc=f"{pem_open}\n{pem_body}",
    )
