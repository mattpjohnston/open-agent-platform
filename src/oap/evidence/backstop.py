"""Linear-time refusal-only secret backstop at the FactStore boundary."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from oap.models import Fact, SecretBackstop


class UnredactedWriteError(ValueError):
    """Raised when a secret is detected at a FactStore or metadata write boundary."""


_BENIGN = (
    r"required|failed|missing|invalid|expired|absent|disabled|enabled|optional|"
    r"passed|checked|checking|verified|ok|none|null|true|false|str|int|bool|bytes|object"
)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"ya29\.[A-Za-z0-9._/+%-]{16,}|AIza[0-9A-Za-z_-]{35}\b|(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)
_AUTH_RE = re.compile(
    r"\b(?i:authorization)\\?[\"']?[ \t]*[:=][ \t]*\\?[\"']?"
    r"(?i:Bearer|Basic|Token|ApiKey|Digest|HMAC)(?:[ \t]+|\r?\n[ \t]+)\\?[\"']?"
    r"(?!\[REDACTED\])[A-Za-z0-9._~+/=!-]{6,}"
)
_BEARER_RE = re.compile(
    r"\b(?i:Bearer|Basic)(?:[ \t]+|\r?\n[ \t]+)\\?[\"']?(?!\[REDACTED\])"
    r"(?:[A-Za-z0-9._~+/=!-]{16,}|"
    r"(?=[A-Za-z0-9._~+/=!-]*(?:[0-9_~+/=!-]|[a-z][A-Z]|[A-Z]{2}))[A-Za-z0-9._~+/=!-]{8,})"
)
_USERINFO_RE = re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{3,128}@")
_KV_RE = re.compile(
    r"\b(?i:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?token|"
    r"session[_-]?token|api[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|secret)"
    rf"\\?[\"']?[ \t]*[=:][ \t]*(?:\r?\n[ \t]*)?(?!(?i:{_BENIGN})(?:$|[\s,;\"'&}}\])]))"
    r"(?![A-Za-z_][A-Za-z0-9_.]*[\(\[])\\?[\"']?[A-Za-z0-9._~+/=!-]{6,}"
)
_TOK_HINTS = ("gh", "github_pat_", "sk-", "sk_", "ya29.", "AIza", "AKIA", "ASIA", "xox", "eyJ")
_KV_HINTS = ("token", "api_key", "api-key", "apikey", "secret", "password", "passwd", "private_")
_HEX_MAP = {f"%{i:02x}": chr(i) for i in range(256)} | {f"%{i:02X}": chr(i) for i in range(256)}
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_PCT_HINT_RE = re.compile(r"%(?:3[dD]|3[aA]|20|40|0[aA]|2[eEfFdD]|5[fF])")


def _scan(text: str, *, include_kv: bool) -> bool:
    if "PRIVATE KEY" in text and _PEM_RE.search(text):
        return True
    if any(h in text for h in _TOK_HINTS) and _TOKEN_RE.search(text):
        return True
    if "://" in text and _USERINFO_RE.search(text):
        return True
    if not include_kv:
        return False
    low = text.lower()
    if "authorization" in low and _AUTH_RE.search(text):
        return True
    if ("bearer" in low or "basic" in low) and _BEARER_RE.search(text):
        return True
    return (
        ("=" in text or ":" in text)
        and any(h in low for h in _KV_HINTS)
        and bool(_KV_RE.search(text))
    )


class DefaultSecretBackstop:
    """Strictly linear-time O(N) secret detector used to refuse unsafe writes."""

    def __init__(self, *, include_kv: bool = True) -> None:
        self._include_kv = include_kv

    def contains_secret(self, text: str) -> bool:
        if not text:
            return False
        if _scan(text, include_kv=self._include_kv):
            return True
        if "%" in text and _PCT_HINT_RE.search(text):
            decoded = _PCT_RE.sub(lambda m: _HEX_MAP[m.group(0)], text)
            return decoded != text and _scan(decoded, include_kv=self._include_kv)
        return False


DEFAULT_SECRET_BACKSTOP = DefaultSecretBackstop()
TOKEN_ONLY_BACKSTOP = DefaultSecretBackstop(include_kv=False)


def contains_detected_secret(text: str, backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP) -> bool:
    return backstop.contains_secret(text)


def assert_fact_safe(fact: Fact, backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP) -> None:
    """Refuse any Fact whose metadata, summary, metrics, or artifact ref contains a secret."""
    p = fact.provenance
    items = [
        fact.instance_id,
        fact.summary,
        p.source,
        p.target,
        p.collector,
        p.tool_version,
        *(k for k, _ in fact.metrics),
        *(v for _, v in fact.metrics if isinstance(v, str)),
    ]
    if fact.raw_artifact_ref is not None:
        items.append(fact.raw_artifact_ref)
    if any(backstop.contains_secret(item) for item in items):
        raise UnredactedWriteError("Refusing to store detected secret in Fact.")
