"""Deterministic Phase 1 secret-only boundary redaction behind the Redactor protocol."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

    from oap.models import MetricValue, Redactor

REDACTED = "[REDACTED]"
RedactionRule = tuple[re.Pattern[str], str]

_CREDENTIAL_KEY_RE = (
    r"(?:[A-Za-z0-9_-]*(?:"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"api[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|secret"
    r")|token)"
)

DEFAULT_SECRET_RULES: tuple[RedactionRule, ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            r"(?:\r?\n(?:Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*|[A-Za-z0-9+/=]{16,}))*"
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)(\b(?:Bearer|Basic|Authorization\s*:\s*Token)\s+)"
            r"(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{16,}"
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)(?!\[REDACTED\])([^/\s@]+)(@)"),
        rf"\1{REDACTED}\3",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})"
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,})"
        ),
        REDACTED,
    ),
    (re.compile(r"(?<![A-Za-z0-9_.-])ya29\.[0-9A-Za-z_.-]{20,}"), REDACTED),
    (re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}"), REDACTED),
    (re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"), REDACTED),
    (re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{16,}"), REDACTED),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        ),
        REDACTED,
    ),
    (
        re.compile(
            rf"""(?i)((?<![A-Za-z0-9_-])["']?{_CREDENTIAL_KEY_RE}["']?\s*[=:]\s*)"""
            r"""(["'])(?!\[REDACTED\]\2)(?!Bearer \[REDACTED\]\2)(?!Basic \[REDACTED\]\2)"""
            r"""([^"'\r\n]+)\2"""
        ),
        rf"\1\2{REDACTED}\2",
    ),
    (
        re.compile(
            rf"""(?i)((?<![A-Za-z0-9_-]){_CREDENTIAL_KEY_RE}\s*[=:]\s*)"""
            r"""(?!\[REDACTED\])(?!Bearer\b)(?!Basic\b)(?!null\b|none\b|true\b|false\b)"""
            r"""([^\s,;'"&}\])]+)"""
        ),
        rf"\1{REDACTED}",
    ),
)


@dataclass(frozen=True, slots=True)
class SecretRedactor:
    """Deterministic, idempotent Phase 1 secret scrubber."""

    rules: tuple[RedactionRule, ...] = DEFAULT_SECRET_RULES

    def redact(self, text: str) -> tuple[str, int]:
        cleaned = text
        total = 0
        for pattern, replacement in self.rules:
            cleaned, count = pattern.subn(replacement, cleaned)
            total += count
        return cleaned, total


DEFAULT_SECRET_REDACTOR: Redactor = SecretRedactor()


def redact_metrics(
    metrics: Mapping[str, MetricValue],
    redactor: Redactor = DEFAULT_SECRET_REDACTOR,
) -> tuple[dict[str, MetricValue], int]:
    """Scrub all string values in a metric mapping."""
    cleaned: dict[str, MetricValue] = {}
    total = 0
    for key in sorted(metrics):
        value = metrics[key]
        if isinstance(value, str):
            scrubbed, count = redactor.redact(value)
            if count < 0:
                raise ValueError("Redactor returned a negative redaction count.")
            cleaned[key] = scrubbed
            total += count
        else:
            cleaned[key] = value
    return cleaned, total


def contains_unredacted_secret(
    text: str,
    redactor: Redactor = DEFAULT_SECRET_REDACTOR,
) -> bool:
    """Return True if redactor detects any unredacted secret in text."""
    cleaned, count = redactor.redact(text)
    return count > 0 or cleaned != text
