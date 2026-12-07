"""Deterministic Phase 1 secret-only boundary redaction behind the Redactor protocol."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from oap.models import Fact, MetricValue, Provenance, Redactor

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

REDACTED = "[REDACTED]"
RedactionRule = tuple[re.Pattern[str], str]


class UnredactedWriteError(ValueError):
    """Raised when unredacted data attempts to enter the factual store."""


_CRED_KEY = (
    r"(?:[A-Za-z0-9_-]*(?:token|(?:api|private|secret|access|signing|encryption)[_-]?key|"
    r"password|passwd|secret|authorization|credential))(?![A-Za-z0-9_-])"
)
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_ENC_RE = re.compile(
    r"""(?:[^\s"'\\]*%[0-9A-Fa-f]{2}[^\s"'\\]*|(?i:authorization):?\+[^\s"'\\]+)"""
)
_ESC_MAP = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "'": "'", "\\": "\\", "/": "/"}
_ESC_RE = re.compile(r'\\([nrt"\'\\/]|u[0-9A-Fa-f]{4})')
_WRAP_JOIN_RE = re.compile(r"([A-Za-z0-9._~+/-])\r?\n[ \t]*([A-Za-z0-9._~+/=-]+)(?=$|\r|\n)")
_BS_CONT_RE = re.compile(r"\\\r?\n[ \t]*")
_END = r"""(?=$|[\s,;'"&}\])])"""
_ATOM = r"""(?:\[REDACTED\][^\s,;'"&}\])]+|[^\s,;'"&}\])]+)"""
_DONE = r"(?:(?:Bearer|Basic|Token)\s+)?\[REDACTED\]"


def _wrap(chars: str, n: int) -> str:
    return rf"(?:[{chars}](?:\\?\r?\n[ \t]*(?=[{chars}]+(?=$|\r|\n)))?){{{n},}}"


def _r(pattern: str, repl: str = REDACTED) -> RedactionRule:
    return (re.compile(pattern), repl)


DEFAULT_SECRET_RULES: tuple[RedactionRule, ...] = (
    _r(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    _r(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*"
        r"""(?:Proc-Type:[^\r\n"'\\]*|DEK-Info:[^\r\n"'\\]*"""
        r"""|[A-Za-z0-9+/]{4,}={0,2}(?=$|\r|\n|\\r|\\n|["'])))*"""
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)"""
        rf"""(?!\[REDACTED\]{_END})({_ATOM})""",
        rf"\1{REDACTED}",
    ),
    _r(
        rf"""(?i)(\b(?:Bearer|Basic)\s+)(?!\[REDACTED\]{_END})"""
        r"""(?:\[REDACTED\][^\s,;'"&}\])]+|[^\s,;'"&}\])]{16,}|"""
        r"""(?=[A-Za-z0-9._~+/=!-]*(?:[0-9._~+/=!-]|[a-z][A-Z]|[A-Z]{2}))[^\s,;'"&}\])]{8,})""",
        rf"\1{REDACTED}",
    ),
    _r(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)(?!\[REDACTED\]@)([^/\s@]+)(@)", rf"\1{REDACTED}\3"),
    _r(rf"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_){_wrap('A-Za-z0-9_', 16)}"),
    _r(rf"(?<![A-Za-z0-9])(?:sk-|sk_(?:live|test)_){_wrap('A-Za-z0-9_-', 16)}"),
    _r(rf"(?<![A-Za-z0-9.])ya29\.{_wrap('0-9A-Za-z_.-', 20)}"),
    _r(rf"(?<![A-Za-z0-9])AIza{_wrap('0-9A-Za-z_-', 30)}"),
    _r(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    _r(rf"(?<![A-Za-z0-9])xox[baprs]-{_wrap('0-9A-Za-z-', 16)}"),
    _r(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])["']?{_CRED_KEY}["']?\s*[=:]\s*")"""
        rf"""(?!{_DONE}")((?:\\.|[^"\\])+)" """.rstrip(),
        rf'\1{REDACTED}"',
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])\\"{_CRED_KEY}\\"\s*[=:]\s*\\")"""
        rf"""(?!{_DONE}\\")((?:\\\\\\"|\\\\|\\(?!")|[^"\\])+)\\" """.rstrip(),
        rf'\1{REDACTED}\\"',
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])["']?{_CRED_KEY}["']?\s*[=:]\s*')"""
        rf"""(?!{_DONE}')((?:\\.|[^'\\])+)'""",
        rf"\1{REDACTED}'",
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-]){_CRED_KEY}\s*[=:]\s*)"""
        rf"""(?!(?:{_DONE}|null|none|true|false|str|int|bool|float|bytes|object){_END})"""
        rf"""(?![A-Za-z_][A-Za-z0-9_.]*\()({_ATOM})""",
        rf"\1{REDACTED}",
    ),
)


def _fix(fn: Callable[[str], str], text: str, n: int = 3) -> str:
    for _ in range(n):
        if (nxt := fn(text)) == text:
            break
        text = nxt
    return text


def _pct(text: str, *, plus: bool = False) -> str:
    base = text.replace("+", " ") if plus else text
    return _fix(
        lambda t: _PCT_RE.sub(
            lambda m: bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "replace"), t
        ),
        base,
    )


def _unwrap(text: str) -> str:
    return _fix(lambda t: _WRAP_JOIN_RE.sub(r"\1\2", t), _BS_CONT_RE.sub("", text), 4)


def _decoded_views(text: str) -> tuple[str, ...]:
    unesc = _fix(
        lambda t: _ESC_RE.sub(
            lambda m: (
                chr(int(m.group(1)[1:], 16)) if m.group(1)[0] == "u" else _ESC_MAP[m.group(1)]
            ),
            t,
        ),
        text,
    )
    cands = (
        text,
        unesc,
        _pct(text),
        _pct(text, plus=True),
        _unwrap(text),
        _unwrap(_pct(unesc, plus=True)),
    )
    return tuple(dict.fromkeys(cands))


@dataclass(frozen=True, slots=True)
class SecretRedactor:
    """Deterministic, idempotent Phase 1 secret scrubber."""

    rules: tuple[RedactionRule, ...] = DEFAULT_SECRET_RULES

    def _apply_rules(self, text: str) -> tuple[str, int]:
        total = 0
        for pat, repl in self.rules:
            text, n = pat.subn(repl, text)
            total += n
        return text, total

    def redact(self, text: str) -> tuple[str, int]:
        cleaned, total = self._apply_rules(text)

        def _repl(m: re.Match[str]) -> str:
            nonlocal total
            raw = m.group(0)
            for plus in (False, True) if "+" in raw else (False,):
                dec = _pct(raw, plus=plus)
                if dec != raw:
                    scrubbed, n = self._apply_rules(dec)
                    if n > 0:
                        total += n
                        for ch, esc in (('"', "%22"), ("\n", "%0A"), ("\r", "%0D"), ("\\", "%5C")):
                            if ch not in raw:
                                scrubbed = scrubbed.replace(ch, esc)
                        return scrubbed
            return raw

        return _ENC_RE.sub(_repl, cleaned), total


DEFAULT_SECRET_REDACTOR: Redactor = SecretRedactor()


def contains_unredacted_secret(text: str, redactor: Redactor = DEFAULT_SECRET_REDACTOR) -> bool:
    """Return True if text or any structural decoded form still triggers redactor."""
    return any((r := redactor.redact(v))[1] > 0 or r[0] != v for v in _decoded_views(text))


def check_fact_redacted(fact: Fact, redactor: Redactor = DEFAULT_SECRET_REDACTOR) -> None:
    """Fail closed if any string field of a Fact is unredacted or lacks redaction_applied=True."""
    if not isinstance(fact, Fact) or not isinstance(fact.provenance, Provenance):
        raise UnredactedWriteError("FactStore requires a valid Fact instance.")
    if fact.provenance.redaction_applied is not True:
        raise UnredactedWriteError("Refusing to store a Fact without redaction_applied=True.")
    p = fact.provenance
    fields = [
        fact.instance_id,
        fact.summary,
        p.source,
        p.target,
        p.tool_version,
        p.collector,
        *(k for k, _ in fact.metrics),
        *(v for _, v in fact.metrics if isinstance(v, str)),
    ]
    if fact.raw_artifact_ref is not None:
        fields.append(fact.raw_artifact_ref)
    if any(contains_unredacted_secret(s, redactor) for s in fields):
        raise UnredactedWriteError("Refusing to store unredacted secret in Fact.")


def redact_metrics(
    metrics: Mapping[str, MetricValue], redactor: Redactor = DEFAULT_SECRET_REDACTOR
) -> tuple[dict[str, MetricValue], int]:
    """Scrub all string metric values and reject secret-bearing metric keys."""
    cleaned: dict[str, MetricValue] = {}
    total = 0
    for k in sorted(metrics):
        if contains_unredacted_secret(k, redactor):
            raise UnredactedWriteError("Metric key must not contain an unredacted secret.")
        v = metrics[k]
        if isinstance(v, str):
            s, n = redactor.redact(v)
            if n < 0:
                raise ValueError("Redactor returned a negative redaction count.")
            cleaned[k], total = s, total + n
        else:
            cleaned[k] = v
    return cleaned, total
