"""Structure-aware, fail-closed Phase 1 secret-only boundary redaction."""

from __future__ import annotations

import json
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
_CRED_KEY_RE = re.compile(rf"^{_CRED_KEY}$", re.I)
_AUTH_VAL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]{1,24}[ \t]+)(.+)$", re.S)
_AUTH_DONE_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_-]{1,24}[ \t]+)?\[REDACTED\]$")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_PCT_SAFE_RE = re.compile(r"%(?!09|0[AaDd]|20|22|26|27|2[Cc]|3[Bb])[0-9A-Fa-f]{2}")
_ENC_RE = re.compile(
    r"""(?:[^\s"'\\]*%[0-9A-Fa-f]{2}[^\s"'\\]*|(?i:authorization):?\+[^\s"'\\]+)"""
)
_ESC_MAP = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "'": "'", "\\": "\\", "/": "/"}
_ESC_RE = re.compile(r'\\([nrt"\'\\/]|u[0-9A-Fa-f]{4})')
_WRAP_JOIN_RE = re.compile(
    r"([A-Za-z0-9._~+/-])\r?\n[ \t]*"
    r"""([A-Za-z0-9._~+/-][A-Za-z0-9._~+/=-]*)(?=$|[\r\n\s,;"'&}\])])"""
)
_BS_CONT_RE = re.compile(r"\\\r?\n[ \t]*")
_JSON_DEC = json.JSONDecoder()
_END = r"""(?=$|[\s,;'"&}\])])"""
_ATOM = r"""(?:\[REDACTED\][^\s,;'"&}\])]+|[^\s,;'"&}\])]+)"""
_DONE = r"(?:[A-Za-z][A-Za-z0-9_-]{1,24}[ \t]+)?\[REDACTED\]"
_COLON_BENIGN = (
    r"null|none|true|false|str|int|bool|float|bytes|object|any|missing|required|expired|"
    r"invalid|disabled|enabled|empty|unset|unknown|failed|ok|valid|present|absent|"
    r"configured|unconfigured|revoked|rotated|refreshed|found|not_found|pending|denied|"
    r"rejected|accepted|verified|unchecked|redacted|omitted|skipped"
)
_B64 = r"(?:[A-Za-z0-9+/]{4,}={0,2}|=[A-Za-z0-9+/]{4})"
_NL = r"(?:\r?\n|(?:\\+r)?\\+n)"
_PEM_HDR = r"(?i:-----BEGIN [A-Z0-9 -]*PRIVATE KEY[A-Z0-9 -]*-----)"


def _wrap(chars: str, n: int) -> str:
    return rf"""(?:[{chars}](?:\\?\r?\n[ \t]*(?=[{chars}]+(?:$|[\r\n\s,;"'&}}\])])))?){{{n},}}"""


def _r(pattern: str, repl: str = REDACTED) -> RedactionRule:
    return (re.compile(pattern), repl)


DEFAULT_SECRET_RULES: tuple[RedactionRule, ...] = (
    _r(
        r"(?i:-----BEGIN ([A-Z0-9 -]*PRIVATE KEY[A-Z0-9 -]*)-----)"
        r"(?:(?!(?i:-----BEGIN ))[\s\S])*?(?i:-----END \1-----)"
    ),
    _r(
        rf"""{_PEM_HDR}(?:(?:%0[Dd])?%0[Aa][^\s"'<>]*|"""
        r"""(?:[ \t]+(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]{4,}[+/=][A-Za-z0-9+/=]*))+|"""
        rf"""(?:[ \t]*{_NL}(?:[ \t]*(?:[A-Za-z][A-Za-z0-9-]*:[ \t]*[^\r\n"'\\]*|"""
        rf"""{_B64}[ \t]*(?=$|[\r\n\\"',;}}\])]))|"""
        rf"""[ \t]*(?=(?:{_NL}[ \t]*)+(?:[A-Za-z][A-Za-z0-9-]*:|{_B64}))))*)"""
    ),
    _r(
        rf"""((?<![A-Za-z0-9_-])(?i:authorization)["']?[ \t]*[:=][ \t]*["']?"""
        r"""(?:(?i:Bearer|Basic|Token)[ \t]*(?:\r?\n[ \t]+)?|[A-Za-z][A-Za-z0-9_-]{1,24}[ \t]+))"""
        rf"""(?!\[REDACTED\]{_END})({_ATOM})""",
        rf"\1{REDACTED}",
    ),
    _r(
        rf"""(\b(?i:Bearer|Basic)[ \t]+)(?!\[REDACTED\]{_END})(?:\[REDACTED\][^\s,;'"&}}\])]+|"""
        r"""(?=[A-Za-z0-9._~+/=!-]*(?:[0-9._~+/=!-]|[a-z][A-Z]|[A-Z]{2}))[^\s,;'"&}\])]{8,})""",
        rf"\1{REDACTED}",
    ),
    _r(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)(?!\[REDACTED\]@)([^/\s@]+)(@)", rf"\1{REDACTED}\3"),
    _r(rf"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_){_wrap('A-Za-z0-9_', 16)}"),
    _r(rf"(?<![A-Za-z0-9])(?:sk-|sk_(?:live|test)_){_wrap('A-Za-z0-9_-', 16)}"),
    _r(rf"(?<![A-Za-z0-9.])ya29\.{_wrap('0-9A-Za-z_.+/-', 20)}"),
    _r(rf"(?<![A-Za-z0-9])AIza{_wrap('0-9A-Za-z_-', 30)}"),
    _r(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    _r(rf"(?<![A-Za-z0-9])xox[baprs]-{_wrap('0-9A-Za-z-', 16)}"),
    _r(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])["']?{_CRED_KEY}["']?[ \t]*[=:][ \t]*")"""
        rf"""(?!{_DONE}")((?:\\.|[^"\\])+)" """.rstrip(),
        rf'\1{REDACTED}"',
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-])["']?{_CRED_KEY}["']?[ \t]*[=:][ \t]*')"""
        rf"""(?!{_DONE}')((?:\\.|[^'\\])+)'""",
        rf"\1{REDACTED}'",
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-]){_CRED_KEY}[ \t]*=[ \t]*(?:\r?\n[ \t]*)?)"""
        rf"""(?!(?:{_DONE}|null|none|true|false){_END})(?![A-Za-z_][A-Za-z0-9_.]*\()({_ATOM})""",
        rf"\1{REDACTED}",
    ),
    _r(
        rf"""(?i)((?<![A-Za-z0-9_-]){_CRED_KEY}[ \t]*:[ \t]*)"""
        rf"""(?!(?:{_DONE}|{_COLON_BENIGN}|[A-Za-z_][A-Za-z0-9_.]*\[[^\]]*\]){_END})"""
        rf"""(?![A-Za-z_][A-Za-z0-9_.]*\()({_ATOM})""",
        rf"\1{REDACTED}",
    ),
)


def _fix(fn: Callable[[str], str], text: str, n: int = 4) -> str:
    for _ in range(n):
        if (nxt := fn(text)) == text:
            break
        text = nxt
    return text


def _hex(pat: re.Pattern[str], text: str) -> str:
    def dec(m: re.Match[str]) -> str:
        return bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "replace")

    return _fix(lambda t: pat.sub(dec, t), text)


def _pct(text: str, *, plus: bool = False) -> str:
    return _hex(_PCT_RE, text.replace("+", " ") if plus else text)


def _unwrap(text: str) -> str:
    return _fix(lambda t: _WRAP_JOIN_RE.sub(r"\1\2", t), _BS_CONT_RE.sub("", text))


def _decoded_views(text: str) -> tuple[str, ...]:
    def unesc(m: re.Match[str]) -> str:
        g = m.group(1)
        return chr(int(g[1:], 16)) if g[0] == "u" else _ESC_MAP[g]

    u = _fix(lambda t: _ESC_RE.sub(unesc, t), text, 10)
    return tuple(
        dict.fromkeys(
            (text, u, _pct(text), _pct(text, plus=True), _unwrap(text), _unwrap(_pct(u, plus=True)))
        )
    )


@dataclass(frozen=True, slots=True)
class SecretRedactor:
    """Deterministic, idempotent, structure-aware Phase 1 secret scrubber."""

    rules: tuple[RedactionRule, ...] = DEFAULT_SECRET_RULES

    def _apply(self, text: str) -> tuple[str, int]:
        total = 0
        for pat, repl in self.rules:
            text, n = pat.subn(repl, text)
            total += n
        return text, total

    def _scrub_text(self, text: str) -> tuple[str, int]:
        total = 0

        def enc(m: re.Match[str]) -> str:
            nonlocal total
            raw = m.group(0)
            cands = [_hex(_PCT_SAFE_RE, raw), _pct(raw)]
            if "+" in raw:
                cands.append(_pct(raw, plus=True))
            for cand in dict.fromkeys(cands):
                scrubbed, n = self._apply(cand)
                if n > 0:
                    total += n
                    for ch, esc in (('"', "%22"), ("\n", "%0A"), ("\r", "%0D"), ("\\", "%5C")):
                        if ch not in raw:
                            scrubbed = scrubbed.replace(ch, esc)
                    return scrubbed
            return raw

        cleaned, n = self._apply(_ENC_RE.sub(enc, text))
        return cleaned, total + n

    def _scrub_json(self, val: object, depth: int) -> tuple[object, int]:
        if isinstance(val, dict):
            out: dict[object, object] = {}
            total = 0
            for k, v in val.items():
                nk: object = k
                if isinstance(k, str):
                    nk, kn = self._scrub_text(k)
                    total += kn
                is_cred = (
                    self.rules is DEFAULT_SECRET_RULES
                    and isinstance(k, str)
                    and _CRED_KEY_RE.fullmatch(k)
                )
                if is_cred and isinstance(v, str) and v and not _AUTH_DONE_RE.fullmatch(v):
                    m = _AUTH_VAL_RE.match(v) if k.lower().endswith("authorization") else None
                    out[nk], total = (f"{m.group(1)}{REDACTED}" if m else REDACTED), total + 1
                else:
                    out[nk], vn = self._scrub_json(v, depth)
                    total += vn
            return out, total
        if isinstance(val, list):
            pairs = [self._scrub_json(x, depth) for x in val]
            return [p[0] for p in pairs], sum(p[1] for p in pairs)
        if isinstance(val, str):
            if depth < 8 and val.lstrip().startswith(("{", "[")):
                try:
                    parsed = json.loads(val)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    nv, n = self._scrub_json(parsed, depth + 1)
                    return (json.dumps(nv), n) if n > 0 else (val, 0)
            return self._scrub_text(val)
        return val, 0

    def redact(self, text: str) -> tuple[str, int]:
        total = 0
        if text.lstrip().startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                nv, n = self._scrub_json(parsed, 0)
                if n > 0:
                    return json.dumps(nv), n
        if "{" in text:
            parts: list[str] = []
            idx = 0
            while (pos := text.find("{", idx)) != -1:
                try:
                    obj, end = _JSON_DEC.raw_decode(text, pos)
                except json.JSONDecodeError:
                    parts.append(text[idx : pos + 1])
                    idx = pos + 1
                    continue
                parts.append(text[idx:pos])
                if isinstance(obj, dict) and (res := self._scrub_json(obj, 0))[1] > 0:
                    parts.append(json.dumps(res[0]))
                    total += res[1]
                else:
                    parts.append(text[pos:end])
                idx = end
            if total > 0:
                parts.append(text[idx:])
                text = "".join(parts)
        cleaned, n = self._scrub_text(text)
        return cleaned, total + n


DEFAULT_SECRET_REDACTOR: Redactor = SecretRedactor()


def contains_unredacted_secret(text: str, redactor: Redactor = DEFAULT_SECRET_REDACTOR) -> bool:
    """Return True if text or any decoded view still triggers redactor."""
    return any((r := redactor.redact(v))[1] > 0 or r[0] != v for v in _decoded_views(text))


def check_fact_redacted(fact: Fact, redactor: Redactor = DEFAULT_SECRET_REDACTOR) -> None:
    """Fail closed if any string field of a Fact is unredacted or lacks redaction_applied=True."""
    if (
        not isinstance(fact, Fact)
        or not isinstance(fact.provenance, Provenance)
        or fact.provenance.redaction_applied is not True
    ):
        raise UnredactedWriteError("FactStore requires a valid redacted Fact.")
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
        *([fact.raw_artifact_ref] if fact.raw_artifact_ref is not None else []),
    ]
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
