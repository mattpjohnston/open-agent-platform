"""Declarative per-collector typed field allowlists (free text is dropped at parse time)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Literal

from oap.evidence.backstop import DEFAULT_SECRET_BACKSTOP, UnredactedWriteError
from oap.models import IDENT_RE, MetricValue, SignalLayer

if TYPE_CHECKING:
    from collections.abc import Mapping

    from oap.models import SecretBackstop

CollectorKind = Literal["local-log", "otel-jsonl", "dns-capture", "heaptrack", "sysdiagnose"]
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$")
_INT_RE = re.compile(r"^-?\d{1,20}$")
_FLT_RE = re.compile(r"^-?\d{1,15}(?:\.\d{1,6})?$")
_HASH_RE = re.compile(
    r"^(?:(?:local-log|otel-jsonl|dns-capture|heaptrack|sysdiagnose):)?sha256:"
    r"(?:[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$"
)
_IDENT_RE = IDENT_RE


class FieldKind(StrEnum):
    INT = "int"
    FLOAT = "float"
    ENUM = "enum"
    TIMESTAMP = "timestamp"
    HASH = "hash"
    IDENTIFIER = "identifier"


@dataclass(frozen=True, slots=True)
class FieldSpec:
    """Typed schema for one allowlisted evidence field; invalid values return None."""

    kind: FieldKind
    lo: float | None = None
    hi: float | None = None
    allowed: frozenset[str] = frozenset()

    def _in_range(self, v: float) -> bool:
        return (self.lo is None or v >= self.lo) and (self.hi is None or v <= self.hi)

    def parse(
        self, raw: object, *, backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP
    ) -> MetricValue | None:
        k = self.kind
        if k is FieldKind.INT and not isinstance(raw, bool):
            v = (
                raw
                if isinstance(raw, int)
                else (
                    int(s) if isinstance(raw, str) and _INT_RE.fullmatch(s := raw.strip()) else None
                )
            )
            return v if v is not None and self._in_range(v) else None
        if k is FieldKind.FLOAT and not isinstance(raw, bool):
            f: float | None = None
            if isinstance(raw, (int, float)):
                try:
                    f = float(raw)
                except OverflowError:
                    return None
            elif isinstance(raw, str) and _FLT_RE.fullmatch(s := raw.strip()):
                f = float(s)
            return round(f, 3) if f is not None and math.isfinite(f) and self._in_range(f) else None
        if not isinstance(raw, str):
            return None
        if k is FieldKind.ENUM:
            return s if (s := raw.strip()) in self.allowed else None
        if k is FieldKind.TIMESTAMP:
            if not _ISO_RE.fullmatch(raw):
                return None
            try:
                return raw if datetime.fromisoformat(raw).tzinfo is not None else None
            except ValueError:
                return None
        if k is FieldKind.HASH:
            return raw if _HASH_RE.fullmatch(raw) else None
        return raw if _IDENT_RE.fullmatch(raw) and not backstop.contains_secret(raw) else None


@dataclass(frozen=True, slots=True)
class CollectorAllowlist:
    layer: SignalLayer
    output_fields: Mapping[str, FieldSpec]


def _enum(words: str) -> FieldSpec:
    return FieldSpec(FieldKind.ENUM, allowed=frozenset(words.split()))


def _map(spec: FieldSpec, names: str) -> dict[str, FieldSpec]:
    return dict.fromkeys(names.split(), spec)


CNT_SPEC, HTTP_CODE_SPEC = FieldSpec(FieldKind.INT, 0, 10**15), FieldSpec(FieldKind.INT, 100, 599)
MS_SPEC = FieldSpec(FieldKind.FLOAT, 0.0, 86_400_000.0)
SEC_SPEC = FieldSpec(FieldKind.FLOAT, 0.0, 31_536_000.0)
NANO_SPEC = FieldSpec(FieldKind.INT, 1, 4_102_444_800_000_000_000)
TS_SPEC, IDENT_SPEC = FieldSpec(FieldKind.TIMESTAMP), FieldSpec(FieldKind.IDENTIFIER)
SOURCE_HASH_SPEC = FieldSpec(FieldKind.HASH)
LOG_LEVEL_SPEC = _enum("DEBUG INFO WARN WARNING ERROR CRITICAL FATAL")
OTEL_STATUS_SPEC = _enum("0 1 2 UNSET OK ERROR STATUS_CODE_UNSET STATUS_CODE_OK STATUS_CODE_ERROR")
DNS_STATUS_SPEC = _enum(
    "NOERROR FORMERR SERVFAIL NXDOMAIN NOTIMP REFUSED YXDOMAIN YXRRSET NXRRSET NOTAUTH NOTZONE"
)

_LOG_F = _map(CNT_SPEC, "line_count error_count warn_count info_count debug_count http_5xx_count")
_OTEL_F = _map(CNT_SPEC, "span_count error_span_count unique_operations")
_DNS_F = _map(
    CNT_SPEC, "dns_query_count dns_addresses_returned dns_max_addresses_per_query dns_error_count"
)
_HEAP_F = _map(
    CNT_SPEC, "allocation_calls temporary_allocations peak_heap_bytes peak_rss_bytes leaked_bytes"
)
_SYS_F = _map(
    CNT_SPEC,
    "bundle_file_count total_mach_ports unanswered_mach_reply_tickets "
    "vfs_timeout_events socket_error_events",
)

COLLECTOR_ALLOWLISTS: Mapping[CollectorKind, CollectorAllowlist] = {
    "local-log": CollectorAllowlist(SignalLayer.L1_DEFAULT, _LOG_F | {"max_latency_ms": MS_SPEC}),
    "otel-jsonl": CollectorAllowlist(
        SignalLayer.L1_DEFAULT, _OTEL_F | _map(MS_SPEC, "max_duration_ms mean_duration_ms")
    ),
    "dns-capture": CollectorAllowlist(
        SignalLayer.L2_BOUNDARY, _DNS_F | {"dns_max_query_ms": MS_SPEC}
    ),
    "heaptrack": CollectorAllowlist(
        SignalLayer.L3_PROCESS, _HEAP_F | {"total_runtime_seconds": SEC_SPEC}
    ),
    "sysdiagnose": CollectorAllowlist(SignalLayer.L4_KERNEL, _SYS_F),
}


def validate_output_metrics(
    kind: CollectorKind,
    metrics: Mapping[str, object],
    *,
    backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP,
) -> tuple[dict[str, MetricValue], int]:
    """Keep only allowlisted, type-valid output metrics; count and drop all others."""
    allowlist = COLLECTOR_ALLOWLISTS.get(kind)
    if allowlist is None:
        raise ValueError("Unsupported collector kind.")
    schema, cleaned, dropped = allowlist.output_fields, dict[str, MetricValue](), 0
    for key, raw in metrics.items():
        spec = schema.get(key)
        if (parsed := spec.parse(raw, backstop=backstop) if spec is not None else None) is None:
            dropped += 1
        else:
            cleaned[key] = parsed
    return cleaned, dropped


def validate_identifier(
    value: str, name: str, *, backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP
) -> str:
    """Reject caller metadata that contains secrets or violates bounded identifier rules."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a bounded identifier (1-64 safe chars).")
    if backstop.contains_secret(value):
        raise UnredactedWriteError(f"{name} must not contain detected secrets.")
    if not _IDENT_RE.fullmatch(value):
        raise ValueError(f"{name} must be a bounded identifier (1-64 safe chars).")
    return value
