"""Core frozen domain models and boundary protocols for Slice S1."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, Literal, NewType, Protocol, cast

if TYPE_CHECKING:
    from collections.abc import Mapping

FactId = NewType("FactId", str)
LeaseId = NewType("LeaseId", str)
FactRole = Literal["control", "variable", "repro"]
MetricValue = float | int | str | bool
_ROLES = frozenset({"control", "variable", "repro"})


class SignalLayer(IntEnum):
    L1_DEFAULT = 1
    L2_BOUNDARY = 2
    L3_PROCESS = 3
    L4_KERNEL = 4


class AuditReason(StrEnum):
    OK = "ok"
    LEASE_EXPIRED = "lease_expired"
    TARGET_OUT_OF_SCOPE = "target_out_of_scope"
    LAYER_EXCEEDS_LEASE = "layer_exceeds_lease"
    LOAD_CAP_EXCEEDED = "load_cap_exceeded"
    BYTE_CAP_EXCEEDED = "byte_cap_exceeded"


class Redactor(Protocol):
    def redact(self, text: str) -> tuple[str, int]: ...


def _str(v: object, name: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return v


def _int(v: object, name: str, lo: int = 0) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < lo:
        raise ValueError(f"{name} must be an integer >= {lo}.")
    return v


def _ts(v: str, name: str) -> datetime:
    dt = datetime.fromisoformat(_str(v, name))
    if dt.tzinfo is None:
        raise ValueError(f"{name} must include a timezone offset: {v!r}")
    return dt


def _metric(k: str, v: object) -> MetricValue:
    if isinstance(v, (bool, int, str)) or (isinstance(v, float) and math.isfinite(v)):
        return v
    raise ValueError(f"Invalid metric value for {k!r}: {v!r}")


def _strs(obj: object, prefix: str, *fields: str) -> None:
    for f in fields:
        _str(getattr(obj, f), f"{prefix}.{f}")


@dataclass(frozen=True, slots=True)
class Provenance:
    source: str
    layer: SignalLayer
    target: str
    window_start: str
    window_end: str
    tool_version: str
    collector: str
    redaction_applied: Literal[True]

    def __post_init__(self) -> None:
        if self.redaction_applied is not True:
            raise ValueError("Facts cannot enter the factual tier without boundary redaction.")
        if not isinstance(self.layer, SignalLayer):
            raise ValueError("Provenance.layer must be a SignalLayer.")
        _strs(self, "Provenance", "source", "target", "tool_version", "collector")
        if _ts(self.window_end, "window_end") < _ts(self.window_start, "window_start"):
            raise ValueError("Provenance.window_end must not precede Provenance.window_start.")

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "layer": int(self.layer)}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Provenance:
        if d.get("redaction_applied") is not True:
            raise ValueError("Provenance requires redaction_applied=True.")
        ks = ("source", "target", "window_start", "window_end", "tool_version", "collector")
        return cls(
            layer=SignalLayer(_int(d.get("layer"), "layer", 1)),
            redaction_applied=True,
            **{k: _str(d.get(k), k) for k in ks},
        )


@dataclass(frozen=True, slots=True)
class AccessLease:
    lease_id: LeaseId
    actor: str
    target: str
    max_layer: SignalLayer
    read_only: Literal[True]
    max_bytes: int
    max_qps: float
    expires_at_epoch: int

    def __post_init__(self) -> None:
        if self.read_only is not True:
            raise ValueError("Evidence collection leases must have read_only=True.")
        _strs(self, "AccessLease", "lease_id", "actor", "target")
        if not isinstance(self.max_layer, SignalLayer):
            raise ValueError("AccessLease.max_layer must be a SignalLayer.")
        _int(self.max_bytes, "AccessLease.max_bytes", 1)
        _int(self.expires_at_epoch, "AccessLease.expires_at_epoch", 1)
        q = self.max_qps
        if isinstance(q, bool) or not isinstance(q, (int, float)) or not math.isfinite(q) or q <= 0:
            raise ValueError("AccessLease.max_qps must be a positive finite number.")


@dataclass(frozen=True, slots=True)
class AuditEntry:
    timestamp_epoch: int
    actor: str
    lease_id: LeaseId
    target: str
    layer: SignalLayer
    fact_id: FactId | None
    bytes_returned: int
    allowed: bool
    reason: AuditReason

    def __post_init__(self) -> None:
        _int(self.timestamp_epoch, "AuditEntry.timestamp_epoch")
        _int(self.bytes_returned, "AuditEntry.bytes_returned")
        _strs(self, "AuditEntry", "actor", "lease_id", "target")
        if not isinstance(self.layer, SignalLayer) or not isinstance(self.reason, AuditReason):
            raise ValueError("AuditEntry.layer or reason is invalid.")
        if self.allowed and (self.fact_id is None or self.reason is not AuditReason.OK):
            raise ValueError("Allowed AuditEntry requires fact_id and reason=OK.")
        if not self.allowed and (
            self.fact_id is not None or self.bytes_returned != 0 or self.reason is AuditReason.OK
        ):
            raise ValueError("Denied AuditEntry requires fact_id=None, bytes=0, reason!=OK.")

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "layer": int(self.layer), "reason": str(self.reason)}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> AuditEntry:
        allowed, fid = d.get("allowed"), d.get("fact_id")
        if not isinstance(allowed, bool) or (fid is not None and not isinstance(fid, str)):
            raise ValueError("AuditEntry allowed or fact_id is invalid.")
        return cls(
            _int(d.get("timestamp_epoch"), "timestamp_epoch"),
            _str(d.get("actor"), "actor"),
            LeaseId(_str(d.get("lease_id"), "lease_id")),
            _str(d.get("target"), "target"),
            SignalLayer(_int(d.get("layer"), "layer", 1)),
            FactId(fid) if fid is not None else None,
            _int(d.get("bytes_returned"), "bytes_returned"),
            allowed,
            AuditReason(_str(d.get("reason"), "reason")),
        )


@dataclass(frozen=True, slots=True)
class Fact:
    fact_id: FactId
    role: FactRole
    instance_id: str
    provenance: Provenance
    metrics: tuple[tuple[str, MetricValue], ...]
    summary: str
    redactions_count: int
    raw_artifact_ref: str | None = None

    def __post_init__(self) -> None:
        if self.provenance.redaction_applied is not True or self.role not in _ROLES:
            raise ValueError("Fact requires redaction_applied=True and valid role.")
        _str(self.instance_id, "Fact.instance_id")
        _int(self.redactions_count, "Fact.redactions_count")
        if self.raw_artifact_ref is not None:
            _str(self.raw_artifact_ref, "Fact.raw_artifact_ref")
        prev: str | None = None
        for k, v in self.metrics:
            _str(k, "Fact.metrics key")
            if prev is not None and k <= prev:
                raise ValueError("Fact.metrics keys must be unique and sorted.")
            prev = k
            _metric(k, v)
        exp = Fact.compute_id(
            self.role,
            self.instance_id,
            self.provenance,
            dict(self.metrics),
            self.summary,
            self.raw_artifact_ref,
        )
        if self.fact_id != exp:
            raise ValueError(f"Fact.fact_id mismatch: expected {exp}, got {self.fact_id}.")

    def metrics_dict(self) -> dict[str, MetricValue]:
        return dict(self.metrics)

    @staticmethod
    def compute_id(
        role: FactRole,
        instance_id: str,
        provenance: Provenance,
        metrics: Mapping[str, MetricValue],
        summary: str,
        raw_artifact_ref: str | None = None,
    ) -> FactId:
        prov = {k: v for k, v in provenance.to_dict().items() if k != "redaction_applied"}
        body = json.dumps(
            {
                "role": role,
                "instance_id": instance_id,
                "provenance": prov,
                "metrics": dict(sorted(metrics.items())),
                "summary": summary,
                "raw_artifact_ref": raw_artifact_ref,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        return FactId(f"fact_{hashlib.sha256(body.encode()).hexdigest()[:16]}")

    @classmethod
    def create(
        cls,
        *,
        role: FactRole,
        instance_id: str,
        provenance: Provenance,
        metrics: Mapping[str, MetricValue],
        summary: str,
        redactions_count: int,
        raw_artifact_ref: str | None = None,
    ) -> Fact:
        ordered = tuple(sorted((k, _metric(k, v)) for k, v in metrics.items()))
        fid = cls.compute_id(
            role, instance_id, provenance, dict(ordered), summary, raw_artifact_ref
        )
        return cls(
            fid, role, instance_id, provenance, ordered, summary, redactions_count, raw_artifact_ref
        )

    def to_dict(self) -> dict[str, object]:
        return {
            **asdict(self),
            "provenance": self.provenance.to_dict(),
            "metrics": dict(self.metrics),
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Fact:
        prov, raw_m, role = d.get("provenance"), d.get("metrics"), d.get("role")
        summary, ref = d.get("summary"), d.get("raw_artifact_ref")
        if not isinstance(prov, dict) or not isinstance(raw_m, dict):
            raise ValueError("Fact provenance and metrics must be mappings.")
        if not isinstance(role, str) or role not in _ROLES or not isinstance(summary, str):
            raise ValueError("Fact role or summary is invalid.")
        if ref is not None and not isinstance(ref, str):
            raise ValueError("Fact.raw_artifact_ref must be a string or None.")
        ms = tuple(sorted((_str(k, "metric"), _metric(str(k), v)) for k, v in raw_m.items()))
        return cls(
            FactId(_str(d.get("fact_id"), "fact_id")),
            cast("FactRole", role),
            _str(d.get("instance_id"), "instance_id"),
            Provenance.from_dict(prov),
            ms,
            summary,
            _int(d.get("redactions_count"), "redactions_count"),
            ref,
        )


@dataclass(frozen=True, slots=True)
class CollectionResult:
    fact: Fact | None
    audit: AuditEntry

    def __post_init__(self) -> None:
        if (self.fact is not None) != self.audit.allowed:
            raise ValueError("CollectionResult.fact presence must match audit.allowed.")
