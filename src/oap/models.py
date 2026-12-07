"""Core frozen domain models and boundary protocols for Slice S1."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, Literal, NewType, Protocol, TypeGuard, cast

if TYPE_CHECKING:
    from collections.abc import Mapping

FactId = NewType("FactId", str)
LeaseId = NewType("LeaseId", str)
FactRole = Literal["control", "variable", "repro"]
MetricValue = float | int | str | bool

_VALID_ROLES: frozenset[str] = frozenset({"control", "variable", "repro"})


class SignalLayer(IntEnum):
    """Progressive Signal Discovery layers ordered shallowest to deepest."""

    L1_DEFAULT = 1
    L2_BOUNDARY = 2
    L3_PROCESS = 3
    L4_KERNEL = 4


class AuditReason(StrEnum):
    """Outcome reason codes for lease-governed evidence collection."""

    OK = "ok"
    LEASE_EXPIRED = "lease_expired"
    TARGET_OUT_OF_SCOPE = "target_out_of_scope"
    LAYER_EXCEEDS_LEASE = "layer_exceeds_lease"
    LOAD_CAP_EXCEEDED = "load_cap_exceeded"
    BYTE_CAP_EXCEEDED = "byte_cap_exceeded"


class Redactor(Protocol):
    """Boundary redaction protocol (Phase 1 secrets; Phase 2 plugs Presidio)."""

    def redact(self, text: str) -> tuple[str, int]: ...


def _is_int(v: object) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _req_str(v: object, name: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return v


def _req_int(v: object, name: str, *, minimum: int = 0) -> int:
    if not _is_int(v) or v < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return v


def _parse_ts(v: str, name: str) -> datetime:
    _req_str(v, name)
    try:
        dt = datetime.fromisoformat(v)
    except ValueError as err:
        raise ValueError(f"{name} must be an ISO-8601 timestamp: {v!r}") from err
    if dt.tzinfo is None:
        raise ValueError(f"{name} must include a timezone offset: {v!r}")
    return dt


def _check_metric(k: str, v: object) -> MetricValue:
    if isinstance(v, (bool, int, str)) or (isinstance(v, float) and math.isfinite(v)):
        return v
    raise ValueError(f"Invalid metric value for {k!r}: {v!r}")


@dataclass(frozen=True, slots=True)
class Provenance:
    """Collector metadata required on every factual-tier observation."""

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
        for f in ("source", "target", "tool_version", "collector"):
            _req_str(getattr(self, f), f"Provenance.{f}")
        if _parse_ts(self.window_end, "window_end") < _parse_ts(self.window_start, "window_start"):
            raise ValueError("Provenance.window_end must not precede Provenance.window_start.")

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "layer": int(self.layer),
            "target": self.target,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "tool_version": self.tool_version,
            "collector": self.collector,
            "redaction_applied": True,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Provenance:
        if data.get("redaction_applied") is not True:
            raise ValueError("Provenance requires redaction_applied=True.")
        return cls(
            source=_req_str(data.get("source"), "source"),
            layer=SignalLayer(_req_int(data.get("layer"), "layer", minimum=1)),
            target=_req_str(data.get("target"), "target"),
            window_start=_req_str(data.get("window_start"), "window_start"),
            window_end=_req_str(data.get("window_end"), "window_end"),
            tool_version=_req_str(data.get("tool_version"), "tool_version"),
            collector=_req_str(data.get("collector"), "collector"),
            redaction_applied=True,
        )


@dataclass(frozen=True, slots=True)
class AccessLease:
    """Graduated, strictly read-only lease scoping evidence collection."""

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
        for f in ("lease_id", "actor", "target"):
            _req_str(getattr(self, f), f"AccessLease.{f}")
        if not isinstance(self.max_layer, SignalLayer):
            raise ValueError("AccessLease.max_layer must be a SignalLayer.")
        _req_int(self.max_bytes, "AccessLease.max_bytes", minimum=1)
        _req_int(self.expires_at_epoch, "AccessLease.expires_at_epoch", minimum=1)
        if (
            isinstance(self.max_qps, bool)
            or not isinstance(self.max_qps, (int, float))
            or not math.isfinite(self.max_qps)
            or self.max_qps <= 0
        ):
            raise ValueError("AccessLease.max_qps must be a positive finite number.")


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Immutable append-only audit record emitted for every collection attempt."""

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
        _req_int(self.timestamp_epoch, "AuditEntry.timestamp_epoch")
        _req_int(self.bytes_returned, "AuditEntry.bytes_returned")
        for f in ("actor", "lease_id", "target"):
            _req_str(getattr(self, f), f"AuditEntry.{f}")
        if not isinstance(self.layer, SignalLayer) or not isinstance(self.reason, AuditReason):
            raise ValueError("AuditEntry.layer or reason is invalid.")
        if self.allowed and (self.fact_id is None or self.reason is not AuditReason.OK):
            raise ValueError("Allowed AuditEntry requires fact_id and reason=OK.")
        if not self.allowed and (
            self.fact_id is not None or self.bytes_returned != 0 or self.reason is AuditReason.OK
        ):
            raise ValueError("Denied AuditEntry requires fact_id=None, bytes=0, reason!=OK.")

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp_epoch": self.timestamp_epoch,
            "actor": self.actor,
            "lease_id": str(self.lease_id),
            "target": self.target,
            "layer": int(self.layer),
            "fact_id": str(self.fact_id) if self.fact_id is not None else None,
            "bytes_returned": self.bytes_returned,
            "allowed": self.allowed,
            "reason": str(self.reason),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> AuditEntry:
        allowed, fact_id = data.get("allowed"), data.get("fact_id")
        if not isinstance(allowed, bool) or (fact_id is not None and not isinstance(fact_id, str)):
            raise ValueError("AuditEntry allowed or fact_id is invalid.")
        return cls(
            timestamp_epoch=_req_int(data.get("timestamp_epoch"), "timestamp_epoch"),
            actor=_req_str(data.get("actor"), "actor"),
            lease_id=LeaseId(_req_str(data.get("lease_id"), "lease_id")),
            target=_req_str(data.get("target"), "target"),
            layer=SignalLayer(_req_int(data.get("layer"), "layer", minimum=1)),
            fact_id=FactId(fact_id) if fact_id is not None else None,
            bytes_returned=_req_int(data.get("bytes_returned"), "bytes_returned"),
            allowed=allowed,
            reason=AuditReason(_req_str(data.get("reason"), "reason")),
        )


@dataclass(frozen=True, slots=True)
class Fact:
    """Immutable, content-addressed factual-tier observation."""

    fact_id: FactId
    role: FactRole
    instance_id: str
    provenance: Provenance
    metrics: tuple[tuple[str, MetricValue], ...]
    summary: str
    redactions_count: int
    raw_artifact_ref: str | None = None

    def __post_init__(self) -> None:
        if self.provenance.redaction_applied is not True or self.role not in _VALID_ROLES:
            raise ValueError("Fact requires redaction_applied=True and valid role.")
        _req_str(self.instance_id, "Fact.instance_id")
        _req_int(self.redactions_count, "Fact.redactions_count")
        if self.raw_artifact_ref is not None:
            _req_str(self.raw_artifact_ref, "Fact.raw_artifact_ref")
        prev: str | None = None
        for k, v in self.metrics:
            _req_str(k, "Fact.metrics key")
            if prev is not None and k <= prev:
                raise ValueError("Fact.metrics keys must be unique and sorted.")
            prev = k
            _check_metric(k, v)
        expected = Fact.compute_id(
            self.role,
            self.instance_id,
            self.provenance,
            dict(self.metrics),
            self.summary,
            self.raw_artifact_ref,
        )
        if self.fact_id != expected:
            raise ValueError(f"Fact.fact_id mismatch: expected {expected}, got {self.fact_id}.")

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
        prov = provenance.to_dict()
        prov.pop("redaction_applied", None)
        canonical = json.dumps(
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
        return FactId(f"fact_{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]}")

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
        ordered = tuple(sorted((k, _check_metric(k, v)) for k, v in metrics.items()))
        fid = cls.compute_id(
            role, instance_id, provenance, dict(ordered), summary, raw_artifact_ref
        )
        return cls(
            fact_id=fid,
            role=role,
            instance_id=instance_id,
            provenance=provenance,
            metrics=ordered,
            summary=summary,
            redactions_count=redactions_count,
            raw_artifact_ref=raw_artifact_ref,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "fact_id": str(self.fact_id),
            "role": self.role,
            "instance_id": self.instance_id,
            "provenance": self.provenance.to_dict(),
            "metrics": dict(self.metrics),
            "summary": self.summary,
            "redactions_count": self.redactions_count,
            "raw_artifact_ref": self.raw_artifact_ref,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Fact:
        prov, raw_metrics = data.get("provenance"), data.get("metrics")
        role, summary, ref = data.get("role"), data.get("summary"), data.get("raw_artifact_ref")
        if not isinstance(prov, dict) or not isinstance(raw_metrics, dict):
            raise ValueError("Fact provenance and metrics must be mappings.")
        if not isinstance(role, str) or role not in _VALID_ROLES or not isinstance(summary, str):
            raise ValueError("Fact role or summary is invalid.")
        if ref is not None and not isinstance(ref, str):
            raise ValueError("Fact.raw_artifact_ref must be a string or None.")
        metrics = tuple(
            sorted(
                (_req_str(k, "metric"), _check_metric(str(k), v)) for k, v in raw_metrics.items()
            )
        )
        return cls(
            fact_id=FactId(_req_str(data.get("fact_id"), "fact_id")),
            role=cast("FactRole", role),
            instance_id=_req_str(data.get("instance_id"), "instance_id"),
            provenance=Provenance.from_dict(prov),
            metrics=metrics,
            summary=summary,
            redactions_count=_req_int(data.get("redactions_count"), "redactions_count"),
            raw_artifact_ref=ref,
        )


@dataclass(frozen=True, slots=True)
class CollectionResult:
    """Result returned by every lease-governed evidence collection attempt."""

    fact: Fact | None
    audit: AuditEntry

    def __post_init__(self) -> None:
        if (self.fact is not None) != self.audit.allowed:
            raise ValueError("CollectionResult.fact presence must match audit.allowed.")
