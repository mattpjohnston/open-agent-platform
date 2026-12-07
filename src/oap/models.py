"""Core frozen domain models and boundary protocols for Slice S1."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal, NewType, Protocol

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
        if self.redaction_applied is not True or not isinstance(self.layer, SignalLayer):
            raise ValueError("Provenance requires redaction_applied=True and SignalLayer.")
        for f in ("source", "target", "tool_version", "collector"):
            _str(getattr(self, f), f)
        if _ts(self.window_end, "window_end") < _ts(self.window_start, "window_start"):
            raise ValueError("Provenance.window_end must not precede window_start.")

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "layer": int(self.layer)}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Provenance:
        data: dict[str, Any] = {f.name: d.get(f.name) for f in fields(cls)}
        data["layer"] = SignalLayer(_int(data["layer"], "layer", 1))
        return cls(**data)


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
        if self.read_only is not True or not isinstance(self.max_layer, SignalLayer):
            raise ValueError("AccessLease requires read_only=True and SignalLayer.")
        for f in ("lease_id", "actor", "target"):
            _str(getattr(self, f), f)
        _int(self.max_bytes, "max_bytes", 1)
        _int(self.expires_at_epoch, "expires_at_epoch", 1)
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
        _int(self.timestamp_epoch, "timestamp_epoch")
        _int(self.bytes_returned, "bytes_returned")
        for f in ("actor", "lease_id", "target"):
            _str(getattr(self, f), f)
        if (
            not isinstance(self.allowed, bool)
            or (self.fact_id is not None and not isinstance(self.fact_id, str))
            or not isinstance(self.layer, SignalLayer)
            or not isinstance(self.reason, AuditReason)
        ):
            raise ValueError("AuditEntry fields are invalid.")
        if (self.allowed and (self.fact_id is None or self.reason is not AuditReason.OK)) or (
            not self.allowed
            and (self.fact_id is not None or self.bytes_returned or self.reason == "ok")
        ):
            raise ValueError("AuditEntry invariant violated.")

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "layer": int(self.layer), "reason": str(self.reason)}

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> AuditEntry:
        data: dict[str, Any] = {f.name: d.get(f.name) for f in fields(cls)}
        data["layer"] = SignalLayer(_int(data["layer"], "layer", 1))
        data["reason"] = AuditReason(_str(data["reason"], "reason"))
        return cls(**data)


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
        if not isinstance(self.summary, str):
            raise ValueError("Fact.summary must be a string.")
        _str(self.instance_id, "instance_id")
        _int(self.redactions_count, "redactions_count")
        if self.raw_artifact_ref is not None:
            _str(self.raw_artifact_ref, "raw_artifact_ref")
        prev: str | None = None
        for k, v in self.metrics:
            if prev is not None and _str(k, "metric") <= prev:
                raise ValueError("Fact.metrics keys must be unique and sorted.")
            prev = _str(k, "metric")
            _metric(k, v)
        exp = Fact.compute_id(
            self.role,
            self.instance_id,
            self.provenance,
            dict(self.metrics),
            self.summary,
            self.raw_artifact_ref,
        )
        if not self.fact_id:
            object.__setattr__(self, "fact_id", exp)
        elif self.fact_id != exp:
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
        p = provenance.to_dict()
        p.pop("redaction_applied", None)
        body = json.dumps(
            {
                "role": role,
                "instance_id": instance_id,
                "provenance": p,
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
        ms = tuple(sorted((k, _metric(k, v)) for k, v in metrics.items()))
        return cls(
            FactId(""),
            role,
            instance_id,
            provenance,
            ms,
            summary,
            redactions_count,
            raw_artifact_ref,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            **asdict(self),
            "provenance": self.provenance.to_dict(),
            "metrics": dict(self.metrics),
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, object]) -> Fact:
        prov, raw_m = d.get("provenance"), d.get("metrics")
        if not isinstance(prov, Mapping) or not isinstance(raw_m, Mapping):
            raise ValueError("Fact provenance and metrics must be mappings.")
        data: dict[str, Any] = {f.name: d.get(f.name) for f in fields(cls)}
        data["provenance"] = Provenance.from_dict(prov)
        data["metrics"] = tuple(
            sorted((_str(k, "m"), _metric(str(k), v)) for k, v in raw_m.items())
        )
        return cls(**data)


@dataclass(frozen=True, slots=True)
class CollectionResult:
    fact: Fact | None
    audit: AuditEntry

    def __post_init__(self) -> None:
        if (self.fact is not None) != self.audit.allowed:
            raise ValueError("CollectionResult.fact presence must match audit.allowed.")
