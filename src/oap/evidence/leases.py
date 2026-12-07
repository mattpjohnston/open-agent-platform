"""Graduated read-only lease enforcement and append-only collection audit log."""

from __future__ import annotations

import json
import math
import os
from typing import TYPE_CHECKING

from oap.evidence.redaction import (
    DEFAULT_SECRET_REDACTOR,
    contains_unredacted_secret,
    redact_metrics,
)
from oap.models import (
    AccessLease,
    AuditEntry,
    AuditReason,
    CollectionResult,
    Fact,
    FactRole,
    LeaseId,
    MetricValue,
    Provenance,
    Redactor,
    SignalLayer,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from oap.evidence.store import FactStore


class AuditLog:
    """Append-only AuditEntry log backed by JSONL or in-memory storage."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path.resolve() if path is not None else None
        self._memory: list[AuditEntry] = []

    @property
    def path(self) -> Path | None:
        return self._path

    def append(self, entry: AuditEntry) -> None:
        if self._path is None:
            self._memory.append(entry)
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def entries(self) -> tuple[AuditEntry, ...]:
        if self._path is None:
            return tuple(self._memory)
        if not self._path.is_file():
            return ()
        return tuple(
            AuditEntry.from_dict(json.loads(line))
            for line in self._path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )


def check_lease_preconditions(
    *,
    lease: AccessLease,
    target: str,
    layer: SignalLayer,
    now_epoch: int,
    current_qps: float,
) -> AuditReason | None:
    """Return a denial reason if lease bounds fail, or None if collection may proceed."""
    if isinstance(now_epoch, bool) or now_epoch < 0:
        raise ValueError("now_epoch must be a non-negative integer.")
    if isinstance(current_qps, bool) or not math.isfinite(current_qps) or current_qps < 0:
        raise ValueError("current_qps must be a non-negative finite number.")
    if now_epoch > lease.expires_at_epoch:
        return AuditReason.LEASE_EXPIRED
    if target != lease.target:
        return AuditReason.TARGET_OUT_OF_SCOPE
    if layer > lease.max_layer:
        return AuditReason.LAYER_EXCEEDS_LEASE
    if current_qps > lease.max_qps:
        return AuditReason.LOAD_CAP_EXCEEDED
    return None


def record_denial(
    *,
    lease: AccessLease,
    now_epoch: int,
    target: str,
    layer: SignalLayer,
    reason: AuditReason,
    audit_log: AuditLog | None = None,
) -> CollectionResult:
    """Create and optionally log a denied CollectionResult."""
    entry = AuditEntry(
        timestamp_epoch=now_epoch,
        actor=lease.actor,
        lease_id=lease.lease_id,
        target=target,
        layer=layer,
        fact_id=None,
        bytes_returned=0,
        allowed=False,
        reason=reason,
    )
    if audit_log is not None:
        audit_log.append(entry)
    return CollectionResult(fact=None, audit=entry)


def collect_fact(
    *,
    lease: AccessLease,
    now_epoch: int,
    current_qps: float,
    role: FactRole,
    instance_id: str,
    provenance: Provenance,
    metrics: Mapping[str, MetricValue],
    summary: str,
    raw_text: str | None = None,
    raw_artifact_ref: str | None = None,
    store_raw_artifact: bool = True,
    redactor: Redactor = DEFAULT_SECRET_REDACTOR,
    audit_log: AuditLog | None = None,
    store: FactStore | None = None,
) -> CollectionResult:
    """Enforce a read-only lease, scrub secrets at the boundary, and emit a Fact."""
    denial = check_lease_preconditions(
        lease=lease,
        target=provenance.target,
        layer=provenance.layer,
        now_epoch=now_epoch,
        current_qps=current_qps,
    )
    if denial is not None:
        return record_denial(
            lease=lease,
            now_epoch=now_epoch,
            target=provenance.target,
            layer=provenance.layer,
            reason=denial,
            audit_log=audit_log,
        )

    cleaned_summary, summary_redactions = redactor.redact(summary)
    if summary_redactions < 0:
        raise ValueError("Redactor returned a negative redaction count.")
    cleaned_metrics, metric_redactions = redact_metrics(metrics, redactor)
    total_redactions = summary_redactions + metric_redactions

    cleaned_raw: str | None = None
    if raw_text is not None:
        cleaned_raw, raw_redactions = redactor.redact(raw_text)
        if raw_redactions < 0:
            raise ValueError("Redactor returned a negative redaction count.")
        total_redactions += raw_redactions

    payload_bytes = len(cleaned_summary.encode("utf-8")) + sum(
        len(k.encode("utf-8")) + len(str(v).encode("utf-8")) for k, v in cleaned_metrics.items()
    )
    if cleaned_raw is not None:
        payload_bytes += len(cleaned_raw.encode("utf-8"))
    if payload_bytes > lease.max_bytes:
        return record_denial(
            lease=lease,
            now_epoch=now_epoch,
            target=provenance.target,
            layer=provenance.layer,
            reason=AuditReason.BYTE_CAP_EXCEEDED,
            audit_log=audit_log,
        )

    resolved_ref = raw_artifact_ref
    if resolved_ref is not None and contains_unredacted_secret(resolved_ref, redactor):
        raise ValueError("raw_artifact_ref must not contain unredacted secrets.")
    if (
        cleaned_raw is not None
        and store is not None
        and store_raw_artifact
        and resolved_ref is None
    ):
        resolved_ref = store.write_raw_artifact(cleaned_raw)

    fact = Fact.create(
        role=role,
        instance_id=instance_id,
        provenance=provenance,
        metrics=cleaned_metrics,
        summary=cleaned_summary,
        redactions_count=total_redactions,
        raw_artifact_ref=resolved_ref,
    )
    if store is not None:
        store.append(fact)

    audit = AuditEntry(
        timestamp_epoch=now_epoch,
        actor=lease.actor,
        lease_id=lease.lease_id,
        target=provenance.target,
        layer=provenance.layer,
        fact_id=fact.fact_id,
        bytes_returned=payload_bytes,
        allowed=True,
        reason=AuditReason.OK,
    )
    if audit_log is not None:
        audit_log.append(audit)
    return CollectionResult(fact=fact, audit=audit)


__all__ = [
    "AccessLease",
    "AuditEntry",
    "AuditLog",
    "AuditReason",
    "CollectionResult",
    "LeaseId",
    "check_lease_preconditions",
    "collect_fact",
    "record_denial",
]
