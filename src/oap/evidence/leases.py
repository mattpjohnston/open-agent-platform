"""Graduated read-only lease enforcement and append-only collection audit log."""

from __future__ import annotations

import json
import math
import os
from dataclasses import replace
from typing import TYPE_CHECKING

from oap.evidence.redaction import (
    DEFAULT_SECRET_REDACTOR,
    UnredactedWriteError,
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
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def entries(self) -> tuple[AuditEntry, ...]:
        if self._path is None:
            return tuple(self._memory)
        if not self._path.is_file():
            return ()
        lines = self._path.read_text(encoding="utf-8").splitlines()
        return tuple(AuditEntry.from_dict(json.loads(ln)) for ln in lines if ln.strip())


def check_lease_preconditions(
    *, lease: AccessLease, target: str, layer: SignalLayer, now_epoch: int, current_qps: float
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
    lease: AccessLease,
    now_epoch: int,
    target: str,
    layer: SignalLayer,
    reason: AuditReason,
    audit_log: AuditLog | None = None,
) -> CollectionResult:
    entry = AuditEntry(
        now_epoch, lease.actor, lease.lease_id, target, layer, None, 0, False, reason
    )
    if audit_log is not None:
        audit_log.append(entry)
    return CollectionResult(fact=None, audit=entry)


def _scrub(text: str, redactor: Redactor) -> tuple[str, int]:
    cleaned, count = redactor.redact(text)
    if count < 0:
        raise ValueError("Redactor returned a negative redaction count.")
    return cleaned, count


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
            lease, now_epoch, provenance.target, provenance.layer, denial, audit_log
        )
    for label, val in (
        ("provenance.target", provenance.target),
        ("provenance.collector", provenance.collector),
        ("provenance.tool_version", provenance.tool_version),
        ("raw_artifact_ref", raw_artifact_ref),
    ):
        if val is not None and contains_unredacted_secret(val, redactor):
            raise UnredactedWriteError(f"{label} must not contain unredacted secrets.")
    c_src_txt, c_src = _scrub(provenance.source, redactor)
    c_inst, c_i = _scrub(instance_id, redactor)
    c_sum, c_s = _scrub(summary, redactor)
    c_met, c_m = redact_metrics(metrics, redactor)
    total = c_src + c_i + c_s + c_m
    prov = replace(provenance, source=c_src_txt) if c_src else provenance
    c_raw: str | None = None
    if raw_text is not None:
        c_raw, c_r = _scrub(raw_text, redactor)
        total += c_r
    nbytes = len(c_sum.encode()) + sum(
        len(k.encode()) + len(str(v).encode()) for k, v in c_met.items()
    )
    if c_raw is not None:
        nbytes += len(c_raw.encode())
    if nbytes > lease.max_bytes:
        return record_denial(
            lease, now_epoch, prov.target, prov.layer, AuditReason.BYTE_CAP_EXCEEDED, audit_log
        )
    ref = raw_artifact_ref
    if c_raw is not None and store is not None and store_raw_artifact and ref is None:
        ref = store.write_raw_artifact(c_raw)
    fact = Fact.create(
        role=role,
        instance_id=c_inst,
        provenance=prov,
        metrics=c_met,
        summary=c_sum,
        redactions_count=total,
        raw_artifact_ref=ref,
    )
    if store is not None:
        store.append(fact)
    audit = AuditEntry(
        now_epoch,
        lease.actor,
        lease.lease_id,
        prov.target,
        prov.layer,
        fact.fact_id,
        nbytes,
        True,
        AuditReason.OK,
    )
    if audit_log is not None:
        audit_log.append(audit)
    return CollectionResult(fact=fact, audit=audit)
