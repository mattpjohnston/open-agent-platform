"""Graduated read-only lease enforcement and append-only collection audit log."""

from __future__ import annotations

import json
import math
import os
from dataclasses import replace
from typing import TYPE_CHECKING

from oap import models as m
from oap.evidence import redaction as red

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from oap.evidence.store import FactStore


class AuditLog:
    """Append-only AuditEntry log backed by JSONL or in-memory storage."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path.resolve() if path is not None else None
        self._memory: list[m.AuditEntry] = []

    def append(self, entry: m.AuditEntry) -> None:
        if self.path is None:
            self._memory.append(entry)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def entries(self) -> tuple[m.AuditEntry, ...]:
        if self.path is None:
            return tuple(self._memory)
        if not self.path.is_file():
            return ()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return tuple(m.AuditEntry.from_dict(json.loads(ln)) for ln in lines if ln.strip())


def check_lease_preconditions(
    *,
    lease: m.AccessLease,
    target: str,
    layer: m.SignalLayer,
    now_epoch: int,
    current_qps: float,
) -> m.AuditReason | None:
    """Return a denial reason if lease bounds fail, or None if collection may proceed."""
    if isinstance(now_epoch, bool) or now_epoch < 0:
        raise ValueError("now_epoch must be a non-negative integer.")
    if isinstance(current_qps, bool) or not math.isfinite(current_qps) or current_qps < 0:
        raise ValueError("current_qps must be a non-negative finite number.")
    if now_epoch > lease.expires_at_epoch:
        return m.AuditReason.LEASE_EXPIRED
    if target != lease.target:
        return m.AuditReason.TARGET_OUT_OF_SCOPE
    if layer > lease.max_layer:
        return m.AuditReason.LAYER_EXCEEDS_LEASE
    if current_qps > lease.max_qps:
        return m.AuditReason.LOAD_CAP_EXCEEDED
    return None


def record_denial(
    lease: m.AccessLease,
    now_epoch: int,
    target: str,
    layer: m.SignalLayer,
    reason: m.AuditReason,
    audit_log: AuditLog | None = None,
) -> m.CollectionResult:
    entry = m.AuditEntry(
        now_epoch, lease.actor, lease.lease_id, target, layer, None, 0, False, reason
    )
    if audit_log is not None:
        audit_log.append(entry)
    return m.CollectionResult(fact=None, audit=entry)


def _scrub(text: str, redactor: m.Redactor) -> tuple[str, int]:
    cleaned, count = redactor.redact(text)
    if count < 0:
        raise ValueError("Redactor returned a negative redaction count.")
    return cleaned, count


def collect_fact(
    *,
    lease: m.AccessLease,
    now_epoch: int,
    current_qps: float,
    role: m.FactRole,
    instance_id: str,
    provenance: m.Provenance,
    metrics: Mapping[str, m.MetricValue],
    summary: str,
    raw_text: str | None = None,
    raw_artifact_ref: str | None = None,
    store_raw_artifact: bool = True,
    redactor: m.Redactor = red.DEFAULT_SECRET_REDACTOR,
    audit_log: AuditLog | None = None,
    store: FactStore | None = None,
    _prechecked: bool = False,
) -> m.CollectionResult:
    """Enforce a read-only lease, scrub secrets at the boundary, and emit a Fact."""
    if not _prechecked:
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
        if val is not None and red.contains_unredacted_secret(val, redactor):
            raise red.UnredactedWriteError(f"{label} must not contain unredacted secrets.")
    c_src_txt, c_src = _scrub(provenance.source, redactor)
    c_inst, c_i = _scrub(instance_id, redactor)
    c_sum, c_s = _scrub(summary, redactor)
    c_met, c_m = red.redact_metrics(metrics, redactor)
    c_raw, c_r = _scrub(raw_text, redactor) if raw_text is not None else (None, 0)
    prov = replace(provenance, source=c_src_txt) if c_src else provenance
    nbytes = (
        len(c_sum.encode())
        + sum(len(k.encode()) + len(str(v).encode()) for k, v in c_met.items())
        + (len(c_raw.encode()) if c_raw is not None else 0)
    )
    if nbytes > lease.max_bytes:
        return record_denial(
            lease, now_epoch, prov.target, prov.layer, m.AuditReason.BYTE_CAP_EXCEEDED, audit_log
        )
    ref = raw_artifact_ref
    if c_raw is not None and store is not None and store_raw_artifact and ref is None:
        ref = store.write_raw_artifact(c_raw)
    fact = m.Fact.create(
        role=role,
        instance_id=c_inst,
        provenance=prov,
        metrics=c_met,
        summary=c_sum,
        redactions_count=c_src + c_i + c_s + c_m + c_r,
        raw_artifact_ref=ref,
    )
    if store is not None:
        store.append(fact)
    audit = m.AuditEntry(
        now_epoch,
        lease.actor,
        lease.lease_id,
        prov.target,
        prov.layer,
        fact.fact_id,
        nbytes,
        True,
        m.AuditReason.OK,
    )
    if audit_log is not None:
        audit_log.append(audit)
    return m.CollectionResult(fact=fact, audit=audit)
