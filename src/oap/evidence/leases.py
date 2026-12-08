"""Graduated read-only lease enforcement and append-only collection audit log."""

from __future__ import annotations

import json
import math
import os
from typing import TYPE_CHECKING

from oap import models as m
from oap.evidence.allowlist import SOURCE_HASH_SPEC, validate_identifier
from oap.evidence.backstop import (
    DEFAULT_SECRET_BACKSTOP,
    UnredactedWriteError,
    assert_fact_safe,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from oap.evidence.store import FactStore


def _validate_audit_entry(entry: m.AuditEntry, backstop: m.SecretBackstop) -> None:
    validate_identifier(entry.actor, "audit.actor", backstop=backstop)
    validate_identifier(entry.lease_id, "audit.lease_id", backstop=backstop)
    validate_identifier(entry.target, "audit.target", backstop=backstop)


def validate_lease_boundary(lease: m.AccessLease, target: str, backstop: m.SecretBackstop) -> None:
    validate_identifier(lease.actor, "lease.actor", backstop=backstop)
    validate_identifier(lease.lease_id, "lease.lease_id", backstop=backstop)
    validate_identifier(lease.target, "lease.target", backstop=backstop)
    validate_identifier(target, "target", backstop=backstop)


class AuditLog:
    """Append-only AuditEntry log backed by JSONL or in-memory storage."""

    def __init__(
        self, path: Path | None = None, *, backstop: m.SecretBackstop = DEFAULT_SECRET_BACKSTOP
    ) -> None:
        self.path = path.resolve() if path is not None else None
        self._backstop = backstop
        self._memory: list[m.AuditEntry] = []

    def append(self, entry: m.AuditEntry) -> None:
        _validate_audit_entry(entry, self._backstop)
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
            out = tuple(self._memory)
        elif not self.path.is_file():
            return ()
        else:
            try:
                content = self.path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                raise ValueError("Audit log is not valid UTF-8.") from None
            parsed: list[m.AuditEntry] = []
            for idx, ln in enumerate(content.splitlines(), 1):
                if not ln.strip():
                    continue
                try:
                    loaded = json.loads(ln)
                except json.JSONDecodeError:
                    raise ValueError(f"Corrupt audit log JSON at line {idx}.") from None
                parsed.append(m.AuditEntry.from_dict(loaded))
            out = tuple(parsed)
        for entry in out:
            _validate_audit_entry(entry, self._backstop)
        return out


def check_lease_preconditions(
    *, lease: m.AccessLease, target: str, layer: m.SignalLayer, now_epoch: int, current_qps: float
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
    *,
    backstop: m.SecretBackstop = DEFAULT_SECRET_BACKSTOP,
) -> m.CollectionResult:
    validate_lease_boundary(lease, target, backstop)
    entry = m.AuditEntry(
        now_epoch, lease.actor, lease.lease_id, target, layer, None, 0, False, reason
    )
    if audit_log is not None:
        audit_log.append(entry)
    return m.CollectionResult(fact=None, audit=entry)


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
    raw_artifact_ref: str | None = None,
    dropped_fields: int = 0,
    backstop: m.SecretBackstop = DEFAULT_SECRET_BACKSTOP,
    audit_log: AuditLog | None = None,
    store: FactStore | None = None,
    _prechecked: bool = False,
) -> m.CollectionResult:
    """Enforce a read-only lease, verify backstop safety, and emit a structured Fact."""
    validate_lease_boundary(lease, provenance.target, backstop)
    validate_identifier(instance_id, "instance_id", backstop=backstop)
    validate_identifier(provenance.collector, "provenance.collector", backstop=backstop)
    validate_identifier(provenance.tool_version, "provenance.tool_version", backstop=backstop)
    if backstop.contains_secret(provenance.source):
        raise UnredactedWriteError("provenance.source must not contain detected secrets.")
    if SOURCE_HASH_SPEC.parse(provenance.source, backstop=backstop) is None:
        raise ValueError("provenance.source must be a valid sha256 source digest.")
    for key, val in metrics.items():
        validate_identifier(key, "metric_key", backstop=backstop)
        if isinstance(val, str):
            raise ValueError("Fact metrics must be numeric or boolean, not free text.")
    if not _prechecked and (
        denial := check_lease_preconditions(
            lease=lease,
            target=provenance.target,
            layer=provenance.layer,
            now_epoch=now_epoch,
            current_qps=current_qps,
        )
    ):
        return record_denial(
            lease,
            now_epoch,
            provenance.target,
            provenance.layer,
            denial,
            audit_log,
            backstop=backstop,
        )
    fact = m.Fact.create(
        role=role,
        instance_id=instance_id,
        provenance=provenance,
        metrics=metrics,
        summary=summary,
        redactions_count=0,
        raw_artifact_ref=raw_artifact_ref,
    )
    assert_fact_safe(fact, backstop)
    nbytes = len(fact.summary.encode()) + sum(
        len(k.encode()) + len(str(v).encode()) for k, v in fact.metrics
    )
    if nbytes > lease.max_bytes:
        return record_denial(
            lease,
            now_epoch,
            provenance.target,
            provenance.layer,
            m.AuditReason.BYTE_CAP_EXCEEDED,
            audit_log,
            backstop=backstop,
        )
    if store is not None:
        store.append(fact)
    audit = m.AuditEntry(
        now_epoch,
        lease.actor,
        lease.lease_id,
        provenance.target,
        provenance.layer,
        fact.fact_id,
        nbytes,
        True,
        m.AuditReason.OK,
    )
    if audit_log is not None:
        audit_log.append(audit)
    return m.CollectionResult(fact=fact, audit=audit, dropped_fields=dropped_fields)
