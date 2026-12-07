"""Reality access: secret redaction, graduated read-only leases, Fact store, and collectors."""

from oap.evidence.collectors import CollectionRequest, CollectorKind, collect_evidence
from oap.evidence.leases import AuditLog, check_lease_preconditions, collect_fact
from oap.evidence.redaction import (
    DEFAULT_SECRET_REDACTOR,
    REDACTED,
    SecretRedactor,
    UnredactedWriteError,
    check_fact_redacted,
    contains_unredacted_secret,
    redact_metrics,
)
from oap.evidence.store import FactImmutabilityError, FactIntegrityError, FactStore

__all__ = [
    "DEFAULT_SECRET_REDACTOR",
    "REDACTED",
    "AuditLog",
    "CollectionRequest",
    "CollectorKind",
    "FactImmutabilityError",
    "FactIntegrityError",
    "FactStore",
    "SecretRedactor",
    "UnredactedWriteError",
    "check_fact_redacted",
    "check_lease_preconditions",
    "collect_evidence",
    "collect_fact",
    "contains_unredacted_secret",
    "redact_metrics",
]
