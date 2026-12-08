"""Reality access: allowlisted collectors, read-only leases, Fact store, and secret backstop."""

from oap.evidence.allowlist import (
    COLLECTOR_ALLOWLISTS,
    CollectorAllowlist,
    CollectorKind,
    FieldKind,
    FieldSpec,
    validate_identifier,
    validate_output_metrics,
)
from oap.evidence.backstop import (
    DEFAULT_SECRET_BACKSTOP,
    TOKEN_ONLY_BACKSTOP,
    DefaultSecretBackstop,
    UnredactedWriteError,
    assert_fact_safe,
    contains_detected_secret,
)
from oap.evidence.collectors import CollectionRequest, collect_evidence
from oap.evidence.leases import AuditLog, check_lease_preconditions, collect_fact
from oap.evidence.store import FactImmutabilityError, FactIntegrityError, FactStore

__all__ = [
    "COLLECTOR_ALLOWLISTS",
    "DEFAULT_SECRET_BACKSTOP",
    "TOKEN_ONLY_BACKSTOP",
    "AuditLog",
    "CollectionRequest",
    "CollectorAllowlist",
    "CollectorKind",
    "DefaultSecretBackstop",
    "FactImmutabilityError",
    "FactIntegrityError",
    "FactStore",
    "FieldKind",
    "FieldSpec",
    "UnredactedWriteError",
    "assert_fact_safe",
    "check_lease_preconditions",
    "collect_evidence",
    "collect_fact",
    "contains_detected_secret",
    "validate_identifier",
    "validate_output_metrics",
]
