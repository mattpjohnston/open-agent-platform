"""Reality access: secret redaction, graduated read-only leases, Fact store, and collectors."""

from oap.evidence.collectors import (
    TOOL_VERSION,
    CollectionRequest,
    CollectorKind,
    collect_dns_capture,
    collect_evidence,
    collect_heaptrack,
    collect_local_log,
    collect_otel_jsonl,
    collect_sysdiagnose,
)
from oap.evidence.leases import AuditLog, check_lease_preconditions, collect_fact, record_denial
from oap.evidence.redaction import (
    DEFAULT_SECRET_REDACTOR,
    DEFAULT_SECRET_RULES,
    REDACTED,
    SecretRedactor,
    contains_unredacted_secret,
    redact_metrics,
)
from oap.evidence.store import (
    FactImmutabilityError,
    FactIntegrityError,
    FactStore,
    UnredactedWriteError,
)

__all__ = [
    "DEFAULT_SECRET_REDACTOR",
    "DEFAULT_SECRET_RULES",
    "REDACTED",
    "TOOL_VERSION",
    "AuditLog",
    "CollectionRequest",
    "CollectorKind",
    "FactImmutabilityError",
    "FactIntegrityError",
    "FactStore",
    "SecretRedactor",
    "UnredactedWriteError",
    "check_lease_preconditions",
    "collect_dns_capture",
    "collect_evidence",
    "collect_fact",
    "collect_heaptrack",
    "collect_local_log",
    "collect_otel_jsonl",
    "collect_sysdiagnose",
    "contains_unredacted_secret",
    "record_denial",
    "redact_metrics",
]
