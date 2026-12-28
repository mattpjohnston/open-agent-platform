//! Atomic SQLite WAL `EventSink`, materialized projections, durable command reservations,
//! startup crash reconciliation, multi-lane outbox, and FTS5 search.

pub mod schema;
pub mod store;

pub use schema::{SCHEMA_VERSION, StorePragmas};
pub use store::{
    ABANDONED_IN_FLIGHT_ERROR_JSON, CommandReceiptRecord, CommandReceiptStatus,
    CommandReservationOutcome, CommitOutcome, CommitRequest, DEFAULT_MAX_REPLAY_GAP, EventSink,
    OutboxRecord, OutboxStatus, ReplayResult, SnapshotReason, SqliteEventStore,
    StartupReconciliation, StoreConfig, StoreError, StoredSnapshot, ThreadEventCursor,
    ThreadEventPage, ThreadSearchHit, TurnRecord, sanitize_fts5_query,
};
