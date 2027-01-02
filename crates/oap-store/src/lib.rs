//! Atomic SQLite WAL `EventSink`, materialized projections, durable command reservations,
//! startup crash reconciliation, multi-lane outbox, and FTS5 search.

pub mod memory;
pub mod schema;
pub mod store;

pub use memory::{
    FindSessionQuery, LEGACY_SESSION_TRAILER_KEY, ReadSessionRequest, SessionRecord,
    SessionSearchHit, SessionTranscriptView, THREAD_TRAILER_KEY,
    extract_thread_id_from_commit_message, format_thread_trailer, fts5_snippet_for_scrubbed_text,
    validate_commit_message_trailer, validate_commit_message_trailer_with_existing,
};
pub use schema::{SCHEMA_VERSION, StorePragmas};
pub use store::{
    ABANDONED_IN_FLIGHT_ERROR_JSON, CommandReceiptRecord, CommandReceiptStatus,
    CommandReservationOutcome, CommitOutcome, CommitRequest, DEFAULT_MAX_REPLAY_GAP, EventSink,
    OutboxRecord, OutboxStatus, PersistedPtySession, ReplayResult, SnapshotReason,
    SqliteEventStore, StartupReconciliation, StoreConfig, StoreError, StoredSnapshot,
    ThreadEventCursor, ThreadEventPage, ThreadSearchHit, TurnRecord, sanitize_fts5_query,
};
