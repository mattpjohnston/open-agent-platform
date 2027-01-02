//! Atomic SQLite WAL `EventSink`, materialized projections, durable command reservations,
//! startup crash reconciliation, outbox lanes, and FTS5 search.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use data_encoding::HEXLOWER;
use oap_domain::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, CommandId, ContextEdit, ContextEditOp,
    Decision, DomainEvent, DomainSnapshot, EventEnvelope, EventLogId, IdError, OutboxEffect,
    OutboxEffectPayload, OutboxLane, Project, ProjectId, PtyId, PtyPurpose, Thread, ThreadId,
    ThreadStatus, Turn, TurnCompletionStatus, TurnId, TurnLifecycleStatus, Workspace, WorkspaceId,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::schema::{
    ExclusiveLockGuard, SCHEMA_VERSION, StorePragmas, acquire_exclusive_lock,
    initialize_connection, precreate_db_file, read_pragmas, resolve_db_path,
    tighten_db_sidecar_permissions,
};

/// Default maximum contiguous event gap eligible for delta replay before snapshot fallback.
pub const DEFAULT_MAX_REPLAY_GAP: u64 = 2000;

/// Structured value-free error JSON written when startup reconciliation marks an abandoned
/// `in_flight` command reservation without `intermediate_json` as terminally `failed`.
pub const ABANDONED_IN_FLIGHT_ERROR_JSON: &str =
    r#"{"code":"internal_error","reason":"abandoned_before_external_commit"}"#;

/// Alias for materialized turn records returned by [`EventSink::get_turn_for_thread`].
pub type TurnRecord = Turn;

/// Configuration options for [`SqliteEventStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreConfig {
    /// Maximum `(latest_seq - last_seq)` delta gap before falling back to full snapshot.
    pub max_replay_gap: u64,
    /// Optional explicit [`EventLogId`] used only when initializing a brand-new database.
    pub initial_event_log_id: Option<EventLogId>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            max_replay_gap: DEFAULT_MAX_REPLAY_GAP,
            initial_event_log_id: None,
        }
    }
}

/// Typed errors returned by [`EventSink`] and [`SqliteEventStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    /// Another process already holds the exclusive database lock file (`<db_path>.lock`).
    #[error("database is locked by another process")]
    DatabaseLocked,
    /// Same `CommandId` was reused with a conflicting method or payload digest.
    #[error("idempotency conflict: command_id already committed with different payload")]
    IdempotencyConflict,
    /// Same `CommandId` previously terminated in `failed` status.
    #[error("command_id previously failed; use a new command_id to retry")]
    CommandPreviouslyFailed,
    /// Referenced `in_flight` command reservation was not found or already transitioned.
    #[error("in-flight command reservation not found")]
    ReservationNotFound,
    /// Persisted database metadata or enum value violated schema invariants.
    #[error("invalid persisted store state: {0}")]
    InvalidState(&'static str),
    /// Referenced outbox effect row did not exist or was not claimed.
    #[error("outbox record not found or in unexpected state")]
    OutboxNotFound,
    #[error("invalid thread query: {0}")]
    InvalidSessionQuery(&'static str),
    #[error("{key} trailers are disabled; remove the {key} line or restart with --thread-trailer")]
    ThreadTrailerDisabled { key: &'static str },
    #[error("thread not found")]
    SessionNotFound,
    #[error("database schema migration required for thread memory query")]
    MigrationRequired,
    /// Integer conversion overflowed database bounds.
    #[error("integer timestamp or sequence out of SQLite i64 bounds")]
    IntegerOverflow,
    /// Underlying SQLite error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem I/O error preparing database directory, lock file, or permissions.
    #[error("store filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("store JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid refinement identifier stored or supplied.
    #[error(transparent)]
    Id(#[from] IdError),
    /// OS CSPRNG failed when generating a fresh `EventLogId`.
    #[error("failed to generate event_log_id entropy: {0}")]
    RandomFailure(String),
}

/// Lifecycle state of a durable `command_receipts` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandReceiptStatus {
    /// Reserved before running external/host side effects (`git`, worktree provisioning).
    InFlight,
    /// Atomically committed with a cached wire response.
    Completed,
    /// Terminally failed with cached structured error details.
    Failed,
}

impl CommandReceiptStatus {
    fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "in_flight" => Ok(Self::InFlight),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            _ => Err(StoreError::InvalidState("unknown command_receipt status")),
        }
    }
}

/// Durable command receipt / reservation row returned by [`EventSink::lookup_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReceiptRecord {
    /// Client-supplied command idempotency key.
    pub command_id: CommandId,
    /// Canonical RPC or internal method name.
    pub method: String,
    /// Lowercase hex SHA-256 of canonical command params.
    pub payload_sha256: String,
    /// Current reservation/commit status.
    pub status: CommandReceiptStatus,
    /// Cached wire response JSON once `Completed`.
    pub response_json: Option<String>,
    /// Optional intermediate crash-recovery checkpoint JSON while `InFlight`.
    pub intermediate_json: Option<String>,
    /// Cached structured error JSON if `Failed`.
    pub error_json: Option<String>,
    /// Reservation or commit creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at_ms: u64,
    /// Final commit timestamp in Unix milliseconds once `Completed`.
    pub committed_at_ms: Option<u64>,
}

impl CommandReceiptRecord {
    /// Constant-time check that `method` and `payload_sha256` match this durable record.
    pub fn matches_payload(&self, method: &str, payload_sha256: &str) -> bool {
        let method_ok = bool::from(self.method.as_bytes().ct_eq(method.as_bytes()));
        let hash_ok = bool::from(
            self.payload_sha256
                .as_bytes()
                .ct_eq(payload_sha256.as_bytes()),
        );
        method_ok && hash_ok
    }
}

/// Result of attempting to acquire an `in_flight` command reservation via [`EventSink::reserve_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandReservationOutcome {
    /// Fresh `in_flight` reservation created for this caller.
    Reserved,
    /// Command already completed with matching payload; replay cached `response_json`.
    AlreadyCompleted {
        /// Cached wire response JSON.
        response_json: String,
    },
    /// Matching command is already `in_flight`; inspect `intermediate_json` to reconcile.
    AlreadyInFlight {
        /// Optional persisted intermediate state (for example, local commit SHA before push).
        intermediate_json: Option<String>,
    },
    /// Matching command previously reached terminal `failed` status.
    AlreadyFailed {
        /// Optional cached structured error JSON.
        error_json: Option<String>,
    },
}

/// Persisted metadata for an interactive PTY session so session identity, purpose, dimensions,
/// and exit status survive daemon restarts and in-memory cache eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedPtySession {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shells from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Last known terminal columns.
    pub cols: u16,
    /// Last known terminal rows.
    pub rows: u16,
    /// True once the PTY has exited, been closed, or was orphaned across daemon restart.
    pub closed: bool,
    /// Process exit code once closed, if known.
    pub exit_code: Option<i32>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at_ms: u64,
    /// Closure timestamp in Unix milliseconds once closed.
    pub closed_at_ms: Option<u64>,
}

/// Summary of crash recovery performed atomically before accepting traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReconciliation {
    /// Abandoned `ProviderTurn` outbox rows marked `retired`.
    pub retired_provider_outbox_ids: Vec<i64>,
    /// Abandoned `Cancel` outbox rows marked `retired`.
    pub retired_cancel_outbox_ids: Vec<i64>,
    /// Retryable `Checkpoint` outbox rows reset from `claimed` back to `pending`.
    pub reset_checkpoint_outbox_ids: Vec<i64>,
    /// Orphaned active turns transitioned to `TurnCompletionStatus::Interrupted`.
    pub interrupted_turn_ids: Vec<TurnId>,
    /// Durable events appended during reconciliation (`turn.completed`, `thread.updated`).
    pub committed_events: Vec<EventEnvelope>,
    /// Abandoned `in_flight` command reservations without `intermediate_json` automatically
    /// transitioned to `failed` (`"abandoned_before_external_commit"`).
    pub failed_abandoned_commands: Vec<CommandReceiptRecord>,
    /// Abandoned `in_flight` command reservations carrying non-empty `intermediate_json`
    /// preserved as `in_flight` for explicit caller retry/reconciliation.
    pub recoverable_in_flight_commands: Vec<CommandReceiptRecord>,
    /// Previously open `pty_sessions` rows marked `closed = 1` because OS PTY children cannot
    /// survive daemon restarts.
    pub closed_orphaned_pty_sessions: usize,
}

/// Direction and cursor selector for paginated thread event queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadEventCursor {
    /// Return the newest `limit` events in ascending `seq` order (`has_more` = older events exist).
    Tail,
    /// Return up to `limit` events strictly older than `before_seq` (`seq < before_seq`) in
    /// ascending `seq` order (`has_more` = even older events exist).
    Before(u64),
    /// Return up to `limit` events strictly newer than `after_seq` (`seq > after_seq`) in
    /// ascending `seq` order (`has_more` = newer events exist).
    After(u64),
}

impl ThreadEventCursor {
    /// Resolves wire `thread.get` pagination parameters into a canonical [`ThreadEventCursor`].
    ///
    /// Defaults to [`Self::Tail`] when both `after_seq` and `before_seq` are omitted (or when
    /// `tail == Some(true)`). Rejects mutually exclusive combinations (`after_seq` + `before_seq`,
    /// or `after_seq` + `tail == Some(true)`).
    pub const fn from_params(
        after_seq: Option<u64>,
        before_seq: Option<u64>,
        tail: Option<bool>,
    ) -> Result<Self, &'static str> {
        match (after_seq, before_seq, tail) {
            (Some(_), Some(_), _) => Err("after_seq and before_seq are mutually exclusive"),
            (Some(_), None, Some(true)) => Err("tail=true cannot be combined with after_seq"),
            (None, Some(before), _) => Ok(Self::Before(before)),
            (Some(after), None, _) => Ok(Self::After(after)),
            (None, None, Some(false)) => Ok(Self::After(0)),
            (None, None, None | Some(true)) => Ok(Self::Tail),
        }
    }
}

/// Bounded page of thread events returned by [`EventSink::list_thread_events_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadEventPage {
    /// Sequenced events always ordered strictly ascending by `seq`.
    pub events: Vec<EventEnvelope>,
    /// Lowest `seq` included in `events`, if non-empty.
    pub oldest_seq: Option<u64>,
    /// Highest `seq` included in `events`, if non-empty.
    pub newest_seq: Option<u64>,
    /// True when more events exist beyond this page in the queried direction.
    pub has_more: bool,
}

/// Atomic commit input passed to [`EventSink::commit_decision`].
#[derive(Debug, Clone)]
pub struct CommitRequest {
    /// Accepted orchestrator decision.
    pub decision: Decision,
    /// Lowercase hex SHA-256 of the canonical command payload.
    pub payload_sha256: String,
    /// Serialized receipt/response JSON stored in `command_receipts`.
    pub response_json: String,
    /// Commit timestamp in Unix milliseconds.
    pub now_ms: u64,
}

impl CommitRequest {
    /// Builds a [`CommitRequest`] from a [`Decision`] and canonical payload bytes.
    pub fn from_decision(
        decision: Decision,
        canonical_payload: &[u8],
        now_ms: u64,
    ) -> Result<Self, StoreError> {
        let response_json = serde_json::to_string(&decision.receipt)?;
        let digest = Sha256::digest(canonical_payload);
        let payload_sha256 = HEXLOWER.encode(&digest);
        Ok(Self {
            decision,
            payload_sha256,
            response_json,
            now_ms,
        })
    }
}

/// Result of an atomic [`EventSink::commit_decision`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome {
    /// True when the `CommandId` already existed as `Completed` with matching payload.
    pub replayed: bool,
    /// Stored response/receipt JSON.
    pub response_json: String,
    /// Newly committed sequenced events (empty on replay).
    pub committed_events: Vec<EventEnvelope>,
    /// Newly enqueued outbox row IDs (empty on replay).
    pub enqueued_outbox_ids: Vec<i64>,
}

/// Reason why a `(last_seq, event_log_id)` replay cursor requires a full snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotReason {
    /// Client omitted `last_seq` or `event_log_id`.
    MissingCursor,
    /// Client `event_log_id` did not match the database's active epoch.
    EventLogMismatch,
    /// Client `last_seq` exceeded the database's `latest_seq`.
    CursorAheadOfLog,
    /// Requested delta fell behind `min_retained_seq` or exceeded `max_replay_gap`.
    ReplayGapExceeded,
}

/// Result of querying durable events for reconnect replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayResult {
    /// Contiguous sequence of events strictly after `last_seq`.
    Delta(Vec<EventEnvelope>),
    /// Full projection snapshot is required instead of incremental replay.
    SnapshotRequired {
        /// Diagnostic reason triggering snapshot fallback.
        reason: SnapshotReason,
    },
}

/// Materialized projection snapshot suitable for `ServerFrame::Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSnapshot {
    /// Active database event log epoch identifier.
    pub event_log_id: EventLogId,
    /// Highest committed monotonic sequence number.
    pub latest_seq: u64,
    /// All registered projects.
    pub projects: Vec<Project>,
    /// All materialized workspaces.
    pub workspaces: Vec<Workspace>,
    /// All materialized threads.
    pub threads: Vec<Thread>,
    /// All materialized approvals.
    pub approvals: Vec<ApprovalRequest>,
}

/// Lifecycle status of a persisted outbox effect row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxStatus {
    /// Waiting to be claimed by a worker on its lane.
    Pending,
    /// Currently leased by a worker on its lane.
    Claimed,
    /// Successfully finished.
    Completed,
    /// Terminal execution failure.
    Failed,
    /// Retired during startup crash reconciliation (bound to a dead process).
    Retired,
}

/// Persisted post-commit outbox row claimed by an effect worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    /// Monotonic outbox row identifier.
    pub id: i64,
    /// Target execution lane (`Cancel`, `ProviderTurn`, or `Checkpoint`).
    pub lane: OutboxLane,
    /// Optional per-thread ordering key.
    pub thread_id: Option<ThreadId>,
    /// Per-thread monotonic sequence number assigned at enqueue time.
    pub thread_seq: i64,
    /// Current outbox row status.
    pub status: OutboxStatus,
    /// Typed outbox effect payload.
    pub payload: OutboxEffectPayload,
    /// Enqueue timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Full-text search match returned by `thread_fts` FTS5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadSearchHit {
    /// Matching thread identifier.
    pub thread_id: ThreadId,
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Thread title.
    pub title: String,
    /// Highlighted or extracted matching snippet.
    pub snippet: String,
}

/// Narrow storage boundary implemented by SQLite WAL (and future Phase 3 HA backends).
pub trait EventSink {
    /// Returns the immutable event log epoch identifier for this store.
    fn event_log_id(&self) -> &EventLogId;

    /// Returns the highest committed event sequence number (`0` when empty).
    fn latest_seq(&self) -> Result<u64, StoreError>;

    /// Looks up a durable receipt or reservation row by `command_id` before running decisions
    /// or external mutations.
    fn lookup_receipt(
        &self,
        command_id: &CommandId,
    ) -> Result<Option<CommandReceiptRecord>, StoreError>;

    /// Durably reserves `command_id` as `in_flight` inside `BEGIN IMMEDIATE` before running
    /// external host side effects (such as worktree creation or Git commit/push).
    fn reserve_command(
        &mut self,
        command_id: &CommandId,
        method: &str,
        payload_sha256: &str,
        now_ms: u64,
    ) -> Result<CommandReservationOutcome, StoreError>;

    /// Persists intermediate crash-recovery state on an active `in_flight` reservation.
    fn update_reservation_intermediate(
        &mut self,
        command_id: &CommandId,
        intermediate_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Marks an `in_flight` command reservation `completed` with its cached wire response JSON.
    fn complete_reservation(
        &mut self,
        command_id: &CommandId,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Marks an `in_flight` command reservation `failed` with structured error JSON.
    fn fail_reservation(
        &mut self,
        command_id: &CommandId,
        error_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Performs atomic startup crash recovery before traffic is accepted:
    /// retires abandoned `ProviderTurn`/`Cancel` outbox rows, interrupts orphaned active turns
    /// with durable `turn.completed` + `thread.updated` events, resets retryable `Checkpoint`
    /// outbox rows back to `pending`, fails abandoned `in_flight` command reservations lacking
    /// `intermediate_json`, and returns recoverable `in_flight` reservations with intermediate state.
    fn reconcile_startup(&mut self, now_ms: u64) -> Result<StartupReconciliation, StoreError>;

    /// Atomically commits `command_receipts` (respecting any matching `in_flight` reservation),
    /// `events`, materialized projections, `outbox_effects`, turn cancellation intent,
    /// `context_edits`, and `thread_fts` in one `BEGIN IMMEDIATE` transaction.
    fn commit_decision(&mut self, request: CommitRequest) -> Result<CommitOutcome, StoreError> {
        self.commit_decision_with_outbox_ack(request, None)
    }

    /// Same atomic `BEGIN IMMEDIATE` transaction as [`Self::commit_decision`], additionally
    /// marking `complete_outbox_id` as `completed` inside the same transaction so outbox
    /// acknowledgment and decision persistence cannot split across a crash.
    fn commit_decision_with_outbox_ack(
        &mut self,
        request: CommitRequest,
        complete_outbox_id: Option<i64>,
    ) -> Result<CommitOutcome, StoreError>;

    /// Same atomic `BEGIN IMMEDIATE` transaction as [`Self::commit_decision`], additionally
    /// recording `touched_files` for `(thread_id, turn_id)` inside the same transaction so a
    /// receipt and its search index cannot split across a crash.
    fn commit_decision_with_touched_files(
        &mut self,
        request: CommitRequest,
        touched_files: Option<(&ThreadId, &TurnId, &[String])>,
    ) -> Result<CommitOutcome, StoreError>;

    /// Returns a bounded, ascending-ordered page of durable sequenced events for `thread_id`
    /// supporting tail (`ORDER BY seq DESC`), backward (`before_seq`), and forward (`after_seq`)
    /// pagination.
    fn list_thread_events_page(
        &self,
        thread_id: &ThreadId,
        cursor: ThreadEventCursor,
        limit: usize,
    ) -> Result<ThreadEventPage, StoreError>;

    /// Returns `true` if turn-specific cancellation intent has been recorded for `turn_id`.
    fn is_turn_cancelled(&self, turn_id: &TurnId) -> Result<bool, StoreError>;

    /// Persists the exact Git `start_ref` (`HEAD` SHA) captured when `turn_id` started.
    fn set_turn_start_ref(&mut self, turn_id: &TurnId, start_ref: &str) -> Result<(), StoreError>;

    /// Persists the native CLI session ID reported by a harness for resume continuity.
    fn set_thread_native_session_id(
        &mut self,
        thread_id: &ThreadId,
        native_session_id: &str,
    ) -> Result<(), StoreError>;

    /// Clears any persisted native CLI session ID on `thread_id` (for example after a failed
    /// resume so the next attempt starts cleanly instead of looping on a stale session ID).
    fn clear_thread_native_session_id(&mut self, thread_id: &ThreadId) -> Result<(), StoreError>;

    /// Loads any persisted digest-keyed trust grant `(config_digest, granted_at_ms)` for `workspace_id`.
    fn get_workspace_trust_grant(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<(String, u64)>, StoreError>;

    /// Upserts a digest-keyed trust grant for `workspace_id`.
    fn set_workspace_trust_grant(
        &mut self,
        workspace_id: &WorkspaceId,
        config_digest: &str,
        granted_at_ms: u64,
    ) -> Result<(), StoreError>;

    /// Atomically upserts a digest-keyed trust grant AND completes its `in_flight` command receipt
    /// inside a single `BEGIN IMMEDIATE` transaction so a crash cannot persist a grant whose
    /// command receipt later reconciles as failed.
    fn complete_workspace_trust_grant(
        &mut self,
        command_id: &CommandId,
        workspace_id: &WorkspaceId,
        config_digest: &str,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Atomically inserts durable PTY session metadata AND completes its `in_flight` `pty.open`
    /// command reservation in a single `BEGIN IMMEDIATE` transaction.
    fn complete_pty_open_reservation(
        &mut self,
        command_id: &CommandId,
        response_json: &str,
        session: &PersistedPtySession,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Atomically marks an existing `pty_sessions` row closed (optionally updating dimensions only
    /// when `closed = 0 AND resize_seq < seq`, and preserving any known `exit_code`) AND completes
    /// its `in_flight` `pty.close` command reservation in a single `BEGIN IMMEDIATE` transaction.
    fn complete_pty_close_reservation(
        &mut self,
        command_id: &CommandId,
        pty_id: &PtyId,
        dims_with_seq: Option<(u16, u16, u64)>,
        exit_code: Option<i32>,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Durably marks an already-persisted PTY session closed (`UPDATE`-only, never inserting an
    /// orphan row for an uncommitted or rolled-back `pty.open`, and gating any dimension update by
    /// `resize_seq` so stale dimensions can never overwrite newer ones). Returns `true` if a row
    /// existed.
    fn mark_pty_session_closed(
        &mut self,
        pty_id: &PtyId,
        dims_with_seq: Option<(u16, u16, u64)>,
        exit_code: Option<i32>,
        now_ms: u64,
    ) -> Result<bool, StoreError>;

    /// Persists resized terminal dimensions for an active (`closed = 0`) PTY session, gated by a
    /// strictly increasing per-PTY `resize_seq` so out-of-order concurrent resizes never clobber
    /// newer dimensions.
    fn update_pty_session_dimensions(
        &mut self,
        pty_id: &PtyId,
        cols: u16,
        rows: u16,
        resize_seq: u64,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Loads durable metadata for a single PTY session by `pty_id`.
    fn get_pty_session(&self, pty_id: &PtyId) -> Result<Option<PersistedPtySession>, StoreError>;

    /// Lists all persisted open PTY sessions plus up to `closed_limit` most-recently-updated
    /// closed PTY sessions, optionally filtered by `workspace_id`.
    fn list_pty_sessions(
        &self,
        workspace_id: Option<&WorkspaceId>,
        closed_limit: usize,
    ) -> Result<Vec<PersistedPtySession>, StoreError>;

    /// Loads a turn strictly verifying it belongs to `thread_id`.
    fn get_turn_for_thread(
        &self,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<Option<TurnRecord>, StoreError>;

    /// Atomically rotates the active `event_log_id` epoch (e.g. after DB backup restore),
    /// forcing all clients holding stale cursors onto a fresh full snapshot.
    fn rotate_event_log_id(&mut self) -> Result<EventLogId, StoreError>;

    /// Evaluates `(last_seq, event_log_id)` dual-cursor replay against the durable event log.
    fn replay(
        &self,
        last_seq: Option<u64>,
        event_log_id: Option<&EventLogId>,
        thread_id: Option<&ThreadId>,
    ) -> Result<ReplayResult, StoreError>;

    /// Loads materialized projections and `latest_seq` for `ServerFrame::Snapshot`.
    fn load_snapshot(&self) -> Result<StoredSnapshot, StoreError>;

    /// Loads domain projections needed by [`oap_domain::Orchestrator::decide`], deserializing
    /// only active or checkpoint-holding `Turn` rows on the hot path.
    fn load_domain_snapshot(&self) -> Result<DomainSnapshot, StoreError>;

    /// Loads domain projections plus every historical `Turn` row for `thread_id` (used by
    /// `thread.fork` and `thread.revert`).
    fn load_domain_snapshot_with_thread_turns(
        &self,
        thread_id: &ThreadId,
    ) -> Result<DomainSnapshot, StoreError>;

    /// Claims the next eligible pending outbox effect on `lane` without cross-lane blocking.
    fn claim_next_outbox(
        &mut self,
        lane: OutboxLane,
        now_ms: u64,
    ) -> Result<Option<OutboxRecord>, StoreError>;

    /// Marks a claimed outbox effect completed, unblocking subsequent effects on that `(lane, thread)`.
    fn complete_outbox(&mut self, outbox_id: i64, now_ms: u64) -> Result<(), StoreError>;

    /// Marks a claimed outbox effect failed.
    fn fail_outbox(&mut self, outbox_id: i64, now_ms: u64) -> Result<(), StoreError>;

    /// Lists append-only context edits for a thread in insertion order.
    fn list_context_edits(&self, thread_id: &ThreadId) -> Result<Vec<ContextEdit>, StoreError>;

    /// Queries the FTS5 `thread_fts` index for thread memory search.
    fn search_threads(&self, query: &str, limit: usize)
    -> Result<Vec<ThreadSearchHit>, StoreError>;
}

/// Pure-Rust bundled SQLite WAL + FTS5 implementation of [`EventSink`].
pub struct SqliteEventStore {
    // Field order guarantees `conn` closes and checkpoints before `lock_guard` explicitly unlocks
    // and closes the lock fd on drop.
    pub(crate) conn: Connection,
    event_log_id: EventLogId,
    max_replay_gap: u64,
    is_writable_file: bool,
    lock_guard: Option<ExclusiveLockGuard>,
}

impl Drop for SqliteEventStore {
    fn drop(&mut self) {
        if self.is_writable_file {
            // Best-effort WAL truncation on clean close while any exclusive lock is still held:
            // zeroing `busy_timeout` avoids waiting on busy locks held by a concurrent read-only
            // inspector, while uncontested checkpoint copying and sync execute synchronously before
            // the connection closes and the lock releases.
            let _ = self.conn.execute_batch("PRAGMA busy_timeout = 0;");
            let _ = self
                .conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |_| Ok(()));
        }
    }
}

impl std::fmt::Debug for SqliteEventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteEventStore")
            .field("event_log_id", &self.event_log_id)
            .field("max_replay_gap", &self.max_replay_gap)
            .field("exclusive_lock_held", &self.lock_guard.is_some())
            .finish_non_exhaustive()
    }
}

impl SqliteEventStore {
    /// Returns `true` when the thread was created with the exact `native_session_id`
    /// (for example via `thread.attach`), distinguishing explicitly attached threads from
    /// ordinary threads that learned a session ID on an earlier run.
    pub fn is_thread_explicitly_attached(
        &self,
        thread_id: &ThreadId,
        session_id: &str,
    ) -> Result<bool, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM events
             WHERE thread_id = ?1
               AND kind = 'thread.created'
               AND json_extract(payload_json, '$.thread.native_session_id') = ?2
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![thread_id.as_str(), session_id])?;
        Ok(rows.next()?.is_some())
    }

    /// Returns the status string (`pending`, `claimed`, `completed`, `failed`, etc.) for an outbox
    /// row, or `None` when no row exists.
    pub fn outbox_status(&self, outbox_id: i64) -> Result<Option<String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT status FROM outbox_effects WHERE id = ?1")?;
        let mut rows = stmt.query(params![outbox_id])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(row.get(0)?));
        }
        Ok(None)
    }

    /// Opens or creates a file-backed SQLite WAL database at `path` without acquiring the
    /// exclusive process lock (suitable for single-caller tools/tests; servers and maintenance
    /// writers MUST prefer [`Self::open_exclusive`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_config(path, StoreConfig::default())
    }

    /// Opens or creates a file-backed SQLite WAL database with explicit [`StoreConfig`].
    pub fn open_with_config(
        path: impl AsRef<Path>,
        config: StoreConfig,
    ) -> Result<Self, StoreError> {
        let canonical = resolve_db_path(path.as_ref())?;
        precreate_db_file(&canonical)?;
        let conn = Connection::open(&canonical)?;
        let store = Self::from_connection(conn, config, true, None)?;
        tighten_db_sidecar_permissions(&canonical)?;
        Ok(store)
    }

    /// Opens or creates a file-backed SQLite WAL database while holding an OS advisory
    /// exclusive lock on `<canonical_db_path>.lock`.
    ///
    /// Resolves symlinks before deriving the lock path so aliases targeting the same database
    /// share the exact same advisory lock. Immediately returns [`StoreError::DatabaseLocked`] if
    /// another `oap server` or maintenance command (`oap db rotate-epoch`) currently holds the lock.
    pub fn open_exclusive(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_exclusive_with_config(path, StoreConfig::default())
    }

    /// Opens or creates a file-backed SQLite WAL database with explicit [`StoreConfig`] while
    /// holding an OS advisory exclusive lock on `<canonical_db_path>.lock`.
    pub fn open_exclusive_with_config(
        path: impl AsRef<Path>,
        config: StoreConfig,
    ) -> Result<Self, StoreError> {
        let canonical = resolve_db_path(path.as_ref())?;
        let lock_guard = acquire_exclusive_lock(&canonical)?;
        precreate_db_file(&canonical)?;
        let conn = Connection::open(&canonical)?;
        let store = Self::from_connection(conn, config, true, Some(lock_guard))?;
        tighten_db_sidecar_permissions(&canonical)?;
        Ok(store)
    }

    /// Opens an existing file-backed SQLite database in read-only mode without acquiring the
    /// exclusive writer lock or running schema migrations (safe for `oap doctor` against a live
    /// server).
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_read_only_with_config(path, &StoreConfig::default())
    }

    /// Opens an existing file-backed SQLite database in read-only mode with explicit [`StoreConfig`].
    pub fn open_read_only_with_config(
        path: impl AsRef<Path>,
        config: &StoreConfig,
    ) -> Result<Self, StoreError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA query_only = ON;",
        )?;
        let raw_log_id: String = conn.query_row(
            "SELECT value FROM meta WHERE key = 'event_log_id'",
            [],
            |row| row.get(0),
        )?;
        let event_log_id = EventLogId::new(raw_log_id)?;
        Ok(Self {
            conn,
            event_log_id,
            max_replay_gap: config.max_replay_gap,
            is_writable_file: false,
            lock_guard: None,
        })
    }

    /// Opens an ephemeral in-memory SQLite database (useful for fast unit tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::open_in_memory_with_config(StoreConfig::default())
    }

    /// Opens an ephemeral in-memory SQLite database with explicit [`StoreConfig`].
    pub fn open_in_memory_with_config(config: StoreConfig) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn, config, false, None)
    }

    fn from_connection(
        mut conn: Connection,
        config: StoreConfig,
        is_writable_file: bool,
        lock_guard: Option<ExclusiveLockGuard>,
    ) -> Result<Self, StoreError> {
        initialize_connection(&conn)?;
        let event_log_id = ensure_meta(&mut conn, config.initial_event_log_id)?;
        Ok(Self {
            conn,
            event_log_id,
            max_replay_gap: config.max_replay_gap,
            is_writable_file,
            lock_guard,
        })
    }

    /// Returns the active SQLite pragma values on this connection.
    pub fn pragmas(&self) -> Result<StorePragmas, StoreError> {
        Ok(read_pragmas(&self.conn)?)
    }

    /// Returns the lowest retained event sequence number (`min_retained_seq`).
    pub fn min_retained_seq(&self) -> Result<u64, StoreError> {
        let raw: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'min_retained_seq'",
            [],
            |row| row.get(0),
        )?;
        raw.parse::<u64>()
            .map_err(|_| StoreError::InvalidState("invalid min_retained_seq metadata"))
    }

    /// Prunes old event rows strictly below `new_min_retained_seq` and advances `min_retained_seq`.
    ///
    /// Materialized projections remain intact; clients with cursors below `new_min_retained_seq - 1`
    /// receive `ReplayResult::SnapshotRequired`.
    pub fn prune_events_before(&mut self, new_min_retained_seq: u64) -> Result<usize, StoreError> {
        let cutoff = to_i64(new_min_retained_seq)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO session_history
             SELECT seq, thread_id, payload_json FROM session_transcript_events WHERE seq < ?1",
            [cutoff],
        )?;
        let deleted = tx.execute("DELETE FROM events WHERE seq < ?1", params![cutoff])?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('min_retained_seq', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![new_min_retained_seq.to_string()],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Returns durable sequenced events for `thread_id` strictly after `after_seq`, bounded by `limit`.
    pub fn list_thread_events(
        &self,
        thread_id: &ThreadId,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, StoreError> {
        let after_i64 = to_i64(after_seq)?;
        let limit_i64 = i64::try_from(limit).map_err(|_| StoreError::IntegerOverflow)?;
        let mut stmt = self.conn.prepare(
            "SELECT seq, event_log_id, payload_json
             FROM events
             WHERE event_log_id = ?1 AND thread_id = ?2 AND seq > ?3
             ORDER BY seq ASC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![
                self.event_log_id.as_str(),
                thread_id.as_str(),
                after_i64,
                limit_i64
            ],
            |row| {
                let seq: i64 = row.get(0)?;
                let log_id: String = row.get(1)?;
                let payload_json: String = row.get(2)?;
                Ok((seq, log_id, payload_json))
            },
        )?;
        decode_event_rows(rows)
    }

    /// Loads all persisted turns for `thread_id` ordered by `started_at_ms, id`.
    pub fn list_turns(&self, thread_id: &ThreadId) -> Result<Vec<Turn>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM turns WHERE thread_id = ?1 ORDER BY started_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![thread_id.as_str()], |row| row.get::<_, String>(0))?;
        let mut turns = Vec::new();
        for row in rows {
            let json = row?;
            turns.push(serde_json::from_str(&json)?);
        }
        Ok(turns)
    }

    /// Appends a standalone context edit row (including optional `branch_id`) inside a transaction
    /// without touching historical `events` rows.
    pub fn append_branched_context_edit(&mut self, edit: &ContextEdit) -> Result<(), StoreError> {
        let created = to_i64(edit.created_at_ms)?;
        let op_str = match edit.op {
            ContextEditOp::Omit => "omit",
            ContextEditOp::Replace => "replace",
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO context_edits(edit_id, thread_id, branch_id, target_item_id, op, replacement_text, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                edit.edit_id,
                edit.thread_id.as_str(),
                edit.branch_id,
                edit.target_item_id,
                op_str,
                edit.replacement_text,
                created,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists partial/secondary index definitions in `sqlite_master` (diagnostic & test helper).
    pub fn list_index_sql(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn load_domain_snapshot_inner(
        &self,
        include_turns_for_thread: Option<&ThreadId>,
    ) -> Result<DomainSnapshot, StoreError> {
        let mut snapshot = DomainSnapshot::default();
        for project in load_json_rows::<Project>(
            &self.conn,
            "SELECT payload_json FROM projects ORDER BY created_at_ms ASC, id ASC",
        )? {
            snapshot.projects.insert(project.id.clone(), project);
        }
        for workspace in load_json_rows::<Workspace>(
            &self.conn,
            "SELECT payload_json FROM workspaces ORDER BY created_at_ms ASC, id ASC",
        )? {
            snapshot.workspaces.insert(workspace.id.clone(), workspace);
        }
        for thread in load_json_rows::<Thread>(
            &self.conn,
            "SELECT payload_json FROM threads ORDER BY created_at_ms ASC, id ASC",
        )? {
            snapshot.threads.insert(thread.id.clone(), thread);
        }
        for approval in load_json_rows::<ApprovalRequest>(
            &self.conn,
            "SELECT payload_json FROM approvals ORDER BY created_at_ms ASC, id ASC",
        )? {
            snapshot.approvals.insert(approval.id.clone(), approval);
        }
        // Only deserialize active / checkpoint-holding turns on the hot path; targeted
        // commands (fork/revert) opt in to loading all turns for one specific thread.
        let turns = if let Some(tid) = include_turns_for_thread {
            let mut stmt = self.conn.prepare(
                "SELECT payload_json FROM turns
                 WHERE status IN ('running', 'awaiting_checkpoint', 'checkpoint_failed')
                    OR thread_id = ?1
                 ORDER BY started_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![tid.as_str()], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                let json = row?;
                out.push(serde_json::from_str::<Turn>(&json)?);
            }
            out
        } else {
            load_json_rows::<Turn>(
                &self.conn,
                "SELECT payload_json FROM turns
                 WHERE status IN ('running', 'awaiting_checkpoint', 'checkpoint_failed')
                 ORDER BY started_at_ms ASC, id ASC",
            )?
        };
        for turn in turns {
            if turn.status.holds_checkpoint_barrier() {
                snapshot.pending_checkpoints.insert(turn.thread_id.clone());
            }
            snapshot.turns.insert(turn.id.clone(), turn);
        }
        Ok(snapshot)
    }

    fn commit_decision_inner(
        &mut self,
        request: CommitRequest,
        complete_outbox_id: Option<i64>,
        touched_files: Option<(&ThreadId, &TurnId, &[String])>,
    ) -> Result<CommitOutcome, StoreError> {
        let now_i64 = to_i64(request.now_ms)?;
        let touches = crate::memory::checkpoint_touches(&self.conn, &request.decision.events);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Check command_receipts first: replay Completed, upgrade matching InFlight, reject conflicts.
        let upgrade_in_flight = match check_receipt_for_commit(
            &tx,
            request.decision.command_id.as_str(),
            request.decision.method,
            &request.payload_sha256,
        )? {
            ReceiptCommitAction::ReplayCompleted(existing_response) => {
                if let Some(outbox_id) = complete_outbox_id {
                    complete_claimed_outbox(&tx, outbox_id, now_i64)?;
                }
                tx.commit()?;
                return Ok(CommitOutcome {
                    replayed: true,
                    response_json: existing_response,
                    committed_events: Vec::new(),
                    enqueued_outbox_ids: Vec::new(),
                });
            }
            ReceiptCommitAction::UpgradeInFlight => true,
            ReceiptCommitAction::InsertNew => false,
        };

        // 2. Insert or atomically finalize the command_receipts row.
        if upgrade_in_flight {
            tx.execute(
                "UPDATE command_receipts
                 SET status = 'completed', response_json = ?1, updated_at_ms = ?2, committed_at_ms = ?2
                 WHERE command_id = ?3 AND status = 'in_flight'",
                params![
                    request.response_json,
                    now_i64,
                    request.decision.command_id.as_str(),
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO command_receipts(
                    command_id, method, payload_sha256, status, response_json,
                    intermediate_json, error_json, created_at_ms, updated_at_ms, committed_at_ms
                 ) VALUES (?1, ?2, ?3, 'completed', ?4, NULL, NULL, ?5, ?5, ?5)",
                params![
                    request.decision.command_id.as_str(),
                    request.decision.method,
                    request.payload_sha256,
                    request.response_json,
                    now_i64,
                ],
            )?;
        }

        // 3. Append DomainEvent rows with strictly monotonic seq + update projections & FTS5.
        let mut committed_events = Vec::with_capacity(request.decision.events.len());
        let cmd_id_str = Some(request.decision.command_id.as_str());
        for event in request.decision.events {
            let envelope =
                append_event_and_project(&tx, &self.event_log_id, cmd_id_str, event, now_i64)?;
            committed_events.push(envelope);
        }

        for touch in touches? {
            touch.record(&tx)?;
        }

        // 4. Enqueue outbox_effects (and persist turn cancel intent / checkpoint retry resets atomically).
        let mut enqueued_outbox_ids = Vec::with_capacity(request.decision.effects.len());
        for effect in request.decision.effects {
            match &effect.payload {
                OutboxEffectPayload::InterruptTurn {
                    turn_id: Some(tid),
                    requested_at_ms,
                    ..
                } => {
                    mark_turn_cancel_requested_in_tx(&tx, tid, *requested_at_ms)?;
                }
                OutboxEffectPayload::CaptureCheckpoint { turn_id, .. } => {
                    reset_failed_checkpoint_turn_in_tx(&tx, turn_id)?;
                }
                _ => {}
            }
            let outbox_id = enqueue_outbox_in_tx(&tx, &effect, now_i64)?;
            enqueued_outbox_ids.push(outbox_id);
        }

        // 5. Atomically mark the triggering claimed outbox effect completed in the same tx.
        if let Some(outbox_id) = complete_outbox_id {
            let updated = complete_claimed_outbox(&tx, outbox_id, now_i64)?;
            if updated == 0 {
                return Err(StoreError::OutboxNotFound);
            }
        }

        // 6. Atomically record imported/explicit touched-file index rows in the same tx.
        if let Some((thread_id, turn_id, paths)) = touched_files
            && !paths.is_empty()
        {
            crate::memory::record_paths(&tx, thread_id, turn_id, paths, None, request.now_ms)?;
        }

        tx.commit()?;

        Ok(CommitOutcome {
            replayed: false,
            response_json: request.response_json,
            committed_events,
            enqueued_outbox_ids,
        })
    }
}

impl EventSink for SqliteEventStore {
    fn event_log_id(&self) -> &EventLogId {
        &self.event_log_id
    }

    fn latest_seq(&self) -> Result<u64, StoreError> {
        let max_seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM events WHERE event_log_id = ?1",
            params![self.event_log_id.as_str()],
            |row| row.get(0),
        )?;
        from_i64(max_seq)
    }

    fn lookup_receipt(
        &self,
        command_id: &CommandId,
    ) -> Result<Option<CommandReceiptRecord>, StoreError> {
        lookup_receipt_on_conn(&self.conn, command_id.as_str())
    }

    fn reserve_command(
        &mut self,
        command_id: &CommandId,
        method: &str,
        payload_sha256: &str,
        now_ms: u64,
    ) -> Result<CommandReservationOutcome, StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(existing) = lookup_receipt_in_tx(&tx, command_id.as_str())? {
            if !existing.matches_payload(method, payload_sha256) {
                return Err(StoreError::IdempotencyConflict);
            }
            let outcome = match existing.status {
                CommandReceiptStatus::Completed => CommandReservationOutcome::AlreadyCompleted {
                    response_json: existing.response_json.unwrap_or_default(),
                },
                CommandReceiptStatus::InFlight => CommandReservationOutcome::AlreadyInFlight {
                    intermediate_json: existing.intermediate_json,
                },
                CommandReceiptStatus::Failed => CommandReservationOutcome::AlreadyFailed {
                    error_json: existing.error_json,
                },
            };
            tx.commit()?;
            return Ok(outcome);
        }

        tx.execute(
            "INSERT INTO command_receipts(
                command_id, method, payload_sha256, status, response_json,
                intermediate_json, error_json, created_at_ms, updated_at_ms, committed_at_ms
             ) VALUES (?1, ?2, ?3, 'in_flight', NULL, NULL, NULL, ?4, ?4, NULL)",
            params![command_id.as_str(), method, payload_sha256, now_i64],
        )?;
        tx.commit()?;
        Ok(CommandReservationOutcome::Reserved)
    }

    fn update_reservation_intermediate(
        &mut self,
        command_id: &CommandId,
        intermediate_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET intermediate_json = ?1, updated_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![intermediate_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn complete_reservation(
        &mut self,
        command_id: &CommandId,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET status = 'completed', response_json = ?1, updated_at_ms = ?2, committed_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![response_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn fail_reservation(
        &mut self,
        command_id: &CommandId,
        error_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET status = 'failed', error_json = ?1, updated_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![error_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn reconcile_startup(&mut self, now_ms: u64) -> Result<StartupReconciliation, StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let retired_provider_outbox_ids = retire_lane_outbox_in_tx(&tx, "provider_turn", now_i64)?;
        let retired_cancel_outbox_ids = retire_lane_outbox_in_tx(&tx, "cancel", now_i64)?;
        let reset_checkpoint_outbox_ids = recover_checkpoint_outbox_in_tx(&tx, now_i64)?;

        let mut committed_events = Vec::new();
        let interrupted_turn_ids = interrupt_orphaned_turns_in_tx(
            &tx,
            &self.event_log_id,
            now_ms,
            now_i64,
            &mut committed_events,
        )?;
        settle_orphaned_threads_in_tx(
            &tx,
            &self.event_log_id,
            now_ms,
            now_i64,
            &mut committed_events,
        )?;
        let failed_abandoned_commands =
            fail_abandoned_in_flight_without_intermediate_in_tx(&tx, now_ms, now_i64)?;
        let recoverable_in_flight_commands = list_in_flight_receipts_in_tx(&tx)?;
        let closed_orphaned_pty_sessions = tx.execute(
            "UPDATE pty_sessions
             SET closed = 1,
                 updated_at_ms = MAX(updated_at_ms, ?1),
                 closed_at_ms = COALESCE(closed_at_ms, ?1)
             WHERE closed = 0",
            params![now_i64],
        )?;

        tx.commit()?;

        Ok(StartupReconciliation {
            retired_provider_outbox_ids,
            retired_cancel_outbox_ids,
            reset_checkpoint_outbox_ids,
            interrupted_turn_ids,
            committed_events,
            failed_abandoned_commands,
            recoverable_in_flight_commands,
            closed_orphaned_pty_sessions,
        })
    }

    fn commit_decision_with_outbox_ack(
        &mut self,
        request: CommitRequest,
        complete_outbox_id: Option<i64>,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_decision_inner(request, complete_outbox_id, None)
    }

    fn commit_decision_with_touched_files(
        &mut self,
        request: CommitRequest,
        touched_files: Option<(&ThreadId, &TurnId, &[String])>,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_decision_inner(request, None, touched_files)
    }

    fn list_thread_events_page(
        &self,
        thread_id: &ThreadId,
        cursor: ThreadEventCursor,
        limit: usize,
    ) -> Result<ThreadEventPage, StoreError> {
        let fetch_limit = limit.saturating_add(1);
        let fetch_limit_i64 =
            i64::try_from(fetch_limit).map_err(|_| StoreError::IntegerOverflow)?;

        let mut events = match cursor {
            ThreadEventCursor::Tail => {
                let mut stmt = self.conn.prepare(
                    "SELECT seq, event_log_id, payload_json
                     FROM events
                     WHERE event_log_id = ?1 AND thread_id = ?2
                     ORDER BY seq DESC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(
                    params![
                        self.event_log_id.as_str(),
                        thread_id.as_str(),
                        fetch_limit_i64
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?;
                decode_event_rows(rows)?
            }
            ThreadEventCursor::Before(before_seq) => {
                let before_i64 = to_i64(before_seq)?;
                let mut stmt = self.conn.prepare(
                    "SELECT seq, event_log_id, payload_json
                     FROM events
                     WHERE event_log_id = ?1 AND thread_id = ?2 AND seq < ?3
                     ORDER BY seq DESC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(
                    params![
                        self.event_log_id.as_str(),
                        thread_id.as_str(),
                        before_i64,
                        fetch_limit_i64
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?;
                decode_event_rows(rows)?
            }
            ThreadEventCursor::After(after_seq) => {
                let after_i64 = to_i64(after_seq)?;
                let mut stmt = self.conn.prepare(
                    "SELECT seq, event_log_id, payload_json
                     FROM events
                     WHERE event_log_id = ?1 AND thread_id = ?2 AND seq > ?3
                     ORDER BY seq ASC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(
                    params![
                        self.event_log_id.as_str(),
                        thread_id.as_str(),
                        after_i64,
                        fetch_limit_i64
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?;
                decode_event_rows(rows)?
            }
        };

        let has_more = events.len() > limit;
        events.truncate(limit);
        if matches!(
            cursor,
            ThreadEventCursor::Tail | ThreadEventCursor::Before(_)
        ) {
            events.reverse();
        }
        let oldest_seq = events.first().map(|e| e.seq);
        let newest_seq = events.last().map(|e| e.seq);

        Ok(ThreadEventPage {
            events,
            oldest_seq,
            newest_seq,
            has_more,
        })
    }

    fn is_turn_cancelled(&self, turn_id: &TurnId) -> Result<bool, StoreError> {
        let raw: Option<Option<i64>> = self
            .conn
            .query_row(
                "SELECT cancel_requested_at_ms FROM turns WHERE id = ?1",
                params![turn_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(matches!(raw, Some(Some(_))))
    }

    fn set_turn_start_ref(&mut self, turn_id: &TurnId, start_ref: &str) -> Result<(), StoreError> {
        let trimmed = start_ref.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidState("start_ref must not be empty"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut turn) = load_turn_in_tx(&tx, turn_id)? else {
            return Err(StoreError::InvalidState("turn not found for start_ref"));
        };
        turn.start_ref = Some(trimmed.to_owned());
        upsert_turn(&tx, &turn)?;
        tx.commit()?;
        Ok(())
    }

    fn set_thread_native_session_id(
        &mut self,
        thread_id: &ThreadId,
        native_session_id: &str,
    ) -> Result<(), StoreError> {
        let trimmed = native_session_id.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut thread) = load_thread_in_tx(&tx, thread_id)? else {
            return Err(StoreError::InvalidState(
                "thread not found for native_session_id",
            ));
        };
        if thread.native_session_id.as_deref() == Some(trimmed) {
            tx.commit()?;
            return Ok(());
        }
        thread.native_session_id = Some(trimmed.to_owned());
        upsert_thread(&tx, &thread)?;
        tx.commit()?;
        Ok(())
    }

    fn clear_thread_native_session_id(&mut self, thread_id: &ThreadId) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut thread) = load_thread_in_tx(&tx, thread_id)? else {
            return Err(StoreError::InvalidState(
                "thread not found for clearing native_session_id",
            ));
        };
        if thread.native_session_id.is_none() {
            tx.commit()?;
            return Ok(());
        }
        thread.native_session_id = None;
        upsert_thread(&tx, &thread)?;
        tx.commit()?;
        Ok(())
    }

    fn get_workspace_trust_grant(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<(String, u64)>, StoreError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT config_digest, granted_at_ms FROM workspace_trust_grants WHERE workspace_id = ?1",
                params![workspace_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(digest, ts)| Ok((digest, from_i64(ts)?)))
            .transpose()
    }

    fn set_workspace_trust_grant(
        &mut self,
        workspace_id: &WorkspaceId,
        config_digest: &str,
        granted_at_ms: u64,
    ) -> Result<(), StoreError> {
        let granted_i64 = to_i64(granted_at_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO workspace_trust_grants(workspace_id, config_digest, granted_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(workspace_id) DO UPDATE SET
               config_digest = excluded.config_digest,
               granted_at_ms = excluded.granted_at_ms",
            params![workspace_id.as_str(), config_digest, granted_i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn complete_workspace_trust_grant(
        &mut self,
        command_id: &CommandId,
        workspace_id: &WorkspaceId,
        config_digest: &str,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO workspace_trust_grants(workspace_id, config_digest, granted_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(workspace_id) DO UPDATE SET
               config_digest = excluded.config_digest,
               granted_at_ms = excluded.granted_at_ms",
            params![workspace_id.as_str(), config_digest, now_i64],
        )?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET status = 'completed', response_json = ?1, updated_at_ms = ?2, committed_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![response_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn complete_pty_open_reservation(
        &mut self,
        command_id: &CommandId,
        response_json: &str,
        session: &PersistedPtySession,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let created_i64 = to_i64(session.created_at_ms)?;
        let updated_i64 = to_i64(session.updated_at_ms)?;
        let closed_at_i64 = session.closed_at_ms.map(to_i64).transpose()?;
        let closed_flag = i64::from(session.closed);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO pty_sessions (
                pty_id, workspace_id, thread_id, purpose, cols, rows, resize_seq,
                closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11)",
            params![
                session.pty_id.as_str(),
                session.workspace_id.as_str(),
                session.thread_id.as_ref().map(ThreadId::as_str),
                pty_purpose_to_str(session.purpose),
                i64::from(session.cols),
                i64::from(session.rows),
                closed_flag,
                session.exit_code,
                created_i64,
                updated_i64,
                closed_at_i64,
            ],
        )?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET status = 'completed', response_json = ?1, updated_at_ms = ?2, committed_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![response_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn complete_pty_close_reservation(
        &mut self,
        command_id: &CommandId,
        pty_id: &PtyId,
        dims_with_seq: Option<(u16, u16, u64)>,
        exit_code: Option<i32>,
        response_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let (cols_opt, rows_opt, seq_opt) = match dims_with_seq {
            Some((c, r, s)) => (Some(i64::from(c)), Some(i64::from(r)), Some(to_i64(s)?)),
            None => (None, None, None),
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE pty_sessions
             SET cols = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?1 ELSE cols END,
                 rows = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?2 ELSE rows END,
                 resize_seq = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?3 ELSE resize_seq END,
                 closed = 1,
                 exit_code = COALESCE(?4, exit_code),
                 updated_at_ms = MAX(updated_at_ms, ?5),
                 closed_at_ms = COALESCE(closed_at_ms, ?5)
             WHERE pty_id = ?6",
            params![
                cols_opt,
                rows_opt,
                seq_opt,
                exit_code,
                now_i64,
                pty_id.as_str()
            ],
        )?;
        let updated = tx.execute(
            "UPDATE command_receipts
             SET status = 'completed', response_json = ?1, updated_at_ms = ?2, committed_at_ms = ?2
             WHERE command_id = ?3 AND status = 'in_flight'",
            params![response_json, now_i64, command_id.as_str()],
        )?;
        if updated == 0 {
            return Err(StoreError::ReservationNotFound);
        }
        tx.commit()?;
        Ok(())
    }

    fn mark_pty_session_closed(
        &mut self,
        pty_id: &PtyId,
        dims_with_seq: Option<(u16, u16, u64)>,
        exit_code: Option<i32>,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let (cols_opt, rows_opt, seq_opt) = match dims_with_seq {
            Some((c, r, s)) => (Some(i64::from(c)), Some(i64::from(r)), Some(to_i64(s)?)),
            None => (None, None, None),
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE pty_sessions
             SET cols = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?1 ELSE cols END,
                 rows = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?2 ELSE rows END,
                 resize_seq = CASE WHEN closed = 0 AND ?3 IS NOT NULL AND resize_seq < ?3 THEN ?3 ELSE resize_seq END,
                 closed = 1,
                 exit_code = COALESCE(?4, exit_code),
                 updated_at_ms = MAX(updated_at_ms, ?5),
                 closed_at_ms = COALESCE(closed_at_ms, ?5)
             WHERE pty_id = ?6",
            params![
                cols_opt,
                rows_opt,
                seq_opt,
                exit_code,
                now_i64,
                pty_id.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(updated > 0)
    }

    fn update_pty_session_dimensions(
        &mut self,
        pty_id: &PtyId,
        cols: u16,
        rows: u16,
        resize_seq: u64,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let seq_i64 = to_i64(resize_seq)?;
        self.conn.execute(
            "UPDATE pty_sessions
             SET cols = ?1, rows = ?2, resize_seq = ?3, updated_at_ms = MAX(updated_at_ms, ?4)
             WHERE pty_id = ?5 AND closed = 0 AND resize_seq < ?3",
            params![
                i64::from(cols),
                i64::from(rows),
                seq_i64,
                now_i64,
                pty_id.as_str(),
            ],
        )?;
        Ok(())
    }

    fn get_pty_session(&self, pty_id: &PtyId) -> Result<Option<PersistedPtySession>, StoreError> {
        self.conn
            .query_row(
                "SELECT pty_id, workspace_id, thread_id, purpose, cols, rows,
                        closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
                 FROM pty_sessions
                 WHERE pty_id = ?1",
                params![pty_id.as_str()],
                read_persisted_pty_session_row,
            )
            .optional()?
            .transpose()
    }

    fn list_pty_sessions(
        &self,
        workspace_id: Option<&WorkspaceId>,
        closed_limit: usize,
    ) -> Result<Vec<PersistedPtySession>, StoreError> {
        let limit_i64 = i64::try_from(closed_limit).unwrap_or(i64::MAX);
        let mut out = Vec::new();
        if let Some(ws) = workspace_id {
            let mut open_stmt = self.conn.prepare(
                "SELECT pty_id, workspace_id, thread_id, purpose, cols, rows,
                        closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
                 FROM pty_sessions
                 WHERE workspace_id = ?1 AND closed = 0
                 ORDER BY pty_id ASC",
            )?;
            for row in open_stmt.query_map(params![ws.as_str()], read_persisted_pty_session_row)? {
                out.push(row??);
            }
            let mut closed_stmt = self.conn.prepare(
                "SELECT pty_id, workspace_id, thread_id, purpose, cols, rows,
                        closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
                 FROM pty_sessions
                 WHERE workspace_id = ?1 AND closed = 1
                 ORDER BY updated_at_ms DESC, pty_id DESC
                 LIMIT ?2",
            )?;
            for row in closed_stmt.query_map(
                params![ws.as_str(), limit_i64],
                read_persisted_pty_session_row,
            )? {
                out.push(row??);
            }
        } else {
            let mut open_stmt = self.conn.prepare(
                "SELECT pty_id, workspace_id, thread_id, purpose, cols, rows,
                        closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
                 FROM pty_sessions
                 WHERE closed = 0
                 ORDER BY pty_id ASC",
            )?;
            for row in open_stmt.query_map([], read_persisted_pty_session_row)? {
                out.push(row??);
            }
            let mut closed_stmt = self.conn.prepare(
                "SELECT pty_id, workspace_id, thread_id, purpose, cols, rows,
                        closed, exit_code, created_at_ms, updated_at_ms, closed_at_ms
                 FROM pty_sessions
                 WHERE closed = 1
                 ORDER BY updated_at_ms DESC, pty_id DESC
                 LIMIT ?1",
            )?;
            for row in closed_stmt.query_map(params![limit_i64], read_persisted_pty_session_row)? {
                out.push(row??);
            }
        }
        Ok(out)
    }

    fn get_turn_for_thread(
        &self,
        thread_id: &ThreadId,
        turn_id: &TurnId,
    ) -> Result<Option<TurnRecord>, StoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM turns WHERE id = ?1 AND thread_id = ?2",
                params![turn_id.as_str(), thread_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(StoreError::from)
    }

    fn rotate_event_log_id(&mut self) -> Result<EventLogId, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut next_log_id = generate_event_log_id()?;
        while next_log_id == self.event_log_id {
            next_log_id = generate_event_log_id()?;
        }
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('event_log_id', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![next_log_id.as_str()],
        )?;
        tx.execute(
            "UPDATE events SET event_log_id = ?1",
            params![next_log_id.as_str()],
        )?;
        tx.commit()?;
        self.event_log_id = next_log_id.clone();
        Ok(next_log_id)
    }

    fn replay(
        &self,
        last_seq: Option<u64>,
        event_log_id: Option<&EventLogId>,
        thread_id: Option<&ThreadId>,
    ) -> Result<ReplayResult, StoreError> {
        let (Some(last_seq), Some(client_log_id)) = (last_seq, event_log_id) else {
            return Ok(ReplayResult::SnapshotRequired {
                reason: SnapshotReason::MissingCursor,
            });
        };

        if client_log_id != &self.event_log_id {
            return Ok(ReplayResult::SnapshotRequired {
                reason: SnapshotReason::EventLogMismatch,
            });
        }

        let latest_seq = self.latest_seq()?;
        if last_seq > latest_seq {
            return Ok(ReplayResult::SnapshotRequired {
                reason: SnapshotReason::CursorAheadOfLog,
            });
        }

        let min_retained = self.min_retained_seq()?;
        if last_seq < min_retained.saturating_sub(1)
            || latest_seq.saturating_sub(last_seq) > self.max_replay_gap
        {
            return Ok(ReplayResult::SnapshotRequired {
                reason: SnapshotReason::ReplayGapExceeded,
            });
        }

        let last_seq_i64 = to_i64(last_seq)?;
        let events = if let Some(tid) = thread_id {
            let mut stmt = self.conn.prepare(
                "SELECT seq, event_log_id, payload_json
                 FROM events
                 WHERE event_log_id = ?1
                   AND seq > ?2
                   AND (thread_id IS NULL OR thread_id = ?3)
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![self.event_log_id.as_str(), last_seq_i64, tid.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )?;
            decode_event_rows(rows)?
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT seq, event_log_id, payload_json
                 FROM events
                 WHERE event_log_id = ?1 AND seq > ?2
                 ORDER BY seq ASC",
            )?;
            let rows =
                stmt.query_map(params![self.event_log_id.as_str(), last_seq_i64], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?;
            decode_event_rows(rows)?
        };

        Ok(ReplayResult::Delta(events))
    }

    fn load_snapshot(&self) -> Result<StoredSnapshot, StoreError> {
        let latest_seq = self.latest_seq()?;
        let projects = load_json_rows::<Project>(
            &self.conn,
            "SELECT payload_json FROM projects ORDER BY created_at_ms ASC, id ASC",
        )?;
        let workspaces = load_json_rows::<Workspace>(
            &self.conn,
            "SELECT payload_json FROM workspaces ORDER BY created_at_ms ASC, id ASC",
        )?;
        let threads = load_json_rows::<Thread>(
            &self.conn,
            "SELECT payload_json FROM threads ORDER BY updated_at_ms DESC, id ASC",
        )?;
        let approvals = load_json_rows::<ApprovalRequest>(
            &self.conn,
            "SELECT payload_json FROM approvals ORDER BY created_at_ms ASC, id ASC",
        )?;

        Ok(StoredSnapshot {
            event_log_id: self.event_log_id.clone(),
            latest_seq,
            projects,
            workspaces,
            threads,
            approvals,
        })
    }

    fn load_domain_snapshot(&self) -> Result<DomainSnapshot, StoreError> {
        self.load_domain_snapshot_inner(None)
    }

    fn load_domain_snapshot_with_thread_turns(
        &self,
        thread_id: &ThreadId,
    ) -> Result<DomainSnapshot, StoreError> {
        self.load_domain_snapshot_inner(Some(thread_id))
    }

    fn claim_next_outbox(
        &mut self,
        lane: OutboxLane,
        now_ms: u64,
    ) -> Result<Option<OutboxRecord>, StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let candidate: Option<(i64, String, Option<String>, i64, String, i64)> = tx
            .query_row(
                "SELECT o.id, o.lane, o.thread_id, o.thread_seq, o.payload_json, o.created_at_ms
                 FROM outbox_effects o
                 WHERE o.lane = ?1
                   AND o.status = 'pending'
                   AND (
                     o.thread_id IS NULL
                     OR (
                       o.lane = 'provider_turn'
                       AND json_extract(o.payload_json, '$.effect') IN ('steer_turn', 'forward_approval_resolution')
                     )
                     OR NOT EXISTS (
                       SELECT 1 FROM outbox_effects active
                       WHERE active.lane = o.lane
                         AND active.thread_id = o.thread_id
                         AND active.status = 'claimed'
                         AND (
                           o.lane != 'provider_turn'
                           OR json_extract(active.payload_json, '$.effect') = 'start_turn'
                         )
                     )
                   )
                 ORDER BY o.id ASC
                 LIMIT 1",
                params![lane.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((id, lane_str, thread_id_opt, thread_seq, payload_json, created_at_i64)) =
            candidate
        else {
            tx.commit()?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE outbox_effects
             SET status = 'claimed', claimed_at_ms = ?1
             WHERE id = ?2 AND status = 'pending'",
            params![now_i64, id],
        )?;
        tx.commit()?;

        let parsed_lane = OutboxLane::parse(&lane_str)
            .ok_or(StoreError::InvalidState("unknown outbox lane value"))?;
        let thread_id = thread_id_opt.map(ThreadId::new).transpose()?;
        let payload: OutboxEffectPayload = serde_json::from_str(&payload_json)?;

        Ok(Some(OutboxRecord {
            id,
            lane: parsed_lane,
            thread_id,
            thread_seq,
            status: OutboxStatus::Claimed,
            payload,
            created_at_ms: from_i64(created_at_i64)?,
        }))
    }

    fn complete_outbox(&mut self, outbox_id: i64, now_ms: u64) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let updated = complete_claimed_outbox(&self.conn, outbox_id, now_i64)?;
        if updated == 0 {
            return Err(StoreError::OutboxNotFound);
        }
        Ok(())
    }

    fn fail_outbox(&mut self, outbox_id: i64, now_ms: u64) -> Result<(), StoreError> {
        let now_i64 = to_i64(now_ms)?;
        let updated = self.conn.execute(
            "UPDATE outbox_effects
             SET status = 'failed', completed_at_ms = ?1
             WHERE id = ?2 AND status = 'claimed'",
            params![now_i64, outbox_id],
        )?;
        if updated == 0 {
            return Err(StoreError::OutboxNotFound);
        }
        Ok(())
    }

    fn list_context_edits(&self, thread_id: &ThreadId) -> Result<Vec<ContextEdit>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT edit_id, thread_id, branch_id, target_item_id, op, replacement_text, created_at_ms
             FROM context_edits
             WHERE thread_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![thread_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;

        let mut edits = Vec::new();
        for row in rows {
            let (edit_id, tid, branch_id, target_item_id, op_str, replacement_text, created_i64) =
                row?;
            let op = match op_str.as_str() {
                "omit" => ContextEditOp::Omit,
                "replace" => ContextEditOp::Replace,
                _ => return Err(StoreError::InvalidState("unknown context_edit op")),
            };
            edits.push(ContextEdit {
                edit_id,
                thread_id: ThreadId::new(tid)?,
                branch_id,
                target_item_id,
                op,
                replacement_text,
                created_at_ms: from_i64(created_i64)?,
            });
        }
        Ok(edits)
    }

    fn search_threads(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ThreadSearchHit>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let Some(fts_query) = sanitize_fts5_query(query) else {
            return Ok(Vec::new());
        };
        let limit_i64 = i64::try_from(limit).map_err(|_| StoreError::IntegerOverflow)?;
        let table = if has_legacy_fts(&self.conn)? {
            "thread_search"
        } else {
            "thread_fts"
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT thread_id, project_id, title, snippet({table}, 3, '[', ']', '...', 12)
             FROM {table}
             WHERE {table} MATCH ?1
             ORDER BY bm25({table}), thread_id ASC
             LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![fts_query, limit_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;

        let mut hits = Vec::new();
        for row in rows {
            let (tid, pid, title, snippet) = row?;
            hits.push(ThreadSearchHit {
                thread_id: ThreadId::new(tid)?,
                project_id: ProjectId::new(pid)?,
                title,
                snippet,
            });
        }
        Ok(hits)
    }
}

/// Sanitizes arbitrary user search input into a safe `SQLite` FTS5 `MATCH` expression.
///
/// Splits on whitespace (treating embedded NUL bytes as whitespace), drops terms containing no
/// alphanumeric characters (such as `""`, `---`, or stray punctuation), escapes embedded double
/// quotes as `""`, and wraps each term in FTS5 double quotes so punctuation, hyphens, colons,
/// unmatched quotes, and boolean keywords (`AND`, `OR`, `NOT`, `NEAR`) are matched literally
/// without ever failing with `fts5: syntax error`.
///
/// Returns `None` for empty input or more than 1024 bytes, 32 terms or 128 bytes per term.
pub fn sanitize_fts5_query(query: &str) -> Option<String> {
    if query.len() > 1024 {
        return None;
    }
    let mut terms = Vec::new();
    for raw in query.split(|c: char| c.is_whitespace() || c == '\0') {
        if raw.len() > 128 {
            return None;
        }
        if !raw.chars().any(char::is_alphanumeric) {
            continue;
        }
        if terms.len() == 32 {
            return None;
        }
        let escaped = raw.replace('"', "\"\"");
        terms.push(format!("\"{escaped}\""));
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

enum ReceiptCommitAction {
    InsertNew,
    UpgradeInFlight,
    ReplayCompleted(String),
}

fn check_receipt_for_commit(
    tx: &Transaction<'_>,
    command_id: &str,
    method: &str,
    payload_sha256: &str,
) -> Result<ReceiptCommitAction, StoreError> {
    let Some(existing) = lookup_receipt_in_tx(tx, command_id)? else {
        return Ok(ReceiptCommitAction::InsertNew);
    };
    if !existing.matches_payload(method, payload_sha256) {
        return Err(StoreError::IdempotencyConflict);
    }
    match existing.status {
        CommandReceiptStatus::Completed => Ok(ReceiptCommitAction::ReplayCompleted(
            existing.response_json.unwrap_or_default(),
        )),
        CommandReceiptStatus::InFlight => Ok(ReceiptCommitAction::UpgradeInFlight),
        CommandReceiptStatus::Failed => Err(StoreError::CommandPreviouslyFailed),
    }
}

fn decode_receipt_row(row: &rusqlite::Row<'_>) -> Result<CommandReceiptRecord, StoreError> {
    let command_id_str: String = row.get(0)?;
    let method: String = row.get(1)?;
    let payload_sha256: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let response_json: Option<String> = row.get(4)?;
    let intermediate_json: Option<String> = row.get(5)?;
    let error_json: Option<String> = row.get(6)?;
    let created_i64: i64 = row.get(7)?;
    let updated_i64: i64 = row.get(8)?;
    let committed_opt: Option<i64> = row.get(9)?;
    Ok(CommandReceiptRecord {
        command_id: CommandId::new(command_id_str)?,
        method,
        payload_sha256,
        status: CommandReceiptStatus::parse(&status_str)?,
        response_json,
        intermediate_json,
        error_json,
        created_at_ms: from_i64(created_i64)?,
        updated_at_ms: from_i64(updated_i64)?,
        committed_at_ms: committed_opt.map(from_i64).transpose()?,
    })
}

const SELECT_RECEIPT_SQL: &str = "SELECT command_id, method, payload_sha256, status, response_json,
            intermediate_json, error_json, created_at_ms, updated_at_ms, committed_at_ms
     FROM command_receipts
     WHERE command_id = ?1";

fn lookup_receipt_on_conn(
    conn: &Connection,
    command_id: &str,
) -> Result<Option<CommandReceiptRecord>, StoreError> {
    let mut stmt = conn.prepare(SELECT_RECEIPT_SQL)?;
    let mut rows = stmt.query(params![command_id])?;
    rows.next()?.map(|r| decode_receipt_row(r)).transpose()
}

fn lookup_receipt_in_tx(
    tx: &Transaction<'_>,
    command_id: &str,
) -> Result<Option<CommandReceiptRecord>, StoreError> {
    let mut stmt = tx.prepare(SELECT_RECEIPT_SQL)?;
    let mut rows = stmt.query(params![command_id])?;
    rows.next()?.map(|r| decode_receipt_row(r)).transpose()
}

fn fail_abandoned_in_flight_without_intermediate_in_tx(
    tx: &Transaction<'_>,
    now_ms: u64,
    now_i64: i64,
) -> Result<Vec<CommandReceiptRecord>, StoreError> {
    let mut records = {
        let mut stmt = tx.prepare(
            "SELECT command_id, method, payload_sha256, status, response_json,
                    intermediate_json, error_json, created_at_ms, updated_at_ms, committed_at_ms
             FROM command_receipts
             WHERE status = 'in_flight'
               AND (intermediate_json IS NULL OR TRIM(intermediate_json) = '')
             ORDER BY created_at_ms ASC, command_id ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(decode_receipt_row(row)?);
        }
        out
    };

    if !records.is_empty() {
        tx.execute(
            "UPDATE command_receipts
             SET status = 'failed', error_json = ?1, updated_at_ms = ?2
             WHERE status = 'in_flight'
               AND (intermediate_json IS NULL OR TRIM(intermediate_json) = '')",
            params![ABANDONED_IN_FLIGHT_ERROR_JSON, now_i64],
        )?;
        for rec in &mut records {
            rec.status = CommandReceiptStatus::Failed;
            rec.error_json = Some(ABANDONED_IN_FLIGHT_ERROR_JSON.to_owned());
            rec.updated_at_ms = now_ms;
        }
    }
    Ok(records)
}

fn list_in_flight_receipts_in_tx(
    tx: &Transaction<'_>,
) -> Result<Vec<CommandReceiptRecord>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT command_id, method, payload_sha256, status, response_json,
                intermediate_json, error_json, created_at_ms, updated_at_ms, committed_at_ms
         FROM command_receipts
         WHERE status = 'in_flight'
         ORDER BY created_at_ms ASC, command_id ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(decode_receipt_row(row)?);
    }
    Ok(records)
}

fn retire_lane_outbox_in_tx(
    tx: &Transaction<'_>,
    lane: &str,
    now_i64: i64,
) -> Result<Vec<i64>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT id FROM outbox_effects
         WHERE lane = ?1 AND status IN ('claimed', 'pending')
         ORDER BY id ASC",
    )?;
    let ids: Vec<i64> = stmt
        .query_map(params![lane], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if !ids.is_empty() {
        tx.execute(
            "UPDATE outbox_effects
             SET status = 'retired', completed_at_ms = ?1
             WHERE lane = ?2 AND status IN ('claimed', 'pending')",
            params![now_i64, lane],
        )?;
    }
    Ok(ids)
}

fn recover_checkpoint_outbox_in_tx(
    tx: &Transaction<'_>,
    now_i64: i64,
) -> Result<Vec<i64>, StoreError> {
    // 1. Reset any claimed checkpoint outbox rows back to pending.
    let mut recovered_ids: Vec<i64> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM outbox_effects
             WHERE lane = 'checkpoint' AND status = 'claimed'
             ORDER BY id ASC",
        )?;
        stmt.query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?
    };
    if !recovered_ids.is_empty() {
        tx.execute(
            "UPDATE outbox_effects
             SET status = 'pending', claimed_at_ms = NULL
             WHERE lane = 'checkpoint' AND status = 'claimed'",
            [],
        )?;
    }

    // 2. Load all turns currently stuck in `awaiting_checkpoint`.
    let awaiting_turns = load_turns_by_status_in_tx(tx, "awaiting_checkpoint")?;
    if awaiting_turns.is_empty() {
        return Ok(recovered_ids);
    }

    // 3. Reconcile failed or missing checkpoint outbox rows for uncovered `awaiting_checkpoint` turns.
    let (mut covered_turns, latest_failed_by_turn) = load_checkpoint_outbox_state_in_tx(tx)?;

    for turn in awaiting_turns {
        if covered_turns.contains(&turn.id) {
            continue;
        }
        if let Some(&failed_id) = latest_failed_by_turn.get(&turn.id) {
            tx.execute(
                "UPDATE outbox_effects
                 SET status = 'pending', claimed_at_ms = NULL, completed_at_ms = NULL
                 WHERE id = ?1 AND status = 'failed'",
                params![failed_id],
            )?;
            recovered_ids.push(failed_id);
            covered_turns.insert(turn.id);
        } else if let Some(thread) = load_thread_in_tx(tx, &turn.thread_id)? {
            let effect = OutboxEffect {
                lane: OutboxLane::Checkpoint,
                thread_id: Some(turn.thread_id.clone()),
                payload: OutboxEffectPayload::CaptureCheckpoint {
                    thread_id: turn.thread_id.clone(),
                    turn_id: turn.id.clone(),
                    workspace_id: thread.workspace_id,
                },
            };
            let new_id = enqueue_outbox_in_tx(tx, &effect, now_i64)?;
            recovered_ids.push(new_id);
            covered_turns.insert(turn.id);
        }
    }

    Ok(recovered_ids)
}

fn load_turns_by_status_in_tx(tx: &Transaction<'_>, status: &str) -> Result<Vec<Turn>, StoreError> {
    let mut stmt = tx.prepare(
        "SELECT payload_json FROM turns
         WHERE status = ?1
         ORDER BY started_at_ms ASC, id ASC",
    )?;
    let raw_rows: Vec<String> = stmt
        .query_map(params![status], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut turns = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        turns.push(serde_json::from_str(&raw)?);
    }
    Ok(turns)
}

fn load_checkpoint_outbox_state_in_tx(
    tx: &Transaction<'_>,
) -> Result<(BTreeSet<TurnId>, BTreeMap<TurnId, i64>), StoreError> {
    let mut covered_turns: BTreeSet<TurnId> = BTreeSet::new();
    {
        let mut stmt = tx.prepare(
            "SELECT payload_json FROM outbox_effects
             WHERE lane = 'checkpoint' AND status = 'pending'",
        )?;
        let pending_payloads: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        for raw in pending_payloads {
            if let Ok(OutboxEffectPayload::CaptureCheckpoint { turn_id, .. }) =
                serde_json::from_str::<OutboxEffectPayload>(&raw)
            {
                covered_turns.insert(turn_id);
            }
        }
    }

    let mut latest_failed_by_turn: BTreeMap<TurnId, i64> = BTreeMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, payload_json FROM outbox_effects
             WHERE lane = 'checkpoint' AND status = 'failed'
             ORDER BY id ASC",
        )?;
        let failed_rows: Vec<(i64, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for (id, raw) in failed_rows {
            if let Ok(OutboxEffectPayload::CaptureCheckpoint { turn_id, .. }) =
                serde_json::from_str::<OutboxEffectPayload>(&raw)
            {
                latest_failed_by_turn.insert(turn_id, id);
            }
        }
    }

    Ok((covered_turns, latest_failed_by_turn))
}

fn interrupt_orphaned_turns_in_tx(
    tx: &Transaction<'_>,
    event_log_id: &EventLogId,
    now_ms: u64,
    now_i64: i64,
    committed_events: &mut Vec<EventEnvelope>,
) -> Result<Vec<TurnId>, StoreError> {
    let raw_turns: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT payload_json FROM turns
             WHERE status = 'running'
             ORDER BY started_at_ms ASC, id ASC",
        )?;
        stmt.query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?
    };

    let mut interrupted = Vec::with_capacity(raw_turns.len());
    for raw in raw_turns {
        let turn: Turn = serde_json::from_str(&raw)?;
        let duration_ms = now_ms.saturating_sub(turn.started_at_ms);
        let turn_completed = DomainEvent::TurnCompleted {
            thread_id: turn.thread_id.clone(),
            turn_id: turn.id.clone(),
            status: TurnCompletionStatus::Interrupted,
            summary: Some("interrupted by server restart".to_owned()),
            error_code: None,
            quiet: false,
            duration_ms,
            completed_at_ms: now_ms,
        };
        committed_events.push(append_event_and_project(
            tx,
            event_log_id,
            None,
            turn_completed,
            now_i64,
        )?);

        if let Some(mut thread) = load_thread_in_tx(tx, &turn.thread_id)? {
            thread.status = if thread.has_pending_approval {
                ThreadStatus::Approval
            } else {
                ThreadStatus::Ready
            };
            thread.latest_turn_quiet = false;
            thread.last_completed_at_ms = Some(now_ms);
            thread.updated_at_ms = now_ms;
            thread.recompute_section(false);
            committed_events.push(append_event_and_project(
                tx,
                event_log_id,
                None,
                DomainEvent::ThreadUpdated { thread },
                now_i64,
            )?);
        }
        interrupted.push(turn.id);
    }
    Ok(interrupted)
}

fn settle_orphaned_threads_in_tx(
    tx: &Transaction<'_>,
    event_log_id: &EventLogId,
    now_ms: u64,
    now_i64: i64,
    committed_events: &mut Vec<EventEnvelope>,
) -> Result<(), StoreError> {
    let raw_threads: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT t.payload_json FROM threads t
             WHERE t.status IN ('working', 'preparing', 'waiting')
               AND NOT EXISTS (
                 SELECT 1 FROM turns u
                 WHERE u.thread_id = t.id
                   AND u.status IN ('running', 'awaiting_checkpoint', 'checkpoint_failed')
               )
             ORDER BY t.id ASC",
        )?;
        stmt.query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?
    };

    for raw in raw_threads {
        let mut thread: Thread = serde_json::from_str(&raw)?;
        thread.status = if thread.has_pending_approval {
            ThreadStatus::Approval
        } else {
            ThreadStatus::Ready
        };
        thread.updated_at_ms = now_ms;
        thread.recompute_section(false);
        committed_events.push(append_event_and_project(
            tx,
            event_log_id,
            None,
            DomainEvent::ThreadUpdated { thread },
            now_i64,
        )?);
    }
    Ok(())
}

fn mark_turn_cancel_requested_in_tx(
    tx: &Transaction<'_>,
    turn_id: &TurnId,
    requested_at_ms: u64,
) -> Result<(), StoreError> {
    let Some(mut turn) = load_turn_in_tx(tx, turn_id)? else {
        return Ok(());
    };
    if turn.cancel_requested_at_ms.is_none() {
        turn.cancel_requested_at_ms = Some(requested_at_ms);
        upsert_turn(tx, &turn)?;
    }
    Ok(())
}

fn reset_failed_checkpoint_turn_in_tx(
    tx: &Transaction<'_>,
    turn_id: &TurnId,
) -> Result<(), StoreError> {
    let Some(mut turn) = load_turn_in_tx(tx, turn_id)? else {
        return Ok(());
    };
    if turn.status == TurnLifecycleStatus::CheckpointFailed {
        turn.status = TurnLifecycleStatus::AwaitingCheckpoint;
        turn.checkpoint_error = None;
        turn.error_code = None;
        upsert_turn(tx, &turn)?;
    }
    Ok(())
}

fn has_legacy_fts(conn: &Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'thread_search')
         AND NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'thread_fts')",
        [],
        |row| row.get(0),
    )
}

fn initialize_memory(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let legacy = has_legacy_fts(tx)?;
    if legacy {
        tx.execute_batch("ALTER TABLE thread_search RENAME TO thread_fts")?;
    }
    tx.execute_batch(
        r"
CREATE VIRTUAL TABLE IF NOT EXISTS thread_fts USING fts5(
    thread_id UNINDEXED,
    project_id UNINDEXED,
    title,
    body,
    tokenize = 'unicode61'
);
CREATE TABLE IF NOT EXISTS session_touched_files (
    thread_id TEXT NOT NULL REFERENCES threads(id),
    turn_id TEXT NOT NULL REFERENCES turns(id),
    path TEXT NOT NULL,
    commit_sha TEXT,
    touched_at_ms INTEGER NOT NULL,
    PRIMARY KEY(turn_id, path)
);
CREATE INDEX IF NOT EXISTS idx_session_file_time
    ON session_touched_files(path, touched_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_session_file_thread
    ON session_touched_files(thread_id);

CREATE TABLE IF NOT EXISTS session_metadata_tags (
    thread_id TEXT PRIMARY KEY REFERENCES threads(id),
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS session_git_tags (
    seq INTEGER PRIMARY KEY,
    thread_id TEXT NOT NULL,
    commit_sha TEXT,
    pr_number INTEGER
);
CREATE INDEX IF NOT EXISTS idx_session_git_thread ON session_git_tags(thread_id);

CREATE VIEW IF NOT EXISTS session_transcript_events AS
    SELECT seq, thread_id, payload_json FROM events WHERE thread_id IS NOT NULL
      AND kind IN ('turn.started','turn.delta','turn.message','turn.completed',
                   'tool.started','tool.completed','checkpoint.captured','checkpoint.failed');
CREATE TABLE IF NOT EXISTS session_history (
    seq INTEGER PRIMARY KEY,
    thread_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_history ON session_history(thread_id, seq);
",
    )?;
    tx.execute_batch(
        "INSERT OR IGNORE INTO session_metadata_tags(thread_id, updated_at_ms)
         SELECT t.id, max(t.updated_at_ms, coalesce(max(e.created_at_ms), 0))
         FROM threads t LEFT JOIN events e ON t.id = e.thread_id
         WHERE NOT EXISTS (SELECT 1 FROM session_metadata_tags m WHERE m.thread_id = t.id)
         GROUP BY t.id;
         INSERT OR IGNORE INTO session_git_tags(seq, thread_id, commit_sha, pr_number)
         SELECT seq, thread_id, payload_json ->> 'commit_sha', payload_json ->> 'pr_number'
         FROM events e
         WHERE e.thread_id IS NOT NULL
           AND e.kind IN ('git.committed','git.pr_opened')
           AND NOT EXISTS (SELECT 1 FROM session_git_tags g WHERE g.seq = e.seq);",
    )?;
    backfill_missing_search_corpus(tx)?;
    let fts_count: i64 = tx.query_row("SELECT count(*) FROM thread_fts", [], |row| row.get(0))?;
    let corpus_count: i64 =
        tx.query_row("SELECT count(*) FROM thread_search_corpus", [], |row| {
            row.get(0)
        })?;
    if fts_count < corpus_count {
        tx.execute_batch(
            "INSERT INTO thread_fts(thread_id, project_id, title, body)
             SELECT c.thread_id, c.project_id, c.title, c.body
             FROM thread_search_corpus c
             WHERE c.thread_id NOT IN (SELECT thread_id FROM thread_fts);",
        )?;
    }
    Ok(())
}

fn backfill_missing_search_corpus(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let missing: Vec<(String, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT t.id, t.project_id, t.title
             FROM threads t
             WHERE NOT EXISTS (
                 SELECT 1 FROM thread_search_corpus c WHERE c.thread_id = t.id
             )",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if missing.is_empty() {
        return Ok(());
    }
    let mut events_stmt =
        tx.prepare("SELECT kind, payload_json FROM events WHERE thread_id = ?1 ORDER BY seq")?;
    let mut turns_stmt =
        tx.prepare("SELECT prompt FROM turns WHERE thread_id = ?1 ORDER BY started_at_ms")?;
    let mut insert_stmt = tx.prepare(
        "INSERT OR IGNORE INTO thread_search_corpus(thread_id, project_id, title, body)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    for (thread_id, project_id, title) in missing {
        let mut snippets: Vec<String> = Vec::new();
        let mut saw_turn_started = false;
        let event_rows = events_stmt.query_map(params![&thread_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in event_rows {
            let (kind, payload_json) = row?;
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&payload_json) else {
                continue;
            };
            let push_field = |out: &mut Vec<String>, key: &str| {
                if let Some(s) = val.get(key).and_then(serde_json::Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
            };
            match kind.as_str() {
                "turn.started" => {
                    saw_turn_started = true;
                    push_field(&mut snippets, "prompt");
                }
                "turn.message" => push_field(&mut snippets, "content"),
                "turn.completed" | "git.committed" => push_field(&mut snippets, "summary"),
                "checkpoint.captured" => push_field(&mut snippets, "git_ref"),
                "git.pr_opened" => {
                    push_field(&mut snippets, "title");
                    push_field(&mut snippets, "url");
                }
                _ => {}
            }
        }
        if !saw_turn_started {
            let turn_rows =
                turns_stmt.query_map(params![&thread_id], |row| row.get::<_, String>(0))?;
            for row in turn_rows {
                let prompt = row?;
                let trimmed = prompt.trim();
                if !trimmed.is_empty() {
                    snippets.push(trimmed.to_owned());
                }
            }
        }
        let body = snippets.join("\n");
        insert_stmt.execute(params![thread_id, project_id, title, body])?;
    }
    Ok(())
}

pub(crate) fn has_session_memory_schema(conn: &Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT (SELECT count(*) FROM sqlite_schema WHERE name IN (
            'thread_fts',
            'session_touched_files',
            'session_metadata_tags',
            'session_git_tags',
            'session_transcript_events',
            'session_history'
        )) = 6",
        [],
        |row| row.get(0),
    )
}

fn ensure_meta(
    conn: &mut Connection,
    initial_event_log_id: Option<EventLogId>,
) -> Result<EventLogId, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    initialize_memory(&tx)?;
    tx.execute(
        "INSERT INTO meta(key, value) VALUES ('schema_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![SCHEMA_VERSION],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('min_retained_seq', '1')",
        [],
    )?;

    let existing_log_id: Option<String> = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'event_log_id'",
            [],
            |row| row.get(0),
        )
        .optional()?;

    let event_log_id = if let Some(raw) = existing_log_id {
        EventLogId::new(raw)?
    } else {
        let generated = match initial_event_log_id {
            Some(id) => id,
            None => generate_event_log_id()?,
        };
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('event_log_id', ?1)",
            params![generated.as_str()],
        )?;
        generated
    };

    tx.commit()?;
    Ok(event_log_id)
}

fn generate_event_log_id() -> Result<EventLogId, StoreError> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|err| StoreError::RandomFailure(err.to_string()))?;
    let raw = format!("log_{}", HEXLOWER.encode(&entropy));
    Ok(EventLogId::new(raw)?)
}

fn append_event_and_project(
    tx: &Transaction<'_>,
    event_log_id: &EventLogId,
    command_id: Option<&str>,
    event: DomainEvent,
    now_i64: i64,
) -> Result<EventEnvelope, StoreError> {
    let payload_json = serde_json::to_string(&event)?;
    let thread_id_str = event.thread_id().map(ThreadId::as_str);
    tx.execute(
        "INSERT INTO events(event_log_id, thread_id, command_id, kind, payload_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event_log_id.as_str(),
            thread_id_str,
            command_id,
            event.kind(),
            payload_json,
            now_i64,
        ],
    )?;
    let seq = from_i64(tx.last_insert_rowid())?;
    apply_projection_in_tx(tx, &event)?;
    if let Some(thread_id) = thread_id_str {
        tx.execute(
            "INSERT INTO session_metadata_tags(thread_id, updated_at_ms)
             SELECT id, ?2 FROM threads WHERE id = ?1
             ON CONFLICT(thread_id) DO UPDATE SET updated_at_ms = max(updated_at_ms, excluded.updated_at_ms)",
            params![thread_id, now_i64],
        )?;
        if matches!(
            event,
            DomainEvent::GitCommitted { .. } | DomainEvent::GitPrOpened { .. }
        ) {
            tx.execute(
                "INSERT INTO session_git_tags
                 SELECT seq, thread_id, payload_json ->> 'commit_sha', payload_json ->> 'pr_number'
                 FROM events WHERE seq = ?1",
                [to_i64(seq)?],
            )?;
        }
    }
    Ok(EventEnvelope {
        seq,
        event_log_id: event_log_id.clone(),
        event,
    })
}

fn complete_claimed_outbox(
    conn: &Connection,
    outbox_id: i64,
    now_ms: i64,
) -> Result<usize, rusqlite::Error> {
    conn.execute(
        "UPDATE outbox_effects
         SET status = 'completed', completed_at_ms = ?1
         WHERE id = ?2 AND status = 'claimed'",
        params![now_ms, outbox_id],
    )
}

fn enqueue_outbox_in_tx(
    tx: &Transaction<'_>,
    effect: &oap_domain::OutboxEffect,
    now_i64: i64,
) -> Result<i64, StoreError> {
    let thread_id_str = effect.thread_id.as_ref().map(ThreadId::as_str);
    let thread_seq: i64 = if let Some(tid) = thread_id_str {
        tx.query_row(
            "SELECT COALESCE(MAX(thread_seq), 0) + 1
             FROM outbox_effects
             WHERE thread_id = ?1",
            params![tid],
            |row| row.get(0),
        )?
    } else {
        0
    };
    let payload_json = serde_json::to_string(&effect.payload)?;
    tx.execute(
        "INSERT INTO outbox_effects(lane, thread_id, thread_seq, status, payload_json, created_at_ms)
         VALUES (?1, ?2, ?3, 'pending', ?4, ?5)",
        params![
            effect.lane.as_str(),
            thread_id_str,
            thread_seq,
            payload_json,
            now_i64,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

fn apply_projection_in_tx(tx: &Transaction<'_>, event: &DomainEvent) -> Result<(), StoreError> {
    match event {
        DomainEvent::ProjectRegistered { project } => upsert_project(tx, project),
        DomainEvent::WorkspaceCreated { workspace }
        | DomainEvent::WorkspaceUpdated { workspace } => upsert_workspace(tx, workspace),
        DomainEvent::ThreadCreated { thread } | DomainEvent::ThreadUpdated { thread } => {
            upsert_thread(tx, thread)?;
            sync_thread_fts_title(tx, &thread.id, &thread.project_id, &thread.title)
        }
        DomainEvent::TurnStarted { .. }
        | DomainEvent::TurnMessage { .. }
        | DomainEvent::TurnCompleted { .. } => apply_turn_projection_in_tx(tx, event),
        DomainEvent::CheckpointCaptured { .. } | DomainEvent::CheckpointFailed { .. } => {
            apply_checkpoint_projection_in_tx(tx, event)
        }
        DomainEvent::ApprovalRequested { .. }
        | DomainEvent::ApprovalResolved { .. }
        | DomainEvent::ContextEditAppended { .. } => apply_approval_and_edit_in_tx(tx, event),
        DomainEvent::TurnDelta { .. }
        | DomainEvent::ToolStarted { .. }
        | DomainEvent::ToolCompleted { .. }
        | DomainEvent::TurnQueued { .. }
        | DomainEvent::TurnQueueUpdated { .. }
        | DomainEvent::SecurityRedacted { .. }
        | DomainEvent::SecurityBlocked { .. }
        | DomainEvent::GitCommitted { .. }
        | DomainEvent::GitPrOpened { .. } => Ok(()),
    }
}

fn apply_turn_projection_in_tx(
    tx: &Transaction<'_>,
    event: &DomainEvent,
) -> Result<(), StoreError> {
    match event {
        DomainEvent::TurnStarted {
            thread_id,
            turn_id,
            prompt,
            delivery_mode,
            interaction_mode,
            harness,
            model,
            started_at_ms,
        } => {
            let turn = Turn {
                id: turn_id.clone(),
                thread_id: thread_id.clone(),
                prompt: prompt.clone(),
                delivery_mode: *delivery_mode,
                interaction_mode: *interaction_mode,
                harness: *harness,
                model: model.clone(),
                status: TurnLifecycleStatus::Running,
                quiet: false,
                summary: None,
                error_code: None,
                started_at_ms: *started_at_ms,
                completed_at_ms: None,
                duration_ms: None,
                start_ref: None,
                cancel_requested_at_ms: None,
                checkpoint_git_ref: None,
                checkpoint_diff_sha256: None,
                checkpoint_error: None,
            };
            upsert_turn(tx, &turn)?;
            append_thread_fts_body(tx, thread_id, prompt)
        }
        DomainEvent::TurnMessage {
            thread_id, content, ..
        } => append_thread_fts_body(tx, thread_id, content),
        DomainEvent::TurnCompleted {
            thread_id,
            turn_id,
            status,
            summary,
            error_code,
            quiet,
            duration_ms,
            completed_at_ms,
        } => {
            if let Some(mut turn) = load_turn_in_tx(tx, turn_id)? {
                turn.status = if *status == TurnCompletionStatus::Succeeded {
                    TurnLifecycleStatus::AwaitingCheckpoint
                } else {
                    TurnLifecycleStatus::from_completion(*status)
                };
                turn.summary.clone_from(summary);
                turn.error_code = *error_code;
                turn.quiet = *quiet;
                turn.duration_ms = Some(*duration_ms);
                turn.completed_at_ms = Some(*completed_at_ms);
                upsert_turn(tx, &turn)?;
            }
            if let Some(text) = summary {
                append_thread_fts_body(tx, thread_id, text)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn apply_checkpoint_projection_in_tx(
    tx: &Transaction<'_>,
    event: &DomainEvent,
) -> Result<(), StoreError> {
    match event {
        DomainEvent::CheckpointCaptured {
            thread_id,
            turn_id,
            git_ref,
            diff_sha256,
            ..
        } => {
            if let Some(mut turn) = load_turn_in_tx(tx, turn_id)? {
                turn.checkpoint_git_ref = Some(git_ref.clone());
                turn.checkpoint_diff_sha256 = Some(diff_sha256.clone());
                turn.checkpoint_error = None;
                if turn.status.holds_checkpoint_barrier() {
                    turn.status = TurnLifecycleStatus::Succeeded;
                }
                upsert_turn(tx, &turn)?;
            }
            append_thread_fts_body(tx, thread_id, git_ref)
        }
        DomainEvent::CheckpointFailed {
            thread_id,
            turn_id,
            error_code,
            message,
            ..
        } => {
            if let Some(mut turn) = load_turn_in_tx(tx, turn_id)? {
                turn.status = TurnLifecycleStatus::CheckpointFailed;
                turn.error_code = Some(*error_code);
                turn.checkpoint_error = Some(message.clone());
                upsert_turn(tx, &turn)?;
            }
            append_thread_fts_body(tx, thread_id, message)
        }
        _ => Ok(()),
    }
}

fn apply_approval_and_edit_in_tx(
    tx: &Transaction<'_>,
    event: &DomainEvent,
) -> Result<(), StoreError> {
    match event {
        DomainEvent::ApprovalRequested { approval } => upsert_approval(tx, approval),
        DomainEvent::ApprovalResolved {
            approval_id,
            decision,
            feedback,
            resolved_at_ms,
            ..
        } => {
            if let Some(mut approval) = load_approval_in_tx(tx, approval_id)? {
                approval.status = match decision {
                    ApprovalDecision::AllowOnce | ApprovalDecision::AllowAlways => {
                        ApprovalStatus::Approved
                    }
                    ApprovalDecision::Reject => ApprovalStatus::Rejected,
                };
                approval.decision = Some(*decision);
                approval.feedback.clone_from(feedback);
                approval.resolved_at_ms = Some(*resolved_at_ms);
                upsert_approval(tx, &approval)?;
            }
            Ok(())
        }
        DomainEvent::ContextEditAppended {
            thread_id,
            edit_id,
            target_item_id,
            op,
            replacement_text,
            created_at_ms,
        } => {
            let created = to_i64(*created_at_ms)?;
            let op_str = match op {
                ContextEditOp::Omit => "omit",
                ContextEditOp::Replace => "replace",
            };
            // Strictly append-only: never mutate or delete historical event rows.
            tx.execute(
                "INSERT INTO context_edits(edit_id, thread_id, branch_id, target_item_id, op, replacement_text, created_at_ms)
                 VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6)",
                params![
                    edit_id,
                    thread_id.as_str(),
                    target_item_id,
                    op_str,
                    replacement_text,
                    created,
                ],
            )?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn upsert_project(tx: &Transaction<'_>, project: &Project) -> Result<(), StoreError> {
    let payload_json = serde_json::to_string(project)?;
    let trust_mode = serde_json::to_string(&project.default_trust_mode)?;
    let harness = serde_json::to_string(&project.default_harness)?;
    tx.execute(
        "INSERT INTO projects(id, name, root_path, default_branch, default_trust_mode, default_harness, created_at_ms, updated_at_ms, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name,
           root_path = excluded.root_path,
           default_branch = excluded.default_branch,
           default_trust_mode = excluded.default_trust_mode,
           default_harness = excluded.default_harness,
           updated_at_ms = excluded.updated_at_ms,
           payload_json = excluded.payload_json",
        params![
            project.id.as_str(),
            project.name,
            project.root_path,
            project.default_branch,
            trim_json_quotes(&trust_mode),
            trim_json_quotes(&harness),
            to_i64(project.created_at_ms)?,
            to_i64(project.updated_at_ms)?,
            payload_json,
        ],
    )?;
    Ok(())
}

fn upsert_workspace(tx: &Transaction<'_>, workspace: &Workspace) -> Result<(), StoreError> {
    let payload_json = serde_json::to_string(workspace)?;
    let kind = serde_json::to_string(&workspace.kind)?;
    let trust_mode = serde_json::to_string(&workspace.trust_mode)?;
    tx.execute(
        "INSERT INTO workspaces(id, project_id, name, kind, trust_mode, path, branch, base_ref, archived, created_at_ms, updated_at_ms, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name,
           kind = excluded.kind,
           trust_mode = excluded.trust_mode,
           path = excluded.path,
           branch = excluded.branch,
           base_ref = excluded.base_ref,
           archived = excluded.archived,
           updated_at_ms = excluded.updated_at_ms,
           payload_json = excluded.payload_json",
        params![
            workspace.id.as_str(),
            workspace.project_id.as_str(),
            workspace.name,
            trim_json_quotes(&kind),
            trim_json_quotes(&trust_mode),
            workspace.path,
            workspace.branch,
            workspace.base_ref,
            i64::from(workspace.archived),
            to_i64(workspace.created_at_ms)?,
            to_i64(workspace.updated_at_ms)?,
            payload_json,
        ],
    )?;
    Ok(())
}

fn upsert_thread(tx: &Transaction<'_>, thread: &Thread) -> Result<(), StoreError> {
    let payload_json = serde_json::to_string(thread)?;
    let harness = serde_json::to_string(&thread.harness)?;
    let trust_mode = serde_json::to_string(&thread.trust_mode)?;
    let status = serde_json::to_string(&thread.status)?;
    let section = serde_json::to_string(&thread.section)?;
    tx.execute(
        "INSERT INTO threads(id, project_id, workspace_id, parent_thread_id, group_id, title, harness, harness_id, native_session_id, trust_mode, status, section, archived, created_at_ms, updated_at_ms, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title,
           harness = excluded.harness,
           harness_id = excluded.harness_id,
           native_session_id = excluded.native_session_id,
           trust_mode = excluded.trust_mode,
           status = excluded.status,
           section = excluded.section,
           archived = excluded.archived,
           updated_at_ms = excluded.updated_at_ms,
           payload_json = excluded.payload_json",
        params![
            thread.id.as_str(),
            thread.project_id.as_str(),
            thread.workspace_id.as_str(),
            thread.parent_thread_id.as_ref().map(ThreadId::as_str),
            thread.group_id,
            thread.title,
            trim_json_quotes(&harness),
            thread.harness_id,
            thread.native_session_id,
            trim_json_quotes(&trust_mode),
            trim_json_quotes(&status),
            trim_json_quotes(&section),
            i64::from(thread.archived),
            to_i64(thread.created_at_ms)?,
            to_i64(thread.updated_at_ms)?,
            payload_json,
        ],
    )?;
    Ok(())
}

fn upsert_approval(tx: &Transaction<'_>, approval: &ApprovalRequest) -> Result<(), StoreError> {
    let payload_json = serde_json::to_string(approval)?;
    let status = serde_json::to_string(&approval.status)?;
    let resolved_at = approval.resolved_at_ms.map(to_i64).transpose()?;
    tx.execute(
        "INSERT INTO approvals(id, thread_id, turn_id, status, created_at_ms, resolved_at_ms, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
           status = excluded.status,
           resolved_at_ms = excluded.resolved_at_ms,
           payload_json = excluded.payload_json",
        params![
            approval.id.as_str(),
            approval.thread_id.as_str(),
            approval.turn_id.as_ref().map(TurnId::as_str),
            trim_json_quotes(&status),
            to_i64(approval.created_at_ms)?,
            resolved_at,
            payload_json,
        ],
    )?;
    Ok(())
}

fn upsert_turn(tx: &Transaction<'_>, turn: &Turn) -> Result<(), StoreError> {
    let payload_json = serde_json::to_string(turn)?;
    let status = serde_json::to_string(&turn.status)?;
    let completed_at = turn.completed_at_ms.map(to_i64).transpose()?;
    let cancel_req = turn.cancel_requested_at_ms.map(to_i64).transpose()?;
    tx.execute(
        "INSERT INTO turns(id, thread_id, status, prompt, start_ref, cancel_requested_at_ms, started_at_ms, completed_at_ms, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           status = excluded.status,
           start_ref = excluded.start_ref,
           cancel_requested_at_ms = excluded.cancel_requested_at_ms,
           completed_at_ms = excluded.completed_at_ms,
           payload_json = excluded.payload_json",
        params![
            turn.id.as_str(),
            turn.thread_id.as_str(),
            trim_json_quotes(&status),
            turn.prompt,
            turn.start_ref,
            cancel_req,
            to_i64(turn.started_at_ms)?,
            completed_at,
            payload_json,
        ],
    )?;
    Ok(())
}

fn load_thread_in_tx(
    tx: &Transaction<'_>,
    thread_id: &ThreadId,
) -> Result<Option<Thread>, StoreError> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT payload_json FROM threads WHERE id = ?1",
            params![thread_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(StoreError::from)
}

fn load_turn_in_tx(tx: &Transaction<'_>, turn_id: &TurnId) -> Result<Option<Turn>, StoreError> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT payload_json FROM turns WHERE id = ?1",
            params![turn_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(StoreError::from)
}

fn load_approval_in_tx(
    tx: &Transaction<'_>,
    approval_id: &oap_domain::ApprovalId,
) -> Result<Option<ApprovalRequest>, StoreError> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT payload_json FROM approvals WHERE id = ?1",
            params![approval_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|json| serde_json::from_str(&json))
        .transpose()
        .map_err(StoreError::from)
}

fn sync_thread_fts_title(
    tx: &Transaction<'_>,
    thread_id: &ThreadId,
    project_id: &ProjectId,
    title: &str,
) -> Result<(), StoreError> {
    let existing_body: Option<String> = tx
        .query_row(
            "SELECT body FROM thread_search_corpus WHERE thread_id = ?1",
            params![thread_id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let body = existing_body.unwrap_or_default();
    tx.execute(
        "INSERT INTO thread_search_corpus(thread_id, project_id, title, body)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(thread_id) DO UPDATE SET
           project_id = excluded.project_id,
           title = excluded.title",
        params![thread_id.as_str(), project_id.as_str(), title, body],
    )?;
    rebuild_fts_row(tx, thread_id.as_str(), project_id.as_str(), title, &body)
}

fn append_thread_fts_body(
    tx: &Transaction<'_>,
    thread_id: &ThreadId,
    snippet: &str,
) -> Result<(), StoreError> {
    let trimmed = snippet.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let existing: Option<(String, String, String)> = tx
        .query_row(
            "SELECT project_id, title, body FROM thread_search_corpus WHERE thread_id = ?1",
            params![thread_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let Some((project_id, title, mut body)) = existing else {
        return Ok(());
    };
    if !body.is_empty() {
        body.push('\n');
    }
    body.push_str(trimmed);

    tx.execute(
        "UPDATE thread_search_corpus SET body = ?1 WHERE thread_id = ?2",
        params![body, thread_id.as_str()],
    )?;
    rebuild_fts_row(tx, thread_id.as_str(), &project_id, &title, &body)
}

fn rebuild_fts_row(
    tx: &Transaction<'_>,
    thread_id: &str,
    project_id: &str,
    title: &str,
    body: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM thread_fts WHERE thread_id = ?1",
        params![thread_id],
    )?;
    tx.execute(
        "INSERT INTO thread_fts(thread_id, project_id, title, body) VALUES (?1, ?2, ?3, ?4)",
        params![thread_id, project_id, title, body],
    )?;
    Ok(())
}

fn load_json_rows<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    sql: &str,
) -> Result<Vec<T>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut items = Vec::new();
    for row in rows {
        let raw = row?;
        items.push(serde_json::from_str(&raw)?);
    }
    Ok(items)
}

fn decode_event_rows<I>(rows: I) -> Result<Vec<EventEnvelope>, StoreError>
where
    I: Iterator<Item = Result<(i64, String, String), rusqlite::Error>>,
{
    let mut events = Vec::new();
    for row in rows {
        let (seq_i64, log_id_str, payload_json) = row?;
        events.push(EventEnvelope {
            seq: from_i64(seq_i64)?,
            event_log_id: EventLogId::new(log_id_str)?,
            event: serde_json::from_str(&payload_json)?,
        });
    }
    Ok(events)
}

fn trim_json_quotes(s: &str) -> &str {
    s.trim_matches('"')
}

pub(crate) fn to_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::IntegerOverflow)
}

pub(crate) fn from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::IntegerOverflow)
}

const fn pty_purpose_to_str(purpose: PtyPurpose) -> &'static str {
    match purpose {
        PtyPurpose::Shell => "shell",
        PtyPurpose::Agent => "agent",
    }
}

fn parse_pty_purpose(raw: &str) -> Result<PtyPurpose, StoreError> {
    match raw {
        "shell" => Ok(PtyPurpose::Shell),
        "agent" => Ok(PtyPurpose::Agent),
        _ => Err(StoreError::InvalidState("invalid pty_sessions purpose")),
    }
}

fn read_persisted_pty_session_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PersistedPtySession, StoreError>> {
    let pty_id_raw: String = row.get(0)?;
    let ws_id_raw: String = row.get(1)?;
    let thread_id_raw: Option<String> = row.get(2)?;
    let purpose_raw: String = row.get(3)?;
    let cols_i64: i64 = row.get(4)?;
    let rows_i64: i64 = row.get(5)?;
    let closed_i64: i64 = row.get(6)?;
    let exit_code: Option<i32> = row.get(7)?;
    let created_i64: i64 = row.get(8)?;
    let updated_i64: i64 = row.get(9)?;
    let closed_at_i64: Option<i64> = row.get(10)?;

    let parsed = (|| -> Result<PersistedPtySession, StoreError> {
        let pty_id = PtyId::new(pty_id_raw)?;
        let workspace_id = WorkspaceId::new(ws_id_raw)?;
        let thread_id = thread_id_raw.map(ThreadId::new).transpose()?;
        let purpose = parse_pty_purpose(&purpose_raw)?;
        let cols = u16::try_from(cols_i64).map_err(|_| StoreError::IntegerOverflow)?;
        let rows = u16::try_from(rows_i64).map_err(|_| StoreError::IntegerOverflow)?;
        let closed = closed_i64 != 0;
        let created_at_ms = from_i64(created_i64)?;
        let updated_at_ms = from_i64(updated_i64)?;
        let closed_at_ms = closed_at_i64.map(from_i64).transpose()?;
        Ok(PersistedPtySession {
            pty_id,
            workspace_id,
            thread_id,
            purpose,
            cols,
            rows,
            closed,
            exit_code,
            created_at_ms,
            updated_at_ms,
            closed_at_ms,
        })
    })();
    Ok(parsed)
}
