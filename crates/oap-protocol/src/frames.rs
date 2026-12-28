//! HTTP health and WebSocket wire frames matching `docs/v2/PROTOCOL.md` verbatim.

use oap_domain::{
    ApprovalRequest, CommandOutputStream, EventEnvelope, EventLogId, Project, PtyId, RpcErrorCode,
    Thread, ThreadId, TurnDeltaChannel, TurnId, Workspace,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::rpc::RpcMethod;

/// Maximum permitted inbound WebSocket `ClientFrame` byte size (`1 MiB`).
pub const MAX_CLIENT_FRAME_BYTES: usize = 1_048_576;

/// Minimum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MIN: u16 = 1;

/// Maximum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MAX: u16 = 1000;

/// Application WebSocket close code used when dropping a lagging subscriber.
pub const WS_CLOSE_SLOW_CONSUMER: u16 = 4008;

/// Application WebSocket close reason paired with [`WS_CLOSE_SLOW_CONSUMER`].
pub const WS_CLOSE_SLOW_CONSUMER_REASON: &str = "slow_consumer_lagged";

/// Default maximum contiguous event replay gap before falling back to full `snapshot`.
pub const DEFAULT_REPLAY_WINDOW_MAX_GAP: u64 = 2000;

/// Server liveness readiness status returned by `/api/v1/health` and `system.health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Server is healthy and ready to accept WebSocket traffic.
    Ok,
    /// Server is running in a degraded state.
    Degraded,
}

/// Response payload for `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HealthResponse {
    /// Server readiness state.
    pub status: HealthStatus,
    /// Semver build string of `oap-server`.
    pub version: String,
    /// Immutable identifier of the active SQLite event log epoch.
    pub event_log_id: EventLogId,
    /// Highest committed monotonic event sequence number (`0` when empty).
    #[ts(type = "number")]
    pub latest_seq: u64,
}

/// Operation that produced a [`ServerFrame::PtyError`] frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum PtyErrorOp {
    /// Failed while writing stdin bytes to the interactive PTY (`pty_input`).
    Input,
    /// Failed while resizing the interactive PTY (`pty_resize`).
    Resize,
    /// Failed on the PTY output stream or session lifecycle.
    Stream,
}

/// Ephemeral interactive PTY output frame payload (bypasses durable SQLite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PtyOutputFrame {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Strictly monotonic per-PTY output chunk sequence number used to deduplicate
    /// scrollback replay against live streaming chunks (`seq <= scrollback_seq` dropped).
    #[ts(type = "number")]
    pub seq: u64,
    /// Raw UTF-8 terminal output bytes.
    pub data: String,
    /// Present and `true` once the PTY session exits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub closed: Option<bool>,
    /// Process exit code once closed, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exit_code: Option<i32>,
}

/// Ephemeral live command stdout/stderr frame payload (bypasses durable SQLite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct CommandOutputFrame {
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Owning turn identifier.
    pub turn_id: TurnId,
    /// Output stream (`stdout` or `stderr`).
    pub stream: CommandOutputStream,
    /// UTF-8 output chunk.
    pub data: String,
}

/// Ephemeral scoped streaming delta frame (zero SQLite write per token; never increments `seq`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct TurnDeltaFrame {
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Owning turn identifier.
    pub turn_id: TurnId,
    /// Transcript item identifier.
    pub item_id: String,
    /// Output channel (`text` or `reasoning`).
    pub channel: TurnDeltaChannel,
    /// Incremental UTF-8 text chunk.
    pub delta: String,
    /// Wall-clock emission timestamp in Unix milliseconds.
    #[ts(type = "number")]
    pub created_at_ms: u64,
}

/// Alias matching `PROTOCOL.md` Section 3.1 `SequencedEvent`.
pub type SequencedEvent = EventEnvelope;

/// WebSocket frames sent from client to server (6 variants tagged `"type"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    /// Typed RPC request correlated by `id`.
    Rpc {
        /// Client-unique request correlation identifier.
        id: String,
        /// Target RPC method.
        method: RpcMethod,
        /// Method-specific JSON parameters object.
        #[ts(type = "unknown")]
        params: serde_json::Value,
    },
    /// Subscribe to durable event replay + live stream (global shell or specific thread).
    Subscribe {
        /// Last contiguously applied sequence number.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional, type = "number")]
        last_seq: Option<u64>,
        /// Event log epoch paired with `last_seq`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        event_log_id: Option<EventLogId>,
        /// Optional thread scope for detailed streaming (`turn.delta`, `command_output`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        thread_id: Option<ThreadId>,
    },
    /// Detach live streaming for one thread (or all subscriptions when omitted).
    Unsubscribe {
        /// Optional thread scope to detach.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        thread_id: Option<ThreadId>,
    },
    /// Send raw UTF-8 keystrokes or ANSI sequences to an interactive PTY.
    PtyInput {
        /// Target PTY session identifier.
        pty_id: PtyId,
        /// Raw terminal input string.
        data: String,
    },
    /// Resize an interactive PTY within [`PTY_DIM_MIN`]..=[`PTY_DIM_MAX`].
    PtyResize {
        /// Target PTY session identifier.
        pty_id: PtyId,
        /// Terminal width in columns (`1..=1000`).
        cols: u16,
        /// Terminal height in rows (`1..=1000`).
        rows: u16,
    },
    /// Client liveness heartbeat ping.
    Ping {
        /// Client timestamp in Unix milliseconds.
        #[ts(type = "number")]
        ts_ms: u64,
    },
}

/// WebSocket frames sent from server to client (9 variants tagged `"type"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    /// Mandatory initial handshake frame sent before any snapshot, event, or RPC result.
    Connected {
        /// Semver build string of `oap-server`.
        version: String,
        /// Immutable identifier of the active SQLite event log epoch.
        event_log_id: EventLogId,
        /// Highest committed monotonic sequence number.
        #[ts(type = "number")]
        latest_seq: u64,
        /// Current server wall-clock time in Unix milliseconds.
        #[ts(type = "number")]
        server_time_ms: u64,
    },
    /// Successful RPC response matching `ClientFrame::Rpc.id`.
    RpcResult {
        /// Request correlation identifier.
        id: String,
        /// Method-specific JSON result payload.
        #[ts(type = "unknown")]
        result: serde_json::Value,
    },
    /// Structured, value-free RPC error response matching `ClientFrame::Rpc.id`.
    RpcError {
        /// Request correlation identifier.
        id: String,
        /// Canonical machine-readable error code.
        code: RpcErrorCode,
        /// Human-readable, value-free error summary.
        message: String,
    },
    /// Full projection snapshot sent on initial subscribe, log mismatch, or replay gap.
    Snapshot {
        /// Immutable event log epoch identifier.
        event_log_id: EventLogId,
        /// Sequence number represented by this snapshot.
        #[ts(type = "number")]
        latest_seq: u64,
        /// Registered projects.
        projects: Vec<Project>,
        /// Materialized workspaces.
        workspaces: Vec<Workspace>,
        /// Materialized threads.
        threads: Vec<Thread>,
        /// Pending and recent approval requests.
        approvals: Vec<ApprovalRequest>,
    },
    /// Durable sequenced domain event.
    Event(Box<EventEnvelope>),
    /// Ephemeral interactive PTY output frame.
    PtyOutput(PtyOutputFrame),
    /// Explicit ephemeral PTY error frame (for example, input writer backpressure).
    PtyError {
        /// Interactive PTY session identifier.
        pty_id: PtyId,
        /// PTY operation that failed (`input`, `resize`, or `stream`).
        operation: PtyErrorOp,
        /// Canonical machine-readable error code.
        code: RpcErrorCode,
        /// Human-readable, value-free error summary.
        message: String,
    },
    /// Ephemeral live command stdout/stderr frame (never persisted to SQLite).
    CommandOutput(CommandOutputFrame),
    /// Ephemeral scoped live assistant/reasoning delta frame (never persisted per token).
    TurnDelta(TurnDeltaFrame),
    /// Heartbeat pong echoing client `ts_ms`.
    Pong {
        /// Echoed timestamp in Unix milliseconds.
        #[ts(type = "number")]
        ts_ms: u64,
    },
}

/// Validates PTY dimensions against `PROTOCOL.md` bounds (`1..=1000`).
pub const fn validate_pty_dimensions(cols: u16, rows: u16) -> bool {
    cols >= PTY_DIM_MIN && cols <= PTY_DIM_MAX && rows >= PTY_DIM_MIN && rows <= PTY_DIM_MAX
}
