//! Interactive `portable-pty` session manager with non-blocking per-PTY writer threads,
//! bounded scrollback reattach, clean child teardown, and `command_id` dedup.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use oap_domain::{CommandId, PtyId, PtyPurpose, RpcErrorCode, ThreadId, WorkspaceId};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use thiserror::Error;
use tokio::sync::broadcast;

/// Minimum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MIN: u16 = 1;

/// Maximum allowed PTY terminal dimension (columns or rows).
pub const PTY_DIM_MAX: u16 = 1000;

const DEFAULT_OUTPUT_BROADCAST_CAPACITY: usize = 2048;
const MAX_SCROLLBACK_BYTES: usize = 64 * 1024;
const MAX_CACHED_RECEIPTS: usize = 1024;
const MAX_CLOSED_SESSIONS: usize = 128;
const PER_PTY_WRITE_QUEUE_CAPACITY: usize = 64;
const PTY_READER_CHANNEL_CAPACITY: usize = 64;
const PTY_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const PTY_COALESCE_WINDOW: Duration = Duration::from_millis(4);
const PTY_COALESCE_IDLE_GAP: Duration = Duration::from_millis(20);
const PTY_COALESCE_SINGLE_KEY_MAX_BYTES: usize = 64;
const PTY_COALESCE_MAX_BYTES: usize = 16 * 1024;

/// Typed errors returned by [`PtyManager`].
#[derive(Debug, Error)]
pub enum PtyError {
    /// Requested terminal dimensions fell outside `1..=1000`.
    #[error("pty dimensions out of range ({min}..={max})")]
    InvalidDimensions {
        /// Minimum allowed value.
        min: u16,
        /// Maximum allowed value.
        max: u16,
    },
    /// Workspace working directory does not exist or is not a directory.
    #[error("pty working directory does not exist")]
    InvalidWorkingDir,
    /// Referenced PTY session does not exist or already closed.
    #[error("pty session not found")]
    NotFound,
    /// `CommandId` was reused with conflicting parameters.
    #[error("command_id reused with conflicting pty parameters")]
    IdempotencyConflict,
    /// Target PTY's bounded stdin writer queue is full (child is stalled reading stdin).
    #[error("pty input queue full; child is not consuming input")]
    InputBufferFull,
    /// Failed to allocate or interact with the OS PTY subsystem.
    #[error("pty operation failed: {0}")]
    Runtime(String),
    /// Internal lock error.
    #[error("pty manager state lock poisoned")]
    LockPoisoned,
}

impl PtyError {
    /// Maps this error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::InvalidDimensions { .. } | Self::InvalidWorkingDir => RpcErrorCode::InvalidParams,
            Self::NotFound => RpcErrorCode::NotFound,
            Self::IdempotencyConflict => RpcErrorCode::Conflict,
            Self::InputBufferFull => RpcErrorCode::RateLimited,
            Self::Runtime(_) | Self::LockPoisoned => RpcErrorCode::InternalError,
        }
    }
}

/// Request to spawn an interactive PTY session bound to a workspace directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOpenRequest {
    /// Optional client idempotency key deduplicated in memory.
    pub command_id: Option<CommandId>,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Working directory where the shell starts.
    pub cwd: PathBuf,
    /// Initial terminal columns (`1..=1000`).
    pub cols: u16,
    /// Initial terminal rows (`1..=1000`).
    pub rows: u16,
    /// Optional shell executable override.
    pub shell: Option<String>,
}

/// Builds a hardened [`CommandBuilder`] for a PTY shell, setting `TERM` and stripping
/// `OAP_AUTH_TOKEN` (so interactive shells never inherit server credentials) and `VTE_VERSION`
/// (preventing nested TUIs from misdetecting host VTE terminal capabilities).
pub fn build_pty_command(shell_bin: &str, cwd: &Path) -> CommandBuilder {
    build_pty_command_with_args(shell_bin, &[], cwd)
}

/// Builds a hardened [`CommandBuilder`] for an explicit executable and argv slice (zero shell
/// interpolation), preserving `TERM=xterm-256color` and stripping `OAP_AUTH_TOKEN`/`VTE_VERSION`.
pub fn build_pty_command_with_args(program: &str, args: &[String], cwd: &Path) -> CommandBuilder {
    let mut cmd = CommandBuilder::new(program);
    for arg in args {
        cmd.arg(arg);
    }
    cmd.cwd(cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env_remove("OAP_AUTH_TOKEN");
    cmd.env_remove("VTE_VERSION");
    cmd
}

/// Metadata returned when opening a PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOpenResponse {
    /// Allocated PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Active columns.
    pub cols: u16,
    /// Active rows.
    pub rows: u16,
    /// Captured UTF-8 scrollback at open time (empty on fresh open before reader starts).
    pub scrollback: String,
    /// Per-PTY monotonic output sequence watermark at open time (`0` before any output).
    pub scrollback_seq: u64,
}

/// Summary metadata for an active or recently closed PTY session (`pty.list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtySessionSummary {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Current terminal columns.
    pub cols: u16,
    /// Current terminal rows.
    pub rows: u16,
    /// Monotonic per-PTY resize sequence number (`0` before any resize).
    pub resize_seq: u64,
    /// True once the child shell has exited or been closed.
    pub closed: bool,
    /// Process exit code once closed, if available.
    pub exit_code: Option<i32>,
}

/// Reattach snapshot returned by [`PtyManager::attach`] and [`PtyManager::attach_and_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyAttachInfo {
    /// Interactive PTY session identifier.
    pub pty_id: PtyId,
    /// Owning workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Optional associated thread identifier.
    pub thread_id: Option<ThreadId>,
    /// Discriminator separating operator shell PTYs from thread-attached agent PTYs.
    pub purpose: PtyPurpose,
    /// Bounded UTF-8 scrollback captured so far.
    pub scrollback: String,
    /// Highest per-PTY monotonic sequence number included in `scrollback`; live events with
    /// `seq <= scrollback_seq` can be skipped without losing a byte.
    pub scrollback_seq: u64,
    /// True once the child shell has exited or been closed.
    pub closed: bool,
    /// Process exit code once closed, if available.
    pub exit_code: Option<i32>,
}

/// Ephemeral PTY output event delivered to subscribed WebSocket clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOutputEvent {
    /// Source PTY session identifier.
    pub pty_id: PtyId,
    /// Strictly monotonic per-PTY output chunk sequence number (`1, 2, ...`).
    pub seq: u64,
    /// UTF-8 output chunk.
    pub data: String,
    /// `true` once the child shell has exited or been closed.
    pub closed: bool,
    /// Optional process exit code once closed.
    pub exit_code: Option<i32>,
}

#[derive(Debug, Default)]
struct ScrollbackState {
    drain_deadline: Option<Instant>,
    bytes: Vec<u8>,
    output_seq: u64,
    closed: bool,
    finalized: bool,
    exit_code: Option<i32>,
}

struct PtySession {
    workspace_id: WorkspaceId,
    thread_id: Option<ThreadId>,
    purpose: PtyPurpose,
    cols: u16,
    rows: u16,
    resize_seq: u64,
    published: bool,
    master: Box<dyn MasterPty + Send>,
    write_tx: Option<SyncSender<Vec<u8>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    scrollback: Arc<Mutex<ScrollbackState>>,
    drained: Arc<Condvar>,
    pid: Option<u32>,
}

impl PtySession {
    fn summary(&self, pty_id: &PtyId) -> PtySessionSummary {
        PtySessionSummary {
            pty_id: pty_id.clone(),
            workspace_id: self.workspace_id.clone(),
            thread_id: self.thread_id.clone(),
            purpose: self.purpose,
            cols: self.cols,
            rows: self.rows,
            resize_seq: self.resize_seq,
            closed: false,
            exit_code: None,
        }
    }

    fn shutdown(&mut self) -> Option<i32> {
        // Drop write sender immediately so the dedicated writer thread stops accepting input.
        self.write_tx.take();
        shutdown_child(&self.child)
    }
}

fn shutdown_child(child_arc: &Arc<Mutex<Box<dyn Child + Send + Sync>>>) -> Option<i32> {
    let mut exit_code = None;
    if let Ok(mut child) = child_arc.lock() {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = i32::try_from(status.exit_code()).ok();
            }
            Ok(None) => {
                let _ = child.kill();
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            exit_code = i32::try_from(status.exit_code()).ok();
                            break;
                        }
                        Err(_) => break,
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                if let Ok(status) = child.wait() {
                                    exit_code = i32::try_from(status.exit_code()).ok();
                                }
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            }
            Err(_) => {}
        }
    }
    exit_code
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[derive(Debug, Clone)]
struct ClosedPtyRecord {
    summary: PtySessionSummary,
    published: bool,
    scrollback: String,
    scrollback_seq: u64,
}

#[derive(Default)]
struct ClosedHistory {
    order: VecDeque<PtyId>,
    entries: HashMap<PtyId, ClosedPtyRecord>,
}

impl ClosedHistory {
    fn record(
        &mut self,
        summary: PtySessionSummary,
        published: bool,
        scrollback: String,
        scrollback_seq: u64,
    ) {
        let id = summary.pty_id.clone();
        if !self.entries.contains_key(&id) {
            if self.order.len() >= MAX_CLOSED_SESSIONS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(id.clone());
        }
        self.entries.insert(
            id,
            ClosedPtyRecord {
                summary,
                published,
                scrollback,
                scrollback_seq,
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CachedPtyReceipt {
    Open {
        fingerprint: String,
        response: PtyOpenResponse,
    },
    Close {
        pty_id: PtyId,
        closed: bool,
    },
}

struct ReceiptCache {
    order: VecDeque<CommandId>,
    entries: HashMap<CommandId, CachedPtyReceipt>,
}

impl ReceiptCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(&self, id: &CommandId) -> Option<&CachedPtyReceipt> {
        self.entries.get(id)
    }

    fn insert(&mut self, id: CommandId, receipt: CachedPtyReceipt) {
        if !self.entries.contains_key(&id) {
            if self.order.len() >= MAX_CACHED_RECEIPTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(id.clone());
        }
        self.entries.insert(id, receipt);
    }
}

/// Synchronous callback invoked when a PTY session finishes draining and closes, after internal
/// `PtyManager` locks are released and before `close()` waiters are notified.
pub type PtyCloseCallback = Arc<dyn Fn(&PtySessionSummary) + Send + Sync>;

/// Manages active `portable-pty` sessions with isolated non-blocking writer threads and clean
/// child teardown on close or drop.
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<PtyId, PtySession>>>,
    closed_history: Arc<Mutex<ClosedHistory>>,
    receipts: Mutex<ReceiptCache>,
    output_tx: broadcast::Sender<PtyOutputEvent>,
    on_close: Option<PtyCloseCallback>,
    in_flight_finalizing: Arc<(Mutex<HashSet<PtyId>>, Condvar)>,
    discarded: Arc<Mutex<HashSet<PtyId>>>,
}

impl std::fmt::Debug for PtyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyManager")
            .field("active_sessions", &self.active_count())
            .finish_non_exhaustive()
    }
}

impl Default for PtyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyManager {
    /// Creates a new [`PtyManager`].
    pub fn new() -> Self {
        Self::new_inner(None)
    }

    /// Creates a new [`PtyManager`] that invokes `on_close` synchronously whenever a PTY session
    /// finishes draining and closes (after internal locks drop and before `close()` returns).
    pub fn with_on_close(on_close: PtyCloseCallback) -> Self {
        Self::new_inner(Some(on_close))
    }

    fn new_inner(on_close: Option<PtyCloseCallback>) -> Self {
        let (output_tx, _) = broadcast::channel(DEFAULT_OUTPUT_BROADCAST_CAPACITY);
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            closed_history: Arc::new(Mutex::new(ClosedHistory::default())),
            receipts: Mutex::new(ReceiptCache::new()),
            output_tx,
            on_close,
            in_flight_finalizing: Arc::new((Mutex::new(HashSet::new()), Condvar::new())),
            discarded: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Subscribes to ephemeral [`PtyOutputEvent`] frames from all managed PTY sessions.
    pub fn subscribe(&self) -> broadcast::Receiver<PtyOutputEvent> {
        self.output_tx.subscribe()
    }

    /// Returns the number of currently active PTY sessions.
    pub fn active_count(&self) -> usize {
        self.sessions.lock().map_or(0, |m| m.len())
    }

    /// Returns `true` when at least one PTY session is currently active.
    pub fn has_active_sessions(&self) -> bool {
        self.active_count() > 0
    }

    /// Returns the OS process ID of an active PTY session if known.
    pub fn process_id(&self, pty_id: &PtyId) -> Option<u32> {
        self.sessions
            .lock()
            .ok()
            .and_then(|m| m.get(pty_id).and_then(|s| s.pid))
    }

    /// Returns a UTF-8 snapshot of the session's bounded scrollback buffer.
    pub fn scrollback(&self, pty_id: &PtyId) -> Option<String> {
        let active_buf = self
            .sessions
            .lock()
            .ok()
            .and_then(|g| g.get(pty_id).map(|s| Arc::clone(&s.scrollback)));
        if let Some(buf) = active_buf {
            let state = buf.lock().ok()?;
            return Some(String::from_utf8_lossy(&state.bytes).into_owned());
        }
        self.closed_history
            .lock()
            .ok()
            .and_then(|h| h.entries.get(pty_id).map(|r| r.scrollback.clone()))
    }

    /// Atomically subscribes to the live PTY broadcast channel AND captures the session's
    /// `(scrollback, scrollback_seq, closed, exit_code)` snapshot under the same scrollback mutex
    /// so zero output bytes can be lost or misordered across the snapshot-to-live handoff.
    pub fn attach_and_snapshot(
        &self,
        pty_id: &PtyId,
    ) -> Result<(PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.attach_and_snapshot_inner(pty_id, false)
    }

    /// Same as [`Self::attach_and_snapshot`], also permitting inspection of a staged (not yet
    /// published) PTY by the opener committing its durable receipt.
    pub fn attach_staged_and_snapshot(
        &self,
        pty_id: &PtyId,
    ) -> Result<(PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.attach_and_snapshot_inner(pty_id, true)
    }

    fn attach_and_snapshot_inner(
        &self,
        pty_id: &PtyId,
        include_unpublished: bool,
    ) -> Result<(PtyAttachInfo, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        let active_meta = {
            let guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            guard.get(pty_id).and_then(|s| {
                if !include_unpublished && !s.published {
                    return None;
                }
                Some((
                    s.workspace_id.clone(),
                    s.thread_id.clone(),
                    s.purpose,
                    Arc::clone(&s.scrollback),
                ))
            })
        };

        if let Some((workspace_id, thread_id, purpose, scrollback_arc)) = active_meta {
            let state = scrollback_arc.lock().map_err(|_| PtyError::LockPoisoned)?;
            let rx = self.output_tx.subscribe();
            let info = PtyAttachInfo {
                pty_id: pty_id.clone(),
                workspace_id,
                thread_id,
                purpose,
                scrollback: String::from_utf8_lossy(&state.bytes).into_owned(),
                scrollback_seq: state.output_seq,
                closed: state.closed,
                exit_code: state.exit_code,
            };
            drop(state);
            return Ok((info, rx));
        }

        let history = self
            .closed_history
            .lock()
            .map_err(|_| PtyError::LockPoisoned)?;
        let closed = history
            .entries
            .get(pty_id)
            .filter(|r| include_unpublished || r.published)
            .ok_or(PtyError::NotFound)?;
        let rx = self.output_tx.subscribe();
        Ok((
            PtyAttachInfo {
                pty_id: closed.summary.pty_id.clone(),
                workspace_id: closed.summary.workspace_id.clone(),
                thread_id: closed.summary.thread_id.clone(),
                purpose: closed.summary.purpose,
                scrollback: closed.scrollback.clone(),
                scrollback_seq: closed.scrollback_seq,
                closed: true,
                exit_code: closed.summary.exit_code,
            },
            rx,
        ))
    }

    /// Returns reattach metadata and bounded scrollback for an active or recently closed PTY.
    pub fn attach(&self, pty_id: &PtyId) -> Result<PtyAttachInfo, PtyError> {
        self.attach_and_snapshot(pty_id).map(|(info, _)| info)
    }

    /// Lists published active and recently closed PTY sessions, optionally filtered by `workspace_id`.
    pub fn list(&self, workspace_id: Option<&WorkspaceId>) -> Vec<PtySessionSummary> {
        let mut results = Vec::new();
        if let Ok(guard) = self.sessions.lock() {
            for (pty_id, session) in guard.iter() {
                if session.published && workspace_id.is_none_or(|wid| &session.workspace_id == wid)
                {
                    results.push(session.summary(pty_id));
                }
            }
        }
        if let Ok(history) = self.closed_history.lock() {
            for record in history.entries.values() {
                if record.published
                    && workspace_id.is_none_or(|wid| &record.summary.workspace_id == wid)
                {
                    results.push(record.summary.clone());
                }
            }
        }
        results.sort_by(|a, b| a.pty_id.cmp(&b.pty_id));
        results
    }

    /// Makes a staged PTY visible to `list`, `attach`, `write`, `resize`, and `close` after its
    /// durable SQLite open receipt has committed.
    pub fn publish(&self, pty_id: &PtyId) {
        if let Ok(mut guard) = self.sessions.lock()
            && let Some(session) = guard.get_mut(pty_id)
        {
            session.published = true;
            return;
        }
        if let Ok(mut history) = self.closed_history.lock()
            && let Some(record) = history.entries.get_mut(pty_id)
        {
            record.published = true;
        }
    }

    fn lookup_open_receipt(
        &self,
        command_id: Option<&CommandId>,
        fingerprint: &str,
    ) -> Result<Option<PtyOpenResponse>, PtyError> {
        let Some(cid) = command_id else {
            return Ok(None);
        };
        let receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
        let Some(existing) = receipts.get(cid) else {
            return Ok(None);
        };
        match existing {
            CachedPtyReceipt::Open {
                fingerprint: prev,
                response,
            } if prev == fingerprint => Ok(Some(response.clone())),
            _ => Err(PtyError::IdempotencyConflict),
        }
    }

    /// Opens a new interactive PTY session and atomically subscribes a live broadcast receiver
    /// **before** starting the PTY stdout reader thread so zero initial shell bytes are lost.
    ///
    /// On an idempotent `command_id` replay, returns the current atomic snapshot `(scrollback,
    /// scrollback_seq)` together with a live receiver cut at that watermark.
    pub fn open_and_subscribe(
        &self,
        req: &PtyOpenRequest,
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, None, true)
    }

    /// Opens a new interactive PTY executing an explicit `(program, args)` argv directly without
    /// invoking a shell interpreter, preserving atomic live-subscription semantics.
    pub fn open_and_subscribe_with_args(
        &self,
        req: &PtyOpenRequest,
        program: &str,
        args: &[String],
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, Some((program, args)), true)
    }

    /// Opens a staged PTY session hidden from `list`, `attach`, `write`, `resize`, and `close`
    /// until [`Self::publish`] is called (or rolled back via [`Self::abort_and_forget`]).
    pub fn open_staged_and_subscribe(
        &self,
        req: &PtyOpenRequest,
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, None, false)
    }

    /// Staged variant of [`Self::open_and_subscribe_with_args`].
    pub fn open_staged_and_subscribe_with_args(
        &self,
        req: &PtyOpenRequest,
        program: &str,
        args: &[String],
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        self.open_and_subscribe_inner(req, Some((program, args)), false)
    }

    fn open_and_subscribe_inner(
        &self,
        req: &PtyOpenRequest,
        explicit_command: Option<(&str, &[String])>,
        published: bool,
    ) -> Result<(PtyOpenResponse, broadcast::Receiver<PtyOutputEvent>), PtyError> {
        validate_dims(req.cols, req.rows)?;
        if !req.cwd.is_dir() {
            return Err(PtyError::InvalidWorkingDir);
        }

        let fingerprint = format!(
            "open:{}:{:?}:{}:{}:{}:{:?}:{:?}",
            req.workspace_id,
            req.thread_id,
            req.cwd.display(),
            req.cols,
            req.rows,
            req.shell,
            explicit_command
        );
        if let Some(mut cached) = self.lookup_open_receipt(req.command_id.as_ref(), &fingerprint)? {
            if let Ok((snap, rx)) = self.attach_and_snapshot(&cached.pty_id) {
                cached.scrollback = snap.scrollback;
                cached.scrollback_seq = snap.scrollback_seq;
                return Ok((cached, rx));
            }
            return Ok((cached, self.output_tx.subscribe()));
        }

        let spawned = spawn_pty_io(req, explicit_command)?;
        let pty_id = generate_pty_id()?;
        let child_arc: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
            Arc::new(Mutex::new(spawned.child));
        let scrollback = Arc::new(Mutex::new(ScrollbackState::default()));

        let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(PER_PTY_WRITE_QUEUE_CAPACITY);
        if let Err(err) = spawn_writer_thread(&pty_id, spawned.writer, write_rx) {
            let _ = shutdown_child(&child_arc);
            return Err(err);
        }

        let purpose = if explicit_command.is_some() {
            PtyPurpose::Agent
        } else {
            PtyPurpose::Shell
        };
        let session = PtySession {
            workspace_id: req.workspace_id.clone(),
            thread_id: req.thread_id.clone(),
            purpose,
            cols: req.cols,
            rows: req.rows,
            resize_seq: 0,
            published,
            master: spawned.master,
            write_tx: Some(write_tx),
            child: Arc::clone(&child_arc),
            scrollback: Arc::clone(&scrollback),
            drained: Arc::new(Condvar::new()),
            pid: spawned.pid,
        };
        self.sessions
            .lock()
            .map_err(|_| PtyError::LockPoisoned)?
            .insert(pty_id.clone(), session);

        // Subscribe BEFORE spawning the stdout reader thread so zero initial output bytes can
        // escape prior to subscription.
        let rx = self.output_tx.subscribe();

        if let Err(err) = spawn_reader_thread(ReaderThreadContext {
            pty_id: pty_id.clone(),
            reader: spawned.reader,
            child: child_arc,
            scrollback,
            sessions: Arc::clone(&self.sessions),
            closed_history: Arc::clone(&self.closed_history),
            output_tx: self.output_tx.clone(),
            on_close: self.on_close.clone(),
            in_flight_finalizing: Arc::clone(&self.in_flight_finalizing),
            discarded: Arc::clone(&self.discarded),
        }) {
            if let Ok(mut guard) = self.sessions.lock()
                && let Some(mut failed_session) = guard.remove(&pty_id)
            {
                let _ = failed_session.shutdown();
            }
            return Err(err);
        }

        let response = PtyOpenResponse {
            pty_id,
            workspace_id: req.workspace_id.clone(),
            thread_id: req.thread_id.clone(),
            purpose,
            cols: req.cols,
            rows: req.rows,
            scrollback: String::new(),
            scrollback_seq: 0,
        };
        if let Some(ref cid) = req.command_id {
            self.receipts
                .lock()
                .map_err(|_| PtyError::LockPoisoned)?
                .insert(
                    cid.clone(),
                    CachedPtyReceipt::Open {
                        fingerprint,
                        response: response.clone(),
                    },
                );
        }

        Ok((response, rx))
    }

    /// Opens a new interactive PTY session (or returns a cached receipt for a replayed `command_id`).
    pub fn open(&self, req: &PtyOpenRequest) -> Result<PtyOpenResponse, PtyError> {
        self.open_and_subscribe(req).map(|(resp, _)| resp)
    }

    /// Enqueues UTF-8 terminal input bytes onto the session's dedicated writer thread without
    /// ever holding the global session mutex during blocking `write_all`/`flush`.
    pub fn write(&self, pty_id: &PtyId, data: &[u8]) -> Result<(), PtyError> {
        let sender = {
            let guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            let session = guard
                .get(pty_id)
                .filter(|s| s.published)
                .ok_or(PtyError::NotFound)?;
            session.write_tx.clone().ok_or(PtyError::NotFound)?
        };
        match sender.try_send(data.to_vec()) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(PtyError::InputBufferFull),
            Err(TrySendError::Disconnected(_)) => Err(PtyError::NotFound),
        }
    }

    /// Resizes an active PTY session within `1..=1000`.
    pub fn resize(&self, pty_id: &PtyId, cols: u16, rows: u16) -> Result<(), PtyError> {
        self.resize_with_seq(pty_id, cols, rows).map(|_| ())
    }

    /// Resizes an active PTY session within `1..=1000` and returns the session's strictly
    /// increasing per-PTY `resize_seq` assigned under the session lock.
    pub fn resize_with_seq(&self, pty_id: &PtyId, cols: u16, rows: u16) -> Result<u64, PtyError> {
        validate_dims(cols, rows)?;
        let mut guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
        let session = guard
            .get_mut(pty_id)
            .filter(|s| s.published)
            .ok_or(PtyError::NotFound)?;
        session
            .master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| PtyError::Runtime(err.to_string()))?;
        session.cols = cols;
        session.rows = rows;
        session.resize_seq = session.resize_seq.saturating_add(1);
        Ok(session.resize_seq)
    }

    /// Waits until any in-flight coalescer finalization (including `closed_history` insertion and
    /// `on_close` callback execution) for `pty_id` has completed.
    fn wait_finalization_for(&self, pty_id: &PtyId) -> Result<(), PtyError> {
        let (lock, cv) = &*self.in_flight_finalizing;
        let guard = lock.lock().map_err(|_| PtyError::LockPoisoned)?;
        let _guard = cv
            .wait_while(guard, |set| set.contains(pty_id))
            .map_err(|_| PtyError::LockPoisoned)?;
        Ok(())
    }

    /// Closes an active PTY session, killing and reaping its child process cleanly without
    /// blocking on a stalled stdin pipe, and waits for both output drain and `on_close`
    /// finalization to complete before returning.
    pub fn close(&self, command_id: Option<&CommandId>, pty_id: &PtyId) -> Result<bool, PtyError> {
        self.close_inner(command_id, pty_id, false)
    }

    fn close_inner(
        &self,
        command_id: Option<&CommandId>,
        pty_id: &PtyId,
        allow_unpublished: bool,
    ) -> Result<bool, PtyError> {
        if let Some(cid) = command_id {
            let receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
            if let Some(existing) = receipts.get(cid) {
                return match existing {
                    CachedPtyReceipt::Close {
                        pty_id: prev_id,
                        closed,
                    } if prev_id == pty_id => Ok(*closed),
                    _ => Err(PtyError::IdempotencyConflict),
                };
            }
        }

        let target = {
            let mut guard = self.sessions.lock().map_err(|_| PtyError::LockPoisoned)?;
            match guard.get_mut(pty_id) {
                Some(session) if !allow_unpublished && !session.published => {
                    return Err(PtyError::NotFound);
                }
                Some(session) => {
                    // Stop accepting new stdin immediately without blocking global session map.
                    session.write_tx.take();
                    Some((
                        Arc::clone(&session.child),
                        Arc::clone(&session.scrollback),
                        Arc::clone(&session.drained),
                    ))
                }
                None => None,
            }
        };

        let closed = if let Some((child, scrollback, drained)) = target {
            let exit_code = shutdown_child(&child);
            let mut state = scrollback.lock().map_err(|_| PtyError::LockPoisoned)?;
            state
                .drain_deadline
                .get_or_insert(Instant::now() + PTY_DRAIN_TIMEOUT);
            state.exit_code = exit_code.or(state.exit_code);
            // Wait boundedly for the coalescer to publish the final read (`closed == true`).
            let (state, _) = drained
                .wait_timeout_while(state, PTY_DRAIN_TIMEOUT * 2, |s| !s.closed)
                .map_err(|_| PtyError::LockPoisoned)?;
            if !state.closed {
                return Err(PtyError::Runtime(
                    "timed out draining PTY output".to_owned(),
                ));
            }
            // Wait until `on_close` has completed (`finalized == true`) so persistence finishes
            // strictly before `close()` returns.
            let state = drained
                .wait_while(state, |s| !s.finalized)
                .map_err(|_| PtyError::LockPoisoned)?;
            drop(state);
            self.wait_finalization_for(pty_id)?;
            true
        } else {
            // Even if the child exited naturally just before `close()` ran, wait for any
            // in-flight `on_close` callback for `pty_id` to complete before returning.
            self.wait_finalization_for(pty_id)?;
            false
        };

        if let Some(cid) = command_id {
            let mut receipts = self.receipts.lock().map_err(|_| PtyError::LockPoisoned)?;
            receipts.insert(
                cid.clone(),
                CachedPtyReceipt::Close {
                    pty_id: pty_id.clone(),
                    closed,
                },
            );
        }

        Ok(closed)
    }

    /// Terminates a PTY session (including staged/unpublished ones), marks it discarded so even a
    /// delayed coalescer after a drain timeout can never publish it into `closed_history` or invoke
    /// `on_close`, waits for any in-flight finalization, and scrubs `closed_history`.
    pub fn abort_and_forget(&self, pty_id: &PtyId) {
        if let Ok(mut discarded) = self.discarded.lock() {
            discarded.insert(pty_id.clone());
        }
        let _ = self.close_inner(None, pty_id, true);
        let _ = self.wait_finalization_for(pty_id);
        self.forget_closed(pty_id);
        // Only clear `discarded` when the session is completely absent from `sessions` and
        // `in_flight_finalizing`; if `close_inner` timed out, leave `pty_id` marked discarded so
        // the delayed coalescer suppresses publication when it eventually finishes.
        if let Ok(sessions) = self.sessions.lock()
            && !sessions.contains_key(pty_id)
            && let Ok(finalizing) = self.in_flight_finalizing.0.lock()
            && !finalizing.contains(pty_id)
            && let Ok(mut discarded) = self.discarded.lock()
        {
            discarded.remove(pty_id);
        }
    }

    /// Removes a closed session from the bounded in-memory `closed_history` cache.
    pub fn forget_closed(&self, pty_id: &PtyId) {
        if let Ok(mut history) = self.closed_history.lock() {
            history.entries.remove(pty_id);
            history.order.retain(|id| id != pty_id);
        }
    }

    /// Terminates and reaps every active PTY session (used during graceful server shutdown),
    /// draining all in-flight `on_close` callbacks while guaranteeing termination even if a
    /// pathological session fails to drain within its timeout.
    pub fn close_all(&self) {
        loop {
            let ids: Vec<_> = match self.sessions.lock() {
                Ok(guard) => guard.keys().cloned().collect(),
                Err(_) => return,
            };
            if ids.is_empty() {
                let (lock, cv) = &*self.in_flight_finalizing;
                if let Ok(guard) = lock.lock() {
                    drop(cv.wait_while(guard, |set| !set.is_empty()));
                }
                let still_empty = self.sessions.lock().map_or(true, |g| g.is_empty());
                if still_empty {
                    break;
                }
                continue;
            }
            for id in ids {
                if self.close_inner(None, &id, true).is_err() {
                    // Force-remove a stalled session so shutdown/`Drop` never spins forever.
                    if let Ok(mut discarded) = self.discarded.lock() {
                        discarded.insert(id.clone());
                    }
                    if let Ok(mut guard) = self.sessions.lock()
                        && let Some(mut stalled) = guard.remove(&id)
                    {
                        let _ = stalled.shutdown();
                    }
                }
            }
        }
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

struct SpawnedPtyIo {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    pid: Option<u32>,
}

fn spawn_pty_io(
    req: &PtyOpenRequest,
    explicit_command: Option<(&str, &[String])>,
) -> Result<SpawnedPtyIo, PtyError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: req.rows,
            cols: req.cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| PtyError::Runtime(err.to_string()))?;

    let cmd = if let Some((program, args)) = explicit_command {
        build_pty_command_with_args(program, args, &req.cwd)
    } else {
        let shell_bin = req
            .shell
            .clone()
            .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "/bin/sh".to_owned());
        build_pty_command(&shell_bin, &req.cwd)
    };
    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|err| PtyError::Runtime(err.to_string()))?;
    let pid = child.process_id();
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| PtyError::Runtime(err.to_string()))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|err| PtyError::Runtime(err.to_string()))?;

    Ok(SpawnedPtyIo {
        master: pair.master,
        child,
        reader,
        writer,
        pid,
    })
}

fn spawn_writer_thread(
    pty_id: &PtyId,
    mut writer: Box<dyn Write + Send>,
    rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), PtyError> {
    thread::Builder::new()
        .name(format!("oap-pty-wr-{}", pty_id.as_str()))
        .spawn(move || {
            while let Ok(chunk) = rx.recv() {
                if writer.write_all(&chunk).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        })
        .map(|_| ())
        .map_err(|err| PtyError::Runtime(format!("failed to spawn pty writer thread: {err}")))
}

fn finalize_closed_session(
    pty_id: &PtyId,
    session: &PtySession,
    exit_code: Option<i32>,
    history: Option<&mut ClosedHistory>,
    output_tx: &broadcast::Sender<PtyOutputEvent>,
) -> PtySessionSummary {
    let mut summary = session.summary(pty_id);
    summary.closed = true;

    let (scroll_text, scroll_seq) = if let Ok(mut state) = session.scrollback.lock() {
        if state.closed {
            summary.exit_code = state.exit_code;
        } else {
            state.closed = true;
            state.exit_code = state.exit_code.or(exit_code);
            summary.exit_code = state.exit_code;
            state.output_seq = state.output_seq.saturating_add(1);
            let close_seq = state.output_seq;
            if history.is_some() {
                let _ = output_tx.send(PtyOutputEvent {
                    pty_id: pty_id.clone(),
                    seq: close_seq,
                    data: String::new(),
                    closed: true,
                    exit_code: state.exit_code,
                });
            }
        }
        (
            String::from_utf8_lossy(&state.bytes).into_owned(),
            state.output_seq,
        )
    } else {
        (String::new(), 0)
    };

    if let Some(history) = history {
        history.record(summary.clone(), session.published, scroll_text, scroll_seq);
    }
    summary
}

struct FinalizingFlightGuard {
    state: Arc<(Mutex<HashSet<PtyId>>, Condvar)>,
    pty_id: PtyId,
}

impl FinalizingFlightGuard {
    fn enter(state: &Arc<(Mutex<HashSet<PtyId>>, Condvar)>, pty_id: PtyId) -> Self {
        let (lock, _) = &**state;
        if let Ok(mut set) = lock.lock() {
            set.insert(pty_id.clone());
        }
        Self {
            state: Arc::clone(state),
            pty_id,
        }
    }
}

impl Drop for FinalizingFlightGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        if let Ok(mut set) = lock.lock() {
            set.remove(&self.pty_id);
            cv.notify_all();
        }
    }
}

struct ReaderThreadContext {
    pty_id: PtyId,
    reader: Box<dyn Read + Send>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    scrollback: Arc<Mutex<ScrollbackState>>,
    sessions: Arc<Mutex<HashMap<PtyId, PtySession>>>,
    closed_history: Arc<Mutex<ClosedHistory>>,
    output_tx: broadcast::Sender<PtyOutputEvent>,
    on_close: Option<PtyCloseCallback>,
    in_flight_finalizing: Arc<(Mutex<HashSet<PtyId>>, Condvar)>,
    discarded: Arc<Mutex<HashSet<PtyId>>>,
}

fn spawn_reader_thread(ctx: ReaderThreadContext) -> Result<(), PtyError> {
    let ReaderThreadContext {
        pty_id,
        mut reader,
        child,
        scrollback,
        sessions,
        closed_history,
        output_tx,
        on_close,
        in_flight_finalizing,
        discarded,
    } = ctx;
    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(PTY_READER_CHANNEL_CAPACITY);
    let rd_name = format!("oap-pty-rd-{}", pty_id.as_str());
    thread::Builder::new()
        .name(rd_name)
        .spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if chunk_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        })
        .map_err(|err| PtyError::Runtime(format!("failed to spawn pty reader thread: {err}")))?;

    let coal_name = format!("oap-pty-coal-{}", pty_id.as_str());
    thread::Builder::new()
        .name(coal_name)
        .spawn(move || {
            let mut last_flush: Option<Instant> = None;
            loop {
                // Descendants may hold the slave open after the shell is reaped.
                let deadline = scrollback.lock().ok().and_then(|s| s.drain_deadline);
                let wait = deadline.map_or(PTY_DRAIN_TIMEOUT / 2, |end| {
                    end.saturating_duration_since(Instant::now())
                });
                if wait.is_zero() {
                    for chunk in chunk_rx.try_iter().take(PTY_READER_CHANNEL_CAPACITY) {
                        flush_pty_batch(&pty_id, &chunk, &scrollback, &output_tx);
                    }
                    break;
                }
                let mut batch = match chunk_rx.recv_timeout(wait) {
                    Ok(batch) => batch,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let eof = collect_coalesced_burst(&chunk_rx, &mut batch, last_flush);
                if !flush_pty_batch(&pty_id, &batch, &scrollback, &output_tx) {
                    break;
                }
                last_flush = Some(Instant::now());
                if eof {
                    break;
                }
            }

            let exit_code = reap_exit_code_bounded(&child);
            finalize_reader_exit(ReaderExitContext {
                pty_id: &pty_id,
                exit_code,
                sessions: &sessions,
                closed_history: &closed_history,
                output_tx: &output_tx,
                on_close: on_close.as_ref(),
                in_flight_finalizing: &in_flight_finalizing,
                discarded: &discarded,
            });
        })
        .map(|_| ())
        .map_err(|err| PtyError::Runtime(format!("failed to spawn pty coalescer thread: {err}")))
}

#[derive(Clone, Copy)]
struct ReaderExitContext<'a> {
    pty_id: &'a PtyId,
    exit_code: Option<i32>,
    sessions: &'a Arc<Mutex<HashMap<PtyId, PtySession>>>,
    closed_history: &'a Arc<Mutex<ClosedHistory>>,
    output_tx: &'a broadcast::Sender<PtyOutputEvent>,
    on_close: Option<&'a PtyCloseCallback>,
    in_flight_finalizing: &'a Arc<(Mutex<HashSet<PtyId>>, Condvar)>,
    discarded: &'a Arc<Mutex<HashSet<PtyId>>>,
}

struct FinalizedNotifyGuard {
    scrollback: Arc<Mutex<ScrollbackState>>,
    drained: Arc<Condvar>,
}

impl Drop for FinalizedNotifyGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.scrollback.lock() {
            state.finalized = true;
        }
        self.drained.notify_all();
    }
}

fn finalize_reader_exit(ctx: ReaderExitContext<'_>) {
    // Hold `sessions` lock across `in_flight_finalizing` registration, `discarded` check,
    // AND `closed_history` publication so `attach_and_snapshot` can never observe a
    // transient `NotFound` gap and `abort_and_forget` can never race delayed publication.
    let finalized = {
        let mut guard = ctx.sessions.lock().ok();
        let removed = guard.as_mut().and_then(|g| g.remove(ctx.pty_id));
        let res = removed.map(|session| {
            let flight = FinalizingFlightGuard::enter(ctx.in_flight_finalizing, ctx.pty_id.clone());
            let is_discarded = ctx.discarded.lock().is_ok_and(|mut s| s.remove(ctx.pty_id));
            let drained = Arc::clone(&session.drained);
            let scrollback_ref = Arc::clone(&session.scrollback);
            let summary = if is_discarded {
                let _ = finalize_closed_session(
                    ctx.pty_id,
                    &session,
                    ctx.exit_code,
                    None,
                    ctx.output_tx,
                );
                None
            } else {
                ctx.closed_history.lock().ok().map(|mut history| {
                    finalize_closed_session(
                        ctx.pty_id,
                        &session,
                        ctx.exit_code,
                        Some(&mut history),
                        ctx.output_tx,
                    )
                })
            };
            (summary, drained, scrollback_ref, flight)
        });
        drop(guard);
        res
    };
    if let Some((summary, drained, scrollback_ref, _flight)) = finalized {
        // Guard guarantees `state.finalized = true` and `drained.notify_all()` run BEFORE
        // `_flight` drops even if `on_close` panics, so `close()` waiters are never stranded.
        let _notify_guard = FinalizedNotifyGuard {
            scrollback: scrollback_ref,
            drained,
        };
        if let (Some(summary), Some(cb)) = (summary, ctx.on_close) {
            cb(&summary);
        }
    }
}

fn reap_exit_code_bounded(child: &Arc<Mutex<Box<dyn Child + Send + Sync>>>) -> Option<i32> {
    // On Unix, closing the slave PTY FD during process exit can deliver EOF to the master reader
    // microseconds before the kernel marks the child waitable for `try_wait(WNOHANG)`. Poll
    // boundedly so genuine process exits report their real exit code without hanging if a live
    // process deliberately closes its stdio FDs.
    let deadline = Instant::now() + Duration::from_millis(100);
    loop {
        let status = child.lock().ok().and_then(|mut c| c.try_wait().ok());
        match status {
            Some(Some(st)) => return i32::try_from(st.exit_code()).ok(),
            Some(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            _ => return None,
        }
    }
}

fn collect_coalesced_burst(
    chunk_rx: &mpsc::Receiver<Vec<u8>>,
    batch: &mut Vec<u8>,
    last_flush: Option<Instant>,
) -> bool {
    let mut eof = false;
    while batch.len() < PTY_COALESCE_MAX_BYTES {
        match chunk_rx.try_recv() {
            Ok(next) => batch.extend_from_slice(&next),
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => {
                eof = true;
                break;
            }
        }
    }
    if eof || batch.len() >= PTY_COALESCE_MAX_BYTES {
        return eof;
    }

    // Flush isolated single keystrokes after idle immediately (zero added echo latency);
    // coalesce rapid tiny bursts within a <= 4 ms window.
    let isolated_keystroke = batch.len() <= PTY_COALESCE_SINGLE_KEY_MAX_BYTES
        && last_flush.is_none_or(|t| t.elapsed() >= PTY_COALESCE_IDLE_GAP);
    if isolated_keystroke {
        return false;
    }

    let deadline = Instant::now() + PTY_COALESCE_WINDOW;
    while batch.len() < PTY_COALESCE_MAX_BYTES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match chunk_rx.recv_timeout(remaining) {
            Ok(next) => batch.extend_from_slice(&next),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                eof = true;
                break;
            }
        }
    }
    eof
}

fn flush_pty_batch(
    pty_id: &PtyId,
    chunk: &[u8],
    scrollback: &Arc<Mutex<ScrollbackState>>,
    output_tx: &broadcast::Sender<PtyOutputEvent>,
) -> bool {
    let text = String::from_utf8_lossy(chunk).into_owned();
    let Ok(mut state) = scrollback.lock() else {
        return false;
    };
    // Never append, advance output_seq, or broadcast once closed.
    if state.closed {
        return false;
    }
    state.bytes.extend_from_slice(chunk);
    if state.bytes.len() > MAX_SCROLLBACK_BYTES {
        let excess = state.bytes.len() - MAX_SCROLLBACK_BYTES;
        state.bytes.drain(..excess);
    }
    state.output_seq = state.output_seq.saturating_add(1);
    let seq = state.output_seq;
    // Send while holding `scrollback` so `attach_and_snapshot` sees a
    // strictly linearizable `(scrollback, scrollback_seq, rx)` cut.
    let _ = output_tx.send(PtyOutputEvent {
        pty_id: pty_id.clone(),
        seq,
        data: text,
        closed: false,
        exit_code: None,
    });
    true
}

const fn validate_dims(cols: u16, rows: u16) -> Result<(), PtyError> {
    if cols < PTY_DIM_MIN || cols > PTY_DIM_MAX || rows < PTY_DIM_MIN || rows > PTY_DIM_MAX {
        return Err(PtyError::InvalidDimensions {
            min: PTY_DIM_MIN,
            max: PTY_DIM_MAX,
        });
    }
    Ok(())
}

fn generate_pty_id() -> Result<PtyId, PtyError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| PtyError::Runtime(err.to_string()))?;
    PtyId::new(format!("pty_{}", HEXLOWER.encode(&bytes)))
        .map_err(|err| PtyError::Runtime(err.to_string()))
}

#[cfg(test)]
mod unit_tests {
    use std::error::Error;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use oap_domain::WorkspaceId;

    use super::{PtyError, PtyManager, PtyOpenRequest};

    #[cfg(unix)]
    #[test]
    fn discarded_session_suppresses_delayed_coalescer_publication_and_callback()
    -> Result<(), Box<dyn Error>> {
        let temp = tempfile::tempdir()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let manager = PtyManager::with_on_close(Arc::new(move |_| {
            calls_cb.fetch_add(1, Ordering::SeqCst);
        }));

        let (opened, _rx) = manager.open_staged_and_subscribe(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_discard_unit")?,
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })?;
        manager.publish(&opened.pty_id);

        // Simulate `abort_and_forget` marking `discarded` and returning early before the coalescer
        // observes EOF (as happens when `close_inner` times out on a slow drain).
        manager
            .discarded
            .lock()
            .map_err(|_| "discarded lock poisoned")?
            .insert(opened.pty_id.clone());

        // Let the shell exit naturally so the delayed coalescer runs `finalize_reader_exit`.
        manager.write(&opened.pty_id, b"exit 0\n")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while manager.active_count() > 0 {
            assert!(Instant::now() < deadline, "coalescer did not exit in time");
            std::thread::sleep(Duration::from_millis(10));
        }
        manager.wait_finalization_for(&opened.pty_id)?;

        assert_eq!(manager.list(None).len(), 0);
        assert!(matches!(
            manager.attach(&opened.pty_id),
            Err(PtyError::NotFound)
        ));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "discarded delayed coalescer must suppress on_close"
        );
        assert!(
            !manager
                .discarded
                .lock()
                .map_err(|_| "discarded lock poisoned")?
                .contains(&opened.pty_id),
            "coalescer must consume discarded entry on exit"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn panicking_on_close_callback_still_notifies_close_waiters_and_clears_flight_set()
    -> Result<(), Box<dyn Error>> {
        use std::sync::{Condvar, Mutex, mpsc};

        struct ReleaseCallbackOnDrop(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for ReleaseCallbackOnDrop {
            fn drop(&mut self) {
                if let Ok(mut go) = self.0.0.lock() {
                    *go = true;
                    self.0.1.notify_all();
                }
            }
        }

        let temp = tempfile::tempdir()?;
        let entered = Arc::new(AtomicBool::new(false));
        let entered_cb = Arc::clone(&entered);
        let (cb_entered_tx, cb_entered_rx) = mpsc::channel();
        let release_cb = Arc::new((Mutex::new(false), Condvar::new()));
        let release_cb_clone = Arc::clone(&release_cb);

        let manager = PtyManager::with_on_close(Arc::new(move |_| {
            entered_cb.store(true, Ordering::SeqCst);
            let _ = cb_entered_tx.send(());
            let (lock, cv) = &*release_cb_clone;
            if let Ok(guard) = lock.lock() {
                drop(cv.wait_while(guard, |go| !*go));
            }
            std::panic::resume_unwind(Box::new("simulated on_close unwind"));
        }));
        // Declared AFTER `manager` (LIFO drop order) so any early `?` error unblocks `on_close`
        // BEFORE `PtyManager::drop` runs `close_all()`.
        let release_guard = ReleaseCallbackOnDrop(Arc::clone(&release_cb));

        let opened = manager.open(&PtyOpenRequest {
            command_id: None,
            workspace_id: WorkspaceId::new("ws_panic_cb")?,
            thread_id: None,
            cwd: temp.path().to_path_buf(),
            cols: 80,
            rows: 24,
            shell: Some("/bin/sh".to_owned()),
        })?;

        let (scrollback, drained) = {
            let guard = manager
                .sessions
                .lock()
                .map_err(|_| "sessions lock poisoned")?;
            let session = guard.get(&opened.pty_id).ok_or("missing active session")?;
            (
                Arc::clone(&session.scrollback),
                Arc::clone(&session.drained),
            )
        };

        // Trigger natural exit so `closed == true && finalized == false` inside `on_close`.
        manager.write(&opened.pty_id, b"exit 0\n")?;
        cb_entered_rx.recv_timeout(Duration::from_secs(3))?;

        // Park a dedicated waiter on `drained.wait_timeout` directly (NOT `wait_timeout_while`,
        // whose stdlib predicate recheck can mask a missing `notify_all()` after timeout!).
        let (waiter_parked_tx, waiter_parked_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || -> Result<bool, String> {
            let mut state = scrollback
                .lock()
                .map_err(|_| "scrollback lock poisoned".to_owned())?;
            if !state.closed || state.finalized {
                return Err(format!(
                    "expected closed=true finalized=false, got closed={} finalized={}",
                    state.closed, state.finalized
                ));
            }
            let _ = waiter_parked_tx.send(());
            while !state.finalized {
                let (next_state, wait_res) = drained
                    .wait_timeout(state, Duration::from_millis(500))
                    .map_err(|_| "scrollback lock poisoned".to_owned())?;
                state = next_state;
                if wait_res.timed_out() {
                    return Ok(false);
                }
            }
            Ok(true)
        });

        waiter_parked_rx.recv_timeout(Duration::from_secs(2))?;
        // Release `on_close` to unwind while the waiter is parked on `drained`.
        drop(release_guard);

        let notified_before_timeout = waiter
            .join()
            .map_err(|_| "waiter thread panicked")?
            .map_err(std::io::Error::other)?;
        assert!(
            notified_before_timeout,
            "FinalizedNotifyGuard::drop must wake drained waiters via notify_all() on unwind"
        );
        manager.wait_finalization_for(&opened.pty_id)?;
        assert!(entered.load(Ordering::SeqCst));
        assert!(
            manager
                .in_flight_finalizing
                .0
                .lock()
                .map_err(|_| "flight lock poisoned")?
                .is_empty(),
            "flight set must clear even when on_close unwinds"
        );
        Ok(())
    }
}
