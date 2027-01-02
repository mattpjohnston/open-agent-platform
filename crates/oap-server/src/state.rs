//! Shared server state coordinating durable SQLite WAL storage, receipt-first idempotency,
//! commit-ordered broadcast publication, active harness sessions, PTYs, and outbox lanes.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use oap_domain::{
    CommandId, Decision, DecisionReceipt, DomainCommand, DomainError, DomainEvent, EventEnvelope,
    EventLogId, HarnessKind, OutboxLane, PriorityClass, RpcErrorCode, ThreadId, TurnId,
    WorkspaceId,
};
use oap_harness::{HarnessRegistry, HarnessSession};
use oap_pty::{CommandOutputHub, PtyManager};
use oap_store::{
    CommandReceiptStatus, CommitOutcome, CommitRequest, EventSink, SqliteEventStore, StoreError,
};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};

use crate::ServerError;
use crate::config::ServerConfig;
use crate::hub::BroadcastHub;
use crate::security::{SecretBackstop, compute_session_cookie_tag, generate_session_cookie_key};

/// Cached active harness session keyed by `ThreadId`, carrying its [`HarnessKind`], optional
/// `harness_id`, optional effective `model`, per-session honey-token canary, and active
/// [`TurnId`] so model/harness/mode switches restart and resume cleanly.
#[derive(Clone)]
pub struct ActiveHarnessEntry {
    /// Harness backend kind backing `session`.
    pub harness: HarnessKind,
    /// Optional explicit harness descriptor ID backing `session`.
    pub harness_id: Option<String>,
    /// Optional effective model identifier configured on `session`.
    pub model: Option<String>,
    /// Active multi-turn harness session handle.
    pub session: Arc<dyn HarnessSession>,
    /// Per-session random honey-token canary (`oap_canary_<32hex>`).
    pub canary: String,
    /// Turn identifier currently executing on `session`, if any.
    pub active_turn_id: Option<TurnId>,
}

impl std::fmt::Debug for ActiveHarnessEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveHarnessEntry")
            .field("harness", &self.harness)
            .field("active_turn_id", &self.active_turn_id)
            .finish_non_exhaustive()
    }
}

/// One-shot callback invoked with the provisioned workspace path right before a simulated
/// workspace commit failure returns.
pub type WorkspaceCommitFailureHook = Box<dyn FnOnce(&std::path::Path) + Send>;

/// Shared control-plane state held behind `Arc<AppState>`.
pub struct AppState {
    /// Validated server configuration.
    pub config: ServerConfig,
    /// Actual live bound socket address (exact port even when configured with port `0`).
    pub bound_addr: SocketAddr,
    /// Semver package version string.
    pub version: String,
    /// Immutable active event log epoch ID.
    pub event_log_id: EventLogId,
    /// Interactive `portable-pty` session manager (declared before `store` so `Drop` closes and
    /// persists final PTY exit metadata before SQLite checkpoints and closes).
    pub pty_manager: Arc<PtyManager>,
    /// Bundled SQLite WAL + FTS5 event sink. Never hold the guard across `.await`.
    pub store: Arc<Mutex<SqliteEventStore>>,
    /// Single-encode WebSocket broadcast fan-out hub.
    pub hub: Arc<BroadcastHub>,
    /// Ephemeral live command stdout/stderr broadcast hub (bypasses SQLite).
    pub command_output_hub: Arc<CommandOutputHub>,
    /// Harness adapter registry (`mock`, `claude`, `codex`, `pi`, `acp`).
    pub harnesses: Arc<HarnessRegistry>,
    /// Short-lived cache for `harness.list` probes so repeated cold-start requests avoid
    /// re-spawning external CLI `--version` subprocesses.
    harness_list_cache: Mutex<Option<(std::time::Instant, Vec<oap_domain::HarnessDescriptor>)>>,
    /// Active multi-turn harness sessions keyed by `ThreadId`.
    pub active_sessions: Mutex<HashMap<ThreadId, ActiveHarnessEntry>>,
    /// In-flight session startup signals keyed by `ThreadId` so `steer_turn` waits for startup
    /// instead of racing ahead and failing with "no active harness session".
    pub starting_sessions: Mutex<HashMap<ThreadId, Arc<Notify>>>,
    /// Active/most-recent per-thread honey-token canary used for streaming and `diff.get` scanning.
    pub thread_canaries: Mutex<HashMap<ThreadId, String>>,
    /// Per-server CSPRNG HMAC key used to sign/verify `HttpOnly` `oap_session` cookies.
    session_cookie_key: [u8; 32],
    /// Optional per-thread execution priority override (defaults to [`PriorityClass::Craft`]).
    pub thread_priorities: Mutex<HashMap<ThreadId, PriorityClass>>,
    /// Linear-time secret scanner and canary guard.
    pub secret_backstop: SecretBackstop,
    /// High-priority wakeup signal for the `Cancel` outbox lane.
    pub cancel_notify: Arc<Notify>,
    /// Wakeup signal for the `ProviderTurn` outbox lane.
    pub provider_notify: Arc<Notify>,
    /// Wakeup signal for the `Checkpoint` outbox lane.
    pub checkpoint_notify: Arc<Notify>,
    /// Deterministic one-shot fault injection flag for workspace commit rollback tests.
    fail_next_workspace_commit: AtomicBool,
    /// Optional hook invoked with the provisioned workspace path right before a simulated
    /// workspace commit failure returns, enabling deterministic rollback safety tests.
    workspace_commit_failure_hook: Mutex<Option<WorkspaceCommitFailureHook>>,
    fail_next_revert_commit: AtomicBool,
    /// Deterministic one-shot fault injection flag for workspace ownership verification tests.
    fail_next_workspace_ownership_check: AtomicBool,
    /// Deterministic one-shot fault injection flag for WebSocket subscribe SQLite failure tests.
    fail_next_subscribe_load: AtomicBool,
    /// Deterministic one-shot fault injection flag for `git.commit` intermediate checkpoint tests.
    fail_next_git_commit_intermediate: AtomicBool,
    /// Deterministic one-shot fault injection flag for `git.open_pr` intermediate checkpoint tests.
    fail_next_git_open_pr_intermediate: AtomicBool,
    /// Deterministic one-shot fault injection flag for `git.open_pr` final SQLite receipt commit tests.
    fail_next_git_open_pr_finalize: AtomicBool,
    /// Observed count of `git.open_pr` push phase invocations (strictly for regression tests).
    git_open_pr_push_attempts: AtomicUsize,
    /// Optional explicit `gh` binary override strictly for isolated tests without mutating `PATH`.
    gh_binary_override: Mutex<Option<PathBuf>>,
    /// In-memory active-flight set preventing concurrent `git.open_pr` retries on the same
    /// `command_id` from racing a persisted `PendingPrCheckpoint` intermediate receipt.
    active_git_open_pr_commands: Mutex<HashSet<CommandId>>,
    /// In-memory active-flight set preventing concurrent `pty.open` / `pty.close` retries on the
    /// same `command_id` from racing durable SQLite receipt completion.
    active_pty_commands: Mutex<HashSet<CommandId>>,
    /// Deterministic one-shot fault injection flag for `pty.open` receipt completion rollback tests.
    fail_next_pty_open_complete: AtomicBool,
    /// Deterministic one-shot fault injection flag for `fail_reservation` double-fault tests.
    fail_next_reservation_fail: AtomicBool,
    /// Deterministic one-shot fault injection flag for `ToolStarted`/`ToolCompleted` persistence tests.
    fail_next_tool_event_persist: AtomicBool,
    /// Deterministic one-shot fault injection flag specifically for `ToolCompleted` persistence tests.
    fail_next_tool_completed_persist: AtomicBool,
    /// Workspaces currently executing an unlocked `thread.revert` file restore.
    reverting_workspaces: Mutex<HashSet<WorkspaceId>>,
    /// Optional two-step test barrier waited on twice inside `thread.revert`'s unlocked restore window.
    revert_apply_barrier: Mutex<Option<Arc<Barrier>>>,
    /// Serialize workspace provisioning and rollback, local Git commits, checkpoint
    /// capture and file restores. Acquire before taking the store guard.
    pub(crate) workspace_provision_mu: tokio::sync::Mutex<()>,
    /// Shutdown flag flipped atomically before notifying `ws_shutdown_tx` so pending WebSocket
    /// upgrades fail closed even when zero active receivers exist yet.
    ws_shutting_down: AtomicBool,
    /// Shutdown signal observed by active WebSocket session tasks so they release `Arc<AppState>`.
    ws_shutdown_tx: watch::Sender<bool>,
    /// Detached active WebSocket task tracker so `WsTaskGuard` decrements strictly AFTER a socket
    /// task drops its `Arc<AppState>` handle.
    ws_drain: Arc<WsDrainTracker>,
}

/// Detached active WebSocket counter notified once every WebSocket handler has dropped `AppState`.
pub(crate) struct WsDrainTracker {
    active_ws_tasks: AtomicUsize,
    ws_drained_notify: Notify,
}

impl WsDrainTracker {
    fn new() -> Self {
        Self {
            active_ws_tasks: AtomicUsize::new(0),
            ws_drained_notify: Notify::new(),
        }
    }

    fn inc(&self) {
        self.active_ws_tasks.fetch_add(1, Ordering::SeqCst);
    }

    fn dec(&self) {
        if self.active_ws_tasks.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.ws_drained_notify.notify_waiters();
        }
    }
}

/// RAII guard tracking an active WebSocket task without holding `Arc<AppState>`.
pub(crate) struct WsTaskGuard {
    tracker: Arc<WsDrainTracker>,
}

impl Drop for WsTaskGuard {
    fn drop(&mut self) {
        self.tracker.dec();
    }
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("version", &self.version)
            .field("event_log_id", &self.event_log_id)
            .field("bound_addr", &self.bound_addr)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Constructs a new [`AppState`] from a validated [`ServerConfig`].
    pub fn new(config: ServerConfig) -> Result<Self, ServerError> {
        let bound_addr = config.listen_addr;
        Self::new_with_bound_addr(config, bound_addr)
    }

    /// Constructs a new [`AppState`] bound to a live [`SocketAddr`], opening file-backed SQLite
    /// via [`SqliteEventStore::open_exclusive`] so two live servers can never share one database.
    pub fn new_with_bound_addr(
        config: ServerConfig,
        bound_addr: SocketAddr,
    ) -> Result<Self, ServerError> {
        let store = match config.db_path {
            Some(ref path) => SqliteEventStore::open_exclusive(path)?,
            None => SqliteEventStore::open_in_memory()?,
        };
        let event_log_id = store.event_log_id().clone();

        let harnesses =
            Arc::new(config.harness_registry.clone().unwrap_or_else(
                || match config.paths.as_ref() {
                    Some(paths) => HarnessRegistry::with_mock_and_harnesses_path(
                        config.mock_harness_config.clone(),
                        paths.harnesses_config_path.as_deref(),
                    ),
                    None => HarnessRegistry::with_mock_config(config.mock_harness_config.clone()),
                },
            ));
        let hub = Arc::new(BroadcastHub::new(config.per_client_queue_capacity));
        let (ws_shutdown_tx, _) = watch::channel(false);
        let session_cookie_key = generate_session_cookie_key()
            .map_err(|err| ServerError::Store(StoreError::RandomFailure(err.to_string())))?;
        let store = Arc::new(Mutex::new(store));
        let store_weak = Arc::downgrade(&store);
        let pty_manager = Arc::new(PtyManager::with_on_close(Arc::new(move |summary| {
            let Some(store_arc) = store_weak.upgrade() else {
                return;
            };
            let now_ms = Self::now_ms();
            if let Ok(mut guard) = store_arc.lock() {
                let _ = guard.mark_pty_session_closed(
                    &summary.pty_id,
                    Some((summary.cols, summary.rows, summary.resize_seq)),
                    summary.exit_code,
                    now_ms,
                );
            }
        })));

        Ok(Self {
            config,
            bound_addr,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            event_log_id,
            pty_manager,
            store,
            hub,
            command_output_hub: Arc::new(CommandOutputHub::default()),
            harnesses,
            harness_list_cache: Mutex::new(None),
            active_sessions: Mutex::new(HashMap::new()),
            starting_sessions: Mutex::new(HashMap::new()),
            thread_canaries: Mutex::new(HashMap::new()),
            session_cookie_key,
            thread_priorities: Mutex::new(HashMap::new()),
            secret_backstop: SecretBackstop::new(),
            cancel_notify: Arc::new(Notify::new()),
            provider_notify: Arc::new(Notify::new()),
            checkpoint_notify: Arc::new(Notify::new()),
            fail_next_workspace_commit: AtomicBool::new(false),
            workspace_commit_failure_hook: Mutex::new(None),
            fail_next_revert_commit: AtomicBool::new(false),
            fail_next_workspace_ownership_check: AtomicBool::new(false),
            fail_next_subscribe_load: AtomicBool::new(false),
            fail_next_git_commit_intermediate: AtomicBool::new(false),
            fail_next_git_open_pr_intermediate: AtomicBool::new(false),
            fail_next_git_open_pr_finalize: AtomicBool::new(false),
            git_open_pr_push_attempts: AtomicUsize::new(0),
            gh_binary_override: Mutex::new(None),
            active_git_open_pr_commands: Mutex::new(HashSet::new()),
            active_pty_commands: Mutex::new(HashSet::new()),
            fail_next_pty_open_complete: AtomicBool::new(false),
            fail_next_reservation_fail: AtomicBool::new(false),
            fail_next_tool_event_persist: AtomicBool::new(false),
            fail_next_tool_completed_persist: AtomicBool::new(false),
            reverting_workspaces: Mutex::new(HashSet::new()),
            revert_apply_barrier: Mutex::new(None),
            workspace_provision_mu: tokio::sync::Mutex::new(()),
            ws_shutting_down: AtomicBool::new(false),
            ws_shutdown_tx,
            ws_drain: Arc::new(WsDrainTracker::new()),
        })
    }

    /// Returns cached `harness.list` descriptors (15s TTL) or probes off the async runtime.
    pub async fn list_harness_descriptors(
        self: &Arc<Self>,
    ) -> Result<Vec<oap_domain::HarnessDescriptor>, &'static str> {
        const TTL: std::time::Duration = std::time::Duration::from_secs(15);
        if let Ok(guard) = self.harness_list_cache.lock()
            && let Some((captured_at, ref list)) = *guard
            && captured_at.elapsed() < TTL
        {
            return Ok(list.clone());
        }
        let harnesses = Arc::clone(&self.harnesses);
        // Spawn on a detached OS thread rather than Tokio's blocking pool so a hung external CLI
        // `--version` probe can never stall Tokio runtime shutdown after `RunningServer::shutdown`.
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("oap-harness-probe".to_owned())
            .spawn(move || {
                let _ = tx.send(harnesses.list_descriptors());
            })
            .map_err(|_| "failed to spawn harness probe thread")?;
        let descriptors = rx.await.map_err(|_| "harness probe thread panicked")?;
        if let Ok(mut guard) = self.harness_list_cache.lock() {
            *guard = Some((std::time::Instant::now(), descriptors.clone()));
        }
        Ok(descriptors)
    }

    /// Returns the expected `oap_session` cookie HMAC tag when an auth token is configured.
    pub fn expected_session_cookie_tag(&self) -> Option<String> {
        self.config
            .normalized_auth_token()
            .map(|tok| compute_session_cookie_tag(&self.session_cookie_key, tok))
    }

    /// Returns the current wall-clock Unix timestamp in milliseconds.
    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    /// Returns the latest committed event sequence number.
    pub fn latest_seq(&self) -> Result<u64, StoreError> {
        let guard = self
            .store
            .lock()
            .map_err(|_| StoreError::InvalidState("store lock poisoned"))?;
        guard.latest_seq()
    }

    /// Sets the execution priority class (`Craft` or `Chore`) for `thread_id`.
    pub fn set_thread_priority(&self, thread_id: ThreadId, priority: PriorityClass) {
        if let Ok(mut guard) = self.thread_priorities.lock() {
            guard.insert(thread_id, priority);
        }
    }

    /// Returns the execution priority class for `thread_id` (defaults to [`PriorityClass::Craft`]).
    pub fn thread_priority(&self, thread_id: &ThreadId) -> PriorityClass {
        self.thread_priorities
            .lock()
            .ok()
            .and_then(|g| g.get(thread_id).copied())
            .unwrap_or(PriorityClass::Craft)
    }

    /// Records the active session honey-token canary for `thread_id`.
    pub fn set_thread_canary(&self, thread_id: ThreadId, canary: String) {
        if let Ok(mut guard) = self.thread_canaries.lock() {
            guard.insert(thread_id, canary);
        }
    }

    /// Returns the active or most recent session honey-token canary for `thread_id`, if any.
    pub fn thread_canary(&self, thread_id: &ThreadId) -> Option<String> {
        self.thread_canaries
            .lock()
            .ok()
            .and_then(|g| g.get(thread_id).cloned())
    }

    /// Returns all active and recent session honey-token canaries across threads (deduplicated).
    pub fn all_active_canaries(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(guard) = self.thread_canaries.lock() {
            for canary in guard.values() {
                if !canary.is_empty() && !out.contains(canary) {
                    out.push(canary.clone());
                }
            }
        }
        if let Ok(guard) = self.active_sessions.lock() {
            for entry in guard.values() {
                if !entry.canary.is_empty() && !out.contains(&entry.canary) {
                    out.push(entry.canary.clone());
                }
            }
        }
        out
    }

    /// Simulates a failed receipt commit after restoring workspace files.
    pub fn inject_revert_commit_failure_once(&self) {
        self.fail_next_revert_commit.store(true, Ordering::Release);
    }

    pub(crate) fn take_revert_commit_failure(&self) -> bool {
        self.fail_next_revert_commit.swap(false, Ordering::AcqRel)
    }

    /// Arms a reusable two-party barrier waited on twice inside `thread.revert`'s unlocked restore window.
    pub fn set_revert_apply_barrier(&self, barrier: Arc<Barrier>) {
        if let Ok(mut guard) = self.revert_apply_barrier.lock() {
            *guard = Some(barrier);
        }
    }

    /// Acquires the workspace-provisioning mutex for concurrency regression tests.
    pub async fn lock_workspace_provision_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.workspace_provision_mu.lock().await
    }

    pub(crate) fn take_revert_apply_barrier(&self) -> Option<Arc<Barrier>> {
        self.revert_apply_barrier
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    }

    pub(crate) fn begin_workspace_revert(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<WorkspaceRevertGuard<'_>, RpcErrorCode> {
        let mut guard = self
            .reverting_workspaces
            .lock()
            .map_err(|_| RpcErrorCode::InternalError)?;
        if !guard.insert(workspace_id.clone()) {
            return Err(RpcErrorCode::Conflict);
        }
        Ok(WorkspaceRevertGuard {
            state: self,
            workspace_id,
        })
    }

    pub(crate) fn is_workspace_reverting(&self, workspace_id: &WorkspaceId) -> bool {
        self.reverting_workspaces
            .lock()
            .is_ok_and(|g| g.contains(workspace_id))
    }

    /// Arms a one-shot simulated SQLite commit failure for `workspace.create` rollback testing.
    pub fn inject_workspace_commit_failure_once(&self) {
        self.fail_next_workspace_commit
            .store(true, Ordering::Release);
    }

    /// Arms a one-shot simulated SQLite commit failure with a hook invoked on the newly
    /// provisioned workspace path immediately before returning the simulated error.
    pub fn inject_workspace_commit_failure_with_hook(&self, hook: WorkspaceCommitFailureHook) {
        if let Ok(mut guard) = self.workspace_commit_failure_hook.lock() {
            *guard = Some(hook);
        }
        self.fail_next_workspace_commit
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot workspace commit fault flag.
    pub(crate) fn take_workspace_commit_failure(&self) -> bool {
        self.fail_next_workspace_commit
            .swap(false, Ordering::AcqRel)
    }

    /// Consumes the optional hook attached to a simulated workspace commit failure.
    pub(crate) fn take_workspace_commit_failure_hook(&self) -> Option<WorkspaceCommitFailureHook> {
        self.workspace_commit_failure_hook
            .lock()
            .ok()
            .and_then(|mut g| g.take())
    }

    /// Arms a one-shot simulated SQLite read failure during workspace ownership verification.
    pub fn inject_workspace_ownership_check_failure_once(&self) {
        self.fail_next_workspace_ownership_check
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot workspace ownership verification fault flag.
    pub(crate) fn take_workspace_ownership_check_failure(&self) -> bool {
        self.fail_next_workspace_ownership_check
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite read failure during WebSocket `subscribe` replay/snapshot.
    pub fn inject_subscribe_load_failure_once(&self) {
        self.fail_next_subscribe_load.store(true, Ordering::Release);
    }

    /// Consumes the one-shot subscribe load fault flag.
    pub(crate) fn take_subscribe_load_failure(&self) -> bool {
        self.fail_next_subscribe_load.swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure when persisting `git.commit` `intermediate_json`.
    pub fn inject_git_commit_intermediate_failure_once(&self) {
        self.fail_next_git_commit_intermediate
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot `git.commit` intermediate persistence fault flag.
    pub(crate) fn take_git_commit_intermediate_failure(&self) -> bool {
        self.fail_next_git_commit_intermediate
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure when persisting `git.open_pr` `intermediate_json`.
    pub fn inject_git_open_pr_intermediate_failure_once(&self) {
        self.fail_next_git_open_pr_intermediate
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot `git.open_pr` intermediate persistence fault flag.
    pub(crate) fn take_git_open_pr_intermediate_failure(&self) -> bool {
        self.fail_next_git_open_pr_intermediate
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure when finalizing `git.open_pr` after PR creation.
    pub fn inject_git_open_pr_finalize_failure_once(&self) {
        self.fail_next_git_open_pr_finalize
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot `git.open_pr` finalization fault flag.
    pub(crate) fn take_git_open_pr_finalize_failure(&self) -> bool {
        self.fail_next_git_open_pr_finalize
            .swap(false, Ordering::AcqRel)
    }

    /// Records a `git.open_pr` push-phase invocation.
    pub(crate) fn record_git_open_pr_push_attempt(&self) {
        self.git_open_pr_push_attempts
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Returns the number of `git.open_pr` push-phase invocations observed by this server instance.
    pub fn git_open_pr_push_attempts(&self) -> usize {
        self.git_open_pr_push_attempts.load(Ordering::Acquire)
    }

    /// Overrides the `gh` executable path for isolated tests without mutating process `PATH`.
    pub fn set_gh_binary_override_for_tests(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.gh_binary_override.lock() {
            *guard = path;
        }
    }

    /// Returns any configured test-only `gh` binary override.
    pub(crate) fn gh_binary_override(&self) -> Option<PathBuf> {
        self.gh_binary_override.lock().ok().and_then(|g| g.clone())
    }

    /// Acquires an in-memory active-flight guard for `git.open_pr` keyed by `command_id` so two
    /// concurrent retries cannot race a persisted `PendingPrPush` intermediate receipt.
    pub(crate) fn try_acquire_git_open_pr_flight(
        self: &Arc<Self>,
        command_id: &CommandId,
    ) -> Option<GitOpenPrFlightGuard> {
        let mut active = self.active_git_open_pr_commands.lock().ok()?;
        if !active.insert(command_id.clone()) {
            return None;
        }
        Some(GitOpenPrFlightGuard {
            state: Arc::clone(self),
            command_id: command_id.clone(),
        })
    }

    /// Acquires an in-memory active-flight guard for `pty.open` / `pty.close` keyed by `command_id`
    /// so concurrent retries cannot race SQLite reservation completion or spawn duplicate PTYs.
    pub(crate) fn try_acquire_pty_command_flight(
        self: &Arc<Self>,
        command_id: &CommandId,
    ) -> Option<PtyCommandFlightGuard> {
        let mut active = self.active_pty_commands.lock().ok()?;
        if !active.insert(command_id.clone()) {
            return None;
        }
        Some(PtyCommandFlightGuard {
            state: Arc::clone(self),
            command_id: command_id.clone(),
        })
    }

    /// Arms a one-shot simulated SQLite failure inside `pty.open` completion (rollback testing).
    pub fn inject_pty_open_complete_failure_once(&self) {
        self.fail_next_pty_open_complete
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot `pty.open` completion fault flag.
    pub(crate) fn take_pty_open_complete_failure(&self) -> bool {
        self.fail_next_pty_open_complete
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure inside `fail_reservation` (double-fault testing).
    pub fn inject_reservation_fail_failure_once(&self) {
        self.fail_next_reservation_fail
            .store(true, Ordering::Release);
    }

    /// Consumes the one-shot `fail_reservation` fault flag.
    pub(crate) fn take_reservation_fail_failure(&self) -> bool {
        self.fail_next_reservation_fail
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure when persisting `ToolStarted` or `ToolCompleted`.
    pub fn inject_tool_event_persist_failure_once(&self) {
        self.fail_next_tool_event_persist
            .store(true, Ordering::Release);
    }

    pub(crate) fn take_tool_event_persist_failure(&self) -> bool {
        self.fail_next_tool_event_persist
            .swap(false, Ordering::AcqRel)
    }

    /// Arms a one-shot simulated SQLite failure specifically when persisting `ToolCompleted`.
    pub fn inject_tool_completed_persist_failure_once(&self) {
        self.fail_next_tool_completed_persist
            .store(true, Ordering::Release);
    }

    pub(crate) fn take_tool_completed_persist_failure(&self) -> bool {
        self.fail_next_tool_completed_persist
            .swap(false, Ordering::AcqRel)
    }

    /// Subscribes to server shutdown notifications for active WebSocket sessions.
    pub(crate) fn subscribe_ws_shutdown(&self) -> watch::Receiver<bool> {
        self.ws_shutdown_tx.subscribe()
    }

    /// Returns `true` once graceful WebSocket shutdown has been signaled.
    pub(crate) fn is_ws_shutting_down(&self) -> bool {
        self.ws_shutting_down.load(Ordering::SeqCst)
    }

    /// Registers an active WebSocket or detached WS RPC task and returns a detached guard that
    /// holds NO `Arc<AppState>` so `wait_for_ws_drain` only wakes after `AppState` is dropped.
    pub(crate) fn enter_ws_task(&self) -> WsTaskGuard {
        self.ws_drain.inc();
        WsTaskGuard {
            tracker: Arc::clone(&self.ws_drain),
        }
    }

    /// Signals all WebSocket tasks to close and drains registered broadcast subscribers.
    ///
    /// Uses `send_replace(true)` alongside an atomic `SeqCst` flag so subscribers created after
    /// shutdown begins (even when zero receivers existed at signal time) observe `true`.
    pub(crate) fn signal_ws_shutdown(&self) {
        self.ws_shutting_down.store(true, Ordering::SeqCst);
        let _ = self.ws_shutdown_tx.send_replace(true);
        self.hub.close_all();
    }

    /// Waits (bounded) for tracked WebSocket and detached WS RPC tasks to drop their
    /// `Arc<AppState>` handles so normal shutdown releases SQLite's exclusive lock cleanly without
    /// letting an unrelated wedged RPC handler stall `RunningServer::shutdown` indefinitely.
    pub(crate) async fn wait_for_ws_drain(&self) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while self.ws_drain.active_ws_tasks.load(Ordering::SeqCst) > 0 {
            let notified = self.ws_drain.ws_drained_notify.notified();
            if self.ws_drain.active_ws_tasks.load(Ordering::SeqCst) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
    }

    /// Evaluates a [`DomainCommand`] using **durable receipt-first lookup** (`lookup_receipt`
    /// BEFORE `Orchestrator::decide` under the serialized `store` lock), commits atomically to
    /// SQLite WAL, publishes committed events to [`BroadcastHub`] WHILE holding the commit guard
    /// (guaranteeing strict `seq` broadcast ordering), and then wakes affected outbox lanes.
    pub fn decide_and_commit<F>(
        &self,
        cmd: DomainCommand,
        payload_sha256: String,
        encode_wire_response: F,
    ) -> Result<(CommitOutcome, Option<DecisionReceipt>), CommandDispatchError>
    where
        F: FnOnce(&DecisionReceipt) -> Result<String, CommandDispatchError>,
    {
        self.decide_and_commit_with_outbox_ack(cmd, payload_sha256, None, encode_wire_response)
    }

    /// Resolves implicit `HarnessKind::Acp` requests (`harness_id: None`) to the concrete default
    /// ACP adapter ID inside the single store lock before `Orchestrator::decide` runs, ensuring
    /// variant-specific capability guards (such as `FreeHand`'s lack of steering) apply atomically
    /// and the resolved adapter identity is persisted on the project/thread/turn.
    fn resolve_implicit_acp_identities(
        &self,
        snapshot: &mut oap_domain::DomainSnapshot,
        cmd: &mut DomainCommand,
    ) {
        let is_blank = |id: &Option<String>| id.as_deref().map(str::trim).is_none_or(str::is_empty);
        match cmd {
            DomainCommand::RegisterProject {
                default_harness,
                harness_id,
                ..
            } => {
                if is_blank(harness_id) && *default_harness == Some(oap_domain::HarnessKind::Acp) {
                    *harness_id = self.harnesses.resolve_default_acp_id();
                }
            }
            DomainCommand::CreateThread {
                workspace_id,
                harness,
                harness_id,
                ..
            } => {
                if is_blank(harness_id)
                    && let Some(project) = snapshot
                        .workspaces
                        .get(workspace_id)
                        .and_then(|ws| snapshot.projects.get(&ws.project_id))
                {
                    let inherited_id = if harness.is_some_and(|h| h != project.default_harness) {
                        None
                    } else {
                        project.harness_id.as_deref()
                    };
                    let effective_harness = harness.unwrap_or(project.default_harness);
                    if effective_harness == oap_domain::HarnessKind::Acp && inherited_id.is_none() {
                        *harness_id = self.harnesses.resolve_default_acp_id();
                    }
                }
            }
            DomainCommand::SendPrompt {
                thread_id,
                delivery_mode,
                harness,
                harness_id,
                ..
            } => {
                if let Some(thread) = snapshot.threads.get_mut(thread_id)
                    && thread.harness == oap_domain::HarnessKind::Acp
                    && thread.harness_id.is_none()
                {
                    thread.harness_id = self.harnesses.resolve_default_acp_id();
                }
                if is_blank(harness_id) && *harness == Some(oap_domain::HarnessKind::Acp) {
                    let will_enqueue = *delivery_mode == oap_domain::DeliveryMode::Queue
                        && (snapshot.pending_checkpoints.contains(thread_id)
                            || snapshot.active_turn_for(thread_id).is_some());
                    let prev_is_pinned_acp = snapshot.threads.get(thread_id).is_some_and(|t| {
                        let (mut eff_kind, mut eff_id) = (t.harness, t.harness_id.clone());
                        if will_enqueue {
                            for q in t.queue.iter().filter(|q| {
                                matches!(
                                    q.state,
                                    oap_domain::QueuedTurnState::Queued
                                        | oap_domain::QueuedTurnState::Starting
                                )
                            }) {
                                let next_kind = q
                                    .harness_id
                                    .as_deref()
                                    .map(oap_domain::HarnessKind::from_harness_id)
                                    .or(q.harness)
                                    .unwrap_or(eff_kind);
                                let next_id = if let Some(hid) = q.harness_id.clone() {
                                    Some(hid)
                                } else if q.harness.is_some_and(|h| h != eff_kind) {
                                    next_kind.canonical_id().map(str::to_owned)
                                } else {
                                    eff_id
                                };
                                eff_kind = next_kind;
                                eff_id = next_id;
                            }
                        }
                        eff_kind == oap_domain::HarnessKind::Acp && eff_id.is_some()
                    });
                    if !prev_is_pinned_acp {
                        *harness_id = self.harnesses.resolve_default_acp_id();
                    }
                }
            }
            DomainCommand::SteerThread { thread_id, .. } => {
                if let Some(thread) = snapshot.threads.get_mut(thread_id)
                    && thread.harness == oap_domain::HarnessKind::Acp
                    && thread.harness_id.is_none()
                {
                    thread.harness_id = self.harnesses.resolve_default_acp_id();
                }
            }
            _ => {}
        }
    }

    /// Same atomic receipt-first decision and SQLite commit as [`Self::decide_and_commit`],
    /// optionally acknowledging `complete_outbox_id` inside the exact same `BEGIN IMMEDIATE`
    /// transaction so outbox completion and domain events can never split across a crash.
    pub fn decide_and_commit_with_outbox_ack<F>(
        &self,
        cmd: DomainCommand,
        payload_sha256: String,
        complete_outbox_id: Option<i64>,
        encode_wire_response: F,
    ) -> Result<(CommitOutcome, Option<DecisionReceipt>), CommandDispatchError>
    where
        F: FnOnce(&DecisionReceipt) -> Result<String, CommandDispatchError>,
    {
        let command_id = cmd.command_id().clone();
        let method = cmd.method();
        let now_ms = Self::now_ms();

        let (outcome, receipt_opt, lanes) = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| CommandDispatchError::Internal("store lock poisoned"))?;

            // H1 / M5: Check durable SQLite command_receipts BEFORE Orchestrator::decide!
            if let Some(existing) = store.lookup_receipt(&command_id)? {
                if !existing.matches_payload(method, &payload_sha256) {
                    return Err(CommandDispatchError::Store(StoreError::IdempotencyConflict));
                }
                match existing.status {
                    CommandReceiptStatus::Completed => {
                        let response_json =
                            existing
                                .response_json
                                .ok_or(CommandDispatchError::Internal(
                                    "completed receipt missing payload",
                                ))?;
                        if let Some(outbox_id) = complete_outbox_id {
                            store.complete_outbox(outbox_id, now_ms)?;
                        }
                        return Ok((
                            CommitOutcome {
                                replayed: true,
                                response_json,
                                committed_events: Vec::new(),
                                enqueued_outbox_ids: Vec::new(),
                            },
                            None,
                        ));
                    }
                    CommandReceiptStatus::InFlight => {
                        return Err(CommandDispatchError::Domain(DomainError::Conflict(
                            "command_id is currently in flight",
                        )));
                    }
                    CommandReceiptStatus::Failed => {
                        return Err(CommandDispatchError::PreviousFailure(existing.error_json));
                    }
                }
            }

            let mut snapshot = load_snapshot_for_command(&store, &cmd)?;
            let mut cmd = cmd;
            self.resolve_implicit_acp_identities(&mut snapshot, &mut cmd);
            let revert_blocked = match &cmd {
                DomainCommand::CreateThread {
                    workspace_id,
                    initial_prompt: Some(_),
                    ..
                } => self.is_workspace_reverting(workspace_id),
                DomainCommand::SendPrompt { thread_id, .. }
                | DomainCommand::SteerThread { thread_id, .. }
                | DomainCommand::RetryCheckpoint { thread_id, .. } => snapshot
                    .threads
                    .get(thread_id)
                    .is_some_and(|thread| self.is_workspace_reverting(&thread.workspace_id)),
                DomainCommand::ResolveApproval { approval_id, .. } => snapshot
                    .approvals
                    .get(approval_id)
                    .and_then(|req| snapshot.threads.get(&req.thread_id))
                    .is_some_and(|thread| self.is_workspace_reverting(&thread.workspace_id)),
                _ => false,
            };
            if revert_blocked {
                return Err(CommandDispatchError::Domain(DomainError::Conflict(
                    "workspace revert in progress",
                )));
            }
            if let Ok(priorities) = self.thread_priorities.lock() {
                for (tid, &prio) in priorities.iter() {
                    snapshot.thread_priorities.insert(tid.clone(), prio);
                }
            }
            let decision = oap_domain::Orchestrator::decide(&snapshot, cmd, now_ms)?;
            let receipt = decision.receipt.clone();
            let lanes: Vec<OutboxLane> = decision.effects.iter().map(|e| e.lane).collect();
            let response_json = encode_wire_response(&receipt)?;
            let outcome = store.commit_decision_with_outbox_ack(
                CommitRequest {
                    decision,
                    payload_sha256,
                    response_json,
                    now_ms,
                },
                complete_outbox_id,
            )?;

            // H4: Publish to BroadcastHub WHILE holding `store` lock so concurrent committers
            // can NEVER broadcast events out of `seq` order!
            for envelope in &outcome.committed_events {
                self.publish_committed(envelope);
            }

            (outcome, Some(receipt), lanes)
        };

        self.wake_lanes(&lanes);
        Ok((outcome, receipt_opt))
    }

    /// Appends a durable streaming [`DomainEvent`] atomically to SQLite WAL and broadcasts it in
    /// strict commit order while holding the `store` serialization guard.
    pub fn append_and_broadcast_event(
        &self,
        event: DomainEvent,
    ) -> Result<EventEnvelope, StoreError> {
        if matches!(
            event,
            DomainEvent::ToolStarted { .. } | DomainEvent::ToolCompleted { .. }
        ) && self.take_tool_event_persist_failure()
        {
            return Err(StoreError::InvalidState(
                "injected tool event persistence failure",
            ));
        }
        if matches!(event, DomainEvent::ToolCompleted { .. })
            && self.take_tool_completed_persist_failure()
        {
            return Err(StoreError::InvalidState(
                "injected tool completed persistence failure",
            ));
        }
        let now_ms = Self::now_ms();
        let command_id = generate_prefixed_id("cmd_evt")
            .and_then(|raw| CommandId::new(raw).map_err(|_| StoreError::InvalidState("id")))?;
        let payload_json = serde_json::to_string(&event)?;
        let payload_sha256 = sha256_hex(payload_json.as_bytes());
        let placeholder_turn_id = TurnId::new("trn_evt")?;
        let placeholder_thread_id = ThreadId::new("thr_evt")?;

        let decision = Decision {
            command_id,
            method: "internal.event",
            events: vec![event],
            effects: Vec::new(),
            receipt: DecisionReceipt::TurnCompleted {
                thread_id: placeholder_thread_id,
                turn_id: placeholder_turn_id,
            },
            replayed: false,
        };

        let outcome = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| StoreError::InvalidState("store lock poisoned"))?;
            let outcome = store.commit_decision(CommitRequest {
                decision,
                payload_sha256,
                response_json: "{}".to_owned(),
                now_ms,
            })?;
            for envelope in &outcome.committed_events {
                self.publish_committed(envelope);
            }
            outcome
        };

        outcome
            .committed_events
            .into_iter()
            .next()
            .ok_or(StoreError::InvalidState(
                "event commit returned no envelope",
            ))
    }

    fn publish_committed(&self, envelope: &EventEnvelope) {
        if let DomainEvent::TurnCompleted {
            thread_id, turn_id, ..
        } = &envelope.event
        {
            self.command_output_hub.clear_turn(thread_id, turn_id);
        }
        self.hub.broadcast_event(envelope);
    }

    /// Wakes every affected outbox lane worker.
    pub fn wake_lanes(&self, lanes: &[OutboxLane]) {
        for lane in lanes {
            match lane {
                OutboxLane::Cancel => self.cancel_notify.notify_one(),
                OutboxLane::ProviderTurn => self.provider_notify.notify_one(),
                OutboxLane::Checkpoint => self.checkpoint_notify.notify_one(),
            }
        }
    }

    /// Closes all active harness sessions during graceful shutdown.
    pub async fn close_all_sessions(&self) {
        let entries: Vec<ActiveHarnessEntry> = match self.active_sessions.lock() {
            Ok(mut guard) => guard.drain().map(|(_, entry)| entry).collect(),
            Err(_) => return,
        };
        for entry in entries {
            let _ = entry.session.close().await;
        }
    }
}

/// Internal dispatch error bridging `DomainError` and `StoreError` cleanly to `RpcErrorCode`.
#[derive(Debug, thiserror::Error)]
pub enum CommandDispatchError {
    /// Domain rule rejected command.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Event store failed or detected idempotency conflict.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Matching `CommandId` previously failed terminally.
    #[error("command_id previously failed")]
    PreviousFailure(Option<String>),
    /// JSON serialization error.
    #[error("serialization failure")]
    Json(#[from] serde_json::Error),
    /// Internal server error.
    #[error("{0}")]
    Internal(&'static str),
}

impl CommandDispatchError {
    /// Maps this error to its value-free wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::Domain(err) => err.rpc_code(),
            Self::Store(StoreError::IdempotencyConflict) | Self::PreviousFailure(_) => {
                RpcErrorCode::Conflict
            }
            Self::Store(StoreError::Id(_)) => RpcErrorCode::InvalidParams,
            Self::Store(_) | Self::Json(_) | Self::Internal(_) => RpcErrorCode::InternalError,
        }
    }
}

fn load_snapshot_for_command(
    store: &SqliteEventStore,
    cmd: &DomainCommand,
) -> Result<oap_domain::DomainSnapshot, StoreError> {
    match cmd {
        DomainCommand::ForkThread {
            source_thread_id, ..
        } => store.load_domain_snapshot_with_thread_turns(source_thread_id),
        DomainCommand::RevertThread { thread_id, .. } => {
            store.load_domain_snapshot_with_thread_turns(thread_id)
        }
        _ => store.load_domain_snapshot(),
    }
}

/// Computes legacy canonical SHA-256 hex digest of `(method, params)` preserved for pre-existing
/// durable command receipts across upgrades (`git.open_pr`, `thread.revert`, etc.).
pub fn hash_rpc_payload(method: &str, params: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    write_canonical_json_legacy(&mut hasher, params);
    HEXLOWER.encode(&hasher.finalize())
}

/// Computes unambiguous RFC 8259 canonical SHA-256 hex digest of `(method, params)` with properly
/// escaped string contents and quoted sorted object keys (used for durable PTY receipts where no
/// legacy rows exist).
pub fn hash_canonical_rpc_payload_v2(method: &str, params: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    write_canonical_json_v2(&mut hasher, params);
    HEXLOWER.encode(&hasher.finalize())
}

fn write_canonical_json_legacy(hasher: &mut Sha256, value: &serde_json::Value) {
    match value {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(b) => {
            hasher.update(if *b {
                b"true".as_slice()
            } else {
                b"false".as_slice()
            });
        }
        serde_json::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            hasher.update(b"\"");
            hasher.update(s.as_bytes());
            hasher.update(b"\"");
        }
        serde_json::Value::Array(arr) => {
            hasher.update(b"[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                write_canonical_json_legacy(hasher, item);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            hasher.update(b"{");
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hasher.update(key.as_bytes());
                hasher.update(b":");
                if let Some(v) = map.get(key) {
                    write_canonical_json_legacy(hasher, v);
                }
            }
            hasher.update(b"}");
        }
    }
}

fn write_canonical_json_v2(hasher: &mut Sha256, value: &serde_json::Value) {
    match value {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(b) => {
            hasher.update(if *b {
                b"true".as_slice()
            } else {
                b"false".as_slice()
            });
        }
        serde_json::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => write_canonical_json_string(hasher, s),
        serde_json::Value::Array(arr) => {
            hasher.update(b"[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                write_canonical_json_v2(hasher, item);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            hasher.update(b"{");
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                write_canonical_json_string(hasher, key);
                hasher.update(b":");
                if let Some(v) = map.get(key) {
                    write_canonical_json_v2(hasher, v);
                }
            }
            hasher.update(b"}");
        }
    }
}

fn write_canonical_json_string(hasher: &mut Sha256, s: &str) {
    if let Ok(escaped) = serde_json::to_string(s) {
        hasher.update(escaped.as_bytes());
    }
}

/// Computes lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

/// Generates a random ASCII refinement identifier with `prefix` (e.g. `"thr"` -> `"thr_<hex>"`).
pub fn generate_prefixed_id(prefix: &str) -> Result<String, StoreError> {
    let mut entropy = [0u8; 8];
    getrandom::fill(&mut entropy).map_err(|err| StoreError::RandomFailure(err.to_string()))?;
    Ok(format!("{prefix}_{}", HEXLOWER.encode(&entropy)))
}

/// RAII guard removing a workspace from `AppState::reverting_workspaces` when a revert finishes or unwinds.
pub(crate) struct WorkspaceRevertGuard<'a> {
    state: &'a AppState,
    workspace_id: WorkspaceId,
}

impl Drop for WorkspaceRevertGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.reverting_workspaces.lock() {
            guard.remove(&self.workspace_id);
        }
    }
}

/// RAII guard removing a `command_id` from `AppState::active_git_open_pr_commands` when a
/// `git.open_pr` call finishes or unwinds.
pub(crate) struct GitOpenPrFlightGuard {
    state: Arc<AppState>,
    command_id: CommandId,
}

impl Drop for GitOpenPrFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_git_open_pr_commands.lock() {
            guard.remove(&self.command_id);
        }
    }
}

/// RAII guard removing a `command_id` from `AppState::active_pty_commands` when a `pty.open` or
/// `pty.close` call finishes or unwinds.
pub(crate) struct PtyCommandFlightGuard {
    state: Arc<AppState>,
    command_id: CommandId,
}

impl Drop for PtyCommandFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active_pty_commands.lock() {
            guard.remove(&self.command_id);
        }
    }
}

#[cfg(test)]
mod canonical_hash_tests {
    use super::hash_canonical_rpc_payload_v2;
    use serde_json::json;

    #[test]
    fn canonical_json_hash_escapes_strings_and_quotes_object_keys_unambiguously() {
        let a = json!({ "a": "1,b:2" });
        let b = json!({ "a": "1", "b": "2" });
        assert_ne!(
            hash_canonical_rpc_payload_v2("pty.open", &a),
            hash_canonical_rpc_payload_v2("pty.open", &b)
        );

        let c = json!({ "a": "x\",\"b\":\"y" });
        let d = json!({ "a": "x", "b": "y" });
        assert_ne!(
            hash_canonical_rpc_payload_v2("pty.open", &c),
            hash_canonical_rpc_payload_v2("pty.open", &d)
        );

        let key_order_1 = json!({ "b": 2, "a": 1 });
        let key_order_2 = json!({ "a": 1, "b": 2 });
        assert_eq!(
            hash_canonical_rpc_payload_v2("pty.open", &key_order_1),
            hash_canonical_rpc_payload_v2("pty.open", &key_order_2)
        );
    }
}
