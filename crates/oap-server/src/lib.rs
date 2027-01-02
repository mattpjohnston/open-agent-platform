//! Axum HTTP/WebSocket control plane, single-encode broadcast hub, and multi-lane `EffectWorker`.

pub mod config;
pub mod export;
pub mod http_routes;
pub mod hub;
pub mod paths;
pub mod rpc;
pub mod security;
pub mod state;
pub mod worker;
pub mod ws;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use oap_store::{EventSink, SqliteEventStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use config::{DEFAULT_LISTEN_PORT, ServerConfig};
pub use export::{ExportThreadError, export_thread_scrubbed};
pub use http_routes::{HAS_EMBEDDED_WEB_DIST, build_router};
pub use hub::{BroadcastHub, DEFAULT_PER_CLIENT_QUEUE_CAPACITY};
pub use oap_harness::{
    CustomHarnessesLoadError, ForeignSessionFormat, HarnessProbe, HarnessRegistry, ImportedThread,
    WorkspaceConfigFingerprint, detect_foreign_session_format, import_foreign_session,
    load_custom_acp_configs_checked, scan_untrusted_workspace_configs,
    scan_workspace_config_fingerprint,
};
pub use oap_protocol::ThreadExportFormat;
pub use oap_store::StartupReconciliation;
pub use oap_worktree::{
    PreparedRestack, RestackCommitList, RestackCommitSummary, RestackGroup, RestackOptions,
    RestackResult, ValidatedRestackPlan, WorktreeError, apply_prepared_restack,
    list_restack_commits, prepare_restack_plan, restack_commits, validate_restack_plan,
};
pub use paths::{OapPaths, ScopedPathDirs, build_workspace_guidance_configs};
pub use rpc::{
    ImportSessionOutcome, ImportSessionRequest, MAX_SESSION_IMPORT_BYTES, build_scrubbed_snippet,
    find_repo_root, import_session_into_store,
};
pub use security::{
    STRICT_CSP_HEADER, ScanOutcome, SecretBackstop, StreamScanOutcome, StreamingSecretBackstop,
    generate_canary_token, scan_bytes_for_canary, validate_host_header, validate_ws_origin_header,
    verify_bearer_token,
};
pub use state::{ActiveHarnessEntry, AppState};

/// Typed errors returned when configuring, starting, or running `oap-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Refused to bind a non-loopback interface without an explicit auth token.
    #[error("non-loopback listen address requires an authentication token")]
    AuthRequiredForNonLoopback,
    /// SQLite event store error.
    #[error("event store error: {0}")]
    Store(#[from] oap_store::StoreError),
    /// Network or filesystem I/O error.
    #[error("server I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Handle to a running [`OapServer`] instance supporting graceful shutdown.
pub struct RunningServer {
    local_addr: SocketAddr,
    state: Arc<AppState>,
    startup_reconciliation: StartupReconciliation,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for RunningServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningServer")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl RunningServer {
    /// Returns the actual bound local socket address (useful when binding port `0`).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a shared reference to the server's [`AppState`].
    pub fn state(&self) -> Arc<AppState> {
        Arc::clone(&self.state)
    }

    /// Returns the startup crash-reconciliation summary executed before accepting traffic.
    pub const fn startup_reconciliation(&self) -> &StartupReconciliation {
        &self.startup_reconciliation
    }

    /// Initiates graceful shutdown across HTTP/WS, effect lanes, PTYs, and active harness sessions,
    /// draining active WebSocket tasks so the exclusive SQLite lock is released cleanly before return.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.state.signal_ws_shutdown();
        self.state.pty_manager.close_all();
        self.state.close_all_sessions().await;
        for handle in self.tasks {
            let _ = handle.await;
        }
        self.state.wait_for_ws_drain().await;
        // Re-drain PTYs and any `on_close` callbacks after all WS handlers have exited so no
        // late `pty.open` or naturally exiting child can hold `SqliteEventStore` past shutdown.
        self.state.pty_manager.close_all();
    }
}

/// Entrypoint for launching the OAP v2 control-plane server.
#[derive(Debug, Default, Clone, Copy)]
pub struct OapServer;

impl OapServer {
    /// Validates `config`, binds the TCP listener FIRST, opens SQLite via an exclusive writer
    /// lock (`SqliteEventStore::open_exclusive`), runs atomic startup crash reconciliation BEFORE
    /// launching workers or accepting HTTP/WS traffic, and serves HTTP/WS.
    ///
    /// Fails closed with [`ServerError::AuthRequiredForNonLoopback`] if `listen_addr` is not
    /// loopback and no authentication token is configured, and fails closed with
    /// [`oap_store::StoreError::DatabaseLocked`] if another live server holds `db_path`.
    pub async fn start(config: ServerConfig) -> Result<RunningServer, ServerError> {
        config.validate()?;

        // Bind TCP listener BEFORE opening SQLite or reconciling so a colliding server
        // fails fast without touching another live server's database, and so `bound_addr`
        // captures the exact live port (including when configured with port `0`).
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let state = Arc::new(AppState::new_with_bound_addr(config, local_addr)?);

        // Reconcile orphaned turns, abandoned provider/cancel outbox rows, retryable
        // checkpoints, and abandoned/recoverable in-flight commands BEFORE launching workers
        // or accepting WS traffic.
        let startup_reconciliation = {
            let now_ms = AppState::now_ms();
            let mut store = state.store.lock().map_err(|_| {
                ServerError::Store(oap_store::StoreError::InvalidState("store lock poisoned"))
            })?;
            let mut rec = store.reconcile_startup(now_ms)?;
            rpc::recover_reverts(&mut store, &mut rec)?;
            rpc::recover_restacks(&mut store, &mut rec)?;
            for failed in &rec.failed_abandoned_commands {
                eprintln!(
                    "oap-server startup reconciliation: marked abandoned in-flight command {} ({}) failed",
                    failed.command_id, failed.method
                );
            }
            for recoverable in &rec.recoverable_in_flight_commands {
                eprintln!(
                    "oap-server startup reconciliation: preserved recoverable in-flight command {} ({}) for caller retry",
                    recoverable.command_id, recoverable.method
                );
            }
            for ev in &rec.committed_events {
                state.hub.broadcast_event(ev);
            }
            rec
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = worker::spawn_background_workers(Arc::clone(&state), shutdown_rx.clone());
        if !startup_reconciliation
            .reset_checkpoint_outbox_ids
            .is_empty()
        {
            state.checkpoint_notify.notify_one();
        }

        let router = build_router(Arc::clone(&state));
        let mut http_shutdown = shutdown_rx;
        let server_task = tokio::spawn(async move {
            let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
                while !*http_shutdown.borrow() {
                    if http_shutdown.changed().await.is_err() {
                        break;
                    }
                }
            });
            let _ = serve.await;
        });
        tasks.push(server_task);

        Ok(RunningServer {
            local_addr,
            state,
            startup_reconciliation,
            shutdown_tx,
            tasks,
        })
    }
}

/// SQLite health diagnostic returned to `oap doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteHealthReport {
    /// Whether the SQLite probe succeeded: verifies `journal_mode == "wal"` on a
    /// `read_only_probe` of an existing database, or `foreign_keys` and `synchronous == "full"`
    /// on an initialized writable/in-memory probe connection.
    pub ok: bool,
    /// Whether `check_sqlite_health` opened an existing database via a non-locking read-only
    /// probe connection (connection-local writer pragmas cannot be inferred in this mode).
    pub read_only_probe: bool,
    /// Active journal mode reported by SQLite.
    pub journal_mode: String,
    /// Whether `PRAGMA foreign_keys = ON` is active on this probe connection.
    pub foreign_keys: bool,
    /// Connection-local `PRAGMA synchronous` durability mode verified on an initialized probe
    /// connection (`None` when `read_only_probe` is `true`, because `synchronous` is per-connection
    /// and does not reflect a live server writer's setting).
    pub synchronous: Option<String>,
    /// Active event log epoch identifier.
    pub event_log_id: String,
    /// Latest committed event sequence number.
    pub latest_seq: u64,
}

/// Result of rotating a SQLite database's `event_log_id` epoch (`oap db rotate-epoch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateEpochReport {
    /// Database file path rotated.
    pub db_path: String,
    /// Previous `event_log_id` prior to rotation.
    pub previous_event_log_id: String,
    /// Newly active `event_log_id`.
    pub event_log_id: String,
    /// Highest committed event sequence number.
    pub latest_seq: u64,
}

/// Runs a non-destructive SQLite WAL + FTS5 health probe for `oap doctor`.
///
/// Opens existing file-backed databases via non-locking [`SqliteEventStore::open_read_only`] so
/// diagnostics never contend with a live `oap server` writer lock.
pub fn check_sqlite_health(db_path: Option<&Path>) -> Result<SqliteHealthReport, ServerError> {
    let (store, read_only) = match db_path {
        Some(path) if path.exists() => (SqliteEventStore::open_read_only(path)?, true),
        Some(path) => (SqliteEventStore::open_exclusive(path)?, false),
        None => (SqliteEventStore::open_in_memory()?, false),
    };
    let pragmas = store.pragmas()?;
    let latest_seq = store.latest_seq()?;
    let _ = store.search_threads("health_probe", 1)?;
    let (ok, synchronous) = if read_only {
        (pragmas.journal_mode == "wal", None)
    } else {
        (
            pragmas.foreign_keys && pragmas.synchronous == "full",
            Some(pragmas.synchronous),
        )
    };
    Ok(SqliteHealthReport {
        ok,
        read_only_probe: read_only,
        journal_mode: pragmas.journal_mode,
        foreign_keys: pragmas.foreign_keys,
        synchronous,
        event_log_id: store.event_log_id().as_str().to_owned(),
        latest_seq,
    })
}

/// Atomically rotates the active `event_log_id` epoch in `db_path` (e.g. after backup restore),
/// acquiring an exclusive database writer lock so it refuses to run against a live server DB.
pub fn rotate_db_epoch(db_path: &Path) -> Result<RotateEpochReport, ServerError> {
    let mut store = SqliteEventStore::open_exclusive(db_path)?;
    let previous = store.event_log_id().as_str().to_owned();
    let new_epoch = store.rotate_event_log_id()?;
    let latest_seq = store.latest_seq()?;
    Ok(RotateEpochReport {
        db_path: db_path.to_string_lossy().into_owned(),
        previous_event_log_id: previous,
        event_log_id: new_epoch.as_str().to_owned(),
        latest_seq,
    })
}

/// Probes all Tier-1 BYO CLI harnesses (`claude`, `codex`, `opencode`, `agy`, `pi`, `copilot`).
pub fn probe_installed_harnesses() -> Vec<HarnessProbe> {
    HarnessRegistry::probe_installed_clis()
}
