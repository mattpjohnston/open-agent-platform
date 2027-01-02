//! SQLite WAL + FTS5 schema definition, additive migrations, OS lock/permission guards,
//! and connection pragma setup.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::store::StoreError;

/// Current SQLite schema version recorded in `meta`.
pub const SCHEMA_VERSION: &str = "3";

/// Active SQLite connection pragma values verified at open time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePragmas {
    /// Active journal mode (e.g. `"wal"` for file-backed DBs, `"memory"` for `:memory:`).
    pub journal_mode: String,
    /// Whether `PRAGMA foreign_keys` is enabled (`true`).
    pub foreign_keys: bool,
    /// Active `PRAGMA synchronous` durability mode (`"off"`, `"normal"`, `"full"`, `"extra"`).
    pub synchronous: String,
    /// Whether `PRAGMA fullfsync` is enabled (`true` on macOS initialized connections for
    /// `F_FULLFSYNC` drive-cache flushes).
    pub fullfsync: bool,
    /// Configured `PRAGMA busy_timeout` in milliseconds (`5000`).
    pub busy_timeout_ms: i64,
}

/// Base schema tables and v1 indexes created BEFORE additive v1->v2 column migrations.
///
/// Indexes that reference columns added in v2 (`status`, `created_at_ms`, `command_id`) live
/// strictly in [`POST_MIGRATION_INDEXES_SQL`] so opening an existing v1 database never fails
/// before [`apply_additive_migrations`] adds those columns.
const BASE_TABLES_SQL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS command_receipts (
    command_id TEXT PRIMARY KEY,
    method TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed' CHECK(status IN ('in_flight', 'completed', 'failed')),
    response_json TEXT,
    intermediate_json TEXT,
    error_json TEXT,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    committed_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_log_id TEXT NOT NULL,
    thread_id TEXT,
    command_id TEXT,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_log_seq
    ON events(event_log_id, seq);

CREATE INDEX IF NOT EXISTS idx_events_thread_seq
    ON events(thread_id, seq);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    default_branch TEXT,
    default_trust_mode TEXT NOT NULL,
    default_harness TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    trust_mode TEXT NOT NULL,
    path TEXT NOT NULL,
    branch TEXT,
    base_ref TEXT,
    archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workspaces_project
    ON workspaces(project_id, updated_at_ms);

CREATE TABLE IF NOT EXISTS threads (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    parent_thread_id TEXT,
    group_id TEXT,
    title TEXT NOT NULL,
    harness TEXT NOT NULL,
    trust_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    section TEXT NOT NULL,
    archived INTEGER NOT NULL CHECK(archived IN (0, 1)),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threads_project
    ON threads(project_id, updated_at_ms);

CREATE INDEX IF NOT EXISTS idx_threads_workspace
    ON threads(workspace_id, updated_at_ms);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(id),
    turn_id TEXT,
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approvals_thread_status
    ON approvals(thread_id, status);

CREATE TABLE IF NOT EXISTS turns (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(id),
    status TEXT NOT NULL,
    prompt TEXT NOT NULL,
    start_ref TEXT,
    cancel_requested_at_ms INTEGER,
    started_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turns_thread_started
    ON turns(thread_id, started_at_ms);

CREATE TABLE IF NOT EXISTS outbox_effects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lane TEXT NOT NULL CHECK(lane IN ('cancel', 'provider_turn', 'checkpoint')),
    thread_id TEXT,
    thread_seq INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'claimed', 'completed', 'failed', 'retired')),
    payload_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    claimed_at_ms INTEGER,
    completed_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_outbox_lane_status_id
    ON outbox_effects(lane, status, id);

CREATE INDEX IF NOT EXISTS idx_outbox_lane_thread_status
    ON outbox_effects(lane, thread_id, status);

CREATE TABLE IF NOT EXISTS context_edits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    edit_id TEXT NOT NULL UNIQUE,
    thread_id TEXT NOT NULL REFERENCES threads(id),
    branch_id TEXT,
    target_item_id TEXT NOT NULL,
    op TEXT NOT NULL CHECK(op IN ('omit', 'replace')),
    replacement_text TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_context_edits_thread_id
    ON context_edits(thread_id, id);

CREATE TABLE IF NOT EXISTS thread_search_corpus (
    thread_id TEXT PRIMARY KEY REFERENCES threads(id),
    project_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_trust_grants (
    workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id),
    config_digest TEXT NOT NULL,
    granted_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pty_sessions (
    pty_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    thread_id TEXT,
    purpose TEXT NOT NULL CHECK(purpose IN ('shell', 'agent')),
    cols INTEGER NOT NULL,
    rows INTEGER NOT NULL,
    resize_seq INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL CHECK(closed IN (0, 1)),
    exit_code INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    closed_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_pty_sessions_workspace
    ON pty_sessions(workspace_id, closed, updated_at_ms DESC, pty_id);
";

/// Post-migration indexes referencing columns introduced by v2 additive migrations.
const POST_MIGRATION_INDEXES_SQL: &str = r"
CREATE INDEX IF NOT EXISTS idx_command_receipts_in_flight
    ON command_receipts(status, created_at_ms)
    WHERE status = 'in_flight';

CREATE INDEX IF NOT EXISTS idx_events_command_id
    ON events(command_id)
    WHERE command_id IS NOT NULL;
";

/// Applies mandatory SQLite pragmas (`WAL`, `foreign_keys = ON`, `synchronous = FULL`,
/// `fullfsync = ON` on macOS, `busy_timeout = 5000`), creates base tables idempotently, applies
/// additive v1->v2 column migrations, and finally installs post-migration indexes.
///
/// Uses `synchronous = FULL` (plus `fullfsync = ON` on macOS to request `F_FULLFSYNC` drive-cache
/// flushes) rather than `NORMAL` so externally consequential command receipts, outbox effects, and
/// trust grants request full OS/storage sync on commit instead of only surviving application
/// crashes. Actual power-loss survival still depends on the OS and storage hardware honoring sync
/// barriers.
pub(crate) fn initialize_connection(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;",
    )?;
    #[cfg(target_os = "macos")]
    conn.execute_batch("PRAGMA fullfsync = ON;")?;
    conn.execute_batch(BASE_TABLES_SQL)?;
    apply_additive_migrations(conn)?;
    conn.execute_batch(POST_MIGRATION_INDEXES_SQL)?;
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, rusqlite::Error> {
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply_additive_migrations(conn: &Connection) -> Result<(), rusqlite::Error> {
    let additions = [
        (
            "command_receipts",
            "status",
            "ALTER TABLE command_receipts ADD COLUMN status TEXT NOT NULL DEFAULT 'completed'",
        ),
        (
            "command_receipts",
            "intermediate_json",
            "ALTER TABLE command_receipts ADD COLUMN intermediate_json TEXT",
        ),
        (
            "command_receipts",
            "error_json",
            "ALTER TABLE command_receipts ADD COLUMN error_json TEXT",
        ),
        (
            "command_receipts",
            "created_at_ms",
            "ALTER TABLE command_receipts ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "command_receipts",
            "updated_at_ms",
            "ALTER TABLE command_receipts ADD COLUMN updated_at_ms INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "events",
            "command_id",
            "ALTER TABLE events ADD COLUMN command_id TEXT",
        ),
        (
            "turns",
            "start_ref",
            "ALTER TABLE turns ADD COLUMN start_ref TEXT",
        ),
        (
            "turns",
            "cancel_requested_at_ms",
            "ALTER TABLE turns ADD COLUMN cancel_requested_at_ms INTEGER",
        ),
        (
            "threads",
            "native_session_id",
            "ALTER TABLE threads ADD COLUMN native_session_id TEXT",
        ),
        (
            "threads",
            "harness_id",
            "ALTER TABLE threads ADD COLUMN harness_id TEXT",
        ),
        (
            "pty_sessions",
            "resize_seq",
            "ALTER TABLE pty_sessions ADD COLUMN resize_seq INTEGER NOT NULL DEFAULT 0",
        ),
    ];

    for (table, column, ddl) in additions {
        if !has_column(conn, table, column)? {
            conn.execute_batch(ddl)?;
        }
    }

    Ok(())
}

const MAX_SYMLINK_DEPTH: usize = 40;

/// Computes a sibling path by appending `suffix` directly to `db_path` (for example,
/// `oap.db` + `.lock` -> `oap.db.lock`, preserving multi-dot filenames).
pub(crate) fn sibling_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Resolves symlinks along `raw_path` (both existing files and dangling/parent symlinks) to a
/// canonical database file path before deriving `<db_path>.lock` or tightening permissions.
///
/// Ensures any missing parent directory is created with Unix mode `0o700`.
pub(crate) fn resolve_db_path(raw_path: &Path) -> Result<PathBuf, StoreError> {
    let mut current = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw_path)
    };

    for _ in 0..MAX_SYMLINK_DEPTH {
        match fs::canonicalize(&current) {
            Ok(canonical) => return Ok(canonical),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(StoreError::Io(err)),
        }

        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current)?;
                current = if target.is_absolute() {
                    target
                } else {
                    let parent = current.parent().unwrap_or_else(|| Path::new("."));
                    parent.join(target)
                };
            }
            Ok(_) => {
                // Race between canonicalize and symlink_metadata; retry resolution.
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let file_name = current
                    .file_name()
                    .ok_or(StoreError::InvalidState("database path has no file name"))?;
                let parent = current
                    .parent()
                    .ok_or(StoreError::InvalidState("database path has no parent"))?;
                ensure_dir_0700(parent)?;
                let canonical_parent = fs::canonicalize(parent)?;
                return Ok(canonical_parent.join(file_name));
            }
            Err(err) => return Err(StoreError::Io(err)),
        }
    }

    Err(StoreError::InvalidState(
        "symlink resolution exceeded maximum depth for database path",
    ))
}

fn ensure_dir_0700(parent: &Path) -> Result<(), StoreError> {
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Pre-creates `<db_path>` at Unix mode `0o600` when absent so SQLite never exposes a newly
/// created database file with default group/world read bits.
pub(crate) fn precreate_db_file(db_path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(db_path)
        {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(StoreError::Io(err)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
        Ok(())
    }
}

/// RAII guard for an OS advisory exclusive lock file (`<canonical_db_path>.lock`).
///
/// Explicitly calls [`File::unlock`] on drop before closing the file descriptor so a sibling
/// thread mid-`fork()`/`execve()` cannot transiently hold the open file description's `flock`.
#[derive(Debug)]
pub(crate) struct ExclusiveLockGuard(File);

impl Drop for ExclusiveLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Acquires an OS advisory exclusive lock on `<db_path>.lock` using safe stdlib
/// [`File::try_lock`], returning [`StoreError::DatabaseLocked`] immediately if held elsewhere.
pub(crate) fn acquire_exclusive_lock(db_path: &Path) -> Result<ExclusiveLockGuard, StoreError> {
    let lock_path = sibling_path(db_path, ".lock");
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts.open(&lock_path)?;
    tighten_file_mode_0600(&lock_path)?;
    match lock_file.try_lock() {
        Ok(()) => Ok(ExclusiveLockGuard(lock_file)),
        Err(TryLockError::WouldBlock) => Err(StoreError::DatabaseLocked),
        Err(TryLockError::Error(err)) => Err(StoreError::Io(err)),
    }
}

/// Tightens permissions on `<db_path>`, `<db_path>-wal`, `<db_path>-shm`, and `<db_path>.lock`
/// to `0o600` on Unix when present.
pub(crate) fn tighten_db_sidecar_permissions(db_path: &Path) -> Result<(), StoreError> {
    tighten_file_mode_0600(db_path)?;
    tighten_file_mode_0600(&sibling_path(db_path, "-wal"))?;
    tighten_file_mode_0600(&sibling_path(db_path, "-shm"))?;
    tighten_file_mode_0600(&sibling_path(db_path, ".lock"))?;
    Ok(())
}

#[cfg(unix)]
fn tighten_file_mode_0600(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    match fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::Io(err)),
    }
}

#[cfg(not(unix))]
fn tighten_file_mode_0600(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Reads back active SQLite pragma values from an open connection.
pub(crate) fn read_pragmas(conn: &Connection) -> Result<StorePragmas, rusqlite::Error> {
    let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
    let foreign_keys_int: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
    let synchronous_int: i64 = conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))?;
    let fullfsync_int: i64 = conn.query_row("PRAGMA fullfsync;", [], |row| row.get(0))?;
    let busy_timeout_ms: i64 = conn.query_row("PRAGMA busy_timeout;", [], |row| row.get(0))?;
    let synchronous = match synchronous_int {
        0 => "off".to_owned(),
        1 => "normal".to_owned(),
        2 => "full".to_owned(),
        3 => "extra".to_owned(),
        other => other.to_string(),
    };
    Ok(StorePragmas {
        journal_mode: journal_mode.to_ascii_lowercase(),
        foreign_keys: foreign_keys_int == 1,
        synchronous,
        fullfsync: fullfsync_int == 1,
        busy_timeout_ms,
    })
}
