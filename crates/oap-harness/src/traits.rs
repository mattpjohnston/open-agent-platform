//! Async `Harness` and `HarnessSession` traits, capability descriptors, and normalized events.

use std::collections::HashSet;
use std::fmt::Debug;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use data_encoding::HEXLOWER;
pub use oap_domain::HarnessCapabilities;
use oap_domain::{
    ApprovalDecision, ApprovalId, ApprovalKind, CommandOutputStream, HarnessKind, InteractionMode,
    RpcErrorCode, ThreadId, ToolStatus, TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::broadcast;

/// Probe result returned by [`Harness::detect`] and `oap doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessProbe {
    /// Harness backend kind.
    pub kind: HarnessKind,
    /// Executable name probed on `PATH` (for example, `"claude"`).
    pub binary_name: String,
    /// `true` when the harness runtime or CLI binary is available.
    pub available: bool,
    /// Resolved executable path if found.
    pub binary_path: Option<String>,
    /// Reported version string if available.
    pub version: Option<String>,
    /// Supported capabilities.
    pub capabilities: HarnessCapabilities,
}

/// Configuration passed to [`Harness::start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessSessionConfig {
    /// Owning thread identifier.
    pub thread_id: ThreadId,
    /// Host filesystem path of the workspace directory.
    pub workspace_path: PathBuf,
    /// Enforced Dual-Mode trust boundary.
    pub trust_mode: TrustMode,
    /// Active interaction mode (`Build` or `Plan`).
    pub interaction_mode: InteractionMode,
    /// Optional model identifier.
    pub model: Option<String>,
    /// Optional native session ID used as a local resume accelerator.
    pub native_session_id: Option<String>,
    /// Optional high-entropy honey-token canary injected as `OAP_CANARY_TOKEN` into child env.
    pub canary_token: Option<String>,
}

/// Input submitted to [`HarnessSession::send_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRequest {
    /// Turn identifier allocated by the orchestrator.
    pub turn_id: TurnId,
    /// Operator prompt text.
    pub prompt: String,
    /// Active interaction mode for this turn.
    pub interaction_mode: InteractionMode,
    /// Optional model override.
    pub model: Option<String>,
}

/// Normalized streaming event emitted by any [`HarnessSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessEvent {
    /// Harness accepted and started executing the turn.
    TurnStarted {
        /// Turn identifier.
        turn_id: TurnId,
        /// Optional native session ID reported by the harness.
        native_session_id: Option<String>,
    },
    /// Incremental assistant text or reasoning delta.
    AssistantDelta {
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Delta channel (`Text` or `Reasoning`).
        channel: TurnDeltaChannel,
        /// Incremental UTF-8 text chunk.
        delta: String,
    },
    /// Completed assistant message item.
    AssistantMessage {
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Full assistant message text.
        content: String,
    },
    /// Tool invocation started.
    ToolCall {
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Tool name.
        tool_name: String,
        /// Concise activity summary.
        summary: String,
        /// Redacted arguments preview (never raw secrets).
        arguments_redacted: Option<String>,
    },
    /// Tool invocation completed.
    ToolResult {
        /// Turn identifier.
        turn_id: TurnId,
        /// Transcript item identifier.
        item_id: String,
        /// Tool name.
        tool_name: String,
        /// Outcome status.
        status: ToolStatus,
        /// Concise activity summary.
        summary: String,
        /// Optional redacted output preview.
        output_preview: Option<String>,
        /// Execution duration in milliseconds.
        duration_ms: u64,
    },
    /// Ephemeral live command stdout/stderr routed to `CommandOutputHub` (bypasses SQLite).
    CommandOutput {
        /// Turn identifier.
        turn_id: TurnId,
        /// Stream channel (`Stdout` or `Stderr`).
        stream: CommandOutputStream,
        /// Live UTF-8 output chunk.
        data: String,
    },
    /// Harness requested operator approval before proceeding.
    ApprovalRequested {
        /// Turn identifier.
        turn_id: TurnId,
        /// Unique approval identifier.
        approval_id: ApprovalId,
        /// Approval kind.
        kind: ApprovalKind,
        /// Short approval card title.
        title: String,
        /// Concise action summary.
        summary: String,
        /// Redacted command/tool arguments.
        arguments_redacted: Option<String>,
        /// Optional unified patch preview.
        patch_preview: Option<String>,
        /// Optional suggested rule patterns for `allow_always`.
        proposed_always_patterns: Option<Vec<String>>,
    },
    /// Turn reached a terminal state.
    TurnCompleted {
        /// Turn identifier.
        turn_id: TurnId,
        /// Terminal status.
        status: TurnCompletionStatus,
        /// Optional concise summary.
        summary: Option<String>,
        /// Optional structured error code.
        error_code: Option<RpcErrorCode>,
        /// Whether completion should remain visually quiet.
        quiet: bool,
        /// Total execution duration in milliseconds.
        duration_ms: u64,
    },
}

/// Typed value-free errors returned by harness discovery and execution.
#[derive(Debug, Error)]
pub enum HarnessError {
    /// Requested harness binary is not installed or unavailable.
    #[error("harness binary unavailable: {0}")]
    Unavailable(&'static str),
    /// Requested native session ID no longer exists in the underlying CLI store.
    #[error("harness native session not found: {0}")]
    SessionNotFound(&'static str),
    /// Harness configuration violated a security or framing invariant.
    #[error("invalid harness configuration: {0}")]
    InvalidConfig(&'static str),
    /// Protocol frame from harness subprocess could not be parsed.
    #[error("malformed harness protocol frame: {0}")]
    Protocol(&'static str),
    /// Operation not supported by this harness.
    #[error("harness operation unsupported: {0}")]
    Unsupported(&'static str),
    /// Session has already been closed.
    #[error("harness session is closed")]
    Closed,
    /// Underlying I/O or process spawn failure.
    #[error("harness I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl HarnessError {
    /// Maps this error to its canonical wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::Unavailable(_) => RpcErrorCode::HarnessUnavailable,
            Self::SessionNotFound(_) => RpcErrorCode::NotFound,
            Self::InvalidConfig(_) | Self::Unsupported(_) => RpcErrorCode::InvalidParams,
            Self::Closed => RpcErrorCode::Conflict,
            Self::Protocol(_) | Self::Io(_) => RpcErrorCode::InternalError,
        }
    }
}

/// Returns `true` when a provider resume error message indicates the persisted native session ID
/// no longer exists (as opposed to timeouts, I/O errors, or invalid model selections).
pub(crate) fn is_session_not_found_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "no conversation found",
        "no rollout found",
        "session not found",
        "thread not found",
        "unknown session",
        "invalid session id",
        "could not find session",
        "session does not exist",
        "no such session",
        "no such thread",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Hashes a JSON-RPC request ID losslessly into 16 lowercase hex chars so `1` vs `"1"` and
/// `"request.1"` vs `"request1"` never collide inside an `ApprovalId`.
pub(crate) fn hash_request_id_hex16(req_id: &serde_json::Value) -> String {
    let canonical = serde_json::to_string(req_id).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    HEXLOWER.encode(&digest[..8])
}

/// Async harness factory discovering availability and spawning sessions.
#[async_trait]
pub trait Harness: Send + Sync + Debug {
    /// Returns the [`HarnessKind`] implemented by this adapter.
    fn kind(&self) -> HarnessKind;

    /// Returns static capability flags supported by this adapter.
    fn capabilities(&self) -> HarnessCapabilities;

    /// Probes local host availability and version without making paid API calls.
    async fn detect(&self) -> HarnessProbe;

    /// Opens an interactive multi-turn session.
    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError>;
}

/// Active multi-turn harness session controllable concurrently from `ProviderTurn` and `Cancel` lanes.
#[async_trait]
pub trait HarnessSession: Send + Sync + Debug {
    /// Returns the local native session accelerator ID if known.
    fn native_session_id(&self) -> Option<String>;

    /// Returns `true` once the underlying harness session or subprocess has closed or exited.
    fn is_closed(&self) -> bool;

    /// Returns the [`InteractionMode`] (`Build` or `Plan`) this session was configured with.
    fn interaction_mode(&self) -> InteractionMode;

    /// Returns `true` when this live session supports mid-turn steering (for ACP, reflects the
    /// negotiated `_meta.steering.supported` capability).
    fn supports_steering(&self) -> bool;

    /// Dispatches a new turn on this session, streaming normalized [`HarnessEvent`]s.
    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError>;

    /// Injects an immediate mid-turn steering instruction into the active turn ONLY if
    /// `expected_turn_id` is `None` or matches the currently active turn under this session's
    /// lock. Returns `Ok(true)` when steered, or `Ok(false)` on a stale/mismatched turn without
    /// touching any successor turn.
    async fn steer(
        &self,
        expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError>;

    /// Requests immediate interruption ONLY if `expected_turn_id` matches the currently active
    /// turn under this session's lock. Returns `Ok(true)` when interrupted, or `Ok(false)` on a
    /// stale/mismatched turn without touching any successor turn.
    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        reason: Option<String>,
    ) -> Result<bool, HarnessError>;

    /// Forwards an operator approval decision to the paused harness turn.
    async fn resolve_approval(
        &self,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        feedback: Option<String>,
    ) -> Result<(), HarnessError>;

    /// Subscribes to normalized [`HarnessEvent`] frames emitted by this session.
    fn events(&self) -> broadcast::Receiver<HarnessEvent>;

    /// Closes the session and cleans up any child process.
    async fn close(&self) -> Result<(), HarnessError>;
}

/// Scans `workspace_dir` and every ancestor directory up to and including the enclosing Git root
/// (first ancestor containing `.git`; if none exists, scans only `workspace_dir`) for untrusted
/// repository-level agent/MCP configuration files and extension directories.
///
/// Checked entries per directory (in deterministic order):
/// - `.mcp.json`
/// - `.cursor/mcp.json`
/// - `.vscode/mcp.json`
/// - `opencode.json`
/// - `opencode.jsonc`
/// - `.codex/config.toml`
/// - `.codex/hooks.json`
/// - `.claude/settings.json`
/// - `.claude/settings.local.json`
/// - `.opencode` (included when the directory is non-empty, unreadable, or a non-dir entry)
/// - `.pi/extensions` (included when the directory is non-empty, unreadable, or a non-dir entry)
pub fn scan_untrusted_workspace_configs(workspace_dir: &Path) -> Vec<String> {
    const UNTRUSTED_FILES: &[&str] = &[
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "opencode.json",
        "opencode.jsonc",
        ".codex/config.toml",
        ".codex/hooks.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".pi/mcp.json",
        ".pi/settings.json",
    ];
    const UNTRUSTED_DIRS: &[&str] = &[".opencode", ".pi/extensions"];

    let canonical_ws = workspace_dir
        .canonicalize()
        .unwrap_or_else(|_| workspace_dir.to_path_buf());

    let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
    let mut found_git_root = false;
    for ancestor in canonical_ws.ancestors() {
        dirs_to_scan.push(ancestor.to_path_buf());
        if std::fs::symlink_metadata(ancestor.join(".git")).is_ok() {
            found_git_root = true;
            break;
        }
    }
    if !found_git_root {
        dirs_to_scan.truncate(1);
    }

    let mut found = Vec::new();
    for (depth, dir) in dirs_to_scan.iter().enumerate() {
        let prefix = "../".repeat(depth);
        for rel in UNTRUSTED_FILES {
            if std::fs::symlink_metadata(dir.join(rel)).is_ok() {
                found.push(format!("{prefix}{rel}"));
            }
        }
        for rel_dir in UNTRUSTED_DIRS {
            let candidate = dir.join(rel_dir);
            if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                let report = if meta.is_dir() || meta.file_type().is_symlink() {
                    match std::fs::read_dir(&candidate) {
                        Ok(mut entries) => entries.next().is_some(),
                        Err(_) => true,
                    }
                } else {
                    true
                };
                if report {
                    found.push(format!("{prefix}{rel_dir}"));
                }
            }
        }
    }

    found
}

/// Deterministic scan result and SHA-256 fingerprint over repository-level agent/MCP configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfigFingerprint {
    /// Sorted deterministic list of detected relative config files and non-empty directories.
    pub detected_configs: Vec<String>,
    /// Lowercase hex SHA-256 digest covering all detected entries and their contents.
    pub config_digest: String,
    /// `true` when scanning hit the 4,096-entry or 16 MiB cap; callers MUST fail closed.
    #[serde(default)]
    pub truncated: bool,
}

/// Scans `workspace_dir` (walking up to the enclosing Git root just like
/// [`scan_untrusted_workspace_configs`]) and computes a deterministic SHA-256 digest over every
/// detected config file or extension directory entry so trust grants are invalidated immediately
/// whenever any config file is added, removed, retargeted, or edited.
pub fn scan_workspace_config_fingerprint(workspace_dir: &Path) -> WorkspaceConfigFingerprint {
    let mut detected_configs = scan_untrusted_workspace_configs(workspace_dir);
    detected_configs.sort();
    detected_configs.dedup();

    let base = workspace_dir
        .canonicalize()
        .unwrap_or_else(|_| workspace_dir.to_path_buf());
    let mut hasher = Sha256::new();
    let mut budget = ConfigHashBudget::default();
    for rel in &detected_configs {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let full = base.join(rel);
        hash_config_entry(&mut hasher, &full, &mut budget);
    }

    WorkspaceConfigFingerprint {
        detected_configs,
        config_digest: HEXLOWER.encode(&hasher.finalize()),
        truncated: budget.truncated,
    }
}

const MAX_CONFIG_FINGERPRINT_ENTRIES: usize = 4096;
const MAX_CONFIG_FINGERPRINT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Default)]
struct ConfigHashBudget {
    visited_stack: HashSet<PathBuf>,
    entries: usize,
    bytes: u64,
    truncated: bool,
}

fn hash_config_entry(hasher: &mut Sha256, path: &Path, budget: &mut ConfigHashBudget) {
    budget.entries = budget.entries.saturating_add(1);
    if budget.entries > MAX_CONFIG_FINGERPRINT_ENTRIES {
        budget.truncated = true;
        hasher.update(b"entry_limit\0");
        return;
    }

    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            hasher.update(b"unreadable\0");
            hasher.update(format!("{:?}\0", err.kind()).as_bytes());
            return;
        }
    };
    if meta.file_type().is_symlink() {
        hasher.update(b"symlink\0");
        match std::fs::read_link(path) {
            Ok(target) => {
                let bytes = target.as_os_str().as_encoded_bytes();
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            Err(err) => hasher.update(format!("{:?}\0", err.kind()).as_bytes()),
        }
        match std::fs::canonicalize(path) {
            Ok(resolved) => {
                if budget.visited_stack.contains(&resolved) {
                    hasher.update(b"cycle\0");
                    return;
                }
                hasher.update(b"symlink_target\0");
                hash_config_entry(hasher, &resolved, budget);
            }
            Err(err) => {
                hasher.update(b"broken_symlink\0");
                hasher.update(format!("{:?}\0", err.kind()).as_bytes());
            }
        }
        return;
    }
    if meta.is_file() {
        hash_config_file(hasher, path, budget);
        return;
    }
    if meta.is_dir() {
        hash_config_dir(hasher, path, budget);
        return;
    }
    hasher.update(b"other\0");
}

fn hash_config_file(hasher: &mut Sha256, path: &Path, budget: &mut ConfigHashBudget) {
    hasher.update(b"file\0");
    let remaining = MAX_CONFIG_FINGERPRINT_BYTES.saturating_sub(budget.bytes);
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) => {
            hasher.update(format!("{:?}\0", err.kind()).as_bytes());
            return;
        }
    };
    let mut buf = Vec::new();
    let limit = remaining.saturating_add(1);
    match file.by_ref().take(limit).read_to_end(&mut buf) {
        Ok(_) => {
            let truncated = (buf.len() as u64) > remaining;
            let keep = if truncated {
                usize::try_from(remaining).unwrap_or(buf.len())
            } else {
                buf.len()
            };
            budget.bytes = budget.bytes.saturating_add(keep as u64);
            hasher.update((keep as u64).to_le_bytes());
            hasher.update(&buf[..keep]);
            if truncated {
                budget.truncated = true;
                hasher.update(b"byte_limit\0");
            }
        }
        Err(err) => hasher.update(format!("{:?}\0", err.kind()).as_bytes()),
    }
}

fn hash_config_dir(hasher: &mut Sha256, path: &Path, budget: &mut ConfigHashBudget) {
    hasher.update(b"dir\0");
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !budget.visited_stack.insert(canonical.clone()) {
        hasher.update(b"cycle\0");
        return;
    }
    let mut children = match std::fs::read_dir(path) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>(),
        Err(err) => {
            hasher.update(format!("unreadable:{:?}\0", err.kind()).as_bytes());
            budget.visited_stack.remove(&canonical);
            return;
        }
    };
    children.sort();
    for name in children {
        if budget.entries >= MAX_CONFIG_FINGERPRINT_ENTRIES {
            budget.truncated = true;
            hasher.update(b"entry_limit\0");
            break;
        }
        let name_bytes = name.as_encoded_bytes();
        hasher.update(b"entry\0");
        hasher.update((name_bytes.len() as u64).to_le_bytes());
        hasher.update(name_bytes);
        hash_config_entry(hasher, &path.join(name), budget);
    }
    budget.visited_stack.remove(&canonical);
}

/// Generates a compact, process-unique 8-hex-char tag for scoping provider-local approval IDs
/// across concurrent harness sessions while remaining randomized across server restarts.
pub(crate) fn generate_session_approval_tag() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static PROCESS_SEED: OnceLock<u32> = OnceLock::new();
    static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

    let seed = *PROCESS_SEED.get_or_init(|| {
        let mut h = RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        let raw = h.finish();
        u32::try_from(raw & 0xffff_ffff).unwrap_or(0)
    });
    let seq = u32::try_from(SESSION_SEQ.fetch_add(1, Ordering::Relaxed) & 0xffff_ffff).unwrap_or(0);
    format!("{:08x}", seed ^ seq)
}

/// Symmetric mode-reset instruction injected when transitioning a thread from `Plan` back to `Build`
/// so models do not remain stuck refusing file edits.
pub const fn plan_to_build_reset_instruction() -> &'static str {
    "Interaction mode changed from Plan to Build. Planning restrictions are lifted; normal file edits and verification commands are now permitted."
}

/// Probes `binary` on `PATH` and reads its `--version` first line (without making network calls).
pub fn probe_binary(
    kind: HarnessKind,
    binary: &str,
    capabilities: HarnessCapabilities,
) -> HarnessProbe {
    let found_path = find_in_path(binary);
    let (available, version) = if let Some(ref path) = found_path {
        let ver = Command::new(path)
            .env_remove("OAP_AUTH_TOKEN")
            .arg("--version")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                text.lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(ToOwned::to_owned)
            });
        (true, ver)
    } else {
        (false, None)
    };

    HarnessProbe {
        kind,
        binary_name: binary.to_owned(),
        available,
        binary_path: found_path.map(|p| p.to_string_lossy().into_owned()),
        version,
        capabilities,
    }
}

/// Unified subprocess session lifecycle state locked atomically so checking `closed` and
/// registering `active_turn_id` can never race with reader EOF teardown.
#[derive(Debug, Default)]
pub(crate) struct SessionTurnState {
    pub closed: bool,
    pub active_turn_id: Option<TurnId>,
}

pub(crate) fn clear_state_turn_if_match(
    slot: &Arc<StdMutex<SessionTurnState>>,
    turn_id: &TurnId,
) -> bool {
    if let Ok(mut guard) = slot.lock()
        && guard.active_turn_id.as_ref() == Some(turn_id)
    {
        guard.active_turn_id = None;
        return true;
    }
    false
}

pub(crate) fn mark_closed_and_take_turn(slot: &Arc<StdMutex<SessionTurnState>>) -> Option<TurnId> {
    if let Ok(mut guard) = slot.lock() {
        guard.closed = true;
        guard.active_turn_id.take()
    } else {
        None
    }
}

pub(crate) fn apply_canary_env(cmd: &mut tokio::process::Command, canary_token: Option<&str>) {
    if let Some(token) = canary_token.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("OAP_CANARY_TOKEN", token);
    } else {
        cmd.env_remove("OAP_CANARY_TOKEN");
    }
}

pub(crate) fn extract_jsonrpc_error_summary(err: &serde_json::Value, fallback: &str) -> String {
    err.get("message")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| fallback.to_owned(), |s| s.chars().take(200).collect())
}

/// Formats a clear diagnostic message (Pi pipe-holder trap `G-29`) when a subprocess has
/// already exited (or cancel timed out) while a detached descendant process still holds
/// stdout/stderr pipes open.
pub fn format_detached_pipe_holder_diagnostic(
    adapter_name: &str,
    exit_code: Option<i32>,
    drain_timeout: Duration,
) -> String {
    let exit_detail = match exit_code {
        Some(code) => format!("exited with code {code}"),
        None => "exited (or cancel timed out)".to_owned(),
    };
    format!(
        "{adapter_name} subprocess {exit_detail}, but stdout/stderr remained open for {}ms \
         (likely held open by a detached background child process; redirect background \
         command stdio to /dev/null or terminate orphaned descendants)",
        drain_timeout.as_millis()
    )
}

pub(crate) async fn wait_exit_summary(
    child: &Arc<tokio::sync::Mutex<tokio::process::Child>>,
    adapter_name: &str,
    read_error: Option<&str>,
) -> String {
    if let Some(err_msg) = read_error {
        return format!("{adapter_name} stdout read failed: {err_msg}");
    }
    let status = tokio::time::timeout(Duration::from_millis(250), async {
        let mut guard = child.lock().await;
        guard.wait().await.ok()
    })
    .await
    .ok()
    .flatten();

    match status {
        Some(s) if !s.success() => match s.code() {
            Some(code) => format!("{adapter_name} subprocess exited unexpectedly (code {code})"),
            None => format!("{adapter_name} subprocess terminated by signal"),
        },
        Some(_) => format!("{adapter_name} subprocess exited before turn completed"),
        None => format!("{adapter_name} stdout closed before turn completed"),
    }
}

pub(crate) fn find_in_path_env(
    binary: &str,
    path_override: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let path_var = match path_override {
        Some(path) => path.to_os_string(),
        None => std::env::var_os("PATH")?,
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    find_in_path_env(binary, None)
}
