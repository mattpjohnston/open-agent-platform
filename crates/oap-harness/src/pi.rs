//! Pi (`pi --mode rpc`) strict LF-only JSONL framing and real stdio subprocess adapter.
//!
//! Maps `prompt`, `steer`, `follow_up`, `abort`, and settles on `agent_settled` with `agent_end`
//! fallback while preserving literal UTF-8 `U+2028` and `U+2029` inside JSONL frames.

use std::borrow::Cow;
use std::io::{BufRead, BufReader as StdBufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use oap_domain::{
    ApprovalDecision, ApprovalId, HarnessKind, InteractionMode, RpcErrorCode, ToolStatus,
    TrustMode, TurnCompletionStatus, TurnDeltaChannel, TurnId,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use tokio::time::Instant;

use crate::framing::LfLineReader;
use crate::tools::{ToolCalls, argument_preview, text_preview};
use crate::traits::{
    Harness, HarnessCapabilities, HarnessError, HarnessEvent, HarnessProbe, HarnessSession,
    HarnessSessionConfig, SessionTurnState, TurnRequest, apply_canary_env,
    clear_state_turn_if_match, format_detached_pipe_holder_diagnostic, mark_closed_and_take_turn,
    probe_binary, wait_exit_summary,
};

const DEFAULT_PI_PIPE_HOLDER_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PI_GET_STATE_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_PI_RESUME_GET_STATE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_PI_SESSION_HEADER_SCAN_BYTES: usize = 1024 * 1024;
const PI_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PI_SETTLE_GRACE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct PiStream {
    message_index: u64,
    tools: ToolCalls,
    fallback: Option<(Instant, HarnessEvent)>,
}

impl PiStream {
    fn finish_pending(
        &mut self,
        state: &Arc<StdMutex<SessionTurnState>>,
        tx: &broadcast::Sender<HarnessEvent>,
    ) {
        if let Some((_, mut event)) = self.fallback.take()
            && let HarnessEvent::TurnCompleted { turn_id, .. } = &event
            && clear_state_turn_if_match(state, turn_id)
        {
            self.tools.observe(&mut event);
            let _ = tx.send(event);
        }
    }
}

/// Returns strict sandbox isolation arguments for `pi --no-extensions --no-mcp --mode rpc`.
pub fn pi_rpc_args() -> Vec<String> {
    vec![
        "--no-extensions".to_owned(),
        "--no-mcp".to_owned(),
        "--mode".to_owned(),
        "rpc".to_owned(),
    ]
}

/// Outcome of resolving an exact workspace-local Pi `.jsonl` session file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiSessionLookup {
    /// Exact local session file matching both `session_id` and workspace `cwd`.
    Found(PathBuf),
    /// Confirmed absent (missing dir/file, invalid ID, or no matching local session).
    NotFound,
    /// Unexpected filesystem error while reading session storage.
    IoError(&'static str),
}

/// Resolves the exact workspace-local Pi `.jsonl` session file matching `session_id` without
/// prefix matching, cross-workspace fallback, or directory creation.
pub fn resolve_exact_pi_workspace_session_path(
    workspace_path: &Path,
    session_id: &str,
) -> PiSessionLookup {
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let agent_dir = match pi_agent_dir_with_home(workspace_path, home_dir.as_deref()) {
        Ok(dir) => dir,
        Err(msg) => return PiSessionLookup::IoError(msg),
    };
    resolve_exact_pi_workspace_session_path_with_home(
        workspace_path,
        session_id,
        &agent_dir,
        home_dir.as_deref(),
    )
}

/// Resolves the exact workspace-local Pi `.jsonl` session file using an explicit Pi agent
/// directory while still reading workspace/agent `settings.json` (and propagating read errors).
pub fn resolve_exact_pi_workspace_session_path_for_agent_dir(
    workspace_path: &Path,
    session_id: &str,
    agent_dir: &Path,
) -> PiSessionLookup {
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_exact_pi_workspace_session_path_with_home(
        workspace_path,
        session_id,
        agent_dir,
        home_dir.as_deref(),
    )
}

/// Resolves the exact workspace-local Pi `.jsonl` session file using explicit Pi agent and home
/// directories while still reading workspace/agent `settings.json` (and propagating read errors).
pub fn resolve_exact_pi_workspace_session_path_with_home(
    workspace_path: &Path,
    session_id: &str,
    agent_dir: &Path,
    home_dir: Option<&Path>,
) -> PiSessionLookup {
    let custom_session_dir =
        match pi_custom_session_dir_with_home(workspace_path, agent_dir, home_dir) {
            Ok(dir) => dir,
            Err(msg) => return PiSessionLookup::IoError(msg),
        };
    resolve_exact_pi_workspace_session_path_with_dirs(
        workspace_path,
        session_id,
        agent_dir,
        custom_session_dir.as_deref(),
    )
}

/// Resolves the exact workspace-local Pi `.jsonl` session file using explicit Pi agent and
/// optional custom session directories (keeps tests isolated from process env vars).
pub fn resolve_exact_pi_workspace_session_path_with_dirs(
    workspace_path: &Path,
    session_id: &str,
    agent_dir: &Path,
    custom_session_dir: Option<&Path>,
) -> PiSessionLookup {
    if !is_valid_pi_session_id(session_id) {
        return PiSessionLookup::NotFound;
    }
    let candidates = pi_candidate_workspace_paths(workspace_path);
    let mut default_dirs: Vec<PathBuf> = Vec::new();
    for cwd in &candidates {
        let dir = pi_default_session_dir_path(cwd, agent_dir);
        if !default_dirs.iter().any(|d| d == &dir) {
            default_dirs.push(dir);
        }
    }
    if let Some(custom_dir) = custom_session_dir {
        let dir = normalize_lexical_abs_from(custom_dir, workspace_path);
        return find_exact_pi_session_in_dir(&dir, session_id, workspace_path, &candidates);
    }
    let mut first_io_error = None;
    for dir in &default_dirs {
        match find_exact_pi_session_in_dir(dir, session_id, workspace_path, &candidates) {
            PiSessionLookup::Found(found) => return PiSessionLookup::Found(found),
            PiSessionLookup::IoError(msg) => {
                first_io_error.get_or_insert(msg);
            }
            PiSessionLookup::NotFound => {}
        }
    }
    first_io_error.map_or(PiSessionLookup::NotFound, PiSessionLookup::IoError)
}

fn pi_agent_dir_with_home(
    workspace_path: &Path,
    home_dir: Option<&Path>,
) -> Result<PathBuf, &'static str> {
    if let Some(raw) = std::env::var_os("PI_CODING_AGENT_DIR").filter(|v| !v.is_empty()) {
        return normalize_pi_path_from_with_home(&raw.to_string_lossy(), workspace_path, home_dir);
    }
    let home = home_dir.map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    Ok(home.join(".pi").join("agent"))
}

enum SessionDirSetting {
    Unset,
    Clear,
    Set(PathBuf),
}

fn pi_custom_session_dir_with_home(
    workspace_path: &Path,
    agent_dir: &Path,
    home_dir: Option<&Path>,
) -> Result<Option<PathBuf>, &'static str> {
    if let Some(raw) = std::env::var_os("PI_CODING_AGENT_SESSION_DIR").filter(|v| !v.is_empty()) {
        return normalize_pi_path_from_with_home(&raw.to_string_lossy(), workspace_path, home_dir)
            .map(Some);
    }
    for settings_path in [
        workspace_path.join(".pi").join("settings.json"),
        agent_dir.join("settings.json"),
    ] {
        match read_pi_settings_session_dir_override(&settings_path, workspace_path, home_dir)? {
            SessionDirSetting::Unset => {}
            SessionDirSetting::Clear => return Ok(None),
            SessionDirSetting::Set(dir) => return Ok(Some(dir)),
        }
    }
    Ok(None)
}

fn read_pi_settings_session_dir_override(
    path: &Path,
    workspace_path: &Path,
    home_dir: Option<&Path>,
) -> Result<SessionDirSetting, &'static str> {
    let raw = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(SessionDirSetting::Unset);
        }
        Err(_) => return Err("failed to read pi settings file"),
    };
    let raw_no_bom = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let Ok(val) = serde_json::from_str::<Value>(raw_no_bom) else {
        return Ok(SessionDirSetting::Unset);
    };
    let Some(session_dir) = val.get("sessionDir") else {
        return Ok(SessionDirSetting::Unset);
    };
    match session_dir {
        Value::Null | Value::Bool(false) => Ok(SessionDirSetting::Clear),
        Value::Number(n) if n.as_f64() == Some(0.0) => Ok(SessionDirSetting::Clear),
        Value::String(dir) if dir.is_empty() => Ok(SessionDirSetting::Clear),
        Value::String(dir) => normalize_pi_path_from_with_home(dir, workspace_path, home_dir)
            .map(SessionDirSetting::Set),
        _ => Err("invalid non-string sessionDir in pi settings"),
    }
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_url_component(raw: &str, reject_slash: bool) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in file:// sessionDir URL");
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or("malformed percent-encoding in file:// sessionDir URL")?;
            let lo = hex_val(bytes[i + 2])
                .ok_or("malformed percent-encoding in file:// sessionDir URL")?;
            let b = (hi << 4) | lo;
            if b == 0 {
                return Err("NUL byte in file:// sessionDir URL");
            }
            if reject_slash && b == b'/' {
                return Err("encoded slash in file:// sessionDir URL");
            }
            decoded.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return Err("NUL byte in file:// sessionDir URL");
            }
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| "invalid UTF-8 in file:// URL")
}

fn is_single_dot_url_segment(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn is_double_dot_url_segment(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

fn is_windows_drive_letter(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && matches!(bytes[1], b':' | b'|')
}

fn is_normalized_windows_drive_letter(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn normalize_drive_letter(seg: &str) -> Cow<'_, str> {
    if seg.as_bytes().get(1) == Some(&b'|') {
        let mut owned = seg.to_owned();
        owned.replace_range(1..2, ":");
        Cow::Owned(owned)
    } else {
        Cow::Borrowed(seg)
    }
}

fn decode_file_url_to_path(raw: &str) -> Result<PathBuf, &'static str> {
    let stripped = raw
        .strip_prefix("file://")
        .ok_or("invalid file:// sessionDir URL")?;
    // Match WHATWG URL preprocessing used by Node's fileURLToPath: strip trailing ASCII C0/space,
    // remove ASCII tab/LF/CR, strip query/fragment, and convert literal `\` before splitting.
    let cleaned: String = stripped
        .trim_end_matches(|c: char| c <= '\u{20}')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let before_qf = cleaned.split(['?', '#']).next().unwrap_or("");
    let normalized = before_qf.replace('\\', "/");
    let (host_raw, path_raw) = normalized.split_once('/').unwrap_or((&normalized, ""));
    let mut raw_segments: Vec<Cow<'_, str>> = Vec::new();
    if is_windows_drive_letter(host_raw) {
        // Per WHATWG "file host state", a Windows drive letter in host position starts the path.
        raw_segments.push(normalize_drive_letter(host_raw));
    } else if !host_raw.is_empty() {
        let decoded_host = percent_decode_url_component(host_raw, false)?;
        if !decoded_host.eq_ignore_ascii_case("localhost") {
            return Err("unsupported non-local file:// sessionDir URL");
        }
    }
    // Resolve WHATWG dot-segments BEFORE percent-decoding while preserving empty segments and
    // retaining a first literal Windows drive root (`C:` / `C|`).
    if !path_raw.is_empty() {
        for seg in path_raw.split('/') {
            if is_double_dot_url_segment(seg) {
                let retain_drive_root = raw_segments.len() == 1
                    && is_normalized_windows_drive_letter(raw_segments[0].as_ref());
                if !retain_drive_root {
                    raw_segments.pop();
                }
            } else if !is_single_dot_url_segment(seg) {
                if raw_segments.is_empty() && is_windows_drive_letter(seg) {
                    raw_segments.push(normalize_drive_letter(seg));
                } else {
                    raw_segments.push(Cow::Borrowed(seg));
                }
            }
        }
    }
    let mut out = String::new();
    for seg in raw_segments {
        let decoded = percent_decode_url_component(seg.as_ref(), true)?;
        out.push('/');
        out.push_str(&decoded);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(PathBuf::from(out))
}

fn strip_pi_tilde_prefix(raw: &str) -> Option<&str> {
    #[cfg(windows)]
    {
        raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
    }
    #[cfg(not(windows))]
    {
        raw.strip_prefix("~/")
    }
}

fn normalize_pi_path_from_with_home(
    raw: &str,
    base_dir: &Path,
    home_dir: Option<&Path>,
) -> Result<PathBuf, &'static str> {
    // Match Pi 1.12.0 normalizePath(input) without trimming significant path whitespace.
    let expanded = if raw == "~" {
        home_dir.map_or_else(|| PathBuf::from("~"), Path::to_path_buf)
    } else if let Some(rest) = strip_pi_tilde_prefix(raw) {
        #[cfg(windows)]
        let rel = rest.trim_start_matches(['/', '\\']);
        #[cfg(not(windows))]
        let rel = rest.trim_start_matches('/');
        home_dir.map_or_else(
            || PathBuf::from(raw),
            |h| {
                if rel.is_empty() {
                    h.to_path_buf()
                } else {
                    h.join(rel)
                }
            },
        )
    } else if raw.starts_with("file://") {
        let path = decode_file_url_to_path(raw)?;
        return Ok(normalize_lexical_abs_from(&path, base_dir));
    } else {
        PathBuf::from(raw)
    };
    Ok(normalize_lexical_abs_from(&expanded, base_dir))
}

fn normalize_lexical_abs_from(path: &Path, base_dir: &Path) -> PathBuf {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else if base_dir.is_absolute() {
        base_dir.join(path)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(base_dir)
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn pi_candidate_workspace_paths(workspace_path: &Path) -> Vec<PathBuf> {
    let cwd_base = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let lexical = normalize_lexical_abs_from(workspace_path, &cwd_base);
    let mut out = vec![lexical.clone()];
    if let Ok(canon) = std::fs::canonicalize(workspace_path)
        && canon != lexical
    {
        out.push(canon);
    }
    out
}

fn pi_default_session_dir_path(resolved_cwd: &Path, agent_dir: &Path) -> PathBuf {
    let cwd_str = resolved_cwd.to_string_lossy();
    let safe = cwd_str
        .trim_start_matches(['/', '\\'])
        .replace(['/', '\\', ':'], "-");
    normalize_lexical_abs_from(agent_dir, resolved_cwd)
        .join("sessions")
        .join(format!("--{safe}--"))
}

fn pi_header_cwd_matches_workspace(
    header: &Value,
    workspace_path: &Path,
    candidate_cwds: &[PathBuf],
) -> bool {
    let Some(raw_cwd) = header
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let lexical = normalize_lexical_abs_from(Path::new(raw_cwd), workspace_path);
    let mut hdr_candidates = vec![lexical.clone()];
    if let Ok(canon) = std::fs::canonicalize(&lexical)
        && canon != lexical
    {
        hdr_candidates.push(canon);
    }
    hdr_candidates
        .iter()
        .any(|hc| candidate_cwds.iter().any(|cc| cc == hc))
}

fn find_exact_pi_session_in_dir(
    dir: &Path,
    session_id: &str,
    workspace_path: &Path,
    candidate_cwds: &[PathBuf],
) -> PiSessionLookup {
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return PiSessionLookup::NotFound;
        }
        Err(_) => return PiSessionLookup::IoError("failed to read pi session directory"),
    };
    let mut paths = Vec::new();
    let mut saw_io_error = false;
    for entry in read_dir {
        let Ok(entry) = entry else {
            saw_io_error = true;
            continue;
        };
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
        {
            paths.push(path);
        }
    }
    paths.sort();
    for path in paths {
        let header = match read_pi_session_header_limited(&path) {
            Ok(Some(h)) => h,
            Ok(None) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                saw_io_error = true;
                continue;
            }
        };
        if header.get("id").and_then(Value::as_str) != Some(session_id) {
            continue;
        }
        // Always check header cwd (even for default dirs), because /tmp/a/b and /tmp/a-b
        // collide on `--tmp-a-b--`.
        if !pi_header_cwd_matches_workspace(&header, workspace_path, candidate_cwds) {
            continue;
        }
        return PiSessionLookup::Found(path);
    }
    if saw_io_error {
        PiSessionLookup::IoError("failed to read pi session header")
    } else {
        PiSessionLookup::NotFound
    }
}

fn read_pi_session_header_limited(path: &Path) -> Result<Option<Value>, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut reader = StdBufReader::new(file.take((MAX_PI_SESSION_HEADER_SCAN_BYTES as u64) + 1));
    let mut scanned = 0usize;
    let mut buf = Vec::new();
    while scanned < MAX_PI_SESSION_HEADER_SCAN_BYTES {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        scanned += n;
        if scanned > MAX_PI_SESSION_HEADER_SCAN_BYTES {
            return Ok(None);
        }
        let raw_line = String::from_utf8_lossy(&buf);
        // Match Pi 1.12.0's readSessionHeader / parseSessionHeaderCandidate:
        // decode lossily (skipping invalid UTF-8 lines), skip blank, malformed/non-JSON
        // (including BOM/NBSP-prefixed), and falsy JSON lines until the first truthy JSON value,
        // which must be a "session" header with string "id".
        let line_no_nl = raw_line.strip_suffix('\n').unwrap_or(&raw_line);
        if line_no_nl.trim().is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line_no_nl) else {
            continue;
        };
        let is_falsy = match &val {
            Value::Null => true,
            Value::Bool(b) => !*b,
            Value::String(s) => s.is_empty(),
            Value::Number(n) => n.as_f64() == Some(0.0),
            Value::Array(_) | Value::Object(_) => false,
        };
        if is_falsy {
            continue;
        }
        return Ok((val.get("type").and_then(Value::as_str) == Some("session")
            && val.get("id").and_then(Value::as_str).is_some())
        .then_some(val));
    }
    Ok(None)
}

fn verify_pi_session_file_for_workspace(
    file_path: &Path,
    expected_sid: &str,
    workspace_path: &Path,
) -> Result<(), HarnessError> {
    let header = match read_pi_session_header_limited(file_path) {
        Ok(Some(h)) => h,
        Ok(None) => {
            return Err(HarnessError::SessionNotFound(
                "pi resolved an invalid session file",
            ));
        }
        Err(_) => {
            return Err(HarnessError::Protocol(
                "failed to verify resumed pi session file",
            ));
        }
    };
    let candidates = pi_candidate_workspace_paths(workspace_path);
    if header.get("id").and_then(Value::as_str) != Some(expected_sid)
        || !pi_header_cwd_matches_workspace(&header, workspace_path, &candidates)
    {
        return Err(HarnessError::SessionNotFound(
            "pi resolved a session from a different workspace",
        ));
    }
    Ok(())
}

/// Returns `true` when `raw` matches Pi 1.12.0's strict session ID syntax and cannot trigger
/// Pi's `--session <path|id>` file-path branch (rejects `/`, `\`, `.jsonl` suffixes, whitespace,
/// and leading/trailing punctuation).
pub fn is_valid_pi_session_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() != raw.len() || trimmed.len() > 256 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    !trimmed.to_ascii_lowercase().ends_with(".jsonl")
}

/// Returns session-aware CLI arguments for `pi --mode rpc`.
///
/// Enforces `--no-extensions --no-mcp` strictly in `TrustMode::VaultSandbox`; preserves stock user
/// extensions and MCP configuration in `TrustMode::NativeLocal` (gated by digest-keyed trust
/// grants). Passes `--session <id>` (existing-session-only) and `--model <model>` when configured.
pub fn pi_rpc_args_for_session(cfg: &HarnessSessionConfig) -> Vec<String> {
    pi_rpc_args_with_session_override(cfg, None)
}

fn pi_rpc_args_with_session_override(
    cfg: &HarnessSessionConfig,
    session_arg_override: Option<&str>,
) -> Vec<String> {
    let mut args = if cfg.trust_mode == TrustMode::VaultSandbox {
        pi_rpc_args()
    } else {
        vec!["--mode".to_owned(), "rpc".to_owned()]
    };
    if let Some(ref model) = cfg.model
        && !model.trim().is_empty()
    {
        args.push("--model".to_owned());
        args.push(model.trim().to_owned());
    }
    if let Some(override_arg) = session_arg_override {
        args.push("--session".to_owned());
        args.push(override_arg.to_owned());
    } else if let Some(ref sid) = cfg.native_session_id
        && !sid.trim().is_empty()
    {
        args.push("--session".to_owned());
        args.push(sid.trim().to_owned());
    }
    args
}

/// Encodes a `pi --mode rpc` `get_state` query frame (terminated with LF by caller).
pub fn encode_pi_get_state() -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "get_state" }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi get_state"))
}

/// Extracts `(data.sessionId, data.sessionFile)` from a Pi `response` frame for `get_state`.
fn extract_pi_get_state(line: &str) -> Option<(String, Option<String>)> {
    let val: Value = serde_json::from_str(line.trim()).ok()?;
    if val.get("type").and_then(Value::as_str) != Some("response") {
        return None;
    }
    if val.get("command").and_then(Value::as_str) != Some("get_state") {
        return None;
    }
    if val.get("success").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let session_id = val
        .pointer("/data/sessionId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)?;
    let session_file = val
        .pointer("/data/sessionFile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    Some((session_id, session_file))
}

/// Encodes a `pi --mode rpc` prompt command frame (terminated with LF by caller).
pub fn encode_pi_prompt(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "prompt", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi prompt"))
}

fn encode_pi_prompt_with_id(turn_id: &TurnId, prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({
        "id": turn_id.as_str(),
        "type": "prompt",
        "message": prompt,
    }))
    .map_err(|_| HarnessError::Protocol("failed to encode pi prompt"))
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Encodes a `pi --mode rpc` immediate mid-turn steer frame.
pub fn encode_pi_steer(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "steer", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi steer"))
}

/// Encodes a `pi --mode rpc` queued follow-up frame.
pub fn encode_pi_follow_up(prompt: &str) -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "follow_up", "message": prompt }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi follow_up"))
}

/// Encodes a `pi --mode rpc` abort frame.
pub fn encode_pi_abort() -> Result<String, HarnessError> {
    serde_json::to_string(&json!({ "type": "abort" }))
        .map_err(|_| HarnessError::Protocol("failed to encode pi abort"))
}

/// Parses one LF-delimited JSONL line emitted by `pi --mode rpc`.
///
/// Recognizes `agent_settled` as the authoritative completion signal and supports `agent_end`
/// as fallback. Preserves literal UTF-8 `U+2028` and `U+2029` inside strings intact.
pub fn parse_pi_line(turn_id: &TurnId, line: &str) -> Result<Vec<HarnessEvent>, HarnessError> {
    // A standalone frame has no subsequent input, equivalent to EOF.
    let mut stream = PiStream::default();
    let mut events = parse_pi_frame(turn_id, line, &mut stream)?;
    if let Some((_, fallback)) = stream.fallback {
        events.push(fallback);
    }
    Ok(events)
}

fn parse_pi_frame(
    turn_id: &TurnId,
    line: &str,
    stream: &mut PiStream,
) -> Result<Vec<HarnessEvent>, HarnessError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|_| HarnessError::Protocol("invalid pi JSON"))?;
    let kind = val
        .get("type")
        .and_then(Value::as_str)
        .ok_or(HarnessError::Protocol("pi frame missing 'type'"))?;

    match kind {
        "agent_start" => {
            stream.fallback = None;
            Ok(vec![HarnessEvent::TurnStarted {
                turn_id: turn_id.clone(),
                native_session_id: val
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }])
        }
        "auto_retry_start" | "compaction_start" => {
            stream.fallback = None;
            Ok(Vec::new())
        }
        "message_update" | "message_end"
            if val
                .pointer("/message/role")
                .and_then(Value::as_str)
                .is_some_and(|role| role != "assistant") =>
        {
            stream.fallback = None;
            Ok(Vec::new())
        }
        "message_update" => {
            stream.fallback = None;
            Ok(parse_pi_delta(turn_id, &val, stream.message_index))
        }
        "message_end" => {
            stream.fallback = None;
            let events = parse_pi_message_end(turn_id, &val, stream.message_index);
            stream.message_index += 1;
            Ok(events)
        }
        "tool_execution_start" => {
            stream.fallback = None;
            Ok(vec![parse_pi_tool_start(turn_id, &val)])
        }
        "tool_execution_end" => {
            stream.fallback = None;
            Ok(vec![parse_pi_tool_end(turn_id, &val)])
        }
        "agent_end" => {
            if val.get("willRetry").and_then(Value::as_bool) == Some(true) {
                stream.fallback = None;
            } else {
                stream.fallback.get_or_insert_with(|| {
                    (
                        Instant::now() + PI_SETTLE_GRACE,
                        parse_pi_completed(turn_id, &val),
                    )
                });
            }
            Ok(Vec::new())
        }
        "agent_settled" => {
            stream.fallback = None;
            Ok(vec![parse_pi_completed(turn_id, &val)])
        }
        "response"
            if val.get("command").and_then(Value::as_str) == Some("prompt")
                && val.get("success").and_then(Value::as_bool) == Some(false) =>
        {
            Ok(parse_pi_prompt_rejection(turn_id, &val, stream))
        }
        _ => Ok(Vec::new()),
    }
}

fn parse_pi_prompt_rejection(
    turn_id: &TurnId,
    val: &Value,
    stream: &mut PiStream,
) -> Vec<HarnessEvent> {
    if let Some(resp_id) = val.get("id").and_then(Value::as_str)
        && resp_id != turn_id.as_str()
    {
        return Vec::new();
    }
    if matches!(val.get("id"), Some(id_val) if !id_val.is_null() && !id_val.is_string()) {
        return Vec::new();
    }
    stream.fallback = None;
    let raw_error = val
        .get("error")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("pi rejected prompt");
    let summary = truncate_utf8_bytes(raw_error, MAX_PI_ERROR_SUMMARY_BYTES)
        .trim_end()
        .to_owned();
    vec![HarnessEvent::TurnCompleted {
        turn_id: turn_id.clone(),
        status: TurnCompletionStatus::Failed,
        summary: Some(summary),
        error_code: Some(RpcErrorCode::InternalError),
        quiet: false,
        duration_ms: 0,
    }]
}

fn parse_pi_delta(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let nested = val.get("assistantMessageEvent");
    let event = nested.unwrap_or(val);
    let channel = match event.get("type").and_then(Value::as_str) {
        Some("text_delta") => TurnDeltaChannel::Text,
        Some("thinking_delta") => TurnDeltaChannel::Reasoning,
        Some("message_update") if nested.is_none() => TurnDeltaChannel::Text,
        _ => return Vec::new(),
    };
    let delta = event.get("delta").and_then(Value::as_str).unwrap_or("");
    if delta.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantDelta {
        turn_id: turn_id.clone(),
        item_id: format!("pi_{turn_id}_{message_index}"),
        channel,
        delta: delta.to_owned(),
    }]
}

fn parse_pi_message_end(turn_id: &TurnId, val: &Value, message_index: u64) -> Vec<HarnessEvent> {
    let content = match val.pointer("/message/content") {
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::String(text)) => text.clone(),
        _ => val
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    };
    if content.is_empty() {
        return Vec::new();
    }
    vec![HarnessEvent::AssistantMessage {
        turn_id: turn_id.clone(),
        item_id: format!("pi_{turn_id}_{message_index}"),
        content,
    }]
}

fn parse_pi_tool_start(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let tool_name = val
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let item_id = val
        .get("toolCallId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("pi_tool_{turn_id}"), ToOwned::to_owned);
    HarnessEvent::ToolCall {
        turn_id: turn_id.clone(),
        item_id,
        summary: format!("Running {tool_name}"),
        tool_name,
        arguments_redacted: argument_preview(val.get("args")),
    }
}

fn parse_pi_tool_end(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let tool_name = val
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let item_id = val
        .get("toolCallId")
        .and_then(Value::as_str)
        .map_or_else(|| format!("pi_tool_{turn_id}"), ToOwned::to_owned);
    let is_error = val.get("isError").and_then(Value::as_bool).unwrap_or(false);
    HarnessEvent::ToolResult {
        turn_id: turn_id.clone(),
        item_id,
        summary: if is_error {
            format!("{tool_name} failed")
        } else {
            format!("{tool_name} succeeded")
        },
        tool_name,
        status: if is_error {
            ToolStatus::Failed
        } else {
            ToolStatus::Succeeded
        },
        output_preview: val.get("result").and_then(text_preview),
        duration_ms: val.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
    }
}

fn parse_pi_completed(turn_id: &TurnId, val: &Value) -> HarnessEvent {
    let aborted = val.get("aborted").and_then(Value::as_bool).unwrap_or(false);
    let is_error = val.get("isError").and_then(Value::as_bool).unwrap_or(false);
    let status = if aborted {
        TurnCompletionStatus::Interrupted
    } else if is_error {
        TurnCompletionStatus::Failed
    } else {
        TurnCompletionStatus::Succeeded
    };
    HarnessEvent::TurnCompleted {
        turn_id: turn_id.clone(),
        status,
        summary: val
            .get("summary")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        error_code: None,
        quiet: false,
        duration_ms: val.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
    }
}

/// Pi BYO harness adapter spawning real `pi --mode rpc` stdio subprocesses.
#[derive(Debug, Clone)]
pub struct PiHarness {
    binary: String,
    pipe_holder_timeout: Duration,
    resume_get_state_timeout: Duration,
    resolve_local_session_file: bool,
}

impl Default for PiHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl PiHarness {
    /// Creates a new [`PiHarness`] targeting `"pi"` on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: "pi".to_owned(),
            pipe_holder_timeout: DEFAULT_PI_PIPE_HOLDER_TIMEOUT,
            resume_get_state_timeout: DEFAULT_PI_RESUME_GET_STATE_TIMEOUT,
            resolve_local_session_file: true,
        }
    }

    /// Creates a [`PiHarness`] targeting a custom executable path (for offline script tests).
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            pipe_holder_timeout: DEFAULT_PI_PIPE_HOLDER_TIMEOUT,
            resume_get_state_timeout: DEFAULT_PI_RESUME_GET_STATE_TIMEOUT,
            resolve_local_session_file: false,
        }
    }

    /// Overrides how long the reader waits for stdout EOF after the `pi` subprocess has exited
    /// before failing closed with a detached-pipe-holder diagnostic (`G-29`).
    #[must_use]
    pub const fn with_pipe_holder_timeout(mut self, timeout: Duration) -> Self {
        self.pipe_holder_timeout = timeout;
        self
    }

    /// Overrides how long startup waits for `get_state` when resuming an existing Pi session.
    #[must_use]
    pub const fn with_resume_get_state_timeout(mut self, timeout: Duration) -> Self {
        self.resume_get_state_timeout = timeout;
        self
    }

    /// Enables or disables resolving an exact workspace-local `.jsonl` session file before
    /// spawning `pi --mode rpc --session <file>`.
    #[must_use]
    pub const fn with_local_session_file_verification(mut self, enabled: bool) -> Self {
        self.resolve_local_session_file = enabled;
        self
    }
}

struct PiSession {
    stdin: AsyncMutex<Option<ChildStdin>>,
    child: Arc<AsyncMutex<Child>>,
    turn_state: Arc<StdMutex<SessionTurnState>>,
    native_session_id: Arc<StdMutex<Option<String>>>,
    interaction_mode: InteractionMode,
    events_tx: broadcast::Sender<HarnessEvent>,
}

impl std::fmt::Debug for PiSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PiSession")
            .field("interaction_mode", &self.interaction_mode)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Harness for PiHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Pi
    }

    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities {
            supports_steer: true,
            supports_resume: true,
            supports_fork: true,
            supports_permission_mediation: false,
            supports_plan_mode: false,
        }
    }

    async fn detect(&self) -> HarnessProbe {
        probe_binary(HarnessKind::Pi, &self.binary, self.capabilities())
    }

    async fn start(
        &self,
        cfg: HarnessSessionConfig,
    ) -> Result<Box<dyn HarnessSession>, HarnessError> {
        let (requested_sid, session_arg_override) =
            resolve_pi_resume_session_arg(&cfg, self.resolve_local_session_file)?;
        let mut cmd = Command::new(&self.binary);
        cmd.args(pi_rpc_args_with_session_override(
            &cfg,
            session_arg_override.as_deref(),
        ))
        .current_dir(&cfg.workspace_path)
        .env_remove("OAP_AUTH_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if requested_sid.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true);
        apply_canary_env(&mut cmd, cfg.canary_token.as_deref());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HarnessError::Unavailable("pi CLI not found on PATH")
            } else {
                HarnessError::Io(err)
            }
        })?;

        let stderr_task = child.stderr.take().map(spawn_bounded_stderr_drain);
        let mut stdin = child
            .stdin
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(HarnessError::Protocol("failed to capture pi stdout"))?;

        let mut reader = LfLineReader::new(BufReader::new(stdout));
        let mut initial_session_id = requested_sid.clone();
        // Pi 1.12.0 emits `agent_start` without `sessionId`; query `get_state` on startup so
        // `native_session_id()` is populated immediately for model-change and restart continuity.
        let get_state_line = encode_pi_get_state()?;
        let write_ok = stdin.write_all(get_state_line.as_bytes()).await.is_ok()
            && stdin.write_all(b"\n").await.is_ok()
            && stdin.flush().await.is_ok();
        let probe_timeout = if requested_sid.is_some() {
            self.resume_get_state_timeout
        } else {
            DEFAULT_PI_GET_STATE_TIMEOUT
        };
        let probe = if write_ok {
            probe_pi_startup_state(&mut reader, probe_timeout).await
        } else {
            // Child may have exited before reading stdin (EPIPE) after writing a diagnostic to
            // stdout; drain stdout briefly so cross-project diagnostics are not lost to the race.
            match probe_pi_startup_state(&mut reader, Duration::from_millis(250)).await {
                PiStartupProbe::Closed { stdout_diag }
                | PiStartupProbe::TimedOut { stdout_diag } => {
                    PiStartupProbe::Closed { stdout_diag }
                }
                other @ PiStartupProbe::SessionState { .. } => other,
            }
        };
        if let Some(expected_sid) = requested_sid.as_deref() {
            verify_pi_resume_startup(
                &mut child,
                stderr_task,
                &cfg.workspace_path,
                expected_sid,
                probe,
            )
            .await?;
            initial_session_id = Some(expected_sid.to_owned());
        } else if let PiStartupProbe::SessionState { session_id, .. } = probe {
            initial_session_id = Some(session_id);
        }

        let (events_tx, _) = broadcast::channel(1024);
        let child_arc = Arc::new(AsyncMutex::new(child));
        let turn_state = Arc::new(StdMutex::new(SessionTurnState::default()));
        let native_session_id = Arc::new(StdMutex::new(initial_session_id));

        spawn_pi_reader(
            reader,
            Arc::clone(&child_arc),
            Arc::clone(&turn_state),
            Arc::clone(&native_session_id),
            events_tx.clone(),
            self.pipe_holder_timeout,
        );

        Ok(Box::new(PiSession {
            stdin: AsyncMutex::new(Some(stdin)),
            child: child_arc,
            turn_state,
            native_session_id,
            interaction_mode: cfg.interaction_mode,
            events_tx,
        }))
    }
}

const MAX_PI_STARTUP_DIAG_BYTES: usize = 4096;
const MAX_PI_ERROR_SUMMARY_BYTES: usize = 1024;

fn resolve_pi_resume_session_arg(
    cfg: &HarnessSessionConfig,
    resolve_local_session_file: bool,
) -> Result<(Option<String>, Option<String>), HarnessError> {
    let requested_sid = cfg
        .native_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let Some(ref sid) = requested_sid else {
        return Ok((None, None));
    };
    if !is_valid_pi_session_id(sid) {
        return Err(HarnessError::SessionNotFound(
            "pi session ID is not valid for exact workspace resume",
        ));
    }
    if !resolve_local_session_file {
        return Ok((requested_sid, None));
    }
    match resolve_exact_pi_workspace_session_path(&cfg.workspace_path, sid) {
        PiSessionLookup::Found(path) => {
            Ok((requested_sid, Some(path.to_string_lossy().into_owned())))
        }
        PiSessionLookup::NotFound => Err(HarnessError::SessionNotFound(
            "pi session not found in workspace",
        )),
        PiSessionLookup::IoError(msg) => Err(HarnessError::Protocol(msg)),
    }
}

fn spawn_bounded_stderr_drain(
    mut stderr: tokio::process::ChildStderr,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let mut collected = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if collected.len() < MAX_PI_STARTUP_DIAG_BYTES {
                let take = (MAX_PI_STARTUP_DIAG_BYTES - collected.len()).min(n);
                collected.extend_from_slice(&buf[..take]);
            }
        }
        String::from_utf8_lossy(&collected).into_owned()
    })
}

enum PiStartupProbe {
    SessionState {
        session_id: String,
        session_file: Option<String>,
    },
    Closed {
        stdout_diag: String,
    },
    TimedOut {
        stdout_diag: String,
    },
}

fn append_bounded_utf8_line(dst: &mut String, line: &str, max_bytes: usize) {
    if dst.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes - dst.len();
    if line.len() < remaining {
        dst.push_str(line);
        dst.push('\n');
        return;
    }
    let mut end = remaining.min(line.len());
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    dst.push_str(&line[..end]);
}

fn strip_ansi_csi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq in chars.by_ref() {
                if ('@'..='~').contains(&seq) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_pi_session_not_found_diag(stdout_diag: &str, stderr_diag: &str, expected_sid: &str) -> bool {
    let stderr_missing = stderr_diag.lines().any(|line| {
        let cleaned = strip_ansi_csi(line);
        let trimmed = cleaned.trim();
        trimmed
            .strip_prefix("No session found matching '")
            .or_else(|| trimmed.strip_prefix("no session found matching '"))
            .and_then(|rest| rest.strip_suffix('\''))
            == Some(expected_sid)
    });
    let stdout_other_project = stdout_diag.lines().any(|line| {
        strip_ansi_csi(line)
            .trim()
            .starts_with("Session found in different project:")
    });
    stderr_missing || stdout_other_project
}

async fn probe_pi_startup_state(
    reader: &mut LfLineReader<BufReader<tokio::process::ChildStdout>>,
    timeout: Duration,
) -> PiStartupProbe {
    let deadline = Instant::now() + timeout;
    let mut diag = String::new();
    loop {
        match tokio::time::timeout_at(deadline, reader.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Some((session_id, session_file)) = extract_pi_get_state(&line) {
                    return PiStartupProbe::SessionState {
                        session_id,
                        session_file,
                    };
                }
                if !line.trim_start().starts_with('{') {
                    append_bounded_utf8_line(&mut diag, &line, MAX_PI_STARTUP_DIAG_BYTES);
                }
            }
            Ok(Ok(None) | Err(_)) => return PiStartupProbe::Closed { stdout_diag: diag },
            Err(_) => return PiStartupProbe::TimedOut { stdout_diag: diag },
        }
    }
}

async fn verify_pi_resume_startup(
    child: &mut Child,
    stderr_task: Option<tokio::task::JoinHandle<String>>,
    workspace_path: &Path,
    expected_sid: &str,
    probe: PiStartupProbe,
) -> Result<(), HarnessError> {
    let (stdout_diag, timed_out) = match probe {
        PiStartupProbe::SessionState {
            session_id,
            session_file,
        } => {
            if session_id != expected_sid {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(HarnessError::SessionNotFound(
                    "pi resolved a different session ID than requested",
                ));
            }
            if let Some(ref file) = session_file
                && let Err(err) = verify_pi_session_file_for_workspace(
                    Path::new(file),
                    expected_sid,
                    workspace_path,
                )
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(err);
            }
            return Ok(());
        }
        PiStartupProbe::Closed { stdout_diag } => (stdout_diag, false),
        PiStartupProbe::TimedOut { stdout_diag } => (stdout_diag, true),
    };
    let exited = if timed_out {
        false
    } else {
        match child.try_wait() {
            Ok(Some(_)) => true,
            _ => tokio::time::timeout(Duration::from_millis(150), child.wait())
                .await
                .is_ok(),
        }
    };
    if !exited {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    let stderr_diag = match stderr_task {
        Some(handle) => tokio::time::timeout(Duration::from_millis(150), handle)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
        None => String::new(),
    };
    if is_pi_session_not_found_diag(&stdout_diag, &stderr_diag, expected_sid) {
        Err(HarnessError::SessionNotFound(
            "pi session not found in workspace",
        ))
    } else if timed_out {
        Err(HarnessError::Protocol(
            "pi timed out waiting to confirm resumed session state",
        ))
    } else {
        Err(HarnessError::Protocol(
            "pi exited before confirming resumed session state",
        ))
    }
}

fn spawn_pi_reader(
    mut reader: LfLineReader<BufReader<tokio::process::ChildStdout>>,
    reader_child: Arc<AsyncMutex<Child>>,
    reader_state: Arc<StdMutex<SessionTurnState>>,
    reader_native: Arc<StdMutex<Option<String>>>,
    reader_tx: broadcast::Sender<HarnessEvent>,
    pipe_holder_timeout: Duration,
) {
    tokio::spawn(async move {
        let mut detached_pipe_holder_exit = None;
        let mut stream = PiStream::default();
        let mut exit_poll = tokio::time::interval(PI_EXIT_POLL_INTERVAL);
        let mut exit_deadline: Option<(Option<i32>, Instant)> = None;
        let read_err = loop {
            // Keep the partial line pinned across timer ticks. Neither deadline restarts on data.
            let line_fut = reader.next_line();
            tokio::pin!(line_fut);
            let outcome = loop {
                let fallback_at = stream.fallback.as_ref().map(|(at, _)| *at);
                tokio::select! {
                    biased;
                    () = wait_for_deadline(exit_deadline.map(|(_, at)| at)) => {
                        break Err(exit_deadline.and_then(|(code, _)| code));
                    }
                    () = wait_for_deadline(fallback_at) => {
                        stream.finish_pending(&reader_state, &reader_tx);
                    }
                    _ = exit_poll.tick(), if exit_deadline.is_none() => {
                        if let Ok(Some(status)) = reader_child.lock().await.try_wait() {
                            exit_deadline = Some((status.code(), Instant::now() + pipe_holder_timeout));
                        }
                    }
                    res = &mut line_fut => break Ok(res),
                }
            };

            match outcome {
                Ok(Ok(Some(line))) => {
                    dispatch_pi_line(
                        &line,
                        &mut stream,
                        &reader_state,
                        &reader_native,
                        &reader_tx,
                    );
                }
                Ok(Ok(None)) => break None,
                Ok(Err(err)) => break Some(err.to_string()),
                Err(exit_code) => {
                    detached_pipe_holder_exit = Some(exit_code);
                    break None;
                }
            }
        };

        stream.finish_pending(&reader_state, &reader_tx);
        if let Some(turn_id) = mark_closed_and_take_turn(&reader_state) {
            let summary = if let Some(exit_code) = detached_pipe_holder_exit {
                format_detached_pipe_holder_diagnostic("pi", exit_code, pipe_holder_timeout)
            } else {
                wait_exit_summary(&reader_child, "pi", read_err.as_deref()).await
            };
            let _ = reader_tx.send(HarnessEvent::TurnCompleted {
                turn_id,
                status: TurnCompletionStatus::Failed,
                summary: Some(summary),
                error_code: Some(RpcErrorCode::InternalError),
                quiet: false,
                duration_ms: 0,
            });
        }
    });
}

async fn wait_for_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) if at <= Instant::now() => (),
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn dispatch_pi_line(
    line: &str,
    stream: &mut PiStream,
    reader_state: &Arc<StdMutex<SessionTurnState>>,
    reader_native: &Arc<StdMutex<Option<String>>>,
    reader_tx: &broadcast::Sender<HarnessEvent>,
) {
    if let Some((sid, _)) = extract_pi_get_state(line)
        && let Ok(mut g) = reader_native.lock()
    {
        *g = Some(sid);
        return;
    }
    let turn_opt = reader_state
        .lock()
        .ok()
        .and_then(|g| g.active_turn_id.clone());
    let Some(turn_id) = turn_opt else {
        return;
    };
    if let Ok(events) = parse_pi_frame(&turn_id, line, stream) {
        for mut ev in events {
            stream.tools.observe(&mut ev);
            if let HarnessEvent::TurnStarted {
                native_session_id: Some(ref sid),
                ..
            } = ev
                && let Ok(mut g) = reader_native.lock()
            {
                *g = Some(sid.clone());
            }
            if matches!(ev, HarnessEvent::TurnCompleted { .. }) {
                clear_state_turn_if_match(reader_state, &turn_id);
            }
            let _ = reader_tx.send(ev);
        }
    }
}

#[async_trait]
impl HarnessSession for PiSession {
    fn native_session_id(&self) -> Option<String> {
        self.native_session_id.lock().ok().and_then(|g| g.clone())
    }

    fn is_closed(&self) -> bool {
        self.turn_state.lock().map_or(true, |g| g.closed)
    }

    fn interaction_mode(&self) -> InteractionMode {
        self.interaction_mode
    }

    fn supports_steering(&self) -> bool {
        true
    }

    async fn send_turn(&self, req: TurnRequest) -> Result<(), HarnessError> {
        let line = encode_pi_prompt_with_id(&req.turn_id, &req.prompt)?;
        let mut guard = self.stdin.lock().await;
        {
            let mut state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.closed {
                return Err(HarnessError::Closed);
            }
            state.active_turn_id = Some(req.turn_id.clone());
        }
        let Some(stdin) = guard.as_mut() else {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            return Err(HarnessError::Closed);
        };
        if let Err(err) = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        }
        .await
        {
            clear_state_turn_if_match(&self.turn_state, &req.turn_id);
            return Err(HarnessError::Io(err));
        }
        Ok(())
    }

    async fn steer(
        &self,
        expected_turn_id: Option<&TurnId>,
        prompt: String,
    ) -> Result<bool, HarnessError> {
        let line = encode_pi_steer(&prompt)?;
        let mut guard = self.stdin.lock().await;
        {
            let state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if expected_turn_id.is_some_and(|exp| state.active_turn_id.as_ref() != Some(exp)) {
                return Ok(false);
            }
            if state.closed {
                return Err(HarnessError::Closed);
            }
        }
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(true)
    }

    async fn interrupt(
        &self,
        expected_turn_id: &TurnId,
        _reason: Option<String>,
    ) -> Result<bool, HarnessError> {
        let mut guard = self.stdin.lock().await;
        {
            let state = self.turn_state.lock().map_err(|_| HarnessError::Closed)?;
            if state.active_turn_id.as_ref() != Some(expected_turn_id) {
                return Ok(false);
            }
            if state.closed {
                return Err(HarnessError::Closed);
            }
        }
        let stdin = guard.as_mut().ok_or(HarnessError::Closed)?;
        let line = encode_pi_abort()?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(true)
    }

    async fn resolve_approval(
        &self,
        _approval_id: ApprovalId,
        _decision: ApprovalDecision,
        _feedback: Option<String>,
    ) -> Result<(), HarnessError> {
        Ok(())
    }

    fn events(&self) -> broadcast::Receiver<HarnessEvent> {
        self.events_tx.subscribe()
    }

    async fn close(&self) -> Result<(), HarnessError> {
        let _ = mark_closed_and_take_turn(&self.turn_state);
        {
            let mut guard = self.stdin.lock().await;
            guard.take();
        }
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_bounded_utf8_line_respects_byte_limit_for_multibyte_chars() {
        let mut dst = String::new();
        let line = "😀".repeat(5_000);
        append_bounded_utf8_line(&mut dst, &line, MAX_PI_STARTUP_DIAG_BYTES);
        assert!(dst.len() <= MAX_PI_STARTUP_DIAG_BYTES);
        assert_eq!(dst.len(), MAX_PI_STARTUP_DIAG_BYTES);
        // Appending again is a no-op once at capacity.
        append_bounded_utf8_line(&mut dst, "extra", MAX_PI_STARTUP_DIAG_BYTES);
        assert_eq!(dst.len(), MAX_PI_STARTUP_DIAG_BYTES);
    }

    #[test]
    fn pi_missing_diag_only_matches_exact_pi_messages() {
        assert!(is_pi_session_not_found_diag(
            "",
            "\x1b[31mNo session found matching 'missing-42'\x1b[39m",
            "missing-42"
        ));
        assert!(is_pi_session_not_found_diag(
            "\x1b[33mSession found in different project: /other\x1b[39m\nAborted.",
            "",
            "missing-42"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "Error: Model \"no session found matching\" not found. Use --list-models to see available models.",
            "valid"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "Extension failed to load: no session found matching profile 'qa'",
            "valid"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "No session found matching 'different-id'",
            "valid"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "No session found matching 'caseid'",
            "CaseID"
        ));
        assert!(is_pi_session_not_found_diag(
            "",
            "No session found matching 'CaseID'",
            "CaseID"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "model 'bad' not found",
            "valid"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "extension error: enoent opening plugin.js",
            "valid"
        ));
        assert!(!is_pi_session_not_found_diag(
            "",
            "startup aborted by hook",
            "valid"
        ));
    }

    #[test]
    fn decode_file_url_supports_local_and_rejects_remote_or_nul() {
        assert_eq!(
            decode_file_url_to_path("file:///tmp/my%20sessions"),
            Ok(PathBuf::from("/tmp/my sessions"))
        );
        assert_eq!(
            decode_file_url_to_path("file://localhost/tmp/custom?x=1#y"),
            Ok(PathBuf::from("/tmp/custom"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/my\\sessions"),
            Ok(PathBuf::from("/tmp/my/sessions"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/my%5Csessions"),
            Ok(PathBuf::from("/tmp/my\\sessions"))
        );
        assert_eq!(
            decode_file_url_to_path("file://localhost"),
            Ok(PathBuf::from("/"))
        );
        assert_eq!(decode_file_url_to_path("file://"), Ok(PathBuf::from("/")));
        assert_eq!(
            decode_file_url_to_path("file://localhost\\tmp\\a"),
            Ok(PathBuf::from("/tmp/a"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/a   "),
            Ok(PathBuf::from("/tmp/a"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/a\t\nb"),
            Ok(PathBuf::from("/tmp/ab"))
        );
        assert!(decode_file_url_to_path("FILE://localhost/tmp/custom").is_err());
        assert!(decode_file_url_to_path("file:///tmp/my%2Fsessions").is_err());
        assert!(decode_file_url_to_path("file:///tmp/my%2fsessions").is_err());
        assert_eq!(
            decode_file_url_to_path("file:///tmp/work//../chat"),
            Ok(PathBuf::from("/tmp/work/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/work//%2e%2e/chat"),
            Ok(PathBuf::from("/tmp/work/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/work/./../chat"),
            Ok(PathBuf::from("/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/%2F/../valid"),
            Ok(PathBuf::from("/tmp/valid"))
        );
        assert!(decode_file_url_to_path("file:///tmp/%2F/./valid").is_err());
        assert_eq!(
            decode_file_url_to_path("file://%6cocalhost/tmp/url"),
            Ok(PathBuf::from("/tmp/url"))
        );
        assert_eq!(
            decode_file_url_to_path("file://%6cocalhost"),
            Ok(PathBuf::from("/"))
        );
        assert_eq!(
            decode_file_url_to_path("file://LOC%41LHOST/tmp/url"),
            Ok(PathBuf::from("/tmp/url"))
        );
        assert!(decode_file_url_to_path("file://local%20host/tmp/a").is_err());
        assert!(decode_file_url_to_path("file://127.0.0.1/tmp/a").is_err());
        assert_eq!(
            decode_file_url_to_path("file:///tmp/a/.%2e/b"),
            Ok(PathBuf::from("/tmp/b"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/%2e./b"),
            Ok(PathBuf::from("/b"))
        );
        assert!(decode_file_url_to_path("file://abcdefghi日/tmp/test").is_err());
        assert!(decode_file_url_to_path("file://example.com/tmp/custom").is_err());
        assert!(decode_file_url_to_path("file:///tmp/bad%00path").is_err());
    }

    #[test]
    fn decode_file_url_handles_windows_drive_letters_like_node() {
        assert_eq!(
            decode_file_url_to_path("file:///C:/tmp/chat"),
            Ok(PathBuf::from("/C:/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///C:/../tmp/chat"),
            Ok(PathBuf::from("/C:/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///C:/%2F/../../tmp/chat"),
            Ok(PathBuf::from("/C:/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///C|/chat"),
            Ok(PathBuf::from("/C:/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///C|/../tmp/chat"),
            Ok(PathBuf::from("/C:/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///c|/x"),
            Ok(PathBuf::from("/c:/x"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///C%3A/../tmp/chat"),
            Ok(PathBuf::from("/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file://C:/chat"),
            Ok(PathBuf::from("/C:/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file://C|/chat"),
            Ok(PathBuf::from("/C:/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file://C:"),
            Ok(PathBuf::from("/C:"))
        );
        assert_eq!(
            decode_file_url_to_path("file://C|"),
            Ok(PathBuf::from("/C:"))
        );
        assert_eq!(
            decode_file_url_to_path("file://localhost/C:/../tmp/chat"),
            Ok(PathBuf::from("/C:/tmp/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///a/C:/../b"),
            Ok(PathBuf::from("/a/b"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///tmp/C|/chat"),
            Ok(PathBuf::from("/tmp/C|/chat"))
        );
        assert_eq!(
            decode_file_url_to_path("file:///./C:/../b"),
            Ok(PathBuf::from("/C:/b"))
        );
        assert!(decode_file_url_to_path("file:///C:/..%2f/b").is_err());
    }

    #[test]
    fn normalize_pi_path_preserves_whitespace_and_handles_tilde_and_scheme() {
        let ws = Path::new("/tmp/ws");
        let home = Path::new("/tmp/home");
        assert_eq!(
            normalize_pi_path_from_with_home("~/会话", ws, Some(home)),
            Ok(home.join("会话"))
        );
        assert_eq!(
            normalize_pi_path_from_with_home("~//会话", ws, Some(home)),
            Ok(home.join("会话"))
        );
        assert_eq!(
            normalize_pi_path_from_with_home("~//", ws, Some(home)),
            Ok(home.to_path_buf())
        );
        assert_eq!(
            normalize_pi_path_from_with_home("~/Données/pi", ws, Some(home)),
            Ok(home.join("Données/pi"))
        );
        assert_eq!(
            normalize_pi_path_from_with_home("/tmp/日本語", ws, Some(home)),
            Ok(PathBuf::from("/tmp/日本語"))
        );
        assert_eq!(
            normalize_pi_path_from_with_home("/tmp/日本語 ", ws, Some(home)),
            Ok(PathBuf::from("/tmp/日本語 "))
        );
        assert_eq!(
            normalize_pi_path_from_with_home(" file:///tmp/a", ws, Some(home)),
            Ok(ws.join(" file:/tmp/a"))
        );
        assert_eq!(
            normalize_pi_path_from_with_home("FILE:///tmp/upper", ws, Some(home)),
            Ok(ws.join("FILE:/tmp/upper"))
        );
        #[cfg(not(windows))]
        assert_eq!(
            normalize_pi_path_from_with_home("~\\foo", ws, Some(home)),
            Ok(ws.join("~\\foo"))
        );
    }
}
