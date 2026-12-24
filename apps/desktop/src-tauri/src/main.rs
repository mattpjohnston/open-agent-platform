#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{
    LogicalPosition, Manager, PhysicalPosition, PhysicalSize, Url, WebviewUrl, WindowEvent,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::{PageLoadEvent, WebviewWindowBuilder},
};

const HEALTH_POLL_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_RECONNECT_BASE: Duration = Duration::from_secs(1);
const SSE_RECONNECT_MAX: Duration = Duration::from_secs(5);
const SSE_STALE_DISCONNECT_RESET: Duration = Duration::from_secs(15);
const SSE_STALE_FAILURE_THRESHOLD: u32 = 4;
const QUIT_CONFIRM_WINDOW: Duration = Duration::from_secs(8);
const LOOPBACK_HOST: &str = "127.0.0.1";
const MAX_HTTP_RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
const MAX_IPC_LINE_BYTES: usize = 4096;
const MAX_OPEN_DIR_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeepLinkAction {
    Session(String),
    NeedsApproval,
    OpenDir(String),
    Focus,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct DeepLinkEventPayload {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dir: Option<String>,
}

impl DeepLinkAction {
    fn to_event_payload(&self) -> Option<DeepLinkEventPayload> {
        match self {
            Self::Focus => None,
            Self::NeedsApproval => Some(DeepLinkEventPayload {
                kind: "next-approval",
                id: None,
                dir: None,
            }),
            Self::Session(id) => Some(DeepLinkEventPayload {
                kind: "open-session",
                id: Some(id.clone()),
                dir: None,
            }),
            Self::OpenDir(dir) => Some(DeepLinkEventPayload {
                kind: "new-session",
                id: None,
                dir: Some(dir.clone()),
            }),
        }
    }
}

#[derive(Debug, Default)]
struct DeepLinkQueue {
    ready: bool,
    pending: Vec<DeepLinkAction>,
}

impl DeepLinkQueue {
    fn enqueue_or_dispatch(&mut self, action: DeepLinkAction) -> Option<DeepLinkAction> {
        if self.ready {
            Some(action)
        } else {
            self.pending.push(action);
            None
        }
    }

    fn mark_ready_and_drain(&mut self) -> Vec<DeepLinkAction> {
        self.ready = true;
        std::mem::take(&mut self.pending)
    }

    fn reset_not_ready(&mut self) {
        self.ready = false;
    }
}

#[derive(Debug, Default)]
struct SseConnectionTracker {
    disconnected_since: Option<Instant>,
    consecutive_failures: u32,
    stale_reset_applied: bool,
}

impl SseConnectionTracker {
    fn record_connected(&mut self) {
        self.disconnected_since = None;
        self.consecutive_failures = 0;
        self.stale_reset_applied = false;
    }

    fn record_disconnect_or_failure(&mut self, now: Instant) -> bool {
        let since = *self.disconnected_since.get_or_insert(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let sustained = now.saturating_duration_since(since) >= SSE_STALE_DISCONNECT_RESET
            || self.consecutive_failures >= SSE_STALE_FAILURE_THRESHOLD;
        if sustained && !self.stale_reset_applied {
            self.stale_reset_applied = true;
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct WindowState {
    width: f64,
    height: f64,
    x: Option<i32>,
    y: Option<i32>,
    maximized: bool,
    fullscreen: bool,
    keep_awake: bool,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            width: 1360.0,
            height: 860.0,
            x: None,
            y: None,
            maximized: false,
            fullscreen: false,
            keep_awake: false,
        }
    }
}

impl WindowState {
    fn sanitized(mut self) -> Self {
        if !self.width.is_finite() || self.width < 390.0 || self.width > 7680.0 {
            self.width = Self::default().width;
        }
        if !self.height.is_finite() || self.height < 600.0 || self.height > 4320.0 {
            self.height = Self::default().height;
        }
        if let Some(x) = self.x
            && !(-16384..=16384).contains(&x)
        {
            self.x = None;
        }
        if let Some(y) = self.y
            && !(-16384..=16384).contains(&y)
        {
            self.y = None;
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDaemon {
    listen_addr: String,
    token: String,
    pid: u32,
}

#[derive(Debug, Clone, Deserialize)]
struct GlobalSSEPayload {
    #[serde(default, rename = "type")]
    event_type: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    counts: Option<SessionCounts>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct SessionCounts {
    #[serde(default)]
    needs_approval: usize,
    #[serde(default)]
    working: usize,
}

struct DaemonConnection {
    addr: SocketAddr,
    token: String,
    base_url: String,
    child: Option<Child>,
    daemon_file: Option<PathBuf>,
}

struct InhibitorProcess {
    child: Child,
    #[allow(dead_code)]
    // Held open on Linux so kernel pipe-EOF terminates `cat` immediately if parent dies/SIGKILLs.
    stdin_guard: Option<ChildStdin>,
}

struct KeepAwakeGuard {
    enabled: AtomicBool,
    inhibitor: Mutex<Option<InhibitorProcess>>,
}

impl KeepAwakeGuard {
    fn new(initial: bool) -> Self {
        Self {
            enabled: AtomicBool::new(initial),
            inhibitor: Mutex::new(None),
        }
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn set_enabled(&self, enabled: bool, active_runs: usize) {
        self.enabled.store(enabled, Ordering::Release);
        self.sync(active_runs);
    }

    fn sync(&self, active_runs: usize) {
        let should_inhibit = self.enabled.load(Ordering::Acquire) && active_runs > 0;
        let Ok(mut guard) = self.inhibitor.lock() else {
            return;
        };
        if should_inhibit {
            if let Some(proc) = guard.as_mut()
                && proc.child.try_wait().ok().flatten().is_none()
            {
                return;
            }
            *guard = spawn_sleep_inhibitor();
        } else if let Some(mut proc) = guard.take() {
            drop(proc.stdin_guard.take());
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
    }

    fn release(&self) {
        if let Ok(mut guard) = self.inhibitor.lock()
            && let Some(mut proc) = guard.take()
        {
            drop(proc.stdin_guard.take());
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
    }
}

impl Drop for KeepAwakeGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn spawn_sleep_inhibitor() -> Option<InhibitorProcess> {
    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        let child = Command::new("caffeinate")
            .args(["-i", "-w", &pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        Some(InhibitorProcess {
            child,
            stdin_guard: None,
        })
    }
    #[cfg(target_os = "linux")]
    {
        // Run `cat` reading from a piped stdin held by KeepAwakeGuard so even an abrupt
        // crash or SIGKILL closes the pipe, terminating `cat` and releasing the inhibit lock.
        let mut child = Command::new("systemd-inhibit")
            .args([
                "--what=idle",
                "--who=oap-desktop",
                "--why=Agent session active",
                "--mode=block",
                "cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdin_guard = child.stdin.take();
        Some(InhibitorProcess { child, stdin_guard })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

struct RuntimeState {
    child: Mutex<Option<Child>>,
    daemon_file: Mutex<Option<PathBuf>>,
    daemon_addr: SocketAddr,
    daemon_token: String,
    daemon_state_path: PathBuf,
    detach_on_exit: AtomicBool,
    exit_approved: AtomicBool,
    stop_flag: Arc<AtomicBool>,
    working_count: AtomicUsize,
    needs_approval_count: AtomicUsize,
    last_quit_attempt: Mutex<Option<Instant>>,
    window_state: Mutex<WindowState>,
    window_state_path: PathBuf,
    keep_awake: KeepAwakeGuard,
    ipc_socket_path: Option<PathBuf>,
    allowed_origin: String,
    deep_links: Mutex<DeepLinkQueue>,
}

impl RuntimeState {
    fn owns_sidecar(&self) -> bool {
        self.child
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    fn set_detach_on_exit(&self, detach: bool) {
        self.detach_on_exit.store(detach, Ordering::Release);
    }

    fn reset_stale_counts(&self) {
        self.working_count.store(0, Ordering::Release);
        self.needs_approval_count.store(0, Ordering::Release);
        self.keep_awake.sync(0);
    }

    fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.keep_awake.release();
        if let Some(ref sock) = self.ipc_socket_path {
            let _ = fs::remove_file(sock);
        }
        if self.detach_on_exit.load(Ordering::Acquire) {
            // Keep the shared local oap server daemon running after closing the GUI shell.
            return;
        }
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut proc) = guard.take()
        {
            let _ = proc.kill();
            let _ = proc.wait();
            if let Ok(mut df) = self.daemon_file.lock()
                && let Some(path) = df.take()
            {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn save_window_state(&self) {
        if let Ok(st) = self.window_state.lock() {
            let _ = write_json_atomic(&self.window_state_path, &*st);
        }
    }
}

fn app_state_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("OAP_DESKTOP_STATE_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("oap-desktop");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("dev.mattpjohnston.oap");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".config").join("oap-desktop");
        }
    }
    let suffix = std::env::var("USER")
        .ok()
        .filter(|u| is_safe_segment(u))
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    std::env::temp_dir().join(format!("oap-desktop-{suffix}"))
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("create state dir failed: {err}"))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("stat state dir failed: {err}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("state dir must be a real directory (symlinks rejected)".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("chmod state dir failed: {err}"))?;
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "state file missing parent directory".to_string())?;
    ensure_private_dir(parent)?;
    let raw = serde_json::to_vec_pretty(value)
        .map_err(|err| format!("json serialize failed: {err}"))?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes)
        .map_err(|err| format!("random temp suffix failed: {err}"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp = parent.join(format!(".{file_name}.{suffix}.tmp"));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Create temp file atomically with 0o600 BEFORE writing any secret/state bytes.
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp)
        .map_err(|err| format!("create private tmp failed: {err}"))?;
    if let Err(err) = file.write_all(&raw).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write tmp failed: {err}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("chmod tmp failed: {err}"));
        }
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("atomic rename failed: {err}"));
    }
    Ok(())
}

fn load_window_state(path: &Path) -> WindowState {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<WindowState>(&bytes).ok())
        .map(WindowState::sanitized)
        .unwrap_or_default()
}

fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    let mut buf = Vec::with_capacity(256.min(max_bytes));
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line exceeded maximum allowed length",
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    out.push_str(&text);
    Ok(n)
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 64
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn parse_deep_link(raw: &str) -> Option<DeepLinkAction> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IPC_LINE_BYTES || has_ascii_control(trimmed) {
        return None;
    }
    if trimmed == "oap://focus" {
        return Some(DeepLinkAction::Focus);
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || lower.contains("%2e")
        || lower.contains("%5c")
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("oap") {
        return None;
    }
    let host = parsed.host_str().unwrap_or_default();
    let path = parsed.path().trim_matches('/');
    match host {
        "sessions" => {
            if is_safe_segment(path) {
                Some(DeepLinkAction::Session(path.to_string()))
            } else {
                None
            }
        }
        "needs-approval" => Some(DeepLinkAction::NeedsApproval),
        "open" => {
            let dir = parsed
                .query_pairs()
                .find(|(k, _)| k == "dir")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            if dir.trim().is_empty()
                || dir.len() > MAX_OPEN_DIR_BYTES
                || dir.contains('\0')
                || dir.contains("..")
                || dir.contains('\\')
                || has_ascii_control(&dir)
            {
                None
            } else {
                Some(DeepLinkAction::OpenDir(dir))
            }
        }
        _ => None,
    }
}

fn parse_sse_line_payload(line: &str) -> Option<GlobalSSEPayload> {
    let trimmed = line.trim();
    let data = trimmed.strip_prefix("data:")?.trim();
    if data.is_empty() {
        return None;
    }
    serde_json::from_str::<GlobalSSEPayload>(data).ok()
}

fn format_loopback_base_url(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

fn parse_loopback_listen_addr(raw: &str) -> Result<(SocketAddr, String), String> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|err| format!("invalid daemon listen_addr: {err}"))?;
    if !addr.ip().is_loopback() {
        return Err("daemon listen_addr must be a loopback address".to_string());
    }
    Ok((addr, format_loopback_base_url(addr)))
}

fn parse_server_url_loopback(raw: &str) -> Result<(SocketAddr, String), String> {
    let parsed = Url::parse(raw.trim()).map_err(|err| format!("invalid OAP_SERVER_URL: {err}"))?;
    if parsed.scheme() != "http" {
        return Err("OAP_SERVER_URL must use plaintext http:// on loopback".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("OAP_SERVER_URL must not contain embedded credentials".to_string());
    }
    if (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("OAP_SERVER_URL must be an origin without path, query, or fragment".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "OAP_SERVER_URL missing host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "OAP_SERVER_URL missing port".to_string())?;
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        let parsed_ip: IpAddr = stripped
            .parse()
            .map_err(|_| "OAP_SERVER_URL host must be localhost or a loopback IP".to_string())?;
        if !parsed_ip.is_loopback() {
            return Err("OAP_SERVER_URL must target a loopback address only".to_string());
        }
        parsed_ip
    };
    let addr = SocketAddr::new(ip, port);
    Ok((addr, format_loopback_base_url(addr)))
}

fn generate_ephemeral_token() -> Result<String, String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|err| format!("random token generation failed: {err}"))?;
    let mut hex = String::with_capacity(bytes.len() * 2 + 8);
    hex.push_str("oapdesk_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn pick_loopback_port() -> Result<u16, String> {
    if let Ok(raw) = std::env::var("OAP_DAEMON_PORT")
        && let Ok(port) = raw.trim().parse::<u16>()
        && port > 0
        && TcpListener::bind((LOOPBACK_HOST, port)).is_ok()
    {
        return Ok(port);
    }
    let listener = TcpListener::bind((LOOPBACK_HOST, 0))
        .map_err(|err| format!("failed to allocate loopback port: {err}"))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|err| format!("failed to inspect loopback port: {err}"))
}

fn resolve_oap_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("OAP_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sidecar = dir.join("oap");
        if sidecar.is_file() {
            return sidecar;
        }
    }
    PathBuf::from("oap")
}

fn http_host_header(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    }
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn tcp_http_get(addr: SocketAddr, path: &str, token: &str) -> Result<(u16, String), String> {
    if !addr.ip().is_loopback() {
        return Err("refusing non-loopback HTTP request".to_string());
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|err| format!("connect failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let host_hdr = http_host_header(addr);
    let auth_header = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {token}\r\n")
    };
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\n{auth_header}Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("write failed: {err}"))?;

    let mut raw = String::new();
    stream
        .take(MAX_HTTP_RESPONSE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|err| format!("read failed: {err}"))?;

    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed http response".to_string())?;
    let status_code = head
        .lines()
        .next()
        .and_then(parse_http_status_code)
        .ok_or_else(|| "missing http status code".to_string())?;
    Ok((status_code, body.to_string()))
}

fn build_loopback_shutdown_request(addr: SocketAddr, token: &str) -> Result<String, String> {
    if !addr.ip().is_loopback() {
        return Err("refusing non-loopback shutdown HTTP request".to_string());
    }
    let trimmed_tok = token.trim();
    if trimmed_tok.is_empty() || has_ascii_control(trimmed_tok) {
        return Err("shutdown requires a valid non-empty operator bearer token".to_string());
    }
    let host_hdr = http_host_header(addr);
    Ok(format!(
        "POST /api/v1/system/shutdown HTTP/1.0\r\nHost: {host_hdr}\r\nAuthorization: Bearer {trimmed_tok}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ))
}

fn tcp_http_post_shutdown(addr: SocketAddr, token: &str) -> Result<u16, String> {
    let req = build_loopback_shutdown_request(addr, token)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1))
        .map_err(|err| format!("connect failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("write failed: {err}"))?;
    let mut raw = String::new();
    stream
        .take(MAX_HTTP_RESPONSE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|err| format!("read failed: {err}"))?;
    let head = raw
        .split_once("\r\n\r\n")
        .map(|(h, _)| h)
        .unwrap_or(raw.as_str());
    head.lines()
        .next()
        .and_then(parse_http_status_code)
        .ok_or_else(|| "missing http status code".to_string())
}

fn quit_menu_label(owns_sidecar: bool) -> &'static str {
    if owns_sidecar {
        "Quit Open Agent Platform"
    } else {
        "Quit UI (Daemon Keeps Running)"
    }
}

fn tray_quit_menu_label(owns_sidecar: bool) -> &'static str {
    if owns_sidecar {
        "Quit OAP"
    } else {
        "Quit UI (Daemon Keeps Running)"
    }
}

fn detached_quit_notice() -> &'static str {
    "Cockpit UI closed. The attached oap daemon continues running in the background — reopen OAP and choose \"Stop Daemon & Quit\" to stop it."
}

fn wait_for_health(addr: SocketAddr, token: &str) -> Result<(), String> {
    let deadline = Instant::now() + HEALTH_POLL_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok((200, _)) = tcp_http_get(addr, "/api/v1/health", token) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(40));
    }
    Err("timed out waiting for local oap server health check".to_string())
}

fn resolve_or_spawn_daemon(state_dir: &Path) -> Result<DaemonConnection, String> {
    ensure_private_dir(state_dir)?;

    // 1. Explicit OAP_SERVER_URL attach mode (strictly loopback-only).
    if let Ok(explicit_url) = std::env::var("OAP_SERVER_URL")
        && !explicit_url.trim().is_empty()
    {
        let (addr, base_url) = parse_server_url_loopback(&explicit_url)?;
        let token = std::env::var("OAP_AUTH_TOKEN")
            .or_else(|_| std::env::var("OAP_TOKEN"))
            .unwrap_or_default();
        if tcp_http_get(addr, "/api/v1/health", &token)
            .map(|(code, _)| code == 200)
            .unwrap_or(false)
        {
            return Ok(DaemonConnection {
                addr,
                token,
                base_url,
                child: None,
                daemon_file: None,
            });
        }
        return Err(format!("OAP_SERVER_URL {base_url} did not pass /api/v1/health"));
    }

    // 2. Attach to an already-running shared local loopback daemon recorded in daemon.json.
    let daemon_path = state_dir.join("daemon.json");
    if let Ok(bytes) = fs::read(&daemon_path)
        && let Ok(persisted) = serde_json::from_slice::<PersistedDaemon>(&bytes)
        && let Ok((addr, base_url)) = parse_loopback_listen_addr(&persisted.listen_addr)
        && tcp_http_get(addr, "/api/v1/health", &persisted.token)
            .map(|(code, _)| code == 200)
            .unwrap_or(false)
    {
        return Ok(DaemonConnection {
            addr,
            token: persisted.token,
            base_url,
            child: None,
            daemon_file: None,
        });
    }

    // 3. Spawn a managed local oap server sidecar and publish daemon.json for reuse/detach.
    let port = pick_loopback_port()?;
    let token = generate_ephemeral_token()?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listen_addr = format!("{LOOPBACK_HOST}:{port}");
    let bin = resolve_oap_binary();
    let child = Command::new(&bin)
        .args([
            "server",
            "--listen",
            &listen_addr,
            "--auth-token-env",
            "OAP_DESKTOP_TOKEN",
            "--allow-local-shutdown",
        ])
        .env("OAP_DESKTOP_TOKEN", &token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("failed to launch sidecar {}: {err}", bin.display()))?;

    let mut conn = DaemonConnection {
        addr,
        token: token.clone(),
        base_url: format_loopback_base_url(addr),
        child: Some(child),
        daemon_file: Some(daemon_path.clone()),
    };

    if let Err(err) = wait_for_health(conn.addr, &conn.token) {
        if let Some(mut proc) = conn.child.take() {
            let _ = proc.kill();
            let _ = proc.wait();
        }
        return Err(err);
    }

    if let Some(ref proc) = conn.child {
        let meta = PersistedDaemon {
            listen_addr,
            token,
            pid: proc.id(),
        };
        let _ = write_json_atomic(&daemon_path, &meta);
    }

    Ok(conn)
}

#[cfg(unix)]
fn try_forward_single_instance(socket_path: &Path, args: &[String]) -> bool {
    use std::os::unix::net::UnixStream;
    let Ok(mut stream) = UnixStream::connect(socket_path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let target = args
        .iter()
        .find(|a| a.starts_with("oap://") && a.len() <= MAX_IPC_LINE_BYTES)
        .cloned()
        .unwrap_or_else(|| "oap://focus".to_string());
    if writeln!(stream, "{target}").is_err() {
        return false;
    }
    let mut ack = String::new();
    let _ = stream.take(128).read_to_string(&mut ack);
    ack.trim() == "OK"
}

#[cfg(not(unix))]
fn try_forward_single_instance(_socket_path: &Path, _args: &[String]) -> bool {
    false
}

#[cfg(unix)]
fn bind_single_instance_socket(
    socket_path: &Path,
) -> Result<Option<std::os::unix::net::UnixListener>, String> {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    if let Some(parent) = socket_path.parent() {
        ensure_private_dir(parent)?;
    }

    let listener = match UnixListener::bind(socket_path) {
        Ok(l) => l,
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
            // If another instance is actively listening on the socket, never unlink it.
            if UnixStream::connect(socket_path).is_ok() {
                return Ok(None);
            }
            let _ = fs::remove_file(socket_path);
            match UnixListener::bind(socket_path) {
                Ok(l) => l,
                Err(bind_err) if bind_err.kind() == std::io::ErrorKind::AddrInUse => {
                    return Ok(None);
                }
                Err(bind_err) => return Err(format!("bind single-instance socket failed: {bind_err}")),
            }
        }
        Err(err) => return Err(format!("bind single-instance socket failed: {err}")),
    };

    if let Err(err) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(socket_path);
        return Err(format!("chmod single-instance socket failed: {err}"));
    }
    let _ = listener.set_nonblocking(true);
    Ok(Some(listener))
}

#[cfg(unix)]
fn start_single_instance_loop(
    listener: std::os::unix::net::UnixListener,
    socket_path: PathBuf,
    app_handle: tauri::AppHandle,
    runtime: Arc<RuntimeState>,
) {
    thread::spawn(move || {
        while !runtime.stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // On macOS/BSD, accepted streams inherit O_NONBLOCK from the listener;
                    // clear non-blocking mode explicitly so read_timeout works reliably.
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    if read_bounded_line(&mut reader, &mut line, MAX_IPC_LINE_BYTES).is_ok()
                        && let Some(action) = parse_deep_link(&line)
                    {
                        route_deep_link(&app_handle, &runtime, action);
                    }
                    let _ = writeln!(stream, "OK");
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(80));
                }
                Err(_) => break,
            }
        }
        let _ = fs::remove_file(&socket_path);
    });
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn dispatch_cockpit_event(
    app: &tauri::AppHandle,
    allowed_origin: &str,
    event_name: &str,
    detail_json: Option<&str>,
) {
    if let Some(window) = app.get_webview_window("main") {
        let Ok(name_json) = serde_json::to_string(event_name) else {
            return;
        };
        let Ok(origin_json) = serde_json::to_string(allowed_origin) else {
            return;
        };
        let script = match detail_json {
            Some(detail) => format!(
                "if(window.location.origin==={origin_json}){{window.dispatchEvent(new CustomEvent({name_json},{{detail:{detail}}}));}}"
            ),
            None => format!(
                "if(window.location.origin==={origin_json}){{window.dispatchEvent(new CustomEvent({name_json}));}}"
            ),
        };
        let _ = window.eval(&script);
    }
}

fn dispatch_deep_link_action(app: &tauri::AppHandle, allowed_origin: &str, action: DeepLinkAction) {
    match action {
        DeepLinkAction::Focus => {}
        DeepLinkAction::NeedsApproval => {
            dispatch_cockpit_event(app, allowed_origin, "oap:next-approval", None);
        }
        DeepLinkAction::Session(id) => {
            if let Ok(detail) = serde_json::to_string(&serde_json::json!({ "id": id })) {
                dispatch_cockpit_event(app, allowed_origin, "oap:open-session", Some(&detail));
            }
        }
        DeepLinkAction::OpenDir(dir) => {
            if let Ok(detail) = serde_json::to_string(&serde_json::json!({ "dir": dir })) {
                dispatch_cockpit_event(app, allowed_origin, "oap:new-session", Some(&detail));
            }
        }
    }
}

fn route_deep_link(app: &tauri::AppHandle, runtime: &RuntimeState, action: DeepLinkAction) {
    show_main_window(app);
    if matches!(action, DeepLinkAction::Focus) {
        return;
    }
    let immediate = if let Ok(mut queue) = runtime.deep_links.lock() {
        queue.enqueue_or_dispatch(action)
    } else {
        None
    };
    if let Some(act) = immediate {
        dispatch_deep_link_action(app, &runtime.allowed_origin, act);
    }
}

#[tauri::command]
fn cockpit_ready(runtime: tauri::State<'_, Arc<RuntimeState>>) -> Vec<DeepLinkEventPayload> {
    let drained = if let Ok(mut queue) = runtime.deep_links.lock() {
        queue.mark_ready_and_drain()
    } else {
        Vec::new()
    };
    drained
        .iter()
        .filter_map(DeepLinkAction::to_event_payload)
        .collect()
}

fn send_desktop_notice(title: &str, body: &str) {
    let title_owned = title.to_string();
    let body_owned = body.to_string();
    // Run and reap the OS notification helper on a short worker thread so no <defunct> zombies accumulate.
    thread::spawn(move || {
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("notify-send")
                .args([
                    "--app-name=Open Agent Platform",
                    "--urgency=normal",
                    "--",
                    &title_owned,
                    &body_owned,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(target_os = "macos")]
        {
            // Pass notification text purely via AppleScript argv — zero string interpolation.
            let _ = Command::new("osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "display notification (item 1 of argv) with title (item 2 of argv)",
                    "-e",
                    "end run",
                    "--",
                    &body_owned,
                    &title_owned,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (title_owned, body_owned);
        }
    });
}

fn send_approval_notification(count: usize, session_id: &str) {
    let title = "Open Agent Platform — Approval Needed";
    let body = if is_safe_segment(session_id) {
        format!("{count} awaiting approval (session {session_id}).")
    } else {
        format!("{count} session(s) awaiting your review or approval.")
    };
    send_desktop_notice(title, &body);
}

fn update_attention_indicators(
    app: &tauri::AppHandle,
    approval_item: &MenuItem<tauri::Wry>,
    runtime: &RuntimeState,
    needs_approval: usize,
    working: usize,
    session_id: &str,
    notify_on_increase: bool,
) {
    let prev_approvals = runtime
        .needs_approval_count
        .swap(needs_approval, Ordering::AcqRel);
    runtime.working_count.store(working, Ordering::Release);
    runtime.keep_awake.sync(working);

    let label = format!("Needs Approval: {needs_approval}");
    let _ = approval_item.set_text(&label);

    if let Some(tray) = app.tray_by_id("oap-tray") {
        let tip = if needs_approval > 0 {
            format!("Open Agent Platform — {needs_approval} awaiting approval")
        } else if working > 0 {
            format!("Open Agent Platform — {working} session(s) running")
        } else {
            "Open Agent Platform — Cockpit".to_string()
        };
        let _ = tray.set_tooltip(Some(&tip));
    }

    if let Some(win) = app.get_webview_window("main") {
        let title = if needs_approval > 0 {
            format!("({needs_approval}) Open Agent Platform — Cockpit")
        } else {
            "Open Agent Platform — Cockpit".to_string()
        };
        let _ = win.set_title(&title);

        let badge_count = if needs_approval > 0 {
            i64::try_from(needs_approval).ok()
        } else {
            None
        };
        let _ = win.set_badge_count(badge_count);
        #[cfg(target_os = "macos")]
        {
            let badge_label = if needs_approval > 0 {
                Some(needs_approval.to_string())
            } else {
                None
            };
            let _ = win.set_badge_label(badge_label);
        }
    }

    if notify_on_increase && needs_approval > prev_approvals {
        send_approval_notification(needs_approval, session_id);
    }
}

fn spawn_sse_watcher(
    app_handle: tauri::AppHandle,
    approval_item: MenuItem<tauri::Wry>,
    runtime: Arc<RuntimeState>,
    addr: SocketAddr,
    token: String,
) {
    if !addr.ip().is_loopback() {
        return;
    }
    thread::spawn(move || {
        let mut backoff = SSE_RECONNECT_BASE;
        let mut connected_once = false;
        let mut tracker = SseConnectionTracker::default();
        let host_hdr = http_host_header(addr);
        let note_disconnect = |tracker: &mut SseConnectionTracker| {
            if tracker.record_disconnect_or_failure(Instant::now()) {
                runtime.reset_stale_counts();
                update_attention_indicators(&app_handle, &approval_item, &runtime, 0, 0, "", false);
            }
        };
        while !runtime.stop_flag.load(Ordering::Acquire) {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let auth_header = if token.is_empty() {
                        String::new()
                    } else {
                        format!("Authorization: Bearer {token}\r\n")
                    };
                    // Use HTTP/1.0 on loopback so Go streams raw unchunked SSE lines cleanly.
                    let req = format!(
                        "GET /api/v1/events/stream HTTP/1.0\r\nHost: {host_hdr}\r\nAccept: text/event-stream\r\n{auth_header}\r\n"
                    );
                    if stream.write_all(req.as_bytes()).is_err() {
                        note_disconnect(&mut tracker);
                        thread::sleep(backoff);
                        backoff = (backoff * 2).min(SSE_RECONNECT_MAX);
                        continue;
                    }
                    let mut reader = BufReader::new(stream);
                    let mut status_line = String::new();
                    if read_bounded_line(&mut reader, &mut status_line, MAX_SSE_LINE_BYTES).is_err()
                        || parse_http_status_code(&status_line) != Some(200)
                    {
                        note_disconnect(&mut tracker);
                        thread::sleep(backoff);
                        backoff = (backoff * 2).min(SSE_RECONNECT_MAX);
                        continue;
                    }
                    // Consume HTTP response headers until blank line; back off on premature EOF/error.
                    let mut headers_complete = false;
                    let mut hdr = String::new();
                    for _ in 0..64 {
                        match read_bounded_line(&mut reader, &mut hdr, MAX_SSE_LINE_BYTES) {
                            Ok(0) | Err(_) => break,
                            Ok(_) if hdr == "\r\n" || hdr == "\n" => {
                                headers_complete = true;
                                break;
                            }
                            Ok(_) => {}
                        }
                    }
                    if !headers_complete {
                        note_disconnect(&mut tracker);
                        thread::sleep(backoff);
                        backoff = (backoff * 2).min(SSE_RECONNECT_MAX);
                        continue;
                    }

                    let mut saw_body_line = false;
                    let mut line = String::new();
                    while !runtime.stop_flag.load(Ordering::Acquire) {
                        match read_bounded_line(&mut reader, &mut line, MAX_SSE_LINE_BYTES) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if !saw_body_line {
                                    saw_body_line = true;
                                    backoff = SSE_RECONNECT_BASE;
                                    tracker.record_connected();
                                }
                                if let Some(payload) = parse_sse_line_payload(&line)
                                    && let Some(counts) = payload.counts
                                {
                                    let is_handshake = payload.event_type == "server.connected";
                                    let notify = connected_once && !is_handshake;
                                    connected_once = true;
                                    update_attention_indicators(
                                        &app_handle,
                                        &approval_item,
                                        &runtime,
                                        counts.needs_approval,
                                        counts.working,
                                        &payload.session_id,
                                        notify,
                                    );
                                }
                            }
                        }
                    }
                    if !runtime.stop_flag.load(Ordering::Acquire) {
                        note_disconnect(&mut tracker);
                        thread::sleep(backoff);
                        backoff = (backoff * 2).min(SSE_RECONNECT_MAX);
                    }
                }
                Err(_) => {
                    note_disconnect(&mut tracker);
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(SSE_RECONNECT_MAX);
                }
            }
        }
    });
}

fn handle_guarded_quit(app_handle: &tauri::AppHandle, runtime: &RuntimeState, force_detach: bool) {
    if force_detach || !runtime.owns_sidecar() {
        if !force_detach && !runtime.owns_sidecar() {
            send_desktop_notice("Open Agent Platform — Daemon Still Running", detached_quit_notice());
        }
        runtime.set_detach_on_exit(true);
        runtime.exit_approved.store(true, Ordering::Release);
        runtime.save_window_state();
        runtime.shutdown();
        app_handle.exit(0);
        return;
    }

    let running = runtime.working_count.load(Ordering::Acquire);
    if running > 0 {
        let confirmed = if let Ok(mut guard) = runtime.last_quit_attempt.lock() {
            let now = Instant::now();
            if let Some(prev) = *guard
                && now.duration_since(prev) <= QUIT_CONFIRM_WINDOW
            {
                *guard = None;
                true
            } else {
                *guard = Some(now);
                false
            }
        } else {
            true
        };
        if !confirmed {
            show_main_window(app_handle);
            send_desktop_notice(
                "Open Agent Platform — Active Agents Running",
                &format!(
                    "{running} agent session(s) active. Press Quit again within 8s to stop them, or choose File -> Detach to keep the daemon running."
                ),
            );
            if let Some(win) = app_handle.get_webview_window("main") {
                let _ = win.set_title(&format!(
                    "Active Agents ({running}) — Press Quit again to stop, or File → Detach"
                ));
            }
            return;
        }
    }

    runtime.exit_approved.store(true, Ordering::Release);
    runtime.save_window_state();
    runtime.shutdown();
    app_handle.exit(0);
}

fn handle_stop_daemon_and_quit(app_handle: &tauri::AppHandle, runtime: &RuntimeState) {
    let running = runtime.working_count.load(Ordering::Acquire);
    if running > 0 {
        let confirmed = if let Ok(mut guard) = runtime.last_quit_attempt.lock() {
            let now = Instant::now();
            if let Some(prev) = *guard
                && now.duration_since(prev) <= QUIT_CONFIRM_WINDOW
            {
                *guard = None;
                true
            } else {
                *guard = Some(now);
                false
            }
        } else {
            true
        };
        if !confirmed {
            show_main_window(app_handle);
            send_desktop_notice(
                "Open Agent Platform — Active Agents Running",
                &format!(
                    "{running} agent session(s) active. Choose Stop Daemon & Quit again within 8s to shut down the daemon."
                ),
            );
            return;
        }
    }

    let shutdown_ok = tcp_http_post_shutdown(runtime.daemon_addr, &runtime.daemon_token)
        .map(|code| code == 200 || code == 202)
        .unwrap_or(false);
    if shutdown_ok {
        let _ = fs::remove_file(&runtime.daemon_state_path);
    } else if !runtime.owns_sidecar() {
        send_desktop_notice(
            "Open Agent Platform — External Daemon Not Stopped",
            "Could not stop the attached daemon (it was not started with local shutdown enabled).",
        );
    }

    runtime.set_detach_on_exit(false);
    runtime.exit_approved.store(true, Ordering::Release);
    runtime.save_window_state();
    runtime.shutdown();
    app_handle.exit(0);
}

fn position_is_on_any_monitor(win: &tauri::WebviewWindow, x: i32, y: i32) -> bool {
    let Ok(monitors) = win.available_monitors() else {
        return false;
    };
    if monitors.is_empty() {
        return false;
    }
    let lx = f64::from(x);
    let ly = f64::from(y);
    monitors.iter().any(|m| {
        let scale = m.scale_factor().max(0.5);
        let mx = f64::from(m.position().x) / scale;
        let my = f64::from(m.position().y) / scale;
        let mw = f64::from(m.size().width) / scale;
        let mh = f64::from(m.size().height) / scale;
        lx >= mx - 64.0 && lx < mx + mw - 64.0 && ly >= my - 32.0 && ly < my + mh - 64.0
    })
}

fn build_app_menu(
    app: &tauri::App,
    initial_keep_awake: bool,
    owns_sidecar: bool,
) -> tauri::Result<(Menu<tauri::Wry>, CheckMenuItem<tauri::Wry>)> {
    let new_session =
        MenuItem::with_id(app, "menu-new-session", "New Session", true, Some("CmdOrCtrl+N"))?;
    let cmd_palette = MenuItem::with_id(
        app,
        "menu-command-palette",
        "Command Palette…",
        true,
        Some("CmdOrCtrl+K"),
    )?;
    let next_approval = MenuItem::with_id(
        app,
        "menu-next-approval",
        "Next Needs Approval",
        true,
        Some("CmdOrCtrl+Shift+A"),
    )?;
    let detach_daemon = MenuItem::with_id(
        app,
        "menu-detach-daemon",
        "Detach (Keep Daemon Running)",
        true,
        None::<&str>,
    )?;
    let stop_daemon_quit = MenuItem::with_id(
        app,
        "menu-stop-daemon-quit",
        "Stop Daemon & Quit",
        true,
        None::<&str>,
    )?;
    let quit_app = MenuItem::with_id(
        app,
        "menu-quit",
        quit_menu_label(owns_sidecar),
        true,
        Some("CmdOrCtrl+Q"),
    )?;

    let file_menu = Submenu::with_items(
        app,
        "File",
        true,
        &[
            &new_session,
            &cmd_palette,
            &next_approval,
            &PredefinedMenuItem::separator(app)?,
            &detach_daemon,
            &stop_daemon_quit,
            &quit_app,
        ],
    )?;

    let edit_menu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;

    let keep_awake_item = CheckMenuItem::with_id(
        app,
        "menu-keep-awake",
        "Keep Awake While Agents Run",
        true,
        initial_keep_awake,
        None::<&str>,
    )?;
    let reload_item = MenuItem::with_id(
        app,
        "menu-reload",
        "Reload Cockpit",
        true,
        Some("CmdOrCtrl+R"),
    )?;

    let view_menu = Submenu::with_items(
        app,
        "View",
        true,
        &[
            &keep_awake_item,
            &PredefinedMenuItem::separator(app)?,
            &reload_item,
        ],
    )?;

    let window_menu = Submenu::with_items(
        app,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;

    #[cfg(target_os = "macos")]
    let app_menu = {
        let app_sub = Submenu::with_items(
            app,
            "Open Agent Platform",
            true,
            &[
                &PredefinedMenuItem::about(app, None, None)?,
                &PredefinedMenuItem::separator(app)?,
                &PredefinedMenuItem::services(app, None)?,
                &PredefinedMenuItem::separator(app)?,
                &PredefinedMenuItem::hide(app, None)?,
                &PredefinedMenuItem::hide_others(app, None)?,
                &PredefinedMenuItem::show_all(app, None)?,
            ],
        )?;
        Menu::with_items(
            app,
            &[&app_sub, &file_menu, &edit_menu, &view_menu, &window_menu],
        )?
    };

    #[cfg(not(target_os = "macos"))]
    let app_menu = Menu::with_items(app, &[&file_menu, &edit_menu, &view_menu, &window_menu])?;

    Ok((app_menu, keep_awake_item))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let state_dir = app_state_dir();
    let ipc_socket_path = state_dir.join("desktop-instance.sock");

    // Single-instance check: focus running instance and forward any oap:// URL argument cleanly.
    if try_forward_single_instance(&ipc_socket_path, &args) {
        return;
    }

    // Claim single-instance IPC socket BEFORE spawning the daemon to prevent startup races.
    #[cfg(unix)]
    let ipc_listener = match bind_single_instance_socket(&ipc_socket_path) {
        Ok(Some(l)) => Some(l),
        Ok(None) => {
            let _ = try_forward_single_instance(&ipc_socket_path, &args);
            return;
        }
        Err(_) => None,
    };

    let initial_deep_link = args.iter().find_map(|arg| parse_deep_link(arg));

    let daemon = match resolve_or_spawn_daemon(&state_dir) {
        Ok(d) => d,
        Err(err) => {
            #[cfg(unix)]
            if ipc_listener.is_some() {
                let _ = fs::remove_file(&ipc_socket_path);
            }
            eprintln!("oap-desktop: {err}");
            std::process::exit(1);
        }
    };

    let cockpit_url = match Url::parse(&format!("{}/", daemon.base_url)) {
        Ok(u) => u,
        Err(err) => {
            if let Some(mut proc) = daemon.child {
                let _ = proc.kill();
                let _ = proc.wait();
            }
            #[cfg(unix)]
            if ipc_listener.is_some() {
                let _ = fs::remove_file(&ipc_socket_path);
            }
            eprintln!("oap-desktop: invalid cockpit url: {err}");
            std::process::exit(1);
        }
    };
    let expected_nav_origin = cockpit_url.origin();
    // Match WHATWG `window.location.origin` serialization (e.g. omitting default port 80).
    let allowed_origin = expected_nav_origin.ascii_serialization();

    let window_state_path = state_dir.join("window-state.json");
    let loaded_window_state = load_window_state(&window_state_path);
    let initial_keep_awake = loaded_window_state.keep_awake;

    #[cfg(unix)]
    let owned_socket = if ipc_listener.is_some() {
        Some(ipc_socket_path.clone())
    } else {
        None
    };
    #[cfg(not(unix))]
    let owned_socket: Option<PathBuf> = None;

    let mut initial_queue = DeepLinkQueue::default();
    if let Some(action) = initial_deep_link {
        let _ = initial_queue.enqueue_or_dispatch(action);
    }

    let owns_sidecar = daemon.child.is_some();
    let runtime = Arc::new(RuntimeState {
        child: Mutex::new(daemon.child),
        daemon_file: Mutex::new(daemon.daemon_file),
        daemon_addr: daemon.addr,
        daemon_token: daemon.token.clone(),
        daemon_state_path: state_dir.join("daemon.json"),
        detach_on_exit: AtomicBool::new(false),
        exit_approved: AtomicBool::new(false),
        stop_flag: Arc::new(AtomicBool::new(false)),
        working_count: AtomicUsize::new(0),
        needs_approval_count: AtomicUsize::new(0),
        last_quit_attempt: Mutex::new(None),
        window_state: Mutex::new(loaded_window_state.clone()),
        window_state_path,
        keep_awake: KeepAwakeGuard::new(initial_keep_awake),
        ipc_socket_path: owned_socket,
        allowed_origin: allowed_origin.clone(),
        deep_links: Mutex::new(initial_queue),
    });

    let bootstrap_token_json = match serde_json::to_string(&daemon.token) {
        Ok(s) => s,
        Err(err) => {
            runtime.shutdown();
            eprintln!("oap-desktop: failed to serialize bootstrap token: {err}");
            std::process::exit(1);
        }
    };
    let bootstrap_origin_json = match serde_json::to_string(&allowed_origin) {
        Ok(s) => s,
        Err(err) => {
            runtime.shutdown();
            eprintln!("oap-desktop: failed to serialize bootstrap origin: {err}");
            std::process::exit(1);
        }
    };

    // Seed sessionStorage strictly for this loopback origin via native WebView init script
    // so the bearer token never appears in any URL, query string, or browser history.
    let init_script = format!(
        "(function(){{try{{if(window.location.origin==={bootstrap_origin_json}&&{bootstrap_token_json}&&!window.sessionStorage.getItem('oap_control_token')){{window.sessionStorage.setItem('oap_control_token',{bootstrap_token_json});}}}}catch(_){{}}}})();"
    );

    let runtime_setup = Arc::clone(&runtime);
    let runtime_menu = Arc::clone(&runtime);
    let runtime_win = Arc::clone(&runtime);
    let runtime_exit = Arc::clone(&runtime);
    let sse_addr = daemon.addr;
    let sse_token = daemon.token;

    let app_result = tauri::Builder::default()
        .manage(Arc::clone(&runtime))
        .invoke_handler(tauri::generate_handler![cockpit_ready])
        .setup(move |app| {
            let (app_menu, keep_awake_menu_item) =
                build_app_menu(app, initial_keep_awake, owns_sidecar)?;
            app.set_menu(app_menu)?;

            let open_item =
                MenuItem::with_id(app, "tray-open", "Open Cockpit", true, None::<&str>)?;
            let approval_item = MenuItem::with_id(
                app,
                "tray-approvals",
                "Needs Approval: 0",
                true,
                None::<&str>,
            )?;
            let tray_keep_awake = CheckMenuItem::with_id(
                app,
                "tray-keep-awake",
                "Keep Awake While Running",
                true,
                initial_keep_awake,
                None::<&str>,
            )?;
            let detach_item = MenuItem::with_id(
                app,
                "tray-detach",
                "Detach (Keep Daemon Running)",
                true,
                None::<&str>,
            )?;
            let stop_daemon_item = MenuItem::with_id(
                app,
                "tray-stop-daemon-quit",
                "Stop Daemon & Quit",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(
                app,
                "tray-quit",
                tray_quit_menu_label(owns_sidecar),
                true,
                None::<&str>,
            )?;
            let tray_menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &approval_item,
                    &tray_keep_awake,
                    &detach_item,
                    &stop_daemon_item,
                    &quit_item,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::with_id("oap-tray")
                .menu(&tray_menu)
                .tooltip("Open Agent Platform — Cockpit")
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            let nav_origin_guard = expected_nav_origin.clone();
            let runtime_page_load = Arc::clone(&runtime_setup);
            let main_win =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(cockpit_url))
                    .title("Open Agent Platform — Cockpit")
                    .inner_size(loaded_window_state.width, loaded_window_state.height)
                    .min_inner_size(390.0, 600.0)
                    .initialization_script(&init_script)
                    .on_navigation(move |nav_url| nav_url.origin() == nav_origin_guard)
                    .on_page_load(move |_win, payload| {
                        if matches!(payload.event(), PageLoadEvent::Started)
                            && let Ok(mut queue) = runtime_page_load.deep_links.lock()
                        {
                            queue.reset_not_ready();
                        }
                    })
                    .build()?;

            if let (Some(x), Some(y)) = (loaded_window_state.x, loaded_window_state.y)
                && position_is_on_any_monitor(&main_win, x, y)
            {
                let _ = main_win.set_position(LogicalPosition::new(f64::from(x), f64::from(y)));
            }
            if loaded_window_state.maximized {
                let _ = main_win.maximize();
            }
            if loaded_window_state.fullscreen {
                let _ = main_win.set_fullscreen(true);
            }

            let keep_awake_for_menu = keep_awake_menu_item.clone();
            let tray_keep_awake_for_menu = tray_keep_awake.clone();
            app.on_menu_event(move |app_handle, event| match event.id.as_ref() {
                "tray-open" => show_main_window(app_handle),
                "tray-approvals" | "menu-next-approval" => {
                    show_main_window(app_handle);
                    dispatch_cockpit_event(
                        app_handle,
                        &runtime_menu.allowed_origin,
                        "oap:next-approval",
                        None,
                    );
                }
                "menu-command-palette" => {
                    show_main_window(app_handle);
                    dispatch_cockpit_event(
                        app_handle,
                        &runtime_menu.allowed_origin,
                        "oap:command-palette",
                        None,
                    );
                }
                "menu-new-session" => {
                    show_main_window(app_handle);
                    dispatch_cockpit_event(
                        app_handle,
                        &runtime_menu.allowed_origin,
                        "oap:new-session",
                        None,
                    );
                }
                "menu-reload" => {
                    if let Some(win) = app_handle.get_webview_window("main") {
                        let _ = win.eval("window.location.reload();");
                    }
                }
                "menu-keep-awake" | "tray-keep-awake" => {
                    let next = !runtime_menu.keep_awake.is_enabled();
                    let working = runtime_menu.working_count.load(Ordering::Acquire);
                    runtime_menu.keep_awake.set_enabled(next, working);
                    let _ = keep_awake_for_menu.set_checked(next);
                    let _ = tray_keep_awake_for_menu.set_checked(next);
                    if let Ok(mut st) = runtime_menu.window_state.lock() {
                        st.keep_awake = next;
                    }
                    runtime_menu.save_window_state();
                }
                "menu-detach-daemon" | "tray-detach" => {
                    handle_guarded_quit(app_handle, &runtime_menu, true);
                }
                "menu-stop-daemon-quit" | "tray-stop-daemon-quit" => {
                    handle_stop_daemon_and_quit(app_handle, &runtime_menu);
                }
                "menu-quit" | "tray-quit" => {
                    handle_guarded_quit(app_handle, &runtime_menu, false);
                }
                _ => {}
            });

            // Start single-instance IPC router on our pre-bound Unix socket.
            #[cfg(unix)]
            if let Some(listener) = ipc_listener {
                start_single_instance_loop(
                    listener,
                    ipc_socket_path,
                    app.handle().clone(),
                    Arc::clone(&runtime_setup),
                );
            }

            // Subscribe to global SSE stream (/api/v1/events/stream) for instant tray/badge/notification updates.
            spawn_sse_watcher(
                app.handle().clone(),
                approval_item,
                Arc::clone(&runtime_setup),
                sse_addr,
                sse_token,
            );

            Ok(())
        })
        .on_window_event(move |window, event| match event {
            WindowEvent::Resized(PhysicalSize { width, height }) => {
                let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
                if let Ok(mut st) = runtime_win.window_state.lock() {
                    let maximized = window.is_maximized().unwrap_or(false);
                    let fullscreen = window.is_fullscreen().unwrap_or(false);
                    st.maximized = maximized;
                    st.fullscreen = fullscreen;
                    if !maximized && !fullscreen {
                        st.width = (f64::from(*width) / scale).max(390.0);
                        st.height = (f64::from(*height) / scale).max(600.0);
                    }
                }
            }
            WindowEvent::Moved(PhysicalPosition { x, y }) => {
                let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
                if let Ok(mut st) = runtime_win.window_state.lock()
                    && !st.maximized
                    && !st.fullscreen
                {
                    let lx = (f64::from(*x) / scale).round() as i32;
                    let ly = (f64::from(*y) / scale).round() as i32;
                    st.x = Some(lx);
                    st.y = Some(ly);
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                runtime_win.save_window_state();
                let _ = window.hide();
                api.prevent_close();
            }
            _ => {}
        })
        .build(tauri::generate_context!());

    match app_result {
        Ok(app) => {
            app.run(move |handle, event| {
                #[cfg(target_os = "macos")]
                if let tauri::RunEvent::Opened { urls } = &event {
                    for url in urls {
                        if let Some(action) = parse_deep_link(url.as_str()) {
                            route_deep_link(handle, &runtime_exit, action);
                        }
                    }
                }
                match event {
                    tauri::RunEvent::ExitRequested { api, .. } => {
                        if !runtime_exit.exit_approved.load(Ordering::Acquire)
                            && runtime_exit.owns_sidecar()
                            && runtime_exit.working_count.load(Ordering::Acquire) > 0
                        {
                            api.prevent_exit();
                            handle_guarded_quit(handle, &runtime_exit, false);
                        }
                    }
                    tauri::RunEvent::Exit => {
                        runtime_exit.save_window_state();
                        runtime_exit.shutdown();
                    }
                    _ => {}
                }
            });
        }
        Err(err) => {
            runtime.shutdown();
            eprintln!("oap-desktop: tauri initialization failed: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_oap_deep_links_and_rejects_traversal_and_control_chars() {
        assert_eq!(
            parse_deep_link("oap://sessions/craft-abc123"),
            Some(DeepLinkAction::Session("craft-abc123".to_string()))
        );
        assert_eq!(
            parse_deep_link("oap://needs-approval"),
            Some(DeepLinkAction::NeedsApproval)
        );
        assert_eq!(
            parse_deep_link("oap://open?dir=%2Fhome%2Fmatt%2Frepo"),
            Some(DeepLinkAction::OpenDir("/home/matt/repo".to_string()))
        );
        assert_eq!(parse_deep_link("oap://sessions/../escape"), None);
        assert_eq!(parse_deep_link("oap://open?dir=%2Ftmp%5Cevil"), None);
        assert_eq!(parse_deep_link("oap://open?dir=abc%0Adef"), None);
        assert_eq!(parse_deep_link("https://example.com/sessions/x"), None);
    }

    #[test]
    fn enforces_strict_loopback_on_server_urls_and_daemon_addrs() {
        assert!(parse_server_url_loopback("http://127.0.0.1:4173").is_ok());
        assert!(parse_server_url_loopback("http://localhost:4173").is_ok());
        assert!(parse_server_url_loopback("http://[::1]:4173").is_ok());
        assert!(parse_server_url_loopback("http://198.51.100.10:8080").is_err());
        assert!(parse_server_url_loopback("https://127.0.0.1:4173").is_err());
        assert!(parse_server_url_loopback("http://user:pass@127.0.0.1:4173").is_err());
        assert!(parse_server_url_loopback("http://127.0.0.1:4173/path").is_err());

        assert!(parse_loopback_listen_addr("127.0.0.1:4173").is_ok());
        assert!(parse_loopback_listen_addr("[::1]:4173").is_ok());
        assert!(parse_loopback_listen_addr("198.51.100.10:4173").is_err());
    }

    #[test]
    fn enforces_bounded_line_reads_and_exact_http_status_parsing() {
        let mut cursor = BufReader::new(&b"short line\n"[..]);
        let mut out = String::new();
        assert!(read_bounded_line(&mut cursor, &mut out, 32).is_ok());
        assert_eq!(out, "short line\n");

        let huge = [b'a'; 64];
        let mut over = BufReader::new(&huge[..]);
        assert!(read_bounded_line(&mut over, &mut out, 16).is_err());

        assert_eq!(parse_http_status_code("HTTP/1.0 200 OK\r\n"), Some(200));
        assert_eq!(
            parse_http_status_code("HTTP/1.1 500 Internal Error 200\r\n"),
            Some(500)
        );
        assert_eq!(parse_http_status_code("GARBAGE 200 OK"), None);
    }

    #[test]
    fn parses_sse_event_data_frames() {
        let line = r#"data: {"type":"serverRequest/resolved","session_id":"craft-7","counts":{"needs_approval":2,"working":1}}"#;
        let parsed = parse_sse_line_payload(line);
        assert!(parsed.is_some());
        if let Some(ev) = parsed {
            assert_eq!(ev.event_type, "serverRequest/resolved");
            assert_eq!(ev.session_id, "craft-7");
            let c = ev.counts.unwrap_or_default();
            assert_eq!(c.needs_approval, 2);
            assert_eq!(c.working, 1);
        }
        assert!(parse_sse_line_payload(": keepalive").is_none());
    }

    #[test]
    fn sanitizes_and_persists_window_state() {
        let dir = std::env::temp_dir().join(format!("oap-desktop-test-{}", std::process::id()));
        let path = dir.join("window-state.json");
        let st = WindowState {
            width: 1440.0,
            height: 900.0,
            x: Some(120),
            y: Some(80),
            maximized: false,
            fullscreen: false,
            keep_awake: true,
        };
        assert!(write_json_atomic(&path, &st).is_ok());
        assert_eq!(load_window_state(&path), st);
        let _ = fs::remove_dir_all(&dir);

        let clamped = WindowState {
            width: 10.0,
            height: f64::NAN,
            x: Some(99_999),
            ..WindowState::default()
        }
        .sanitized();
        assert!(clamped.width >= 390.0);
        assert!(clamped.height >= 600.0);
        assert_eq!(clamped.x, None);
    }

    #[test]
    fn resets_stale_counts_and_keep_awake_after_sustained_sse_disconnect() {
        let mut tracker = SseConnectionTracker::default();
        let t0 = Instant::now();

        // Single brief failure does not prematurely reset counts.
        assert!(!tracker.record_disconnect_or_failure(t0));
        assert!(!tracker.record_disconnect_or_failure(t0 + Duration::from_secs(5)));

        // Sustained disconnect (>15s) triggers a single reset until reconnected.
        assert!(tracker.record_disconnect_or_failure(t0 + Duration::from_secs(16)));
        assert!(!tracker.record_disconnect_or_failure(t0 + Duration::from_secs(20)));

        // Reconnect clears tracker state; consecutive failures >= threshold also trigger reset.
        tracker.record_connected();
        let t1 = t0 + Duration::from_secs(30);
        assert!(!tracker.record_disconnect_or_failure(t1));
        assert!(!tracker.record_disconnect_or_failure(t1 + Duration::from_secs(1)));
        assert!(!tracker.record_disconnect_or_failure(t1 + Duration::from_secs(2)));
        assert!(tracker.record_disconnect_or_failure(t1 + Duration::from_secs(3)));

        // Verify RuntimeState::reset_stale_counts zeroes working & needs_approval and releases sleep inhibit.
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4173);
        let dir = std::env::temp_dir().join(format!("oap-desktop-f8-{}", std::process::id()));
        let rt = RuntimeState {
            child: Mutex::new(None),
            daemon_file: Mutex::new(None),
            daemon_addr: addr,
            daemon_token: "tok".to_string(),
            daemon_state_path: dir.join("daemon.json"),
            detach_on_exit: AtomicBool::new(false),
            exit_approved: AtomicBool::new(false),
            stop_flag: Arc::new(AtomicBool::new(false)),
            working_count: AtomicUsize::new(3),
            needs_approval_count: AtomicUsize::new(2),
            last_quit_attempt: Mutex::new(None),
            window_state: Mutex::new(WindowState::default()),
            window_state_path: dir.join("window-state.json"),
            keep_awake: KeepAwakeGuard::new(false),
            ipc_socket_path: None,
            allowed_origin: "http://127.0.0.1:4173".to_string(),
            deep_links: Mutex::new(DeepLinkQueue::default()),
        };
        rt.reset_stale_counts();
        assert_eq!(rt.working_count.load(Ordering::Acquire), 0);
        assert_eq!(rt.needs_approval_count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn builds_loopback_shutdown_request_and_detached_quit_messaging() {
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4173);
        let built = build_loopback_shutdown_request(loopback, "oapdesk_abc123");
        assert!(built.is_ok());
        if let Ok(req) = built {
            assert!(req.starts_with("POST /api/v1/system/shutdown HTTP/1.0\r\n"));
            assert!(req.contains("Host: 127.0.0.1:4173\r\n"));
            assert!(req.contains("Authorization: Bearer oapdesk_abc123\r\n"));
        }

        // Non-loopback address, empty token, and CRLF token injection are rejected fail-closed.
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 4173);
        assert!(build_loopback_shutdown_request(remote, "oapdesk_abc123").is_err());
        assert!(build_loopback_shutdown_request(loopback, "").is_err());
        assert!(build_loopback_shutdown_request(loopback, "tok\r\nX-Injected: 1").is_err());

        // Quit labels and detached messaging clearly differentiate owned vs detached daemons.
        assert_eq!(quit_menu_label(true), "Quit Open Agent Platform");
        assert!(quit_menu_label(false).contains("Daemon Keeps Running"));
        assert_eq!(tray_quit_menu_label(true), "Quit OAP");
        assert!(tray_quit_menu_label(false).contains("Daemon Keeps Running"));
        assert!(detached_quit_notice().contains("Stop Daemon & Quit"));
    }

    #[test]
    fn queues_cold_start_deep_links_in_order_and_dispatches_live_after_ready() {
        let mut q = DeepLinkQueue::default();
        assert_eq!(
            q.enqueue_or_dispatch(DeepLinkAction::OpenDir("/repo/alpha".to_string())),
            None
        );
        assert_eq!(
            q.enqueue_or_dispatch(DeepLinkAction::Session("craft-42".to_string())),
            None
        );
        assert_eq!(q.enqueue_or_dispatch(DeepLinkAction::NeedsApproval), None);

        let drained = q.mark_ready_and_drain();
        assert_eq!(
            drained,
            vec![
                DeepLinkAction::OpenDir("/repo/alpha".to_string()),
                DeepLinkAction::Session("craft-42".to_string()),
                DeepLinkAction::NeedsApproval,
            ]
        );
        let payloads: Vec<DeepLinkEventPayload> = drained
            .iter()
            .filter_map(DeepLinkAction::to_event_payload)
            .collect();
        assert_eq!(payloads.len(), 3);
        assert_eq!(payloads[0].kind, "new-session");
        assert_eq!(payloads[0].dir.as_deref(), Some("/repo/alpha"));
        assert_eq!(payloads[1].kind, "open-session");
        assert_eq!(payloads[1].id.as_deref(), Some("craft-42"));
        assert_eq!(payloads[2].kind, "next-approval");

        // Live links after ready dispatch immediately instead of buffering.
        assert_eq!(
            q.enqueue_or_dispatch(DeepLinkAction::OpenDir("/repo/live".to_string())),
            Some(DeepLinkAction::OpenDir("/repo/live".to_string()))
        );
        assert!(q.mark_ready_and_drain().is_empty());

        // Resetting on page reload re-enables buffering until cockpit_ready fires again.
        q.reset_not_ready();
        assert_eq!(
            q.enqueue_or_dispatch(DeepLinkAction::OpenDir("/repo/reloaded".to_string())),
            None
        );
        assert_eq!(
            q.mark_ready_and_drain(),
            vec![DeepLinkAction::OpenDir("/repo/reloaded".to_string())]
        );
    }

    #[test]
    fn capabilities_default_covers_ipv4_localhost_and_ipv6_loopback_only() {
        let raw = include_str!("../capabilities/default.json");
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(raw);
        assert!(parsed.is_ok());
        let Ok(doc) = parsed else {
            return;
        };
        let urls = doc
            .get("remote")
            .and_then(|r| r.get("urls"))
            .and_then(serde_json::Value::as_array);
        assert!(urls.is_some());
        let Some(urls) = urls else {
            return;
        };
        let list: Vec<&str> = urls.iter().filter_map(serde_json::Value::as_str).collect();
        assert_eq!(list.len(), urls.len());
        assert!(list.contains(&"http://127.0.0.1:*"));
        assert!(list.contains(&"http://localhost:*"));
        assert!(list.contains(&r"http://[\:\:1]:*"));

        // Verify every configured URL pattern parses and matches strictly loopback origins.
        let patterns: Vec<tauri::utils::url::UrlPattern> = list
            .iter()
            .filter_map(|p| p.parse::<tauri::utils::url::UrlPattern>().ok())
            .collect();
        assert_eq!(patterns.len(), list.len());

        let matches_any = |candidate: &str| -> bool {
            Url::parse(candidate)
                .map(|u| patterns.iter().any(|p| p.test(&u)))
                .unwrap_or(false)
        };
        assert!(matches_any("http://127.0.0.1:4173/"));
        assert!(matches_any("http://localhost:4173/"));
        assert!(matches_any("http://[::1]:4173/"));
        assert!(matches_any("http://[::1]/"));
        assert!(!matches_any("http://[::2]:4173/"));
        assert!(!matches_any("http://198.51.100.10:4173/"));
        assert!(!matches_any("https://[::1]:4173/"));
    }
}
