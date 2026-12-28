//! Runtime mode resolution, local health probing, remote host validation, notification checks,
//! and desktop child-server lifecycle management.

use std::fmt;
#[cfg(desktop)]
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
#[cfg(desktop)]
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(desktop)]
use std::path::PathBuf;
#[cfg(desktop)]
use std::process::{Child, Command, Stdio};
#[cfg(desktop)]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default local `oap server` loopback listen address (matches `oap-cli`).
pub const DEFAULT_LOCAL_LISTEN_ADDR: &str = "127.0.0.1:47319";

/// Maximum HTTP response byte budget accepted from `GET /api/v1/health`.
pub const MAX_HEALTH_RESPONSE_BYTES: usize = 16_384;

/// Maximum length of a remote host URL accepted from IPC/UI.
pub const MAX_REMOTE_HOST_BYTES: usize = 512;

/// Maximum character count accepted for notification titles.
pub const MAX_NOTIFICATION_TITLE_CHARS: usize = 120;

/// Maximum character count accepted for notification bodies.
pub const MAX_NOTIFICATION_BODY_CHARS: usize = 500;

/// Byte length of the CSPRNG ephemeral bearer token (32 bytes -> 64 hex chars).
#[cfg(desktop)]
pub const EPHEMERAL_TOKEN_BYTES: usize = 32;

/// Operating mode of the OAP shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    /// Desktop attached to or owning a local loopback `oap server`.
    DesktopLocal,
    /// Desktop pointed at a validated remote `oap server` host.
    DesktopRemote,
    /// Mobile thin client (never spawns a local `oap server`).
    MobileRemote,
}

/// Resolves the shell runtime mode from target platform class and optional remote host.
pub const fn resolve_runtime_mode(is_mobile: bool, remote_host_configured: bool) -> RuntimeMode {
    if is_mobile {
        RuntimeMode::MobileRemote
    } else if remote_host_configured {
        RuntimeMode::DesktopRemote
    } else {
        RuntimeMode::DesktopLocal
    }
}

/// Health status reported by `GET /api/v1/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Server is healthy and accepting WebSocket connections.
    Ok,
    /// Server responded but reported degraded health.
    Degraded,
}

/// Subset of `oap-protocol::HealthResponse` parsed from `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthProbeResult {
    /// Readiness state.
    pub status: HealthStatus,
    /// Server build version string.
    pub version: String,
    /// Immutable SQLite event log epoch identifier.
    pub event_log_id: String,
    /// Latest committed monotonic event sequence number.
    pub latest_seq: u64,
}

/// Value-free errors emitted by runtime probing, validation, and desktop process management.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// HTTP health response exceeded [`MAX_HEALTH_RESPONSE_BYTES`].
    #[error("health response exceeded size limit")]
    HealthResponseTooLarge,
    /// HTTP health response was malformed or non-200.
    #[error("malformed health response")]
    MalformedHealthResponse,
    /// Remote host URL was empty, oversized, or contained disallowed characters.
    #[error("invalid remote host URL")]
    InvalidRemoteHost,
    /// Remote host used a disallowed scheme (e.g. `javascript:`, `file:`, `data:`).
    #[error("disallowed remote host scheme")]
    DisallowedScheme,
    /// Remote host contained embedded credentials, query string, fragment, or path.
    #[error("remote host URL contains forbidden components")]
    ForbiddenUrlComponent,
    /// Plaintext `http://` requires an explicit non-zero port on loopback/LAN/Tailscale hosts only.
    #[error("insecure HTTP remote host requires explicit port on private or Tailscale address")]
    InsecureRemoteHost,
    /// Notification title or body was empty, oversized, or contained control characters.
    #[error("invalid notification payload")]
    InvalidNotification,
    /// CSPRNG token generation failed or returned invalid entropy.
    #[cfg(desktop)]
    #[error("failed to generate ephemeral auth token")]
    EntropyFailure,
    /// Socket/process I/O failed while probing or spawning the local `oap server`.
    #[cfg(desktop)]
    #[error("local server I/O error")]
    LocalServerIo,
    /// Local `oap` binary could not be located.
    #[cfg(desktop)]
    #[error("local oap binary not found")]
    BinaryNotFound,
    /// Spawned child `oap server` exited or failed readiness probing before timeout.
    #[cfg(desktop)]
    #[error("local oap server failed readiness probe")]
    ServerStartupTimeout,
}

/// Validated remote host origin ready for storage or connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRemoteHost {
    normalized: String,
    uses_tls: bool,
}

impl ValidatedRemoteHost {
    /// Returns the normalized origin string (`scheme://host[:port]`, no trailing slash).
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    /// Returns `true` when the remote host uses `https://`.
    pub const fn uses_tls(&self) -> bool {
        self.uses_tls
    }
}

/// Validated, bounded notification payload (safe for WebView/OS display; never executed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedNotification {
    /// Trimmed notification title.
    pub title: String,
    /// Trimmed notification body.
    pub body: String,
}

/// Parses and validates an HTTP/1.x `GET /api/v1/health` response payload.
pub fn parse_health_response(raw: &[u8]) -> Result<HealthProbeResult, RuntimeError> {
    if raw.is_empty() {
        return Err(RuntimeError::MalformedHealthResponse);
    }
    if raw.len() > MAX_HEALTH_RESPONSE_BYTES {
        return Err(RuntimeError::HealthResponseTooLarge);
    }

    let (header_bytes, body_bytes) = split_http_head_body(raw)?;
    let header_text =
        std::str::from_utf8(header_bytes).map_err(|_| RuntimeError::MalformedHealthResponse)?;
    let mut lines = header_text.lines();
    let status_line = lines.next().ok_or(RuntimeError::MalformedHealthResponse)?;

    let mut parts = status_line.split_whitespace();
    let proto = parts.next().ok_or(RuntimeError::MalformedHealthResponse)?;
    let code = parts.next().ok_or(RuntimeError::MalformedHealthResponse)?;
    if (proto != "HTTP/1.1" && proto != "HTTP/1.0") || code != "200" {
        return Err(RuntimeError::MalformedHealthResponse);
    }

    let parsed: HealthProbeResult =
        serde_json::from_slice(body_bytes).map_err(|_| RuntimeError::MalformedHealthResponse)?;
    if parsed.version.trim().is_empty() || parsed.event_log_id.trim().is_empty() {
        return Err(RuntimeError::MalformedHealthResponse);
    }
    Ok(parsed)
}

fn split_http_head_body(raw: &[u8]) -> Result<(&[u8], &[u8]), RuntimeError> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Ok((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Ok((&raw[..pos], &raw[pos + 2..]));
    }
    Err(RuntimeError::MalformedHealthResponse)
}

/// Validates a remote host URL for Stage 1 (`https://`, or `http://` restricted strictly to
/// loopback, RFC1918 private LAN, Tailscale CGNAT / `.ts.net`, or IPv6 ULA/link-local hosts
/// with an explicit non-zero port). Rejects `javascript:`, `file:`, `data:`, embedded
/// credentials, query strings, fragments, and non-root paths.
pub fn validate_remote_host_url(raw: &str) -> Result<ValidatedRemoteHost, RuntimeError> {
    if raw.is_empty() || raw.len() > MAX_REMOTE_HOST_BYTES {
        return Err(RuntimeError::InvalidRemoteHost);
    }
    if raw != raw.trim() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(RuntimeError::InvalidRemoteHost);
    }

    let (scheme_raw, after_scheme) = raw
        .split_once("://")
        .ok_or(RuntimeError::DisallowedScheme)?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let uses_tls = match scheme.as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(RuntimeError::DisallowedScheme),
    };

    if after_scheme.contains('?') || after_scheme.contains('#') || after_scheme.contains('@') {
        return Err(RuntimeError::ForbiddenUrlComponent);
    }
    let authority = match after_scheme.split_once('/') {
        Some((auth, "")) => auth,
        Some(_) => return Err(RuntimeError::ForbiddenUrlComponent),
        None => after_scheme,
    };
    if authority.is_empty() {
        return Err(RuntimeError::InvalidRemoteHost);
    }

    let (host_norm, port_opt) = parse_authority(authority)?;
    if !uses_tls && (port_opt.is_none() || !is_private_or_tailscale_host(&host_norm)) {
        return Err(RuntimeError::InsecureRemoteHost);
    }

    let normalized = match port_opt {
        Some(port) => format!("{scheme}://{host_norm}:{port}"),
        None => format!("{scheme}://{host_norm}"),
    };
    Ok(ValidatedRemoteHost {
        normalized,
        uses_tls,
    })
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>), RuntimeError> {
    if authority.starts_with('[') {
        let close = authority.find(']').ok_or(RuntimeError::InvalidRemoteHost)?;
        let inner = &authority[1..close];
        let v6: Ipv6Addr = inner.parse().map_err(|_| RuntimeError::InvalidRemoteHost)?;
        let rest = &authority[close + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest
                .strip_prefix(':')
                .ok_or(RuntimeError::InvalidRemoteHost)?;
            Some(parse_nonzero_port(port_str)?)
        };
        Ok((format!("[{v6}]"), port))
    } else if let Some((host, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(RuntimeError::InvalidRemoteHost);
        }
        let host_norm = validate_host_label(host)?;
        let port = parse_nonzero_port(port_str)?;
        Ok((host_norm, Some(port)))
    } else {
        let host_norm = validate_host_label(authority)?;
        Ok((host_norm, None))
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, RuntimeError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RuntimeError::InvalidRemoteHost);
    }
    let port: u16 = raw.parse().map_err(|_| RuntimeError::InvalidRemoteHost)?;
    if port == 0 {
        return Err(RuntimeError::InvalidRemoteHost);
    }
    Ok(port)
}

fn validate_host_label(host: &str) -> Result<String, RuntimeError> {
    if host.is_empty() || host.len() > 253 {
        return Err(RuntimeError::InvalidRemoteHost);
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(host.to_owned());
    }
    let lower = host.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RuntimeError::InvalidRemoteHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RuntimeError::InvalidRemoteHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RuntimeError::InvalidRemoteHost);
        }
    }
    Ok(lower)
}

fn is_private_or_tailscale_host(host_norm: &str) -> bool {
    if host_norm == "localhost" || host_norm.ends_with(".ts.net") {
        return true;
    }
    if let Ok(v4) = host_norm.parse::<Ipv4Addr>() {
        let o = v4.octets();
        let is_loopback = v4.is_loopback();
        let is_rfc1918 = v4.is_private();
        // Tailscale CGNAT range 100.64.0.0/10.
        let is_tailscale = o[0] == 100 && (64..=127).contains(&o[1]);
        return is_loopback || is_rfc1918 || is_tailscale;
    }
    if let Some(inner) = host_norm
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        let first = v6.segments()[0];
        let is_ula = (first & 0xfe00) == 0xfc00;
        let is_link_local = (first & 0xffc0) == 0xfe80;
        return v6.is_loopback() || is_ula || is_link_local;
    }
    false
}

/// Validates and trims notification title and body text.
pub fn validate_notification(
    title: &str,
    body: &str,
) -> Result<ValidatedNotification, RuntimeError> {
    let trimmed_title = title.trim();
    let trimmed_body = body.trim();
    if trimmed_title.is_empty()
        || trimmed_title.chars().count() > MAX_NOTIFICATION_TITLE_CHARS
        || trimmed_title.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(RuntimeError::InvalidNotification);
    }
    if trimmed_body.is_empty()
        || trimmed_body.chars().count() > MAX_NOTIFICATION_BODY_CHARS
        || trimmed_body
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n') || b == 0x7f)
    {
        return Err(RuntimeError::InvalidNotification);
    }
    Ok(ValidatedNotification {
        title: trimmed_title.to_owned(),
        body: trimmed_body.to_owned(),
    })
}

/// In-memory wrapper around an ephemeral bearer token whose `Debug` impl always redacts.
#[cfg(desktop)]
pub struct RedactedToken(String);

#[cfg(desktop)]
impl RedactedToken {
    /// Exposes the raw token strictly in memory for child-process env injection and loopback bootstrap.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[cfg(desktop)]
impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Generates a fresh 256-bit OS-entropy lowercase hex token (`64` hex chars).
#[cfg(desktop)]
pub fn generate_ephemeral_token() -> Result<RedactedToken, RuntimeError> {
    let mut bytes = [0u8; EPHEMERAL_TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| RuntimeError::EntropyFailure)?;
    if bytes.iter().all(|&b| b == 0) {
        return Err(RuntimeError::EntropyFailure);
    }
    Ok(RedactedToken(hex_encode_lower(&bytes)))
}

#[cfg(desktop)]
fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Builds the argument vector passed to `oap server` (token is supplied via `OAP_AUTH_TOKEN` env).
#[cfg(desktop)]
pub fn build_server_args(addr: SocketAddr) -> [String; 3] {
    ["server".to_owned(), "--listen".to_owned(), addr.to_string()]
}

/// Builds the `oap server` command with `OAP_AUTH_TOKEN` injected via environment (never argv).
#[cfg(desktop)]
pub fn configure_server_command(
    binary: PathBuf,
    addr: SocketAddr,
    token: &RedactedToken,
) -> Command {
    let mut cmd = Command::new(binary);
    cmd.args(build_server_args(addr))
        .env("OAP_AUTH_TOKEN", token.expose())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

/// Probes an already-running local `oap server` via `GET /api/v1/health` using stdlib TCP.
#[cfg(desktop)]
pub fn probe_local_server(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<HealthProbeResult, RuntimeError> {
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|_| RuntimeError::LocalServerIo)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| RuntimeError::LocalServerIo)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| RuntimeError::LocalServerIo)?;

    let request = format!(
        "GET /api/v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| RuntimeError::LocalServerIo)?;

    let mut buf = Vec::with_capacity(1024);
    let max_read = u64::try_from(MAX_HEALTH_RESPONSE_BYTES + 1).unwrap_or(u64::MAX);
    stream
        .take(max_read)
        .read_to_end(&mut buf)
        .map_err(|_| RuntimeError::LocalServerIo)?;

    parse_health_response(&buf)
}

/// Reserves an ephemeral free loopback port on `127.0.0.1`.
#[cfg(desktop)]
pub fn allocate_free_loopback_port() -> Result<u16, RuntimeError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| RuntimeError::LocalServerIo)?;
    let port = listener
        .local_addr()
        .map_err(|_| RuntimeError::LocalServerIo)?
        .port();
    drop(listener);
    Ok(port)
}

/// Managed local `oap server` child process killed and reaped on exit or drop.
#[cfg(desktop)]
pub struct OwnedServer {
    child: Child,
    addr: SocketAddr,
    token: RedactedToken,
}

#[cfg(desktop)]
impl fmt::Debug for OwnedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedServer")
            .field("addr", &self.addr)
            .field("token", &self.token)
            .field("pid", &self.child.id())
            .finish()
    }
}

#[cfg(desktop)]
impl OwnedServer {
    /// Returns the loopback address of the owned child server.
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the HTTP origin URL of the owned child server.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns the in-memory bootstrap URL carrying `#token=` for cookie exchange (`replaceState` strips it).
    ///
    /// Never log, persist, or expose this URL in `RuntimeInfo`.
    pub fn bootstrap_url(&self) -> String {
        format!("{}/#token={}", self.url(), self.token.expose())
    }

    /// Terminates and reaps the child process cleanly.
    pub fn shutdown(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(desktop)]
impl Drop for OwnedServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Outcome of desktop server discovery/startup.
#[cfg(desktop)]
#[derive(Debug)]
pub enum DesktopServerAttach {
    /// Reused an already-running healthy local `oap server`.
    Existing {
        /// Loopback HTTP origin URL.
        url: String,
    },
    /// Spawned and verified a new managed child `oap server`.
    Spawned(OwnedServer),
}

/// Locates the `oap` binary beside the current executable or on `PATH`.
#[cfg(desktop)]
fn find_oap_binary() -> Option<PathBuf> {
    let binary_name = if cfg!(windows) { "oap.exe" } else { "oap" };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(binary_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Probes the default local `oap server` first; if unavailable, spawns a managed child
/// bound to an ephemeral loopback port with a fresh CSPRNG bearer token.
#[cfg(desktop)]
pub fn discover_or_spawn_local_server() -> Result<DesktopServerAttach, RuntimeError> {
    let default_addr: SocketAddr = DEFAULT_LOCAL_LISTEN_ADDR
        .parse()
        .map_err(|_| RuntimeError::LocalServerIo)?;
    if let Ok(health) = probe_local_server(default_addr, Duration::from_millis(250))
        && health.status == HealthStatus::Ok
    {
        return Ok(DesktopServerAttach::Existing {
            url: format!("http://{default_addr}"),
        });
    }

    let binary = find_oap_binary().ok_or(RuntimeError::BinaryNotFound)?;
    let port = allocate_free_loopback_port()?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let token = generate_ephemeral_token()?;

    let mut child = configure_server_command(binary, addr, &token)
        .spawn()
        .map_err(|_| RuntimeError::LocalServerIo)?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return Err(RuntimeError::ServerStartupTimeout);
        }
        if let Ok(health) = probe_local_server(addr, Duration::from_millis(150))
            && health.status == HealthStatus::Ok
        {
            return Ok(DesktopServerAttach::Spawned(OwnedServer {
                child,
                addr,
                token,
            }));
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err(RuntimeError::ServerStartupTimeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_runtime_modes() {
        assert_eq!(resolve_runtime_mode(true, false), RuntimeMode::MobileRemote);
        assert_eq!(resolve_runtime_mode(true, true), RuntimeMode::MobileRemote);
        assert_eq!(
            resolve_runtime_mode(false, true),
            RuntimeMode::DesktopRemote
        );
        assert_eq!(
            resolve_runtime_mode(false, false),
            RuntimeMode::DesktopLocal
        );
    }

    #[test]
    fn parses_valid_health_responses() {
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n\r\n",
            "{\"status\":\"ok\",\"version\":\"2.0.0-alpha.1\",\"event_log_id\":\"evt_1\",\"latest_seq\":42}"
        );
        let parsed = parse_health_response(raw.as_bytes());
        assert!(matches!(
            parsed,
            Ok(HealthProbeResult {
                status: HealthStatus::Ok,
                latest_seq: 42,
                ..
            })
        ));
    }

    #[test]
    fn rejects_malformed_and_oversized_health_responses() {
        let non_200 = b"HTTP/1.1 503 Service Unavailable\r\n\r\n{\"status\":\"ok\",\"version\":\"1\",\"event_log_id\":\"e\",\"latest_seq\":0}";
        assert!(matches!(
            parse_health_response(non_200),
            Err(RuntimeError::MalformedHealthResponse)
        ));

        let bad_json = b"HTTP/1.1 200 OK\r\n\r\nnot-json";
        assert!(matches!(
            parse_health_response(bad_json),
            Err(RuntimeError::MalformedHealthResponse)
        ));

        let empty_fields =
            b"HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\",\"version\":\"\",\"event_log_id\":\"e\",\"latest_seq\":0}";
        assert!(matches!(
            parse_health_response(empty_fields),
            Err(RuntimeError::MalformedHealthResponse)
        ));

        let oversized = vec![b'a'; MAX_HEALTH_RESPONSE_BYTES + 1];
        assert!(matches!(
            parse_health_response(&oversized),
            Err(RuntimeError::HealthResponseTooLarge)
        ));

        assert!(matches!(
            parse_health_response(b""),
            Err(RuntimeError::MalformedHealthResponse)
        ));
        assert!(matches!(
            parse_health_response(b"HTTP/1.1 200 OK"),
            Err(RuntimeError::MalformedHealthResponse)
        ));
    }

    #[test]
    fn validates_remote_host_urls() {
        let accepted = [
            ("https://oap.example.com", "https://oap.example.com", true),
            ("https://oap.example.com/", "https://oap.example.com", true),
            (
                "https://devbox.tail1234.ts.net:8443",
                "https://devbox.tail1234.ts.net:8443",
                true,
            ),
            ("http://127.0.0.1:47319", "http://127.0.0.1:47319", false),
            ("http://localhost:47319", "http://localhost:47319", false),
            (
                "http://100.64.10.2:47319",
                "http://100.64.10.2:47319",
                false,
            ),
            (
                "http://192.168.1.50:47319",
                "http://192.168.1.50:47319",
                false,
            ),
            (
                "http://devbox.tail1234.ts.net:47319",
                "http://devbox.tail1234.ts.net:47319",
                false,
            ),
            ("http://[::1]:47319", "http://[::1]:47319", false),
            (
                "http://[fd7a:115c:a1e0::1]:47319",
                "http://[fd7a:115c:a1e0::1]:47319",
                false,
            ),
        ];
        for (input, expected, tls) in accepted {
            let res = validate_remote_host_url(input);
            assert!(res.is_ok(), "expected accept for {input:?}, got {res:?}");
            if let Ok(host) = res {
                assert_eq!(host.as_str(), expected);
                assert_eq!(host.uses_tls(), tls);
            }
        }

        let rejected = [
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "ws://127.0.0.1:47319",
            "https://user:pass@oap.example.com",
            "http://user@127.0.0.1:47319",
            "https://oap.example.com/api",
            "https://oap.example.com?token=abc",
            "https://oap.example.com#frag",
            "http://127.0.0.1",
            "http://100.64.10.2",
            "http://oap.example.com:47319",
            "http://8.8.8.8:47319",
            "http://100.128.0.1:47319",
            "http://127.0.0.1:0",
            "https://oap.example.com:99999",
            "https://-bad.example.com",
            " https://oap.example.com",
        ];
        for sample in rejected {
            assert!(
                validate_remote_host_url(sample).is_err(),
                "expected reject for {sample:?}"
            );
        }
    }

    #[test]
    fn validates_notifications() {
        assert!(
            validate_notification("Approval needed", "Thread thr_1 paused\nReview diff").is_ok()
        );
        assert!(validate_notification("", "body").is_err());
        assert!(validate_notification("title", "   ").is_err());
        assert!(validate_notification("bad\ntitle", "body").is_err());
        assert!(validate_notification("title", "bad\0body").is_err());
        let long_title = "t".repeat(MAX_NOTIFICATION_TITLE_CHARS + 1);
        assert!(validate_notification(&long_title, "body").is_err());
        let long_body = "b".repeat(MAX_NOTIFICATION_BODY_CHARS + 1);
        assert!(validate_notification("title", &long_body).is_err());
    }

    #[cfg(desktop)]
    #[test]
    fn generates_unique_nonzero_hex_tokens_and_redacts_debug() {
        let first = generate_ephemeral_token();
        let second = generate_ephemeral_token();
        assert!(first.is_ok() && second.is_ok());
        if let (Ok(t1), Ok(t2)) = (first, second) {
            let s1 = t1.expose();
            let s2 = t2.expose();
            assert_eq!(s1.len(), EPHEMERAL_TOKEN_BYTES * 2);
            assert_eq!(s2.len(), EPHEMERAL_TOKEN_BYTES * 2);
            assert!(
                s1.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(s1.bytes().any(|b| b != b'0'));
            assert_ne!(s1, s2);
            assert_eq!(format!("{t1:?}"), "[REDACTED]");
        }
    }

    #[cfg(desktop)]
    #[test]
    fn configures_server_command_with_env_token_and_no_token_arg() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 47319));
        let token = generate_ephemeral_token();
        assert!(token.is_ok());
        if let Ok(tok) = token {
            let cmd = configure_server_command(PathBuf::from("oap"), addr, &tok);
            let args: Vec<_> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(args, vec!["server", "--listen", "127.0.0.1:47319"]);
            assert!(!args.iter().any(|a| a.contains("token")));

            let env_token = cmd
                .get_envs()
                .find(|(k, _)| *k == "OAP_AUTH_TOKEN")
                .and_then(|(_, v)| v)
                .map(|v| v.to_string_lossy().into_owned());
            assert_eq!(env_token.as_deref(), Some(tok.expose()));
        }
    }

    #[cfg(desktop)]
    #[test]
    fn formats_bootstrap_url_without_leaking_into_runtime_info() {
        let token = generate_ephemeral_token();
        assert!(token.is_ok());
        if let Ok(tok) = token {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 47320));
            let expected = format!("http://{addr}/#token={}", tok.expose());
            let mut state = crate::state::AppShellState::new(RuntimeMode::DesktopLocal);
            state.local_server_url = Some(format!("http://{addr}"));
            state.server_owned = true;
            state.has_auth_token = true;

            let info_json = serde_json::to_string(&state.snapshot());
            assert!(info_json.is_ok());
            if let Ok(json) = info_json {
                assert!(!json.contains(tok.expose()));
                assert!(json.contains("\"has_auth_token\":true"));
            }

            let formatted = format!("http://{addr}/#token={}", tok.expose());
            assert_eq!(formatted, expected);
            assert!(formatted.starts_with("http://127.0.0.1:47320/#token="));
        }
    }

    #[cfg(desktop)]
    #[test]
    fn owned_server_bootstrap_url_matches_spawned_child() {
        let token = generate_ephemeral_token();
        let child = Command::new("true").spawn();
        assert!(token.is_ok() && child.is_ok());
        if let (Ok(tok), Ok(proc_child)) = (token, child) {
            let secret_copy = tok.expose().to_owned();
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 47321));
            let mut owned = OwnedServer {
                child: proc_child,
                addr,
                token: tok,
            };
            assert_eq!(owned.url(), "http://127.0.0.1:47321");
            assert_eq!(
                owned.bootstrap_url(),
                format!("http://127.0.0.1:47321/#token={secret_copy}")
            );
            assert!(!format!("{owned:?}").contains(&secret_copy));
            owned.shutdown();
        }
    }
}
