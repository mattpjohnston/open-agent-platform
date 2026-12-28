//! Constant-time authentication, anti-DNS-rebinding `Host` and anti-CSWSH `Origin` validation,
//! strict CSP headers, honey-token canary generation, and linear-time `SecretBackstop` +
//! streaming overlap redaction.

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

use axum::http::header::{self, HeaderMap};
use data_encoding::HEXLOWER;
use regex::Regex;
use regex::bytes::Regex as BytesRegex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Strict Content-Security-Policy applied to HTML and static assets served from `web/dist`.
pub const STRICT_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// Name of the `HttpOnly; SameSite=Strict` session cookie set by `POST /api/v1/auth/exchange`.
pub const AUTH_COOKIE_NAME: &str = "oap_session";

/// Generates a per-server 256-bit HMAC signing key for session cookies using OS entropy.
pub fn generate_session_cookie_key() -> Result<[u8; 32], getrandom::Error> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key)?;
    Ok(key)
}

/// Computes an RFC 2104 HMAC-SHA256 lowercase hex tag (zero external HMAC crate).
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    HEXLOWER.encode(&outer.finalize())
}

/// Computes the deterministic session cookie HMAC tag bound to this server instance and token.
pub fn compute_session_cookie_tag(session_key: &[u8; 32], auth_token: &str) -> String {
    let mut msg = Vec::with_capacity(16 + auth_token.len());
    msg.extend_from_slice(b"oap-session-v1:\0");
    msg.extend_from_slice(auth_token.as_bytes());
    hmac_sha256_hex(session_key, &msg)
}

/// Verifies `Cookie: oap_session=<tag>` in constant time against `expected_tag`.
pub fn verify_session_cookie(headers: &HeaderMap, expected_tag: &str) -> bool {
    if expected_tag.is_empty() {
        return false;
    }
    let expected_digest = Sha256::digest(expected_tag.as_bytes());
    for raw_val in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = raw_val.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some((name, value)) = trimmed.split_once('=')
                && name.trim() == AUTH_COOKIE_NAME
            {
                let candidate_digest = Sha256::digest(value.trim().as_bytes());
                if bool::from(
                    expected_digest
                        .as_slice()
                        .ct_eq(candidate_digest.as_slice()),
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Formats the `Set-Cookie` header value establishing an authenticated browser session.
pub fn format_session_cookie(tag: &str, secure: bool) -> String {
    if secure {
        format!("{AUTH_COOKIE_NAME}={tag}; HttpOnly; SameSite=Strict; Path=/; Secure")
    } else {
        format!("{AUTH_COOKIE_NAME}={tag}; HttpOnly; SameSite=Strict; Path=/")
    }
}

/// Formats the `Set-Cookie` header value clearing the authenticated browser session cookie.
pub fn format_clear_session_cookie(secure: bool) -> String {
    if secure {
        format!("{AUTH_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure")
    } else {
        format!("{AUTH_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

/// Detects whether the client reached the server over HTTPS (via `X-Forwarded-Proto`).
pub fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(',')
                .next()
                .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
        })
}

/// Overlap tail retained across streaming chunks for split-prefix detection (bytes).
const STREAM_OVERLAP_BYTES: usize = 96;

/// Backward scan window across trailing token characters (`[A-Za-z0-9_-]` / Bearer bytes) so
/// long tokens (e.g. 140+ byte `sk-...-...` split right after `-`) are held intact.
const LONG_TOKEN_SCAN_BYTES: usize = 512;

/// Overlap tail retained inside an open PEM private-key block so split `-----END ... PRIVATE KEY-----`
/// markers are detected without retaining key body material.
const PEM_END_OVERLAP_BYTES: usize = 64;

/// Maximum bytes held in memory while a single uninterrupted secret token spans consecutive chunks.
const MAX_ACTIVE_TOKEN_HOLD_BYTES: usize = 4096;

/// Constant-time bearer token verification hashing both inputs with SHA-256 before `ct_eq`
/// so neither content nor length leaks via timing.
pub fn verify_bearer_token(expected: &str, candidate: &str) -> bool {
    if expected.is_empty() || candidate.is_empty() {
        return false;
    }
    let expected_digest = Sha256::digest(expected.as_bytes());
    let candidate_digest = Sha256::digest(candidate.as_bytes());
    bool::from(
        expected_digest
            .as_slice()
            .ct_eq(candidate_digest.as_slice()),
    )
}

/// Generates a fresh per-session random honey-token canary (`oap_canary_<32hex>`) from OS entropy.
pub fn generate_canary_token() -> Result<String, getrandom::Error> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy)?;
    Ok(format!("oap_canary_{}", HEXLOWER.encode(&entropy)))
}

/// Validates the HTTP `Host` header against the exact live `bound_addr` (including bound port)
/// and optional explicit `allowed_hosts` allowlist, rejecting missing, duplicate, or DNS-rebound
/// hosts fail-closed.
pub fn validate_host_header(
    headers: &HeaderMap,
    bound_addr: SocketAddr,
    allowed_hosts: &[String],
) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(first) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '?' | '#'))
    {
        return false;
    }
    let candidate = trimmed.to_ascii_lowercase();
    let port = bound_addr.port();

    if bound_addr.ip().is_loopback() {
        if candidate == format!("127.0.0.1:{port}")
            || candidate == format!("localhost:{port}")
            || candidate == format!("[::1]:{port}")
        {
            return true;
        }
        if port == 80 && matches!(candidate.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return true;
        }
    } else {
        let exact = format_host_port(bound_addr.ip(), port);
        if candidate == exact {
            return true;
        }
        if port == 80 && candidate == format_host_only(bound_addr.ip()) {
            return true;
        }
    }

    allowed_hosts.iter().any(|entry| {
        let norm = entry.trim().to_ascii_lowercase();
        !norm.is_empty() && norm == candidate
    })
}

/// Validates the optional HTTP `Origin` header on `GET /ws` BEFORE upgrading to block CSWSH and
/// DNS-rebinding attacks.
///
/// - Missing `Origin` is permitted for native CLI/desktop clients (which still must pass
///   [`validate_host_header`]).
/// - Present `Origin` MUST match an allowlisted loopback origin (`http://127.0.0.1:<port>`,
///   `http://localhost:<port>`, `http://[::1]:<port>` for loopback binds; or the bound IP for
///   non-loopback binds) or an explicitly configured `allowed_origins` entry (case-insensitive
///   scheme/host, exact port).
/// - `Origin: null`, duplicate `Origin` headers, or unallowlisted origins are always rejected.
pub fn validate_ws_origin_header(
    headers: &HeaderMap,
    bound_addr: SocketAddr,
    allowed_origins: &[String],
) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(first) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some(candidate) = normalize_origin(trimmed) else {
        return false;
    };

    let port = bound_addr.port();
    if bound_addr.ip().is_loopback() {
        if candidate == format!("http://127.0.0.1:{port}")
            || candidate == format!("http://localhost:{port}")
            || candidate == format!("http://[::1]:{port}")
        {
            return true;
        }
        if port == 80
            && matches!(
                candidate.as_str(),
                "http://127.0.0.1" | "http://localhost" | "http://[::1]"
            )
        {
            return true;
        }
    } else {
        let hp = format_host_port(bound_addr.ip(), port);
        if candidate == format!("http://{hp}") || candidate == format!("https://{hp}") {
            return true;
        }
        let host_only = format_host_only(bound_addr.ip());
        if (port == 80 && candidate == format!("http://{host_only}"))
            || (port == 443 && candidate == format!("https://{host_only}"))
        {
            return true;
        }
    }

    allowed_origins.iter().any(|entry| {
        normalize_origin(entry.trim().trim_end_matches('/')).is_some_and(|norm| norm == candidate)
    })
}

fn format_host_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn format_host_only(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn normalize_origin(raw: &str) -> Option<String> {
    let (scheme_raw, authority) = raw.split_once("://")?;
    if scheme_raw.is_empty()
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return None;
    }

    let scheme = scheme_raw.to_ascii_lowercase();
    let (host_part, port_part) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            (host, None)
        } else {
            let port_str = rest.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            (host, Some(port))
        }
    } else if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        (host, Some(port))
    } else {
        (authority, None)
    };

    if host_part.is_empty() {
        return None;
    }
    let host = host_part.to_ascii_lowercase();
    Some(match port_part {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Outcome of inspecting harness, tool, or diff text through [`SecretBackstop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Input contained neither secret patterns nor honey-token canaries.
    Clean,
    /// Input contained an ordinary secret pattern that was scrubbed without echoing raw values.
    Redacted {
        /// Scrubbed text with secret matches replaced by `[REDACTED]`.
        scrubbed: String,
        /// Value-free machine-readable reason code.
        reason_code: &'static str,
    },
    /// Input contained a honey-token canary; execution MUST fail closed immediately.
    CanaryBlocked {
        /// Value-free machine-readable reason code.
        reason_code: &'static str,
    },
}

/// Outcome of feeding a chunk or flushing [`StreamingSecretBackstop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamScanOutcome {
    /// No secret or canary matched; emit safe prefix bytes (may be empty if tail held back).
    Clean {
        /// Safe scrubbed UTF-8 bytes ready for persistence/broadcast.
        emit: String,
    },
    /// At least one ordinary secret or PEM private key block was scrubbed.
    Redacted {
        /// Safe scrubbed UTF-8 bytes ready for persistence/broadcast.
        emit: String,
        /// Value-free machine-readable reason code.
        reason_code: &'static str,
    },
    /// Input contained a honey-token canary; caller MUST abort execution fail-closed immediately.
    CanaryBlocked {
        /// Value-free machine-readable reason code.
        reason_code: &'static str,
    },
}

#[derive(Debug)]
struct TokenPattern {
    code: &'static str,
    regex: Regex,
    word_boundary_start: bool,
}

/// Fixed-format regex matching any OAP honey-token canary (`oap_canary_<32 lowercase hex>`),
/// catching leaked canaries even inside JSON-escaped text (e.g. `"\noap_canary_..."`) and after
/// harness/mode switches or server restarts.
const CANARY_FORMAT_PATTERN: &str = r"oap_canary_[0-9a-f]{32}";

fn canary_bytes_regex() -> Option<&'static BytesRegex> {
    static RE: OnceLock<Option<BytesRegex>> = OnceLock::new();
    RE.get_or_init(|| BytesRegex::new(CANARY_FORMAT_PATTERN).ok())
        .as_ref()
}

fn bytes_contain_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Scans arbitrary raw bytes (including binary blobs containing `\0` null bytes or non-UTF-8
/// sequences) for either any active session canary in `active_canaries` OR the fixed OAP canary
/// format (`oap_canary_<32 lowercase hex>`).
pub fn scan_bytes_for_canary(bytes: &[u8], active_canaries: &[String]) -> Option<&'static str> {
    for canary in active_canaries {
        if !canary.is_empty() && bytes_contain_subslice(bytes, canary.as_bytes()) {
            return Some("canary_exfiltration");
        }
    }
    if canary_bytes_regex().is_some_and(|re| re.is_match(bytes)) {
        return Some("canary_exfiltration");
    }
    None
}

/// Linear-time (`O(n)`) finite-automaton secret scanner and honey-token canary guard.
#[derive(Debug)]
pub struct SecretBackstop {
    canary_format_re: Option<Regex>,
    canary_bytes_re: Option<BytesRegex>,
    pem_begin_re: Option<Regex>,
    pem_end_re: Option<Regex>,
    token_patterns: Vec<TokenPattern>,
}

impl Default for SecretBackstop {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretBackstop {
    /// Compiles linear-time secret detection patterns using Rust's finite-automaton `regex` engine.
    pub fn new() -> Self {
        let canary_format_re = Regex::new(CANARY_FORMAT_PATTERN).ok();
        let canary_bytes_re = BytesRegex::new(CANARY_FORMAT_PATTERN).ok();
        let pem_begin_re = Regex::new(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----").ok();
        let pem_end_re = Regex::new(r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----").ok();
        let defs: [(&'static str, &str, bool); 5] = [
            ("github_pat", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b", true),
            (
                "github_fine_grained_pat",
                r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
                true,
            ),
            ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", true),
            ("api_secret_token", r"\bsk-[A-Za-z0-9_-]{20,}\b", true),
            (
                "bearer_credential",
                r"Bearer\s+[A-Za-z0-9._~+/=-]{24,}",
                false,
            ),
        ];
        let mut token_patterns = Vec::with_capacity(defs.len());
        for (code, expr, word_boundary_start) in defs {
            if let Ok(regex) = Regex::new(expr) {
                token_patterns.push(TokenPattern {
                    code,
                    regex,
                    word_boundary_start,
                });
            }
        }
        Self {
            canary_format_re,
            canary_bytes_re,
            pem_begin_re,
            pem_end_re,
            token_patterns,
        }
    }

    /// Scans raw bytes (handling `\0` null bytes and non-UTF-8 payloads) for active session
    /// canaries or the fixed `oap_canary_<32hex>` format.
    pub fn scan_bytes_for_canary(
        &self,
        bytes: &[u8],
        active_canaries: &[String],
    ) -> Option<&'static str> {
        for canary in active_canaries {
            if !canary.is_empty() && bytes_contain_subslice(bytes, canary.as_bytes()) {
                return Some("canary_exfiltration");
            }
        }
        if self
            .canary_bytes_re
            .as_ref()
            .is_some_and(|re| re.is_match(bytes))
        {
            return Some("canary_exfiltration");
        }
        None
    }

    fn contains_canary_format(&self, text: &str) -> bool {
        self.canary_format_re
            .as_ref()
            .is_some_and(|re| re.is_match(text))
    }

    /// Scans `text` for honey-token canaries first (fail-closed), full PEM private key blocks
    /// (PKCS#8 and labeled variants, terminated or unterminated), and token patterns.
    pub fn scan(&self, text: &str, canary: Option<&str>) -> ScanOutcome {
        self.scan_with_leading_word(text, canary, false)
    }

    fn scan_with_leading_word(
        &self,
        text: &str,
        canary: Option<&str>,
        prev_ended_word: bool,
    ) -> ScanOutcome {
        if let Some(token) = canary
            && !token.is_empty()
            && text.contains(token)
        {
            return ScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration",
            };
        }
        if self.contains_canary_format(text) {
            return ScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration",
            };
        }

        let (after_pem, pem_hit) = self.scrub_pem_blocks(text);
        let base = after_pem.as_deref().unwrap_or(text);
        let (after_tokens, token_code) = self.scrub_token_patterns(base, prev_ended_word);

        let matched_code = if pem_hit {
            Some("private_key_block")
        } else {
            token_code
        };

        match (after_tokens.or(after_pem), matched_code) {
            (Some(scrubbed), Some(reason_code)) => ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            },
            _ => ScanOutcome::Clean,
        }
    }

    fn scrub_pem_blocks(&self, text: &str) -> (Option<String>, bool) {
        let Some(ref begin_re) = self.pem_begin_re else {
            return (None, false);
        };
        let Some(first) = begin_re.find(text) else {
            return (None, false);
        };

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut current = Some(first);

        while let Some(begin_m) = current {
            out.push_str(&text[cursor..begin_m.start()]);
            out.push_str("[REDACTED]");
            if let Some(ref end_re) = self.pem_end_re
                && let Some(end_m) = end_re.find_at(text, begin_m.end())
            {
                cursor = end_m.end();
                current = begin_re.find_at(text, cursor);
            } else {
                cursor = text.len();
                break;
            }
        }
        if cursor < text.len() {
            out.push_str(&text[cursor..]);
        }
        (Some(out), true)
    }

    fn scrub_token_patterns(
        &self,
        text: &str,
        prev_ended_word: bool,
    ) -> (Option<String>, Option<&'static str>) {
        let mut scrubbed: Option<String> = None;
        let mut matched_code: Option<&'static str> = None;

        for pat in &self.token_patterns {
            let current = scrubbed.as_deref().unwrap_or(text);
            let mut replaced = String::new();
            let mut last = 0usize;
            let mut hit = false;

            for m in pat.regex.find_iter(current) {
                if pat.word_boundary_start && m.start() == 0 && prev_ended_word {
                    continue;
                }
                hit = true;
                replaced.push_str(&current[last..m.start()]);
                replaced.push_str("[REDACTED]");
                last = m.end();
            }

            if hit {
                replaced.push_str(&current[last..]);
                matched_code.get_or_insert(pat.code);
                scrubbed = Some(replaced);
            }
        }

        (scrubbed, matched_code)
    }

    fn find_earliest_trailing_token_match(
        &self,
        text: &str,
        prev_ended_word: bool,
    ) -> Option<usize> {
        let mut earliest: Option<usize> = None;
        for pat in &self.token_patterns {
            for m in pat.regex.find_iter(text) {
                if pat.word_boundary_start && m.start() == 0 && prev_ended_word {
                    continue;
                }
                if m.end() == text.len() {
                    earliest = Some(earliest.map_or(m.start(), |e| e.min(m.start())));
                }
            }
        }
        earliest
    }
}

/// Stateful streaming scanner maintaining a safe UTF-8 overlap tail and open-PEM-block state
/// across delta chunks so neither split tokens/canaries nor multi-chunk PEM bodies escape.
#[derive(Debug, Clone)]
pub struct StreamingSecretBackstop {
    pending: String,
    in_pem_block: bool,
    prev_ended_word: bool,
    synthetic_prefix_len: usize,
    canary: Option<String>,
}

impl StreamingSecretBackstop {
    /// Creates a new per-stream backstop optionally armed with a session honey-token canary.
    pub const fn new(canary: Option<String>) -> Self {
        Self {
            pending: String::new(),
            in_pem_block: false,
            prev_ended_word: false,
            synthetic_prefix_len: 0,
            canary,
        }
    }

    /// Creates a successor scanner seeded with 0..=4 already-emitted trailing `'-'` bytes so a
    /// PEM header split across a soft tool boundary still redacts without duplicating dashes.
    pub fn with_carried_pem_dashes(canary: Option<String>, carried_dashes: usize) -> Self {
        let d = carried_dashes.min(4);
        Self {
            pending: "-".repeat(d),
            in_pem_block: false,
            prev_ended_word: false,
            synthetic_prefix_len: d,
            canary,
        }
    }

    /// Returns the number of trailing `'-'` bytes (0..=4) to carry into a successor scanner
    /// after a soft flush boundary (e.g. a tool call) so a PEM header split across a tool
    /// boundary (`---` + tool + `--BEGIN PRIVATE KEY-----`) still redacts without delaying
    /// ordinary prose ending in `-` / `--` / `---`.
    pub fn trailing_pem_dashes_for_carry(&self) -> usize {
        if self.in_pem_block {
            return 0;
        }
        self.pending
            .bytes()
            .rev()
            .take_while(|&b| b == b'-')
            .count()
            .min(4)
    }

    /// Feeds the next streaming chunk and returns scrubbed safe bytes ready to emit immediately.
    pub fn push(&mut self, backstop: &SecretBackstop, chunk: &str) -> StreamScanOutcome {
        if chunk.is_empty() {
            return StreamScanOutcome::Clean {
                emit: String::new(),
            };
        }
        self.pending.push_str(chunk);

        let exact_canary_hit = self
            .canary
            .as_deref()
            .is_some_and(|token| !token.is_empty() && self.pending.contains(token));
        if exact_canary_hit || backstop.contains_canary_format(&self.pending) {
            self.pending.clear();
            self.in_pem_block = false;
            self.prev_ended_word = false;
            self.synthetic_prefix_len = 0;
            return StreamScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration",
            };
        }

        let mut emitted = String::new();
        let mut redacted_reason: Option<&'static str> = None;

        loop {
            if self.in_pem_block {
                self.synthetic_prefix_len = 0;
                if let Some(ref end_re) = backstop.pem_end_re
                    && let Some(end_m) = end_re.find(&self.pending)
                {
                    self.pending.drain(..end_m.end());
                    self.in_pem_block = false;
                    self.prev_ended_word = false;
                    redacted_reason.get_or_insert("private_key_block");
                    continue;
                }
                trim_front_to_tail(&mut self.pending, PEM_END_OVERLAP_BYTES);
                break;
            }

            if let Some(ref begin_re) = backstop.pem_begin_re
                && let Some(begin_m) = begin_re.find(&self.pending)
            {
                let skip = begin_m.start().min(self.synthetic_prefix_len);
                let prefix = &self.pending[skip..begin_m.start()];
                let (prefix_scrubbed, prefix_reason) =
                    backstop.scrub_token_patterns(prefix, self.prev_ended_word);
                emitted.push_str(prefix_scrubbed.as_deref().unwrap_or(prefix));
                emitted.push_str("[REDACTED]");
                if let Some(code) = prefix_reason {
                    redacted_reason.get_or_insert(code);
                }
                redacted_reason.get_or_insert("private_key_block");
                self.synthetic_prefix_len = 0;

                if let Some(ref end_re) = backstop.pem_end_re
                    && let Some(end_m) = end_re.find_at(&self.pending, begin_m.end())
                {
                    self.pending.drain(..end_m.end());
                    self.prev_ended_word = false;
                    continue;
                }

                self.pending.drain(..begin_m.end());
                trim_front_to_tail(&mut self.pending, PEM_END_OVERLAP_BYTES);
                self.in_pem_block = true;
                self.prev_ended_word = false;
                break;
            }

            let hold_from = compute_holdback_start(
                &self.pending,
                self.prev_ended_word,
                self.canary.as_deref(),
                backstop,
            );
            if hold_from > 0 {
                let skip = hold_from.min(self.synthetic_prefix_len);
                let prefix = &self.pending[skip..hold_from];
                if !prefix.is_empty() {
                    let (prefix_scrubbed, prefix_reason) =
                        backstop.scrub_token_patterns(prefix, self.prev_ended_word);
                    let safe_prefix = prefix_scrubbed.as_deref().unwrap_or(prefix);
                    emitted.push_str(safe_prefix);
                    if let Some(code) = prefix_reason {
                        redacted_reason.get_or_insert(code);
                    }
                    self.prev_ended_word = safe_prefix
                        .as_bytes()
                        .last()
                        .is_some_and(|&b| is_word_byte(b));
                }
                self.synthetic_prefix_len -= skip;
                self.pending.drain(..hold_from);
            }
            break;
        }

        match redacted_reason {
            Some(reason_code) => StreamScanOutcome::Redacted {
                emit: emitted,
                reason_code,
            },
            None => StreamScanOutcome::Clean { emit: emitted },
        }
    }

    /// Returns `true` when the scanner is inside an unclosed PEM private key block or holding
    /// an incomplete PEM header prefix so concurrent tool boundaries never break PEM redaction.
    pub fn has_open_pem_state(&self) -> bool {
        const BEGIN: &str = "-----BEGIN";
        self.in_pem_block
            || self.pending.contains(BEGIN)
            || (5..BEGIN.len()).any(|n| self.pending.ends_with(&BEGIN[..n]))
    }

    /// Flushes any buffered tail bytes cleanly at turn end or message boundary.
    pub fn flush(&mut self, backstop: &SecretBackstop) -> StreamScanOutcome {
        if self.in_pem_block {
            let canary_hit = self
                .canary
                .as_deref()
                .is_some_and(|tok| !tok.is_empty() && self.pending.contains(tok))
                || backstop.contains_canary_format(&self.pending);
            self.pending.clear();
            self.in_pem_block = false;
            self.prev_ended_word = false;
            self.synthetic_prefix_len = 0;
            if canary_hit {
                return StreamScanOutcome::CanaryBlocked {
                    reason_code: "canary_exfiltration",
                };
            }
            return StreamScanOutcome::Clean {
                emit: String::new(),
            };
        }

        if self.pending.is_empty() {
            self.prev_ended_word = false;
            self.synthetic_prefix_len = 0;
            return StreamScanOutcome::Clean {
                emit: String::new(),
            };
        }

        let rem_full = std::mem::take(&mut self.pending);
        let skip = rem_full.len().min(self.synthetic_prefix_len);
        self.synthetic_prefix_len = 0;
        let prev_word = self.prev_ended_word;
        self.prev_ended_word = false;
        let rem = rem_full[skip..].to_owned();
        if rem.is_empty() {
            return StreamScanOutcome::Clean {
                emit: String::new(),
            };
        }

        match backstop.scan_with_leading_word(&rem, self.canary.as_deref(), prev_word) {
            ScanOutcome::Clean => StreamScanOutcome::Clean { emit: rem },
            ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            } => StreamScanOutcome::Redacted {
                emit: scrubbed,
                reason_code,
            },
            ScanOutcome::CanaryBlocked { reason_code } => {
                StreamScanOutcome::CanaryBlocked { reason_code }
            }
        }
    }
}

fn compute_holdback_start(
    pending: &str,
    prev_ended_word: bool,
    canary: Option<&str>,
    backstop: &SecretBackstop,
) -> usize {
    let len = pending.len();
    let mut hold_from = len;

    // 1. If a complete token match currently touches the end of `pending`, hold from its start
    //    so trailing characters arriving in the next chunk cannot escape past `[REDACTED]`.
    if let Some(m_start) = backstop.find_earliest_trailing_token_match(pending, prev_ended_word) {
        if len - m_start <= MAX_ACTIVE_TOKEN_HOLD_BYTES {
            hold_from = hold_from.min(m_start);
        } else {
            hold_from = hold_from.min(tail_start_char_boundary(pending, STREAM_OVERLAP_BYTES));
        }
    }

    let window_start = tail_start_char_boundary(pending, STREAM_OVERLAP_BYTES);

    // 2. Partial honey-token canary prefix at end of `pending`.
    if let Some(token) = canary
        && !token.is_empty()
    {
        for (idx, _) in pending[window_start..].char_indices() {
            let abs = window_start + idx;
            if token.starts_with(&pending[abs..]) {
                hold_from = hold_from.min(abs);
                break;
            }
        }
    }

    // 3. Partial PEM BEGIN marker (`-----BEGIN ... PRIVATE KEY-----`) at end of `pending`.
    if let Some(pos) = find_partial_pem_begin(pending, window_start) {
        hold_from = hold_from.min(pos);
    }

    // 4. Partial `Bearer <token>` prefix at end of `pending` (scanning back up to 512 bytes for long JWTs).
    let long_window_start = tail_start_char_boundary(pending, LONG_TOKEN_SCAN_BYTES);
    if let Some(pos) = find_partial_bearer(pending, long_window_start) {
        hold_from = hold_from.min(pos);
    }

    // 5. Partial word-boundary token prefixes (`gh[pousr]_...`, `github_pat_...`, `AKIA...`,
    //    `sk-...`), scanning backward across trailing `[A-Za-z0-9_-]` runs up to 512 bytes so a
    //    long `sk-...-...` token split right after `-` never leaks its tail.
    if let Some(pos) = find_partial_word_prefixed_secret(pending, prev_ended_word) {
        hold_from = hold_from.min(pos);
    }

    hold_from
}

fn find_partial_pem_begin(pending: &str, window_start: usize) -> Option<usize> {
    const PEM_PREFIX: &str = "-----BEGIN ";
    let window = &pending[window_start..];
    if let Some(rel_pos) = window.rfind(PEM_PREFIX) {
        let abs = window_start + rel_pos;
        let rest = &pending[abs + PEM_PREFIX.len()..];
        if rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
        {
            return Some(abs);
        }
    }
    for (idx, _) in window.char_indices() {
        let abs = window_start + idx;
        let suffix = &pending[abs..];
        if suffix.len() < PEM_PREFIX.len() && PEM_PREFIX.starts_with(suffix) {
            return Some(abs);
        }
    }
    None
}

fn find_partial_bearer(pending: &str, window_start: usize) -> Option<usize> {
    const BEARER: &str = "Bearer";
    let window = &pending[window_start..];
    if let Some(rel_pos) = window.rfind(BEARER) {
        let abs = window_start + rel_pos;
        let after = &pending[abs + BEARER.len()..];
        if after.is_empty() {
            return Some(abs);
        }
        let mut chars = after.chars();
        if chars.next().is_some_and(char::is_whitespace) {
            let trimmed_ws = after.trim_start_matches(char::is_whitespace);
            if trimmed_ws.bytes().all(is_bearer_token_byte) {
                return Some(abs);
            }
        }
    }
    for (idx, _) in window.char_indices() {
        let abs = window_start + idx;
        let suffix = &pending[abs..];
        if suffix.len() < BEARER.len() && BEARER.starts_with(suffix) {
            return Some(abs);
        }
    }
    None
}

fn find_partial_word_prefixed_secret(pending: &str, prev_ended_word: bool) -> Option<usize> {
    let bytes = pending.as_bytes();
    let scan_limit = tail_start_char_boundary(pending, LONG_TOKEN_SCAN_BYTES);
    let mut run_start = bytes.len();
    while run_start > scan_limit {
        let b = bytes[run_start - 1];
        if is_word_byte(b) || b == b'-' {
            run_start -= 1;
        } else {
            break;
        }
    }
    if run_start == bytes.len() {
        return None;
    }

    let window = &pending[run_start..];
    for (idx, _) in window.char_indices() {
        let abs = run_start + idx;
        let suffix = &pending[abs..];
        if is_oap_canary_prefix(suffix) {
            return Some(abs);
        }
        if !is_word_boundary_at(pending, abs, prev_ended_word) {
            continue;
        }
        if is_github_pat_prefix(suffix)
            || is_github_fine_grained_pat_prefix(suffix)
            || is_aws_key_prefix(suffix)
            || is_sk_token_prefix(suffix)
        {
            return Some(abs);
        }
    }
    None
}

fn is_oap_canary_prefix(s: &str) -> bool {
    const PREFIX: &str = "oap_canary_";
    if s.len() <= PREFIX.len() {
        return !s.is_empty() && PREFIX.starts_with(s);
    }
    s.starts_with(PREFIX)
        && s.len() <= PREFIX.len() + 32
        && s.as_bytes()[PREFIX.len()..]
            .iter()
            .all(|&c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_github_fine_grained_pat_prefix(s: &str) -> bool {
    const PREFIX: &str = "github_pat_";
    if s.len() <= PREFIX.len() {
        return !s.is_empty() && PREFIX.starts_with(s);
    }
    s.starts_with(PREFIX)
        && s.as_bytes()[PREFIX.len()..]
            .iter()
            .all(|&c| is_word_byte(c))
}

fn is_github_pat_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        0 => false,
        1 => b[0] == b'g',
        2 => b == b"gh",
        3 => b[0] == b'g' && b[1] == b'h' && matches!(b[2], b'p' | b'o' | b'u' | b's' | b'r'),
        _ => {
            b[0] == b'g'
                && b[1] == b'h'
                && matches!(b[2], b'p' | b'o' | b'u' | b's' | b'r')
                && b[3] == b'_'
                && b[4..].iter().all(|&c| is_word_byte(c))
        }
    }
}

fn is_aws_key_prefix(s: &str) -> bool {
    if s.len() <= 4 {
        return !s.is_empty() && "AKIA".starts_with(s);
    }
    s.starts_with("AKIA")
        && s.len() <= 20
        && s.as_bytes()[4..]
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn is_sk_token_prefix(s: &str) -> bool {
    if s.len() <= 3 {
        return !s.is_empty() && "sk-".starts_with(s);
    }
    s.starts_with("sk-")
        && s.as_bytes()[3..]
            .iter()
            .all(|&c| is_word_byte(c) || c == b'-')
}

const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_word_boundary_at(text: &str, idx: usize, prev_ended_word: bool) -> bool {
    if idx == 0 {
        !prev_ended_word
    } else {
        text.as_bytes()
            .get(idx.saturating_sub(1))
            .is_none_or(|&b| !is_word_byte(b))
    }
}

fn tail_start_char_boundary(text: &str, max_tail_bytes: usize) -> usize {
    if text.len() <= max_tail_bytes {
        return 0;
    }
    let mut start = text.len() - max_tail_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    start
}

fn trim_front_to_tail(buf: &mut String, max_tail_bytes: usize) {
    let start = tail_start_char_boundary(buf, max_tail_bytes);
    if start > 0 {
        buf.drain(..start);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use axum::http::header::{HOST, HeaderMap, HeaderValue, ORIGIN};

    use super::*;

    #[test]
    fn host_and_origin_validation_blocks_dns_rebinding_and_cswsh() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47319);

        // Missing Host -> rejected
        let empty = HeaderMap::new();
        assert!(!validate_host_header(&empty, addr, &[]));

        // Valid loopback Hosts
        for good_host in ["127.0.0.1:47319", "LOCALHOST:47319", "[::1]:47319"] {
            let mut h = HeaderMap::new();
            h.insert(HOST, HeaderValue::from_str(good_host).unwrap());
            assert!(
                validate_host_header(&h, addr, &[]),
                "expected {good_host} valid"
            );
        }

        // Wrong port or DNS-rebound Host -> rejected
        for bad_host in ["127.0.0.1:4173", "evil.test:47319", "localhost"] {
            let mut h = HeaderMap::new();
            h.insert(HOST, HeaderValue::from_str(bad_host).unwrap());
            assert!(
                !validate_host_header(&h, addr, &[]),
                "expected {bad_host} rejected"
            );
        }

        // Missing Origin allowed for native CLI/Tauri clients
        assert!(validate_ws_origin_header(&empty, addr, &[]));

        // Valid loopback Origins
        for good_origin in [
            "http://127.0.0.1:47319",
            "HTTP://LOCALHOST:47319",
            "http://[::1]:47319",
        ] {
            let mut h = HeaderMap::new();
            h.insert(ORIGIN, HeaderValue::from_str(good_origin).unwrap());
            assert!(
                validate_ws_origin_header(&h, addr, &[]),
                "expected {good_origin} valid"
            );
        }

        // Evil, null, wrong-port, wrong-scheme, DNS-rebound Origins -> rejected
        for bad_origin in [
            "null",
            "https://evil.example",
            "http://evil.test:47319",
            "http://127.0.0.1:9999",
            "https://127.0.0.1:47319",
            "http://127.0.0.1:47319/path",
        ] {
            let mut h = HeaderMap::new();
            h.insert(ORIGIN, HeaderValue::from_str(bad_origin).unwrap());
            assert!(
                !validate_ws_origin_header(&h, addr, &[]),
                "expected {bad_origin} rejected"
            );
        }

        // Explicit allowlists honor case-insensitive scheme/host and exact port
        let allowed_hosts = vec!["oap.internal:47319".to_owned()];
        let allowed_origins = vec!["https://oap.internal:8443".to_owned()];
        let mut custom = HeaderMap::new();
        custom.insert(HOST, HeaderValue::from_static("OAP.INTERNAL:47319"));
        custom.insert(
            ORIGIN,
            HeaderValue::from_static("HTTPS://OAP.INTERNAL:8443"),
        );
        assert!(validate_host_header(&custom, addr, &allowed_hosts));
        assert!(validate_ws_origin_header(&custom, addr, &allowed_origins));

        // Non-loopback IPv6 bind
        let v6_addr = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            9000,
        );
        let mut v6_h = HeaderMap::new();
        v6_h.insert(HOST, HeaderValue::from_static("[2001:db8::1]:9000"));
        assert!(validate_host_header(&v6_h, v6_addr, &[]));
    }

    #[test]
    fn pkcs8_and_labeled_pem_full_block_and_unterminated_redaction() {
        let backstop = SecretBackstop::new();

        let pkcs8 = "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nSECRETBODY123456\n-----END PRIVATE KEY-----\nafter";
        match backstop.scan(pkcs8, None) {
            ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            } => {
                assert_eq!(reason_code, "private_key_block");
                assert_eq!(scrubbed, "before\n[REDACTED]\nafter");
                assert!(!scrubbed.contains("SECRETBODY123456"));
            }
            other => panic!("expected PKCS#8 redaction, got {other:?}"),
        }

        let unterminated = "head\n-----BEGIN RSA PRIVATE KEY-----\nUNTERMINATED_BODY_LEAK";
        match backstop.scan(unterminated, None) {
            ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            } => {
                assert_eq!(reason_code, "private_key_block");
                assert_eq!(scrubbed, "head\n[REDACTED]");
                assert!(!scrubbed.contains("UNTERMINATED_BODY_LEAK"));
            }
            other => panic!("expected unterminated PEM redaction, got {other:?}"),
        }
    }

    #[test]
    fn streaming_backstop_catches_split_tokens_canaries_pem_and_utf8_boundaries() {
        let backstop = SecretBackstop::new();
        let canary = generate_canary_token().unwrap();
        assert!(canary.starts_with("oap_canary_"));
        assert_eq!(canary.len(), "oap_canary_".len() + 32);

        // Normal prose emits immediately (0 holdback)
        let mut s_prose = StreamingSecretBackstop::new(Some(canary.clone()));
        assert_eq!(
            s_prose.push(&backstop, "Analyzing request: "),
            StreamScanOutcome::Clean {
                emit: "Analyzing request: ".to_owned()
            }
        );

        // Split GitHub PAT across chunks with multi-byte UTF-8 right before it
        let mut s_pat = StreamingSecretBackstop::new(Some(canary.clone()));
        let mut out = String::new();
        let mut saw_redacted = false;
        for chunk in ["🦀 token=ghp_12345", "67890abcdef", "ghijklmno999 done"] {
            match s_pat.push(&backstop, chunk) {
                StreamScanOutcome::Clean { emit } => out.push_str(&emit),
                StreamScanOutcome::Redacted { emit, reason_code } => {
                    assert_eq!(reason_code, "github_pat");
                    saw_redacted = true;
                    out.push_str(&emit);
                }
                StreamScanOutcome::CanaryBlocked { .. } => panic!("unexpected canary"),
            }
        }
        match s_pat.flush(&backstop) {
            StreamScanOutcome::Clean { emit } | StreamScanOutcome::Redacted { emit, .. } => {
                out.push_str(&emit);
            }
            StreamScanOutcome::CanaryBlocked { .. } => panic!("unexpected canary"),
        }
        assert!(saw_redacted);
        assert_eq!(out, "🦀 token=[REDACTED] done");

        // Multi-chunk PKCS#8 PEM block across 5 chunks (zero body bytes leak)
        let mut s_pem = StreamingSecretBackstop::new(Some(canary.clone()));
        let mut pem_out = String::new();
        for chunk in [
            "start\n-----BEGIN PRI",
            "VATE KEY-----\nMIIE_CHUNK_ONE_SECRET\n",
            "MIIE_CHUNK_TWO_SECRET\n-----END PRI",
            "VATE KEY-----\nfinish",
        ] {
            match s_pem.push(&backstop, chunk) {
                StreamScanOutcome::Clean { emit } | StreamScanOutcome::Redacted { emit, .. } => {
                    pem_out.push_str(&emit);
                }
                StreamScanOutcome::CanaryBlocked { .. } => panic!("unexpected canary"),
            }
        }
        if let StreamScanOutcome::Clean { emit } | StreamScanOutcome::Redacted { emit, .. } =
            s_pem.flush(&backstop)
        {
            pem_out.push_str(&emit);
        }
        assert_eq!(pem_out, "start\n[REDACTED]\nfinish");
        assert!(!pem_out.contains("MIIE_CHUNK"));

        // Split honey-token canary triggers CanaryBlocked without emitting canary bytes
        let mut s_can = StreamingSecretBackstop::new(Some(canary.clone()));
        let (c1, c2) = canary.split_at(14);
        let first = s_can.push(&backstop, &format!("prefix {c1}"));
        assert_eq!(
            first,
            StreamScanOutcome::Clean {
                emit: "prefix ".to_owned()
            }
        );
        let second = s_can.push(&backstop, &format!("{c2} suffix"));
        assert_eq!(
            second,
            StreamScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration"
            }
        );
    }

    #[test]
    fn github_fine_grained_pat_and_long_sk_split_after_dash_are_fully_redacted() {
        let backstop = SecretBackstop::new();

        // Full github_pat_ redaction
        let fg_pat = "github_pat_11ABCDEFG0123456789_abcdef0123456789ABCDEF";
        match backstop.scan(&format!("auth={fg_pat} ok"), None) {
            ScanOutcome::Redacted {
                scrubbed,
                reason_code,
            } => {
                assert_eq!(reason_code, "github_fine_grained_pat");
                assert_eq!(scrubbed, "auth=[REDACTED] ok");
            }
            other => panic!("expected github_fine_grained_pat redaction, got {other:?}"),
        }

        // Chunk-split github_pat_ redaction
        let mut s_fg = StreamingSecretBackstop::new(None);
        let mut fg_out = String::new();
        let mut saw_fg = false;
        for chunk in [
            "token: github_",
            "pat_11ABCDEFG0123456789_",
            "abcdef0123456789ABCDEF end",
        ] {
            match s_fg.push(&backstop, chunk) {
                StreamScanOutcome::Clean { emit } => fg_out.push_str(&emit),
                StreamScanOutcome::Redacted { emit, reason_code } => {
                    assert_eq!(reason_code, "github_fine_grained_pat");
                    saw_fg = true;
                    fg_out.push_str(&emit);
                }
                StreamScanOutcome::CanaryBlocked { .. } => panic!("unexpected canary"),
            }
        }
        if let StreamScanOutcome::Clean { emit } | StreamScanOutcome::Redacted { emit, .. } =
            s_fg.flush(&backstop)
        {
            fg_out.push_str(&emit);
        }
        assert!(saw_fg);
        assert_eq!(fg_out, "token: [REDACTED] end");

        // 140-byte `sk-...-...` split right after `-` (>96 bytes from `sk-` start)
        let part1 = format!("prefix sk-{}-", "a".repeat(115));
        let part2 = format!("{} suffix", "b".repeat(25));
        let mut s_long_sk = StreamingSecretBackstop::new(None);
        let mut sk_out = String::new();
        let mut saw_sk = false;
        for chunk in [&part1, &part2] {
            match s_long_sk.push(&backstop, chunk) {
                StreamScanOutcome::Clean { emit } => sk_out.push_str(&emit),
                StreamScanOutcome::Redacted { emit, reason_code } => {
                    assert_eq!(reason_code, "api_secret_token");
                    saw_sk = true;
                    sk_out.push_str(&emit);
                }
                StreamScanOutcome::CanaryBlocked { .. } => panic!("unexpected canary"),
            }
        }
        if let StreamScanOutcome::Clean { emit } | StreamScanOutcome::Redacted { emit, .. } =
            s_long_sk.flush(&backstop)
        {
            sk_out.push_str(&emit);
        }
        assert!(saw_sk);
        assert_eq!(sk_out, "prefix [REDACTED] suffix");
        assert!(!sk_out.contains(&"b".repeat(10)));
    }

    #[test]
    fn canary_format_regex_and_binary_byte_scanner_catch_leaks_without_active_canary() {
        let backstop = SecretBackstop::new();
        let canary = "oap_canary_0123456789abcdef0123456789abcdef";

        // 1. Format regex blocks leaked canary even when `canary = None` (e.g. post-restart).
        assert_eq!(
            backstop.scan(&format!("leaked={canary}!"), None),
            ScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration",
            }
        );

        // 2. Streaming holdback catches chunk-split `oap_canary_<32hex>` even with `canary = None`.
        let mut stream = StreamingSecretBackstop::new(None);
        let mut blocked = false;
        for chunk in [
            "prefix oap_can",
            "ary_0123456789abcdef",
            "0123456789abcdef end",
        ] {
            if matches!(
                stream.push(&backstop, chunk),
                StreamScanOutcome::CanaryBlocked {
                    reason_code: "canary_exfiltration"
                }
            ) {
                blocked = true;
                break;
            }
        }
        assert!(
            blocked,
            "streaming backstop must hold back and block split oap_canary_<32hex> with canary=None"
        );

        // 3. Binary payload containing NUL bytes (`cp /proc/self/environ dump`) is caught cleanly.
        let mut binary = b"\x00\xff\xfeHOME=/root\x00OAP_CANARY_TOKEN=".to_vec();
        binary.extend_from_slice(canary.as_bytes());
        binary.extend_from_slice(b"\x00PATH=/usr/bin\x00\x80\x81");
        assert_eq!(
            backstop.scan_bytes_for_canary(&binary, &[]),
            Some("canary_exfiltration")
        );
        assert_eq!(
            scan_bytes_for_canary(&binary, &[]),
            Some("canary_exfiltration")
        );

        // 4. Opus L7: JSON-escaped text like `"\noap_canary_<32hex>"` (where `n` is a word char)
        //    must trigger CanaryBlocked in both full scan, byte scan, and chunk-split streaming
        //    even with `canary = None` / `active_canaries = &[]`.
        let json_escaped = format!(r#""\n{canary}""#);
        assert_eq!(
            backstop.scan(&json_escaped, None),
            ScanOutcome::CanaryBlocked {
                reason_code: "canary_exfiltration",
            }
        );
        assert_eq!(
            scan_bytes_for_canary(json_escaped.as_bytes(), &[]),
            Some("canary_exfiltration")
        );
        let mut json_stream = StreamingSecretBackstop::new(None);
        let mut json_blocked = false;
        for chunk in [
            r#"{"out":"\noap_can"#,
            "ary_0123456789abcdef",
            r#"0123456789abcdef"}"#,
        ] {
            if matches!(
                json_stream.push(&backstop, chunk),
                StreamScanOutcome::CanaryBlocked {
                    reason_code: "canary_exfiltration"
                }
            ) {
                json_blocked = true;
                break;
            }
        }
        assert!(
            json_blocked,
            "streaming backstop must block chunk-split JSON-escaped \\noap_canary_<32hex>"
        );

        // Clean binary bytes without canary pass.
        assert_eq!(
            backstop.scan_bytes_for_canary(b"\x00\xffclean binary payload\x00", &[]),
            None
        );
    }

    #[test]
    fn carried_pem_dashes_redact_split_header_without_duplicating_dashes() {
        let backstop = SecretBackstop::new();

        // Split opening PEM header across a soft tool boundary still redacts cleanly.
        let mut s1 = StreamingSecretBackstop::with_carried_pem_dashes(None, 3);
        let out = s1.push(
            &backstop,
            "--BEGIN PRIVATE KEY-----\nSECRET_SPLIT\n-----END PRIVATE KEY-----\nafter",
        );
        assert_eq!(
            out,
            StreamScanOutcome::Redacted {
                emit: "[REDACTED]\nafter".to_owned(),
                reason_code: "private_key_block",
            }
        );

        // Ordinary prose following carried dashes emits without duplicating "---" (trailing 'o'
        // may be held as a potential `oap_canary_` prefix until flush).
        let mut s2 = StreamingSecretBackstop::with_carried_pem_dashes(None, 3);
        let mut s2_out = String::new();
        match s2.push(&backstop, "Step two") {
            StreamScanOutcome::Clean { emit } => s2_out.push_str(&emit),
            other => panic!("unexpected outcome: {other:?}"),
        }
        match s2.flush(&backstop) {
            StreamScanOutcome::Clean { emit } => s2_out.push_str(&emit),
            other => panic!("unexpected flush outcome: {other:?}"),
        }
        assert_eq!(s2_out, "Step two");

        // Flushing an untouched carried-dash scanner emits nothing.
        let mut s3 = StreamingSecretBackstop::with_carried_pem_dashes(None, 3);
        assert_eq!(
            s3.flush(&backstop),
            StreamScanOutcome::Clean {
                emit: String::new(),
            }
        );

        // Incremental 3 -> 4 -> 5 dashes stay carried without emitting duplicate dashes.
        let mut s4 = StreamingSecretBackstop::with_carried_pem_dashes(None, 3);
        assert_eq!(
            s4.push(&backstop, "-"),
            StreamScanOutcome::Clean {
                emit: String::new(),
            }
        );
        assert_eq!(s4.trailing_pem_dashes_for_carry(), 4);
        assert_eq!(
            s4.flush(&backstop),
            StreamScanOutcome::Clean {
                emit: "-".to_owned(),
            }
        );
    }
}
