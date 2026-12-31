//! Configuration and startup fail-closed security validation for `oap-server`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use oap_domain::HarnessKind;
use oap_harness::{HarnessRegistry, MockHarnessConfig};

use crate::ServerError;
use crate::hub::DEFAULT_PER_CLIENT_QUEUE_CAPACITY;
use crate::paths::OapPaths;

/// Default dedicated loopback TCP port for `oap-server` (`127.0.0.1:47319`).
pub const DEFAULT_LISTEN_PORT: u16 = 47319;

/// Runtime configuration for [`crate::OapServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// TCP socket address to bind (defaults to `127.0.0.1:47319`).
    pub listen_addr: SocketAddr,
    /// Optional SQLite database path (`None` opens an in-memory database).
    pub db_path: Option<PathBuf>,
    /// Optional directory containing built Solid 2.0 static assets (`web/dist`).
    pub web_dist_dir: Option<PathBuf>,
    /// Optional bearer token required for `GET /ws` (mandatory on non-loopback binds).
    pub auth_token: Option<String>,
    /// Additional explicitly allowlisted `Host` header values (case-insensitive, exact port).
    pub allowed_hosts: Vec<String>,
    /// Additional explicitly allowlisted `Origin` header values for `GET /ws`
    /// (case-insensitive scheme/host, exact port).
    pub allowed_origins: Vec<String>,
    /// Default harness backend for newly registered projects.
    pub default_harness: HarnessKind,
    /// Bounded outbound queue depth per WebSocket client before dropping with code `4008`.
    pub per_client_queue_capacity: usize,
    /// Optional timing config for `MockHarness`.
    pub mock_harness_config: MockHarnessConfig,
    /// Optional custom harness registry override (defaults to standard registry).
    pub harness_registry: Option<HarnessRegistry>,
    /// Optional explicit OS/XDG path overrides for custom harnesses and `guidance.inspect`.
    pub paths: Option<OapPaths>,
    /// Whether host-owned `git.commit` appends `OAP-Thread-ID: <thread_id>` trailers.
    /// Defaults to `false`; when `false`, manual `OAP-Thread-ID:` and `OAP-Session-ID:` trailers
    /// are rejected on `git.commit` and `git.restack`, except for existing trailer lines already
    /// present in a restack group's source commits.
    pub thread_trailer_enabled: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_LISTEN_PORT),
            db_path: None,
            web_dist_dir: None,
            auth_token: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            default_harness: HarnessKind::Mock,
            per_client_queue_capacity: DEFAULT_PER_CLIENT_QUEUE_CAPACITY,
            mock_harness_config: MockHarnessConfig::default(),
            harness_registry: None,
            paths: None,
            thread_trailer_enabled: false,
        }
    }
}

impl ServerConfig {
    /// Validates startup security invariants, failing closed if binding non-loopback without auth.
    pub fn validate(&self) -> Result<(), ServerError> {
        let has_token = self.normalized_auth_token().is_some();
        if !self.listen_addr.ip().is_loopback() && !has_token {
            return Err(ServerError::AuthRequiredForNonLoopback);
        }
        Ok(())
    }

    /// Returns the trimmed non-empty auth token if configured.
    pub fn normalized_auth_token(&self) -> Option<&str> {
        self.auth_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
    }
}
