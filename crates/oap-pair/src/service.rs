//! In-process OAP v2 pairing facade wrapping `pair-core` directly (zero sidecar process).
//!
//! Enforces:
//! - Strict post-quantum `X25519MLKEM768` verification (`verify_strict_pq_provider`)
//! - Ed25519 identity & symlink-safe `0600` persistence
//! - Single-use crash-safe invites + 6-digit TLS EKM SAS verification
//! - Local-only pairing administration (rejecting remote callers with [`PairError::RemoteApprovalForbidden`])
//! - Fail-closed `device-policy.jsonc`, least-privilege OAP grants, relay token verification, and revocation

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use oap_domain::RpcErrorCode;
use pair_core::grant::{
    Capability, GrantError, GrantScope, KnownHostRecord, KnownHostStore, PeerGrant,
    TrustedPeerStore,
};
use pair_core::identity::{EndpointId, IdentityError, IdentityKeypair};
use pair_core::invite::{InviteError, PairInvite, render_ansi_qr};
use pair_core::pending::{HostInviteRecord, HostInviteStore, PendingError, ReserveOutcome};
use pair_core::policy::{
    DevicePolicy, PolicyError, PolicyEvaluation, evaluate_optional_policy_file,
};
use pair_core::pq::{PqError, strict_pq_provider, verify_strict_pq_provider};
use pair_core::sas::SasCode;
use pair_core::token::{RelayAccessTokenClaims, TokenError, TokenKeyring};
use thiserror::Error;

/// Identifies whether a pairing administration call originated locally or from a remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerOrigin {
    /// Trusted local CLI / local Unix socket / loopback admin session.
    LocalAdmin,
    /// Authenticated remote paired or pairing peer (strictly forbidden from local admin actions).
    RemotePeer(EndpointId),
}

/// Typed errors returned by [`OapPairingService`].
#[derive(Debug, Error)]
pub enum PairError {
    /// A remote peer attempted a strictly local-only pairing operation (maps to HTTP `403` / RPC `forbidden`).
    #[error("remote callers are forbidden from local pairing approval or administration")]
    RemoteApprovalForbidden,
    /// Device policy disabled remote pairing or failed closed on an invalid policy file.
    #[error("remote pairing disabled by device policy")]
    PolicyDisabled,
    /// Requested grant scope is not an OAP scope or is disallowed by `device-policy.jsonc`.
    #[error("grant scope {0:?} is not permitted by OAP device policy")]
    ScopeNotPermitted(GrantScope),
    /// Peer is unknown or its grant has expired.
    #[error("peer is not authorized")]
    PeerUnauthorized,
    /// Peer grant has been explicitly revoked.
    #[error("peer grant has been revoked")]
    PeerRevoked,
    /// Active peer grant does not permit the requested capability.
    #[error("peer scope {scope:?} does not permit capability {capability:?}")]
    CapabilityDenied {
        /// Peer's active scope.
        scope: GrantScope,
        /// Requested capability.
        capability: Capability,
    },
    /// Strict post-quantum TLS provider verification failed.
    #[error(transparent)]
    Pq(#[from] PqError),
    /// Identity generation or `0600` key storage error.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Invite generation, validation, or QR rendering error.
    #[error(transparent)]
    Invite(#[from] InviteError),
    /// Single-use invite reservation or SAS confirmation error.
    #[error(transparent)]
    Pending(#[from] PendingError),
    /// Peer grant or known-host store persistence error.
    #[error(transparent)]
    Grant(#[from] GrantError),
    /// Policy parsing error.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// `rat_v1` relay access token verification error.
    #[error(transparent)]
    Token(#[from] TokenError),
}

impl PairError {
    /// Maps this pairing error to its canonical value-free wire [`RpcErrorCode`].
    pub const fn rpc_code(&self) -> RpcErrorCode {
        match self {
            Self::RemoteApprovalForbidden
            | Self::PolicyDisabled
            | Self::ScopeNotPermitted(_)
            | Self::CapabilityDenied { .. }
            | Self::PeerRevoked => RpcErrorCode::Forbidden,
            Self::PeerUnauthorized
            | Self::Token(_)
            | Self::Pending(PendingError::InvalidJoinToken | PendingError::InviteExpired) => {
                RpcErrorCode::Unauthorized
            }
            Self::Pending(
                PendingError::InviteAlreadyUsed | PendingError::ConfirmationMismatch(_),
            ) => RpcErrorCode::Conflict,
            Self::Pending(PendingError::UnknownInvite(_)) => RpcErrorCode::NotFound,
            Self::Invite(_) | Self::Policy(_) => RpcErrorCode::InvalidParams,
            Self::Pq(_)
            | Self::Identity(_)
            | Self::Grant(_)
            | Self::Pending(
                PendingError::Json(_) | PendingError::Invite(_) | PendingError::Fs(_),
            ) => RpcErrorCode::InternalError,
        }
    }
}

/// Request parameters for issuing a single-use OAP pairing invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateInviteRequest {
    /// Canonical relay URL (`https://...` or `http://...`).
    pub relay_url: String,
    /// Optional direct Tailscale Serve HTTPS fast-path URL.
    pub tailscale_url: Option<String>,
    /// Optional human-readable host label (`<= 64` bytes).
    pub host_label: Option<String>,
    /// Optional direct socket address hints.
    pub direct_addrs: Vec<SocketAddr>,
    /// Optional PWA base URL used to render a `#fragment` URL (never exposing secrets in HTTP paths).
    pub pwa_base_url: Option<String>,
    /// Invite expiration TTL in seconds from `now_unix`.
    pub invite_ttl_secs: u64,
    /// Optional grant TTL in seconds (clamped to `device-policy.jsonc` `max_grant_ttl_secs` if set).
    pub grant_ttl_secs: Option<u64>,
    /// OAP grant scope (`OapViewer`, `OapOperator`, or `OapWorker`).
    pub scope: GrantScope,
}

/// Newly issued single-use pairing invite returned to the local operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedInvite {
    /// Host-side invite identifier used during local SAS confirmation.
    pub invite_id: String,
    /// Underlying `pair-core` invite payload.
    pub invite: PairInvite,
    /// Compact `pair-invite/1:<base64url>` string.
    pub encoded: String,
    /// Optional `#fragment` PWA URL carrying the invite outside HTTP request paths.
    pub fragment_url: Option<String>,
}

impl IssuedInvite {
    /// Renders an ANSI UTF-8 half-block QR code after verifying terminal dimensions.
    pub fn render_qr(
        &self,
        terminal_cols: usize,
        terminal_rows: usize,
    ) -> Result<String, PairError> {
        let payload = self.fragment_url.as_deref().unwrap_or(&self.encoded);
        Ok(render_ansi_qr(payload, terminal_cols, terminal_rows)?)
    }
}

/// Result of reserving an open invite for an incoming PQ-authenticated joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedJoin {
    /// Matched host invite identifier.
    pub invite_id: String,
    /// Whether this was a fresh reservation or an idempotent retry by the same joiner.
    pub outcome: ReserveOutcome,
    /// 6-digit TLS EKM-derived SAS to display locally for out-of-band verification.
    pub sas: SasCode,
}

/// Resolves the fixed OS configuration path for `device-policy.jsonc`.
///
/// - On Unix: `$XDG_CONFIG_HOME/oap/device-policy.jsonc` (when set to an absolute path),
///   falling back to `$HOME/.config/oap/device-policy.jsonc`.
/// - On Windows: `%APPDATA%\oap\device-policy.jsonc`.
pub fn default_policy_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("oap").join("device-policy.jsonc"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            let xdg_path = PathBuf::from(xdg);
            if xdg_path.is_absolute() {
                return Some(xdg_path.join("oap").join("device-policy.jsonc"));
            }
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("oap")
                    .join("device-policy.jsonc")
            })
    }
}

/// In-process OAP pairing facade managing identity, invites, SAS, policy, grants, and tokens.
#[derive(Debug)]
pub struct OapPairingService {
    identity: IdentityKeypair,
    invites: HostInviteStore,
    trusted_peers: TrustedPeerStore,
    known_hosts: KnownHostStore,
    policy: DevicePolicy,
    policy_error: Option<String>,
    token_keyring: TokenKeyring,
}

impl OapPairingService {
    /// Opens or initializes the in-process pairing state under `state_dir` and evaluates
    /// an optional OS-protected `device-policy.jsonc` fail-closed.
    ///
    /// Immediately verifies that `pair_core::pq::strict_pq_provider()` pins `X25519MLKEM768`
    /// exclusively with zero classical fallback.
    pub fn open(state_dir: &Path, policy_path: Option<&Path>) -> Result<Self, PairError> {
        let pq_provider = strict_pq_provider();
        verify_strict_pq_provider(&pq_provider)?;

        let identity = IdentityKeypair::load_or_create(&state_dir.join("identity.key"))?;
        let invites = HostInviteStore::load_or_empty(state_dir.join("host_invites.json"))?;
        let trusted_peers = TrustedPeerStore::load_or_empty(state_dir.join("trusted_peers.json"))?;
        let known_hosts = KnownHostStore::load_or_empty(state_dir.join("known_hosts.json"))?;

        let PolicyEvaluation { effective, error } = match policy_path {
            Some(path) => evaluate_optional_policy_file(path),
            None => PolicyEvaluation {
                effective: DevicePolicy::default_workstation(),
                error: None,
            },
        };

        Ok(Self {
            identity,
            invites,
            trusted_peers,
            known_hosts,
            policy: effective,
            policy_error: error.map(|err| err.to_string()),
            token_keyring: TokenKeyring::new(),
        })
    }

    /// Opens or initializes the in-process pairing state under `state_dir`, automatically
    /// loading the OS-fixed [`default_policy_path()`] with fail-closed semantics.
    ///
    /// - If the default policy file is absent, the workstation default applies.
    /// - If the default policy file is present and malformed, symlinked, or insecurely writable,
    ///   pairing fails closed (`remote_pairing_enabled = false`) and refuses invites.
    /// - If the OS config directory cannot be resolved, pairing fails closed cleanly.
    pub fn open_with_default_policy(state_dir: &Path) -> Result<Self, PairError> {
        if let Some(path) = default_policy_path() {
            return Self::open(state_dir, Some(&path));
        }

        let pq_provider = strict_pq_provider();
        verify_strict_pq_provider(&pq_provider)?;

        let identity = IdentityKeypair::load_or_create(&state_dir.join("identity.key"))?;
        let invites = HostInviteStore::load_or_empty(state_dir.join("host_invites.json"))?;
        let trusted_peers = TrustedPeerStore::load_or_empty(state_dir.join("trusted_peers.json"))?;
        let known_hosts = KnownHostStore::load_or_empty(state_dir.join("known_hosts.json"))?;

        Ok(Self {
            identity,
            invites,
            trusted_peers,
            known_hosts,
            policy: DevicePolicy::disabled(),
            policy_error: Some(
                "unable to resolve OS config directory for device-policy.jsonc".to_owned(),
            ),
            token_keyring: TokenKeyring::new(),
        })
    }

    /// Re-verifies strict `X25519MLKEM768` provider compliance at runtime.
    pub fn verify_strict_pq(&self) -> Result<(), PairError> {
        let provider = strict_pq_provider();
        verify_strict_pq_provider(&provider)?;
        Ok(())
    }

    /// Returns this host's authenticated Ed25519 [`EndpointId`].
    pub fn endpoint_id(&self) -> EndpointId {
        self.identity.endpoint_id()
    }

    /// Returns a reference to the local Ed25519 [`IdentityKeypair`].
    pub const fn identity(&self) -> &IdentityKeypair {
        &self.identity
    }

    /// Returns the effective fail-closed [`DevicePolicy`].
    pub const fn policy(&self) -> &DevicePolicy {
        &self.policy
    }

    /// Returns any diagnostic error captured when `device-policy.jsonc` failed closed.
    pub fn policy_error(&self) -> Option<&str> {
        self.policy_error.as_deref()
    }

    /// Issues a new single-use pairing invite (strictly local-only).
    pub fn create_invite(
        &mut self,
        origin: CallerOrigin,
        req: CreateInviteRequest,
        now_unix: u64,
    ) -> Result<IssuedInvite, PairError> {
        require_local_admin(origin)?;
        if !self.policy.remote_pairing_enabled {
            return Err(PairError::PolicyDisabled);
        }
        if !is_oap_scope(req.scope) || !self.policy.allows_scope(req.scope) {
            return Err(PairError::ScopeNotPermitted(req.scope));
        }

        let expires_at_unix = now_unix.saturating_add(req.invite_ttl_secs);
        let mut invite = PairInvite::generate(
            self.identity.endpoint_id(),
            req.relay_url,
            expires_at_unix,
            req.scope,
        )?;
        if let Some(ts_url) = req.tailscale_url {
            invite = invite.with_tailscale_url(ts_url)?;
        }
        if let Some(label) = req.host_label {
            invite = invite.with_host_label(label)?;
        }
        if !req.direct_addrs.is_empty() {
            invite = invite.with_direct_addrs(req.direct_addrs)?;
        }

        let encoded = invite.encode()?;
        let fragment_url = req
            .pwa_base_url
            .as_deref()
            .map(|base| invite.to_fragment_url(base))
            .transpose()?;

        let effective_grant_ttl =
            clamp_grant_ttl(req.grant_ttl_secs, self.policy.max_grant_ttl_secs);
        let record = HostInviteRecord::open_from_invite(&invite, now_unix, effective_grant_ttl);
        let invite_id = record.invite_id.clone();
        self.invites.add_invite(record)?;

        Ok(IssuedInvite {
            invite_id,
            invite,
            encoded,
            fragment_url,
        })
    }

    /// Validates and decodes an encoded `pair-invite/1:` token or `#fragment` PWA URL.
    pub fn decode_invite(input: &str) -> Result<PairInvite, PairError> {
        let trimmed = input.trim();
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            Ok(PairInvite::from_fragment_url(trimmed)?)
        } else {
            Ok(PairInvite::decode(trimmed)?)
        }
    }

    /// Derives the 6-digit Short Authentication String from 32 bytes of TLS Exporter Keying
    /// Material in canonical `(host_eid, client_eid)` role order.
    pub fn derive_sas(&self, ekm: &[u8; 32], remote_client_eid: &EndpointId) -> SasCode {
        SasCode::derive_from_ekm(ekm, &self.identity.endpoint_id(), remote_client_eid)
    }

    /// Constant-time verification of user-supplied SAS digits (ignoring spaces and hyphens).
    pub fn verify_sas(sas: SasCode, candidate: &str) -> bool {
        sas.verify_constant_time(candidate)
    }

    /// Reserves an open single-use invite for an incoming joiner presenting `presented_token`
    /// inside an established PQ QUIC session with TLS exporter material `ekm`.
    pub fn reserve_incoming_join(
        &mut self,
        presented_token: &[u8; 32],
        remote_eid: EndpointId,
        ekm: &[u8; 32],
        peer_label: Option<String>,
        now_unix: u64,
    ) -> Result<ReservedJoin, PairError> {
        if !self.policy.remote_pairing_enabled {
            return Err(PairError::PolicyDisabled);
        }
        let sas = self.derive_sas(ekm, &remote_eid);
        let (invite_id, outcome) = self.invites.reserve_by_token(
            presented_token,
            remote_eid,
            sas.digits(),
            peer_label,
            now_unix,
        )?;
        Ok(ReservedJoin {
            invite_id,
            outcome,
            sas,
        })
    }

    /// Locally confirms a reserved pairing after the operator verifies the 6-digit SAS.
    ///
    /// Strictly rejects any [`CallerOrigin::RemotePeer`] with [`PairError::RemoteApprovalForbidden`].
    pub fn confirm_pairing(
        &mut self,
        origin: CallerOrigin,
        invite_id: &str,
        expected_peer_eid: &EndpointId,
        expected_sas: &str,
        now_unix: u64,
    ) -> Result<PeerGrant, PairError> {
        require_local_admin(origin)?;
        if !self.policy.remote_pairing_enabled {
            return Err(PairError::PolicyDisabled);
        }
        let grant =
            self.invites
                .confirm_local(invite_id, expected_peer_eid, expected_sas, now_unix)?;
        if !is_oap_scope(grant.scope) || !self.policy.allows_scope(grant.scope) {
            return Err(PairError::ScopeNotPermitted(grant.scope));
        }
        self.trusted_peers.upsert(grant.clone())?;
        Ok(grant)
    }

    /// Locally rejects a pending pairing invite so it can never be reused.
    ///
    /// Strictly rejects any [`CallerOrigin::RemotePeer`] with [`PairError::RemoteApprovalForbidden`].
    pub fn reject_pairing(
        &mut self,
        origin: CallerOrigin,
        invite_id: &str,
    ) -> Result<(), PairError> {
        require_local_admin(origin)?;
        self.invites.reject_local(invite_id)?;
        Ok(())
    }

    /// Locally revokes an active peer grant, persisting `revoked: true` atomically (`0600`).
    ///
    /// Strictly rejects any [`CallerOrigin::RemotePeer`] with [`PairError::RemoteApprovalForbidden`].
    pub fn revoke_peer(
        &mut self,
        origin: CallerOrigin,
        peer_eid: &EndpointId,
    ) -> Result<bool, PairError> {
        require_local_admin(origin)?;
        Ok(self.trusted_peers.revoke(peer_eid)?)
    }

    /// Checks whether `peer_eid` holds an active, policy-permitted grant authorizing `capability`.
    ///
    /// `Capability::LocalPairingAdmin` is unconditionally rejected for all remote peers.
    pub fn authorize_peer(
        &self,
        peer_eid: &EndpointId,
        capability: Capability,
        now_unix: u64,
    ) -> Result<&PeerGrant, PairError> {
        if capability == Capability::LocalPairingAdmin {
            return Err(PairError::RemoteApprovalForbidden);
        }
        if !self.policy.remote_pairing_enabled {
            return Err(PairError::PolicyDisabled);
        }
        if self.trusted_peers.is_revoked(peer_eid) {
            return Err(PairError::PeerRevoked);
        }
        let Some(grant) = self.trusted_peers.get_active(peer_eid, now_unix) else {
            return Err(PairError::PeerUnauthorized);
        };
        if !is_oap_scope(grant.scope) || !self.policy.allows_scope(grant.scope) {
            return Err(PairError::ScopeNotPermitted(grant.scope));
        }
        if !grant.authorizes(capability, now_unix) {
            return Err(PairError::CapabilityDenied {
                scope: grant.scope,
                capability,
            });
        }
        Ok(grant)
    }

    /// Authorizes an OAP RPC method call from a paired remote peer using least-privilege capabilities.
    pub fn authorize_rpc_method(
        &self,
        peer_eid: &EndpointId,
        method: &str,
        is_mutating: bool,
        now_unix: u64,
    ) -> Result<&PeerGrant, PairError> {
        let capability = if !is_mutating {
            Capability::OapReadRuns
        } else if method == "approval.resolve" {
            Capability::OapApproveGate
        } else {
            Capability::OapSteerRun
        };
        self.authorize_peer(peer_eid, capability, now_unix)
    }

    /// Lists all active inbound trusted peers at `now_unix`.
    pub fn active_peers(&self, now_unix: u64) -> Vec<&PeerGrant> {
        self.trusted_peers.active_grants(now_unix)
    }

    /// Records a remote host that this device joined (strictly separated from `trusted_peers`).
    pub fn record_joined_host(&mut self, record: KnownHostRecord) -> Result<(), PairError> {
        self.known_hosts.upsert(record)?;
        Ok(())
    }

    /// Lists all known outbound hosts this device has joined.
    pub fn known_hosts(&self) -> Vec<&KnownHostRecord> {
        self.known_hosts.all()
    }

    /// Registers an Ed25519 public key into the `rat_v1` relay access token verification keyring.
    pub fn register_relay_token_key(
        &mut self,
        kid: impl Into<String>,
        public_key_bytes: [u8; 32],
    ) -> Result<(), PairError> {
        self.token_keyring
            .insert_public_key(kid, public_key_bytes)?;
        Ok(())
    }

    /// Verifies a `rat_v1` blind relay access token bound to `expected_eid`, `expected_region`,
    /// and `now_unix`. Relay tokens authorize relay packet forwarding only, never OAP sessions.
    pub fn verify_relay_token(
        &self,
        token: &str,
        expected_eid: &EndpointId,
        expected_region: &str,
        now_unix: u64,
    ) -> Result<RelayAccessTokenClaims, PairError> {
        Ok(self
            .token_keyring
            .verify(token, expected_eid, expected_region, now_unix)?)
    }
}

const fn require_local_admin(origin: CallerOrigin) -> Result<(), PairError> {
    match origin {
        CallerOrigin::LocalAdmin => Ok(()),
        CallerOrigin::RemotePeer(_) => Err(PairError::RemoteApprovalForbidden),
    }
}

const fn is_oap_scope(scope: GrantScope) -> bool {
    matches!(
        scope,
        GrantScope::OapViewer | GrantScope::OapOperator | GrantScope::OapWorker
    )
}

const fn clamp_grant_ttl(requested: Option<u64>, policy_max: Option<u64>) -> Option<u64> {
    match (requested, policy_max) {
        (Some(req), Some(max)) => Some(if req < max { req } else { max }),
        (Some(req), None) => Some(req),
        (None, Some(max)) => Some(max),
        (None, None) => None,
    }
}
