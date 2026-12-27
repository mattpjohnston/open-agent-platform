//! In-process post-quantum remote pairing service for Open Agent Platform v2.
//!
//! Links `pair-core` directly in-process with zero sidecar binary or local socket hop.

pub mod service;

pub use pair_core::grant::{
    Capability, GrantError, GrantScope, KnownHostRecord, KnownHostStore, PeerGrant,
    TrustedPeerStore,
};
pub use pair_core::identity::{EndpointId, IdentityError, IdentityKeypair};
pub use pair_core::invite::{InviteError, PAIR_INVITE_PREFIX, PairInvite, render_ansi_qr};
pub use pair_core::pending::{
    HostInviteRecord, HostInviteStore, InviteStatus, PendingError, PendingJoin, ReserveOutcome,
};
pub use pair_core::policy::{
    DevicePolicy, PolicyError, PolicyEvaluation, evaluate_optional_policy_file,
    evaluate_required_policy_file,
};
pub use pair_core::pq::{
    PqError, classical_only_provider_for_testing, strict_pq_provider, verify_strict_pq_provider,
};
pub use pair_core::sas::{SAS_EXPORTER_CONTEXT, SAS_EXPORTER_LABEL, SasCode};
pub use pair_core::supervisor::{
    ConnectionSupervisor, RouteKind, StreamCursor, SupervisorAction, SupervisorConfig,
    SupervisorEvent, SupervisorState,
};
pub use pair_core::token::{
    RAT_V1_PREFIX, RelayAccessTokenClaims, TokenError, TokenKeyring, TokenSigner, TokenTier,
};
pub use service::{
    CallerOrigin, CreateInviteRequest, IssuedInvite, OapPairingService, PairError, ReservedJoin,
    default_policy_path,
};
