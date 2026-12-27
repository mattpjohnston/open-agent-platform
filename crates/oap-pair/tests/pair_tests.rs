#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use oap_domain::RpcErrorCode;
use oap_pair::{
    CallerOrigin, Capability, CreateInviteRequest, GrantScope, IdentityKeypair, KnownHostRecord,
    OapPairingService, PairError, PendingError, PendingJoin, ReserveOutcome, SasCode, TokenSigner,
    TokenTier, classical_only_provider_for_testing, default_policy_path, verify_strict_pq_provider,
};
use tempfile::TempDir;

#[test]
fn strict_pq_provider_verification_and_classical_downgrade_rejection() {
    let tmp = TempDir::new().unwrap();
    let svc = OapPairingService::open(tmp.path(), None).unwrap();
    svc.verify_strict_pq().unwrap();

    // Negative check: classical-only X25519 provider must be rejected.
    let classical = classical_only_provider_for_testing();
    assert!(verify_strict_pq_provider(&classical).is_err());

    // Reloading preserves exact Ed25519 EndpointId from 0600 identity.key.
    let reloaded = OapPairingService::open(tmp.path(), None).unwrap();
    assert_eq!(reloaded.endpoint_id(), svc.endpoint_id());
}

#[test]
fn end_to_end_invite_sas_local_only_approval_scopes_and_revocation() {
    let host_dir = TempDir::new().unwrap();
    let joiner_dir = TempDir::new().unwrap();

    let mut host = OapPairingService::open(host_dir.path(), None).unwrap();
    let joiner_kp = IdentityKeypair::generate().unwrap();
    let joiner_eid = joiner_kp.endpoint_id();
    let attacker_eid = IdentityKeypair::generate().unwrap().endpoint_id();

    let now = 1_700_000_000u64;

    // 1. Remote callers cannot mint invites.
    let invite_req = CreateInviteRequest {
        relay_url: "https://eu1.relay.example.com/".to_owned(),
        tailscale_url: Some("https://workstation.tailnet.ts.net".to_owned()),
        host_label: Some("fedora-ws".to_owned()),
        direct_addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            9443,
        )],
        pwa_base_url: Some("https://app.example.com/pair".to_owned()),
        invite_ttl_secs: 300,
        grant_ttl_secs: Some(3600),
        scope: GrantScope::OapOperator,
    };
    let remote_create_err = host
        .create_invite(
            CallerOrigin::RemotePeer(attacker_eid),
            invite_req.clone(),
            now,
        )
        .unwrap_err();
    assert!(matches!(
        remote_create_err,
        PairError::RemoteApprovalForbidden
    ));
    assert_eq!(remote_create_err.rpc_code(), RpcErrorCode::Forbidden);

    // 2. Non-OAP scopes are refused by OapPairingService.
    let mut bad_scope_req = invite_req.clone();
    bad_scope_req.scope = GrantScope::BaroReadOnly;
    assert!(matches!(
        host.create_invite(CallerOrigin::LocalAdmin, bad_scope_req, now)
            .unwrap_err(),
        PairError::ScopeNotPermitted(GrantScope::BaroReadOnly)
    ));

    // 3. Local admin issues compact invite + #fragment PWA URL + ANSI QR.
    let issued = host
        .create_invite(CallerOrigin::LocalAdmin, invite_req, now)
        .unwrap();
    let decoded_from_token = OapPairingService::decode_invite(&issued.encoded).unwrap();
    assert_eq!(decoded_from_token, issued.invite);

    let frag_url = issued.fragment_url.as_deref().unwrap();
    assert!(frag_url.contains('#'));
    let decoded_from_frag = OapPairingService::decode_invite(frag_url).unwrap();
    assert_eq!(decoded_from_frag, issued.invite);

    let qr = issued.render_qr(200, 100).unwrap();
    assert_ne!(qr, "");
    assert!(issued.render_qr(10, 10).is_err());

    // 4. Joiner persists crash-safe PendingJoin before dialing.
    let pending_path = joiner_dir.path().join("pending_join.json");
    let pending = PendingJoin::from_invite(&decoded_from_frag, joiner_eid, now).unwrap();
    pending.save(&pending_path).unwrap();
    let loaded_pending = PendingJoin::load(&pending_path).unwrap().unwrap();
    assert!(loaded_pending.matches_invite(&decoded_from_frag).unwrap());

    // 5. Simulated PQ QUIC TLS EKM material -> both endpoints derive identical 6-digit SAS.
    let ekm = [0x5Au8; 32];
    let joiner_sas = SasCode::derive_from_ekm(&ekm, &host.endpoint_id(), &joiner_eid);
    let swapped_sas = SasCode::derive_from_ekm(&ekm, &joiner_eid, &host.endpoint_id());
    assert_ne!(joiner_sas, swapped_sas);

    let reserved = host
        .reserve_incoming_join(
            &decoded_from_frag.join_token,
            joiner_eid,
            &ekm,
            Some("iPad Pro".to_owned()),
            now + 5,
        )
        .unwrap();
    assert_eq!(reserved.outcome, ReserveOutcome::Reserved);
    assert_eq!(reserved.sas, joiner_sas);
    assert!(OapPairingService::verify_sas(
        reserved.sas,
        &joiner_sas.grouped()
    ));
    assert!(!OapPairingService::verify_sas(reserved.sas, "000000"));

    // Same joiner retrying after transient crash succeeds idempotently.
    let retried = host
        .reserve_incoming_join(
            &decoded_from_frag.join_token,
            joiner_eid,
            &ekm,
            None,
            now + 10,
        )
        .unwrap();
    assert_eq!(retried.outcome, ReserveOutcome::IdempotentRetry);

    // Second peer attempting to hijack the same join_token is rejected.
    let hijack_err = host
        .reserve_incoming_join(
            &decoded_from_frag.join_token,
            attacker_eid,
            &ekm,
            None,
            now + 11,
        )
        .unwrap_err();
    assert!(matches!(
        hijack_err,
        PairError::Pending(PendingError::InviteAlreadyUsed)
    ));

    // 6. LOCAL-ONLY APPROVAL GATE: remote confirmation MUST fail with RemoteApprovalForbidden.
    let remote_confirm = host
        .confirm_pairing(
            CallerOrigin::RemotePeer(joiner_eid),
            &reserved.invite_id,
            &joiner_eid,
            &joiner_sas.digits(),
            now + 15,
        )
        .unwrap_err();
    assert!(matches!(remote_confirm, PairError::RemoteApprovalForbidden));
    assert_eq!(remote_confirm.rpc_code(), RpcErrorCode::Forbidden);

    // Wrong SAS rejected even for LocalAdmin.
    assert!(
        host.confirm_pairing(
            CallerOrigin::LocalAdmin,
            &reserved.invite_id,
            &joiner_eid,
            "999999",
            now + 15,
        )
        .is_err()
    );

    // LocalAdmin with matching SAS confirms and persists PeerGrant.
    let grant = host
        .confirm_pairing(
            CallerOrigin::LocalAdmin,
            &reserved.invite_id,
            &joiner_eid,
            &joiner_sas.grouped(),
            now + 20,
        )
        .unwrap();
    assert_eq!(grant.peer_eid, joiner_eid);
    assert_eq!(grant.scope, GrantScope::OapOperator);

    // 7. Scoped authorization checks + LocalPairingAdmin always denied remotely.
    host.authorize_rpc_method(&joiner_eid, "thread.list", false, now + 25)
        .unwrap();
    host.authorize_rpc_method(&joiner_eid, "approval.resolve", true, now + 25)
        .unwrap();
    host.authorize_rpc_method(&joiner_eid, "thread.send", true, now + 25)
        .unwrap();
    assert!(matches!(
        host.authorize_peer(&joiner_eid, Capability::LocalPairingAdmin, now + 25)
            .unwrap_err(),
        PairError::RemoteApprovalForbidden
    ));
    assert!(matches!(
        host.authorize_peer(&joiner_eid, Capability::OapWorkerSession, now + 25)
            .unwrap_err(),
        PairError::CapabilityDenied { .. }
    ));

    // KnownHostStore stays completely separate from TrustedPeerStore.
    host.record_joined_host(KnownHostRecord {
        host_eid: attacker_eid,
        label: Some("remote-box".to_owned()),
        granted_scope: GrantScope::OapOperator,
        relay_url: "https://eu1.relay.example.com/".to_owned(),
        paired_at_unix: now + 30,
    })
    .unwrap();
    assert_eq!(host.known_hosts().len(), 1);
    assert!(matches!(
        host.authorize_peer(&attacker_eid, Capability::OapReadRuns, now + 31)
            .unwrap_err(),
        PairError::PeerUnauthorized
    ));

    // 8. Remote revocation is forbidden; local revocation immediately blocks peer across reloads.
    assert!(matches!(
        host.revoke_peer(CallerOrigin::RemotePeer(joiner_eid), &joiner_eid)
            .unwrap_err(),
        PairError::RemoteApprovalForbidden
    ));
    assert!(
        host.revoke_peer(CallerOrigin::LocalAdmin, &joiner_eid)
            .unwrap()
    );
    assert!(matches!(
        host.authorize_peer(&joiner_eid, Capability::OapReadRuns, now + 40)
            .unwrap_err(),
        PairError::PeerRevoked
    ));

    let reloaded = OapPairingService::open(host_dir.path(), None).unwrap();
    assert!(matches!(
        reloaded
            .authorize_peer(&joiner_eid, Capability::OapReadRuns, now + 41)
            .unwrap_err(),
        PairError::PeerRevoked
    ));
}

#[test]
fn viewer_scope_policy_fail_closed_and_relay_token_verification() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("device-policy.jsonc");

    // 1. Valid JSONC policy restricting to OapViewer and capping max_grant_ttl_secs = 600.
    fs::write(
        &policy_path,
        r#"{
            // Read-only viewer policy
            "remote_pairing_enabled": true,
            "allowed_scopes": ["oap_viewer"],
            "max_grant_ttl_secs": 600
        }"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut svc = OapPairingService::open(&dir.path().join("state"), Some(&policy_path)).unwrap();
    assert!(svc.policy().remote_pairing_enabled);
    assert!(svc.policy_error().is_none());

    let now = 1_700_000_000u64;
    // OapOperator disallowed by policy.
    let op_req = CreateInviteRequest {
        relay_url: "https://eu1.relay.example.com/".to_owned(),
        tailscale_url: None,
        host_label: None,
        direct_addrs: vec![],
        pwa_base_url: None,
        invite_ttl_secs: 120,
        grant_ttl_secs: Some(7200),
        scope: GrantScope::OapOperator,
    };
    assert!(matches!(
        svc.create_invite(CallerOrigin::LocalAdmin, op_req, now)
            .unwrap_err(),
        PairError::ScopeNotPermitted(GrantScope::OapOperator)
    ));

    // OapViewer permitted and grant TTL clamped to policy max (600s).
    let viewer_req = CreateInviteRequest {
        relay_url: "https://eu1.relay.example.com/".to_owned(),
        tailscale_url: None,
        host_label: None,
        direct_addrs: vec![],
        pwa_base_url: None,
        invite_ttl_secs: 120,
        grant_ttl_secs: Some(7200),
        scope: GrantScope::OapViewer,
    };
    let issued = svc
        .create_invite(CallerOrigin::LocalAdmin, viewer_req, now)
        .unwrap();
    let viewer_eid = IdentityKeypair::generate().unwrap().endpoint_id();
    let ekm = [0x11u8; 32];
    let reserved = svc
        .reserve_incoming_join(&issued.invite.join_token, viewer_eid, &ekm, None, now + 1)
        .unwrap();
    let grant = svc
        .confirm_pairing(
            CallerOrigin::LocalAdmin,
            &reserved.invite_id,
            &viewer_eid,
            &reserved.sas.digits(),
            now + 2,
        )
        .unwrap();
    assert_eq!(grant.expires_at_unix, Some(now + 2 + 600));

    // Viewer can read, cannot approve or steer.
    svc.authorize_rpc_method(&viewer_eid, "thread.get", false, now + 10)
        .unwrap();
    assert!(matches!(
        svc.authorize_rpc_method(&viewer_eid, "approval.resolve", true, now + 10)
            .unwrap_err(),
        PairError::CapabilityDenied {
            scope: GrantScope::OapViewer,
            capability: Capability::OapApproveGate,
        }
    ));

    // 2. Relay access token (rat_v1) verification.
    let signer_kp = IdentityKeypair::generate().unwrap();
    let signer = TokenSigner::new("k1", signer_kp);
    svc.register_relay_token_key(signer.kid(), signer.public_key_bytes())
        .unwrap();
    let token = signer
        .mint(viewer_eid, "eu1", now + 300, TokenTier::Paired, 512)
        .unwrap();

    let claims = svc
        .verify_relay_token(&token, &viewer_eid, "eu1", now + 10)
        .unwrap();
    assert_eq!(claims.eid, viewer_eid);
    assert_eq!(claims.rgn, "eu1");
    assert!(
        svc.verify_relay_token(&token, &viewer_eid, "us1", now + 10)
            .is_err()
    );
    assert!(
        svc.verify_relay_token(&token, &viewer_eid, "eu1", now + 300)
            .is_err()
    );

    // 3. Malformed / unknown-field policy fails closed cleanly.
    let bad_policy = dir.path().join("bad-policy.jsonc");
    fs::write(
        &bad_policy,
        r#"{ "remote_pairing_enabled": true, "unknown_field": 123 }"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_policy, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut locked =
        OapPairingService::open(&dir.path().join("state2"), Some(&bad_policy)).unwrap();
    assert!(!locked.policy().remote_pairing_enabled);
    assert!(locked.policy_error().is_some());
    let invite_err = locked
        .create_invite(
            CallerOrigin::LocalAdmin,
            CreateInviteRequest {
                relay_url: "https://eu1.relay.example.com/".to_owned(),
                tailscale_url: None,
                host_label: None,
                direct_addrs: vec![],
                pwa_base_url: None,
                invite_ttl_secs: 120,
                grant_ttl_secs: None,
                scope: GrantScope::OapViewer,
            },
            now,
        )
        .unwrap_err();
    assert!(matches!(invite_err, PairError::PolicyDisabled));
    assert_eq!(invite_err.rpc_code(), RpcErrorCode::Forbidden);
}

#[test]
fn open_with_default_policy_loads_os_config_path_and_fails_closed_on_malformed_or_disabled() {
    const CHILD_MARKER: &str = "OAP_PAIR_DEFAULT_POLICY_SUBTEST";

    if std::env::var_os(CHILD_MARKER).is_none() {
        let cfg_root = TempDir::new().unwrap();
        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .env("XDG_CONFIG_HOME", cfg_root.path())
            .env(CHILD_MARKER, "1")
            .args([
                "--exact",
                "open_with_default_policy_loads_os_config_path_and_fails_closed_on_malformed_or_disabled",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "subtest failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let expected_policy = default_policy_path().expect("XDG_CONFIG_HOME should resolve path");
    assert!(expected_policy.ends_with("oap/device-policy.jsonc"));

    let state_dir = TempDir::new().unwrap();
    let now = 1_700_000_000u64;
    let sample_req = || CreateInviteRequest {
        relay_url: "https://eu1.relay.example.com/".to_owned(),
        tailscale_url: None,
        host_label: None,
        direct_addrs: vec![],
        pwa_base_url: None,
        invite_ttl_secs: 120,
        grant_ttl_secs: None,
        scope: GrantScope::OapViewer,
    };

    // 1. Policy absent -> workstation default permits invites.
    let mut open_default = OapPairingService::open_with_default_policy(state_dir.path()).unwrap();
    assert!(open_default.policy().remote_pairing_enabled);
    assert!(open_default.policy_error().is_none());
    open_default
        .create_invite(CallerOrigin::LocalAdmin, sample_req(), now)
        .unwrap();

    // 2. Malformed default policy file -> fails closed and refuses invites!
    fs::create_dir_all(expected_policy.parent().unwrap()).unwrap();
    fs::write(&expected_policy, "{ not valid jsonc /* unterminated").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&expected_policy, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut malformed_svc = OapPairingService::open_with_default_policy(state_dir.path()).unwrap();
    assert!(!malformed_svc.policy().remote_pairing_enabled);
    assert!(malformed_svc.policy_error().is_some());
    let malformed_err = malformed_svc
        .create_invite(CallerOrigin::LocalAdmin, sample_req(), now)
        .unwrap_err();
    assert!(matches!(malformed_err, PairError::PolicyDisabled));
    assert_eq!(malformed_err.rpc_code(), RpcErrorCode::Forbidden);

    // 3. Explicitly disabled policy file -> refuses invites cleanly with no parse error!
    fs::write(&expected_policy, r#"{ "remote_pairing_enabled": false }"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&expected_policy, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut disabled_svc = OapPairingService::open_with_default_policy(state_dir.path()).unwrap();
    assert!(!disabled_svc.policy().remote_pairing_enabled);
    assert!(disabled_svc.policy_error().is_none());
    let disabled_err = disabled_svc
        .create_invite(CallerOrigin::LocalAdmin, sample_req(), now)
        .unwrap_err();
    assert!(matches!(disabled_err, PairError::PolicyDisabled));
    assert_eq!(disabled_err.rpc_code(), RpcErrorCode::Forbidden);
}
