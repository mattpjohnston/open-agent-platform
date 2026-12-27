; Formal SMT-LIB2 proofs for OAP v2 In-Process Post-Quantum Pairing Boundary (oap-pair / pair-core):
;   1. Strict X25519MLKEM768 key exchange exclusivity (classical-only and classical-fallback
;      configurations are unconditionally rejected).
;   2. 6-digit SAS verification soundness bound to (ekm, host_eid, client_eid) and reservation.
;   3. Local-only pairing approval (remote HTTP/TCP and paired QUIC attempts ALWAYS return 403).
;   4. Fail-closed OS device-policy.jsonc enforcement (disabled, symlink, writable, malformed).
;   5. Scoped token least-privilege capability subset authorization via 8-bit capability masks.
;   6. Immediate revocation and expiry enforcement blocking all subsequent requests.
;   7. Single-use invite exclusive reservation preventing second-peer hijack.
;
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort EndpointId 0)
(declare-sort JoinTokenHash 0)
(declare-sort SessionEkm 0)

; Uninterpreted HKDF-SHA256 SAS derivation function bound to RFC 8446 TLS EKM and exact
; role order (host_eid first, client_eid second), mirroring pair-core::sas::SasCode.
(declare-fun derive_sas_from_ekm (SessionEkm EndpointId EndpointId) Int)

(declare-datatypes ((KxGroup 0) (Channel 0) (PolicyState 0) (GrantScope 0)
                    (InviteStatus 0) (PairingAction 0)) (
  ((KxX25519MLKEM768) (KxX25519Classical) (KxSecp256r1) (KxSecp384r1) (KxOtherClassical))
  ((ChannelLocalUds) (ChannelRemoteHttp) (ChannelPairedQuic))
  ((PolicyEnabledValid) (PolicyDisabledExplicit) (PolicySymlinkRejected)
   (PolicyWritablePermsRejected) (PolicyMalformedSchema))
  ((ScopeNone) (ScopeBaroReadOnly) (ScopeBaroRemoteConfig)
   (ScopeOapViewer) (ScopeOapOperator) (ScopeOapWorker))
  ((InvOpen) (InvReserved) (InvConfirmed) (InvRejected))
  ((ActPairOpen) (ActPairConfirm) (ActPairReject) (ActPairRevoke) (ActTunnelRequest))
))

; ============================================================================
; Model 1: Strict X25519MLKEM768 Key Exchange Exclusivity (pair-core::pq)
; ============================================================================

; Provider configuration offers strict PQ ONLY when the negotiated group is X25519MLKEM768
; AND zero classical fallback groups are offered by either peer.
(define-fun strict_pq_handshake_admitted
  ((negotiated KxGroup) (provider_offers_classical_fallback Bool) (peer_offers_pq Bool)) Bool
  (and (= negotiated KxX25519MLKEM768)
       (not provider_offers_classical_fallback)
       peer_offers_pq))

; Obligation 1 (Strict X25519MLKEM768 Required — Zero Classical Fallback):
; Handshake MUST be rejected if negotiated group is any classical group, if the provider
; advertises any classical fallback alongside X25519MLKEM768, or if the peer lacks PQ support.
(push)
(declare-const negotiated KxGroup)
(declare-const offers_fallback Bool)
(declare-const peer_pq Bool)
(assert (or (not (= negotiated KxX25519MLKEM768))
            offers_fallback
            (not peer_pq)))
(assert (strict_pq_handshake_admitted negotiated offers_fallback peer_pq))
(check-sat)
(pop)

; ============================================================================
; Model 2: 6-Digit SAS Verification & Local-Only Approval (HTTP 403 Remote)
; ============================================================================

(define-fun policy_permits_pairing ((p PolicyState)) Bool
  (= p PolicyEnabledValid))

; Valid 6-digit decimal SAS code lies strictly in [0, 999999].
(define-fun valid_sas_range ((sas Int)) Bool
  (and (>= sas 0) (< sas 1000000)))

; Local confirmation HTTP status:
;   - 403 if channel is NOT ChannelLocalUds (remote HTTP or paired QUIC ALWAYS gets 403!)
;   - 403 if device-policy.jsonc is not PolicyEnabledValid
;   - 200 iff local UDS, enabled policy, invite is InvReserved, not expired,
;     peer matches reserved_by, and candidate 6-digit SAS matches derived EKM SAS.
;   - 400 on SAS/peer/state/expiry mismatch over local UDS.
(define-fun confirm_pairing_status
  ((ch Channel) (pol PolicyState) (st InviteStatus)
   (now_unix Int) (expires_at Int)
   (reserved_peer EndpointId) (expected_peer EndpointId)
   (derived_sas Int) (candidate_sas Int)
   (has_operator_token Bool) (caller_scope GrantScope)) Int
  (ite (or (not (= ch ChannelLocalUds))
           (not (policy_permits_pairing pol)))
       403
       (ite (and (= st InvReserved)
                 (< now_unix expires_at)
                 (= reserved_peer expected_peer)
                 (valid_sas_range derived_sas)
                 (valid_sas_range candidate_sas)
                 (= candidate_sas derived_sas))
            200
            400)))

; General pairing admin endpoint status (open / confirm / reject / revoke):
(define-fun pairing_admin_status
  ((ch Channel) (pol PolicyState) (act PairingAction)
   (has_operator_token Bool) (caller_scope GrantScope)) Int
  (ite (or (= act ActPairOpen) (= act ActPairConfirm)
           (= act ActPairReject) (= act ActPairRevoke))
       (ite (and (= ch ChannelLocalUds) (policy_permits_pairing pol))
            200
            403)
       403))

; Obligation 2 (6-Digit SAS Verification Soundness):
; Local confirmation NEVER returns 200 if the candidate SAS is out of 6-digit range,
; mismatches the TLS EKM-derived SAS for (ekm, host_eid, reserved_peer), targets a
; different peer EndpointId, hits an expired invite, or targets an invite not in InvReserved.
(push)
(declare-const st InviteStatus)
(declare-const now_u Int)
(declare-const exp_u Int)
(declare-const ekm SessionEkm)
(declare-const host_eid EndpointId)
(declare-const res_peer EndpointId)
(declare-const exp_peer EndpointId)
(declare-const cand_sas Int)
(declare-const has_tok Bool)
(declare-const sc GrantScope)
(assert (let ((derived_sas (derive_sas_from_ekm ekm host_eid res_peer)))
          (and (or (not (= st InvReserved))
                   (>= now_u exp_u)
                   (not (= res_peer exp_peer))
                   (not (valid_sas_range derived_sas))
                   (not (valid_sas_range cand_sas))
                   (not (= cand_sas derived_sas)))
               (= (confirm_pairing_status ChannelLocalUds PolicyEnabledValid st now_u exp_u
                                          res_peer exp_peer derived_sas cand_sas has_tok sc)
                  200))))
(check-sat)
(pop)

; Obligation 3 (Local-Only Approval — Unconditional 403 for Remote Attempts):
; Any remote client (ChannelRemoteHttp or ChannelPairedQuic) attempting to open, confirm,
; reject, or revoke pairing ALWAYS receives HTTP 403 — even with a valid operator bearer
; token, ScopeOapOperator, valid enabled policy, and matching 6-digit SAS.
(push)
(declare-const ch Channel)
(declare-const pol PolicyState)
(declare-const act PairingAction)
(declare-const st InviteStatus)
(declare-const now_u Int)
(declare-const exp_u Int)
(declare-const peer EndpointId)
(declare-const sas Int)
(declare-const has_tok Bool)
(declare-const sc GrantScope)
(assert (or (= ch ChannelRemoteHttp) (= ch ChannelPairedQuic)))
(assert (or (= act ActPairOpen) (= act ActPairConfirm)
            (= act ActPairReject) (= act ActPairRevoke)))
(assert (or (not (= (pairing_admin_status ch pol act has_tok sc) 403))
            (not (= (confirm_pairing_status ch pol st now_u exp_u peer peer sas sas has_tok sc) 403))))
(check-sat)
(pop)

; ============================================================================
; Model 3: Capability Bitmask Least-Privilege Subset Check & Revocation
; ============================================================================
;
; 8-bit capability mask encoding (matches pair-core::grant::Capability):
;   bit 0 (#x01) = OapReadRuns
;   bit 1 (#x02) = OapApproveGate
;   bit 2 (#x04) = OapSteerRun
;   bit 3 (#x08) = OapWorkerSession
;   bit 4 (#x10) = BaroReadTelemetry / BaroRequestBackfill
;   bit 5 (#x20) = BaroRemoteConfig
;   bit 6 (#x40) = BaroShutdown       (NEVER granted remotely)
;   bit 7 (#x80) = LocalPairingAdmin  (NEVER granted remotely)

(define-fun scope_cap_mask ((s GrantScope)) (_ BitVec 8)
  (ite (= s ScopeBaroReadOnly)    #x10
  (ite (= s ScopeBaroRemoteConfig) #x30
  (ite (= s ScopeOapViewer)       #x01
  (ite (= s ScopeOapOperator)     #x07
  (ite (= s ScopeOapWorker)       #x08
       #x00))))))

; Bitvector subset relation: sub is a subset of sup iff (sub & ~sup) == 0.
(define-fun cap_subset ((sub (_ BitVec 8)) (sup (_ BitVec 8))) Bool
  (= (bvand sub (bvnot sup)) #x00))

; Grant liveness at timestamp now_unix: neither revoked nor expired.
(define-fun grant_active ((revoked Bool) (has_expiry Bool) (expires_at Int) (now_unix Int)) Bool
  (and (not revoked)
       (=> has_expiry (< now_unix expires_at))))

; Paired tunnel authorization check:
; Requires enabled policy, strict PQ handshake, active (non-revoked, non-expired) grant,
; valid token signature & EndpointId match, non-empty requested capabilities, and
; least-privilege chain: req_mask ⊆ token_mask ⊆ scope_cap_mask(grant_scope).
(define-fun paired_request_authorized
  ((pol PolicyState)
   (pq_ok Bool)
   (sig_valid Bool)
   (token_eid EndpointId) (peer_eid EndpointId)
   (revoked Bool) (has_expiry Bool) (expires_at Int) (now_unix Int)
   (grant_scope GrantScope)
   (token_mask (_ BitVec 8))
   (req_mask (_ BitVec 8))) Bool
  (and (policy_permits_pairing pol)
       pq_ok
       sig_valid
       (= token_eid peer_eid)
       (grant_active revoked has_expiry expires_at now_unix)
       (not (= req_mask #x00))
       (cap_subset token_mask (scope_cap_mask grant_scope))
       (cap_subset req_mask token_mask)))

; Obligation 4 (Fail-Closed OS device-policy.jsonc Enforcement):
; Any policy violation (disabled, symlink, group/world-writable, malformed schema) denies
; BOTH all local pairing admin actions (returning 403) AND all paired tunnel requests.
(push)
(declare-const pol PolicyState)
(declare-const act PairingAction)
(declare-const has_tok Bool)
(declare-const sc GrantScope)
(declare-const pq_ok Bool)
(declare-const sig_ok Bool)
(declare-const eid EndpointId)
(declare-const revoked Bool)
(declare-const has_exp Bool)
(declare-const exp_u Int)
(declare-const now_u Int)
(declare-const tok_mask (_ BitVec 8))
(declare-const req_mask (_ BitVec 8))
(assert (not (= pol PolicyEnabledValid)))
(assert (or (not (= (pairing_admin_status ChannelLocalUds pol act has_tok sc) 403))
            (paired_request_authorized pol pq_ok sig_ok eid eid revoked has_exp exp_u now_u
                                       sc tok_mask req_mask)))
(check-sat)
(pop)

; Obligation 5 (Least-Privilege Scoped Token Subset Authorization & Scope Isolation):
; Across all 8-bit capability masks and all GrantScopes:
;   (a) Any authorized request MUST satisfy req_mask ⊆ scope_cap_mask(grant_scope).
;   (b) No remote scope can EVER authorize BaroShutdown (#x40) or LocalPairingAdmin (#x80).
;   (c) ScopeOapViewer can NEVER authorize mutate/approve/steer/worker (#x0e).
;   (d) ScopeOapWorker can NEVER authorize viewer/operator capabilities (#x07).
;   (e) ScopeOapOperator can NEVER authorize worker session (#x08).
;   (f) Baro scopes (ScopeBaroReadOnly / ScopeBaroRemoteConfig) can NEVER authorize OAP caps (#x0f).
(push)
(declare-const pol PolicyState)
(declare-const pq_ok Bool)
(declare-const sig_ok Bool)
(declare-const eid EndpointId)
(declare-const revoked Bool)
(declare-const has_exp Bool)
(declare-const exp_u Int)
(declare-const now_u Int)
(declare-const sc GrantScope)
(declare-const tok_mask (_ BitVec 8))
(declare-const req_mask (_ BitVec 8))
(assert (paired_request_authorized pol pq_ok sig_ok eid eid revoked has_exp exp_u now_u
                                   sc tok_mask req_mask))
(assert (or (not (cap_subset req_mask (scope_cap_mask sc)))
            (not (= (bvand req_mask #xc0) #x00))
            (and (= sc ScopeOapViewer)   (not (= (bvand req_mask #x0e) #x00)))
            (and (= sc ScopeOapWorker)   (not (= (bvand req_mask #x07) #x00)))
            (and (= sc ScopeOapOperator) (not (= (bvand req_mask #x08) #x00)))
            (and (or (= sc ScopeBaroReadOnly) (= sc ScopeBaroRemoteConfig))
                 (not (= (bvand req_mask #x0f) #x00)))))
(check-sat)
(pop)

; Obligation 6 (Immediate Revocation & Expiry Block Subsequent Requests):
; After revoke_peer(target) transitions revoked_after(target) = true (preserving all prior
; revocations), ANY subsequent request from target MUST fail immediately — even with valid
; PQ handshake, valid signature, unexpired TTL, matching EndpointId, and ScopeOapOperator.
; Likewise, any expired grant (has_expiry /\ now_unix >= expires_at) MUST fail.
(push)
(declare-fun revoked_before (EndpointId) Bool)
(declare-fun revoked_after (EndpointId) Bool)
(declare-const target EndpointId)
(declare-const other EndpointId)
(declare-const has_exp Bool)
(declare-const exp_u Int)
(declare-const now_u Int)
(declare-const sc GrantScope)
(declare-const tok_mask (_ BitVec 8))
(declare-const req_mask (_ BitVec 8))
; Revocation transition on target:
(assert (forall ((p EndpointId))
          (= (revoked_after p) (ite (= p target) true (revoked_before p)))))
(assert (or (paired_request_authorized PolicyEnabledValid true true target target
                                       (revoked_after target) has_exp exp_u now_u
                                       sc tok_mask req_mask)
            (and (revoked_before other) (not (revoked_after other)))
            (and has_exp (>= now_u exp_u)
                 (paired_request_authorized PolicyEnabledValid true true other other
                                            false true exp_u now_u sc tok_mask req_mask))))
(check-sat)
(pop)

; ============================================================================
; Model 4: Single-Use Invite Exclusive Reservation (pair-core::pending)
; ============================================================================

; Reservation succeeds ONLY if token hash matches, invite is unexpired, and either:
;   - status is InvOpen, OR
;   - status is InvReserved AND remote_eid == reserved_by (idempotent crash-recovery retry).
(define-fun reserve_invite_allowed
  ((token_hash JoinTokenHash) (expected_hash JoinTokenHash)
   (st InviteStatus) (now_unix Int) (expires_at Int)
   (reserved_by EndpointId) (remote_eid EndpointId)) Bool
  (and (= token_hash expected_hash)
       (< now_unix expires_at)
       (or (= st InvOpen)
           (and (= st InvReserved) (= reserved_by remote_eid)))))

; Obligation 7 (Single-Use Invite Anti-Hijack):
; Once an invite is reserved by peer_a (or already confirmed/rejected), no distinct peer_b != peer_a
; can ever reserve or hijack the invite — even when presenting the exact valid join_token.
(push)
(declare-const h JoinTokenHash)
(declare-const st InviteStatus)
(declare-const now_u Int)
(declare-const exp_u Int)
(declare-const peer_a EndpointId)
(declare-const peer_b EndpointId)
(assert (not (= peer_a peer_b)))
(assert (or (= st InvReserved) (= st InvConfirmed) (= st InvRejected)))
(assert (reserve_invite_allowed h h st now_u exp_u peer_a peer_b))
(check-sat)
(pop)
