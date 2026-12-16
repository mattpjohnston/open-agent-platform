; Formal SMT-LIB2 proof for M6 Browser OIDC PKCE & HttpOnly Session Cookie Auth:
;   1. Expired, watermark-evicted, revoked, or policy-denied session cookies are never accepted.
;   2. OIDC callbacks with mismatched state/nonce/aud/azp, replayed flows, or expired flow cookies are never accepted.
;   3. Cookie-authenticated mutating requests without valid CSRF token, valid Origin, or non-cross-site Sec-Fetch-Site are denied.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun session_valid ((sig_ok Bool) (sid_present Bool) (csrf_present Bool)
                           (now_unix Int) (exp_unix Int) (min_valid_exp Int)
                           (revoked Bool) (policy_ok Bool)) Bool
  (and sig_ok
       sid_present
       csrf_present
       (< now_unix exp_unix)
       (< min_valid_exp exp_unix)
       (not revoked)
       policy_ok))

(define-fun callback_accepted ((flow_sig_ok Bool) (now_unix Int) (flow_exp Int)
                               (flow_replayed Bool) (state_match Bool)
                               (nonce_match Bool) (aud_azp_match Bool)
                               (id_token_ok Bool)) Bool
  (and flow_sig_ok
       (< now_unix flow_exp)
       (not flow_replayed)
       state_match
       nonce_match
       aud_azp_match
       id_token_ok))

(define-fun request_allowed ((has_bearer Bool) (session_ok Bool) (is_mutating Bool)
                             (cross_site Bool) (origin_ok Bool) (csrf_match Bool)) Bool
  (or has_bearer
      (and session_ok
           (=> is_mutating (and (not cross_site) origin_ok csrf_match)))))

; Property 1: Expired, watermark-evicted, revoked, unsigned, or policy-denied sessions MUST NEVER authenticate.
(push)
(declare-const sig_ok Bool)
(declare-const sid_present Bool)
(declare-const csrf_present Bool)
(declare-const now_unix Int)
(declare-const exp_unix Int)
(declare-const min_valid_exp Int)
(declare-const revoked Bool)
(declare-const policy_ok Bool)
(assert (or (>= now_unix exp_unix) (<= exp_unix min_valid_exp) revoked (not policy_ok) (not sig_ok)))
(assert (session_valid sig_ok sid_present csrf_present now_unix exp_unix min_valid_exp revoked policy_ok))
(check-sat)
(pop)

; Property 2: OIDC callback MUST FAIL on replayed flow, aud/azp mismatch, state/nonce mismatch, or expired flow cookie.
(push)
(declare-const flow_sig_ok Bool)
(declare-const now_unix Int)
(declare-const flow_exp Int)
(declare-const flow_replayed Bool)
(declare-const state_match Bool)
(declare-const nonce_match Bool)
(declare-const aud_azp_match Bool)
(declare-const id_token_ok Bool)
(assert (or (not flow_sig_ok) (>= now_unix flow_exp) flow_replayed (not state_match) (not nonce_match) (not aud_azp_match) (not id_token_ok)))
(assert (callback_accepted flow_sig_ok now_unix flow_exp flow_replayed state_match nonce_match aud_azp_match id_token_ok))
(check-sat)
(pop)

; Property 3: Cookie-authenticated mutating requests MUST FAIL without matching CSRF, origin check, or on cross-site fetch.
(push)
(declare-const session_ok Bool)
(declare-const is_mutating Bool)
(declare-const cross_site Bool)
(declare-const origin_ok Bool)
(declare-const csrf_match Bool)
(assert session_ok)
(assert is_mutating)
(assert (or cross_site (not origin_ok) (not csrf_match)))
(assert (request_allowed false session_ok is_mutating cross_site origin_ok csrf_match))
(check-sat)
(pop)

; Property 4 (M7 Restart-Persistent Revocations & Flow Replay):
; Even when in-memory caches reset after server restart (mem_revoked=false, mem_flow_replayed=false),
; persisted SQLite revocations or store read errors MUST reject the session / callback fail-closed.
(define-fun effective_revoked ((mem_revoked Bool) (db_revoked Bool) (db_err Bool)) Bool
  (or mem_revoked db_revoked db_err))

(push)
(declare-const sig_ok Bool)
(declare-const sid_present Bool)
(declare-const csrf_present Bool)
(declare-const now_unix Int)
(declare-const exp_unix Int)
(declare-const min_valid_exp Int)
(declare-const db_revoked Bool)
(declare-const db_err Bool)
(declare-const policy_ok Bool)
(assert (or db_revoked db_err))
(assert (session_valid sig_ok sid_present csrf_present now_unix exp_unix min_valid_exp
                       (effective_revoked false db_revoked db_err) policy_ok))
(check-sat)
(pop)
