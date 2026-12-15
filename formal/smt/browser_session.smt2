; Formal SMT-LIB2 proof for M6 Browser OIDC PKCE & HttpOnly Session Cookie Auth:
;   1. Expired or revoked session cookies are never accepted.
;   2. OIDC callbacks with mismatched state/nonce or expired flow cookie are never accepted.
;   3. Cookie-authenticated mutating requests without valid CSRF token or cross-site are denied.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun session_valid ((sig_ok Bool) (sid_present Bool) (csrf_present Bool)
                           (now_unix Int) (exp_unix Int) (revoked Bool)) Bool
  (and sig_ok
       sid_present
       csrf_present
       (< now_unix exp_unix)
       (not revoked)))

(define-fun callback_accepted ((flow_sig_ok Bool) (now_unix Int) (flow_exp Int)
                               (state_match Bool) (nonce_match Bool) (id_token_ok Bool)) Bool
  (and flow_sig_ok
       (< now_unix flow_exp)
       state_match
       nonce_match
       id_token_ok))

(define-fun request_allowed ((has_bearer Bool) (session_ok Bool) (is_mutating Bool)
                             (cross_site Bool) (csrf_match Bool)) Bool
  (or has_bearer
      (and session_ok
           (=> is_mutating (and (not cross_site) csrf_match)))))

; Property 1: Expired or revoked session cookies MUST NEVER authenticate.
(push)
(declare-const sig_ok Bool)
(declare-const sid_present Bool)
(declare-const csrf_present Bool)
(declare-const now_unix Int)
(declare-const exp_unix Int)
(declare-const revoked Bool)
(assert (or (>= now_unix exp_unix) revoked (not sig_ok)))
(assert (session_valid sig_ok sid_present csrf_present now_unix exp_unix revoked))
(check-sat)
(pop)

; Property 2: OIDC callback MUST FAIL on state mismatch, nonce mismatch, or expired flow cookie.
(push)
(declare-const flow_sig_ok Bool)
(declare-const now_unix Int)
(declare-const flow_exp Int)
(declare-const state_match Bool)
(declare-const nonce_match Bool)
(declare-const id_token_ok Bool)
(assert (or (not flow_sig_ok) (>= now_unix flow_exp) (not state_match) (not nonce_match) (not id_token_ok)))
(assert (callback_accepted flow_sig_ok now_unix flow_exp state_match nonce_match id_token_ok))
(check-sat)
(pop)

; Property 3: Cookie-authenticated mutating requests MUST FAIL without matching CSRF or on cross-site fetch.
(push)
(declare-const session_ok Bool)
(declare-const is_mutating Bool)
(declare-const cross_site Bool)
(declare-const csrf_match Bool)
(assert session_ok)
(assert is_mutating)
(assert (or cross_site (not csrf_match)))
(assert (request_allowed false session_ok is_mutating cross_site csrf_match))
(check-sat)
(pop)
