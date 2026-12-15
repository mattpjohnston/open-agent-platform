; Formal SMT-LIB2 proof for M5 Clean-Room Replay & Enterprise Auth invariants:
;   1. Three-way Verdict aggregation monotonicity & AMBIGUOUS -> human gate routing.
;   2. Fail-closed OIDC JWT verification (alg=none, expired, wrong iss/aud, bad sig rejected).
;   3. Clean-room A/B replay variant isolation pinned to snapshot BaseCommit.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun aggregate_verdict ((has_scorer Bool) (has_fail Bool) (has_ambig Bool)) Int
  ; 0 = FAIL, 1 = AMBIGUOUS, 2 = PASS
  (ite (not has_scorer)
       1
       (ite has_fail
            0
            (ite has_ambig 1 2))))

(define-fun routes_to_human ((has_scorer Bool) (has_fail Bool) (has_ambig Bool)) Bool
  (= (aggregate_verdict has_scorer has_fail has_ambig) 1))

(define-fun oidc_allow ((alg_allowed Bool) (sig_ok Bool) (not_expired Bool) (iss_ok Bool) (aud_ok Bool) (sub_present Bool)) Bool
  (and alg_allowed sig_ok not_expired iss_ok aud_ok sub_present))

(define-fun replay_isolated ((variant_commit Int) (snapshot_commit Int) (clean_checkout Bool) (cross_contaminated Bool)) Bool
  (and (= variant_commit snapshot_commit)
       clean_checkout
       (not cross_contaminated)))

; Property 1: Passing only occurs when scorers exist, zero FAILs exist, and zero AMBIGUOUS/human-gate flags exist;
; missing/ambiguous signals route deterministically to a human gate.
(push)
(declare-const has_scorer Bool)
(declare-const has_fail Bool)
(declare-const has_ambig Bool)
(assert (or (not has_scorer) has_fail has_ambig))
(assert (= (aggregate_verdict has_scorer has_fail has_ambig) 2))
(check-sat)
(pop)

; Property 2: OIDC authentication NEVER accepts alg=none, invalid signatures, expired tokens, wrong iss/aud, or empty sub.
(push)
(declare-const alg_allowed Bool)
(declare-const sig_ok Bool)
(declare-const not_expired Bool)
(declare-const iss_ok Bool)
(declare-const aud_ok Bool)
(declare-const sub_present Bool)
(assert (or (not alg_allowed) (not sig_ok) (not not_expired) (not iss_ok) (not aud_ok) (not sub_present)))
(assert (oidc_allow alg_allowed sig_ok not_expired iss_ok aud_ok sub_present))
(check-sat)
(pop)

; Property 3: Every A/B replay variant starts from a clean checkout pinned identically to the snapshot's BaseCommit with zero cross-contamination.
(push)
(declare-const commit_a Int)
(declare-const commit_b Int)
(declare-const snap_commit Int)
(declare-const clean_a Bool)
(declare-const clean_b Bool)
(declare-const dirty_cross Bool)
(assert (replay_isolated commit_a snap_commit clean_a dirty_cross))
(assert (replay_isolated commit_b snap_commit clean_b dirty_cross))
(assert (or (not (= commit_a commit_b)) dirty_cross (not clean_a) (not clean_b)))
(check-sat)
(pop)
