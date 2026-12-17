; Formal SMT-LIB2 proof for M3 Governance: Diff Path-Scope Dominance, PacingBudget Backpressure,
; PublishWindow Enforcement, Craft Uncapped Symmetry, and Monotonic Gate Resolution.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun scope_allowed ((has_allow Bool) (in_allow Bool) (is_denied Bool) (is_restricted Bool)) Bool
  (and (not is_denied)
       (not is_restricted)
       (=> has_allow in_allow)))

(define-fun pacing_allowed ((is_craft Bool)
                            (max_pending Int) (pending Int)
                            (max_outbound Int) (outbound Int)) Bool
  (ite is_craft
       true
       (and (=> (> max_pending 0) (< pending max_pending))
            (=> (> max_outbound 0) (< outbound max_outbound)))))

(define-fun window_allowed ((is_craft Bool) (has_window Bool) (in_window Bool)) Bool
  (ite is_craft
       true
       (=> has_window in_window)))

(define-fun can_publish ((is_craft Bool) (has_allow Bool) (in_allow Bool) (is_denied Bool) (is_restricted Bool)
                         (max_pending Int) (pending Int) (max_outbound Int) (outbound Int)
                         (has_window Bool) (in_window Bool)
                         (secret_free Bool) (verify_ok Bool)) Bool
  (and (scope_allowed has_allow in_allow is_denied is_restricted)
       (pacing_allowed is_craft max_pending pending max_outbound outbound)
       (window_allowed is_craft has_window in_window)
       secret_free
       verify_ok))

; Gate decisions encoded as Int: 0 = pending, 1 = approved, 2 = rejected
(define-fun valid_gate_decision ((d Int)) Bool
  (or (= d 0) (= d 1) (= d 2)))

(define-fun can_resolve_gate ((cur Int) (next Int)) Bool
  (and (= cur 0)
       (or (= next 1) (= next 2))))

; Property 1: Denied or restricted (.git/.mcp.json) paths ALWAYS block scope even when allowlist matches.
(push)
(declare-const has_allow Bool)
(declare-const in_allow Bool)
(declare-const is_denied Bool)
(declare-const is_restricted Bool)
(assert (or is_denied is_restricted))
(assert (scope_allowed has_allow in_allow is_denied is_restricted))
(check-sat)
(pop)

; Property 2: Saturated PacingBudget ALWAYS blocks Chore Mode publishing.
(push)
(declare-const has_allow Bool)
(declare-const in_allow Bool)
(declare-const is_denied Bool)
(declare-const is_restricted Bool)
(declare-const max_pending Int)
(declare-const pending Int)
(declare-const max_outbound Int)
(declare-const outbound Int)
(declare-const has_window Bool)
(declare-const in_window Bool)
(declare-const secret_free Bool)
(declare-const verify_ok Bool)
(assert (or (and (> max_pending 0) (>= pending max_pending))
            (and (> max_outbound 0) (>= outbound max_outbound))))
(assert (can_publish false has_allow in_allow is_denied is_restricted
                     max_pending pending max_outbound outbound
                     has_window in_window secret_free verify_ok))
(check-sat)
(pop)

; Property 3: Outside publish_window ALWAYS blocks Chore Mode, while Craft Mode is NEVER throttled
; by PacingBudget or publish_window when scope, secret scan, and verify pass.
(push)
(declare-const max_pending Int)
(declare-const pending Int)
(declare-const max_outbound Int)
(declare-const outbound Int)
(declare-const in_window Bool)
(assert (or (and (not in_window)
                 (can_publish false false true false false max_pending pending max_outbound outbound true in_window true true))
            (not (can_publish true false true false false max_pending pending max_outbound outbound true false true true))))
(check-sat)
(pop)

; Property 4: Terminal gate decisions (approved=1, rejected=2) can never transition again or return to pending=0.
(push)
(declare-const cur Int)
(declare-const next Int)
(assert (valid_gate_decision cur))
(assert (valid_gate_decision next))
(assert (or (and (not (= cur 0)) (can_resolve_gate cur next))
            (can_resolve_gate cur 0)))
(check-sat)
(pop)

; M7 Authoritative Mode, Monotonic Base-Branch Policy Composition & Mandatory Chore Verify Isolation.
; Modes encoded as Int: 0 = craft, 1 = chore.
(define-fun mode_matches ((persisted_mode Int) (requested_mode Int) (has_req_mode Bool)) Bool
  (=> has_req_mode (= requested_mode persisted_mode)))

(define-fun monotonic_verify_runner_ok ((persisted_mode Int) (has_verify Bool) (runner_isolated Bool) (explicit_direct Bool)) Bool
  (and (=> (and (= persisted_mode 1) explicit_direct) false)
       (=> (and (= persisted_mode 1) has_verify) runner_isolated)))

(define-fun can_publish_m7 ((persisted_mode Int) (requested_mode Int) (has_req_mode Bool)
                            (base_scope_ok Bool) (caller_scope_ok Bool)
                            (base_window_ok Bool) (caller_window_ok Bool)
                            (base_pacing_ok Bool) (caller_pacing_ok Bool)
                            (base_verify_ok Bool) (caller_verify_ok Bool)
                            (has_verify Bool) (runner_isolated Bool) (explicit_direct Bool)
                            (secret_free Bool)) Bool
  (and (or (= persisted_mode 0) (= persisted_mode 1))
       (mode_matches persisted_mode requested_mode has_req_mode)
       base_scope_ok
       caller_scope_ok
       (=> (= persisted_mode 1) (and base_window_ok caller_window_ok base_pacing_ok caller_pacing_ok))
       base_verify_ok
       caller_verify_ok
       (monotonic_verify_runner_ok persisted_mode has_verify runner_isolated explicit_direct)
       secret_free))

; Property 5: Caller flags can NEVER downgrade persisted chore mode to craft, weaken base-branch
; scope/window/pacing/verify rules, or run chore verification on a non-isolated direct runner.
(push)
(declare-const persisted_mode Int)
(declare-const requested_mode Int)
(declare-const has_req_mode Bool)
(declare-const base_scope_ok Bool)
(declare-const caller_scope_ok Bool)
(declare-const base_window_ok Bool)
(declare-const caller_window_ok Bool)
(declare-const base_pacing_ok Bool)
(declare-const caller_pacing_ok Bool)
(declare-const base_verify_ok Bool)
(declare-const caller_verify_ok Bool)
(declare-const has_verify Bool)
(declare-const runner_isolated Bool)
(declare-const explicit_direct Bool)
(declare-const secret_free Bool)
(assert (or (and has_req_mode (not (= requested_mode persisted_mode)))
            (not base_scope_ok)
            (and (= persisted_mode 1) (not base_window_ok))
            (and (= persisted_mode 1) (not base_pacing_ok))
            (not base_verify_ok)
            (and (= persisted_mode 1) has_verify (not runner_isolated))
            (and (= persisted_mode 1) explicit_direct)))
(assert (can_publish_m7 persisted_mode requested_mode has_req_mode
                        base_scope_ok caller_scope_ok
                        base_window_ok caller_window_ok
                        base_pacing_ok caller_pacing_ok
                        base_verify_ok caller_verify_ok
                        has_verify runner_isolated explicit_direct secret_free))
(check-sat)
(pop)

; Property 6 (M7 Action/Intent-Bound Approvals & Atomic Chore Reservation):
; Gate actions encoded as Int: 0 = unbound, 1 = spawn, 2 = bench, 3 = publish.
; Publish approval MUST require action == publish (3), decision == approved (1), and exact intent digest
; match (base_commit, patch_sha256, target, branch, policy). Concurrent Chore reservations with
; committed + reserved >= max_outbound can never admit another racer.
(define-fun publish_approval_valid ((gate_action Int) (gate_decision Int)
                                    (base_match Bool) (patch_match Bool)
                                    (target_match Bool) (policy_match Bool)) Bool
  (and (= gate_action 3)
       (= gate_decision 1)
       base_match
       patch_match
       target_match
       policy_match))

(define-fun atomic_reserve_admitted ((is_craft Bool) (max_outbound Int)
                                     (committed Int) (reserved Int)) Bool
  (ite is_craft
       true
       (=> (> max_outbound 0) (< (+ committed reserved) max_outbound))))

(push)
(declare-const gate_action Int)
(declare-const gate_decision Int)
(declare-const base_match Bool)
(declare-const patch_match Bool)
(declare-const target_match Bool)
(declare-const policy_match Bool)
(assert (or (not (= gate_action 3))
            (not (= gate_decision 1))
            (not base_match)
            (not patch_match)
            (not target_match)
            (not policy_match)))
(assert (publish_approval_valid gate_action gate_decision base_match patch_match target_match policy_match))
(check-sat)
(pop)

(push)
(declare-const max_outbound Int)
(declare-const committed Int)
(declare-const reserved Int)
(assert (> max_outbound 0))
(assert (>= committed 0))
(assert (>= reserved 0))
(assert (>= (+ committed reserved) max_outbound))
(assert (atomic_reserve_admitted false max_outbound committed reserved))
(check-sat)
(pop)
