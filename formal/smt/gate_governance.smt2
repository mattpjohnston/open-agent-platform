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
