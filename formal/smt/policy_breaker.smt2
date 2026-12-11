; Formal SMT-LIB2 proof for Craft/Chore Policy & Breaker invariants.
; Every (check-sat) asserts the NEGATION of an invariant and must return unsat.

(define-fun policy_valid ((is_craft Bool) (max_dur Real) (max_reqs Int) (max_spend Real)) Bool
  (and
    (>= max_dur 0.0)
    (>= max_reqs 0)
    (>= max_spend 0.0)
    (=> is_craft (and (= max_dur 0.0) (= max_reqs 0) (= max_spend 0.0)))))

(define-fun breaker_trips ((is_craft Bool) (already_tripped Bool) (req_trip Bool)
                           (max_dur Real) (elapsed Real)
                           (max_reqs Int) (reqs Int)
                           (max_spend Real) (spend Real)) Bool
  (ite is_craft
       false
       (or already_tripped
           req_trip
           (and (> max_dur 0.0) (>= elapsed max_dur))
           (and (> max_reqs 0) (>= reqs max_reqs))
           (and (> max_spend 0.0) (>= spend max_spend)))))

; Property 1: Craft mode valid policies can NEVER have any positive limit.
(push)
(declare-const max_dur Real)
(declare-const max_reqs Int)
(declare-const max_spend Real)
(assert (policy_valid true max_dur max_reqs max_spend))
(assert (or (> max_dur 0.0) (> max_reqs 0) (> max_spend 0.0)))
(check-sat)
(pop)

; Property 2: Craft mode NEVER trips for any sequence of requests, elapsed time, spend, or manual Trip().
(push)
(declare-const already_tripped Bool)
(declare-const req_trip Bool)
(declare-const max_dur Real)
(declare-const elapsed Real)
(declare-const max_reqs Int)
(declare-const reqs Int)
(declare-const max_spend Real)
(declare-const spend Real)
(assert (policy_valid true max_dur max_reqs max_spend))
(assert (breaker_trips true already_tripped req_trip max_dur elapsed max_reqs reqs max_spend spend))
(check-sat)
(pop)

; Property 3: Chore mode ALWAYS trips if any positive limit is met/exceeded, and remains latched once tripped.
(push)
(declare-const already_tripped Bool)
(declare-const req_trip Bool)
(declare-const max_dur Real)
(declare-const elapsed Real)
(declare-const max_reqs Int)
(declare-const reqs Int)
(declare-const max_spend Real)
(declare-const spend Real)
(declare-const next_tripped Bool)
(assert (policy_valid false max_dur max_reqs max_spend))
(assert (= next_tripped (breaker_trips false already_tripped req_trip max_dur elapsed max_reqs reqs max_spend spend)))
(assert (or
  (and already_tripped (not next_tripped))
  (and (> max_dur 0.0) (>= elapsed max_dur) (not next_tripped))
  (and (> max_reqs 0) (>= reqs max_reqs) (not next_tripped))
  (and (> max_spend 0.0) (>= spend max_spend) (not next_tripped))))
(check-sat)
(pop)
