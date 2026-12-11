; Formal SMT-LIB2 proof for RunStatus lifecycle DAG and canary-leak dominance.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-datatypes () ((RunStatus (Pending) (Running) (Succeeded) (Failed) (Cancelled) (Blocked))))

(define-fun is_terminal ((s RunStatus)) Bool
  (or (= s Succeeded) (= s Failed) (= s Cancelled) (= s Blocked)))

(define-fun can_transition ((from RunStatus) (to RunStatus)) Bool
  (ite (= from Pending)
       (or (= to Pending) (= to Running) (= to Failed) (= to Cancelled) (= to Blocked))
       (ite (= from Running)
            (or (= to Running) (= to Succeeded) (= to Failed) (= to Cancelled) (= to Blocked))
            false)))

(define-fun classify_final_status ((canary_leak Bool) (other_sec_err Bool) (cancelled Bool)
                                   (chore_timeout Bool) (exit_ok Bool)) RunStatus
  (ite (or canary_leak other_sec_err)
       Blocked
       (ite cancelled
            Cancelled
            (ite (and (not chore_timeout) exit_ok)
                 Succeeded
                 Failed))))

; Property 1: Terminal states admit ZERO outgoing transitions.
(push)
(declare-const s RunStatus)
(declare-const next RunStatus)
(assert (is_terminal s))
(assert (can_transition s next))
(check-sat)
(pop)

; Property 2: Pending can NEVER transition directly to Succeeded (bypassing Running).
(push)
(assert (can_transition Pending Succeeded))
(check-sat)
(pop)

; Property 3: Canary leak ALWAYS dominates classification into Blocked final status.
(push)
(declare-const other_sec_err Bool)
(declare-const cancelled Bool)
(declare-const chore_timeout Bool)
(declare-const exit_ok Bool)
(assert (not (= (classify_final_status true other_sec_err cancelled chore_timeout exit_ok) Blocked)))
(check-sat)
(pop)
