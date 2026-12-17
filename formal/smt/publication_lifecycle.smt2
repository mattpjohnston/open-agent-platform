; Formal SMT-LIB2 proof for M7 Crash-Safe Publication Lifecycle (#59):
;   1. Published is strictly terminal (no legal outgoing transition).
;   2. Ambiguous external-effect recovery (push_pending / pr_pending) NEVER repeats
;      PushBranch or OpenPR without remote reconciliation first.
;   3. Non-reconcilable publishers in push_pending / pr_pending ALWAYS fail closed
;      into reconciliation_required and NEVER repeat side effects.
;   4. Pacing reservations are NEVER released once push_pending has been entered.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; Publication states:
;   0 = prepared
;   1 = reserved
;   2 = push_pending
;   3 = pushed
;   4 = pr_pending
;   5 = published
;   6 = reconciliation_required
;   7 = failed

(define-fun valid_pub_state ((s Int)) Bool
  (and (>= s 0) (<= s 7)))

(define-fun legal_pub_transition ((from Int) (to Int)) Bool
  (and (valid_pub_state from)
       (valid_pub_state to)
       (or (and (= from to) (not (= from 5)))
           (and (= from 0) (or (= to 1) (= to 7)))
           (and (= from 1) (or (= to 2) (= to 7)))
           (and (= from 2) (or (= to 3) (= to 6) (= to 7)))
           (and (= from 3) (or (= to 4) (= to 5) (= to 6) (= to 7)))
           (and (= from 4) (or (= to 5) (= to 6) (= to 7)))
           (and (= from 6) (or (= to 2) (= to 3) (= to 4) (= to 5) (= to 7)))
           (and (= from 7) (or (= to 0) (= to 1))))))

(define-fun repeat_push_allowed ((state Int) (reconciled Bool) (can_reconcile Bool) (remote_branch_exists Bool)) Bool
  (and (or (= state 1)
           (and (or (= state 2) (= state 6))
                can_reconcile
                reconciled
                (not remote_branch_exists)))))

(define-fun repeat_pr_allowed ((state Int) (is_recovering Bool) (reconciled Bool) (can_reconcile Bool) (remote_pr_exists Bool)) Bool
  (and (or (and (= state 3) (not is_recovering))
           (and (or (= state 3) (= state 4)) is_recovering can_reconcile reconciled (not remote_pr_exists)))
       (not remote_pr_exists)))

(define-fun non_reconcilable_next_state ((state Int) (is_recovering Bool) (can_reconcile Bool)) Int
  (ite (and (not can_reconcile) is_recovering (or (= state 2) (= state 3) (= state 4) (= state 6)))
       6
       state))

(define-fun release_on_failure_allowed ((entered_external_effect Bool) (committed Bool)) Bool
  (and (not entered_external_effect) (not committed)))

; Aged reservations (>=3600s) may only be released during recovery as part of an atomic
; BeginPublicationAttempt transaction that checks Chore pacing and commits a fresh active
; replacement reservation in the same SQLite IMMEDIATE transaction.
(define-fun reservation_fresh ((res_is_active Bool) (res_age_sec Int)) Bool
  (and res_is_active (>= res_age_sec 0) (< res_age_sec 3600)))

(define-fun atomic_aged_replacement_commits ((is_chore Bool) (committed Bool) (old_age_sec Int) (count Int) (limit Int) (new_res_active Bool) (new_res_age_sec Int)) Bool
  (and (not committed)
       (>= old_age_sec 3600)
       (or (not is_chore) (<= limit 0) (< count limit))
       (reservation_fresh new_res_active new_res_age_sec)))

; Property 1: Published (5) is strictly terminal — no state transition ever leaves published.
(push)
(declare-const next_state Int)
(assert (legal_pub_transition 5 next_state))
(check-sat)
(pop)

; Property 2: Recovering from push_pending (2), pushed (3), or pr_pending (4) NEVER repeats
; PushBranch or OpenPR without completing reconciliation and confirming the external effect is absent.
(push)
(declare-const state Int)
(declare-const reconciled Bool)
(declare-const can_reconcile Bool)
(declare-const remote_branch_exists Bool)
(declare-const remote_pr_exists Bool)
(assert (or (and (= state 2)
                 (or (not reconciled) remote_branch_exists)
                 (repeat_push_allowed state reconciled can_reconcile remote_branch_exists))
            (and (or (= state 3) (= state 4))
                 (or (not reconciled) (not can_reconcile) remote_pr_exists)
                 (repeat_pr_allowed state true reconciled can_reconcile remote_pr_exists))))
(check-sat)
(pop)

; Property 3: A non-reconcilable publisher recovering from push_pending (2), pushed (3), or
; pr_pending (4) ALWAYS transitions to reconciliation_required (6) and NEVER repeats PushBranch or OpenPR.
(push)
(declare-const state Int)
(declare-const reconciled Bool)
(declare-const remote_branch_exists Bool)
(declare-const remote_pr_exists Bool)
(assert (or (= state 2) (= state 3) (= state 4)))
(assert (or (not (= (non_reconcilable_next_state state true false) 6))
            (repeat_push_allowed state reconciled false remote_branch_exists)
            (repeat_pr_allowed state true reconciled false remote_pr_exists)))
(check-sat)
(pop)

; Property 4a: Pre-effect failure release (releasing without replacement) is NEVER allowed
; once push_pending has been entered (entered_external_effect = true) or committed.
(push)
(declare-const committed Bool)
(assert (release_on_failure_allowed true committed))
(check-sat)
(pop)

; Property 4b: Atomic aged-reservation replacement during post-effect recovery NEVER commits
; an uncovered publication (missing fresh active replacement) and NEVER bypasses saturated
; Chore pacing.
(push)
(declare-const committed Bool)
(declare-const old_age_sec Int)
(declare-const count Int)
(declare-const limit Int)
(declare-const new_res_active Bool)
(declare-const new_res_age_sec Int)
(assert (atomic_aged_replacement_commits true committed old_age_sec count limit new_res_active new_res_age_sec))
(assert (or (not (reservation_fresh new_res_active new_res_age_sec))
            (and (> limit 0) (>= count limit))
            (< old_age_sec 3600)
            committed))
(check-sat)
(pop)

; Property 5: Exclusive publication ownership prevents a second distinct owner from
; acquiring or transitioning an intent while an unexpired lock is held by ownerA.
(define-fun acquire_pub_lock_allowed ((cur_owner Int) (req_owner Int) (lock_exp Int) (now Int)) Bool
  (or (= cur_owner 0) (= cur_owner req_owner) (<= lock_exp now)))

(push)
(declare-const ownerA Int)
(declare-const ownerB Int)
(declare-const lock_exp Int)
(declare-const now Int)
(assert (not (= ownerA 0)))
(assert (not (= ownerA ownerB)))
(assert (> lock_exp now))
(assert (acquire_pub_lock_allowed ownerA ownerB lock_exp now))
(check-sat)
(pop)

; Property 6: A stale, released, or aged (>=3600s) pacing reservation in Chore Mode
; can NEVER bypass a saturated hourly pacing budget.
(define-fun reserve_or_reuse_allowed ((is_chore Bool) (res_is_active Bool) (res_age_sec Int) (count Int) (limit Int)) Bool
  (or (reservation_fresh res_is_active res_age_sec)
      (not is_chore)
      (<= limit 0)
      (< count limit)))

(push)
(declare-const res_is_active Bool)
(declare-const res_age_sec Int)
(declare-const count Int)
(declare-const limit Int)
(assert (> limit 0))
(assert (>= count limit))
(assert (or (not res_is_active) (>= res_age_sec 3600)))
(assert (reserve_or_reuse_allowed true res_is_active res_age_sec count limit))
(check-sat)
(pop)
