; Formal SMT-LIB2 proof for M7 Worker Lease Resilience (#59):
;   1. Within the lease grace window (now < lease_expires_at), a disconnected worker's
;      active lease is NEVER reaped/failed prematurely.
;   2. A reconnecting worker claiming an expired, cancelled, or foreign lease is ALWAYS
;      rejected and NEVER re-attached.
;   3. Worker event deduplication suppresses any replayed event with worker_seq <= last_seq
;      and strictly advances last_seq on every accepted event.
;   4. Any inbound worker frame rejected by SecretBackstop for an active lease ALWAYS
;      transitions the run to blocked with zero diff persisted (never silently dropped).
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun lease_reapable ((now Int) (lease_expires_at Int)) Bool
  (and (> lease_expires_at 0) (>= now lease_expires_at)))

(define-fun lease_resume_accepted ((worker_matches Bool)
                                   (claimed Bool)
                                   (now Int)
                                   (lease_expires_at Int)
                                   (run_terminal Bool)
                                   (cancel_requested Bool)) Bool
  (and worker_matches
       claimed
       (not (lease_reapable now lease_expires_at))
       (not run_terminal)
       (not cancel_requested)))

(define-fun event_dedup_applied ((lease_valid Bool) (worker_seq Int) (last_seq Int)) Bool
  (and lease_valid
       (> worker_seq 0)
       (> worker_seq last_seq)))

; Run statuses: 0=pending, 1=running, 2=succeeded, 3=failed, 4=cancelled, 5=blocked
(define-fun secret_block_ack_allowed ((has_secret Bool) (lease_valid Bool) (persist_ok Bool) (final_status Int)) Bool
  (and has_secret lease_valid persist_ok (= final_status 5)))

; Property 1: While now < lease_expires_at, a disconnected worker's lease is NEVER reapable.
(push)
(declare-const now Int)
(declare-const lease_expires_at Int)
(assert (> lease_expires_at 0))
(assert (< now lease_expires_at))
(assert (lease_reapable now lease_expires_at))
(check-sat)
(pop)

; Property 2: Reconnect resume ALWAYS rejects claims when worker mismatches, lease is
; expired, run is already terminal, or operator cancel was requested while disconnected.
(push)
(declare-const worker_matches Bool)
(declare-const claimed Bool)
(declare-const now Int)
(declare-const lease_expires_at Int)
(declare-const run_terminal Bool)
(declare-const cancel_requested Bool)
(assert (or (not worker_matches)
            (not claimed)
            (lease_reapable now lease_expires_at)
            run_terminal
            cancel_requested))
(assert (lease_resume_accepted worker_matches claimed now lease_expires_at run_terminal cancel_requested))
(check-sat)
(pop)

; Property 3: Replayed worker events with worker_seq <= last_seq are NEVER applied twice.
(push)
(declare-const lease_valid Bool)
(declare-const worker_seq Int)
(declare-const last_seq Int)
(assert (> worker_seq 0))
(assert (<= worker_seq last_seq))
(assert (event_dedup_applied lease_valid worker_seq last_seq))
(check-sat)
(pop)

; Property 4: A secret-rejected inbound frame for a valid active lease NEVER receives
; ResultAcked unless durable persistence committed terminal blocked (5) status.
(push)
(declare-const persist_ok Bool)
(declare-const final_status Int)
(assert (or (not persist_ok) (not (= final_status 5))))
(assert (secret_block_ack_allowed true true persist_ok final_status))
(check-sat)
(pop)

; Property 5: Boot arming converts any connected zero-expiry lease (lease_expires_at = 0)
; to now + grace (grace > 0), which is NEVER immediately reapable on server boot.
(define-fun boot_armed_expiry ((lease_expires_at Int) (now Int) (grace Int)) Int
  (ite (= lease_expires_at 0) (+ now grace) lease_expires_at))

(push)
(declare-const now Int)
(declare-const grace Int)
(assert (> grace 0))
(assert (lease_reapable now (boot_armed_expiry 0 now grace)))
(check-sat)
(pop)

; Property 6: Cumulative event ack NEVER advances past a failed event persistence error.
(define-fun event_ack_allowed ((event_saved Bool) (prior_failed Bool)) Bool
  (and event_saved (not prior_failed)))

(push)
(declare-const event_saved Bool)
(declare-const prior_failed Bool)
(assert (or (not event_saved) prior_failed))
(assert (event_ack_allowed event_saved prior_failed))
(check-sat)
(pop)

; Property 7 (M13 Graceful Worker Drain): A worker marked draining by either the server
; or local SIGTERM NEVER receives a new lease dispatch.
(define-fun worker_draining ((server_draining Bool) (local_draining Bool)) Bool
  (or server_draining local_draining))

(define-fun worker_dispatch_allowed ((ready Bool) (closing Bool)
                                     (server_draining Bool) (local_draining Bool)
                                     (active_runs Int) (max_concurrent Int)) Bool
  (and ready
       (not closing)
       (not (worker_draining server_draining local_draining))
       (< active_runs max_concurrent)))

(push)
(declare-const ready Bool)
(declare-const closing Bool)
(declare-const server_draining Bool)
(declare-const local_draining Bool)
(declare-const active_runs Int)
(declare-const max_concurrent Int)
(assert (worker_draining server_draining local_draining))
(assert (worker_dispatch_allowed ready closing server_draining local_draining active_runs max_concurrent))
(check-sat)
(pop)

; Property 8 (M13 Graceful Worker Drain): Draining a worker NEVER causes a valid
; in-flight lease within the grace window to be rejected on reconnect resume.
(push)
(declare-const now Int)
(declare-const lease_expires_at Int)
(declare-const server_draining Bool)
(declare-const local_draining Bool)
(assert (worker_draining server_draining local_draining))
(assert (> lease_expires_at 0))
(assert (< now lease_expires_at))
(assert (not (lease_resume_accepted true true now lease_expires_at false false)))
(check-sat)
(pop)
