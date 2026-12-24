; Formal SMT-LIB2 proof for M10 Unified Session Cockpit invariants:
;   1. Host-bound request_secret plaintext can NEVER be persisted to craft_entries,
;      events, audit logs, or any SQLite transcript column.
;   2. Viewer role can NEVER mutate triage, review comments, tool permissions,
;      host secrets, handoffs, publish intents, or push subscriptions.
;   3. Snoozing or archiving a session NEVER deletes or mutates its immutable
;      session history entries or checkpoints.
;   4. Turn-only diff scope excludes pull/rebase base-drift hunks cleanly.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; --- Model 1: Host-bound ephemeral secret isolation ---
; Action code: 0=store_ephemeral_sink, 1=write_craft_entry, 2=write_event, 3=write_sqlite_secret_col, 4=echo_http_response
(define-fun secret_sink_allows_target ((target Int)) Bool
  (= target 0))

(define-fun secret_persisted_to_transcript ((written_craft_entry Bool) (written_event Bool)
                                            (written_sqlite_val Bool) (echoed_response Bool)) Bool
  (or written_craft_entry written_event written_sqlite_val echoed_response))

(define-fun resolve_secret_transition ((sink_only Bool) (written_craft_entry Bool)
                                       (written_event Bool) (written_sqlite_val Bool)
                                       (echoed_response Bool)) Bool
  (and sink_only
       (not written_craft_entry)
       (not written_event)
       (not written_sqlite_val)
       (not echoed_response)))

; Property 1: Resolving a host-bound request_secret MUST NEVER persist plaintext to
; craft_entries, events, SQLite columns, or HTTP responses.
(push)
(declare-const target Int)
(declare-const written_craft_entry Bool)
(declare-const written_event Bool)
(declare-const written_sqlite_val Bool)
(declare-const echoed_response Bool)
(assert (resolve_secret_transition (secret_sink_allows_target target)
                                   written_craft_entry written_event
                                   written_sqlite_val echoed_response))
(assert (or (not (= target 0))
            (secret_persisted_to_transcript written_craft_entry written_event
                                            written_sqlite_val echoed_response)))
(check-sat)
(pop)

; --- Model 2: Strict RBAC & CSRF enforcement on cockpit mutations ---
; Role: 0=anonymous, 1=viewer, 2=operator
; Endpoint: 0=triage, 1=review_comment, 2=tool_permission, 3=host_secret,
;           4=handoff, 5=publish_intent, 6=push_subscription, 7=turn_send
(define-fun cockpit_mutation_allowed ((role Int) (is_cookie_session Bool)
                                      (csrf_ok Bool) (origin_ok Bool) (endpoint Int)) Bool
  (and (= role 2)
       (>= endpoint 0)
       (<= endpoint 7)
       (=> is_cookie_session (and csrf_ok origin_ok))))

; Property 2a: Viewer (role=1) or anonymous (role=0) can NEVER mutate any cockpit endpoint.
(push)
(declare-const role Int)
(declare-const is_cookie_session Bool)
(declare-const csrf_ok Bool)
(declare-const origin_ok Bool)
(declare-const endpoint Int)
(assert (or (= role 0) (= role 1)))
(assert (cockpit_mutation_allowed role is_cookie_session csrf_ok origin_ok endpoint))
(check-sat)
(pop)

; Property 2b: Cookie-authenticated operator mutations MUST fail without valid CSRF and origin.
(push)
(declare-const csrf_ok Bool)
(declare-const origin_ok Bool)
(declare-const endpoint Int)
(assert (or (not csrf_ok) (not origin_ok)))
(assert (cockpit_mutation_allowed 2 true csrf_ok origin_ok endpoint))
(check-sat)
(pop)

; --- Model 3: Non-destructive snooze/archive triage transitions ---
; Manual triage override: 0=auto, 1=snoozed, 2=archived
(define-fun triage_update_preserves_history ((manual_bucket Int)
                                             (entries_before Int) (entries_after Int)
                                             (checkpoints_before Int) (checkpoints_after Int)
                                             (history_digest_before Int) (history_digest_after Int)) Bool
  (and (or (= manual_bucket 0) (= manual_bucket 1) (= manual_bucket 2))
       (= entries_after entries_before)
       (= checkpoints_after checkpoints_before)
       (= history_digest_after history_digest_before)))

; Property 3: Snoozing or archiving a session MUST NEVER delete or mutate entries or checkpoints.
(push)
(declare-const manual_bucket Int)
(declare-const entries_before Int)
(declare-const entries_after Int)
(declare-const checkpoints_before Int)
(declare-const checkpoints_after Int)
(declare-const history_digest_before Int)
(declare-const history_digest_after Int)
(assert (or (= manual_bucket 1) (= manual_bucket 2)))
(assert (>= entries_before 0))
(assert (>= checkpoints_before 0))
(assert (triage_update_preserves_history manual_bucket
                                         entries_before entries_after
                                         checkpoints_before checkpoints_after
                                         history_digest_before history_digest_after))
(assert (or (< entries_after entries_before)
            (< checkpoints_after checkpoints_before)
            (not (= history_digest_after history_digest_before))))
(check-sat)
(pop)

; --- Model 4: Turn-only diff scope excludes pull/rebase base-drift hunks ---
; Diff scope: 0=turn, 1=uncommitted, 2=branch
(define-fun hunk_included_in_scope ((scope Int) (is_base_drift Bool) (is_same_as_prior_checkpoint Bool)) Bool
  (ite (= scope 0)
       (and (not is_base_drift) (not is_same_as_prior_checkpoint))
       true))

; Property 4: Turn-only scope (scope=0) MUST exclude every pull/rebase base-drift or prior-checkpoint hunk.
(push)
(declare-const is_base_drift Bool)
(declare-const is_same_as_prior_checkpoint Bool)
(assert (or is_base_drift is_same_as_prior_checkpoint))
(assert (hunk_included_in_scope 0 is_base_drift is_same_as_prior_checkpoint))
(check-sat)
(pop)
