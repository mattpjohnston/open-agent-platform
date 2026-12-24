; Formal SMT-LIB2 proof for M10 Local-First Post-Quantum Pairing Boundary (#106):
;   1. Remote clients (HTTP/TCP or paired QUIC tunnels) can NEVER open or confirm pairing
;      (unconditional HTTP 403 fail-closed, even with operator bearer tokens or OapOperator scope).
;   2. Any device-policy.jsonc violation (explicitly disabled, symlink, group/world-writable,
;      or malformed JSONC) disables ALL pairing endpoints fail-closed.
;   3. OapWorker scope can NEVER access operator, viewer, or pairing admin endpoints (strictly /ws/worker).
;   4. OapViewer scope can NEVER mutate state, approve gates, drain workers, access /ws/worker,
;      or invoke pairing admin endpoints.
;   5. OapOperator scope over a paired tunnel can NEVER open/confirm/revoke pairing or hijack /ws/worker.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; Channel encoding:
;   0 = local_uds (0600 UDS + same-UID SO_PEERCRED)
;   1 = remote_http_tcp (main TCP/HTTP server listener)
;   2 = remote_paired_quic (scope-isolated PairBridge tunnel from oap-net-pair)
;
; Device policy state encoding:
;   0 = enabled_valid (non-symlink regular file with mode & 0o022 == 0, valid JSONC, remote_pairing_enabled=true)
;   1 = disabled_explicit (remote_pairing_enabled=false)
;   2 = symlink_rejected (O_NOFOLLOW ELOOP)
;   3 = writable_perms_rejected (group or world writable mode & 0o022 != 0)
;   4 = malformed_or_unknown_field (invalid JSONC / unknown field / wrong type)
;
; Peer scope encoding:
;   0 = none
;   1 = baro_read_only
;   2 = oap_viewer
;   3 = oap_operator
;   4 = oap_worker
;
; Action encoding:
;   0 = pairing_open
;   1 = pairing_confirm
;   2 = pairing_reject_or_revoke
;   3 = api_read (runs/logs/diff/gates/workers read)
;   4 = api_mutate (create runs, steer, cancel, approve/reject gates, drain workers, schedules)
;   5 = worker_ws (GET /ws/worker)

(define-fun policy_permits_pairing ((policy_state Int)) Bool
  (= policy_state 0))

(define-fun pairing_boundary_allows ((channel Int) (policy_state Int) (scope Int) (action Int) (has_operator_token Bool)) Bool
  (ite (or (= action 0) (= action 1) (= action 2))
       ; Pairing open / confirm / reject / revoke strictly require local UDS (0) AND valid enabled policy (0).
       ; Remote HTTP/TCP (1) and paired QUIC (2) ALWAYS return 403 regardless of bearer token or scope.
       (and (= channel 0)
            (policy_permits_pairing policy_state))
       (ite (= channel 2)
            ; Paired QUIC tunnels enforce fail-closed policy AND exact per-scope boundaries.
            (and (policy_permits_pairing policy_state)
                 (ite (= scope 2)
                      (= action 3)
                      (ite (= scope 3)
                           (or (= action 3) (= action 4))
                           (ite (= scope 4)
                                (= action 5)
                                false))))
            (ite (= channel 1)
                 ; Standard remote HTTP/TCP auth (only when operator token present; never pairing endpoints).
                 (and has_operator_token
                      (or (= action 3) (= action 4)))
                 false))))

; Property 1: Remote clients (HTTP/TCP channel=1 OR paired QUIC channel=2) can NEVER
; open (action=0), confirm (action=1), or reject/revoke (action=2) pairing, even with
; operator tokens or OapOperator scope.
(push)
(declare-const channel Int)
(declare-const policy_state Int)
(declare-const scope Int)
(declare-const action Int)
(declare-const has_operator_token Bool)
(assert (or (= channel 1) (= channel 2)))
(assert (or (= action 0) (= action 1) (= action 2)))
(assert (pairing_boundary_allows channel policy_state scope action has_operator_token))
(check-sat)
(pop)

; Property 2: Any device-policy.jsonc violation (policy_state in {1,2,3,4}: disabled, symlink,
; group/world-writable, or malformed) disables ALL pairing endpoints (local open/confirm/revoke
; AND all paired QUIC tunnel actions) fail-closed.
(push)
(declare-const channel Int)
(declare-const policy_state Int)
(declare-const scope Int)
(declare-const action Int)
(declare-const has_operator_token Bool)
(assert (or (= policy_state 1) (= policy_state 2) (= policy_state 3) (= policy_state 4)))
(assert (or (= action 0) (= action 1) (= action 2) (= channel 2)))
(assert (pairing_boundary_allows channel policy_state scope action has_operator_token))
(check-sat)
(pop)

; Property 3: OapWorker scope (scope=4) on paired QUIC (channel=2) can NEVER access
; operator/admin or viewer endpoints (action in {0,1,2,3,4}); strictly confined to /ws/worker (5).
(push)
(declare-const policy_state Int)
(declare-const action Int)
(declare-const has_operator_token Bool)
(assert (or (= action 0) (= action 1) (= action 2) (= action 3) (= action 4)))
(assert (pairing_boundary_allows 2 policy_state 4 action has_operator_token))
(check-sat)
(pop)

; Property 4: OapViewer scope (scope=2) on paired QUIC (channel=2) can NEVER mutate state,
; approve gates, drain workers (action=4), access /ws/worker (5), or invoke pairing admin (0,1,2).
(push)
(declare-const policy_state Int)
(declare-const action Int)
(declare-const has_operator_token Bool)
(assert (or (= action 0) (= action 1) (= action 2) (= action 4) (= action 5)))
(assert (pairing_boundary_allows 2 policy_state 2 action has_operator_token))
(check-sat)
(pop)

; Property 5: OapOperator scope (scope=3) on paired QUIC (channel=2) can NEVER open/confirm/revoke
; pairing (0,1,2) or hijack /ws/worker (5).
(push)
(declare-const policy_state Int)
(declare-const action Int)
(declare-const has_operator_token Bool)
(assert (or (= action 0) (= action 1) (= action 2) (= action 5)))
(assert (pairing_boundary_allows 2 policy_state 3 action has_operator_token))
(check-sat)
(pop)
