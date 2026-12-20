; Formal SMT-LIB2 proof for M9 RBAC, Metrics Token Isolation, and Receipt Sync (#73, #76):
;   1. A viewer principal (role = 1) can NEVER authorize any mutating API route
;      (only read routes and POST /auth/logout).
;   2. A MetricsAuthToken principal (kind = 2) can ONLY authorize GET /metrics and
;      NEVER /api/v1/* or /ws/worker.
;   3. Cross-host publication receipt sync NEVER transitions a published publication (5)
;      out of published or alters its (commit_sha, pr_url, pr_id) receipt fields.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; Role encoding: 0 = operator, 1 = viewer
; Credential kind: 0 = operator_cred, 1 = viewer_cred, 2 = metrics_token
; Route class: 0 = api_read, 1 = api_mutate, 2 = metrics, 3 = worker_ws, 4 = auth_logout

(define-fun route_authorized ((cred_kind Int) (role Int) (route_class Int)) Bool
  (ite (= cred_kind 2)
       (= route_class 2)
       (ite (or (= cred_kind 0) (= cred_kind 1))
            (ite (= route_class 3)
                 false
                 (ite (= route_class 1)
                      (= role 0)
                      true))
            false)))

; Property 1: A viewer principal (role = 1) NEVER authorizes any mutating API route (1).
(push)
(declare-const cred_kind Int)
(assert (or (= cred_kind 0) (= cred_kind 1)))
(assert (route_authorized cred_kind 1 1))
(check-sat)
(pop)

; Property 2: A MetricsAuthToken (cred_kind = 2) NEVER authorizes /api/v1 read (0),
; /api/v1 mutate (1), /ws/worker (3), or /auth/logout (4).
(push)
(declare-const role Int)
(declare-const route_class Int)
(assert (or (= route_class 0) (= route_class 1) (= route_class 3) (= route_class 4)))
(assert (route_authorized 2 role route_class))
(check-sat)
(pop)

; Property 3: Cross-host receipt sync NEVER changes state or (commit_sha, pr_url, pr_id)
; once an existing publication is in the terminal published state (5).
(define-fun receipt_sync_allowed ((cur_state Int) (next_state Int)
                                  (cur_commit Int) (next_commit Int)
                                  (cur_pr_url Int) (next_pr_url Int)
                                  (cur_pr_id Int) (next_pr_id Int)
                                  (run_match Bool) (mode_match Bool) (patch_match Bool)
                                  (stale_ts Bool)) Bool
  (and run_match
       mode_match
       patch_match
       (ite (= cur_state 5)
            (and (= next_state 5)
                 (= next_commit cur_commit)
                 (= next_pr_url cur_pr_url)
                 (= next_pr_id cur_pr_id))
            (not stale_ts))))

(push)
(declare-const next_state Int)
(declare-const cur_commit Int)
(declare-const next_commit Int)
(declare-const cur_pr_url Int)
(declare-const next_pr_url Int)
(declare-const cur_pr_id Int)
(declare-const next_pr_id Int)
(declare-const run_match Bool)
(declare-const mode_match Bool)
(declare-const patch_match Bool)
(declare-const stale_ts Bool)
(assert (or (not (= next_state 5))
            (not (= next_commit cur_commit))
            (not (= next_pr_url cur_pr_url))
            (not (= next_pr_id cur_pr_id))))
(assert (receipt_sync_allowed 5 next_state cur_commit next_commit cur_pr_url next_pr_url cur_pr_id next_pr_id run_match mode_match patch_match stale_ts))
(check-sat)
(pop)
