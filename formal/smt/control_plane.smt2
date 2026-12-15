; Formal SMT-LIB2 proof for M4 Control Plane:
;   1. Craft Mode strict preemption over Chore Mode in two-lane PriorityQueue.
;   2. Bounded parent/child spawn governance (depth, fanout, and gate approval).
;   3. Host-mediated UDS MCP isolation (.mcp.json blocklist, tool allowlist, zero container secrets).
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(define-fun next_dispatched_lane ((craft_ready Int) (chore_ready Int)) Int
  (ite (> craft_ready 0)
       1 ; 1 = craft
       (ite (> chore_ready 0)
            2 ; 2 = chore
            0))) ; 0 = none

(define-fun spawn_allowed ((parent_depth Int) (max_depth Int)
                           (existing_children Int) (max_children Int)
                           (require_approval Bool) (gate_approved Bool)) Bool
  (and (>= parent_depth 0)
       (>= existing_children 0)
       (=> (> max_depth 0) (<= (+ parent_depth 1) max_depth))
       (=> (> max_children 0) (< existing_children max_children))
       (=> require_approval gate_approved)))

(define-fun mcp_call_allowed ((has_repo_mcp_json Bool)
                              (auth_ok Bool)
                              (server_allowed Bool)
                              (method_allowed Bool)
                              (tool_allowed Bool)
                              (container_has_secret Bool)) Bool
  (and (not has_repo_mcp_json)
       auth_ok
       server_allowed
       method_allowed
       tool_allowed
       (not container_has_secret)))

; Property 1: Whenever any matching Craft job is runnable, PriorityQueue NEVER picks Chore ahead of it.
(push)
(declare-const craft_ready Int)
(declare-const chore_ready Int)
(assert (> craft_ready 0))
(assert (>= chore_ready 0))
(assert (not (= (next_dispatched_lane craft_ready chore_ready) 1)))
(check-sat)
(pop)

; Property 2: Spawn ALWAYS fails closed if depth >= max_depth, children >= max_children, or approval is missing.
(push)
(declare-const parent_depth Int)
(declare-const max_depth Int)
(declare-const existing_children Int)
(declare-const max_children Int)
(declare-const require_approval Bool)
(declare-const gate_approved Bool)
(assert (or (and (> max_depth 0) (>= (+ parent_depth 1) (+ max_depth 1)))
            (and (> max_children 0) (>= existing_children max_children))
            (and require_approval (not gate_approved))))
(assert (spawn_allowed parent_depth max_depth existing_children max_children require_approval gate_approved))
(check-sat)
(pop)

; Property 3: Host UDS MCP proxy ALWAYS denies calls when .mcp.json exists, tool/method is unlisted,
; auth fails, or any container credential is present.
(push)
(declare-const has_repo_mcp_json Bool)
(declare-const auth_ok Bool)
(declare-const server_allowed Bool)
(declare-const method_allowed Bool)
(declare-const tool_allowed Bool)
(declare-const container_has_secret Bool)
(assert (or has_repo_mcp_json (not auth_ok) (not server_allowed) (not method_allowed) (not tool_allowed) container_has_secret))
(assert (mcp_call_allowed has_repo_mcp_json auth_ok server_allowed method_allowed tool_allowed container_has_secret))
(check-sat)
(pop)
