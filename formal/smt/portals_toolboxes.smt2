; Formal SMT-LIB2 proofs for M11.2 Executable Toolboxes, Loopback Preview Portals,
; Sandboxed HTML Prototype Viewer, and Bounded Task Subagent invariants (#123):
;   1. Unapproved or hash-mismatched oap.toolbox.v1 scripts can NEVER execute
;      (execute => approved && hash_match && regular_confined_file).
;   2. Preview Portal proxy rejects ANY non-loopback target IP (metadata, RFC1918,
;      public), ANY unauthenticated caller, and ANY caller outside loopback/PairBridge E2EE
;      (proxy_allow => loopback_upstream && authenticated && (caller_loopback || pair_e2ee)).
;   3. Sandboxed HTML prototype viewer AND preview portal HTTP CSP NEVER grant
;      allow-same-origin, ALWAYS enforce opaque-origin HTTP sandbox even on top-level
;      navigation, and prototype viewer ALWAYS enforces connect-src 'none'.
;   4. Task subagent recursion depth NEVER exceeds max_depth (depth <= 2) and
;      concurrency never exceeds max_concurrent (3).
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; --- Model 1: SHA-256 Hash-Pinned Executable Toolboxes (oap.toolbox.v1) ---
(define-fun toolbox_execute_allowed ((in_allowlisted_root Bool) (is_symlink Bool)
                                     (is_regular_exec Bool) (approved Bool)
                                     (approved_sha Int) (current_sha Int)) Bool
  (and in_allowlisted_root
       (not is_symlink)
       is_regular_exec
       approved
       (= approved_sha current_sha)))

; Property 1a: Unapproved or hash-mismatched toolbox script can NEVER execute.
(push)
(declare-const in_allowlisted_root Bool)
(declare-const is_symlink Bool)
(declare-const is_regular_exec Bool)
(declare-const approved Bool)
(declare-const approved_sha Int)
(declare-const current_sha Int)
(assert (or (not approved) (not (= approved_sha current_sha))))
(assert (toolbox_execute_allowed in_allowlisted_root is_symlink is_regular_exec
                                 approved approved_sha current_sha))
(check-sat)
(pop)

; Property 1b: Any single-byte script modification changes SHA-256 and blocks execution
; fail-closed until re-approved; symlinks or escaped paths can never execute.
(push)
(declare-const in_allowlisted_root Bool)
(declare-const is_symlink Bool)
(declare-const is_regular_exec Bool)
(declare-const approved Bool)
(declare-const approved_sha Int)
(declare-const current_sha Int)
(declare-const bytes_modified Bool)
(assert (=> bytes_modified (not (= approved_sha current_sha))))
(assert (or bytes_modified is_symlink (not in_allowlisted_root) (not is_regular_exec)))
(assert (toolbox_execute_allowed in_allowlisted_root is_symlink is_regular_exec
                                 approved approved_sha current_sha))
(check-sat)
(pop)

; --- Model 2: Loopback-Only Authenticated Preview Portals (.oap/services.yaml) ---
; Upstream target IP class: 0=loopback(127.0.0.0/8 or ::1), 1=metadata(169.254.169.254),
;                           2=private_lan(RFC1918), 3=public_internet, 4=unspecified(0.0.0.0)
(define-fun portal_proxy_allowed ((upstream_ip_class Int) (connect_time_ip_class Int)
                                  (authenticated Bool) (caller_is_loopback Bool)
                                  (caller_is_pair_e2ee Bool) (is_mutating Bool)
                                  (caller_is_operator Bool) (http_sandbox_opaque Bool)) Bool
  (and (= upstream_ip_class 0)
       (= connect_time_ip_class 0)
       authenticated
       (or caller_is_loopback caller_is_pair_e2ee)
       (=> is_mutating caller_is_operator)
       http_sandbox_opaque))

; Property 2a: Preview Portal proxy rejects ANY non-loopback target IP (including DNS rebind
; at connect time to metadata 169.254.169.254, private LAN, public IP, or 0.0.0.0).
(push)
(declare-const upstream_ip_class Int)
(declare-const connect_time_ip_class Int)
(declare-const authenticated Bool)
(declare-const caller_is_loopback Bool)
(declare-const caller_is_pair_e2ee Bool)
(declare-const is_mutating Bool)
(declare-const caller_is_operator Bool)
(declare-const http_sandbox_opaque Bool)
(assert (or (not (= upstream_ip_class 0)) (not (= connect_time_ip_class 0))))
(assert (portal_proxy_allowed upstream_ip_class connect_time_ip_class
                              authenticated caller_is_loopback caller_is_pair_e2ee
                              is_mutating caller_is_operator http_sandbox_opaque))
(check-sat)
(pop)

; Property 2b: Preview Portal proxy rejects ANY unauthenticated caller OR ANY caller outside
; loopback and PairBridge E2EE.
(push)
(declare-const upstream_ip_class Int)
(declare-const connect_time_ip_class Int)
(declare-const authenticated Bool)
(declare-const caller_is_loopback Bool)
(declare-const caller_is_pair_e2ee Bool)
(declare-const is_mutating Bool)
(declare-const caller_is_operator Bool)
(declare-const http_sandbox_opaque Bool)
(assert (or (not authenticated) (and (not caller_is_loopback) (not caller_is_pair_e2ee))))
(assert (portal_proxy_allowed upstream_ip_class connect_time_ip_class
                              authenticated caller_is_loopback caller_is_pair_e2ee
                              is_mutating caller_is_operator http_sandbox_opaque))
(check-sat)
(pop)

; Property 2c: Read-only Viewer role can NEVER perform mutating requests through a Preview Portal,
; and proxied HTML ALWAYS enforces opaque-origin HTTP sandbox.
(push)
(declare-const upstream_ip_class Int)
(declare-const connect_time_ip_class Int)
(declare-const authenticated Bool)
(declare-const caller_is_loopback Bool)
(declare-const caller_is_pair_e2ee Bool)
(declare-const is_mutating Bool)
(declare-const caller_is_operator Bool)
(declare-const http_sandbox_opaque Bool)
(assert (or (and is_mutating (not caller_is_operator)) (not http_sandbox_opaque)))
(assert (portal_proxy_allowed upstream_ip_class connect_time_ip_class
                              authenticated caller_is_loopback caller_is_pair_e2ee
                              is_mutating caller_is_operator http_sandbox_opaque))
(check-sat)
(pop)

; --- Model 3: Strictly Sandboxed HTML Prototype Viewer (Iframe + Top-Level HTTP CSP) ---
(define-fun prototype_sandbox_valid ((iframe_allow_scripts Bool)
                                     (iframe_allow_same_origin Bool)
                                     (http_csp_sandbox_allow_scripts Bool)
                                     (http_csp_allow_same_origin Bool)
                                     (csp_default_none Bool)
                                     (csp_connect_none Bool)
                                     (csp_form_none Bool)
                                     (csp_base_none Bool)) Bool
  (and iframe_allow_scripts
       (not iframe_allow_same_origin)
       http_csp_sandbox_allow_scripts
       (not http_csp_allow_same_origin)
       csp_default_none
       csp_connect_none
       csp_form_none
       csp_base_none))

; Property 3a: Sandboxed HTML prototype viewer NEVER grants allow-same-origin (in iframe OR HTTP CSP)
; and ALWAYS enforces connect-src 'none'.
(push)
(declare-const iframe_allow_scripts Bool)
(declare-const iframe_allow_same_origin Bool)
(declare-const http_csp_sandbox_allow_scripts Bool)
(declare-const http_csp_allow_same_origin Bool)
(declare-const csp_default_none Bool)
(declare-const csp_connect_none Bool)
(declare-const csp_form_none Bool)
(declare-const csp_base_none Bool)
(assert (prototype_sandbox_valid iframe_allow_scripts iframe_allow_same_origin
                                 http_csp_sandbox_allow_scripts http_csp_allow_same_origin
                                 csp_default_none csp_connect_none
                                 csp_form_none csp_base_none))
(assert (or iframe_allow_same_origin http_csp_allow_same_origin (not http_csp_sandbox_allow_scripts) (not csp_connect_none)))
(check-sat)
(pop)

; Property 3b: Under valid sandbox + HTTP CSP, even direct top-level navigation cannot access
; cockpit origin storage/DOM or perform network egress.
(push)
(declare-const iframe_allow_scripts Bool)
(declare-const iframe_allow_same_origin Bool)
(declare-const http_csp_sandbox_allow_scripts Bool)
(declare-const http_csp_allow_same_origin Bool)
(declare-const csp_default_none Bool)
(declare-const csp_connect_none Bool)
(declare-const csp_form_none Bool)
(declare-const csp_base_none Bool)
(declare-const is_top_level_tab Bool)
(declare-const can_access_cockpit_origin Bool)
(declare-const can_network_egress Bool)
(assert (prototype_sandbox_valid iframe_allow_scripts iframe_allow_same_origin
                                 http_csp_sandbox_allow_scripts http_csp_allow_same_origin
                                 csp_default_none csp_connect_none
                                 csp_form_none csp_base_none))
(assert (= can_access_cockpit_origin
           (ite is_top_level_tab
                (or (not http_csp_sandbox_allow_scripts) http_csp_allow_same_origin)
                (or iframe_allow_same_origin http_csp_allow_same_origin))))
(assert (= can_network_egress (not csp_connect_none)))
(assert (or can_access_cockpit_origin can_network_egress))
(check-sat)
(pop)

; --- Model 4: Bounded Task Subagent Recursion Depth & Concurrency ---
(define-fun task_max_depth () Int 2)
(define-fun task_max_concurrent () Int 3)

(define-fun task_spawn_allowed ((parent_depth Int) (active_concurrent Int)
                                (child_depth Int)) Bool
  (and (>= parent_depth 0)
       (< parent_depth task_max_depth)
       (= child_depth (+ parent_depth 1))
       (>= active_concurrent 0)
       (< active_concurrent task_max_concurrent)))

; Property 4a: Any spawned Task subagent satisfies child_depth <= 2 and active_concurrent < 3.
(push)
(declare-const parent_depth Int)
(declare-const active_concurrent Int)
(declare-const child_depth Int)
(assert (task_spawn_allowed parent_depth active_concurrent child_depth))
(assert (or (> child_depth 2) (>= active_concurrent 3)))
(check-sat)
(pop)

; Property 4b: A depth-2 subagent can NEVER spawn a depth-3 recursive subagent.
(push)
(declare-const active_concurrent Int)
(declare-const child_depth Int)
(assert (task_spawn_allowed 2 active_concurrent child_depth))
(check-sat)
(pop)
