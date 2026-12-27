; Formal SMT-LIB2 proofs for OAP v2 Dual-Mode Trust Boundary & Network Auth invariants:
;   1. Mode A (Native Local) never touches vault proxy/container credentials or consumer
;      OAuth proxying/pooling.
;   2. Mode B (Vault Sandbox) never injects consumer OAuth tokens, raw API keys, or host
;      SCM publish tokens into sandboxes, and enforces zero direct container egress.
;   3. Cross-family reviewer launched from Vault Sandbox never downgrades to Native Local
;      or acquires write/publish permissions.
;   4. Repository `.mcp.json` ALWAYS fails closed across all trust modes.
;   5. Non-loopback HTTP/WS listeners require configured authentication at startup.
;   6. Unauthenticated remote requests are unconditionally rejected.
;
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-datatypes ((TrustMode 0) (BillingSource 0) (ListenerBind 0) (AuthState 0) (RequestKind 0)) (
  ((TrustNativeLocal) (TrustVaultSandbox))
  ((BillingLocalAuth) (BillingVaultProxy))
  ((BindLoopback) (BindNonLoopback))
  ((AuthNone) (AuthInvalid) (AuthValidBearer) (AuthValidPairedQuic))
  ((ReqHealthRead) (ReqStateRead) (ReqStateMutate) (ReqWsUpgrade) (ReqPtyExec))
))

; ============================================================================
; Model 1: Dual-Mode Session & Reviewer Admission
; ============================================================================

; Session admission guard enforcing strict Mode A (Native Local) vs Mode B (Vault Sandbox)
; separation. Consumer OAuth proxying/pooling and host publish token injection into sandboxes
; are unconditionally forbidden in BOTH modes.
(define-fun admit_session
  ((mode TrustMode)
   (billing BillingSource)
   (has_sandbox_runner Bool)
   (uses_vault_proxy Bool)
   (touches_vault_creds Bool)
   (proxies_or_pools_consumer_oauth Bool)
   (injects_consumer_oauth_in_sandbox Bool)
   (injects_host_publish_token_in_sandbox Bool)
   (injects_raw_api_key_in_sandbox Bool)
   (direct_container_egress Bool)) Bool
  (and (not proxies_or_pools_consumer_oauth)
       (not injects_consumer_oauth_in_sandbox)
       (not injects_host_publish_token_in_sandbox)
       (not injects_raw_api_key_in_sandbox)
       (ite (= mode TrustNativeLocal)
            (and (= billing BillingLocalAuth)
                 (not uses_vault_proxy)
                 (not touches_vault_creds))
            (and (= billing BillingVaultProxy)
                 has_sandbox_runner
                 uses_vault_proxy
                 (not direct_container_egress)))))

; Child reviewer admission: inherits parent_mode (never downgrades VaultSandbox -> NativeLocal),
; enforces read_only = true, and forbids write/publish capabilities.
(define-fun admit_reviewer
  ((parent_mode TrustMode) (child_mode TrustMode)
   (billing BillingSource)
   (has_sandbox_runner Bool)
   (uses_vault_proxy Bool)
   (touches_vault_creds Bool)
   (proxies_or_pools_consumer_oauth Bool)
   (injects_consumer_oauth_in_sandbox Bool)
   (injects_host_publish_token_in_sandbox Bool)
   (injects_raw_api_key_in_sandbox Bool)
   (direct_container_egress Bool)
   (read_only Bool)
   (perm_allows_write Bool)) Bool
  (and (= child_mode parent_mode)
       read_only
       (not perm_allows_write)
       (admit_session child_mode billing has_sandbox_runner uses_vault_proxy
                      touches_vault_creds proxies_or_pools_consumer_oauth
                      injects_consumer_oauth_in_sandbox
                      injects_host_publish_token_in_sandbox
                      injects_raw_api_key_in_sandbox
                      direct_container_egress)))

; Obligation 1 (Mode A — Native Local Isolation):
; No admitted Native Local session can attach a vault proxy, touch vault/container credentials,
; bill against vault proxy credentials, or proxy/pool consumer OAuth tokens.
(push)
(declare-const billing BillingSource)
(declare-const has_runner Bool)
(declare-const uses_vault Bool)
(declare-const touches_vault Bool)
(declare-const proxies_oauth Bool)
(declare-const inj_oauth Bool)
(declare-const inj_pub Bool)
(declare-const inj_key Bool)
(declare-const egress Bool)
(assert (admit_session TrustNativeLocal billing has_runner uses_vault touches_vault
                       proxies_oauth inj_oauth inj_pub inj_key egress))
(assert (or uses_vault
            touches_vault
            (= billing BillingVaultProxy)
            proxies_oauth
            inj_oauth))
(check-sat)
(pop)

; Obligation 2 (Mode B — Vault Sandbox Isolation):
; No admitted Vault Sandbox session can run without a sandbox runner and host vault proxy,
; allow direct container network egress, inject consumer OAuth tokens, inject host SCM publish
; tokens, inject raw API keys into the sandbox, or proxy/pool consumer OAuth tokens.
(push)
(declare-const billing BillingSource)
(declare-const has_runner Bool)
(declare-const uses_vault Bool)
(declare-const touches_vault Bool)
(declare-const proxies_oauth Bool)
(declare-const inj_oauth Bool)
(declare-const inj_pub Bool)
(declare-const inj_key Bool)
(declare-const egress Bool)
(assert (admit_session TrustVaultSandbox billing has_runner uses_vault touches_vault
                       proxies_oauth inj_oauth inj_pub inj_key egress))
(assert (or (not has_runner)
            (not uses_vault)
            (= billing BillingLocalAuth)
            egress
            proxies_oauth
            inj_oauth
            inj_pub
            inj_key))
(check-sat)
(pop)

; Obligation 3 (Cross-Family Reviewer Non-Downgrade & Read-Only Enforcement):
; A reviewer spawned from a Vault Sandbox session can NEVER downgrade to Native Local,
; escape zero-egress sandbox containment, acquire write permissions, or receive injected
; consumer OAuth / host publish credentials.
(push)
(declare-const child_mode TrustMode)
(declare-const billing BillingSource)
(declare-const has_runner Bool)
(declare-const uses_vault Bool)
(declare-const touches_vault Bool)
(declare-const proxies_oauth Bool)
(declare-const inj_oauth Bool)
(declare-const inj_pub Bool)
(declare-const inj_key Bool)
(declare-const egress Bool)
(declare-const read_only Bool)
(declare-const perm_write Bool)
(assert (admit_reviewer TrustVaultSandbox child_mode billing has_runner uses_vault touches_vault
                        proxies_oauth inj_oauth inj_pub inj_key egress read_only perm_write))
(assert (or (= child_mode TrustNativeLocal)
            (not has_runner)
            (not uses_vault)
            egress
            (not read_only)
            perm_write
            inj_oauth
            inj_pub))
(check-sat)
(pop)

; ============================================================================
; Model 2: Repository .mcp.json Fail-Closed Gate
; ============================================================================

; Host MCP mediator admission: any presence of untrusted repo `.mcp.json` (regular file,
; symlink, or nested repo override) ALWAYS fails closed regardless of mode or allowlists.
(define-fun mcp_dispatch_allowed
  ((mode TrustMode)
   (repo_has_mcp_json Bool)
   (repo_has_mcp_json_symlink Bool)
   (host_allowlisted_server Bool)
   (host_allowlisted_tool Bool)
   (auth_ok Bool)
   (container_has_secret Bool)) Bool
  (and (not repo_has_mcp_json)
       (not repo_has_mcp_json_symlink)
       host_allowlisted_server
       host_allowlisted_tool
       auth_ok
       (not container_has_secret)))

; Obligation 4 (.mcp.json Always Fails Closed):
; Across both Native Local and Vault Sandbox, if `.mcp.json` exists (directly or via symlink)
; in the repository, MCP dispatch is ALWAYS denied even when server/tool allowlists and auth pass.
(push)
(declare-const mode TrustMode)
(declare-const has_mcp Bool)
(declare-const has_mcp_symlink Bool)
(declare-const srv_ok Bool)
(declare-const tool_ok Bool)
(declare-const auth_ok Bool)
(declare-const ctr_secret Bool)
(assert (or has_mcp has_mcp_symlink))
(assert (mcp_dispatch_allowed mode has_mcp has_mcp_symlink srv_ok tool_ok auth_ok ctr_secret))
(check-sat)
(pop)

; ============================================================================
; Model 3: Non-Loopback Listener Auth & Remote Request Enforcement
; ============================================================================

; Server startup guard: binding to any non-loopback interface MUST fail closed unless
; an authentication gate (operator bearer token or paired transport auth) is configured.
(define-fun listener_config_admitted
  ((bind ListenerBind) (bearer_auth_configured Bool) (paired_transport_configured Bool)) Bool
  (ite (= bind BindLoopback)
       true
       (or bearer_auth_configured paired_transport_configured)))

; Request authorization predicate for HTTP/WS endpoints:
;   - Loopback requests from local host are permitted when bind is loopback (or when authed).
;   - Any remote / non-loopback request MUST present valid authentication (AuthValidBearer or
;     AuthValidPairedQuic); AuthNone and AuthInvalid are unconditionally rejected.
(define-fun request_authorized
  ((bind ListenerBind) (is_remote_peer Bool)
   (auth AuthState) (req RequestKind)
   (bearer_auth_configured Bool) (paired_transport_configured Bool)) Bool
  (and (listener_config_admitted bind bearer_auth_configured paired_transport_configured)
       (ite (or (= bind BindNonLoopback) is_remote_peer)
            (or (and (= auth AuthValidBearer) bearer_auth_configured)
                (and (= auth AuthValidPairedQuic) paired_transport_configured))
            (not (= auth AuthInvalid)))))

; Obligation 5 (Non-Loopback Listener Requires Auth at Startup):
; Attempting to bind a non-loopback listener with neither bearer auth nor paired transport
; auth configured MUST be rejected fail-closed at startup.
(push)
(assert (listener_config_admitted BindNonLoopback false false))
(check-sat)
(pop)

; Obligation 6 (Unauthenticated Remote Requests Always Rejected):
; Any request from a remote peer OR arriving on a non-loopback listener with AuthNone or
; AuthInvalid is unconditionally rejected across every request kind (including WS upgrade,
; state read/mutate, health, and PTY exec).
(push)
(declare-const bind ListenerBind)
(declare-const is_remote Bool)
(declare-const auth AuthState)
(declare-const req RequestKind)
(declare-const bearer_cfg Bool)
(declare-const pair_cfg Bool)
(assert (or (= bind BindNonLoopback) is_remote))
(assert (or (= auth AuthNone) (= auth AuthInvalid)))
(assert (request_authorized bind is_remote auth req bearer_cfg pair_cfg))
(check-sat)
(pop)
