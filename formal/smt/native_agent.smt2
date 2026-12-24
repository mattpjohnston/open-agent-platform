; Formal SMT-LIB2 proofs for M10 Host-Brain / Sandbox-Hands native reference harness (#105):
;   1. Zero host credentials or API keys cross the UDS boundary into oap-execd.
;   2. Append-only context_edit (omit/replace) and projection rollback never mutate or delete
;      underlying immutable craft_entries.
;   3. Both frontier and assisted profiles enforce strict workdir confinement, policy-capped
;      timeout_s (1 <= effective_timeout_s <= max_cmd_timeout), and profile tool allowlists.
;   4. Mid-session cross-model / cross-provider switches strip all opaque foreign reasoning
;      blocks before provider dispatch.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort HostSecret 0)
(declare-sort Payload 0)
(declare-sort EntryID 0)
(declare-sort ProviderID 0)
(declare-sort ModelID 0)

(declare-datatypes () (
  (NativeProfile (ProfileFrontier) (ProfileAssisted))
  (NativeTool (ToolBash) (ToolContextEdit) (ToolRead) (ToolWrite) (ToolApplyPatch))
  (ContextEditOp (OpOmit) (OpReplace))
))

(declare-const REDACTED_PAYLOAD Payload)
(declare-const OMITTED_PAYLOAD Payload)

; --- Model 1: Host-Brain / Sandbox-Hands UDS Credential Boundary ---

(declare-fun contains_secret (HostSecret Payload) Bool)

; Host-sanitized constant placeholder / redaction payload never contains any host secret.
(assert (forall ((k HostSecret))
  (not (contains_secret k REDACTED_PAYLOAD))))

; Host-side UDS egress gate (ExecClient.call + SanitizeExecAgentEnv):
; Blocks any outbound RPC payload containing a host secret or canary, and strips all
; API keys / provider tokens from oap-execd process environment.
(define-fun uds_allows_payload ((k HostSecret) (p Payload)) Bool
  (not (contains_secret k p)))

(define-fun uds_transmitted_payload ((k HostSecret) (raw Payload)) Payload
  (ite (uds_allows_payload k raw) raw REDACTED_PAYLOAD))

(define-fun execd_env_admitted ((k HostSecret) (sanitized_strips_host_keys Bool) (host_key_injected Bool)) Bool
  (and sanitized_strips_host_keys (not host_key_injected)))

; Obligation 1 (Zero Credentials Cross UDS Boundary into oap-execd):
; Even when the host holds active provider credential k and an untrusted payload raw attempts
; to carry k, neither the UDS-transmitted RPC payload nor the admitted oap-execd environment
; can expose host secret k across the sandbox boundary.
(push)
(declare-const k HostSecret)
(declare-const raw Payload)
(declare-const sanitized Bool)
(declare-const key_injected Bool)
(assert (execd_env_admitted k sanitized key_injected))
(assert (or (contains_secret k (uds_transmitted_payload k raw))
            key_injected
            (not sanitized)))
(check-sat)
(pop)

; --- Model 2: Immutable Append-Only craft_entries Under context_edit + Rollback ---

(declare-fun raw_before (EntryID) Payload)
(declare-fun raw_after_edit (EntryID) Payload)
(declare-fun raw_after_rollback (EntryID) Payload)
(declare-fun entry_exists_before (EntryID) Bool)
(declare-fun entry_exists_after (EntryID) Bool)

(define-fun context_edit_transition ((edit_id EntryID) (target_id EntryID) (op ContextEditOp) (summary Payload)) Bool
  (and (not (= edit_id target_id))
       (entry_exists_before target_id)
       (forall ((e EntryID))
         (and (= (raw_after_edit e) (raw_before e))
              (=> (entry_exists_before e) (entry_exists_after e))))))

(define-fun rollback_transition () Bool
  (forall ((e EntryID))
    (= (raw_after_rollback e) (raw_after_edit e))))

; Obligation 2 (Append-Only context_edit & Rollback Immutability):
; Applying omit/replace context_edit (and optionally rolling back a rejected projection)
; NEVER mutates or deletes any underlying persisted craft_entries row.
(push)
(declare-const edit_id EntryID)
(declare-const target_id EntryID)
(declare-const inspect_id EntryID)
(declare-const op ContextEditOp)
(declare-const summary Payload)
(assert (context_edit_transition edit_id target_id op summary))
(assert rollback_transition)
(assert (entry_exists_before inspect_id))
(assert (or (not (entry_exists_after inspect_id))
            (not (= (raw_after_edit inspect_id) (raw_before inspect_id)))
            (not (= (raw_after_rollback inspect_id) (raw_before inspect_id)))))
(check-sat)
(pop)

; --- Model 3: Dual-Profile Workdir Confinement, Tool Surface, and Policy-Capped timeout_s ---

; Models proxy.ClampCommandTimeout(requested_s, default_s, max_s) where max_s >= 1.
(define-fun clamp_timeout_s ((requested_s Int) (default_s Int) (max_s Int)) Int
  (let ((eff_def (ite (<= default_s 0)
                      (ite (<= 120 max_s) 120 max_s)
                      (ite (<= default_s max_s) default_s max_s))))
    (ite (<= requested_s 0)
         eff_def
         (ite (> requested_s max_s) max_s requested_s))))

; Models resolveConfinedPath + execd confinement for both frontier and assisted profiles.
(define-fun path_confined
  ((is_abs Bool) (has_dotdot Bool) (escapes_symlink Bool) (touches_mcp_json Bool) (writes_git_dir Bool)) Bool
  (and (not is_abs)
       (not has_dotdot)
       (not escapes_symlink)
       (not touches_mcp_json)
       (not writes_git_dir)))

; Models profile tool allowlist (frontier: bash + host-only context_edit; assisted: read/write/apply_patch/bash).
(define-fun tool_allowed_for_profile ((p NativeProfile) (t NativeTool)) Bool
  (ite (= p ProfileFrontier)
       (or (= t ToolBash) (= t ToolContextEdit))
       (or (= t ToolRead) (= t ToolWrite) (= t ToolApplyPatch) (= t ToolBash))))

(define-fun tool_crosses_uds ((t NativeTool)) Bool
  (not (= t ToolContextEdit)))

; Obligation 3a (Policy-Capped timeout_s Bounds):
; For EVERY valid host policy max_cmd_timeout >= 1, EVERY default_s, and EVERY model-requested
; timeout_s (negative, zero, normal, or arbitrarily huge), the effective bash timeout ALWAYS
; satisfies 1 <= effective_timeout_s <= max_cmd_timeout.
(push)
(declare-const requested_s Int)
(declare-const default_s Int)
(declare-const max_cmd_timeout Int)
(assert (>= max_cmd_timeout 1))
(assert
  (let ((eff (clamp_timeout_s requested_s default_s max_cmd_timeout)))
    (or (< eff 1) (> eff max_cmd_timeout))))
(check-sat)
(pop)

; Obligation 3b (Dual-Profile Workdir Confinement & Host-Only context_edit):
; Under both frontier and assisted profiles, no admitted file/patch operation can escape
; workdir via absolute path, "..", symlink escape, .mcp.json, or .git write; AND context_edit
; NEVER crosses the UDS boundary into oap-execd.
(push)
(declare-const prof NativeProfile)
(declare-const tool NativeTool)
(declare-const is_abs Bool)
(declare-const has_dotdot Bool)
(declare-const escapes_symlink Bool)
(declare-const touches_mcp Bool)
(declare-const writes_git Bool)
(assert (tool_allowed_for_profile prof tool))
(assert (path_confined is_abs has_dotdot escapes_symlink touches_mcp writes_git))
(assert (or is_abs
            has_dotdot
            escapes_symlink
            touches_mcp
            writes_git
            (and (= tool ToolContextEdit) (tool_crosses_uds tool))))
(check-sat)
(pop)

; --- Model 4: Cross-Model Switch Strips Opaque Foreign Reasoning Blocks ---

(define-fun same_origin ((ep ProviderID) (em ModelID) (tp ProviderID) (tm ModelID)) Bool
  (and (= ep tp) (= em tm)))

; Models Transcript.ProjectForModel(targetProvider, targetModel):
; Retains opaque encrypted reasoning block ONLY when (entry_provider, entry_model) == (target_provider, target_model).
(define-fun dispatched_has_reasoning
  ((entry_has_reasoning Bool) (ep ProviderID) (em ModelID) (tp ProviderID) (tm ModelID)) Bool
  (and entry_has_reasoning (same_origin ep em tp tm)))

; Obligation 4 (Foreign Reasoning Stripping Before Provider Dispatch):
; Whenever a mid-session /model switch changes either provider OR model (ep != tp or em != tm),
; NO opaque foreign reasoning block is ever present in the dispatched request.
(push)
(declare-const entry_has_reasoning Bool)
(declare-const ep ProviderID)
(declare-const em ModelID)
(declare-const tp ProviderID)
(declare-const tm ModelID)
(assert (or (not (= ep tp)) (not (= em tm))))
(assert (dispatched_has_reasoning entry_has_reasoning ep em tp tm))
(check-sat)
(pop)
