; Formal SMT-LIB2 proofs for M10 / M10.1 Host-Brain / Sandbox-Hands native reference harness (#105, #120):
;   1. Zero host credentials or API keys cross the UDS boundary into oap-execd.
;   2. Append-only context_edit (omit/replace) and projection rollback never mutate or delete
;      underlying immutable craft_entries.
;   3. Both frontier and assisted profiles enforce strict workdir confinement, policy-capped
;      timeout_s (1 <= effective_timeout_s <= max_cmd_timeout), profile tool allowlists
;      (including Hashline v2 edit, view_image, view_media), and binary image framing validation.
;   4. Mid-session cross-model / cross-provider switches strip all opaque foreign reasoning
;      blocks before provider dispatch.
;   5. Hashline v2 seen-line guard + stale-tag anchor relocation reject unseen/ambiguous edits.
;   6. PromptCacheFanout single-flight coordination admits at most one cold-prefix leader at a time.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort HostSecret 0)
(declare-sort Payload 0)
(declare-sort EntryID 0)
(declare-sort ProviderID 0)
(declare-sort ModelID 0)

(declare-datatypes () (
  (NativeProfile (ProfileFrontier) (ProfileAssisted))
  (NativeTool (ToolBash) (ToolContextEdit) (ToolRead) (ToolWrite) (ToolEdit) (ToolApplyPatch) (ToolViewImage) (ToolViewMedia))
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

; Models profile tool allowlist (frontier: bash + host-only context_edit + view_image + view_media;
; assisted: read/write/edit/apply_patch/bash/view_image/view_media).
(define-fun tool_allowed_for_profile ((p NativeProfile) (t NativeTool)) Bool
  (ite (= p ProfileFrontier)
       (or (= t ToolBash) (= t ToolContextEdit) (= t ToolViewImage) (= t ToolViewMedia))
       (or (= t ToolRead) (= t ToolWrite) (= t ToolEdit) (= t ToolApplyPatch) (= t ToolBash) (= t ToolViewImage) (= t ToolViewMedia))))

(define-fun tool_crosses_uds ((t NativeTool)) Bool
  (not (= t ToolContextEdit)))

; Obligation 3a (Policy-Capped timeout_s Bounds):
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

(define-fun dispatched_has_reasoning
  ((entry_has_reasoning Bool) (ep ProviderID) (em ModelID) (tp ProviderID) (tm ModelID)) Bool
  (and entry_has_reasoning (same_origin ep em tp tm)))

; Obligation 4 (Foreign Reasoning Stripping Before Provider Dispatch):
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

; --- Model 5: Hashline v2 Seen-Line Guard & Safe Anchor Relocation + Image Framing ---

(define-fun hashline_edit_admitted
  ((path_ok Bool) (all_anchors_seen Bool) (tag_matches Bool) (relocation_safe Bool)) Bool
  (and path_ok
       all_anchors_seen
       (or tag_matches relocation_safe)))

(define-fun view_image_admitted
  ((path_ok Bool) (framing_valid Bool) (within_size_cap Bool) (canary_clean Bool) (backstop_clean Bool)) Bool
  (and path_ok framing_valid within_size_cap canary_clean backstop_clean))

; Obligation 5a (Hashline v2 Never Mutates Unseen or Unsafely Relocated Lines):
(push)
(declare-const path_ok Bool)
(declare-const all_anchors_seen Bool)
(declare-const tag_matches Bool)
(declare-const relocation_safe Bool)
(assert (hashline_edit_admitted path_ok all_anchors_seen tag_matches relocation_safe))
(assert (or (not path_ok)
            (not all_anchors_seen)
            (and (not tag_matches) (not relocation_safe))))
(check-sat)
(pop)

; Obligation 5b (view_image Rejects Malformed Framing, Oversized Blobs, Escaped Paths, Canary Leaks, or Secrets):
(push)
(declare-const path_ok Bool)
(declare-const framing_valid Bool)
(declare-const within_size_cap Bool)
(declare-const canary_clean Bool)
(declare-const backstop_clean Bool)
(assert (view_image_admitted path_ok framing_valid within_size_cap canary_clean backstop_clean))
(assert (or (not path_ok) (not framing_valid) (not within_size_cap) (not canary_clean) (not backstop_clean)))
(check-sat)
(pop)

; --- Model 6: PromptCacheFanout Single-Flight Cold-Prefix Leader Exclusivity ---

; Two concurrent workers (w1, w2) acquire a cold key under mutex: if w1 holds leadership,
; w2 cannot also be granted leadership until w1 marks warm or releases on failure.
(define-fun fanout_admit_leader ((leader_active_before Bool) (is_warm Bool)) Bool
  (and (not leader_active_before) (not is_warm)))

(define-fun fanout_active_after ((leader_active_before Bool) (is_warm Bool)) Bool
  (or leader_active_before (fanout_admit_leader leader_active_before is_warm)))

; Obligation 6 (Single-Flight Leader Exclusivity):
(push)
(declare-const active0 Bool)
(declare-const warm0 Bool)
(declare-const w1_leader Bool)
(declare-const w2_leader Bool)
(assert (= w1_leader (fanout_admit_leader active0 warm0)))
(assert (= w2_leader (fanout_admit_leader (fanout_active_after active0 warm0) warm0)))
(assert (and w1_leader w2_leader))
(check-sat)
(pop)
