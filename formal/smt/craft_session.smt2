; Formal SMT-LIB2 proofs for M10 persistent tree-structured Craft sessions:
;   (a) Append-only immutability & branch-relative context_edit isolation
;   (b) Dual-Mode trust boundary across session & cross-family reviewer admission
;   (c) Stagnation halt & deterministic exit-2 lifecycle hook fail-closed invariants
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort EntryID 0)
(declare-sort BranchID 0)
(declare-sort Payload 0)

(declare-datatypes () (
  (CraftTrustMode (NativeLocal) (VaultSandbox))
  (ContextEditOp (OpNone) (OpOmit) (OpReplace))
  (HookEvent (PreToolUse) (PostVerify) (PrePublish))
  (LoopAction (ContinueTurn) (DispatchRepair) (HaltCompleted) (HaltStagnant) (HaltBlocked))
))

(declare-const OMITTED_PAYLOAD Payload)

; Immutable raw entry log before and after appending a context_edit entry.
(declare-fun raw_before (EntryID) Payload)
(declare-fun raw_after (EntryID) Payload)
(declare-fun on_branch (EntryID BranchID) Bool)

; Append-only store transition: existing raw entries are strictly preserved across context_edit appends.
(define-fun append_only_step ((edit_id EntryID) (target_id EntryID)) Bool
  (and (not (= edit_id target_id))
       (forall ((e EntryID))
         (= (raw_after e) (raw_before e)))))

; Branch-relative projection applies edit_op ONLY when edit_id lies on branch b and matches target_id.
(define-fun project_entry ((b BranchID) (e EntryID) (edit_id EntryID) (target_id EntryID)
                           (edit_op ContextEditOp) (replacement Payload)) Payload
  (ite (and (on_branch edit_id b) (= e target_id))
       (ite (= edit_op OpOmit)
            OMITTED_PAYLOAD
            (ite (= edit_op OpReplace)
                 replacement
                 (raw_after e)))
       (raw_after e)))

; Obligation 1 (Append-Only Immutability): Appending a branch-relative context_edit (omit or replace)
; NEVER alters raw persisted history for any entry ID.
(push)
(declare-const edit_id EntryID)
(declare-const target_id EntryID)
(declare-const inspect_id EntryID)
(assert (append_only_step edit_id target_id))
(assert (not (= (raw_after inspect_id) (raw_before inspect_id))))
(check-sat)
(pop)

; Obligation 2 (Branch-Relative ContextEdit Isolation): A context_edit appended to branch b1
; (and absent from sibling branch b2) NEVER alters the projected payload of any entry on b2.
(push)
(declare-const b1 BranchID)
(declare-const b2 BranchID)
(declare-const edit_id EntryID)
(declare-const target_id EntryID)
(declare-const inspect_id EntryID)
(declare-const edit_op ContextEditOp)
(declare-const replacement Payload)
(assert (append_only_step edit_id target_id))
(assert (on_branch edit_id b1))
(assert (not (on_branch edit_id b2)))
(assert (not (= (project_entry b2 inspect_id edit_id target_id edit_op replacement)
                (raw_before inspect_id))))
(check-sat)
(pop)

; Dual-Mode admission guard (models validateCraftOpenConfig + Engine.Start + runReadOnlyReview):
; Any session request carries runtime flags for runner/proxy presence, OAuth handling, vault secret
; access, direct container egress, and raw container keys. Admission fails closed unless all
; mode-specific invariants hold simultaneously.
(define-fun admit_craft_session
  ((m CraftTrustMode) (has_runner Bool) (has_proxy Bool)
   (reads_or_proxies_oauth Bool) (touches_vault_secrets Bool)
   (direct_net_egress Bool) (raw_key_in_container Bool)) Bool
  (and (not reads_or_proxies_oauth)
       (not raw_key_in_container)
       (ite (= m NativeLocal)
            (and (not touches_vault_secrets) (not has_proxy))
            (and has_runner has_proxy (not direct_net_egress)))))

; Reviewer dispatch guard: child reviewer inherits parent_mode (never downgrading VaultSandbox ->
; NativeLocal), enforces read_only = true, and denies write permissions unconditionally.
(define-fun admit_reviewer
  ((parent_mode CraftTrustMode) (child_mode CraftTrustMode)
   (has_runner Bool) (has_proxy Bool) (reads_or_proxies_oauth Bool)
   (touches_vault_secrets Bool) (direct_net_egress Bool) (raw_key_in_container Bool)
   (read_only Bool) (perm_allows_write Bool)) Bool
  (and (= child_mode parent_mode)
       read_only
       (not perm_allows_write)
       (admit_craft_session child_mode has_runner has_proxy reads_or_proxies_oauth
                            touches_vault_secrets direct_net_egress raw_key_in_container)))

; Obligation 3 (Mode A Admission Guard): No admitted NativeLocal session can touch Vault proxy
; secrets, attach a vault proxy, or read/proxy consumer OAuth tokens.
(push)
(declare-const has_runner Bool)
(declare-const has_proxy Bool)
(declare-const reads_oauth Bool)
(declare-const touches_vault Bool)
(declare-const direct_egress Bool)
(declare-const raw_key Bool)
(assert (admit_craft_session NativeLocal has_runner has_proxy reads_oauth touches_vault direct_egress raw_key))
(assert (or reads_oauth touches_vault has_proxy))
(check-sat)
(pop)

; Obligation 4 (Mode B Admission Guard): No admitted VaultSandbox session can run without a
; sandbox runner & host proxy, permit direct network egress, place raw keys inside the container,
; or proxy consumer OAuth tokens.
(push)
(declare-const has_runner Bool)
(declare-const has_proxy Bool)
(declare-const reads_oauth Bool)
(declare-const touches_vault Bool)
(declare-const direct_egress Bool)
(declare-const raw_key Bool)
(assert (admit_craft_session VaultSandbox has_runner has_proxy reads_oauth touches_vault direct_egress raw_key))
(assert (or (not has_runner) (not has_proxy) direct_egress raw_key reads_oauth))
(check-sat)
(pop)

; Obligation 5 (Cross-Family Reviewer Non-Downgrade & Read-Only Enforcement): A reviewer launched
; from a VaultSandbox session can NEVER downgrade to NativeLocal, escape zero-egress containment,
; or receive write permission.
(push)
(declare-const child_mode CraftTrustMode)
(declare-const has_runner Bool)
(declare-const has_proxy Bool)
(declare-const reads_oauth Bool)
(declare-const touches_vault Bool)
(declare-const direct_egress Bool)
(declare-const raw_key Bool)
(declare-const read_only Bool)
(declare-const perm_write Bool)
(assert (admit_reviewer VaultSandbox child_mode has_runner has_proxy reads_oauth
                        touches_vault direct_egress raw_key read_only perm_write))
(assert (or (= child_mode NativeLocal)
            (not has_runner)
            (not has_proxy)
            direct_egress
            (not read_only)
            perm_write))
(check-sat)
(pop)

; Deterministic lifecycle hook evaluator: exit code 2 ALWAYS blocks fail-closed and logs hook_block.
(define-fun hook_allows ((ev HookEvent) (exit_code Int) (override_requested Bool)) Bool
  (ite (= exit_code 0) true false))

(define-fun hook_logs_block ((ev HookEvent) (exit_code Int)) Bool
  (= exit_code 2))

; Obligation 6 (Deterministic exit-2 Hook Fail-Closed): Across every hook event (PreToolUse,
; PostVerify, PrePublish), exit code 2 ALWAYS blocks progression and logs a hook_block entry,
; regardless of any override flag.
(push)
(declare-const ev HookEvent)
(declare-const override_requested Bool)
(assert (or (hook_allows ev 2 override_requested)
            (not (hook_logs_block ev 2))))
(check-sat)
(pop)

; Outer verify-and-repair transition decision:
(define-fun next_craft_action
  ((security_violation Bool) (hook_blocked Bool) (verify_passed Bool)
   (prev_failed Bool) (same_diff_after_fail Bool) (repeated_stagnation_fp Bool)
   (repairs_used Int) (max_repairs Int)) LoopAction
  (ite (or security_violation hook_blocked)
       HaltBlocked
       (ite verify_passed
            HaltCompleted
            (ite (or repeated_stagnation_fp (and prev_failed same_diff_after_fail))
                 HaltStagnant
                 (ite (< repairs_used max_repairs)
                      DispatchRepair
                      HaltStagnant)))))

; Obligation 7 (Stagnation Halt Dominance): When verification fails and either the stagnation
; fingerprint repeats OR the diff is unchanged after a previous failure (and no security/hook block
; occurred), the loop MUST halt as HaltStagnant and NEVER dispatch another repair turn.
(push)
(declare-const prev_failed Bool)
(declare-const same_diff Bool)
(declare-const repeated_fp Bool)
(declare-const repairs_used Int)
(declare-const max_repairs Int)
(assert (or repeated_fp (and prev_failed same_diff)))
(assert (not (= (next_craft_action false false false prev_failed same_diff repeated_fp repairs_used max_repairs)
                HaltStagnant)))
(check-sat)
(pop)

; Obligation 8 (Security & Hook-Block Dominance): Any security violation or exit-2 hook block
; ALWAYS dominates into HaltBlocked, even if verification passed.
(push)
(declare-const sec_viol Bool)
(declare-const hook_blk Bool)
(declare-const verify_ok Bool)
(declare-const prev_failed Bool)
(declare-const same_diff Bool)
(declare-const repeated_fp Bool)
(declare-const repairs_used Int)
(declare-const max_repairs Int)
(assert (or sec_viol hook_blk))
(assert (not (= (next_craft_action sec_viol hook_blk verify_ok prev_failed same_diff repeated_fp repairs_used max_repairs)
                HaltBlocked)))
(check-sat)
(pop)
