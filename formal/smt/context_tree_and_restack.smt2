; Formal SMT-LIB2 proofs for OAP v2 Context Tree & Host-Verified Restack invariants:
;   1. Append-only ContextEdit immutability modeled via independent SMT arrays for the
;      original persisted `events` table vs. the overlay `context_edits` table (proving via
;      array frame separation that appending edits or rewinding a projection cursor never
;      mutates or deletes historical event rows or prior overlay rows).
;   2. Sibling branch isolation (overlay rows on branch b1 never alter projections on b2).
;   3. Branch-relative omit/replace soundness and non-target entry preservation.
;   4. Ordered multi-edit branch projection determinism (latest edit wins on same target;
;      distinct targets compose cleanly; rewinding the projection cursor restores prior view).
;   5. Host-verified byte-equal Restack admission modeled via independent branch-ref and
;      commit-to-tree-OID arrays (unverified or tree-mismatched restacks leave refs untouched,
;      and accepted restacks never disturb sibling branch refs).
;   6. Restack universal tree-OID preservation across both accepted and rejected outcomes.
;
; Every (check-sat) in this file asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort EntryId 0)
(declare-sort BranchId 0)
(declare-sort Payload 0)
(declare-sort BranchRef 0)
(declare-sort CommitOid 0)
(declare-sort TreeOid 0)

(declare-datatypes ((ContextEditOp 0) (ContextEditRow 0) (ContextStore 0)) (
  ((OpNone) (OpOmit) (OpReplace))
  ((mk_edit_row (ed_present Bool) (ed_branch BranchId) (ed_target EntryId)
                (ed_op ContextEditOp) (ed_repl Payload)))
  ((mk_ctx_store (cs_events (Array EntryId Payload))
                 (cs_event_present (Array EntryId Bool))
                 (cs_edits (Array Int ContextEditRow))
                 (cs_edit_count Int)))
))

(declare-const OMITTED_PAYLOAD Payload)

; ============================================================================
; Model 1: Independent `events` vs. `context_edits` Arrays & Branch Projection
; ============================================================================

; Operational append into the overlay `context_edits` array at index `cs_edit_count`:
; Writes ONLY to `(cs_edits s)` via SMT array `store` and increments `cs_edit_count`.
; Never writes to `cs_events` or `cs_event_present`.
(define-fun append_context_edit
  ((s ContextStore) (b BranchId) (target EntryId) (op ContextEditOp) (repl Payload)) ContextStore
  (ite (and (>= (cs_edit_count s) 0)
            (select (cs_event_present s) target))
       (mk_ctx_store
         (cs_events s)
         (cs_event_present s)
         (store (cs_edits s) (cs_edit_count s) (mk_edit_row true b target op repl))
         (+ (cs_edit_count s) 1))
       s))

; Apply one overlay ContextEditRow to a base payload if it is active at cursor bound,
; belongs to branch b, and targets entry e.
(define-fun apply_edit_row
  ((base Payload) (b BranchId) (e EntryId) (row ContextEditRow) (in_cursor Bool)) Payload
  (ite (and in_cursor
            (ed_present row)
            (= (ed_branch row) b)
            (= (ed_target row) e))
       (ite (= (ed_op row) OpOmit)
            OMITTED_PAYLOAD
            (ite (= (ed_op row) OpReplace)
                 (ed_repl row)
                 base))
       base))

; Project entry e on branch b considering one edit index idx bounded by projection cursor `limit`.
(define-fun project_one
  ((s ContextStore) (b BranchId) (e EntryId) (idx Int) (limit Int)) Payload
  (apply_edit_row
    (select (cs_events s) e)
    b e
    (select (cs_edits s) idx)
    (and (>= idx 0) (< idx limit) (< idx (cs_edit_count s)))))

; Project entry e on branch b across two ordered overlay edits (0 <= idx1 < idx2 < limit).
(define-fun project_two
  ((s ContextStore) (b BranchId) (e EntryId) (idx1 Int) (idx2 Int) (limit Int)) Payload
  (let ((after1 (project_one s b e idx1 limit)))
    (apply_edit_row
      after1
      b e
      (select (cs_edits s) idx2)
      (and (< idx1 idx2) (< idx2 limit) (< idx2 (cs_edit_count s))))))

; Obligation 1 (Append-Only Historical Row & Prior-Edit Immutability):
; Appending a ContextEdit (OpOmit or OpReplace) writes strictly at index `cs_edit_count(s0)`:
;   (a) Every historical event row in `cs_events` (including target_id) and `cs_event_present`
;       remains identical.
;   (b) Every prior overlay row at index `prior_idx < cs_edit_count(s0)` remains identical
;       via McCarthy's array axiom.
;   (c) Rewinding the projection cursor back to `limit = cs_edit_count(s0)` restores the
;       exact pre-append payload for target_id without deleting the persisted edit row.
(push)
(declare-const s0 ContextStore)
(declare-const b BranchId)
(declare-const target EntryId)
(declare-const inspect_e EntryId)
(declare-const prior_idx Int)
(declare-const op ContextEditOp)
(declare-const repl Payload)
(assert (>= (cs_edit_count s0) 0))
(assert (select (cs_event_present s0) target))
(assert (select (cs_event_present s0) inspect_e))
(assert (and (>= prior_idx 0) (< prior_idx (cs_edit_count s0))))
(assert
  (let ((s1 (append_context_edit s0 b target op repl))
        (new_idx (cs_edit_count s0)))
    (or (not (select (cs_event_present s1) inspect_e))
        (not (= (select (cs_events s1) inspect_e) (select (cs_events s0) inspect_e)))
        (not (= (select (cs_events s1) target) (select (cs_events s0) target)))
        (not (= (select (cs_edits s1) prior_idx) (select (cs_edits s0) prior_idx)))
        (not (= (project_one s1 b target new_idx new_idx) (select (cs_events s0) target)))
        (not (ed_present (select (cs_edits s1) new_idx))))))
(check-sat)
(pop)

; Obligation 2 (Sibling Branch Projection Isolation):
; Appending an overlay ContextEdit on branch b1 NEVER alters the projection of ANY entry
; (including target) on any distinct sibling branch b2 != b1.
(push)
(declare-const s0 ContextStore)
(declare-const b1 BranchId)
(declare-const b2 BranchId)
(declare-const target EntryId)
(declare-const inspect_e EntryId)
(declare-const op ContextEditOp)
(declare-const repl Payload)
(assert (not (= b1 b2)))
(assert (>= (cs_edit_count s0) 0))
(assert (select (cs_event_present s0) target))
(assert
  (let ((s1 (append_context_edit s0 b1 target op repl))
        (new_idx (cs_edit_count s0)))
    (not (= (project_one s1 b2 inspect_e new_idx (cs_edit_count s1))
            (select (cs_events s0) inspect_e)))))
(check-sat)
(pop)

; Obligation 3 (Branch-Relative Omit/Replace Soundness & Non-Target Preservation):
; After appending a ContextEdit on branch b1 targeting `target`:
;   - OpOmit projects `target` on b1 to OMITTED_PAYLOAD
;   - OpReplace projects `target` on b1 to `repl`
;   - Any distinct entry `other != target` on b1 retains its exact original event payload.
(push)
(declare-const s0 ContextStore)
(declare-const b1 BranchId)
(declare-const target EntryId)
(declare-const other EntryId)
(declare-const op ContextEditOp)
(declare-const repl Payload)
(assert (not (= other target)))
(assert (>= (cs_edit_count s0) 0))
(assert (select (cs_event_present s0) target))
(assert
  (let ((s1 (append_context_edit s0 b1 target op repl))
        (idx (cs_edit_count s0)))
    (let ((lim (cs_edit_count s1)))
      (or (and (= op OpOmit)
               (not (= (project_one s1 b1 target idx lim) OMITTED_PAYLOAD)))
          (and (= op OpReplace)
               (not (= (project_one s1 b1 target idx lim) repl)))
          (not (= (project_one s1 b1 other idx lim) (select (cs_events s0) other)))))))
(check-sat)
(pop)

; Obligation 4 (Ordered Multi-Edit Branch Projection Determinism):
; Appending edit1 (at idx1 = cs_edit_count(s0)) followed by edit2 (at idx2 = idx1 + 1) on b1:
;   (a) If both target t and op2 is OpReplace, projection on b1 yields r2.
;   (b) If both target t and op2 is OpOmit, projection on b1 yields OMITTED_PAYLOAD.
;   (c) If t1 != t2 and op1 is OpReplace, edit2 does NOT clobber edit1's r1 on t1.
;   (d) Sibling branch b2 != b1 observes original `cs_events` for every entry.
(push)
(declare-const s0 ContextStore)
(declare-const b1 BranchId)
(declare-const b2 BranchId)
(declare-const t1 EntryId)
(declare-const t2 EntryId)
(declare-const inspect_e EntryId)
(declare-const op1 ContextEditOp)
(declare-const op2 ContextEditOp)
(declare-const r1 Payload)
(declare-const r2 Payload)
(assert (not (= b1 b2)))
(assert (>= (cs_edit_count s0) 0))
(assert (select (cs_event_present s0) t1))
(assert (select (cs_event_present s0) t2))
(assert
  (let ((idx1 (cs_edit_count s0))
        (s1 (append_context_edit s0 b1 t1 op1 r1)))
    (let ((idx2 (cs_edit_count s1))
          (s2 (append_context_edit s1 b1 t2 op2 r2)))
      (let ((lim (cs_edit_count s2)))
        (or (and (= t1 t2) (= op2 OpReplace)
                 (not (= (project_two s2 b1 t2 idx1 idx2 lim) r2)))
            (and (= t1 t2) (= op2 OpOmit)
                 (not (= (project_two s2 b1 t2 idx1 idx2 lim) OMITTED_PAYLOAD)))
            (and (not (= t1 t2)) (= op1 OpReplace)
                 (not (= (project_two s2 b1 t1 idx1 idx2 lim) r1)))
            (not (= (project_two s2 b2 inspect_e idx1 idx2 lim)
                    (select (cs_events s0) inspect_e))))))))
(check-sat)
(pop)

; ============================================================================
; Model 2: Independent Ref-Map & Commit-Tree Array Model for Host-Verified Restack
; ============================================================================

; Host restack transition over independent arrays:
;   - refs:        (Array BranchRef CommitOid) — current git branch heads
;   - commit_tree: (Array CommitOid TreeOid)   — host-computed git tree OID for every commit
; Restack advances `refs[branch] -> candidate_head` ONLY IF:
;   1. Host itself verified the candidate (not agent-reported),
;   2. Worktree is clean,
;   3. Base commit ancestry is preserved (`base_before == base_after`), and
;   4. `commit_tree[refs[branch]] == commit_tree[candidate_head]` (byte-equal tree OID).
(define-fun restack_admitted
  ((refs (Array BranchRef CommitOid))
   (commit_tree (Array CommitOid TreeOid))
   (branch BranchRef)
   (candidate_head CommitOid)
   (host_verified Bool)
   (worktree_clean Bool)
   (base_before CommitOid) (base_after CommitOid)) Bool
  (and host_verified
       worktree_clean
       (= base_before base_after)
       (= (select commit_tree (select refs branch))
          (select commit_tree candidate_head))))

(define-fun apply_restack
  ((refs (Array BranchRef CommitOid))
   (commit_tree (Array CommitOid TreeOid))
   (branch BranchRef)
   (candidate_head CommitOid)
   (host_verified Bool)
   (worktree_clean Bool)
   (base_before CommitOid) (base_after CommitOid)) (Array BranchRef CommitOid)
  (ite (restack_admitted refs commit_tree branch candidate_head
                         host_verified worktree_clean base_before base_after)
       (store refs branch candidate_head)
       refs))

; Obligation 5 (Host-Verified Byte-Equal Restack Admission & Sibling Ref Isolation):
;   (a) If tree OIDs differ, host verification was skipped, worktree is dirty, or base drifted,
;       restack MUST NOT be admitted and `refs_after[branch]` MUST remain `refs[branch]`.
;   (b) Even when accepted, any unrelated branch `other_branch != branch` retains its exact ref.
(push)
(declare-const refs (Array BranchRef CommitOid))
(declare-const commit_tree (Array CommitOid TreeOid))
(declare-const branch BranchRef)
(declare-const other_branch BranchRef)
(declare-const cand_head CommitOid)
(declare-const host_ver Bool)
(declare-const wt_clean Bool)
(declare-const base_b CommitOid)
(declare-const base_a CommitOid)
(assert (not (= branch other_branch)))
(assert
  (let ((acc (restack_admitted refs commit_tree branch cand_head host_ver wt_clean base_b base_a))
        (refs2 (apply_restack refs commit_tree branch cand_head host_ver wt_clean base_b base_a)))
    (or (and (or (not host_ver)
                 (not wt_clean)
                 (not (= base_b base_a))
                 (not (= (select commit_tree (select refs branch))
                         (select commit_tree cand_head))))
             (or acc (not (= (select refs2 branch) (select refs branch)))))
        (not (= (select refs2 other_branch) (select refs other_branch))))))
(check-sat)
(pop)

; Obligation 6 (Universal Restack Tree-OID Invariance Across Accepted & Rejected Paths):
; Across EVERY restack attempt (whether accepted or rejected) and ANY candidate commit,
; the Git tree OID of `refs_after[branch]` ALWAYS equals the Git tree OID of `refs[branch]`.
(push)
(declare-const refs (Array BranchRef CommitOid))
(declare-const commit_tree (Array CommitOid TreeOid))
(declare-const branch BranchRef)
(declare-const cand_head CommitOid)
(declare-const host_ver Bool)
(declare-const wt_clean Bool)
(declare-const base_b CommitOid)
(declare-const base_a CommitOid)
(assert
  (let ((refs2 (apply_restack refs commit_tree branch cand_head host_ver wt_clean base_b base_a)))
    (not (= (select commit_tree (select refs2 branch))
            (select commit_tree (select refs branch))))))
(check-sat)
(pop)
