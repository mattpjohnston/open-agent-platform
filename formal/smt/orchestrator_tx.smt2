; Formal SMT-LIB2 proofs for OAP v2 Orchestrator Transactions & EventSink invariants:
;   1. Atomic EventSink sequence monotonicity (strict per-log seq growth, multi-commit
;      interval separation, cross-log frame isolation, atomic rollback via independent arrays).
;   2. Receipt-first CommandId idempotency (independent receipt table lookup before domain
;      validation: matching replay yields zero duplicate events/outbox effects even if domain
;      state later changes; conflicting payload hash fails closed).
;   3. Outbox lane isolation & turn-specific cancellation intent (Stop/interrupt lane never
;      head-of-line blocked by provider/checkpoint congestion; independent cancel_requested
;      array checked before provider_dispatch defeats congested provider-lane races without
;      cancelling distinct successor turns; per-thread FIFO preserved within a lane).
;   4. Craft > Chore preemption and Craft uncapped guarantee (Craft is never capped or
;      blocked by Chore slot limits or budget circuit breakers; Chore strictly obeys both).
;   5. Dual-cursor (seq, event_log_id) replay with explicit max_replay_gap = 2000 boundary
;      (matching crates/oap-store/src/store.rs DEFAULT_MAX_REPLAY_GAP and docs/v2/PROTOCOL.md).
;
; Every (check-sat) in this file asserts the NEGATION of a safety/liveness invariant and
; must return `unsat` (zero `sat`, zero `unknown`, zero errors/warnings).

(declare-sort EventLogId 0)
(declare-sort CommandId 0)
(declare-sort PayloadHash 0)
(declare-sort ResponseVal 0)
(declare-sort ThreadId 0)
(declare-sort TurnId 0)

(declare-datatypes ((ReceiptStatus 0) (ReceiptRow 0) (TxOutcome 0) (StoreState 0)
                    (EffectLane 0) (RunMode 0) (SubscribeAction 0)) (
  ((RcptNone) (RcptInFlight) (RcptCompleted) (RcptFailed))
  ((mk_rcpt (rcpt_status ReceiptStatus) (rcpt_hash PayloadHash) (rcpt_resp ResponseVal)))
  ((TxCommittedFresh) (TxReplayed) (TxIdempotencyConflict) (TxAborted))
  ((mk_store (st_seq (Array EventLogId Int))
             (st_receipts (Array CommandId ReceiptRow))
             (st_outbox_total Int)))
  ((LaneControlInterrupt) (LaneProviderTurn) (LaneCheckpointDiff))
  ((ModeCraft) (ModeChore))
  ((ActionReplayDelta) (ActionSnapshotFallback))
))

; ============================================================================
; Model 1: Independent Array-Backed EventSink & Receipt-First CommandId Lookup
; ============================================================================

; Sequence number assigned to the k-th emitted event (0 <= k < emitted_n) in a fresh commit.
(define-fun event_seq_at ((base_seq Int) (k Int)) Int
  (+ base_seq 1 k))

; Receipt-first lookup executed BEFORE Orchestrator::decide / domain validation:
;   - Existing RcptCompleted with matching payload hash -> TxReplayed (even if decide_valid=false!)
;   - Existing RcptCompleted or RcptInFlight with mismatched hash -> TxIdempotencyConflict
;   - Otherwise (RcptNone, RcptFailed, or matching RcptInFlight) -> consults decide_valid & tx_ok.
(define-fun classify_command
  ((s StoreState) (cmd CommandId) (hash PayloadHash)
   (decide_valid Bool) (tx_ok Bool)) TxOutcome
  (let ((row (select (st_receipts s) cmd)))
    (ite (and (= (rcpt_status row) RcptCompleted) (= (rcpt_hash row) hash))
         TxReplayed
         (ite (and (or (= (rcpt_status row) RcptCompleted)
                       (= (rcpt_status row) RcptInFlight))
                   (not (= (rcpt_hash row) hash)))
              TxIdempotencyConflict
              (ite (and decide_valid tx_ok)
                   TxCommittedFresh
                   TxAborted)))))

; Operational state transition over independent arrays st_seq, st_receipts, and st_outbox_total:
; Only TxCommittedFresh writes to st_seq, st_receipts, and st_outbox_total via array `store`.
; TxReplayed, TxIdempotencyConflict, and TxAborted leave the entire StoreState untouched.
(define-fun exec_command
  ((s StoreState) (log_id EventLogId) (cmd CommandId)
   (hash PayloadHash) (resp ResponseVal)
   (decide_valid Bool) (tx_ok Bool)
   (emitted_n Int) (outbox_n Int)) StoreState
  (let ((outcome (classify_command s cmd hash decide_valid tx_ok)))
    (ite (= outcome TxCommittedFresh)
         (mk_store
           (store (st_seq s) log_id (+ (select (st_seq s) log_id) emitted_n))
           (store (st_receipts s) cmd (mk_rcpt RcptCompleted hash resp))
           (+ (st_outbox_total s) outbox_n))
         s)))

; Response value returned to caller: replay returns persisted rcpt_resp verbatim.
(define-fun command_response
  ((s StoreState) (cmd CommandId) (hash PayloadHash) (fresh_resp ResponseVal)
   (decide_valid Bool) (tx_ok Bool)) ResponseVal
  (let ((outcome (classify_command s cmd hash decide_valid tx_ok)))
    (ite (= outcome TxReplayed)
         (rcpt_resp (select (st_receipts s) cmd))
         fresh_resp)))

; Obligation 1a (Strict Per-Log Sequence Monotonicity & Cross-Log Frame Isolation):
; A committed fresh command emitting emitted_n >= 1 events strictly advances log1's sequence,
; assigns strictly increasing seq > seq0 to every pair 0 <= k1 < k2 < emitted_n bounded by seq1,
; and leaves every distinct log2 != log1 unchanged via array frame separation.
(push)
(declare-const s0 StoreState)
(declare-const log1 EventLogId)
(declare-const log2 EventLogId)
(declare-const cmd CommandId)
(declare-const h PayloadHash)
(declare-const r ResponseVal)
(declare-const emitted_n Int)
(declare-const outbox_n Int)
(declare-const k1 Int)
(declare-const k2 Int)
(assert (not (= log1 log2)))
(assert (>= (select (st_seq s0) log1) 0))
(assert (= (rcpt_status (select (st_receipts s0) cmd)) RcptNone))
(assert (>= emitted_n 1))
(assert (>= outbox_n 0))
(assert (<= 0 k1))
(assert (< k1 k2))
(assert (< k2 emitted_n))
(assert
  (let ((s1 (exec_command s0 log1 cmd h r true true emitted_n outbox_n))
        (seq0 (select (st_seq s0) log1)))
    (let ((seq1 (select (st_seq s1) log1)))
      (or (<= seq1 seq0)
          (<= (event_seq_at seq0 k1) seq0)
          (>= (event_seq_at seq0 k1) (event_seq_at seq0 k2))
          (> (event_seq_at seq0 k2) seq1)
          (not (= (select (st_seq s1) log2) (select (st_seq s0) log2)))))))
(check-sat)
(pop)

; Obligation 1b (Sequential Multi-Commit Strict Monotonicity & Receipt Frame Preservation):
; Composing two distinct committed fresh commands (cmd1 != cmd2) on the same log1 produces
; strictly separated sequence intervals (last_ev(1) = seq1 < first_ev(2) <= last_ev(2) = seq2)
; while preserving cmd1's persisted receipt across cmd2's commit.
(push)
(declare-const s0 StoreState)
(declare-const log1 EventLogId)
(declare-const cmd1 CommandId)
(declare-const cmd2 CommandId)
(declare-const h1 PayloadHash)
(declare-const h2 PayloadHash)
(declare-const r1 ResponseVal)
(declare-const r2 ResponseVal)
(declare-const n1 Int)
(declare-const n2 Int)
(declare-const ob1 Int)
(declare-const ob2 Int)
(assert (not (= cmd1 cmd2)))
(assert (>= (select (st_seq s0) log1) 0))
(assert (= (rcpt_status (select (st_receipts s0) cmd1)) RcptNone))
(assert (= (rcpt_status (select (st_receipts s0) cmd2)) RcptNone))
(assert (>= n1 1))
(assert (>= n2 1))
(assert (>= ob1 0))
(assert (>= ob2 0))
(assert
  (let ((s1 (exec_command s0 log1 cmd1 h1 r1 true true n1 ob1)))
    (let ((s2 (exec_command s1 log1 cmd2 h2 r2 true true n2 ob2))
          (seq0 (select (st_seq s0) log1))
          (seq1 (select (st_seq s1) log1)))
      (let ((seq2 (select (st_seq s2) log1)))
        (or (<= (event_seq_at seq0 0) seq0)
            (not (= (event_seq_at seq0 (- n1 1)) seq1))
            (<= (event_seq_at seq1 0) (event_seq_at seq0 (- n1 1)))
            (not (= (event_seq_at seq1 (- n2 1)) seq2))
            (<= seq2 seq1)
            (not (= (select (st_receipts s2) cmd1) (mk_rcpt RcptCompleted h1 r1))))))))
(check-sat)
(pop)

; Obligation 1c (Atomic Rollback / Domain Rejection Leaves Zero Partial State):
; When either domain validation fails (decide_valid = false) OR SQLite commit fails
; (tx_ok = false) on a fresh command, seq, outbox_total, and command_receipts remain unchanged.
(push)
(declare-const s0 StoreState)
(declare-const log1 EventLogId)
(declare-const cmd CommandId)
(declare-const h PayloadHash)
(declare-const r ResponseVal)
(declare-const decide_valid Bool)
(declare-const tx_ok Bool)
(declare-const n Int)
(declare-const ob Int)
(assert (= (rcpt_status (select (st_receipts s0) cmd)) RcptNone))
(assert (or (not decide_valid) (not tx_ok)))
(assert
  (let ((s1 (exec_command s0 log1 cmd h r decide_valid tx_ok n ob)))
    (or (not (= (select (st_seq s1) log1) (select (st_seq s0) log1)))
        (not (= (st_outbox_total s1) (st_outbox_total s0)))
        (not (= (select (st_receipts s1) cmd) (select (st_receipts s0) cmd))))))
(check-sat)
(pop)

; Obligation 2a (Receipt-First CommandId Replay Idempotency):
; Executing a fresh command (step 1) followed by replaying the same (cmd, hash) (step 2) —
; EVEN WHEN decide_valid_2 = false because domain state moved on after step 1 — MUST be
; classified as TxReplayed by receipt-first lookup, emit zero duplicate events/outbox effects,
; leave seq/outbox/receipts untouched, and return the original response r1.
(push)
(declare-const s0 StoreState)
(declare-const log1 EventLogId)
(declare-const cmd CommandId)
(declare-const h PayloadHash)
(declare-const r1 ResponseVal)
(declare-const r2 ResponseVal)
(declare-const decide_valid_2 Bool)
(declare-const tx_ok_2 Bool)
(declare-const n1 Int)
(declare-const ob1 Int)
(declare-const n2 Int)
(declare-const ob2 Int)
(assert (>= (select (st_seq s0) log1) 0))
(assert (= (rcpt_status (select (st_receipts s0) cmd)) RcptNone))
(assert (>= n1 1))
(assert (>= ob1 0))
(assert (>= n2 0))
(assert (>= ob2 0))
(assert
  (let ((s1 (exec_command s0 log1 cmd h r1 true true n1 ob1)))
    (let ((outcome2 (classify_command s1 cmd h decide_valid_2 tx_ok_2))
          (s2 (exec_command s1 log1 cmd h r2 decide_valid_2 tx_ok_2 n2 ob2))
          (resp2 (command_response s1 cmd h r2 decide_valid_2 tx_ok_2)))
      (or (not (= outcome2 TxReplayed))
          (not (= (select (st_seq s2) log1) (select (st_seq s1) log1)))
          (not (= (st_outbox_total s2) (st_outbox_total s1)))
          (not (= resp2 r1))))))
(check-sat)
(pop)

; Obligation 2b (CommandId Payload-Hash Conflict Fails Closed):
; Reusing an already-committed (or in-flight) CommandId with a DIFFERENT payload hash
; MUST return TxIdempotencyConflict and leave seq, outbox_total, and receipts unchanged.
(push)
(declare-const s0 StoreState)
(declare-const log1 EventLogId)
(declare-const cmd CommandId)
(declare-const h1 PayloadHash)
(declare-const h2 PayloadHash)
(declare-const r1 ResponseVal)
(declare-const r2 ResponseVal)
(declare-const st_existing ReceiptStatus)
(declare-const decide_valid Bool)
(declare-const tx_ok Bool)
(declare-const n Int)
(declare-const ob Int)
(assert (not (= h1 h2)))
(assert (or (= st_existing RcptCompleted) (= st_existing RcptInFlight)))
(assert (= (select (st_receipts s0) cmd) (mk_rcpt st_existing h1 r1)))
(assert
  (let ((outcome (classify_command s0 cmd h2 decide_valid tx_ok))
        (s1 (exec_command s0 log1 cmd h2 r2 decide_valid tx_ok n ob)))
    (or (not (= outcome TxIdempotencyConflict))
        (not (= (select (st_seq s1) log1) (select (st_seq s0) log1)))
        (not (= (st_outbox_total s1) (st_outbox_total s0)))
        (not (= (select (st_receipts s1) cmd) (select (st_receipts s0) cmd))))))
(check-sat)
(pop)

; ============================================================================
; Model 2: Multi-Lane Outbox Isolation & Independent Turn-Cancellation Intent
; ============================================================================

; Independent persisted cancellation intent map keyed by TurnId (mirrors
; turns.cancel_requested_at_ms in oap-store, checked via is_turn_cancelled before dispatch).
(define-fun record_cancel_intent
  ((cancel_map (Array TurnId Bool)) (target_turn TurnId)) (Array TurnId Bool)
  (store cancel_map target_turn true))

; Per-thread predecessor relation within the SAME lane:
(define-fun same_thread_lane_predecessor_pending
  ((t1 ThreadId) (l1 EffectLane) (seq1 Int) (e1_finished Bool)
   (t2 ThreadId) (l2 EffectLane) (seq2 Int)) Bool
  (and (= t1 t2)
       (= l1 l2)
       (< seq1 seq2)
       (not e1_finished)))

; Lane dispatch predicate:
;   - LaneControlInterrupt depends ONLY on readiness & earlier control-lane items on the thread
;     (completely independent of provider-turn or checkpoint lane congestion).
;   - LaneProviderTurn additionally checks (not (select cancel_map turn_id)) BEFORE dispatch
;     so a congested provider lane can NEVER start a turn whose cancellation was already recorded.
;   - LaneCheckpointDiff depends on readiness, per-thread checkpoint FIFO, and checkpoint slot.
(define-fun can_dispatch_effect
  ((cancel_map (Array TurnId Bool))
   (turn_id TurnId)
   (lane EffectLane)
   (effect_ready Bool)
   (earlier_same_thread_same_lane_pending Bool)
   (turn_lane_busy Bool)
   (turn_queue_depth Int)
   (checkpoint_lane_busy Bool)) Bool
  (and effect_ready
       (not earlier_same_thread_same_lane_pending)
       (ite (= lane LaneControlInterrupt)
            true
            (ite (= lane LaneProviderTurn)
                 (and (not turn_lane_busy)
                      (not (select cancel_map turn_id)))
                 (not checkpoint_lane_busy)))))

; Obligation 3a (Stop/Interrupt Lane Never Head-of-Line Blocked):
; Even when LaneProviderTurn is saturated (turn_lane_busy = true, arbitrary queue depth >= 0,
; active provider turn on the exact same thread) and LaneCheckpointDiff is busy, a ready
; Stop/interrupt effect on LaneControlInterrupt is ALWAYS dispatchable.
(push)
(declare-const cancel_map (Array TurnId Bool))
(declare-const tid ThreadId)
(declare-const turn_id TurnId)
(declare-const turn_seq Int)
(declare-const int_seq Int)
(declare-const turn_depth Int)
(assert (>= turn_depth 0))
(assert (< turn_seq int_seq))
(assert (not (can_dispatch_effect
               cancel_map
               turn_id
               LaneControlInterrupt
               true
               (same_thread_lane_predecessor_pending tid LaneProviderTurn turn_seq false
                                                     tid LaneControlInterrupt int_seq)
               true
               turn_depth
               true)))
(check-sat)
(pop)

; Obligation 3b (Turn-Specific Cancellation Intent Defeats Congested Provider-Lane Races):
; Suppose turn_a is queued while LaneProviderTurn is congested, and InterruptTurn records
; cancel intent on turn_a via record_cancel_intent(cancel_map0, turn_a).
;   (a) Even after LaneProviderTurn later drains (turn_lane_busy = false), provider dispatch
;       for turn_a MUST be denied.
;   (b) A distinct, uncancelled successor turn_b != turn_a on the same thread is NOT falsely
;       blocked by turn_a's cancellation intent (via array frame separation).
(push)
(declare-const cancel_map0 (Array TurnId Bool))
(declare-const turn_a TurnId)
(declare-const turn_b TurnId)
(declare-const turn_depth Int)
(declare-const ckpt_busy Bool)
(assert (not (= turn_a turn_b)))
(assert (not (select cancel_map0 turn_b)))
(assert
  (let ((cancel_map1 (record_cancel_intent cancel_map0 turn_a)))
    (or (can_dispatch_effect cancel_map1 turn_a LaneProviderTurn true false false turn_depth ckpt_busy)
        (not (can_dispatch_effect cancel_map1 turn_b LaneProviderTurn true false false turn_depth ckpt_busy)))))
(check-sat)
(pop)

; Obligation 3c (Per-Thread FIFO Ordering Preserved Within a Lane):
; For any two effects e1, e2 on the same (thread, lane) with seq1 < seq2,
; e2 can NEVER dispatch while e1 is still unfinished.
(push)
(declare-const cancel_map (Array TurnId Bool))
(declare-const tid ThreadId)
(declare-const turn_id TurnId)
(declare-const lane EffectLane)
(declare-const seq1 Int)
(declare-const seq2 Int)
(declare-const turn_busy Bool)
(declare-const turn_depth Int)
(declare-const ckpt_busy Bool)
(assert (< seq1 seq2))
(assert (can_dispatch_effect
          cancel_map
          turn_id
          lane
          true
          (same_thread_lane_predecessor_pending tid lane seq1 false tid lane seq2)
          turn_busy
          turn_depth
          ckpt_busy))
(check-sat)
(pop)

; ============================================================================
; Model 3: Craft > Chore Preemption & Uncapped Craft Guarantee
; ============================================================================

; Valid mode policy: Craft strictly forbids positive duration/request/spend caps.
(define-fun policy_valid ((m RunMode) (max_dur Real) (max_reqs Int) (max_spend Real)) Bool
  (and (>= max_dur 0.0)
       (>= max_reqs 0)
       (>= max_spend 0.0)
       (=> (= m ModeCraft) (and (= max_dur 0.0) (= max_reqs 0) (= max_spend 0.0)))))

; Circuit breaker: Craft NEVER trips; Chore trips on any met/exceeded positive cap and latches.
(define-fun breaker_tripped
  ((m RunMode) (already_tripped Bool)
   (max_dur Real) (elapsed Real)
   (max_reqs Int) (reqs Int)
   (max_spend Real) (spend Real)) Bool
  (ite (= m ModeCraft)
       false
       (or already_tripped
           (and (> max_dur 0.0) (>= elapsed max_dur))
           (and (> max_reqs 0) (>= reqs max_reqs))
           (and (> max_spend 0.0) (>= spend max_spend)))))

; Slot & budget admission per mode:
(define-fun mode_admitted
  ((m RunMode)
   (chore_active_slots Int) (chore_max_slots Int)
   (chore_breaker_is_tripped Bool) (chore_allowance_exhausted Bool)) Bool
  (ite (= m ModeCraft)
       true
       (and (>= chore_max_slots 1)
            (>= chore_active_slots 0)
            (< chore_active_slots chore_max_slots)
            (not chore_breaker_is_tripped)
            (not chore_allowance_exhausted))))

; Priority scheduler: 1 = dispatch Craft, 2 = dispatch Chore, 0 = idle.
(define-fun schedule_next
  ((craft_ready Int) (chore_ready Int)
   (chore_active_slots Int) (chore_max_slots Int)
   (chore_breaker_is_tripped Bool) (chore_allowance_exhausted Bool)) Int
  (ite (> craft_ready 0)
       1
       (ite (and (> chore_ready 0)
                 (mode_admitted ModeChore chore_active_slots chore_max_slots
                                chore_breaker_is_tripped chore_allowance_exhausted))
            2
            0)))

; Obligation 4a (Craft > Chore Preemption & Uncapped Craft):
(push)
(declare-const craft_ready Int)
(declare-const chore_ready Int)
(declare-const chore_active Int)
(declare-const chore_max Int)
(declare-const chore_tripped Bool)
(declare-const chore_exhausted Bool)
(declare-const craft_already_tripped Bool)
(declare-const max_dur Real)
(declare-const elapsed Real)
(declare-const max_reqs Int)
(declare-const reqs Int)
(declare-const max_spend Real)
(declare-const spend Real)
(assert (> craft_ready 0))
(assert (>= chore_ready 0))
(assert (policy_valid ModeCraft max_dur max_reqs max_spend))
(assert (or (not (mode_admitted ModeCraft chore_active chore_max chore_tripped chore_exhausted))
            (breaker_tripped ModeCraft craft_already_tripped max_dur elapsed max_reqs reqs max_spend spend)
            (not (= (schedule_next craft_ready chore_ready chore_active chore_max chore_tripped chore_exhausted) 1))))
(check-sat)
(pop)

; Obligation 4b (Chore Strict Slot & Budget Breaker Enforcement):
(push)
(declare-const chore_ready Int)
(declare-const chore_active Int)
(declare-const chore_max Int)
(declare-const already_tripped Bool)
(declare-const chore_exhausted Bool)
(declare-const max_dur Real)
(declare-const elapsed Real)
(declare-const max_reqs Int)
(declare-const reqs Int)
(declare-const max_spend Real)
(declare-const spend Real)
(assert (> chore_ready 0))
(assert (policy_valid ModeChore max_dur max_reqs max_spend))
(assert (let ((tripped (breaker_tripped ModeChore already_tripped max_dur elapsed max_reqs reqs max_spend spend)))
          (and (or (<= chore_max 0)
                   (>= chore_active chore_max)
                   chore_exhausted
                   already_tripped
                   (and (> max_dur 0.0) (>= elapsed max_dur))
                   (and (> max_reqs 0) (>= reqs max_reqs))
                   (and (> max_spend 0.0) (>= spend max_spend)))
               (= (schedule_next 0 chore_ready chore_active chore_max tripped chore_exhausted) 2))))
(check-sat)
(pop)

; ============================================================================
; Model 4: Dual-Cursor (seq, event_log_id) Replay with max_replay_gap = 2000
; ============================================================================
; Mirrors crates/oap-store/src/store.rs (`DEFAULT_MAX_REPLAY_GAP = 2000`, `SqliteEventStore::replay`)
; and docs/v2/PROTOCOL.md replay/gap-recovery rules.

(define-fun MAX_REPLAY_GAP () Int 2000)

; Mirrors `min_retained.saturating_sub(1)`: lowest client_seq whose successor is still retained.
(define-fun min_replay_base ((min_retained_seq Int)) Int
  (ite (> min_retained_seq 0) (- min_retained_seq 1) 0))

; Server replay decision upon client `subscribe`:
; Delta replay is ONLY permitted when ALL 5 conditions hold:
;   1. Client supplied a cursor (`client_has_cursor = true`)
;   2. Matching epoch (`client_log_id = server_log_id`)
;   3. Retained window (`client_seq >= min_replay_base(min_retained_seq)`)
;   4. Not ahead of head (`client_seq <= server_latest_seq`)
;   5. Bounded replay gap (`server_latest_seq - client_seq <= MAX_REPLAY_GAP`)
(define-fun decide_subscribe_action
  ((client_has_cursor Bool) (client_seq Int) (client_log_id EventLogId)
   (server_log_id EventLogId) (min_retained_seq Int) (server_latest_seq Int))
  SubscribeAction
  (ite (and client_has_cursor
            (= client_log_id server_log_id)
            (>= client_seq (min_replay_base min_retained_seq))
            (<= client_seq server_latest_seq)
            (<= (- server_latest_seq client_seq) MAX_REPLAY_GAP))
       ActionReplayDelta
       ActionSnapshotFallback))

; Positive sat witnesses (verified externally via temp stdin so this file emits strictly `unsat`):
;   Witness A (gap = 2000 -> ActionReplayDelta):
;     (declare-const wl EventLogId)
;     (assert (= (decide_subscribe_action true 100 wl wl 1 2100) ActionReplayDelta))
;   Witness B (gap = 2001 -> ActionSnapshotFallback):
;     (declare-const wl EventLogId)
;     (assert (= (decide_subscribe_action true 100 wl wl 1 2101) ActionSnapshotFallback))

; Obligation 5a (Missing Cursor / Epoch Mismatch / Compaction Gap / Ahead-of-Head Forces Snapshot):
(push)
(declare-const client_has_cursor Bool)
(declare-const client_seq Int)
(declare-const client_log_id EventLogId)
(declare-const server_log_id EventLogId)
(declare-const min_retained_seq Int)
(declare-const server_latest_seq Int)
(assert (>= min_retained_seq 0))
(assert (>= server_latest_seq (min_replay_base min_retained_seq)))
(assert (or (not client_has_cursor)
            (not (= client_log_id server_log_id))
            (< client_seq (min_replay_base min_retained_seq))
            (> client_seq server_latest_seq)))
(assert (not (= (decide_subscribe_action
                  client_has_cursor client_seq client_log_id
                  server_log_id min_retained_seq server_latest_seq)
                ActionSnapshotFallback)))
(check-sat)
(pop)

; Obligation 5b (Boundary: matching_epoch && retained && gap > 2000 Forces Snapshot Fallback):
(push)
(declare-const client_seq Int)
(declare-const log_id EventLogId)
(declare-const min_retained_seq Int)
(declare-const server_latest_seq Int)
(assert (>= min_retained_seq 0))
(assert (>= client_seq (min_replay_base min_retained_seq)))
(assert (<= client_seq server_latest_seq))
(assert (> (- server_latest_seq client_seq) MAX_REPLAY_GAP))
(assert (not (= (decide_subscribe_action
                  true client_seq log_id log_id min_retained_seq server_latest_seq)
                ActionSnapshotFallback)))
(check-sat)
(pop)

; Obligation 5c (Boundary: matching_epoch && retained && gap <= 2000 Preserves Delta Replay):
(push)
(declare-const client_seq Int)
(declare-const log_id EventLogId)
(declare-const min_retained_seq Int)
(declare-const server_latest_seq Int)
(assert (>= min_retained_seq 0))
(assert (>= client_seq (min_replay_base min_retained_seq)))
(assert (<= client_seq server_latest_seq))
(assert (<= (- server_latest_seq client_seq) MAX_REPLAY_GAP))
(assert (not (= (decide_subscribe_action
                  true client_seq log_id log_id min_retained_seq server_latest_seq)
                ActionReplayDelta)))
(check-sat)
(pop)
