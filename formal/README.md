# OAP v2 Formal SMT-LIB2 Verification Suite

Symbolic Z3 SMT-LIB2 invariants for Open Agent Platform v2 (Rust workspace + Solid 2.0 cockpit).

Every `(check-sat)` in `formal/smt/*.smt2` asserts the **negation** of a safety or liveness invariant and must return `unsat` (zero `sat`, zero `unknown`, zero errors or warnings).

## Running the Proofs

Requires `z3` (verified with Z3 5.5.0):

```bash
for f in formal/smt/*.smt2; do
  echo "=== $f ==="
  z3 "$f"
done
```

Every line of output per file must be `unsat` (enforced by `./scripts/check`).

## Module Index

| Module | Obligations | Primary OAP v2 Components |
| --- | ---: | --- |
| `smt/orchestrator_tx.smt2` | 13 | `oap-domain`, `oap-store`, `oap-server` |
| `smt/dual_mode_boundary.smt2` | 6 | `oap-domain`, `oap-harness`, `oap-server` |
| `smt/pairing_boundary.smt2` | 7 | `oap-pair` (`pair-core`), `oap-server` |
| `smt/context_tree_and_restack.smt2` | 6 | `oap-store`, `oap-worktree`, `oap-domain` |
| `smt/secret_and_sandbox.smt2` | 6 | `oap-harness`, `oap-worktree`, `web/` |
| **Total** | **38** | |

---

### 1. `smt/orchestrator_tx.smt2` (13 obligations)

Models independent SMT arrays (`st_seq`, `st_receipts`, `cancel_map`) and `MAX_REPLAY_GAP = 2000` (matching `crates/oap-store/src/store.rs` `DEFAULT_MAX_REPLAY_GAP` and `docs/v2/PROTOCOL.md`):

- **1a — Strict Per-Log Sequence Monotonicity & Cross-Log Frame Isolation**: A committed fresh command emitting `emitted_n >= 1` events strictly advances `st_seq[log1]`, assigns strictly increasing sequence positions in `(seq0, seq1]`, and leaves `st_seq[log2]` unchanged for any `log2 != log1`.
- **1b — Sequential Multi-Commit Strict Monotonicity & Receipt Preservation**: Composing two distinct fresh commands on `log1` yields strictly separated sequence intervals while preserving the earlier command's persisted receipt row.
- **1c — Atomic Rollback / Validation Failure Frame Preservation**: A failed domain validation or aborted SQLite commit leaves `st_seq`, `st_outbox_total`, and `st_receipts` completely untouched.
- **2a — Receipt-First `CommandId` Replay Idempotency**: Independent receipt-table lookup before domain validation classifies a matching `(cmd, hash)` replay as `TxReplayed` even if domain state later changed (`decide_valid_2 = false`), emitting zero duplicate events or outbox effects and returning the original cached response.
- **2b — `CommandId` Payload-Hash Conflict Fails Closed**: Reusing a committed or in-flight `CommandId` with a different payload hash returns `TxIdempotencyConflict` and leaves all store arrays untouched.
- **3a — `Stop`/Interrupt Lane Never Head-of-Line Blocked**: A ready effect on `LaneControlInterrupt` remains dispatchable even when `LaneProviderTurn` (including an active turn on the same thread) and `LaneCheckpointDiff` are saturated.
- **3b — Turn-Specific Cancellation Intent Defeats Congested Provider-Lane Races**: Recording `cancel_requested[turn_a] = true` while `LaneProviderTurn` is congested blocks `turn_a` from later dispatching once the lane drains, while leaving a distinct uncancelled successor `turn_b != turn_a` eligible to dispatch.
- **3c — Per-Thread FIFO Ordering Preserved Within a Lane**: Within any `(thread_id, lane)`, an effect `e2` (`seq1 < seq2`) cannot dispatch while an earlier effect `e1` is unfinished.
- **4a — `craft > chore` Preemption & Uncapped Craft**: Whenever Craft work is ready, Craft is unconditionally admitted, never trips its circuit breaker, and always preempts Chore regardless of Chore slot saturation, budgets, or allowance exhaustion.
- **4b — Chore Bounded Slot & Budget Breaker Enforcement**: Chore never dispatches when slots are exhausted (`active >= max` or `max <= 0`), allowance is exhausted, or any positive duration/request/spend limit is met or latched.
- **5a — Dual-Cursor Mismatch / Missing Cursor / Compaction Gap / Ahead-of-Head Forces Snapshot**: Omitted cursors, mismatched `event_log_id`, cursors below `min_replay_base(min_retained_seq)`, or cursors ahead of `server_latest_seq` always return `ActionSnapshotFallback`.
- **5b — Exact `max_replay_gap = 2000` Upper Boundary (`gap > 2000`)**: Even with matching `event_log_id` and retained history, `server_latest_seq - client_seq > 2000` always forces `ActionSnapshotFallback`.
- **5c — Exact `max_replay_gap = 2000` Lower Boundary (`gap <= 2000`)**: With matching `event_log_id`, retained history, and `server_latest_seq - client_seq <= 2000`, the server deterministically selects `ActionReplayDelta`.

### 2. `smt/dual_mode_boundary.smt2` (6 obligations)

Verifies strict isolation between Mode A (`Native Local`) and Mode B (`Vault Sandbox`), `.mcp.json` fail-closed handling, and non-loopback network authentication:

- **1 — Mode A (`Native Local`) Isolation**: Admitted `TrustNativeLocal` sessions never attach a vault proxy, access vault/container credentials, bill against vault proxy credentials, or proxy/pool consumer OAuth tokens.
- **2 — Mode B (`Vault Sandbox`) Isolation**: Admitted `TrustVaultSandbox` sessions always require a sandbox runner and host vault proxy, forbid direct container egress, and never inject consumer OAuth tokens, host SCM publish tokens, or raw API keys into sandboxes.
- **3 — Cross-Family Reviewer Non-Downgrade & Read-Only Enforcement**: A reviewer launched from `TrustVaultSandbox` never downgrades to `TrustNativeLocal`, never gains write permissions, and never receives injected consumer OAuth or host publish credentials.
- **4 — `.mcp.json` Fail-Closed Rejection**: Repository `.mcp.json` presence (regular file or symlink) unconditionally blocks MCP dispatch across both trust modes, even when server/tool allowlists and auth succeed.
- **5 — Non-Loopback Listener Mandatory Auth Startup Guard**: Binding a non-loopback listener without bearer or paired-transport authentication configured fails closed at startup.
- **6 — Unauthenticated Remote Request Rejection**: Any remote or non-loopback request presenting `AuthNone` or `AuthInvalid` is unconditionally rejected across all HTTP/WS/PTY request kinds.

### 3. `smt/pairing_boundary.smt2` (7 obligations)

Verifies the in-process `oap-pair` / `pair-core` post-quantum local-first pairing boundary:

- **1 — Strict `X25519MLKEM768` Exclusivity**: Rejects classical-only groups (`X25519`, `secp256r1`, `secp384r1`, etc.) and any provider configuration offering classical fallback alongside `X25519MLKEM768`.
- **2 — 6-Digit SAS Verification Soundness**: Local confirmation fails unless the invite is `InvReserved`, unexpired, matches `reserved_peer`, and matches the 6-digit `[0, 999999]` SAS derived from `(ekm, host_eid, reserved_peer)`.
- **3 — Local-Only Approval & Unconditional Remote `403`**: Remote HTTP/TCP and paired QUIC clients attempting pairing open/confirm/reject/revoke unconditionally receive HTTP `403`, even with operator bearer tokens, `ScopeOapOperator`, and matching SAS.
- **4 — Fail-Closed `device-policy.jsonc` Enforcement**: Disabled, symlinked, group/world-writable, or malformed policy states deny all local pairing admin actions (`403`) and all paired QUIC tunnel requests.
- **5 — Least-Privilege Scoped Token Subset Authorization**: Uses 8-bit capability masks (`req_mask ⊆ token_mask ⊆ scope_cap_mask(grant_scope)`) to prove mutual isolation across `OapViewer`, `OapOperator`, `OapWorker`, and `Baro*` scopes, and that `BaroShutdown` (`#x40`) and `LocalPairingAdmin` (`#x80`) are never granted remotely.
- **6 — Immediate Revocation & Expiry Enforcement**: Revoking a peer immediately blocks every subsequent request regardless of valid PQ handshake, valid signature, unexpired TTL, or operator scope, while preserving prior revocations; expired grants (`now >= expires_at`) are likewise rejected.
- **7 — Single-Use Invite Anti-Hijack**: Once reserved by `peer_a` (or confirmed/rejected), no distinct `peer_b != peer_a` can claim the invite even with the valid `join_token`.

### 4. `smt/context_tree_and_restack.smt2` (6 obligations)

Models independent SMT arrays for persisted `events` vs. overlay `context_edits`, and independent `refs` vs. `commit_tree` arrays for `Restack`:

- **1 — Append-Only Historical Row & Prior-Edit Immutability**: Appending a `ContextEdit` (`OpOmit` or `OpReplace`) writes strictly at index `cs_edit_count` in the overlay array, preserving every row of `cs_events` and every prior overlay row; rewinding the projection cursor restores the pre-append projection without deleting persisted edits.
- **2 — Sibling Branch Projection Isolation**: An overlay edit appended on branch `b1` never alters the projected payload of any entry on any distinct sibling branch `b2 != b1`.
- **3 — Branch-Relative Omit/Replace Soundness & Non-Target Preservation**: On branch `b1`, `OpOmit` yields `OMITTED_PAYLOAD`, `OpReplace` yields `repl`, and non-target entries retain their exact original `cs_events` payload.
- **4 — Ordered Multi-Edit Branch Projection Determinism**: For two ordered overlay appends (`idx1 < idx2`) on `b1`, the later edit deterministically wins on shared targets, distinct targets compose without clobbering, and sibling `b2` observes original `cs_events`.
- **5 — Host-Verified Byte-Equal `Restack` Admission & Sibling Ref Isolation**: Restack is rejected (leaving `refs[branch]` untouched) whenever `commit_tree[refs[branch]] != commit_tree[candidate_head]`, host verification was skipped, the worktree is dirty, or base ancestry drifted; even when accepted, sibling branch refs remain untouched.
- **6 — Universal `Restack` Tree-OID Invariance**: Across every restack outcome (accepted or rejected), `commit_tree[refs_after[branch]]` always equals `commit_tree[refs[branch]]`.

### 5. `smt/secret_and_sandbox.smt2` (6 obligations)

Verifies output secret scrubbing, honey-token canary aborts, host-side diff extraction isolation, and cockpit HTML prototype sandboxing:

- **1 — Canary Hit Unconditional Fail-Closed Abort**: Any payload containing a honey-token canary forces `StreamAbortRun`, aborts the run, and emits `ABORTED_OUT` across both `ModeNativeLocal` and `ModeVaultSandbox` regardless of override flags.
- **2 — `SecretBackstop` & Canary Containment**: Emitted outputs never contain any `HostSecret` or `CanaryToken` across all modes and inputs.
- **3 — Host-Extracted Diff Never Runs Untrusted `WorkDir/.git`**: Host diff extraction requires a host-owned external/detached git directory and fails closed if `WorkDir/.git`, repo-local hooks/config, or `WorkDir/.git` symlinks would be used.
- **4 — Diff Regular File Mode Bitvector Safety**: Across all 32-bit POSIX modes `m`, `(m & ~0o777) == 0o100000` rejects symlinks, gitlinks, directories, devices, FIFOs, sockets, upper bits, and setuid/setgid/sticky bits.
- **5 — Sandboxed HTML Prototype Zero Network Egress & Zero Same-Origin**: Admitted prototype iframes strictly enforce `connect-src 'none'`, `form-action 'none'`, zero external resource loads, zero `allow-same-origin`, zero top navigation, and zero popups.
- **6 — No `allow-scripts` + `allow-same-origin` Escape**: Interactive prototypes (`allow_scripts = true`) can never simultaneously enable `allow-same-origin`.

---

## Model Boundary & Verification Scope

These SMT-LIB2 modules verify **specification-level consistency** of OAP v2's authorization, transaction, isolation, and state-transition invariants. They do not verify executable code directly and are explicitly complemented by runtime regression tests in `oap-store`, `oap-server`, and `web/tests/`:

- **What these proofs establish:** Within the modeled state transitions, independent array tables, bitmasks, integer bounds (including `MAX_REPLAY_GAP = 2000`), and datatype predicates, Z3 exhaustively proves that **no counterexample exists** for any of the 38 obligations across all unbounded inputs. Non-vacuous `sat` witnesses (including both sides of the `gap = 2000` / `gap = 2001` replay boundary) are verified separately via stdin so committed `.smt2` files emit strictly `unsat` for `./scripts/check`.
- **What these proofs do NOT establish on their own (covered by runtime tests):**
  - *Implementation fidelity*: Rust (`oap-domain`, `oap-store`, `oap-pair`, `oap-worktree`, `oap-server`), SQLite WAL schema/queries, and Solid 2.0 (`web/tests/`) implementations must faithfully implement the modeled rules; concrete regressions (crash reconciliation, receipt reservation, replay boundary, turn cancellation races, WS snapshot/delta merging) are enforced by `oap-store`, `oap-server`, and `web/tests/` test suites.
  - *Cryptographic & primitive assumptions*: Real cryptographic security of `X25519MLKEM768`, Ed25519, HKDF-SHA256, constant-time comparisons, and TLS 1.3 framing is assumed symbolically and tested in `pair-core` and `rustls`.
  - *Scanner completeness*: `SecretBackstop` soundness assumes the linear-time RE2 rule set detects secrets in scope; novel unpatterned secret formats are mitigated in depth by host-owned vault proxies, honey-token canaries, and zero-egress sandboxes.
  - *OS, SQLite, Git, container, and browser engine behavior*: SQLite `BEGIN IMMEDIATE` durability, `O_NOFOLLOW` symlink checks, `--network none` sandboxing, detached Git diff execution, and browser iframe CSP enforcement are validated by runtime integration and end-to-end tests.
