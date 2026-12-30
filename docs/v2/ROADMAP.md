# OAP v2 roadmap

This roadmap is the canonical execution sequence for OAP v2 (`v2/rust-solid`). See [VISION.md](VISION.md) for product direction and terminology, [ARCHITECTURE.md](ARCHITECTURE.md) for crate boundaries, [SECURITY.md](SECURITY.md) for threat boundaries, and [FIRST-PRINCIPLES-ROADMAP-SPIKE.md](FIRST-PRINCIPLES-ROADMAP-SPIKE.md) for the historical 2026-12-28 tri-provider spike evidence.

## Shipped baseline on `v2/rust-solid`

The Rust and Solid 2.0 foundation through Wave 4 is implemented and green across all 7 gates of `./scripts/check` (5/5 Z3 SMT-LIB2 proofs `unsat`, `cargo fmt --check`, `export-ts --check`, `tsc`, `oxlint`, `oxfmt`, Vitest 212 tests, Vite production build with zero `.map` files, `clippy -D warnings`, and `cargo test --workspace` 48 suites / 426 passed).

- **Core crates:** `oap-domain`, `oap-guidance`, `oap-protocol`, `oap-store` (SQLite WAL and FTS5), `oap-worktree` (hidden-ref checkpoints, `--diff-merges=remerge`, verified `restack`), `oap-pty`, `oap-harness` (`mock`, `claude`, `codex`, `pi`, `acp`; `native` quarantined out of defaults), `oap-server` (Axum, `HttpOnly` cookie auth, `?token=` rejected with `401`, multi-lane `EffectWorker`), `oap-cli` (`up`, `server`, `tui`, `export`, `pair`, `doctor`, `inspect`, `find`, `restack`, `import`, `db`), and frozen `oap-tui`. `oap-tools` is deleted, and `oap-pair` is excluded from the default workspace until Stage 3.
- **Wave 3 daily-driver foundation:** `.github/workflows/ci.yml`, `workspace.trust_status` / `workspace.grant_trust` SHA-256 trust grants, native session ID persistence and resume, `command_id` reuse on uncertain sends, embedded `web/dist` with strict CSP, responsive shell-only PWA with CSS Viewport Segments for phones/tablets/foldables/iPhone Duo, and the thin Tauri 2 desktop and mobile shell already on disk in `apps/desktop`.
- **Wave 4 Phase 2 UI and follow-ups:** `session.find`, `session.read`, `session.import`, `session.attach`, `guidance.inspect`, and optional `git.restack` (with exact reconciliation, redaction undo provenance, focus recovery, and dialog-wide held-`Enter` repeat suppression), plus the Pi prompt-rejection hang fix and trimmed `protocol.ts` export.

## Active milestones and sequence

GitHub milestones track all remaining work under Project #2 (`Open Agent Platform`).

### Stage 1. T3 Code and mobile daily-driver parity (milestone #11)

- **Durable "Saved for later" prompt parking shelf (`#147`).** Add an ordered, persistent per-thread parking shelf alongside `Queued Messages` (park a composer draft or demote a queued prompt with one click so it never auto-fires or gets deleted, reorder/edit parked items, promote back when ready, with CLI `--json` parity). Addresses `@em_tbh` (`2137293566024307020`).
- **CLI path discovery, read-only config tolerance, open-weight BYO verification, and 2-week gate (`#148`).** Ship `oap paths --json`, tolerate read-only user config directories (never write or `chmod` user configs; refuse group/world-writable dirs), verify open-weight model workflows via Pi, OpenCode, and custom ACP descriptors connected to Ollama, llama.cpp, or OpenRouter (`@theo`, `2128329791195795569`), enforce single-name terminology from [VISION.md](VISION.md), and complete two consecutive weeks using OAP as the sole agent interface across desktop, web/PWA, and iOS/Android phones, tablets, foldables, and iPhone Duo.
- **Signed desktop packaging (`#113`).** Apple Developer ID notarization on macOS and Microsoft Trusted Signing on Windows.
- **Exit gate.** Zero duplicate runs across interrupt, restart, handoff, diff review, and disconnect during approval, and zero fallback to raw terminal sessions for two weeks.

### Stage 2. Durable native harness, context tooling, and open models (milestone #12)

- **Durable tool execution semantics (`#149`).** Borrow MIT patterns from `earendil-works/pi` `packages/durable`: `replay: "safe" | "unsafe"` defaulting to `"unsafe"` (a current-safe declaration never upgrades a stored-unsafe call on restart), `restartLimit = 5`, first-writer-wins task `memo` for approval gates (no duplicate human prompts after crashes), and rewindable conversation-scoped documents committed atomically with transcript entries using `fork: "asOf"`. Pair with a first-class `"outcome uncertain"` state adapted from the `pi-roam-browser` order-history recovery pattern (`packages/durable` itself settles such calls as `interrupted`).
- **Open-weight models in `NativeHarness`, background compaction, Passdown boundary, and lazy Code Mode discovery (`#150`).** Promote open-weight models directly inside pure-Rust `NativeHarness` (interactive work, cheap cross-family review, chore workers) with BYO keys plus optional OpenRouter (fail-closed ZDR and explicit local transcript retention disclosure), accurate cache-write/refresh token accounting, `backgroundTokens` pre-compaction below `contextWindow - reserveTokens`, append-only live `/handoff` prompts (consuming Passdown for durable code-pinned repo lessons and maps), bounded quoted history `search`/`read` over FTS5 `session.find`/`session.read`, and lazy `api("<namespace>")` Code Mode schema discovery.
- **Exit gate.** Equal or higher pass rate at equal or lower total cost per accepted change than Pi and OpenCode on identical held-out repositories in `oap bench`.

### Stage 3. Suspendable work, multi-surface collaboration, and post-quantum relay (milestone #13)

- **Suspendable parked tasks, lifecycle separation, metadata separation, and bounded agent-to-agent inbox (`#151`).** Zero live worker invocation while parked (`wake()` returning `{ active, at }`), buffered typed signals, `policy: "any"` (`JoinPolicy`), immediate abort, foreground vs background task ownership (`Esc` kills foreground bottom-up and leaves background alive), separate bot identity / execution attempt / workspace lease lifetimes, desired-vs-observed separation on server agent metadata with incarnation/sequence fencing, bounded `open` vs `replies` agent-to-agent inboxes (private defaults to `replies`, one-shot reply grant spent before placement, no existence oracle), and lean named persistent bots with running/blocked counts.
- **Anchored review drafts and progressive diff loading (`#152`).** Persistent line-and-quote anchored review comments kept as drafts until bulk-sent as one `<review-comments>` block, `Outdated` marking when lines shift or leave the range, and patch loading capped at 4 concurrent requests and 1 MiB per file patch.
- **Post-quantum `oap-pair` relay rules, native push, browser takeover, and strict HTML widgets (`#153`).** Re-enable `crates/oap-pair` (`X25519MLKEM768` once `pair-core` is published/vendored) with host-decides/relay-mirrors access reporting (Rule 1), channel-bound relayed session tokens (Rule 2), GET-safe invite links, zero existence oracle, native APNs/FCM push across iOS/Android phones/tablets/foldables/iPhone Duo, isolated shared browser takeover (fresh per-workspace profile, default-deny egress blocking LAN/metadata/OAP origins, `Pause` diagnostic quarantine, human confirmation before purchases/posts), and optional opaque-origin HTML widgets with strict offline CSP (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'`).

### Stage 4. Scale, Orbs, and sovereign enterprise governance (milestone #14)

- **Conditional per-key SQLite group commit (`#154`).** Evaluate overlapping SQLite group commit with per-commit `seq`, prefix-only durability (no savepoints), and per-key unpublished-write read barriers (for example `task:<id>`, `conv:<id>`, `entry-append:<conv>`, `doc:<addr>`, `intent` guarding cancellation checks, `owned:<node>`, `roots`, `entry:<id>`, `sub:<id>`, `req:<conv>:<requestId>`, `docscope:<scope>`, and `*`) only if Stage 4 multi-worker benchmarks confirm write serialization contention.
- **Enterprise governance and open Orb/Gantry boundary (`#108`).** Team Spaces, RBAC, SAML 2.0/SCIM 2.0, signed org policy locks, outbound zero-port `oap worker` fleets, SIEM/audit compliance bundles, and `PriorityClass` persistence before unattended Chores. As recorded in the 2026-12-30 update on `#108`, Stage 3 and Stage 4 cloud-agent and Orb VM architecture (including VM/isolation topology and whether or how it integrates with Gantry) remains open and undecided, with no `oap.runner.v2` commitment or second hypervisor yet.
- **Empirical routing classifier (`#98`).** Test whether a classifier beats the ordered role table, advice-only first.
- **Exit gate.** Reproducible evidence, negative cross-tenant isolation tests, zero leaked secrets or canaries, and clean CycloneDX CBOM receipts.

## Cross-cutting rules

- **Passdown boundary.** OAP owns live session-compaction and `/handoff` prompts. OAP consumes Passdown for durable, code-pinned repository lessons and maps.
- **CLI-first and inspectable state.** Every feature ships CLI-first (`--json`, bounded output, clear exit codes, optional MCP) and persists inspectable files and receipts instead of elaborate model scaffolding.
- **Open architecture decision.** Cloud-agent, Orb VM, and Gantry integration stays open until Stage 3/4 design begins.
