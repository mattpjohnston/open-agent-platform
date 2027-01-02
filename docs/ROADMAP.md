# Roadmap

This roadmap tracks Open Agent Platform (`oap`) from its shipped M1–M13 governed execution and fleet foundation (`8565971`) to an interactive, locally paired, verified multi-turn agent platform targeting `v1.0.0`. See [VISION.md](VISION.md) for product direction, [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md) for the interactive Craft charter, [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md) for the Day 1 harness protocol audit, and [ROLE-ROUTING.md](ROLE-ROUTING.md) for ordered role routing and Dual-Mode allowance boundaries.

## Completed foundation (M1 through M13)

| Milestone | Release / PRs | Shipped foundation |
| --- | --- | --- |
| M1–M5 | `v0.1.0` | Host UDS proxy, `SecretBackstop`, canary checks, `oap shim`, local `oap run`, `docker`/`direct`/`command` runners, `exec`/`acp` adapters, `.oap.yaml`, `PacingBudget`, `publish_window`, split-credential `oap publish`, `oap server`, outbound-only `oap worker`, `craft > chore`, HMAC webhooks, `oap bench`, OIDC/GitHub App auth, OTLP traces |
| M6 | `v0.2.0` | Worker SELinux `spc_t` proxy parity, benchmarks UI, browser OIDC PKCE auth, reference `oap.plugin.v1` plugins |
| M7 | `v0.3.0` | Authoritative base-branch policy, offline publish verify, crash-safe publishing, disconnect-resilient worker leases |
| M8 | `v0.4.0` | Live dogfooding polish, `oap doctor`, `oap db`, remote bench parity, systemd and `Containerfile` templates |
| M9 | `v0.5.0` | Cross-host receipt sync, `/metrics`, Viewer vs. Operator OIDC RBAC, forwarder abort parity, Go `1.27.5` |
| Continuity & Tooling | `#85`–`#96` | `oap show`, deep-link `#seq=N` survival, append-only transcript, pure-TS viewer engine with bundled Paper Mono (`OFL.txt`) and strict CSP, `scripts/check-web-dist`, `archcheck` duplicate-body guard, `gosec` test policy, CI speedup & Z3 `5.5.0` |
| Deep Verify Parity | `#100` (closes `#80`) | Extended mutation targets (`>= 85%` gate), 11 fuzzers, zero Docker container leaks in control tests |
| Sandbox Caps & Pricing | `#101` (closes `#82`) | Monotonic sandbox resource caps (`memory_mb`, `cpus`, `verify_timeout`), declarative `math/big.Rat` per-model pricing, Z3 proofs |
| Webhook Routing | `#102` (closes `#81`) | Fail-closed declarative GitHub/Forge webhook routing (`issues`, `issue_comment`, `pull_request_review_comment`), 7 Z3 authorization proofs, `oap publish comment` |
| Fleet Drain & UI Parity | `#103` (closes `#83`, `#84`) | SQLite v7 `worker_states`, Operator-gated `oap workers drain`/`undrain` + SIGTERM drain + PGID teardown + Z3 `worker_lease` (58/58 unsat), server-side `GET /api/v1/runs` filtering & keyset pagination, Operator-gated UI launch/schedules/drain, `oap doctor --server` `/metrics` & RBAC checks, CLI polish |
| M10 Craft Core | `#115` (closes `#104`) | SQLite v8 tree-structured `craft_sessions`/`craft_entries`/`craft_checkpoints`, Tier-1 Dual-Mode BYO adapters (`claude`, `codex` + `oap shim` parity, `pi`, upgraded `acp`), offline verify-and-repair, stagnation fingerprints, `exit 2` hooks, curated `/handoff` |
| M10 PQ Pairing | `#116` (closes `#106`) | Pure-stdlib `internal/pairclient` speaking `oap-net-pair` (`pair-transport` strict `X25519MLKEM768`), `oap pair`, zero-port `oap worker invite`/`join`, scope-isolated `PairBridge`, `#fragment`/`pair-wasm` PWA hook, Z3 `pairing_boundary`, live PQ E2E |
| M10 Native Harness | `#117` (closes `#105`) | Pure-Go Host-Brain / Sandbox-Hands `--harness native` (`frontier`/`assisted` profiles), static `oap-execd` + deferred `oap-mcp`, Z3 `native_agent`, offline ProofRig `PR-01..03` scorer plugin, 6-arm head-to-head `oap bench` |
| M11 Role Routing | `#118` (closes `#97`) | Pure-Go `internal/routing` ordered role table, read-only `pace status --format json`, SQLite v9 atomic `routing_claims`, cross-family enforcement, Craft uncapped Z3 proofs, `/api/v1/routing/status` & `/api/v1/system/status` |
| M10 Solid 2.0 Cockpit | `#119` (closes `#107`) | Unified `/api/v1/sessions` Session Tree + SQLite v10 + volatile `ephemeralSecretSink`, embedded Solid 2.0 + Vite 8 + native CSS cockpit (`13.98 ms` median cold start, 18 Z3 modules / 88 `unsat`), self-hosted Paper Mono + proportional sans (later migrated to Geist Sans), mobile PWA, isolated thin Tauri 2 shell (`apps/desktop/`), 8/8 real Playwright Chromium E2E |

## Active sequence (`v0.7.0` through `v1.0.0`)

Work is sequenced into focused, evidence-gated waves to deliver a complete, calm replacement for T3 Code, Amp, and Grok Build—starting with self-hosted multi-harness daily driving (`agy`, `claude`, `codex`, `pi`, `opencode`, `native`) across desktop, iPad, and phone, then expanding into Amp-grade authoring workflows and self-hosted/hosted Enterprise Cloud Agents (Orbs).

### Wave 1 — M10.1 & M10.2 (`v0.7.0`): Native Harness v2, First-Class `agy`/`opencode`, and T3-Replacement Cockpit & Desktop v2

1. **Native harness v2 & named `agy`/`opencode` BYO adapters (`#120`):**
   - Resolve `bash -lc` (fallback `sh -c`) + pipe-holder timeout hints; upgrade `ProviderClient` (`128k` max tokens, adaptive thinking/effort, OpenAI `session_id` + `store: false` + `encrypted_content`, 2-layer retry + keepalive-immune stall watchdog); pure-Go **Hashline v2** + fuzzy multi-edit + BOM/CRLF; embedded declarative model capability catalog.
   - Wire rolling Anthropic cache breakpoints + live in-bash `max_tokens: 0` economic keepalive, `view_image` + `view_media`, LLM split-turn compaction + frontier 413 overflow fallback, once-per-turn live `[oap]` meter, `PromptCacheFanout`, and first-class `agy` (`agy acp --process-per-session`) & `opencode` (`opencode acp`) adapters.
2. **Solid 2.0 Cockpit v2, iPad/Phone PWA, & `apps/desktop` Tauri 2 v2 (`#121`):**
   - Server single-encode SSE fan-out + cross-client `serverRequest/resolved` dismissal; Solid 2.0 10ms `batch()`, 45s keepalive + `visibilitychange` instant resync, LRU instant thread switching, per-session draft store.
   - `Cmd/Ctrl+K` Command Palette, inline `Ctrl+S` Model/Harness/Effort/Billing/Pace selector, `Enter` Steer vs `Cmd/Ctrl+Enter` Queue editable chips + `Esc Esc` interrupt, sticky request-bound `1`–`9` approval shortcuts (retiring resolved keys across clients) with consequence-scaled gate evidence (diff summary, verification state, and caveats), `Shift+Tab` `Build`/`Plan`, `Shift`-click multi-harness fan-out into a joint-evaluation `Benchmarks` comparison workbench (aligned shared-scale tracks for wall time, verified checks, diff footprint, cache-hit ratio, and Pace impact), `DiffWorkspace` v2 (worker-pool syntax diffs, live comment relocation, `--diff-merges=remerge` turn-only diffs, blue-dot smart ordering, host-verified `Restack`, Vim nav), and dedicated desktop/iPad/phone responsive layouts + `pair-wasm` remote onboarding.
   - Thin Tauri 2 shell v2 (`apps/desktop/`): native macOS App Menu bar + accelerators, SSE + Dock badge + clickable notifications, `oap://` deep links, `window-state.json`, active-run quit guard, shared local daemon attach, opt-in `powerSaveBlocker`, `< 40 MB` bundle gate.

### Wave 2 — M11.1 & M11.2 (`v0.8.0`): Guidance, Checks, Memory, Toolboxes, Portals, & Artifacts

1. **Progressive guidance, scoped review checks, cross-session memory & importer (`#122`):**
   - Pure-Go `internal/guidance` (`AGENTS.md` hierarchical/glob + `SKILL.md` + lazy host-allowlisted MCP), parallel `.agents/checks/*.md` cross-family review subagents, SQLite FTS5 + `session_touched_files` `find_session`/`read_session` v2 + `OAP-Session-ID` git trailers, 2-step editable LLM `/handoff`, and foreign session importer (`claude`, `codex`, `pi`, `agy`).
2. **Toolboxes, Code-Mode MCP, `Task` subagents, Preview Portals & Artifacts (`#123`):**
   - Executable `oap.toolbox.v1` scripts (`oap tools make|show|use`) + typed `ask_user_choice` / multi-field dialogs, `oap-mcp batch` + per-tool `allow|ask|deny` + MCP Elicitation, bounded read-only/async `Task` subagents + deferred `oap-lsp` post-edit diagnostics.
   - Declarative `.oap/services.yaml` loopback/E2EE Preview Portals + `< 5 KB` Visual Feedback Widget (`Cmd+Shift+.`), collaborative revisioned Artifacts + clickable Mermaid + `connect-src 'none'` HTML prototypes, Smart "Snooze Until Needed", `oap worker --discover-dirs`, `oap sync`, and `oap usage --explain`.

### M12 & M13 (`v0.9.0`): Autonomous PR stewardship & Empirical Routing Classifier

- Declarative server-side allowlisted webhook routing with Z3 authorization proofs and `oap publish comment` (`#81`, done in `#102`).
- End-to-end PR stewardship loops on `oap/<run-id>`: diagnose CI failures, address review comments, re-verify offline, post grounded updates, and support policy-gated merging under `PacingBudget` and `publish_window`.
- Empirical classifier vs. ordered role-table routing experiment (`#98`), run advice-only first against preset quality and usage thresholds.

### Wave 3 — M14 (`v1.0.0`): Warm Cloud Agents / Orbs, VPC Enterprise Governance, & Signed Releases

- Frozen `oap.plugin.v1`, HTTP/WS/Worker/Pairing protocol, and SQLite migration compatibility guarantees.
- Self-hosted & hosted Cloud Agents / Orbs and VPC Enterprise governance pack (`#108`): pluggable warm `spawn|pause|delete` + `OAP_SNAPSHOT_ID` runner dispatch (`.oap/setup` vs `.oap/resume` across Docker/Podman, Apple Containers, K8s, Firecracker at **$0/min self-hosted compute markup** and **0% BYOK markup**), Team Spaces & visibility RBAC, SAML 2.0 + SCIM 2.0, signed org policy locks (with Z3 proofs), Starlark `execpolicy`, credential-masking / SigV4 egress proxy, SIEM/audit compliance bundles (with optional Latis CBOM/PQC & ProofRig `run-record/v1` plugins), and optional PostgreSQL HA.
- Unified distribution and signing (`#113`): Apple Developer ID notarization on macOS and Microsoft Trusted Signing on Windows covering the CLI and thin Tauri 2 shell, plus `install.sh` and `mattpjohnston/homebrew-tap`.

## Preserved hard invariants

All milestones preserve `AGENTS.md` invariants.

- Zero new direct `go.mod` dependencies unless justified and approved; static `CGO_ENABLED=0` reproducible builds.
- Host-owned credentials and host-extracted diffs; runner-enforced verification isolation (`--network none` on Docker) with monotonic base-branch `.oap.yaml`.
- Unlimited Craft Mode inference strictly preempting Chore jobs (`craft > chore`).
- Outbound-only workers binding zero inbound ports; repository `.mcp.json` ignored and failing closed.
- Zero source/credential exfiltration in telemetry, zero retired names, zero real secrets in repos/logs/fixtures, and deterministic CI without paid cloud APIs.
