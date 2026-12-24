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

## Active sequence (`v0.6.0` through `v1.0.0`)

Work is sequenced by evidence gates so interactive sessions, pairing, and the native reference harness prove themselves on real tasks before a full UI rewrite or enterprise expansion.

### Immediate parallel tracks (M10 / `v0.6.0` & M11 Role Routing)

1. **Shared local-first post-quantum pairing (`#106`, shared with Baro `#30`/`#24`):**
   - Stand up the shared standalone Rust `iroh 1.7` pairing stack (`pair-transport`: `pair-core`, `pair-helper` / `oap-net-pair`, blind self-hostable `pair-relay` v3, `pair-wasm`, zero-CGO `go/pairclient`, lightweight edge token/push worker).
   - Deliver zero-config QR + 6-digit TLS EKM SAS (local-only `403` approval), fail-closed OS `device-policy.jsonc`, one-paste `oap worker join pair-invite/1:...` with crash-safe `PendingJoin`, and `pair-wasm` E2EE PWA connectivity with T3-style single connection supervisor.
2. **Persistent tree-structured `oap craft`, Dual-Mode BYO adapters & role routing (`#104`, `#97`):**
   - Complete [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md) Days 2–5: SQLite tree-structured `craft_sessions`/`craft_entries` (non-destructive branching, rewind, `/fork`), explicit Dual-Mode trust boundary (**Mode A `Native Local`** driving unmodified `claude stream-json`, `codex app-server`, `pi --mode rpc`, upgraded `acp` covering `opencode`/`copilot`/`agy`/`freehand acp` with zero OAuth proxying; **Mode B `Vault Sandbox`** full `--network none` containment for commercial API/Bedrock/Vertex/air-gap), closed-loop offline verify-and-repair with stagnation fingerprints, deterministic `exit 2` lifecycle hooks, curated `/handoff`, and Pace-aware role routing (`#97`).
3. **Empirical Host-Brain / Sandbox-Hands native reference harness (`#105`, gated by `oap bench`):**
   - Build ~1,500–2,500 LOC Apache-2.0 Go-native `internal/nativeagent` (`--harness native`) + `oap-execd` subcommand inside existing static `oap shim` (zero container Node/Python deps), dual capability-aware profiles (`frontier` 2-tool `bash` + host-owned append-only `context_edit` + live cost/cache meter vs. `assisted` 4-tool + auto-compaction), and deferred `oap-mcp search|call` over UDS.
   - **Go/No-Go Gate:** Benchmark head-to-head via clean-room `oap bench` against BYO `claude`, `codex`, `pi`, and `freehand acp` on real `open-agent-platform` tasks and ProofRig `PR-01..03` held-out fault suites before promoting `--harness native` to zero-config container default.
4. **Calm Solid 2.0 embedded coding cockpit & responsive PWA (`#107`):**
   - Replace imperative `web/src/app.ts` with embedded Solid 2.0 (`//go:embed`, Paper Mono, strict CSP): Triage Inbox (`Needs Approval` / `Working` / `Verified` / `Snoozed`), `Zen` mode, turn-scoped diffs + inline review comment chips, private `request_secret` cards, cross-family Review Guides, explicit trust & billing-source badges, 1-click verified `oap publish`, `pair-wasm` + zero-knowledge VAPID Web Push mobile approvals, and an optional thin Tauri 2 desktop wrapper.
   - **Go/No-Go Gate:** Daily-driven for 3 consecutive weeks with `< 200ms` single-binary cold start and zero telemetry before scaling team/cloud surfaces.

### M11 (`v0.7.0`): Playbooks, task memory, role routing, and unattended caps

- Role routing across agents, models, and subscriptions with Pace read-only allowance awareness and cross-family reviewer rules (`#97`, documented in [ROLE-ROUTING.md](ROLE-ROUTING.md)).
- Repo-scoped and user-scoped portable playbooks packaged with explicit acceptance checks, task memory, decision records, and warm reusable execution environments.
- Bounded multi-agent role pipelines (implementer, verifier, reviewer, coordinator) honoring `craft > chore` and host-only credential boundaries.
- Sandbox resource caps and declarative per-model pricing (`#82`, done in `#101`).

### M12 (`v0.8.0`): Autonomous PR stewardship

- Declarative server-side allowlisted webhook routing with Z3 authorization proofs and `oap publish comment` (`#81`, done in `#102`).
- End-to-end PR stewardship loops on `oap/<run-id>`: diagnose CI failures, address review comments, re-verify offline, post grounded updates, and support policy-gated merging under `PacingBudget` and `publish_window`.

### M13 (`v0.9.0`): Secondary fleet operations and benchmark comparison

- Fleet worker drain, server-side run filtering/pagination, UI management parity, `oap doctor --server` `/metrics` & RBAC checks, and CLI UX polish (`#83`, done in `#103`).
- Richer interactive `oap bench` delta inspection and follow-up launch from winning variants.
- Empirical classifier vs. ordered role-table routing experiment (`#98`), run advice-only first against preset quality and usage thresholds after `#97` ships.

### M14 (`v1.0.0`): Stable contracts, VPC Enterprise governance, and 60-second onboarding

- Frozen `oap.plugin.v1`, HTTP/WS/Worker/Pairing protocol, and SQLite migration compatibility guarantees.
- Self-hosted VPC Enterprise governance pack & frozen zero-source-code cloud control plane boundary (`#108`): Team Spaces & visibility RBAC, SAML 2.0 + SCIM 2.0, signed org policy locks (with Z3 proofs), SIEM/audit compliance bundles (with optional Latis CBOM/PQC & ProofRig `run-record/v1` plugins), pragmatic reverse-proxy Portals, and optional PostgreSQL HA while preserving Apache-2.0 single-binary self-hosting at **$0/min self-hosted compute markup** and **0% BYOK markup**.
- Reproducible agentic benchmark suite on real repositories and updated `README.md` onboarding centered on verified `oap craft` sessions.
- Unified distribution and signing. Tagged releases emit `SHA256SUMS.txt` and `release-manifest.json`, install via `install.sh` and `mattpjohnston/homebrew-tap` (auto-updated when `HOMEBREW_TAP_TOKEN` is set). Paid signing (Apple Developer ID notarization on macOS and Microsoft Trusted Signing on Windows, covering the CLI and planned M10 Tauri shell) is tracked in the milestone roadmap.

## Preserved hard invariants

All milestones preserve `AGENTS.md` invariants.

- Zero new direct `go.mod` dependencies unless justified and approved; static `CGO_ENABLED=0` reproducible builds.
- Host-owned credentials and host-extracted diffs; runner-enforced verification isolation (`--network none` on Docker) with monotonic base-branch `.oap.yaml`.
- Unlimited Craft Mode inference strictly preempting Chore jobs (`craft > chore`).
- Outbound-only workers binding zero inbound ports; repository `.mcp.json` ignored and failing closed.
- Zero default phone-home telemetry, zero retired names, zero real secrets in repos/logs/fixtures, and deterministic CI without paid cloud APIs.
