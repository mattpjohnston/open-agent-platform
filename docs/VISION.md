# Vision

Open Agent Platform (`oap`) is an open-source, zero-telemetry environment where engineers run, inspect, compare, and direct coding agents—locally, across self-hosted VPCs, or over end-to-end encrypted peer links—without giving up host credentials, verification evidence, or publication authority.

Leave a coding agent working locally or on an outbound worker, return to the exact evidence and event position from a terminal, desktop, or phone, see what was independently verified, and keep explicit authority over what happens next.

## Shipped foundation (M1 through M13)

Through Milestones M1–M13 (`8565971`), `oap` shipped a formally verified, single-binary governed execution and fleet control plane (`CGO_ENABLED=0`, 4 direct `go.mod` dependencies, 58 Z3 SMT `unsat` obligations proved, >90% AST mutation kill rate).

- **Credential-free sandboxes:** Host-owned credentials stay out of sandboxes (`oap proxy` and `oap shim` with `oap-placeholder-token`, linear-time RE2 `SecretBackstop`, honey-token canary checks, SELinux `spc_t` host proxy support, and fail-closed `.mcp.json` blocking with a host-mediated UDS MCP proxy).
- **Independent verification & diff integrity:** Verification isolation follows the selected runner (`--network none` on Docker, stripped host environment on `direct`, delegated isolation on `command` plugins). Base-branch `.oap.yaml` policy is monotonic, host-extracted diffs never invoke host `git` on untrusted `WorkDir/.git`, and post-verify workspace mutation guards prove verification inputs were not tampered with.
- **Governance, webhooks & scheduling:** Interactive Craft Mode strictly preempts unattended Chores (`craft > chore`) and remains unlimited, while Chore jobs enforce monotonic sandbox resource caps, declarative `math/big.Rat` per-model pricing, circuit breakers, `PacingBudget` backpressure, `publish_window` contracts, `meat_proxy` gap tracking, and fail-closed HMAC GitHub/Forge webhook routing with Z3 authorization proofs (`oap publish comment`).
- **Control plane & zero-port outbound fleet:** Single-binary `oap server` and outbound-only `oap worker` fleets bind zero inbound ports and ship disconnect-resilient leases, graceful worker drain (`oap workers drain` / SIGTERM drain with isolated PGID teardown), cross-host split-credential `oap publish --server` with receipt sync, keyset-paginated run/publication APIs, OIDC JWT/JWKS + browser PKCE `HttpOnly` sessions, Viewer vs. Operator RBAC, Prometheus `/metrics`, scrubbed OTLP/HTTP GenAI traces, `oap doctor --server`, `oap show`, and clean-room `BaseCommit`-pinned `oap bench`.

What `oap` has not shipped yet is the daily interactive coding loop: persistent tree-structured multi-turn `oap craft` sessions (`#104`), the optional Host-Brain / Sandbox-Hands native reference harness (`#105`), zero-config post-quantum local-first pairing (`#106`), and replacing the imperative operator dashboard (`web/src/app.ts`) with a calm Solid 2.0 coding cockpit and responsive PWA (`#107`).

## Design principles

- **Earn trust through independent runtime verification.** Agents prove changes against real tests, linters, builds, formal checks, held-out fault suites, and bounded cross-model reviews before work is trusted or published.
- **Move security out of prompts and into OS containment.** Keep host-owned credentials, host-extracted diffs, `--network none` verification isolation, fail-closed boundaries, and `craft > chore` active mechanically rather than bloating prompts with nagging checklists.
- **Explicit Dual-Mode execution boundary.** Never gamble with provider OAuth terms or silently downgrade isolation:
  - **Mode A — `Native Local` (`Local Auth · Offline Verify`):** Drives unmodified official CLIs (`claude`, `codex`, `opencode`, `copilot`, `agy`, `pi`) with each engineer's own local login—never reading, hashing, storing, or proxying consumer OAuth tokens—while wrapping the outer loop in isolated worktrees, host-extracted diffs, and offline `--network none` verify-and-repair.
  - **Mode B — `Vault Sandbox` (`Credential-Free Sandbox · Zero Egress`):** Full container containment (`--network none`, host UDS proxy, `SecretBackstop`, honey-token canary, split-credential publishing) strictly for commercial API keys, AWS Bedrock, Google Vertex, Azure Foundry, and self-hosted/air-gapped model gateways.
- **Zero default telemetry. Full stop.** No phone-home analytics, no external credential-file scanning, no third-party CDNs, and reproducible Apache-2.0 builds that can be audited end to end.
- **Preserve intent and evidence across interruptions and devices.** Keep worker assignment, session tree position, changes, verification state, billing-source clarity, and permitted actions consistent across CLI, desktop, phone PWA, and remote workers.
- **Stay agent-neutral, model-neutral, and empirically accountable.** Support BYO CLI/ACP harnesses as first-class citizens alongside a lean, open-source Go-native reference harness (`--harness native`), letting reproducible `oap bench` evidence—not hype—decide what works best.

## Positioning

`oap` occupies the sovereign, formally verified middle ground between unisolated local consumer wrappers and proprietary vendor cloud platforms:

- **100% self-hostable Apache-2.0 core.** Single static `CGO_ENABLED=0` binary with zero mandatory SaaS control plane, zero inbound worker ports, **$0/min self-hosted compute markup**, and **0% BYOK markup**.
- **Execution trust independent of the agent process.** Credential-free sandboxes, host-extracted diffs, monotonic base-branch policy, and runner-enforced verification isolation hold regardless of which agent runs inside.
- **Clean-room comparative evaluation.** `oap bench` replays candidate harnesses, models, and playbooks on pinned repository snapshots (and external held-out fault graders via `oap.plugin.v1`) with reproducible evidence.
- **Optional zero-source-code cloud boundary.** Future hosted team/enterprise convenience layers handle only identity, directory, and signaling over end-to-end encrypted post-quantum links—never holding source code, LLM keys, or Git push credentials.

## Seven planned pillars

1. **Persistent tree-structured `oap craft` sessions & curated `/handoff` (`#104`).** Launch from any repository with zero required YAML, stream structured tool calls and turn-scoped diffs, interrupt/steer/queue mid-turn, branch or rewind non-destructively in SQLite, enforce deterministic `exit 2` lifecycle hooks, and use curated `/handoff` (including mid-thread harness/model switches) instead of lossy in-place compaction.
2. **Tier-1 BYO native & ACP adapters (`#104`).** First-class, golden-fixture-tested adapters for `claude` (`stream-json`), `codex` (`app-server` + `oap shim` `/v1/responses` parity), `pi` (`--mode rpc`), and strict `acp` (`opencode`, `copilot --acp`, `agy`, `freehand acp`) with permission mediation and session restore. Vendor protocol notes live in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md).
3. **Host-Brain / Sandbox-Hands native reference harness (`#105`).** A lean (~1,500–2,500 LOC) Apache-2.0 Go-native engine compiled directly into `oap` and `oap shim` (`oap-execd`)—requiring zero Node/Python inside target containers, keeping credentials and immutable append-only `context_edit` history strictly on the trusted host, offering dual capability-aware profiles (`frontier` 2-tool `bash` + `context_edit` + live cost/cache meter vs. `assisted` 4-tool + auto-compaction), and zero-prefix-bloat deferred MCP (`oap-mcp search|call`), strictly gated by head-to-head `oap bench` results.
4. **Closed-loop verification, repair & role routing (`#97`, `#104`).** Feed test, lint, build, formal, and held-out grader failures back into subsequent turns, detect stagnation, support bounded cross-model read-only review loops, and route roles across eligible agents, models, and subscriptions with Pace allowance awareness.
5. **Zero-config post-quantum local-first pairing (`#106`).** Process-isolated `oap-net-pair` (`iroh 1.7` strict `X25519MLKEM768` QUIC, blind self-hostable `iroh-relay` v3, 6-digit TLS EKM SAS + local-only `403` approval + fail-closed `device-policy.jsonc`, compact `pair-invite/1:` for headless `oap worker join`) plus `pair-wasm` for end-to-end encrypted phone PWA connections.
6. **Calm Solid 2.0 embedded coding cockpit & responsive PWA (`#107`).** Rebuild `web/` in Solid 2.0 (`//go:embed`, Paper Mono, strict CSP) with a triage inbox (`Needs Approval` / `Working` / `Verified` / `Snoozed`), `Zen` mode, turn-scoped diffs with inline review chips, private `request_secret` cards, cross-family Review Guides, explicit trust & billing-source badges, 1-click verified `oap publish`, zero-knowledge VAPID Web Push mobile approvals, and an optional thin Tauri 2 desktop wrapper.
7. **Self-hosted VPC Enterprise governance & autonomous PR stewardship (`#108`).** Team Spaces and visibility RBAC, SAML 2.0 + SCIM 2.0, signed org policy locks (with Z3 proofs), SIEM/audit compliance bundles, pragmatic reverse-proxy Portals, optional PostgreSQL HA, and end-to-end PR stewardship loops under `PacingBudget` and `publish_window`.

## Product family boundaries

`oap` shares narrow, versioned behavioral and evidence contracts with adjacent tools while staying independent. There is no shared shell, common database, compulsory account, or cross-product event bus.

- **Baro** owns host-performance investigation, hardware/PSI telemetry, and redacted `baro.incident_report.v1` forensics. `oap` tags workloads (`BARO_WORKLOAD=oap:<run-id>`), shares the process-isolated `pair-transport` networking stack, and can attach redacted Baro incident reports to failed or timed-out runs.
- **Pace** owns account-wide allowance tracking and local spend accounting. `oap` reports observed proxy usage only, without collecting or proxying provider tokens. Planned role routing (`#97`) reads allowances from Pace when installed and treats missing or stale readings as unknown.
- **Cede** owns host usability, Linux cgroup v2 `MemoryMax` / `memory.high` enforcement, and bounded admission queues (`#8`, `#23`). `oap` chooses what runs; Cede decides when it can start on that host. Neither tool requires the other, and Cede remains strictly network-free.
- **ProofRig** owns brownfield failure scenarios, invariant authoring, and offline `--network=none` OCI grading against withheld fault schedules (`proofrig-pack/v1`, `run-record/v1`). `oap bench` and verify gates can consume ProofRig externally through `oap.plugin.v1`.
- **Latis** owns CycloneDX CBOM/SARIF PQC scanning, live `X25519MLKEM768` wire verification, and revision-bound review receipts. `oap` can consume Latis as an external verifier and use it to audit `oap` server, worker, and pairing TLS posture.
- `mattpjohnston.com` may feature grounded, sanitized captures of real handoffs and verified diffs without exposing private operational state.

## Explicit non-goals

- **Not building a proprietary foundation model or closed walled-garden harness.** The optional `--harness native` reference engine is small, Apache-2.0, and lives strictly alongside first-class BYO adapters.
- **Not building a custom IDE, Tab autocomplete engine, or GPU terminal emulator.** `oap` composes with Zed, VS Code, Neovim, and the engineer's existing terminal.
- **Not maintaining native iOS/Android App Store apps, remote Chromium streaming clusters, OS browser cookie extractors, or always-on app hosting.** A responsive Solid 2.0 PWA with `pair-wasm` + Web Push and pragmatic reverse-proxy Portals cover mobile approvals and live previews cleanly.
- **Not taxing self-hosted compute or BYOK API usage.** The Apache-2.0 engine and single-org self-hosted server remain free and self-hostable forever.
