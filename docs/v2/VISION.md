# OAP v2 vision

Open Agent Platform (`oap`) is a local-first Rust daemon and coding cockpit for running coding agents across projects, workspaces, threads, and terminals with host-owned diffs, checks, and receipts.

Leave an agent working locally or on a remote worker, return from a terminal, desktop, tablet, phone, or foldable, inspect the exact state and verified diff, and keep explicit authority over credentials, approvals, and publication.

Related documents are [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [PROTOCOL.md](PROTOCOL.md), [SECURITY.md](SECURITY.md), and [FIRST-PRINCIPLES-ROADMAP-SPIKE.md](FIRST-PRINCIPLES-ROADMAP-SPIKE.md).

## Naming and concept clarity

Pi Roam documents itself with one word meaning two things, the agent and each person's installation, while sharing the name across four products and keeping legacy `~/.pi/p4` and `/_p4/` paths. OAP will not repeat that mistake.

Use one exact name per concept across CLI output, UI copy, wire schemas, and docs. Do not use `OAP` to mean both an agent and an installation, and do not keep retired route prefixes or alias names.

| Term | Exact meaning |
| --- | --- |
| `OAP` | The platform, daemon (`oap server`), CLI (`oap`), and embedded cockpit. Never an individual agent. |
| `Project` | A registered repository or folder. |
| `Workspace` | A working directory or isolated Git worktree belonging to a `Project`. |
| `Thread` | One persistent, event-sourced conversation and task stream inside a `Workspace`. |
| `Turn` | One agent execution step inside a `Thread`, producing events, optional approvals, and a hidden-ref checkpoint on Git workspaces (non-Git turns skip checkpoints). |
| `Loop` | (Stage 3) One durable deterministic outer controller managing queued work, schedules, or idle-fallback verification for a `Project`, with explicit policy and circuit-breaker state. |
| `Attempt` | (Stage 3) One fresh-context execution of a `Loop` work item or idle sweep under an exclusive `WorkspaceLease`, producing an immutable receipt and torn down before the next attempt. |
| `Directive` | (Stage 2) A temporary operator rule with an expiry for a `Project` or this OAP installation. Never a sensor reading or agent-authored note. |
| `Harness` | The pluggable adapter that runs a coding agent CLI or runtime (`claude`, `codex`, `pi`, `acp`, `mock`, or Stage 2 `native`). |

## Positioning

Chris Laupama asked if T3 Code is slowly turning into Orca, and `@unknownemit` (`2137736294776136066`) answered that both T3 Code and Orca sit in the older model while Amp and Pi Roam sit closest to the newer one. The practical gap is clear. Session multiplexers wrap stock single-player CLI chats. Newer tools store durable, multi-device, addressable session state with structured review objects, background work, and inspectable artifacts.

OAP combines both strengths without runtime bloat.

- **Single static Rust binary and Solid 2.0 cockpit.** Avoid Electron bundles and avoid Pi Roam's model of Node `26.15.1`, esbuild startup delays, and one V8 worker process per session.
- **Stock CLI compatibility and open-weight models.** Drive unmodified `claude`, `codex`, `pi`, and ACP agents (`opencode`, `agy`, `copilot`, and custom ACP binaries) with the operator's real local setup once trusted. Open-weight models are first-class citizens rather than rejected PRs (`@theo`, `2128329791195795569`), supported in Stage 1 through Pi, OpenCode, and custom ACP descriptors (Ollama, llama.cpp, OpenRouter) and promoted directly in pure-Rust `NativeHarness` in Stage 2.
- **Durable execution and inspectable receipts.** Adopt proven reliability patterns from MIT-licensed `earendil-works/pi` `packages/durable` and `apps/roam` while keeping every workflow CLI-first (`--json`, bounded output, clear exit codes, optional MCP) and persisting inspectable files and receipts.
- **Host-owned trust and zero markup.** Apache-2.0 core, zero default telemetry, host-owned credentials and diffs, zero self-hosted compute markup, and zero BYOK markup.

## Design principles

1. **Dual-Mode trust boundary.** `NativeLocal` runs unmodified local CLIs with the operator's login once the operator grants trust for the exact SHA-256 config digest, without reading, hashing, storing, or proxying consumer OAuth tokens. `VaultSandbox` strips credentials, enforces `--network none` containment, and uses commercial API keys or self-hosted gateways through a host Unix domain socket proxy.
2. **Independent verification.** Host code extracts diffs, runs checks, verifies byte-equal commit restacks, and records `command_receipts`, hidden-ref checkpoints, scrubbed transcripts, and audit logs. Model agreement never counts as proof.
3. **CLI-first with optional MCP.** Every operation belongs on `oap` with `--json`, bounded output, and clear exit codes. MCP stays optional and host-mediated, never auto-trusted from repository `.mcp.json` files.
4. **Honest controls and explicit uncertainty.** Separate recorded, delivered, acknowledged, and `"outcome uncertain"` states so crashes and disconnects never hide whether a side effect ran.
5. **Respect user settings and files.** Never write to or `chmod` read-only user config directories (read-only regular config directories and files). Separate desired user choices from observed worker reports so stale reports never overwrite user settings.
6. **Zero default telemetry.** Emit no analytics, crash reports, update pings, or external CDN requests. Self-host Paper Mono and Instrument Sans.

## Product family boundaries

Each sibling tool owns one job behind narrow, versioned contracts. No shared database, compulsory account, or monolithic event bus.

- **Passdown.** OAP owns live session-compaction and `/handoff` prompts for session-to-session and cross-provider transfers. OAP consumes Passdown for durable, code-pinned repository lessons and maps instead of duplicating repo memory inside live compaction prompts.
- **Repo-external project charters (planned, `#162`).** For operators bouncing between CLI coding agents, Amp, Grok Build, and OAP across machines, OAP will optionally interoperate with a repo-external synced charter directory (`brief.md`, `progress.md`, `prompt.md`) read-only by default (with explicit operator export) so git worktrees stay clean and OAP never locks resumable project state inside a single app.
- **Pace.** Owns account-wide allowance tracking and local spend accounting. OAP reads `pace status --format json` (`schema_version: 2`, `stdout` only) read-only under a 3-state caller model, treats missing or stale readings as unknown, and falls back to OAP integer `cost_usd_ticks` limits for metered BYOK/local runs when `Pace` is absent.
- **Cede.** Owns host usability, Linux cgroup v2 memory caps, and bounded admission queues. Cede stays network-free. OAP optionally runs gates and idle sweeps through `cede run --wait 0`, disambiguating exit `75` via `cede inspect <id> --json`, and falls back to `/proc` + PSI or OS load/memory checks when `Cede` is absent.
- **Baro.** Owns host performance investigation and redacted incident reports attached to slow or failed runs.
- **Latis.** Owns CycloneDX CBOM and SARIF post-quantum verification and revision-bound review receipts.
- **ProofRig.** Owns offline held-out failure scenarios and mutant grading consumed externally by `oap bench`.
- **Gantry and cloud Orbs (open decision).** Stage 3 and Stage 4 cloud-agent and Orb VM architecture, including VM and isolation topology and whether or how it integrates with Gantry, is open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.

## Permanent refusals

- **Unconfirmed agent-installed server-side JS plugins.** Pi Roam allows agents to edit plugins and hot-load them on the server host via `pi__control__plugins__apply`, giving prompt-injected agents host code execution. OAP rejects this permanently.
- **Long-lived `localStorage` bearer tokens and URL query credentials.** OAP rejects 400-day `localStorage` bearer tokens and `?token=` WebSocket query strings. Browser auth uses `HttpOnly; SameSite=Strict` cookies on loopback/LAN and post-quantum device grants in Stage 3.
- **Permissive HTML widget CSPs.** Pi Roam's widget frame re-opens `script-src 'unsafe-inline' 'unsafe-eval' https:`, `style-src 'unsafe-inline' https:`, and `connect-src https:`. If OAP adds optional HTML widgets in Stage 3, they must block `https:` script/style/connect egress and `'unsafe-eval'`.
- **Heavy per-session JS runtimes and mandatory Navigation API gates.** No bundled Electron/Chromium desktop shell, no Node worker process per session, and no browser gate requiring the Navigation API.
- **Residential-IP browser proxying and OS cookie or passkey reuse.** Browser takeover uses a fresh per-workspace profile with default-deny egress blocking LAN, metadata, and OAP origins.
- **Blind cap-based worktree deletion ignoring `git status`.** Removal and rollback require ownership, identity, and nested-worktree proofs plus dirty/unmerged checks.
- **Cloud-hosted agent loops over self-hosted workers.** Any future remote runner keeps execution sovereignty on operator hardware.
- **Self-hosted compute or BYOK taxes.** Core orchestration, CLI, cockpit, and single-org self-hosted server stay Apache-2.0 forever.
