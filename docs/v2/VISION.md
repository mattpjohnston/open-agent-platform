# OAP v2 vision

Open Agent Platform (`oap`) is a local-first Rust daemon and Solid 2.0 coding cockpit for delegating consequential engineering work across projects, workspaces, threads, and devices — keeping host-owned diffs, independently verified checks, containment, ownership, and receipts under operator authority.

Leave an agent working locally or on a remote host, return from desktop, web, or phone, see immediately **what changed since you last looked, what was verified, what remains uncertain, and what needs your authority**, and continue with any harness without losing work.

Related documents are [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [PROTOCOL.md](PROTOCOL.md), [DESIGN.md](DESIGN.md), [SECURITY.md](SECURITY.md), and [FIRST-PRINCIPLES-ROADMAP-SPIKE.md](FIRST-PRINCIPLES-ROADMAP-SPIKE.md).

## Naming and concept clarity

Use one exact, plain-English name per concept across CLI output, UI copy, wire schemas, and docs. Do not use `OAP` to mean both an agent and an installation, and do not keep retired route prefixes or alias names.

| Term | Exact meaning |
| --- | --- |
| `OAP` | The platform, daemon (`oap server`), CLI (`oap`), and embedded cockpit. Never an individual agent. |
| `Project` | A registered repository or folder, optionally linked to a read-only-by-default external charter directory (`brief.md`, `progress.md`, `prompt.md`, Stage 2 `#162`). |
| `Workspace` | A working directory, isolated Git worktree, or confined sandbox belonging to a `Project`. |
| `Thread` | One persistent, event-sourced conversation and task stream inside a `Workspace`. Workers, delegated coordinators, and temporary side threads are all ordinary `Thread`s differing only by permissions and parent links. |
| `Turn` | One agent execution step inside a `Thread`, producing events, optional authority requests, and a hidden-ref checkpoint on Git workspaces (non-Git turns skip checkpoints). |
| `Harness` | The pluggable adapter that runs a coding agent CLI or runtime (Stage 1: `claude`, `codex`, `pi`, `acp` including `opencode`/`agy`/`copilot`/`freehand`, and `mock`; Stage 1b adds conditional `grok` ACP; `native` remains an optional experimental side project). |

## Positioning

Frontier models are rapidly absorbing inner-loop harness scaffolding while verification, containment, ownership, crash recovery, and cross-harness continuity remain unsolved outside the model. OAP deliberately makes the model harness interchangeable and focuses on what compounds as models get smarter:

- **Verification-first engineering continuity.** Center review on **"what changed since I last looked?"** (`base_sha`, `last_reviewed_sha`, `candidate_sha`), deterministic test-integrity and check-coverage receipts, and typed cross-harness handoffs so work survives process crashes, device switches, and full harness replacement.
- **Single static Rust binary and Solid 2.0 cockpit.** Avoid Electron bundles and heavy per-session JS runtimes.
- **Stock CLI compatibility and open-weight models.** Drive unmodified `claude`, `codex`, `pi`, and ACP harnesses (`opencode`, `agy`, `copilot`, `freehand`, conditional `grok`, and custom ACP descriptors) with the operator's real local setup once trusted, without injecting hidden workflow cages into frontier models. Pure-Rust `NativeHarness` stays strictly an optional experimental side project rather than a required Stage 2 dependency.
- **Host-owned trust and zero markup.** Apache-2.0 core, zero default telemetry, host-owned credentials and diffs, zero self-hosted compute markup, and zero BYOK markup, alongside an optional paid hosted cloud tier (`OAP Cloud`) and self-hosted enterprise governance pack.

## Two deployment tiers and one phone app

OAP is architected from the same Rust core, `EventSink`, `WorkspaceRuntime`, and Solid 2.0 cockpit to serve two complementary deployment modes without rewriting the platform:

- **Tier 1: Local-first self-hosted (free, Apache-2.0 forever).** Run the single `oap` binary on a laptop, desktop, or always-on home/team workstation (`macOS`, `Linux`, `Windows`). Credentials, diffs, and SQLite WAL state stay strictly on operator hardware — with default-on local OS confinement (`VaultSandbox`) added in Stage 2 — with zero required account, zero self-hosted compute markup, and zero BYOK markup.
- **Tier 2: Paid hosted cloud (`OAP Cloud`, Stage 4 `#108`).** For individuals and teams who want turnkey sign-up without operating a machine: a multi-tenant hosted control plane (PostgreSQL HA behind `EventSink`), user/org accounts, Stripe billing and usage metering, GitHub App repository integration, and isolated per-tenant cloud workspaces/sandboxes running strictly inside cloud VMs or containers.
- **One phone and web app across both modes.** The Solid 2.0 responsive PWA — and an optional thin native App Store shell later — speaks the same OAP WebSocket RPC (tagged JSON frames) to either a self-hosted daemon (over Tailscale today, or via post-quantum E2EE `oap-pair` QR pairing in Stage 3 with zero hosted compute) or a signed-in `OAP Cloud` workspace. Stage 3 adds zero-account PWA Web Push (VAPID) for unattended self-hosted phone alerts; a future native App Store shell pairs a tiny stateless push-notification relay (opaque encrypted wake pings only — never code, prompts, diffs, or credentials) alongside direct `OAP Cloud` push.
- **Strict sovereignty boundary.** `OAP Cloud` executes agent loops strictly inside isolated cloud sandboxes; self-hosted daemons execute strictly on operator hardware. Cloud-hosted agent loops driving self-hosted workers remain permanently refused.

## Research-backed sane defaults

Grounded in late-2026 empirical studies on harness scaling, code review, multi-agent coordination, prefix caching, and agent security, OAP targets these defaults (user-overridable where safe):

| Dimension | Default | Rationale |
| --- | --- | --- |
| **Writers & coordination** | **`0` Coordinators (`solo` single strong writer)** on shared-contract code; parallelize read-only investigation or strictly disjoint targets | Late-2026 coding studies (`ParallACT`, `HarnessTax`, dynamic-concurrency benchmarks) show default subagent/coordinator hierarchies add substantial token cost and can regress bounded coding, while conflicting parallel writers suffer severe integration drops that peer chat fails to recover. |
| **Independent review (`#157`)** | **`1` independent model family (`1+1`)**; max `2` only on P0 security/auth/billing | Separate read-only review lifts merge-readiness (`MergeReady-Bench`), crossing from 1 to 2 distinct families counters same-family preference (`Who Judges Matters`), and judge-correlation studies (`arXiv:2605.29800`) show larger LLM panels suffer diminishing returns (~2 effective votes on evaluated benchmarks). |
| **Review verification & framing** | **Two-stage `Find → Verify`** (causal/reproducing check before surfacing verified `P0`/`P1` inline; collapse `P2`; drop `P3`); **strip author narrative** (`--strip-narrative`); max **`3`** automated fix rounds | Single-pass minimal review agents showed ~16% precision on `CodeReviewBench`, while causal/verification filtering (`CIVER`: 72%→77% on its benchmark; Anthropic Find→Verify) reduces false positives; narrative framing studies show reassuring PR prose drives double-digit false approvals, and executable checks outrank prose review-rule lists. |
| **Context & handoffs** | **Stable KV prefix** (no mid-session tool/system mutation, no default rolling pruning or automatic background compaction); prefer fresh-context reset via **typed `handoff.md`** + **code-precedence rule** | Prefix-caching studies show rolling observation pruning multiplies uncached prefill and cost; handoff studies show prose handoffs flip decisions and stale instruction files override working code unless code precedence is explicit; raw SQLite + FTS5 beats write-time distillation. |
| **Containment & authority** | **Default-on local OS confinement** (`VaultSandbox` / Seatbelt / Landlock / microVM + host-bound egress proxy) ahead of remote pairing; **≤4% selective interruption budget**; **`publish_mode = local_branch_only`**; **auto-merge OFF**; **distinct human vs agent authorship** | Controlled approval studies show routine command approvals degrade to rubber-stamping; real safety lives in host OS containment, SHA-256 config/instruction digests, and explicit authority gates at irreversible or scope-changing boundaries. |
| **Harness by model tier** | Minimal/native harnesses or `freehand acp` for frontier models; structured harnesses (`pi`, `opencode`) for smaller/open-weight models | `FreeHand` (`arXiv:2612.02442v2`) shows minimal harnesses lower frontier cost and improve scores while reversing on lower-tier models. |

## Design principles

1. **Dual-Mode trust boundary with real local confinement.** `NativeLocal` runs unmodified local CLIs with the operator's login once the operator grants trust for the exact SHA-256 workspace config digest (covering executable configs/hooks in Stage 1, extending to `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and templates in Stage 2), without extracting or proxying consumer OAuth tokens. `VaultSandbox` (pulled forward as default-on local OS confinement in Stage 2) isolates filesystem writes, strips host secrets, and routes egress through an allowlisted host-bound proxy.
2. **Independent verification and truthful uncertainty.** Host code extracts diffs, runs checks, verifies byte-equal commit restacks, persists started-call truthfulness, and records `command_receipts`, hidden-ref checkpoints, scrubbed transcripts, and audit logs. Model agreement never counts as proof.
3. **CLI-first with minimal optional MCP.** Every operation belongs on `oap` with `--json`, bounded output, and clear exit codes. Repo `.mcp.json` stays fail-closed and ignored by default; OAP defers building a Stage 2 MCP runtime/firewall, keeps A2A out permanently, and preserves `SECURITY.md`'s rule that any future optional host-allowlisted MCP execution must enforce per-tool `allow | ask | deny`, `requiresUserInteraction`, and `tools/list` SHA-256 schema pinning inside confinement.
4. **Separate immutable host history from disposable model context.** Host events, checkpoints, and receipts are append-only and authoritative; active model context is disposable and replaceable across harnesses.
5. **Respect user settings and files.** Never write to or `chmod` read-only user config directories. Separate desired user choices from observed worker reports, and separate *Seen* attention state from execution outcomes (*Failed* / *Uncertain*).
6. **Zero default telemetry.** Emit no analytics, crash reports, update pings, or external CDN requests. Self-host Paper Mono and Instrument Sans.

## Product family boundaries (strictly optional integrations)

OAP is **100% standalone** with zero hard sibling CLI dependencies. External tools attach strictly as optional probes, read-only consumers, or portable file-format peers behind narrow contracts. No shared database, compulsory account, or monolithic event bus.

- **Rex-native workspace (`rex-projects`, `#162`).** Owns operating live native terminal agents in Rex 1.1 blocks (with an optional unified TUI block), sharing OAP's small human-readable external charter / typed `handoff.md` / evidence JSON contract without duplicating OAP's Rust daemon or forcing identical widgets.
- **Passdown (optional).** OAP owns live `/handoff` snapshots and append-only session events. OAP optionally consumes Passdown read-only for durable, code-pinned repository lessons and maps.
- **Pace (optional).** Stage 2 (`#150`) tracks native usage signals and integer `cost_usd_ticks` standalone. When `Pace` is installed and configured, OAP can read `pace status --format json` (`schema_version: 2`, `stdout` only) as an optional allowance probe without requiring `Pace` for core dispatch.
- **Cede, Baro, Latis, and ProofRig (optional).** Strictly optional external host-admission, diagnostics, CBOM/SARIF verification, and held-out benchmark tools consumed through CLI contracts.
- **Cloud workspace substrate and Gantry (open decision).** Stage 4 (`#108`) commits to supporting an optional paid hosted cloud tier (`OAP Cloud`) alongside self-hosted VPC enterprise, while keeping the underlying cloud VM/microVM hypervisor substrate — including whether and how it integrates with Gantry — explicitly open and undecided until Stage 3/4 design begins. Do not commit to `oap.runner.v2` or build a second hypervisor yet.

## Permanent refusals

- **Unconfirmed agent-installed server-side JS plugins.** Prompt-injected agents must never edit and hot-load host code on the server.
- **Long-lived `localStorage` bearer tokens and URL query credentials.** Browser auth uses `HttpOnly; SameSite=Strict` cookies on loopback/LAN and post-quantum device grants in Stage 3; `?token=` query strings stay unconditionally rejected.
- **Agent-authored HTML widget runtimes and shared browser takeover inside the daemon.** Rejected permanently to keep the core attack surface lean.
- **Heavy per-session JS runtimes and mandatory Navigation API gates.** No bundled Electron/Chromium desktop shell, no Node worker process per session, and no browser gate requiring the Navigation API.
- **Blind cap-based worktree deletion ignoring `git status`.** Removal and rollback require ownership, identity, and nested-worktree proofs plus dirty/unmerged checks.
- **Auto-merging pull requests and agent-forged human approvals.** Publication defaults to local branches, auto-merge is permanently refused, and every approval records distinct human vs agent authorship.
- **Cloud-hosted agent loops over self-hosted workers.** Remote runners keep execution sovereignty on operator hardware.
- **Self-hosted compute or BYOK taxes.** Core orchestration, CLI, cockpit, and single-org self-hosted server stay Apache-2.0 forever.
