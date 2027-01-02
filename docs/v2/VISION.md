# OAP v2 vision

Open Agent Platform (`oap`) is a local-first Rust daemon and coding cockpit for running coding agents across projects, workspaces, threads, and terminals with host-owned diffs, checks, and receipts.

Leave an agent working locally or on a remote worker, return from a terminal, desktop, tablet, phone, or foldable, inspect the exact state and verified diff, and keep explicit authority over credentials, approvals, and publication.

Related documents are [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [PROTOCOL.md](PROTOCOL.md), [DESIGN.md](DESIGN.md), [SECURITY.md](SECURITY.md), and [FIRST-PRINCIPLES-ROADMAP-SPIKE.md](FIRST-PRINCIPLES-ROADMAP-SPIKE.md).

## Naming and concept clarity

Use one exact, plain-English name per concept across CLI output, UI copy, wire schemas, and docs. Do not use `OAP` to mean both an agent and an installation, and do not keep retired route prefixes or alias names.

| Term | Exact meaning |
| --- | --- |
| `OAP` | The platform, daemon (`oap server`), CLI (`oap`), and embedded cockpit. Never an individual agent. |
| `Project` | A registered repository or folder; in Stage 2 (`#162`), optionally backed by a proposed portable **Project Store** (`project.toml`, `notes.md`, `handoff.md`, `preferences.md`, `plans/`, `workflows/`, `artifacts/`, extending read-only-by-default `brief.md`/`progress.md`/`prompt.md` charters) and seeded from one-shot inspectable **Templates**. |
| `Workspace` | A working directory or isolated Git worktree belonging to a `Project`. |
| `Thread` | One persistent, event-sourced conversation and task stream inside a `Workspace`. |
| `Coordinator` | (Stage 2, `#162`) A `Thread` granted dispatch and Project Store capabilities (1 per project by default, or N user-named coordinators). Never a monolithic `Swarm` or global `Operator Chief`. |
| `Turn` | One agent execution step inside a `Thread`, producing events, optional approvals, and a hidden-ref checkpoint on Git workspaces (non-Git turns skip checkpoints). |
| `Watcher` | (Stage 3, `#158`) A durable cron, Git, file, PR, or completion trigger waking a `Coordinator` or running an operator-hash-approved script, with configurable **Mute Until Changed** filtering and liveness deadlines. |
| `Decision Card` | (Stage 2/3) An inline, evidence-first operator prompt (`oap ask`) bound to exact commit/evidence digests with post-confirm and pre-action revalidation plus idempotency keys. |
| `Directive` | (Stage 2) A temporary operator rule with an expiry for a `Project` or this OAP installation. Never a sensor reading or agent-authored note. |
| `Harness` | The pluggable adapter that runs a coding agent CLI or runtime (Stage 1: `claude`, `codex`, `pi`, `acp`, `mock`; planned Stage 1b/2: native `opencode serve`, conditional `grok` ACP, optional `amp`, and `native`). |

## Minimal primitives and core purity

Across Stages 1–3, OAP's target core exposes **7 general primitives** (`Project & Store`, `Thread`, `Coordinator`, `Watcher`, `Unified Attention Queue & Decision Cards`, `Diff Review / Artifacts / Live Port Bar`, and `Multi-Surface Cockpit`) plus **2 small general mechanism hooks** (Stage 2 `oap materialize` for scoped isolated snapshot exports and Stage 3 `oap claim` for durable fenced SQLite resource leases) over one SQLite WAL event store and a versioned `--json` CLI.

**Core purity rule:** Deleting any workflow template leaves zero workflow- or factory-specific concepts in core. Multi-head org setups, arbitrary model-family review matrices, paired performance benchmarks, serialized landing queues, and skill evaluations live strictly as user-space templates, profiles, skills, and scripts calling `oap ... --json`. Imported, template-generated, or agent-modified scripts never gain implicit host execution authority; unattended Watcher scripts require explicit operator approval bound to the executable's SHA-256 content digest and pause fail-closed on any edit.

## Positioning

Session multiplexers wrap single-player CLI chats; newer agent workbenches store durable, multi-device, addressable session state with structured review objects, background watchers, and inspectable artifacts.

OAP combines both strengths without runtime bloat, while adding an explicit **One Writable Owner** native CLI escape hatch inside `oap-pty` (Stage 1b, `#156`) whenever an operator needs vendor OAuth, `/trust`, `/mcp`, or raw CLI features.

- **Single static Rust binary and Solid 2.0 cockpit.** Avoid Electron bundles and heavy per-session JS runtimes.
- **Stock CLI compatibility and open-weight models.** Stage 1 drives unmodified `claude`, `codex`, `pi`, and ACP agents (`opencode`, `agy`, `copilot`, and custom ACP binaries) with the operator's real local setup once trusted, with Stage 1b (`#156`) adding native `opencode serve`, conditional `grok` (`agent stdio`/`serve`), and optional `amp`. Open-weight models are first-class citizens, supported in Stage 1 through Pi, OpenCode, and custom ACP descriptors and promoted directly in pure-Rust `NativeHarness` in Stage 2.
- **Durable execution and inspectable receipts.** Keep every workflow CLI-first (`--json`, bounded output, clear exit codes, optional MCP) and persist inspectable files, checkpoints, and receipts.
- **Host-owned trust and zero markup.** Apache-2.0 core, zero default telemetry, host-owned credentials and diffs, zero self-hosted compute markup, and zero BYOK markup, alongside optional hosted/team/enterprise adoption tiers.

## Design principles

1. **Dual-Mode trust boundary.** `NativeLocal` runs unmodified local CLIs with the operator's login once the operator grants trust for the exact SHA-256 config digest, without reading, hashing, storing, or proxying consumer OAuth tokens. `VaultSandbox` strips credentials, enforces `--network none` containment, and uses commercial API keys or self-hosted gateways through a host Unix domain socket proxy.
2. **Independent verification.** Host code extracts diffs, runs checks, verifies byte-equal commit restacks, and records `command_receipts`, hidden-ref checkpoints, scrubbed transcripts, and audit logs. Model agreement never counts as proof.
3. **CLI-first with optional MCP.** Every operation belongs on `oap` with `--json`, bounded output, and clear exit codes. MCP stays optional and host-mediated, never auto-trusted from repository `.mcp.json` files.
4. **Honest controls and explicit uncertainty.** Separate recorded, delivered, acknowledged, and `"outcome uncertain"` states so crashes and disconnects never hide whether a side effect ran.
5. **Respect user settings and files.** Never write to or `chmod` read-only user config directories (read-only regular config directories and files). Separate desired user choices from observed worker reports so stale reports never overwrite user settings.
6. **Zero default telemetry.** Emit no analytics, crash reports, update pings, or external CDN requests. Self-host Paper Mono and Instrument Sans.

## Product family boundaries (strictly optional integrations)

OAP is **100% standalone** with zero hard sibling CLI dependencies. External tools attach strictly as optional probes, consumers, or portable file-format peers behind narrow, versioned contracts. No shared database, compulsory account, or monolithic event bus.

- **Rex-native workspace (`rex-projects`, proposed in Stage 2 `#162`).** Targets a shared, opt-in portable on-disk `project.toml`, Project Store (`notes.md`, `handoff.md`, `preferences.md`, `plans/`, `workflows/`, `artifacts/`, extending read-only-by-default external `brief.md`/`progress.md`/`prompt.md` charters with explicit operator export authorization), and one-shot `templates/*.toml` contract so operators move Projects and Templates cleanly between Rex blocks and OAP without lock-in.
- **Passdown (optional).** OAP owns live session-compaction and editable `/handoff` prompts. OAP optionally consumes Passdown read-only for durable, code-pinned repository lessons and maps.
- **Pace (optional).** Stage 2 (`#150`) tracks native harness usage signals and integer `cost_usd_ticks` standalone. When `Pace` is installed and configured, OAP can read `pace status --format json` (`schema_version: 2`, `stdout` only) as an optional external allowance probe without requiring `Pace` for core dispatch.
- **Cede (optional).** Stage 3 (`#158`) uses standalone OS/cgroup load and memory guards by default. On Linux hosts where `Cede` is installed and opted in, OAP can optionally wrap workloads through `cede run --wait 0`, disambiguating exit `75` via `cede inspect <id> --json`.
- **Baro, Latis, and ProofRig (optional).** Optional external performance diagnostics, CBOM/SARIF verification, and held-out benchmark scenarios consumed through CLI contracts.
- **Cloud workspaces and Gantry (open decision).** Stage 3 and Stage 4 cloud-agent and VM isolation architecture, including whether or how it integrates with Gantry, remains open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.

## Permanent refusals

- **Unconfirmed agent-installed server-side JS plugins.** Prompt-injected agents must never edit and hot-load host code on the server.
- **Long-lived `localStorage` bearer tokens and URL query credentials.** Browser auth uses `HttpOnly; SameSite=Strict` cookies on loopback/LAN and post-quantum device grants in Stage 3; `?token=` query strings stay unconditionally rejected.
- **Permissive HTML widget CSPs.** Any optional Stage 3 HTML widgets must block `https:` script/style/connect egress and `'unsafe-eval'`.
- **Heavy per-session JS runtimes and mandatory Navigation API gates.** No bundled Electron/Chromium desktop shell, no Node worker process per session, and no browser gate requiring the Navigation API.
- **Residential-IP browser proxying and OS cookie or passkey reuse.** Browser takeover uses a fresh per-workspace profile with default-deny egress blocking LAN, metadata, and OAP origins.
- **Blind cap-based worktree deletion ignoring `git status`.** Removal and rollback require ownership, identity, and nested-worktree proofs plus dirty/unmerged checks.
- **Cloud-hosted agent loops over self-hosted workers.** Remote runners keep execution sovereignty on operator hardware.
- **Self-hosted compute or BYOK taxes.** Core orchestration, CLI, cockpit, and single-org self-hosted server stay Apache-2.0 forever.
