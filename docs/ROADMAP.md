# Roadmap

This roadmap moves Open Agent Platform (`oap`) from its shipped `v0.5.0` governed execution substrate to a daily, high-craft agentic development environment targeting `v1.0.0`. See [VISION.md](VISION.md) for product direction and [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md) for the immediate validation gate.

## Completed foundation (`v0.1.0`–`v0.5.0`)

| Milestone | Release | Shipped foundation |
| --- | --- | --- |
| M1 | `v0.1.0` | Host UDS proxy, `SecretBackstop`, canary checks, `oap shim`, `internal/domain` invariants |
| M2 | `v0.1.0` | Local `oap run`, host-trusted snapshots, `docker`/`direct`/`command` runners, `exec`/`acp` adapters |
| M3 | `v0.1.0` | `.oap.yaml`, diff path-scope guard, `PacingBudget`, `publish_window`, split-credential `oap publish` |
| M4 | `v0.1.0` | `oap server`, outbound-only `oap worker`, `craft > chore` queue, TS+WASM UI, HMAC webhooks, cron |
| M5 | `v0.1.0` | Clean-room `BaseCommit`-pinned `oap bench`, three-way scorers, enterprise OIDC/GitHub App auth, OTLP traces |
| M6 | `v0.2.0` | Worker SELinux proxy parity, benchmarks UI, browser OIDC PKCE auth, reference plugins |
| M7 | `v0.3.0` | Authoritative base-branch policy, offline publish verify, crash-safe recovery, disconnect-resilient leases |
| M8 | `v0.4.0` | Live dogfooding polish, `oap doctor`, `oap db`, remote bench parity, systemd + `Containerfile` templates |
| M9 | `v0.5.0` | Cross-host receipt sync, keyset pagination, `/metrics`, Viewer vs Operator OIDC RBAC, forwarder abort parity, Go `1.27.5` |

## Strategic pivot and M10 triage

Live `v0.5.0` dogfooding on Fedora 44 (SELinux Enforcing + Docker 29.10.1) confirmed the substrate is solid, while our strategic sanity check (jointly reviewed with Astra 6.3 / `gpt-6.3-astra`) showed that the originally opened M10 issues ([#80](https://github.com/mattpjohnston/open-agent-platform/issues/80)–[#84](https://github.com/mattpjohnston/open-agent-platform/issues/84)) skewed too heavily toward operational admin plumbing instead of the agentic product leap.

Triage of the pre-spike M10 items:

- **Land immediately (done on `main` via PR [#85](https://github.com/mattpjohnston/open-agent-platform/pull/85)).** Fix the leaked `oap-run-run-docker-shim` test container in `internal/control/control_test.go` and update stale pre-M9 `RunRegex` filters in `tools/mutate/main.go` so weekly `Deep Verify` passes cleanly.
- **Keep and re-align.** Event-driven GitHub/Forge webhooks tied directly to autonomous PR stewardship; minimal container resource caps (`memory_mb`, `cpus`, `verify_timeout`) and declarative per-model pricing for safe unattended Chore runs; CLI `<run-id>` and blocked-run log UX polish.
- **Defer until after the core agentic loop excels.** Graceful worker drain, schedule-management admin UI, and expanding mutation-harness targets beyond `>=80%` maintenance.

## Immediate gate — one-week Agentic Craft spike

Before locking final M10 (`v0.6.0`) implementation scope, run the timeboxed spike in [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md). Dogfood an end-to-end `oap craft` vertical slice on `open-agent-platform` itself and compare it head-to-head against raw Claude Code and Codex. Re-scope GitHub issues `#80`–`#84` based on concrete spike findings.

## Planned milestones (`v0.6.0`–`v1.0.0`)

### M10 (`v0.6.0`) — Agentic Craft, native harnesses, and closed-loop verification

- Persistent, resumable, interactive `oap craft "<goal>"` launched from any repository with zero required YAML.
- First-class native harness adapters for Claude Code, Codex, OpenCode, and ACP (auto-discovery, structured tool/diff events, permission mediation, session restoration).
- Automatic closed-loop verify-and-repair cycle (feed test/lint/build failures back into subsequent turns, stagnation detection, optional cross-model review-fix loop, verified evidence bundle).
- Local-to-remote session checkpoint and handoff to outbound `oap worker` fleets.
- Fold in minimal unattended safeguards (container resource caps, declarative per-model pricing) and dogfooded CLI UX fixes (`oap steer`/`oap cancel` `<run-id>` parity, clear `oap logs -f` summary when a run blocks before emitting events).

### M11 (`v0.7.0`) — Portable playbooks, context continuity, and multi-agent pipelines

- Repo-scoped and user-scoped portable playbooks/skills (repeatable engineering procedures packaged with explicit acceptance checks).
- Explicit task memory, decision records, and warm reusable execution environments across sessions.
- Bounded multi-agent role pipelines (implementer → verifier → cross-model reviewer → coordinator) honoring `craft > chore` and host-only credential boundaries.

### M12 (`v0.8.0`) — Autonomous PR stewardship

- Declarative server-side allowlisted GitHub/Forge webhook routing (`issues`, `issue_comment` `/oap` commands, `pull_request_review_comment`, actor/author-association authorization, safe prompt templates) with Z3 SMT-LIB2 authorization checks.
- End-to-end PR stewardship loops on `oap/<run-id>`: diagnose CI failures, address review comments, re-verify offline, post grounded updates via `oap publish comment`, and support policy-gated merging under `PacingBudget` and `publish_window`.

### M13 (`v0.9.0`) — Engineering-first cockpit UI and fleet operations

- Refocus embedded TS+WASM `web/` as an engineering cockpit: interactive multi-turn tool timelines, inline diff review, follow-up steering prompts, one-click local takeover/fork, and richer interactive `oap bench` comparison (building on the existing side-by-side view with variant delta inspection and follow-up launch).
- Secondary operational maturity: graceful worker drain (`oap workers drain`), server-side run filtering and keyset pagination (`GET /api/v1/runs`), Operator-gated UI run launch and recurring schedule management, and `oap doctor --server` `/metrics` and RBAC diagnostics.

### M14 (`v1.0.0`) — Stable contracts, agentic benchmarks, and 60-second onboarding

- Frozen `oap.plugin.v1`, HTTP API, and SQLite migration compatibility guarantees.
- Reproducible agentic benchmark suite measuring task completion, interventions, and verification pass rates across harnesses and playbooks on real repositories (including `open-agent-platform` itself).
- Craft-first `README.md` onboarding taking a new engineer from install to a verified `oap craft` change in under 60 seconds.

## Preserved hard invariants

All milestones preserve `AGENTS.md` invariants:

- Zero new direct `go.mod` dependencies unless explicitly justified and approved; static `CGO_ENABLED=0` reproducible builds.
- Host-owned credentials and host-extracted diffs; runner-enforced verification isolation (`--network none` on Docker) with monotonic base-branch `.oap.yaml`.
- Unlimited Craft Mode inference strictly preempting Chore jobs (`craft > chore`).
- Outbound-only workers binding zero inbound ports; repository `.mcp.json` ignored and failing closed.
- Zero retired names, zero real secrets in repos/logs/fixtures, and 100% deterministic CI without paid cloud APIs.
