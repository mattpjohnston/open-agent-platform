# Roadmap

This roadmap moves Open Agent Platform (`oap`) from its shipped `v0.5.0` governed execution layer to a daily multi-turn agentic development environment targeting `v1.0.0`. See [VISION.md](VISION.md) for product direction, [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md) for the spike charter, and [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md) for the merged Day 1 contract.

## Completed foundation (`v0.1.0` through `v0.5.0`)

| Milestone | Release | Shipped foundation |
| --- | --- | --- |
| M1 | `v0.1.0` | Host UDS proxy, `SecretBackstop`, canary checks, `oap shim`, `internal/domain` invariants |
| M2 | `v0.1.0` | Local `oap run`, host-trusted snapshots, `docker`, `direct`, and `command` runners, `exec` and `acp` adapters |
| M3 | `v0.1.0` | `.oap.yaml`, diff path-scope guard, `PacingBudget`, `publish_window`, split-credential `oap publish` |
| M4 | `v0.1.0` | `oap server`, outbound-only `oap worker`, `craft > chore` queue, embedded session viewer, HMAC webhooks, cron |
| M5 | `v0.1.0` | Clean-room `BaseCommit`-pinned `oap bench`, three-way scorers, enterprise OIDC and GitHub App auth, OTLP traces |
| M6 | `v0.2.0` | Worker SELinux proxy parity, benchmarks UI, browser OIDC PKCE auth, reference plugins |
| M7 | `v0.3.0` | Authoritative base-branch policy, offline publish verify, crash-safe recovery, disconnect-resilient leases |
| M8 | `v0.4.0` | Live dogfooding polish, `oap doctor`, `oap db`, remote bench parity, systemd and `Containerfile` templates |
| M9 | `v0.5.0` | Cross-host receipt sync, keyset pagination, `/metrics`, Viewer vs Operator OIDC RBAC, forwarder abort parity, Go `1.27.5` |

## Pre-M10 triage and unreleased local stages

Live `v0.5.0` dogfooding on Fedora 44 (SELinux Enforcing with Docker 29.10.1) confirmed the execution layer is stable. Review of issues `#80` through `#84` shifted priority from operator admin features to run continuity and the daily agentic loop.

Completed on `main`:

- PR [#85](https://github.com/mattpjohnston/open-agent-platform/pull/85) fixed the leaked `oap-run-run-docker-shim` test container in `internal/control/control_test.go` and updated stale pre-M9 `RunRegex` filters in `tools/mutate/main.go`.
- PR [#87](https://github.com/mattpjohnston/open-agent-platform/pull/87) added diff parser mutation tests in `internal/security/diff_test.go`.
- PR [#88](https://github.com/mattpjohnston/open-agent-platform/pull/88) deflaked the `ChoreTimeout` fixture in `internal/control/control_test.go`.
- Deep Verify run `50812831029` restored the extended mutation gate (`1096/1356` mutants killed, `80%`, `min=80%`).
- PR [#89](https://github.com/mattpjohnston/open-agent-platform/pull/89) merged Day 1 of the spike in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md).

Completed locally and queued to split into PRs:

- **NOW A (run continuity, evidence, and CLI parity).** Deep links and `#seq=N` survive bearer `401` and OIDC `/auth/callback`. Transcript updates append keyed rows without wiping selection or scroll position, and readers scrolled up see `Jump to latest`. `Changes` is separate from `Verification` status (`passed`, `failed`, `incomplete`, `unknown`, `not_run`, `blocked`). Action-specific pending gate cards sit above transcript output. Steering reports acceptance followed by `steer.delivered` or `steer.failed` events. Fleet, selected-run, and stream freshness track independently with reconnect recovery and stale-data retention. The viewer adds `<noscript>` CLI guidance plus focus, reduced-motion, and forced-colors styles. The CLI adds `oap show`, worker and unset exit/runner columns in `oap runs`, `oap logs --after-seq` with empty-terminal notices, and strict positional `oap steer <run-id> <message>`.
- **NOW B (TypeScript viewer engine, Paper Mono, and dist freshness gate).** The embedded viewer runs pure TypeScript in `web/src/text.ts` with chunked ANSI stripping (C1 and malformed-sequence bounds), stateful diff hunk classification (content lines starting with `---` or `+++` stay deletions or additions, plain unified diffs count paired headers, and malformed or overflowed `@@` headers are rejected), and shared Unicode `/iu` search. Security headers enforce `script-src 'self'` and `font-src 'self'`. Self-hosted Paper Mono (`paper.woff2`) and `OFL.txt` ship in `internal/ui/dist/assets/`. `scripts/build-web` performs a staged rebuild with atomic exchange where `mv --exchange` is supported. `scripts/check-web-dist` runs in gate `[9/13]` of `scripts/test`, and CI and release workflows pin `typescript@7.1.2`.

Open issue tracking decisions:

- `#80` is closed. PR [#100](https://github.com/mattpjohnston/open-agent-platform/pull/100) added the remaining M9 mutation targets and fuzz tests.
- Keep `#84` provisional until Spike Day 5 locks the session and turn persistence model.
- Split `#83` between the local NOW A continuity fixes and deferred fleet admin work in M13.
- `#81` and `#82` are closed. PR [#102](https://github.com/mattpjohnston/open-agent-platform/pull/102) added webhook routing and `oap publish comment`. PR [#101](https://github.com/mattpjohnston/open-agent-platform/pull/101) added sandbox resource caps and per-model pricing.

## Build first: role routing (`#97`)

Role routing comes before the rest of the planned work. It helps any run, whether it starts from `oap run`, a worker, or a live `oap craft` session. Someone who works in another terminal tool can use it without `oap craft`. Live sessions stay in scope for M10 and follow it.

- Role routing across agents, models, and subscriptions (`#97`). Each role lists suitable choices in order. `oap` takes the first available choice with confirmed allowance. If none is confirmed, including when Pace is absent, it takes the first available choice whose allowance is unknown. It records why it skipped the others and accepts a manual override. A reviewer can be required to use a different model family from the author.
- Allowance-aware selection. Role routing works without Pace. When Pace is installed, read remaining allowance, reset time, and age from it. Treat missing or stale readings as unknown, never as confirmed capacity. Reserve expected use so runs that start together do not all claim the same allowance. Allowance can change which choice is used but never caps Craft Mode inference.
- Subscription boundaries. Use each provider's official CLI with its own login, and never collect or proxy subscription tokens. Do not rotate accounts to avoid a provider's limits. Before implementation, decide how this fits credential-free sandboxes and check each provider's current terms.

## Next gate: Agentic Craft spike (Days 2 through 5)

Day 1 is merged in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md). Finish Days 2 through 5 in [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md) before starting a full visual redesign of the viewer.

- Day 2. Build a throwaway zero-config `oap craft "<goal>"` wrapper using the primary CLI stream adapter chosen in Day 1 and the upgraded `acp` adapter.
- Day 3. Wire disposable-copy verify-and-repair with post-verify workspace checks, stagnation pauses, and portable checkpoints.
- Day 4. Spike local-to-remote session checkpoint and handoff, run 3 to 5 head-to-head comparison tasks on `open-agent-platform`, and verify whether a second operator returning after an interruption can identify what was attempted, what was verified, what remains uncertain, and what actions are permitted across CLI and the repaired viewer.
- Day 5. Fill out the scorecard, write one architecture decision record answering the five spike questions, triage and re-scope GitHub issues `#83` and `#84`, and decide exact M10 (`v0.6.0`) deliverables.

## Planned milestones (`v0.6.0` through `v1.0.0`)

### M10 (`v0.6.0`): Agentic Craft, native adapters, and multi-turn viewer

- Persistent, resumable, interactive `oap craft "<goal>"` launched from any repository with zero required YAML.
- Structured CLI agent adapters (with `oap shim` parity) and upgraded ACP JSON-RPC support covering auto-discovery, tool and diff events, permission mediation, and session restoration. Vendor-specific adapter details remain in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md).
- Automatic closed-loop verify-and-repair with stagnation detection, optional cross-model review-fix loops, and attached verification evidence.
- Local-to-remote session checkpoint and handoff to outbound `oap worker` fleets.
- Full session viewer redesign built on the validated Session, Turn, Changes, Verification, and Decision model (modular `web/src/`, progressive disclosure, light and dark native CSS support, quiet vertical rail, phone recomposition, and bundled Paper Mono). Keep per-run SSE paired with small visibility-aware reads instead of adding a multiplexed fleet SSE stream.

### M11 (`v0.7.0`): Playbooks, task memory, and unattended caps

- Repo-scoped and user-scoped portable playbooks packaged with explicit acceptance checks.
- Task memory, decision records, and warm reusable execution environments across sessions.
- Bounded multi-agent role pipelines (implementer, verifier, reviewer, coordinator) honoring `craft > chore` and host-only credential boundaries. They use the role routing described above.
- Sandbox resource caps (`memory_mb`, `cpus`, `verify_timeout`) and declarative per-model pricing (`#82`, done). Craft Mode inference remains unlimited.

### M12 (`v0.8.0`): Autonomous PR stewardship

- Declarative server-side allowlisted routing for GitHub and GitHub-compatible forge webhooks (`issues`, `issue_comment` `/oap` commands, `pull_request_review_comment`, actor authorization, safe prompt templates) with Z3 SMT-LIB2 authorization checks (`#81`, done).
- End-to-end PR stewardship loops on `oap/<run-id>`: diagnose CI failures, address review comments, re-verify offline, post grounded updates with `oap publish comment`, and support policy-gated merging under `PacingBudget` and `publish_window`.

### M13 (`v0.9.0`): Secondary fleet operations and benchmark comparison

- Graceful worker drain (`oap workers drain`), server-side run filtering and keyset pagination (`GET /api/v1/runs`), Operator-gated UI run launch and recurring schedule management, and `oap doctor --server` `/metrics` and RBAC diagnostics (deferred items from `#83`).
- Richer interactive `oap bench` delta inspection and follow-up launch from winning variants.
- Classifier routing experiment (`#98`), after role routing ships. Collect `oap bench` results by task type and model, then compare a classifier with the ordered role table and one fixed model on held-out tasks. Set quality and usage thresholds in advance. Measure completion, rework, and usage, and run in advice-only mode first. Keep the role table unless the classifier beats it on those thresholds.

### M14 (`v1.0.0`): Stable contracts, agentic benchmarks, and 60-second onboarding

- Frozen `oap.plugin.v1`, HTTP API, and SQLite migration compatibility guarantees.
- Reproducible agentic benchmark suite measuring task completion, interventions, and verification pass rates across agents and playbooks on real repositories, including `open-agent-platform`.
- Updated `README.md` onboarding centered on verified `oap craft` sessions once `oap craft` ships.

## Preserved hard invariants

All milestones preserve `AGENTS.md` invariants.

- Zero new direct `go.mod` dependencies unless justified and approved; static `CGO_ENABLED=0` reproducible builds.
- Host-owned credentials and host-extracted diffs; runner-enforced verification isolation (`--network none` on Docker) with monotonic base-branch `.oap.yaml`.
- Unlimited Craft Mode inference strictly preempting Chore jobs (`craft > chore`).
- Outbound-only workers binding zero inbound ports; repository `.mcp.json` ignored and failing closed.
- Zero retired names, zero real secrets in repos, logs, or fixtures, and deterministic CI without paid cloud APIs.
