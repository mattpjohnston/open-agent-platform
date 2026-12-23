# Vision

Open Agent Platform (`oap`) is an open-source environment where engineers run, inspect, compare, and direct coding agents without giving up host credentials, verification evidence, or publication authority.

Leave a coding agent working locally or on a self-hosted worker, return to the exact evidence and event position, see what was verified, and keep explicit authority over what happens next.

## `v0.5.0` capabilities and gaps

Through Milestone 9 (`v0.5.0`), `oap` shipped a governed execution layer.

- Host-owned credentials stay out of sandboxes (`oap proxy` and `oap shim` with `oap-placeholder-token`, `SecretBackstop`, honey-token canary checks, and SELinux `spc_t` host proxy support for confined Docker sandboxes on enforcing Linux hosts).
- Verification isolation follows the selected runner. Docker enforces `--network none`, `direct` runs on the host with a stripped environment, and `command` delegates isolation to its plugin. Base-branch `.oap.yaml` policy is monotonic, and host-extracted diffs never invoke host `git` on untrusted `WorkDir/.git`.
- Scheduling prioritizes interactive work (`craft > chore` preemption, unlimited Craft Mode inference) while unattended Chore jobs use circuit breakers, `PacingBudget` backpressure, `publish_window` contracts, and `meat_proxy` gap tracking.
- `oap bench` runs reproducible `BaseCommit`-pinned A/B replay with three-way scoring (`PASS`, `AMBIGUOUS`, `FAIL`).
- `oap` ships as a static `CGO_ENABLED=0` binary with outbound-only `oap worker` fleets that bind zero inbound ports, cross-host split-credential `oap publish --server` with receipt sync, Prometheus `/metrics`, Viewer and Operator OIDC RBAC, and an embedded session viewer.

What `v0.5.0` has not shipped yet is a persistent multi-turn daily coding loop. `cmd/oap/run.go` executes a one-shot job (`Start`, drain, extract diff, verify once, exit). Verification failures do not feed back into a repair turn; that loop still lives outside `oap` in `examples/ralph-loop/ralph.py`. Launching a session requires more setup than invoking an external coding CLI directly, and `web/src/app.ts` still resembles an operator dashboard more than a multi-turn engineering workspace.

Unreleased local changes close several continuity and viewer gaps without altering the SQLite schema. They add `oap show`, deep-link survival across bearer `401` and OIDC login redirects, append-only transcript rendering that keeps selection and scroll stable, separate `Changes` and `Verification` states, action-specific pending gate labels, stale-data retention on disconnect, and a pure-TypeScript viewer engine with bundled Paper Mono (`OFL.txt`) and a `script-src 'self'` and `font-src 'self'` CSP.

## Design principles

- Earn trust through runtime verification. Agents prove changes against real tests, linters, running apps, formal checks, and evals before work is trusted or published.
- Enforce architecture mechanically and stay quiet. Keep host-owned credentials, host-extracted diffs, runner-enforced verification isolation, fail-closed boundaries, and `craft > chore` active without adding prompts when rules pass.
- Start from one command with sensible defaults. Target a single-command interactive flow (`oap craft "<goal>"` after the spike validates it) with zero boilerplate YAML required.
- Preserve intent and evidence across local runs, remote workers, CLI, browser, and review. Keep worker assignment, event position, changes, verification state, and permitted actions consistent when switching clients or recovering from an interruption.
- Stay agent-neutral and model-neutral. Wrap external CLI agents and ACP JSON-RPC agents behind narrow adapters without locking engineers to one model vendor or terminal.

## Positioning

`oap` focuses on open, self-hosted execution control and verifiable evidence rather than a proprietary foundation model, a GPU terminal emulator, or a hosted SaaS control plane.

- Self-hosted control plane and single-binary ownership. Both `oap server` and outbound-only `oap worker` run from one static binary with zero SaaS dependency and zero inbound worker ports.
- Execution trust independent of the agent process. Credential-free sandboxes, host-extracted diffs, monotonic base-branch policy, and runner-enforced verification isolation hold regardless of which agent runs inside.
- Clean-room comparative evaluation. `oap bench` replays candidate configurations on pinned repository snapshots so engineers compare models, agents, and playbooks with reproducible evidence.
- Explicit authority boundaries. Pending decisions state their action and owning authority, host-local publish gates stay on the publishing host, and steering reports acceptance followed by `steer.delivered` or `steer.failed` events.

## Six planned pillars

1. Persistent interactive `oap craft` sessions. Launch from any repository with defaults, stream structured tool calls and diffs, interrupt and steer mid-turn, checkpoint state, resume later, and hand off to outbound workers.
2. Native agent adapters. Discover and wrap structured CLI agent protocols and ACP JSON-RPC agents with event streaming, explicit permission mediation, credential isolation through `oap proxy` and `oap shim`, and durable session restoration. Vendor-specific protocol notes live in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md).
3. Closed-loop verification and repair. Feed test, lint, build, runtime, and review failures back into subsequent turns, detect stagnation, support optional cross-model review-fix loops, and attach verification evidence to every candidate patch.
4. Context continuity, portable playbooks, and bounded multi-agent pipelines. Support versioned repository instructions, reusable playbooks with explicit checks, task memory, warm environments, and bounded role pipelines (implementer, verifier, reviewer, coordinator). Route each role to a suitable agent, model, and subscription, record why, and let the engineer override the choice.
5. Autonomous PR stewardship. Monitor pull request CI failures and review comments through declarative fail-closed webhooks, run scoped repair turns on `oap/<run-id>`, re-verify offline, post grounded updates, and support policy-gated merging under `PacingBudget` and `publish_window`.
6. Multi-turn viewer built on verified evidence. Evolve the embedded TypeScript viewer (with bundled Paper Mono and `OFL.txt`) from a run inspector into a session, turn, change, verification, and decision view backed by the validated M10 persistence model.

## Product family boundaries

`oap` shares behavioral and evidence contracts with adjacent tools while staying independent. There is no shared shell, common database, compulsory account, or cross-product event bus.

- Baro owns host-performance investigation and sample-pair comparison. `oap` shares source labeling, observation age, disconnect staleness, explicit history gaps, and stable inspection position.
- Pace owns account-wide allowance tracking and reset reconciliation. `oap` reports observed proxy usage only, without attempting provider quota reconciliation or double counting. Planned M11 role routing will read allowances from Pace when it is installed and treat a missing or stale reading as unknown.
- Cede owns host usability, workstation workload admission, and OS intervention. `oap` owns agent orchestration, the choice of agent, model, and subscription, and repository or sandbox policy caps. A planned integration will let `oap` choose what runs and Cede decide when it can start on that host. Neither tool requires the other.
- ProofRig owns brownfield failure scenarios, invariant authoring, and offline container grading against withheld faults. `oap` runs governed agent sessions and benchmarks without embedding grading rigs.
- Latis binds review decisions to stable revisions, rules, findings, and supporting evidence without relying on color or column order. `oap` keeps execution, gate, and publication authority and can consume external scorers through `oap.plugin.v1`.
- `mattpjohnston.com` may feature grounded, sanitized captures of real handoffs and verified diffs as editorial examples without exposing private operational state.

## Explicit non-goals

- Not building a proprietary foundation-model agent. `oap` isolates, verifies, and compares existing agents instead of replacing them.
- Not building a GPU terminal emulator. `oap` composes with the terminal, editor, or multiplexer an engineer already uses alongside its embedded web viewer.
- Not building enterprise committee workflows. Governance protects human attention and autonomous execution without mandatory YAML, ticket queues, or ceremony.
