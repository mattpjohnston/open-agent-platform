# Vision

Open Agent Platform (`oap`) aims to be the open-source environment where individually excellent engineers trust, direct, compare, and continuously collaborate with any coding agent.

Going into 2027, software engineering is shifting decisively from single-turn chat assistants and one-shot job scripts to persistent, verified, multi-agent workflows. `oap` combines the trustworthy execution substrate already shipped in `v0.1.0`–`v0.5.0` with a first-class, low-friction agentic development layer.

## Honest `v0.5.0` assessment — substrate versus environment

Through Milestone 9 (`v0.5.0`), `oap` built an unusually strong **governed execution substrate**:

- Host-owned credentials kept out of sandboxes (`oap proxy` + `oap shim` with `oap-placeholder-token`, `SecretBackstop`, honey-token canary checks, and host proxy SELinux `spc_t` domain for confined `container_t` Docker sandboxes on enforcing Linux hosts).
- Runner-scoped verification isolation (Docker enforces `--network none`, `direct` runs on the host with a stripped environment, and `command` delegates isolation to its plugin), monotonic base-branch `.oap.yaml` policy, and host-extracted diffs that never invoke host `git` on untrusted `WorkDir/.git`.
- Human-first scheduling (`craft > chore` preemption, unlimited Craft Mode inference) paired with unattended Chore circuit breakers, `PacingBudget` backpressure, `publish_window` contracts, and `meat_proxy` gap tracking.
- Reproducible `BaseCommit`-pinned A/B replay and three-way scoring (`PASS`/`AMBIGUOUS`/`FAIL`) via `oap bench`.
- Single static `CGO_ENABLED=0` binary portability, outbound-only `oap worker` fleets with zero inbound ports, cross-host split-credential `oap publish --server` with receipt sync, Prometheus `/metrics`, Viewer vs Operator OIDC RBAC, and an embedded TypeScript + Rust WASM viewer.

What `v0.5.0` has **not** built yet is the **daily agentic development environment**. Today, `cmd/oap/run.go` executes a one-shot job (`Start` → drain → extract diff → verify once → exit). Verification failures do not automatically feed back into an iterative repair turn; the iterative coding loop lives outside `oap` in `examples/ralph-loop/ralph.py`. High-craft engineers still face too much setup ceremony compared to launching Claude Code or Codex directly, and `web/src/app.ts` functions primarily as an operator console rather than an engineering cockpit.

In short, an independent strategic review alongside Astra 6.3 (`gpt-6.3-astra`) reached the same verdict: `oap` has built a differentiated execution and trust substrate, and now needs to invest directly in the agentic product experience before expanding operational admin surface area.

## Design ethos — high-craft engineering and the trust curve

`oap` aligns with the high-craft engineering ethos popularized by practitioners like Lauren Tan (earning trust through verification, strict architectural enforcement, reusable playbooks, and coordinated agent teams) while prioritizing individual engineer leverage over bureaucracy:

- **Earn trust incrementally through runtime verification.** Agents prove changes against real tests, linters, running apps, formal checks, and evals before work is trusted or published — preventing AI slop instead of scaling it.
- **Enforce architecture mechanically and stay out of the way.** Preserve `oap`'s hard security and architecture invariants (host-owned credentials, host-owned diffs, runner-enforced verification isolation, fail-closed boundaries, `craft > chore`), but keep them invisible until a boundary is crossed.
- **Zero-friction individual craft first.** An engineer should move from any repository to an active, verified agentic session in one command (`oap craft "<goal>"`), with zero boilerplate YAML required to feel the value.
- **Continuity of intent across local, remote, review, and delivery.** Start locally, inspect diffs, interrupt and redirect, checkpoint and resume, hand off to outbound workers, compare approaches cleanly with `oap bench`, and shepherd pull requests through CI and review without losing context.
- **Bring Your Own Agent (BYOA) and model independence.** Wrap best-in-class coding harnesses (Claude Code, Codex, OpenCode, ACP, and custom loops) natively. Never lock engineers into one model vendor or one proprietary terminal.

## Positioning against Warp and Oz

Warp evolved from a Rust terminal into an Agentic Development Environment paired with Oz cloud orchestration, proving demand for multi-threaded local/cloud agent collaboration, live steering, session handoff, and shared team context. Rather than cloning Warp's GPU terminal or building a closed SaaS backend, `oap` differentiates on:

- **Open, self-hosted control plane and single-binary ownership** — while Oz supports self-hosted execution workers paired with a Warp-hosted control plane, `oap` keeps the entire control plane self-hosted in a single binary with zero SaaS dependency and outbound-only workers that bind zero inbound listening ports.
- **Stronger execution trust guarantees** — credential-free sandboxes, host-extracted diffs, monotonic base-branch policy, and runner-enforced verification isolation (`--network none` on Docker, delegated isolation on `command` plugins) independent of the agent process.
- **Clean-room comparative evaluation** (`oap bench`) so engineers empirically compare models, harnesses, and playbooks on real repository snapshots rather than anecdotes.
- **Provider and harness neutrality** so any local CLI or ACP-speaking agent gains continuity, safety, and auditability without vendor lock-in.

## Six agentic pillars

1. **Persistent interactive `oap craft` sessions.** Launch from any repository with sensible defaults. Stream structured tool calls and diffs live, interrupt and redirect mid-turn, checkpoint state, resume later, and hand off seamlessly between local execution and remote workers.
2. **First-class native harness integrations.** Auto-discover and wrap Claude Code, Codex, OpenCode, and ACP agents with structured event streaming, explicit permission mediation, credential isolation via `oap proxy`/`oap shim`, and durable session restoration.
3. **Closed-loop verification and repair.** Automatically feed test, lint, build, runtime, and review failures back into subsequent agent turns. Detect stagnation cleanly, run optional cross-model review-fix loops, and attach verified evidence bundles to every candidate patch.
4. **Context continuity, portable playbooks, and multi-agent pipelines.** Support versioned repository instructions, portable reusable playbooks/skills (engineering procedures packaged as structured prompts and checks), explicit task memory and decision records, warm reusable execution environments, and bounded role pipelines (implementer → verifier → cross-model reviewer → coordinator).
5. **Autonomous PR stewardship.** Monitor pull request CI failures and review comments via declarative fail-closed Forge/GitHub webhooks, execute scoped repair turns on `oap/<run-id>`, re-verify offline, post grounded updates, and support policy-gated merging under `PacingBudget` and `publish_window` contracts.
6. **Engineering-first UI cockpit.** Refocus the embedded TypeScript + WASM UI from fleet administration to doing engineering work: interactive multi-turn timelines, inline diff review, follow-up steering prompts, one-click local takeover/fork, and richer interactive `oap bench` comparisons (building on the existing side-by-side view with delta inspection and launching follow-ups from winning variants). Fleet workers, schedules, and metrics stay accessible as secondary operational views.

## Explicit non-goals

- **Not building a proprietary foundation-model agent.** We orchestrate, isolate, verify, and compare best-in-class harnesses rather than competing with frontier model providers' inner agent loops.
- **Not cloning a GPU terminal emulator.** `oap` composes cleanly with whatever terminal, editor, or multiplexer an engineer already loves (plus its embedded web cockpit).
- **Not enterprise committee-ware.** Governance exists to protect high-trust autonomy and human attention, never to bury individual engineering craft under mandatory YAML, ticket queues, or ceremony.
