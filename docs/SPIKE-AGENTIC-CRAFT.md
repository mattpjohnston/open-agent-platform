# Spike Charter — Agentic Craft Vertical Slice

- **Status:** Active (Day 1 complete in [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md); M10–M13 prerequisite issues `#80`–`#84` merged via `#100`–`#103`; follow-on execution tracked in `#104`–`#108`)
- **Timebox:** 1 week (Days 2–5) followed by empirical native reference harness benchmark (`#105`)
- **Target repository for dogfooding:** `open-agent-platform` itself (plus ProofRig `PR-01..03` held-out fault suites for `#105`)
- **Related docs:** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [SPIKE-DAY1-HARNESS-CONTRACT.md](SPIKE-DAY1-HARNESS-CONTRACT.md)

## Objective and core question

Can an individually excellent engineer using an interactive `oap craft` vertical slice on real `open-agent-platform` tasks match or beat raw Claude Code, Codex, or Pi on speed, leverage, and trust—while honoring explicit Dual-Mode boundaries (Mode A `Native Local` running unmodified official CLIs with zero OAuth proxying + offline `--network none` verify-and-repair; Mode B `Vault Sandbox` preserving 100% credential-free container isolation, host-extracted diffs, and auditability)?

If the answer is not a clear **yes**, we iterate on the session UX and loop architecture before investing in the full Solid 2.0 cockpit rewrite (`#107`).

## Prototype vertical slice

Build the thinnest end-to-end prototype on a throwaway spike branch (without weakening any `AGENTS.md` hard invariant):

1. **Zero-config `oap craft "<goal>"`.** Launch from any git repository with zero required `.oap.yaml` boilerplate. Auto-detect repository root, default verify command (for example, `./scripts/test-fast` when present), available local harness, and clean worktree snapshot.
2. **One first-class native harness integration.** Wrap one real agent harness (evaluate Claude Code CLI stream mode, Codex CLI stream mode, or ACP JSON-RPC) with structured event streaming, live diff summaries, mid-turn interrupt/redirect, and persistent resumable session state.
3. **Closed-loop verification and repair.** After each agent turn producing a diff, run verification automatically, feed concise structured failure output back into the next turn, halt cleanly on stagnation or user interrupt, and optionally invoke a cross-model review pass before presenting verified evidence.
4. **Local-to-remote handoff design spike.** Prove (in prototype code or an executable minimal spike) how a multi-turn Craft session checkpoints its state, transcript, and patch snapshot to `oap server` so it can be inspected in the web cockpit or resumed on another machine/outbound worker.

## Head-to-head scorecard

Run 3–5 representative real `open-agent-platform` tasks (bug fix, small feature, test/refactor, doc/contract fix) twice — once with raw Claude Code / Codex, once with the `oap craft` prototype — and record:

Hold variables constant across each pair: identical starting commit (`BaseCommit`), identical underlying harness and model, and identical explicit acceptance criteria (for example, specific failing test fixed plus green `./scripts/test-fast` or `./scripts/test`).

| Metric | Raw harness baseline | `oap craft` prototype | Target bar |
| --- | --- | --- | --- |
| Setup friction (commands and config lines from clean checkout) | Record | Record | 1 command, 0 required YAML lines |
| Time to first useful verified edit (TTFV) | Record | Record | Within 1.2x of raw harness |
| Human interventions to green acceptance check | Record | Record | Less than or equal to raw harness |
| Verified completion rate (zero regressions, zero boundary leaks) | Record | Record | Equal or higher, 0 credential leaks |
| Cross-model review-fix loop turnaround (optional runs when enabled) | Record | Record | Fewer manual copy-pastes than baseline |
| Qualitative verdict ("Would I reach for `oap craft` tomorrow?") | N/A | Honest yes/no + reasons | Clear yes |

## Key architectural questions to resolve

1. **Session persistence schema.** How should multi-turn Craft sessions, turns, checkpoints, verify outputs, and harness-native session IDs map onto SQLite without bloating `oap.db` or breaking `oap db prune` safety?
2. **Native harness adapter contract.** What is the narrowest interface unifying ACP JSON-RPC with structured CLI stream adapters (Claude Code, Codex, OpenCode) without fragile TTY screen-scraping? How should tool permissions and host-proxy credential injection behave per harness?
3. **Interactive TTY versus control-plane multiplexing.** How should local terminal attach, interrupt/redirect signals, SSE/WebSocket streaming, and remote worker handoff share one clean event stream without split-brain session state?
4. **Verify-and-repair loop ownership.** Which checks belong in the platform-driven outer loop (independent diff extraction, offline verify, cross-model review gate) versus the harness inner loop? How do we enforce stagnation bounds for unattended Chore mode while keeping Craft mode unlimited and user-steerable?
5. **60-second onboarding.** How should `README.md` flip its Quick Start from contributor verification tooling to a compelling `oap craft` user workflow while keeping contributor checks concise and discoverable?

## Proposed 5-day schedule

- **Day 1:** Audit Claude Code / Codex / OpenCode / ACP streaming & resume protocols; pick primary prototype harness and sketch the narrow session/adapter contract.
- **Day 2:** Implement throwaway zero-config `oap craft "<goal>"` wrapper with structured event stream and resumable session metadata.
- **Day 3:** Wire automatic closed-loop verify-and-repair (feeding structured failure output back into the next turn with stagnation detection and optional cross-model review trigger).
- **Day 4:** Spike local-to-remote session checkpoint/handoff contract and run the 3–5 head-to-head dogfood tasks on `open-agent-platform`.
- **Day 5:** Fill out the scorecard, write a concise ADR capturing the chosen architecture, review the completed work in `#80` through `#82`, re-scope `#83` and `#84`, and decide exact M10 (`v0.6.0`) deliverables.

## Exit criteria and go/no-go gate

The spike completes with:

1. Completed head-to-head scorecard grounded in empirical runs on `open-agent-platform`.
2. One concise ADR answering all 5 architectural questions above.
3. Re-scoped M10 (`v0.6.0`) GitHub issues reflecting validated priorities (and M11–M14 issue drafts if ready).
4. Explicit Go/Iterate decision before investing in full M10 implementation.
