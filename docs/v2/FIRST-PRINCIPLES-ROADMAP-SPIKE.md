# OAP v2 — First-Principles Roadmap Spike & Tri-Provider Audit

> **Status:** Historical tri-provider spike evidence (2026-12-28). Live vision and roadmap now live in [VISION.md](VISION.md) and [ROADMAP.md](ROADMAP.md). Waves 3a through 3d (including `apps/desktop` on disk) and Wave 4 are shipped on `v2/rust-solid`.
> **Evidence triangulation:** 4 fresh Gemini deep-spike subagents + **Claude Opus 5.6** adversarial critique (`b3-opus-critique.md`) + **GPT-6.3 Astra** adversarial critique (`b3-astra-critique.md`), grounded in direct inspection of OAP v2, `earendil-works/pi` (`apps/roam`, `packages/durable`, `packages/chord`, `packages/coding-agent`), `badlogic/pi-roam-{voice,computer-use,browser}`, and the 6 referenced X posts and threads (Sections 1A through 1F) + screenshots + videos.

---

## Executive Verdict (All 3 Model Families Converge)

**Keep Rust, Solid 2.0, and SQLite WAL. Strip the product back to one extraordinary Stage 1 workflow. Rewrite the harness integration boundary. Defer native harness monetization, bots, and cloud Orbs until OAP genuinely beats T3 Code as a daily driver.**

All three model families independently uncovered a humbling truth: OAP v2 has **105k+ LOC** of hardened internals (`command_receipts`, hidden-ref checkpoints, `--diff-merges=remerge`, strict CSP, `SecretBackstop`), **yet fails Stage 1 on day-one basics** — most critically because **both Opus 5.6 and GPT-6.3 Astra independently caught** bugs that our 4 Gemini subagents missed:

1. **Native session resume is never wired** (`worker.rs:732` always passes `native_session_id: None`; `worker.rs:1155` drops reported session IDs). Restarting the server, interrupting Claude (`claude.rs:599-603`), or switching Plan → Build (`worker.rs:697-707`) wipes conversation context.
2. **"Stock" CLIs are stripped of the user's real setup** — Claude runs with `--bare --strict-mcp-config` (`claude.rs:79-90`, disabling `CLAUDE.md`, plugins, memory, keychain, and automatic skill discovery); Codex loses hooks/plugins/MCP (`codex.rs:34-46`); Pi loses extensions/MCP (`pi.rs:57-65`).
3. **Normal repos are hard-blocked** — any committed `.mcp.json`, `.claude/settings.json`, or `opencode.json` refuses every turn with **zero trust-grant flow** (`traits.rs:304-316`, `rpc.rs:878`, `worker.rs:391`).
4. **Honesty & selection failures:** `HarnessRegistry` hardcodes `AcpAgentVariant::OpenCode` (`registry.rs:36-40`), `oap up` defaults to `MockHarness` (`main.rs:265`), `web/` never sends a harness (`actions.ts:1279`) and has no picker, Claude claims permission mediation while `resolve_approval` returns `Ok(())` (`claude.rs:414-418,615-622`), Codex omits `model` (`codex.rs:93-117,865-868`), and `worker.rs:190-213` marks approval delivery complete even with no active session.
5. **Hidden correctness/ops bugs:** `worker.rs:112-114` processes the provider lane sequentially (a 10s Codex handshake stalls every thread, including steers and approval replies); `web/src/runtime/actions.ts:996,1025-1046` mints a **fresh `command_id` on retry** after uncertain send (violating `PROTOCOL.md:1138`); `oap-server` reloads **full history under the global lock** on every command (`state.rs:478`, `store.rs:1383-1418`); `/ws?token=` exists on server/client (`http_routes.rs:94-103`, `connection.ts:130-135`) yet the web app never passes one (`actions.ts:216`); `oap-pair` depends on sibling path `../../../../pair-transport` (`oap-pair/Cargo.toml:14`, breaking clean clones); and **no `.github/` CI exists**.

> **Opus 5.6 stop rule:** *"No native harness, gateway, bots or Orbs until you have used OAP as your only agent interface for two weeks without falling back to a terminal out of necessity."*
> **Astra release gate:** *"I can start work with any supported CLI, close everything, return later, understand precisely what happened, safely continue or switch providers, and review the resulting change without wondering whether anything ran twice."*

---

## 1. X Posts — Verified Evidence

### A. Theo (`@theo`, `2136900444899205232`) + Dax (`@thdxr`, `2136838792271282384`)
- **Theo (2026-12-26):** *"I rock stock Claude Code, Codex and Antigravity. Just have like 6 skills for specific workflows I like (and T3 Code for controlling it all). All the people I've seen with crazy custom setups tend to never actually ship anything."*
- **Dax (quoted):** *"everyone on our team uses a vanilla opencode setup to produce everything you're seeing."*
- **Implication:** Note Astra's competitive update — T3 already documents [all five target providers + custom ACP agents](https://t3.codes/docs/providers-acp) and [portable conversation handoffs](https://t3.codes/docs/portable-handoffs). A harness picker is merely **table stakes**. Beating T3 requires:
  1. Zero-config truthful startup (real detected CLIs, auto-open browser, no silent mock fallback, no clean-clone breakage).
  2. **Faithful native session continuity** (persist `(harness_id, native_session_id)`, resume across interrupt/restart/mode switch, plus **"Open in terminal"** on the exact same session via PTY).
  3. **User's real CLI setup in `NativeLocal`** (replace `--bare`/hard blocks with a one-time digest-keyed trust grant).
  4. **Six crisp, inspectable workflows** (Plan, Implement, Debug, Verify, Review, Handoff) showing exact instructions/tools sent.
  5. **Honest controls & keyboard-driven review** (separate *recorded / delivered / acknowledged / outcome unknown*; wire durable review comments + worktrees + fork/revert; fix xterm 6.0.0 bracketed-paste `\x1b` breakout and 2 `style-src-elem` CSP violations).

### B. Ty Richards (`@iamtyrichards`, `2137440997579571628`) — `ty_1.jpg` & `ty_2.jpg`
- Dual Hyprland panes (`ty_1.jpg`) + Android mobile drawer (`ty_2.jpg`) running Pi Roam.
- **What feels great:** Domain-named persistent bots (`Chief`, `IT`, `Tremolo`, `Money`, `Paradox`, `Mission`, `Ebay`, `Family`, `Dev`) separated cleanly from ephemeral `Other chats`; inline commit-diff update card (`63a359f → ebf1a1f`, zero restart); compact mobile drawer with `Pinned` pill row and collapsible `Managers` (`ty_2.jpg`).
- **Rough edges to beat:** Dead `"Say hello"` subtitles on every bot (zero running/blocked/queue counts), truncated auto-titles (`Add these 3 plugins You...`), giant `Chief` hero card wasting ~25% of desktop sidebar height, and desktop/mobile layout drift.

### C. Mario Zechner (`@badlogicgames`, `2137314298531660021`) — Videos + 3 Plugin Repos
- **`mario_v1.mp4` (75s, `pi-roam-voice` @ `3f6ba0f`, v0.2.1):**
  - `00:00–00:15`: Paste GitHub URL → agent installs/hot-loads in ~6s, **admitting it only skimmed 3–4 files** (and refusing to accept the 1.1 GB license on the user's behalf).
  - `00:20–00:35`: In-page model download modal (`1.13 GB`). `00:42–01:11`: Live CPU voice conversation.
  - **Tech stack:** Standalone Rust binary **`pi-speech`** (AVX2/AVX-512/NEON SIMD), Silero VAD 6.3 (MIT) + Parakeet TDT 0.6B v3 Q8_0 GGUF (CC BY 4.0, 739 MB) + **Supertonic 3 ONNX** (~398 MB, **free incl. commercially under OpenRAIL-M with use restrictions** — note Opus caught the brief overstating this as a blanket commercial ban). 38–151 ms TTS first audio, 0 ms perceived STT delay, 1.0–1.3 GB RAM active. Risks: deprecated main-thread `ScriptProcessorNode(1024)`, unsigned raw GitHub binary fetch (SHA-256 pinned), public nonce route.
- **`mario_v2.mp4` (216s, `pi-roam-computer-use` @ `4590adb`, v0.5.1):**
  - `00:00–00:20`: Paste URL → hot-loads in ~6s. `00:40–00:55`: Agent **fails** to open Pi Roam's own Remote Desktop pane (Mario opens it manually).
  - `01:45–02:25`: Plays *Star Trek: Lower Decks* S1E1 on Prime Video in Chrome **behind** a live Spine 2D animation without disturbing focus (`guard.swift` `Surroundings` pre/post check!).
  - `02:35–02:45`: Clicks Spineboy (`mayDisturb` check). `02:55–03:30`: Opens Notepad behind Spine, types closing message, brings Notepad forward.
  - **Tech stack & risks:** Framed binary v2 (`64 KiB`, `3 MiB/s`); macOS Swift (`AXUIElement` + ScreenCapture + private APIs; unsigned `pi-env` resets TCC on update); Windows Rust (hidden `InteractiveToken` scheduled task + SID-scoped named pipes + `RIDEV_INPUTSINK`). **Critical gaps:** all 10 tools ON by default with full shell authority, v0.5.0 foreground access without `mayDisturb`, **zero Windows watch indicator**, global raw-input taps, Pi-in-browser self-escalation.
- **`mario_v3.mp4` (~133s, partial final ~5s, `pi-roam-browser` @ `f040fe8`, v0.1.0+unreleased):**
  - `00:00–01:10`: Live shared Amazon.de tab (`751×657`, `Pause Pi`), residential-IP signed-in account; Mario corrects earbuds choice by voice.
  - `01:50–02:00`: **Agent cut off mid-click — explicitly checks order history before retrying so it doesn't double-order** (`€21.55` confirmed). *Best single product idea in all 3 videos: `"outcome uncertain"` as a first-class state!*
  - **Profile-cloning correction:** At HEAD `f040fe8`, Mario already **removed** Chrome profile cloning (`"no more Chrome profile copy"`) in favor of a fresh persistent per-session profile. Remaining risks: cookies/clipboard shared across all session chats, **zero egress/domain allowlist** (reaches localhost/LAN/metadata), arbitrary `evaluate` JS on live accounts, no mobile soft keyboard, prototype monkey-patching.

### D. Open-weight models wave — Theo (`@theo`, `2128329791195795569`)
- Replying to `@s26me` (`2128295841517486362`, who asked T3 Code to give some love to open Mistral integration PRs even though open models are not a priority), `@theo` answered *"Probably not, sorry!"*. (Parent thread `2128227347086373020` also highlighted `agy usage --json` quota checks as a practical CLI awareness pattern.)
- **OAP positioning:** Open models are first-class friends, not second-class PRs. In **Stage 1**, OAP supports open-weight models immediately via **Pi**, **OpenCode**, and **configured custom ACP agent binaries** (with local inference servers such as Ollama/llama.cpp and API routers such as OpenRouter configured through Pi, OpenCode, or compatible agents). In **Stage 2**, OAP welcomes and actively promotes open-weight models in our own **`NativeHarness`** (for interactive work, cheap cross-family review, and chore workers).

### E. Prompt parking / "Save for later" pain point — Em (`@em_tbh`, `2137293566024307020`)
- Em reports considering moving off Antigravity (even giving up Neon) because its `Queued Messages` bar only exposes **send now**, **edit**, or **delete forever** with **no "hold off / pause / save for later" option** — a feature she relies on in Ember Bots to order thoughts precisely while handholding an active project without auto-firing unfinished prompts the instant the agent stops.
- **OAP differentiator (tracked in `#147`):** Add a durable, ordered per-thread **"Saved for later" prompt parking shelf** alongside `Queued Messages` — letting operators park a composer draft OR demote a queued message to "Saved for later" with one click (preventing auto-send without deleting), reorder/edit saved thoughts, and promote any saved item into the composer or queue when ready.

### F. `@unknownemit` (`2137736294776136066`) and deep `earendil-works/pi` teardown
- Quoting `@chrislaupama` asking if T3 Code is slowly turning into Orca, `@unknownemit` wrote: *"Listen, everyone is building and converging on the same primitives and outcomes / It is likely both t3 and orca are still in the old paradigm / Amp and Pi Roam are the closest to the new paradigm"*.
- **Brand ambiguity lesson:** `apps/roam/docs/pi-roam.md` explicitly states that "Pi is two names in one" (the agent and each person's installation), while four products share "Pi" and legacy `~/.pi/p4` and `/_p4/` paths remain in README and relay routes. OAP locks one unambiguous name per concept in [VISION.md](VISION.md).
- **Additional patterns pulled from `packages/durable` (tracked in `#149`, `#150`, `#151`, `#154`):**
  - `replay: "safe" | "unsafe"` defaulting to `"unsafe"`, where a current-safe declaration never upgrades a stored-unsafe call after a restart (`docs/spec.md`).
  - Suspendable parked tasks holding zero live worker invocation (`wake()` returns `{ active: false, at }`), buffered typed signals consumed once, `policy: "any"` (`JoinPolicy`), and immediate abort wakeup (`docs/suspendable/spec.md`).
  - First-writer-wins task `memos` for approval hooks so crash replays never ask a human twice, and rewindable conversation-scoped documents committed atomically with transcript entries using `fork: "asOf"`.
  - Background compaction (`backgroundTokens: 32768` below `contextWindow - reserveTokens: 16384`) paired with bounded `search` and `read` tools (`limit` 1 to 20, 50,000-char cap) wrapping results as quoted history, never instructions.
  - Per-key group commit write barriers (for example `task:<id>`, `conv:<id>`, `entry-append:<conv>`, `doc:<addr>`, `intent` guarding cancellation checks, `owned:<node>`, `roots`, `entry:<id>`, `sub:<id>`, `req:<conv>:<requestId>`, `docscope:<scope>`, and `*`) with prefix-only durability without savepoints (`docs/group-commit.md`), evaluated conditionally in Stage 4 if benchmarks confirm SQLite write contention.
- **Additional patterns pulled from `apps/roam` (tracked in `#148`, `#150`, `#151`, `#152`, `#153`):**
  - Lazy Code Mode namespace discovery (`api("<namespace>")`), keeping schemas out of prompts until needed.
  - Bounded `agent-to-agent` inboxes (`open` vs `replies`, private defaults to `replies`, one-shot reply grant spent before placement, no existence oracle).
  - Radius relay Rule 1 (host computes and sends the full `{ users, admissions }` access set on every change and connect) and Rule 2 (relayed sign-in tokens bind strictly to the channel principal), plus GET-safe invites whose tokens stay in the path across auth redirects.
  - Line-and-quote anchored review comments kept as drafts until bulk-sent as one `<review-comments>` message, with `Outdated` marking and patch loading capped at 4 concurrent patches and 1 MiB per patch.
  - Desired-versus-observed separation on server agent metadata (`model`, `location`, `settings` separate from worker-reported `conversations`), so listing sessions spawns zero workers and stale reports never overwrite choices.
  - Read-only user config tolerance (never write or `chmod` user config dirs; refuse group/world-writable dirs) and `paths --json` discovery.
  - Opaque-origin HTML widget frame errors routed back to the agent, 1 MiB state cap, and user-confirmed `application/octet-stream` downloads, with **strict offline CSP** dropping `https:` and `'unsafe-eval'` from Pi Roam's `FRAME_CSP` (`plugins/html-widgets/frame.ts`).

---

## 2. What Are Pi Roam & Pi Durable — and Can OAP Kill Them?

- **Pi Durable (`packages/durable`, v1.12.0, MIT)** is an **embeddable, in-process TypeScript runtime library** for crash-resilient agents (NOT a product competitor — as Opus notes, *"kill Pi Durable"* is a category error; borrow its MIT patterns!). Key architecture: 5 pluggable storage backends (`memory`, `indexeddb`, `jsonl`, `store`, `sqlite` via Chord over `node:sqlite`/CF Durable Objects); `STRICT` tables; single-line batch group commit without savepoints; `100 ms`/`1 s` deferred progress commits; crash recovery flipping `running → pending` capped at `restartLimit = 5`; **`ToolTask` records durable `{ phase: "execute", replay: "safe" | "unsafe" }` intent before effects**; `GenerationTask` `stopReason: "deferred"` (`poll_handle` sleep); mid-session model switching (`AgentDoc` + `ProviderDoc`). Legacy `packages/coding-agent` has **zero** dependency on `durable`/`roam`/`chord`.
- **Pi Roam (`apps/roam` + `packages/chord`, Node `>=26.15.1`)** *is* a product competitor ("one Pi per person" multiplayer agent OS) — and **yes, OAP can beat it decisively on performance, portability, and trust:**
  - **Pi Roam structural costs:** **15 s of a 16.7 s cold start** is esbuild compiling 45 plugins; forks a Node/V8 child per session (**55 MiB settled USS budget each** → 10 sessions ≈ 550 MiB idle); requires Node `>=26.15.1`; Windows native shell lags (`ERNDL-1059`); web hard-gates on Navigation API; global RBAC mutations stall `1,060 ms` across 1,000 open lists.
  - **Pi Roam security gaps:** `pi__control__plugins__install` runs **without confirmation** (full server-side RCE with access to all Pi data); 400-day bearer tokens in `localStorage`; HTML widget sandbox omits `allow-same-origin` **but allows `script-src 'unsafe-inline' 'unsafe-eval' https:` and `connect-src https:`** (full exfiltration).
  - **OAP's advantage:** Single static Rust binary (`#![forbid(unsafe_code)]`, Tokio tasks, bundled SQLite WAL) starts in milliseconds, idles at a fraction of one Pi worker's RAM, enforces `script-src 'self'; style-src 'self'` strict CSP, `SecretBackstop` + canary abort, and human-gated pinned `oap.plugin.v1` extensions instead of unsandboxed chat-installed JS.
  - **Worth stealing cleanly:** `replay: Safe | Unsafe` intent + `"outcome uncertain"` UI state, `restartLimit = 5`, deferred progress batching, `agent-to-agent` bounded inbox (`Open | RepliesOnly` + one-shot reply grants), `guard.swift` pre/post invariant check, `turns.ts` human-first arbitration, `Pause Pi` diagnostic quarantine, and opaque-origin HTML artifacts with **`default-src 'none'`** (tighter than `connect-src 'none'`, per Opus, since images/forms/nav also leak data!).

---

## 3. Tri-Provider Keep / Simplify / Rewrite / Delete Matrix

| Component | Gemini Brief | Claude Opus 5.6 | GPT-6.3 Astra | Recommended Action |
|---|---|---|---|---|
| Rust domain, SQLite WAL, outbox, checkpoints, PTY | Keep | Keep | Keep | **KEEP** (fix full-history reloads + sequential lane) |
| `oap-tools` (1,598 LOC, 0 consumers) | Delete | Delete | Delete | **DELETE immediately** (3/3 consensus) |
| `oap-tui` (6,303 LOC, 8/30 RPCs) | Delete | Delete | Freeze, retain (SSH ops) | **FREEZE** (stop GUI parity; keep minimal SSH tool, or delete if unused) |
| `oap-harness/src/native/*` (5,552 LOC) | Freeze | Tag & **Delete** | Quarantine (unregister default) | **UNREGISTER & QUARANTINE** (remove from `HarnessRegistry::default()` + CI gate; delete if Stage 2 benchmarks beat it with clean design) |
| `oap-guidance` (3,558 LOC) | Cut to ~300 LOC | Delete (+ `guidance.inspect`) | Simplify (keep discovery/provenance) | **SIMPLIFY to inspect/provenance** — never block turns on it; keep out of Stage 1 critical path |
| `restack.rs` (617 LOC) | Freeze | Delete (runs at startup) | Freeze (keep CLI, hide from UI) | **FREEZE** (unhook from Stage 1 UI; keep or drop startup recovery only once verified unused) |
| `import.rs` (914 LOC) | Freeze | Repurpose (attach by CLI ID) | Promote selectively (acquisition) | **KEEP + add attach-by-CLI-session-ID** |
| `memory.rs` (529 LOC) | Freeze (wrong — wired in commits!) | Keep search, prune rest | Keep & refactor | **KEEP** (both Opus & Astra corrected Gemini: `store.rs:796,861,897` actively uses it!) |
| 6 Phase 2 RPCs | Freeze all 6 | Keep `handoff_draft` | Ship `find`, `read`, `handoff_draft`; gate `import`/`inspect`; park `restack` | **Keep `find`/`read`/`handoff_draft`**, park `restack`, keep `import`/`inspect` CLI/secondary |
| Harness adapters (`claude`, `codex`, `pi`, `acp`) | Add variants | **Rewrite contract** | **Rewrite selection & lifecycle** | **REWRITE** (`HarnessId` descriptor, persisted `native_session_id`, real resume, real user config + trust grant, honest approvals/model) |
| `oap-pair` (`../../../../pair-transport`) | Wire `iroh` | Unlink, use Tailscale first | Resolve sibling dep; defer `iroh` | **FIX build portability + defer `iroh`**; ship Tailscale + cookie auth first! |
| `/ws?token=` | Fix later / P1 | **Fix now** (web never sends one) | **P0 now** | **FIX NOW** (one-time code → `HttpOnly; SameSite=Strict` cookie; zero URL creds) |
| Embedded `web/dist` | Nice fix | **Fix now** | **Fix now** | **FIX NOW** (`rust-embed` / `include_dir` into `oap` binary) |
| Scoped fan-out + batched `TurnDelta` | Fix now | **Fix now** | **P1 (scoped replay before RBAC!)** | **FIX NOW** (batch partials, keep final message, stop broadcasting every thread's tokens to every client, fix sequence-gap cursor semantics!) |
| `PriorityClass` persistence | P0 now | Not P0 (no prod caller) | Before unattended Chores | **DEFER until Chores ship** (Opus & Astra both corrected Gemini!) |
| `EventStore` trait / `tenant_id` | P0 now | Defer (`EventSink` exists; no `tenant_id` in cells!) | Defer (fix full reloads first!) | **DEFER** (Opus & Astra both overruled Gemini — eliminate full-history reloads & Git under DB lock first!) |
| `WorkspaceRuntime` + lock scope | Per-workspace lock | Lock provisioning by **repo**, capture by **workspace** | Before remote workers; lock shared Git by repo | **Repo lock for provisioning, workspace lock for capture**; defer cloud `suspend`/`resume` until first remote runner |
| Lost-ack `command_id` reuse (`actions.ts:996,1025-1046`) | Missed | Missed | **URGENT P0 caught by Astra!** | **FIX NOW** (reuse `command_id` across uncertain send retries!) |
| `.github/` CI | Missed | **Missing!** | — | **ADD CI immediately** |

*Note on Stage 2 gateway economics:* All 3 agree **Stage 1 = $0 gateway (BYO stock CLIs)** and **Stage 2a = BYO keys + optional OpenRouter** (user owns billing). **Both Opus & Astra rejected Gemini's un-sourced `$2–15/hr` burn / `5%` fee / `60–80%` margin claims** — and Opus exposed an internal contradiction (`$0/min` self-hosted compute cannot generate compute margin; revenue must come from *hosted Orbs, team seats, policy, and audit*). Astra also flagged that OpenRouter's [`zdr: true` follows account/guardrail settings](https://openrouter.ai/docs/guides/features/zdr) and can permit Safety Retention unless configured fail-closed.

---

## 4. Concrete 4-Stage Kill Roadmap & Recommended Wave 3

### Wave 3 (Stage 1 Reset — Full T3 Replacement, 4 Parallel Tracks)
1. **Track 3a — Subtraction, CI & packaging:** Delete `oap-tools`; quarantine `native/` out of `HarnessRegistry::default()`; freeze `oap-tui` & `restack` UI; detach `oap-pair` (`exclude = ["crates/oap-pair"]`) until Stage 3 `pair-core` publish/vendor so clean clones and CI have zero `pair-transport` paths; add `.github/` CI; archive drifted `FEATURE-AUDIT-MATRIX.md` and update `ARCHITECTURE.md`.
2. **Track 3b — Harness & session continuity rewrite:** Open `HarnessId` descriptor (`claude`, `codex`, `agy`, `opencode`, `pi`) plus **user-defined custom ACP agent binary descriptors** (configured models and declared capabilities, with probed binary availability/version; open-weight models via Pi, OpenCode, or compatible agents connected to local inference servers like Ollama/llama.cpp or routers like OpenRouter); persist `(harness_id, native_session_id)` for resume across interrupt, restart, and Plan→Build; stop stripping user config in `NativeLocal` (one-time digest-keyed trust grant instead of `--bare`/hard block); wire effective `model` into Codex + live sessions; fix Claude's fake `resolve_approval` + worker false-complete approval ack; eliminate sequential provider-lane head-of-line blocking (`worker.rs:112-114`).
3. **Track 3c — Embedded Web App, Responsive PWA (Phone/Tablet/Foldable/iPhone Duo) & T3 UI parity:** Embed `web/dist` in `oap` binary; make `oap up` detect a real CLI and open the browser (never default to Mock); fix `/ws` cookie auth (remove `?token=`) + Tailscale mobile reach; reuse `command_id` on uncertain send retries (`actions.ts:996,1025-1046`); fix xterm 6.0.0 bracketed-paste `\x1b` breakout & 2 `style-src-elem` CSP violations; eliminate full-history DB reloads under lock; batch deltas & filter `BroadcastHub` with scoped replay cursors; add Harness/Model picker, **Open in terminal** (PTY attached to same session ID), **mid-thread cross-provider handoffs (`session.handoff_draft` promoted into Stage 1!)**, isolated Git worktree creation per thread, fork/revert/commit/1-click PR, durable review comments, installable shell-only PWA (`manifest.webmanifest` + `sw.js`, zero cached transcripts), safe-area/virtual-keyboard insets, `(pointer: coarse)` hit targets, `Needs Attention`-first phone drawer, CSS Viewport Segments API (`@media (horizontal-viewport-segments: 2)` / `env(viewport-segment-*)`) adaptive hinge-aware 2-pane layouts for **phones, tablets, foldables, and iPhone Duo** (zero interactive controls crossing the fold), and 6 inspectable workflows (**Plan, Implement, Debug, Verify, Review, Handoff**).
4. **Track 3d — Unified Tauri 2 Desktop + Native Mobile App Shell (`apps/desktop`):** Shipped thin Tauri 2 shell on disk targeting **macOS, Windows, Linux (`< 40 MB`, auto-starting bundled `oap server`, native window chrome & OS notifications)** AND **Tauri 2 `ios` + `android` native mobile targets** for **phones, tablets, foldables, and iPhone Duo** — wrapping the same Solid 2.0 cockpit, connecting as thin client over Tailscale/LAN cookie auth in Stage 1 and over PQ `oap-pair` E2EE relay + native APNs/FCM push in Stage 3, with `oap://` deep links and background-resume state flushing.
- **Stage 1 kill gate:** Two consecutive weeks using OAP (desktop, web/PWA, and native iOS/Android mobile across phone/tablet/foldable/iPhone Duo form factors) as the sole agent interface on real repos (with `.claude/settings.json`/subscription login, interrupt, daemon restart, resume, switch provider via handoff, review diff, disconnect during approval — zero duplicate runs, zero fallback to raw terminal).

### Wave 4 (Option B — Phase 2 UI Slotted Immediately After Stage 1 Gate)
Wire the remaining already-built Phase 2 RPCs into Solid 2.0 right after Stage 1 passes the 5-CLI journey test, before moving to Stage 2:
- `session.find` → `Cmd+K` global FTS5 search across scrubbed session history & touched files.
- `session.read` → original transcript vs append-only `context_edit` inspector.
- `session.import` + `session.attach` → import foreign Claude/Codex/Pi JSONL rollouts **plus attach-by-CLI-session-ID**.
- `guidance.inspect` → provenance viewer showing exact rules/skills/MCP status loaded by a thread.
- `git.restack` → optional advanced commit-reorganization workflow (kept behind a secondary command/menu).
- Follow-up UX differentiator: durable, ordered per-thread **"Saved for later" prompt parking shelf** alongside `Queued Messages` (park a draft or demote a queued prompt without auto-firing or deleting, reorder/edit saved items, promote back to composer or queue when ready).
- **Session handoff versus Passdown boundary:** OAP owns live session-compaction and `/handoff` prompts for session-to-session and cross-provider transfers. OAP consumes **Passdown** for durable, code-pinned repository lessons and maps instead of duplicating repo memory inside live compaction prompts.
- **CLI-first surfaces and inspectable receipts:** Every OAP workflow stays CLI-first (`--json`, bounded output, clear exit codes, and MCP strictly optional). Persist inspectable files and receipts (diffs, hidden-ref checkpoints, command receipts, scrubbed transcripts, and audit logs) instead of elaborate model scaffolding.

### Stage 2 — Kill Pi & OpenCode (After Wave 4)
- **Wedge:** Checked cross-family work (one agent writes, a different model family reviews, OAP owns diff/checks/evidence). Welcome and actively promote open-weight models directly in our **`NativeHarness`** (for interactive work, cheap cross-family review, and chore workers where vendor subscriptions don't undercut metered APIs).
- Preserve provider-specific reasoning, tool semantics, and cache prefixes; track actual cache-write/refresh costs (`cache.rs` usage report was dropped at `native/agent.rs:646-655`!); add durable `tool_intent` (`Safe | Unsafe`) + `restartLimit = 5` + `"outcome uncertain"` state.
- **Gateway:** BYO keys + optional OpenRouter (verified fail-closed ZDR, explicit local transcript retention disclosure). Defer credit custody / flat-rate pools until real workload distributions justify them.
- **Kill gate:** Equal or higher pass rate at equal or lower total cost per accepted change vs Pi & OpenCode on identical held-out repos.

### Stage 3 — Kill Pi Roam (Durable Patterns + Fleet + Browser + Mobile Push)
- Separate **bot identity**, **execution attempt**, and **workspace lease** lifetimes (don't cram everything into one monolithic `Thread`!).
- Prioritize **isolated shared browser takeover** (fresh per-workspace profile, default-deny egress blocking LAN/metadata/OAP origins, `Pause Pi` diagnostic quarantine, human gate before purchases/posts).
- Ship cross-device PQ `oap-pair` E2EE relay (`X25519MLKEM768`) + **native APNs/FCM push notifications** across iOS/Android phones, tablets, foldables, and iPhone Duo.
- Keep **named bots** lean (stable identity + schedule + live running/blocked counts, no oversized hero card).
- Experiment with **opt-in local CPU voice** (`oap-speech` + AudioWorklet) later; **defer computer use** to disposable VMs with mandatory visual watch indicator; **reject unconfirmed agent-installed JS plugins forever**.

### Stage 4 — Dominate Amp & Grok Build (Orbs & Enterprise Cloud)
- Implement remote `WorkspaceRuntime` + outbound-only `/worker` frames (zero inbound ports), persist `PriorityClass` before enabling unattended Chores, add `CallerContext` → RBAC + scoped replay cursors, and offer hosted Orbs / team seats / policy / SIEM audit.
- **Open architecture decision (undecided):** The Stage 3 and Stage 4 cloud-agent and Orb VM architecture — including VM/isolation topology and whether or how it integrates with **Gantry** — remains open and undecided. Do not commit to `oap.runner.v2` or build a second hypervisor yet.
- **Kill gate:** Reproducible evidence, `< 10s` warm Orb resume, negative cross-tenant isolation test, zero leaked secrets/canaries, clean CBOM.

---

## 5. T3 Code Full-Replacement Matrix & Surfaces (Web App + Local Desktop App)

### Delivery Surfaces
- **Web App + Installable PWA (`web/`):** Solid 2.0 + Vite 8 assets embedded directly in the `oap` binary (`oap up` starts the daemon and opens the browser immediately). Ships a shell-only PWA (`manifest.webmanifest` + `sw.js`, zero cached transcript data) with safe-area/keyboard insets, `(pointer: coarse)` hit targets, and CSS Viewport Segments hinge-aware layouts for phones, tablets, foldables, and iPhone Duo over Tailscale/LAN in Stage 1 and over PQ `oap-pair` E2EE relay in Stage 3. An optional static hosted thin web shell (`app.<domain>`) can connect directly to a user's `oap server` with zero source code or API keys stored on hosted servers.
- **Local Desktop App (`apps/desktop` — thin Tauri 2 shell, `< 40 MB`):** Shipped on disk in **Wave 3d** to auto-start the bundled `oap server` with native window chrome, menu/tray, and OS notifications across macOS, Windows, and Linux — replacing T3's ~250 MB Electron desktop app.
- **Native Mobile Apps (`apps/desktop` Tauri 2 `ios` + `android` targets — Phones, Tablets, Foldables / iPhone Duo):** First-class delivery surface on disk from **Wave 3d** wrapping the same Solid 2.0 cockpit with adaptive 1/2/3-pane + CSS Viewport Segments hinge-aware layouts (zero interactive controls crossing the fold), `oap://` deep links, background-resume state flushing, Tailscale/LAN cookie auth in Stage 1, and PQ `oap-pair` E2EE relay + native APNs/FCM push in Stage 3.
- **Public Marketing / Docs Website (optional, separate):** Astro on Cloudflare Workers — distinct from the interactive web app itself, **held until Stage 1 passes T3 parity**.

### Feature-by-Feature Parity vs T3 Code

| T3 Code Capability | OAP v2 Target (Stage 1 / Wave 3) | Notes |
|---|---|---|
| **Local desktop app + web app + native mobile** | `apps/desktop` (Tauri 2 desktop + `ios`/`android` targets, Wave 3d) + embedded `web/` PWA (Wave 3c) + optional thin hosted shell (`app.<domain>`) | Native desktop `< 40 MB` vs Electron; phones, tablets, foldables & iPhone Duo via CSS Viewport Segments; zero source/keys on hosted shell |
| **BYOS stock CLIs** (`claude`, `codex`, `opencode`, `agy`, `pi`) | Open `HarnessId` descriptor (Wave 3b) with user's real login, skills, hooks, and MCP | One-time digest-keyed trust grant replaces `--bare`/hard block |
| **Custom ACP agents & open-weight models** | User-defined ACP agent binary descriptors in `HarnessId` registry (Wave 3b) + Pi/OpenCode open-model support in Stage 1, promoted into `NativeHarness` in Stage 2 | Configured models & declared descriptor capabilities with probed binary availability/version; local servers (Ollama, llama.cpp) and routers (OpenRouter) used via Pi/OpenCode/compatible agents |
| **Queue & "Saved for later" prompt parking** *(planned follow-up)* | Ordered `Queued Messages` plus planned durable per-thread **"Saved for later" parking shelf** | Addresses the Antigravity / Ember Bots queue pain point (`@em_tbh`, `2137293566024307020`): hold off/pause thoughts without deleting, reorder/edit, promote when ready |
| **Persistent threads & resume** | Persisted `(harness_id, native_session_id)` across interrupt, restart, and Plan→Build (Wave 3b) | Plus **"Open in terminal"** on the exact same native session ID via PTY |
| **Mid-thread cross-provider handoffs** | `session.handoff_draft` **promoted into Stage 1** (Wave 3c) | Editable brief showing omitted context & changed files |
| **Isolated Git worktrees per thread** | `workspace.create` wired directly in new-thread flow (Wave 3c) | Parallel threads without stash/branch collisions |
| **Diffs, checkpoints, revert, fork, 1-click PR** | Hidden-ref checkpoints + `--diff-merges=remerge` turn diffs + fork/revert/commit/open PR + durable review comments (Wave 3c) | Excludes upstream merge/pull noise |
| **Integrated real terminal** | `PtyDrawer` (`@xterm/xterm 6.0.0`, paste `\x1b` + CSP fixed, Wave 3c) | Shared between shell commands & "Open in terminal" |
| **Remote mobile / cross-device access** | Stage 1: Tailscale + `HttpOnly` cookie auth + "needs you" notifications; Stage 3: PQ `oap-pair` E2EE relay (`X25519MLKEM768`) | Cross-client approval dismissal; zero URL query tokens |
| **Search / history / import / guidance** | Wave 4 (Option B): `session.find`, `session.read`, `session.import`, `session.attach`, `guidance.inspect`, optional `git.restack` | Phase 2 RPCs built in `85c9b9e`; `session.attach` and `git.list_commits` added in Wave 4 (`8f4a44e`) |

---

### Immediate Artifacts Preserved / Cleaned
- Critiques: `b3-opus-critique.md`, `b3-astra-critique.md`, `spike-subagent-brief.md` (in conversation scratch dir).
- Media & tweet JSONs: `scratch/x_posts/` (metadata + `ty_1.jpg`, `ty_2.jpg`).
- Cloned reference repos + large MP4s in `/var/tmp/oap-spikes/` cleaned up once synthesis landed.
