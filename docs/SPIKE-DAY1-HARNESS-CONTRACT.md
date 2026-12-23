# Spike Day 1 — Harness Protocol Audit and Narrow Craft Contract

- **Status:** Day 1 complete (feeds Days 2–4 prototype)
- **Related docs:** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [SPIKE-AGENTIC-CRAFT.md](SPIKE-AGENTIC-CRAFT.md)

All observations below were collected locally on Fedora 44 with zero paid LLM API calls, zero real credentials, and local loopback HTTP/stdio probes only.

## 1. Empirical workstation protocol audit

| Harness / Protocol | Local version | Streaming I/O protocol | Session ID / resume / fork | Sandbox & credential isolation flags | Observed proxy / shim compatibility |
| --- | --- | --- | --- | --- | --- |
| Claude Code (`claude`) | `2.1.353` | Bidirectional NDJSON via `--bare -p --input-format stream-json --output-format stream-json --verbose` (`--include-partial-messages` optional) | `--session-id <uuid>`, `--resume <id>`, `--fork-session`, `--no-session-persistence` | `--bare` skips settings/installed-plugin hooks, LSP, plugin sync, keychain, auto-memory, and `CLAUDE.md` discovery (built-in features and managed org plugin hooks remain active); `--strict-mcp-config` ignores repo `.mcp.json` | Verified loopback: sends `POST /v1/messages?beta=true` with `x-api-key` + `anthropic-version: 2023-06-01` using `ANTHROPIC_BASE_URL` + `ANTHROPIC_API_KEY` (already supported by `internal/proxy/shim.go` and `NewAnthropicProvider`) |
| Codex CLI (`codex`) | `0.179.0` | `codex exec --json` (JSONL per turn) and `codex app-server --listen stdio://` (bidirectional JSON-RPC-like NDJSON; 110 client requests, 88 server notifications, 10 server requests) | `codex exec resume <id>`, `codex exec fork <id>`; `app-server`: `thread/start`, `thread/resume`, `thread/fork`, `thread/revert`, `turn/start`, `turn/steer`, `turn/interrupt` | `--ignore-user-config`, `--ignore-rules`, `--ephemeral`, `-s read-only\|workspace-write\|danger-full-access` | **Critical gap caught:** ignores `OPENAI_BASE_URL` and `OPENAI_API_KEY` by default; requires `CODEX_API_KEY`, attempts `wss://api.openai.com/v1/responses` and `https://chatgpt.com/backend-api/codex/models?client_version=0.179.0` |
| OpenCode (`opencode`) | `2.6.4` | Native ACP server via `opencode acp` (JSON-RPC 2.0 NDJSON over stdio); also `opencode run --standalone --format json` | ACP `loadSession: true`, `sessionCapabilities: {additionalDirectories, close, delete, fork, list, resume}`; CLI `--session`, `--fork`, `--continue` | `--standalone` avoids shared background service; isolated `XDG_DATA_HOME`/`XDG_CONFIG_HOME` | ACP advertises `mcpCapabilities: {http: true, sse: false}`, `promptCapabilities: {embeddedContext: true, image: true}`, and `_meta.steering.supported: true` |
| `oap` built-in `acp` | `v0.5.0` | JSON-RPC 2.0 NDJSON over stdio (`internal/harness/acp.go`) | Calls `initialize` + `session/new` only; no `session/load` or resume | Runs inside `sandbox.Runner` with `SecretBackstop` + `Canary` scanning and host proxy/shim env | Existing `Adapter` streams `session/update` notifications and supports follow-up `session/prompt`, but returns `-32601` for server-initiated requests |

### Key empirical probe details

- **Claude Code (`claude 2.1.353`)**:
  - Against a minimal local loopback SSE `/v1/messages` stub (`ANTHROPIC_BASE_URL=http://127.0.0.1:<port>`, `ANTHROPIC_API_KEY=oap-dummy-placeholder-key`), `claude` exited `0` and emitted exactly three top-level NDJSON events:
    1. `{"type":"system","subtype":"init",...}` containing `session_id`, `model`, `cwd`, `tools`, `mcp_servers`, `permissionMode`, `apiKeySource`, `sandbox_enabled`, and `claude_code_version`.
    2. `{"type":"assistant",...}` containing `message`, `parent_tool_use_id`, `session_id`, `uuid`, and `timestamp`.
    3. `{"type":"result","subtype":"success",...}` containing `session_id`, `result`, `num_turns`, `is_error`, `stop_reason`, `terminal_reason`, `permission_denials`, `usage`, `modelUsage`, `total_cost_usd`, `duration_ms`, and `duration_api_ms`.
  - **Quirk observed:** passing `--bare --permission-prompts none` reported `permissionMode: "bypassPermissions"` in `system/init`. Inside offline Docker (`--network none`) that is acceptable when opted in explicitly, while host-direct runs must explicitly pass `--permission-mode` (for example, `acceptEdits` or `manual`) rather than relying on `--permission-prompts none`.
  - **Quirk observed:** HTTP `401` triggered 5 retries within 10 seconds before failing. Host proxy auth errors should fail promptly or emit clear audit diagnostics.

- **Codex CLI (`codex 0.179.0`)**:
  - Without `CODEX_API_KEY`, `codex exec --json --ignore-user-config --ignore-rules --ephemeral` failed immediately with `Not logged in. Run codex login or set CODEX_API_KEY.` (it ignored `OPENAI_API_KEY`).
  - Even with `OPENAI_BASE_URL` and `CODEX_API_KEY` set, `codex exec --json` ignored `OPENAI_BASE_URL` and attempted WebSocket `wss://api.openai.com/v1/responses` plus `GET https://chatgpt.com/backend-api/codex/models?client_version=0.179.0`, emitting JSONL events `thread.started`, `item.completed` (warning item), `turn.started`, and `error`.
  - **Implication for `oap shim` / `oap proxy`:** `internal/proxy/providers_builtin.go` already allowlists HTTP `POST /v1/responses` (and parses Responses API usage), so credential-free Codex routing does **not** lack HTTP `/v1/responses` allowlisting. What is missing is adding `CODEX_API_KEY` to `BuildChildEnv` in `internal/proxy/shim.go`, configuring an explicit Codex provider base URL (`wire_api = "responses"` via `-c` or `config.toml`), adding WebSocket `/v1/responses` upgrade forwarding (or forcing HTTP transport), and disabling or stubbing remote model-catalog refresh.
  - `codex app-server --listen stdio://` responded cleanly with zero network traffic to `initialize`:
    - Response: `{"id":1,"result":{"userAgent":"...","codexHome":"...","platformFamily":"unix","platformOs":"linux"}}`
    - Notification: `{"method":"remoteControl/status/changed","params":{...},"emittedAtMs":...}`
    - **Quirk observed:** `app-server` omits the `"jsonrpc":"2.0"` envelope field on responses and notifications, so any Go parser for `codex app-server` must dispatch on `id`/`method` rather than requiring `jsonrpc == "2.0"`.
  - Generated schema highlights: `ClientRequest` includes `thread/start`, `thread/resume`, `thread/fork`, `thread/revert`, `thread/turns/list`, `thread/items/list`, `turn/start`, `turn/steer`, and `turn/interrupt`; `ServerNotification` includes `thread/started`, `thread/tokenUsage/updated`, `turn/started`, `turn/completed`, `turn/diff/updated`, `turn/plan/updated`, `item/started`, `item/agentMessage/delta`, `item/commandExecution/outputDelta`, `item/fileChange/patchUpdated`, and `item/completed`; `ServerRequest` includes `item/commandExecution/requestApproval`, `item/fileChange/requestApproval`, `item/permissions/requestApproval`, `item/tool/call`, and `item/tool/requestUserInput`.

- **OpenCode (`opencode 2.6.4`)**:
  - Keeping stdin open during `opencode acp` returned a full ACP `initialize` response: `protocolVersion: 1`, `agentInfo: {name: "OpenCode", version: "2.6.4"}`, `agentCapabilities.loadSession: true`, `sessionCapabilities: {additionalDirectories, close, delete, fork, list, resume}`, `mcpCapabilities: {http: true, sse: false}`, `promptCapabilities: {embeddedContext: true, image: true}`, and `_meta.steering.supported: true`.
  - Note: closing stdin immediately after writing `initialize` caused `opencode acp` to exit before emitting its reply; ACP adapters must keep stdin open across RPC exchanges (as `internal/harness/acp.go` already does).

### Audit of `internal/harness/acp.go` gaps

1. **No `session/load` or resume:** `Start` always invokes `session/new` in `internal/harness/acp.go`. Resuming an ACP session requires checking `initialize` `agentCapabilities.loadSession` and calling `session/load` when resuming a recorded `NativeSessionID`.
2. **Hardcoded `cwd: "."` and `clientInfo.version: "0.2.0"`** in `Start` (`internal/harness/acp.go`): should reflect the actual workspace path and build version.
3. **No structured turn completion or diff/tool normalization:** `session/update` notifications are mapped loosely without emitting `turn.completed`, structured `tool.call`/`tool.result`, or `permission.requested`/`permission.resolved` events.
4. **Server-initiated requests return `-32601` unconditionally** in the `readACPLines` callback inside `Start` (`internal/harness/acp.go`): permission requests (`session/request_permission`) cannot yet be mediated via interactive user prompts or explicit policy rules.

## 2. Primary prototype harness selection (Days 2–4)

- **Primary real-world harness:** `claude` (`--bare -p --input-format stream-json --output-format stream-json --verbose`) — cleanest already-compatible loopback proxy path (`POST /v1/messages` with `x-api-key`), explicit `--bare` + `--strict-mcp-config` isolation, rich `result` telemetry (`usage`, `total_cost_usd`, `permission_denials`, `session_id`), and native bidirectional streaming.
- **Secondary protocol-standard and deterministic CI harness:** upgraded `acp` adapter — drives `opencode acp` natively (taking advantage of `loadSession`, `session/resume`, `session/fork`, and `_meta.steering`) and drives zero-cost mock ACP servers in CI without paid APIs.
- **Third validation harness (post-spike / M10):** `codex` (`codex app-server --listen stdio://` preferred over turn-per-process `codex exec --json` for live `turn/steer` and `turn/interrupt`, once `oap shim` adds `CODEX_API_KEY`, explicit provider `base_url` config, and WebSocket `/v1/responses` handling or forced HTTP transport on top of the existing `POST /v1/responses` allowlist).

## 3. Draft narrow session and harness adapter contract

Preserve the existing `harness.Adapter` interface untouched for `oap run`, `oap worker`, and `oap bench`. Add a narrow, composable Craft session contract respecting the enforced `tools/archcheck` layer DAG: `internal/harness` (plus `internal/sandbox`) and `internal/store` independently depend on `internal/domain` and `internal/security` and never import each other; orchestration wiring lives above both (for example, `cmd/oap` or `internal/control`). Zero new `go.mod` direct dependencies.

### Pure domain value types (`internal/domain/craft.go`)

```go
// CraftSessionID mirrors the validated RunID refinement pattern in internal/domain/refined.go.
type CraftSessionID struct {
    value string
}

func NewCraftSessionID(raw string) (CraftSessionID, error) // validates safe entity ID
func (id CraftSessionID) String() string

type CraftState string // active | paused | awaiting_verify | completed | failed | blocked | cancelled

type CraftSession struct {
    ID              CraftSessionID
    Repo            string
    BaseCommit      string
    Harness         string // "claude" | "acp" | "codex" | "exec"
    NativeSessionID string // local accelerator only; never sole source of truth
    State           CraftState
    VerifyCommand   string
    TurnCount       int
    LastRunID       RunID  // latest checkpoint backing runs(id)
    LastDiffSHA256  string
    Usage           UsageSummary
    CreatedAt       time.Time
    UpdatedAt       time.Time
}

type CraftTurn struct {
    SessionID      CraftSessionID
    TurnIndex      int
    RunID          RunID  // backs unified events/diffs rows for this turn
    Role           string // "user" | "verify_feedback" | "review_feedback"
    PromptDigest   string
    DiffSHA256     string
    VerifyExitCode *int
    VerifySummary  string
    Status         string // "running" | "succeeded" | "failed" | "blocked" | "interrupted" | "stagnant"
    StartedAt      time.Time
    FinishedAt     time.Time
}
```

Normalized `domain.Event` types (backward-compatible with `oap logs` and the embedded viewer):

- `turn.started`, `turn.completed`
- `agent.delta`, `agent.message`
- `tool.call`, `tool.result`
- `permission.requested`, `permission.resolved`
- `verify.started`, `verify.finished`, `verify.feedback`
- `security.redacted`, `security.blocked` (unchanged)

### Narrow harness adapter interface (`internal/harness`)

```go
// CraftHarness discovers availability and opens resumable multi-turn sessions.
type CraftHarness interface {
    Name() string
    Detect(ctx context.Context) (HarnessInfo, error)
    Open(ctx context.Context, cfg CraftOpenConfig) (CraftSessionHandle, error)
}

// CraftSessionHandle drives one active local or sandboxed multi-turn session.
type CraftSessionHandle interface {
    NativeSessionID() string
    RunTurn(ctx context.Context, input TurnInput) (TurnResult, error)
    Interrupt(ctx context.Context) error
    Events() <-chan domain.Event
    Close(ctx context.Context) error
}
```

Both persistent-process harnesses (`claude` `stream-json`, `opencode acp`, `codex app-server`) and turn-per-process harnesses (`codex exec` + `codex exec resume`, `exec` wrapper loops) fit cleanly behind `CraftSessionHandle` without leaking protocol-specific envelopes outside `internal/harness`.

### Outer closed-loop verify-and-repair flow

1. User runs `oap craft "<goal>"` (auto-detects repo root, `BaseCommit`, available harness, and default verify command such as `./scripts/test-fast` when present — zero YAML required).
2. `CraftSessionHandle.RunTurn` streams normalized events through `SecretBackstop` and `Canary` guards.
3. Host extracts candidate diff and captures the pre-verification integrity snapshot via `sandbox.ExtractDiffAndCaptureVerifyIntegrity` (never running host `git` on untrusted `WorkDir/.git`). Only runners implementing `sandbox.Quiescer` (currently `DockerRunner`) freeze concurrent writers inside extraction, and even `DockerRunner` unpauses when extraction returns while `extractSnapshotDiffWithVerifyState` removes its temporary `stageDir` before returning. Therefore, on **all** runners, persistent-process harnesses must maintain writer exclusion continuously across diff extraction **and** cloning the verification copy (or derive the verification copy from the same immutable snapshot before unpausing/discarding `stageDir`). Security violations mark the turn/session `blocked`, fail closed, and abort before checkpointing or repair feedback.
4. Decide whether to verify:
   - **If the diff changed (or verify was explicitly requested)**, execute verification and post-verification checks in strict order:
     - Run verification under the configured runner (`--network none` on Docker) against a disposable copy of the candidate workspace (or directly against the candidate workspace, keeping it unmodified until post-verification checks finish), scanning verify stdout/stderr with both `SecretBackstop` and `Canary`. `Canary` leaks always fail closed as `blocked`. For ordinary `SecretBackstop` hits in verify output, unattended Chore mode blocks unconditionally (matching `internal/control/worker.go`), while interactive Craft mode records `security.redacted` and omits/redacts matching lines without automatically aborting the run (matching `cmd/oap/run.go`) and never forwards raw secret matches into `verify_feedback`.
     - Always run `sandbox.VerifyPostVerifyWorkspace` against that exact verification workspace **before** disposing of the copy or restoring the pre-verification workspace (checking workspace hygiene even after failed verify, and checking mutations when verify succeeded).
     - On any security/policy violation, mark the turn/session `blocked`, fail closed, discard the candidate patch, and abort before repair feedback or checkpointing.
     - Only after post-verification checks pass (or on a non-security verify failure whose hygiene check passed), dispose of the verification copy or restore the exact pre-verification workspace before dispatching any subsequent turn, so build artifacts or failed-verify edits never leak into later diffs or defeat stagnation detection.
   - **Else, if the diff is unchanged after a previously failed turn**, pause immediately as stagnant rather than skipping verify or looping again.
5. On verify failure (after post-verify workspace hygiene and output security checks pass):
   - Compute `fingerprint = sha256(diffSHA256 + "\n" + normalizedVerifyFailure)`.
   - If the fingerprint matches a prior failed turn (stagnation detected), pause cleanly and surface actionable diagnostics to the engineer instead of looping blindly.
   - Otherwise, redact/omit any `SecretBackstop`-flagged lines (detector via `Scan`/`HasSecret`/`Check`, noting `worker.go` blocks ordinary hits in Chore mode while `run.go` redacts and continues in Craft mode), confirm zero `Canary` hits (failing closed as `blocked` on any canary leak), summarize concisely, and dispatch a `verify_feedback` turn automatically (bounded in Chore mode; user-steerable and interruptible in Craft mode).
6. Optional post-verify cross-model review hook feeds findings back as a `review_feedback` turn before final handoff or `oap publish`.

### SQLite persistence and portable cross-host handoff

- Store `craft_sessions` and `craft_turns` in a future SQLite schema migration (`user_version = 7`). Because existing `events` references `runs(id)` and `diffs` is keyed by `run_id` (one diff per run), each `CraftTurn` maps to a backing `runs(id)` row (`craft_turns.run_id REFERENCES runs(id)`) — preserving unified transcripts and one verified diff per turn — while `craft_sessions` tracks the session's latest checkpoint `run_id` (or `craft_turn_diffs` keyed by `(session_id, turn_index)` if turn snapshots are decoupled from `runs`). Update `SQLiteStore.Prune` so `active`, `paused`, and `awaiting_verify` Craft sessions strictly protect their backing `runs`, `events`, and checkpoint diff blobs from pruning.
- Treat `NativeSessionID` strictly as a **local fast-path accelerator** for zero-overhead `claude --resume` / `opencode` `session/load` / `codex thread/resume` on the same host.
- Treat the `oap`-owned checkpoint (`BaseCommit`, latest verified diff, condensed turn summaries, verification evidence, and explicit decisions) as the **portable cross-host source of truth**. When resuming on a different machine or handing off to an outbound `oap worker`, `oap` opens a fresh native session seeded with the portable checkpoint and snapshot patch.

## 4. Open questions to verify during Day 2 implementation

- Confirm exact `claude --permission-mode` behavior under `--bare -p --input-format stream-json` so host-direct sessions never silently escalate to `bypassPermissions`.
- Measure `claude` multi-turn latency on a persistent `stream-json` process versus spawning per turn with `--resume`.
- Validate `opencode acp` `session/load` + `session/prompt` round-trip using a local loopback provider stub (zero external API calls).
- Confirm `internal/proxy/shim.go` and Codex config changes needed so `codex` routes strictly through `oap proxy` (`CODEX_API_KEY`, explicit provider base URL, WebSocket `/v1/responses` handling or forced HTTP over the existing `POST /v1/responses` allowlist, and disabling remote model-list fetches) before adding Codex to M10.
- Verify how `oap craft` terminal output handles live streaming, `Ctrl+C` turn interrupt (without killing the session), and clean diff summaries.

## 5. Addendum — `pi --mode rpc`, `freehand acp`, and `#105` Host-Brain / Sandbox-Hands Baseline

The M10 implementation (`#104`) extends the Day 1 harness contract with two additional Tier-1 protocol targets and locks the interface boundary for the upcoming `#105` native reference engine:

### 5.1 Pi (`pi --mode rpc`)

- **Wire framing:** Strict LF-only (`0x0A`) JSONL over stdin/stdout. Unlike JavaScript or Unicode-aware line splitters, the Go adapter (`internal/harness/pi.go`) reads via `bufio.Reader.ReadSlice('\n')` so literal UTF-8 `U+2028` (Line Separator) and `U+2029` (Paragraph Separator) characters embedded inside model outputs or code snippets stay intact inside a single JSONL frame.
- **Control mapping:** `CraftSessionHandle` maps `RunTurn` → `{"type":"prompt"}`, `Steer` → `{"type":"steer"}`, `Queue` → `{"type":"follow_up"}`, `Interrupt` → `{"type":"abort"}`, and turn completion on `agent_settled` (with `agent_end` fallback), while scanning every line with `SecretBackstop` and `Canary`.
- **Non-destructive `ContextEdit`:** OAP adopts Pi v1.11's branch-relative `ContextEdit` semantics directly in host SQLite (`craft_entries` schema v8, `kind="context_edit"` with `context_edit_target_id`). Raw persisted rows are strictly append-only and never mutated; `GetCraftBranch` computes branch-relative `omit`/`replace` projections on read without altering sibling branches or audit history (proved in `formal/smt/craft_session.smt2`).

### 5.2 FreeHand (`freehand acp`) and Upgraded ACP (`opencode`, `copilot`, `agy`)

- `internal/harness/acp.go` and `internal/harness/acp_craft.go` upgrade ACP with:
  1. **Real workspace `cwd`** (replacing hardcoded `"."`),
  2. **Optional `session/load` resume** when `initialize` advertises `agentCapabilities.loadSession: true` (falling back cleanly to `session/new` otherwise),
  3. **Mid-turn steering** via `_meta.steering: true` when advertised, and
  4. **Explicit host permission mediation** (`session/request_permission` routed through `CraftOpenConfig.OnPermission`, deterministic `PreToolUse` `exit 2` hooks, and fail-closed read-only enforcement).
- Because FreeHand (`freehand acp`) ships without built-in sandbox permissions or host approval gates, running it through `ACPCraftHarness` + Mode B (`Vault Sandbox` `--network none` + `oap proxy`) restores OS-level containment, host-extracted diffs, and fail-closed permission mediation without adding prompt bloat.

### 5.3 `#105` Host-Brain / Sandbox-Hands Baseline Interface

Issue `#105` (`internal/nativeagent`, `--harness native`) plugs directly into the exact same `harness.CraftHarness` / `harness.CraftSessionHandle` contract and SQLite v8 `craft_sessions` / `craft_entries` / `craft_checkpoints` schema shipped in `#104`:

- **Host brain (trusted Go binary):** Owns provider HTTP clients (via `internal/proxy` + `SecretBackstop` + `Canary`), dual capability-aware profiles (`frontier` 2-tool `bash` + `context_edit` vs. `assisted` 4-tool + threshold compaction), live cost/cache metering, and append-only `context_edit` entries in host SQLite.
- **Sandbox hands (`oap-execd` inside existing static `oap shim`):** Executes shell commands and deferred `oap-mcp search|call` strictly inside the `--network none` container with zero Node/Python container dependencies and zero API keys crossing the sandbox boundary.
- **Empirical gate:** Because `--harness native` implements `harness.CraftHarness`, `oap bench` compares it head-to-head against BYO `claude`, `codex`, `pi`, and `acp` (`opencode`/`freehand acp`) under identical `BaseCommit`, offline verification, and ProofRig `PR-01..03` held-out fault suites.
