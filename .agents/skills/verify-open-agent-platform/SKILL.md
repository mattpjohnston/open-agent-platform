---
name: verify-open-agent-platform
description: "Run and verify Open Agent Platform (oap) locally across its real user surfaces — the static Go CLI, host UDS inference/MCP proxy and shim, self-hosted HTTP/SSE/WebSocket control server, outbound-only worker, and embedded Solid 2.0 coding cockpit — using a local fake model/MCP backend, disposable fixture git repos, and isolated temporary run directories. Reach for this skill after any change to CLI commands, proxy/MCP mediation, craft verify-and-repair, fleet control/gates, benchmark replay, or the embedded cockpit web UI to prove end-to-end behavior with preserved evidence."
---

# Verify Open Agent Platform

This skill runs the real `oap` binary locally against a self-contained local fake model/MCP backend, synthetic run-scoped tokens, disposable local git fixture repositories, and an isolated temporary SQLite state directory — without touching `~/.oap`, real LLM API keys, external MCP servers, GitHub accounts, or remote hosts.

All repeated lifecycle, assertion, browser, and evidence steps live in one executable helper:

```bash
VERIFY=.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform
```

## Launch

Before launching, make sure the static `oap` binary is built and fresh (and rebuild embedded web assets with `./scripts/build-web` first if `web/` changed). The helper refuses a missing or stale `./oap` binary, refuses a stale `internal/ui/dist/` bundle, refuses a non-empty `--run-dir`, and refuses occupied ports:

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o ./oap ./cmd/oap
```

Pick a fresh, nonexistent run directory under `/tmp` and launch the isolated local stack (fake model/MCP HTTP+SSE backend, host UDS `oap proxy`, self-hosted `oap server` with embedded Solid 2.0 cockpit, and outbound-only `oap worker` with `--runner direct`):

```bash
RUN_DIR="/tmp/oap-verify-$(date +%s)-$$"
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform launch --run-dir "$RUN_DIR"
```

What `launch` guarantees:

- Refuses any non-empty `--run-dir`.
- Refuses a missing or stale `./oap` binary or `internal/ui/dist/` web bundle.
- Allocates free localhost TCP ports (or validates explicit `--server-port` / `--mock-port` are free and distinct) and creates disposable fixture git repos (`demo-repo`, `demo-repo-b`) plus `oap.yaml` and `variants.yaml` inside `$RUN_DIR/scratch/`.
- Writes `$RUN_DIR/state.json` atomically **before** waiting for readiness, recording exact PIDs, PGIDs, `/proc/<pid>/stat` start ticks, binary SHA-256, and an isolated `agent-browser` session ID.
- Waits until the fake model backend answers `GET /health`, `oap proxy` binds its UDS socket, `oap server` answers authenticated `GET /api/v1/health` (`status == "ok"`) and serves `Open Agent Platform` on `GET /`, `oap worker` registers online (`workers_online >= 1`) while holding **zero** listening TCP ports, and listening ports are owned by this run's process groups via `/proc/net/tcp{,6}` + `/proc/<pid>/fd`.
- Stops only the processes it started if startup fails or receives `SIGINT`/`SIGTERM`.

Isolation note: two runs can execute side by side as long as each uses a distinct `--run-dir` (and distinct ports when passing explicit `--server-port` / `--mock-port`). Never drive an instance not started by the current `--run-dir`. On shared hosts, run heavy builds or full repo test suites through `bg-compute` when available.

## Doctor

Run this check before driving features and whenever anything looks off:

```bash
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform doctor --run-dir "$RUN_DIR"
```

`doctor` leaves the run and your checkout unchanged. If file dates suggest the web bundle is stale, it rebuilds the bundle in a temporary folder to compare, then deletes that. It exits `0` only when all fourteen invariants pass:

- `build_fresh` and `build_sha_matches` (`./oap` and `internal/ui/dist/` are fresh and match the launched binary SHA-256)
- `mock_alive`, `mock_port_owned`, and `mock_health_ok`
- `proxy_alive` and `proxy_sock_exists`
- `server_alive`, `server_port_owned`, `server_health_ok`, and `ui_root_ok`
- `worker_alive`, `worker_online`, and `worker_zero_listen_ports` (outbound-only worker invariant)

## Drive

Read the maintained feature map in [`features/README.md`](./features/README.md) first, then run the matching feature recipe literally:

- **CLI (`./oap`):** drive with `verify-open-agent-platform cli --run-dir "$RUN_DIR" ... -- <oap args...>`. Supports run placeholders (`{server_url}`, `{state_dir}`, `{proxy_sock}`, `{oap_yaml}`, `{variants_yaml}`, `{repo_a}`, `{repo_b}`, `{proxy_audit}`, `{op_token_env}`, `{metrics_token_env}`, `{self_exe}`) and saved-JSON references (`@$RUN_DIR/scratch/file.json:dot.path`), plus `--expect-exit`, `--assert`, `--assert-stdout-contains`, `--assert-file-equals`, `--assert-file-not-contains`, `--save-stdout`, and `--extract`.
- **Control Plane HTTP API (`/api/v1/*`, `/metrics`, webhooks):** drive with `verify-open-agent-platform api --run-dir "$RUN_DIR" <METHOD> <path> ...`. Supports `--auth operator|metrics|none`, `--hmac-github`, `--wait-until` for async run completion, `--assert-no-secret-in-db` for zero-persistence verification against SQLite files on disk, and `--expect-status` / `--assert`.
- **Embedded Solid 2.0 Cockpit UI (`oap server` `/`):** drive with `verify-open-agent-platform browser --run-dir "$RUN_DIR" <open|login|click|fill|select|press|reload|assert|snapshot|screenshot|close> ...`, which runs an isolated headless Chromium session via `agent-browser --session <run-session>`. Prefer accessible roles, labels, and `data-testid` handles over coordinates or DOM order.

## Evidence

Every captured proof artifact is stored under `$RUN_DIR/evidence/` and survives teardown:

- **CLI & API proofs:** JSON transcripts written via `--evidence <feature>/<name>.json` containing exact command or URL, exit code or HTTP status, SHA-256 digest, raw response payload, and every assertion checked.
- **Cockpit UI proofs:** ARIA accessibility trees (`browser snapshot --evidence <feature>/<name>.aria.txt`) and PNG screenshots (`browser screenshot --evidence <feature>/<name>.png`) showing Open Agent Platform identity and resulting UI state.

Proof standards:

- Exercise the real `oap` binary, real UDS proxy/shim, real `oap server`, real outbound `oap worker`, and real Chromium DOM — never internal Go test helpers or unit-test mocks.
- Assert the user action **and** the resulting state (and for mutations like craft sessions, gate approvals, schedules, secret prompts, or benchmark replays, confirm persistence or zero-persistence via a second read-only view or on-disk file inspection).
- Record any feature requiring external credentials, Docker images, OIDC providers, remote relays, or native desktop shells in that feature file's `Gotchas` as **not covered**.

## Cleanup

Always tear down after both passing and failed runs:

```bash
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform cleanup --run-dir "$RUN_DIR"
```

`cleanup`:

- Closes only the run's isolated `agent-browser` session (`browser_session` from `state.json`).
- Stops only the PIDs/PGIDs recorded in `state.json` (`worker`, `server`, `proxy`, `mock`) after verifying their `/proc/<pid>/stat` process group, session ID, and start ticks match (never kills by process name).
- Removes `$RUN_DIR/scratch/` (including fixture repos, temporary SQLite DB, and sockets) and `$RUN_DIR/state.json`.
- **Preserves `$RUN_DIR/evidence/`** and prints the exact preserved file list in JSON.

## Helpers

The single executable helper is [`.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform`](./scripts/verify-open-agent-platform) (Python 3 stdlib only, zero extra dependencies). Run `--help` on the root or any subcommand for full flags:

```bash
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform launch --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform doctor --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform cli --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform api --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform browser --help
.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform cleanup --help
```

Every subcommand prints structured JSON to stdout (`{"ok": true|false, ...}`) and exits `0` on success or non-zero with a clear error message on stderr on failure.
