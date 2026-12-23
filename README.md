# Open Agent Platform (`oap`)

Open Agent Platform runs coding agent harnesses inside credential-free sandboxes, routes model and host-allowlisted MCP traffic through a host-side Unix domain socket proxy, and coordinates fleet chores through outbound-only self-hosted workers and an embedded TypeScript session viewer with bundled Paper Mono (unreleased on this source checkout; latest release tarball is `v0.5.0`).

## Vision and roadmap

- [docs/VISION.md](docs/VISION.md) defines product direction, `v0.5.0` capabilities and gaps, product-family boundaries, and the six planned pillars.
- [docs/ROADMAP.md](docs/ROADMAP.md) tracks the `v0.6.0` through `v1.0.0` plan, pre-M10 continuity and viewer work, open issue triage, and preserved hard invariants.
- [docs/SPIKE-AGENTIC-CRAFT.md](docs/SPIKE-AGENTIC-CRAFT.md) holds the timeboxed spike charter, and [docs/SPIKE-DAY1-HARNESS-CONTRACT.md](docs/SPIKE-DAY1-HARNESS-CONTRACT.md) records the merged Day 1 contract.

## Install

Install with Homebrew (macOS and Linux, arm64 and x86-64) or the checksum-verified installer script.

```sh
brew tap mattpjohnston/tap
brew install mattpjohnston/tap/oap
```

```sh
curl -fsSL https://raw.githubusercontent.com/mattpjohnston/open-agent-platform/main/install.sh | sh
```

Or download the `v0.5.0` release tarball and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/mattpjohnston/open-agent-platform/releases), then verify checksums before installing. Note that `v0.5.0` does not yet include the unreleased `oap show` command, `oap logs --after-seq`, positional `oap steer <run-id> <message>`, updated `oap runs` columns, or bundled Paper Mono; build from source below to use those features.

On Linux (`ARCH=amd64` or `ARCH=arm64`):

```bash
VERSION=v0.5.0 ARCH=amd64 && \
  sha256sum -c --ignore-missing SHA256SUMS.txt && \
  tar -xzf "oap_${VERSION}_linux_${ARCH}.tar.gz" && \
  sudo mkdir -p /usr/local/bin && \
  sudo install -m 0755 "oap_${VERSION}_linux_${ARCH}/oap" /usr/local/bin/oap
```

On macOS (`ARCH=arm64` for Apple Silicon or `ARCH=amd64` for Intel; bundles the static Linux container shim expected by Docker Desktop):

```bash
VERSION=v0.5.0 ARCH=arm64 && \
  shasum -a 256 -c --ignore-missing SHA256SUMS.txt && \
  tar -xzf "oap_${VERSION}_darwin_${ARCH}.tar.gz" && \
  sudo mkdir -p /usr/local/bin && \
  sudo install -m 0755 "oap_${VERSION}_darwin_${ARCH}/oap" /usr/local/bin/oap && \
  mkdir -p "${HOME}/.oap/shims" && \
  install -m 0755 "oap_${VERSION}_darwin_${ARCH}/oap-linux-${ARCH}" "${HOME}/.oap/shims/oap-linux-${ARCH}"
```

To build this checkout from source (including unreleased continuity and viewer updates) or build deterministic multi-arch release tarballs on Linux with GNU `tar` and `sha256sum` using `./scripts/build-release <version>`:

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false ./cmd/oap

# On macOS, Docker runs also require the Linux container shim:
mkdir -p "${HOME}/.oap/shims" && \
  CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -o "${HOME}/.oap/shims/oap-linux-$(go env GOARCH)" ./cmd/oap
```

## Quick start (source build)

After building `./oap` from this checkout, run one self-contained command inside a snapshot Docker sandbox, verify the result, and inspect the recorded run, transcript, diff, and any pending gates.

```bash
# Check local Docker, SELinux, socket path, and SQLite readiness.
./oap doctor

# Run a command inside a snapshot sandbox with an offline verification check.
./oap run --repo . --runner docker --image python:3.13-slim --verify "test -s example.txt" -- sh -c 'echo hello > example.txt'

# List runs and inspect worker, runner, exit status, verification state, and pending gates.
./oap runs
./oap show <run-id>

# Read or follow the host-filtered transcript and inspect the host-extracted patch.
./oap logs <run-id>
./oap logs --after-seq 1 -f <run-id>
./oap diff <run-id>

# List pending gates for the run, then approve or reject one if required.
./oap gate list --run <run-id> --decision pending
# ./oap gate approve <gate-id>
# ./oap gate reject <gate-id>
```

For the self-hosted web viewer, start `./oap server` with a bearer token env var and open `http://127.0.0.1:8080/runs/<run-id>`.

```bash
export OAP_API_TOKEN="replace-with-a-random-token"
./oap server --listen 127.0.0.1:8080 --auth-token-env OAP_API_TOKEN
```

## Architecture overview

- `cmd/oap`: Cobra CLI entrypoint with `version`, `proxy`, `shim`, `run`, `runs`, `show` (unreleased), `logs`, `diff`, `gate`, `publish`, `server`, `worker`, `workers`, `cancel`, `schedule`, `spawn`, `steer`, `bench`, `doctor`, `db`, and global `--json`.
- `internal/domain`: Zero-I/O value types (`Run`, `RepoConfig`, `PacingBudget`, `PublishWindow`, `PublishIntent`, `Publication`, `VerifyEvidence`, `UsageSummary`, `SpawnPolicy`, `WorkerInfo`, `SteerMessage`, `CronSpec`, `Schedule`, `MCPServerSpec`, `Gate`, `AuditEntry`, `ProviderSpec`, `RunSnapshot`, `ScorerResult`, `BenchVariant`, `BenchReport`, `Principal`), lifecycle state machines, and refinement types.
- `internal/security`: Linear-time pure-Go RE2 `SecretBackstop` (`<50ms` 1 MB adversarial SLA), symlink-escape and honey-token canary egress checks, value-free boundary errors, runtime invariant checks (`CheckInvariant`), and append-only JSONL `AuditLog`.
- `internal/proxy`: Host UDS HTTP/SSE proxy (`anthropic`, `openai`, `gemini`, `openai-compat`), declarative YAML providers and `mcp_servers` via `oap.yaml`, host-mediated UDS MCP proxy (`.mcp.json` blocked by default), `oap.plugin.v1` external auth-signer plugins, unattended `--chore-mode` circuit breakers, read-only inference usage telemetry (`--provider-kinds`), and `oap shim`.
- `internal/store`: Pure-Go SQLite WAL persistence (`modernc.org/sqlite`, v6 schema), transactional lifecycle and publication/pacing reservation enforcement, cross-host publication receipt sync (`origin_publication_id`), indexed keyset pagination (`ListPublicationsPage`), durable OIDC session revocations and PKCE single-use replay protection, per-run `transcript.jsonl`, post-commit `diff.patch`, persisted A/B variant diffs, governance gates, schedules, steer messages, webhook delivery deduplication, online `0600` WAL backups, and safe retention pruning.
- `internal/sandbox`: Host-trusted snapshot worktrees, `.oap.yaml` loader, offline `--network none` Docker runner, `direct` runner, `oap.plugin.v1` `command` runner plugin, atomic pre-verify diff extraction with post-verify baseline/patch mutation guards, and Phase-1 `BaseRef`-pinned `VerifyPatch` sandbox execution.
- `internal/harness`: Streaming `exec` adapter and JSON-RPC 2.0 ACP (`acp`) adapter with host backstop redaction and canary abort.
- `internal/gate`: Deterministic diff path-scope guard (`allowed_paths`/`denied_paths`), `PacingBudget` backpressure, `publish_window` evaluator, and typed gate queue (`taste`, `accountability`, `meat_proxy`).
- `internal/scm`: `Publisher` interface (`git-local`, `github` for GitHub.com/GHES via host `GIT_ASKPASS`, `oap.plugin.v1` `command`), authoritative base-branch `.oap.yaml` split-credential publish pipeline, intent-bound publish approvals, crash-safe remote branch/PR reconciliation, imported-receipt handling, and immutable published-receipt validation.
- `internal/control`: Self-hosted `oap server` (HTTP/SSE/WebSocket control plane, `/api/v1/runs/{id}/snapshot`, `POST /api/v1/benchmarks` and variant diffs, `/api/v1/publications` cross-host receipt sync and keyset pagination, zero-dependency Prometheus `/metrics` with token-isolated `--metrics-token-env` scrape auth, per-run SSE finalization barriers, optional OIDC bearer JWT and browser PKCE `HttpOnly` session auth with Viewer vs Operator RBAC, deep-link return continuity, durable revocation, and OTLP GenAI spans), outbound-only `oap worker` (zero inbound ports, disconnect-resilient leases, exact in-flight steer window, `RunSnapshot` and usage reporting, automatic SELinux `spc_t` Docker proxy parity), two-lane `craft > chore` `PriorityQueue`, HMAC-SHA256 webhooks, `CronScheduler`, `--repos` fan-out, policy-gated `spawn`, and authenticated `steer` when API auth is enabled.
- `internal/auth`: Pure stdlib OIDC JWT/JWKS authentication (`RS256`/`ES256`/`EdDSA`), Viewer vs Operator OIDC RBAC group/subject mapping, browser OIDC Authorization Code + PKCE (`S256`) session cookie flow, and delegated GitHub App installation and OAuth refresh token exchange providers.
- `internal/telemetry`: Pure stdlib OpenTelemetry OTLP/HTTP `/v1/traces` GenAI run/bench span exporter scrubbed by `SecretBackstop` and `Canary`.
- `internal/bench`: Clean-room `BaseCommit`-pinned detached A/B replay engine and three-way (`PASS`/`AMBIGUOUS`/`FAIL`) `verify` and `oap.plugin.v1` external scorers with `accountability` gate routing.
- `internal/ui` and `web/`: Strict TypeScript session viewer with pure-TS ANSI stripping, stateful diff hunk classification, Unicode case-insensitive search, append-only transcript updates, action-specific pending gates, stale-data retention, `<noscript>` CLI guidance, and bundled self-hosted Paper Mono (`paper.woff2` and `OFL.txt`). Built via staged replacement (using atomic `mv -T --exchange` where supported) into `internal/ui/dist/` and embedded via `//go:embed` with `script-src 'self'` and `font-src 'self'` CSP (plus `-tags headless` fallback).
- `tools/`, `formal/smt/`, `evals/`: Embedded AST architecture/invariant checks (`archcheck`), AST refactors (`codemod`), AST mutation testing (`mutate`), Z3 SMT-LIB2 proofs (`verify-formal`), deterministic simulation replay (DST), native Go fuzzing, differential `git apply` tests, golden snapshots, and deterministic eval graders.
- `examples/ralph-loop` and `examples/plugins`: Stdlib-only Python 3 loop client over `oap shim` plus reference `oap.plugin.v1` external verifier (`oap-verify.py`), runner (`runner.py`), and HMAC auth-signer (`signer.py`) plugins.
- `deploy/`: Hardened non-root systemd unit templates (`oap-server.service`, `oap-worker.service`), reproducible `CGO_ENABLED=0` `Containerfile`, and production operator deployment guide.

## Developer checks

Install the repository git hooks once, then run the tiered verification commands:

```bash
./scripts/install-hooks          # configures git core.hooksPath=.githooks
./scripts/build-web              # staged rebuild of web/src TypeScript + Paper Mono (atomic exchange where supported)
./scripts/check-web-dist         # verifies checked-in internal/ui/dist matches a clean rebuild
./scripts/test-fast              # fast inner loop: archcheck, Z3, vet, -short tests (<10s)
./scripts/test                   # full 13-gate pre-push and CI check (race, lint, dist freshness, viewer tests, mutate >=85%, reproducible build, evals)
./scripts/test-deep              # native fuzzers, 200-seed DST replay, extended mutation sweep
./scripts/eval --deterministic   # verifies agent-judgment graders and negative controls
CGO_ENABLED=0 go build ./cmd/oap
```

Available developer tools:

- `go run ./tools/archcheck` enforces layer DAG, allowed `go.mod` deps, zero CGO, value-free boundary errors, dated `//nolint`, dead-export detection, and repo hygiene.
- `go run ./tools/codemod --list` runs the AST codemod engine (`--check` or `--apply`).
- `go run ./tools/mutate --gate --min-score 85` runs the parallel AST semantic mutation tester.
- `./scripts/verify-formal` proves core policy, lifecycle, diff-mode, governance, credential-isolation, and control-plane invariants with Z3.

## CLI commands

- `oap run`: Launch a sandboxed run (`--repo`, `--repos`, `--server`, `--runner docker|direct|command`, `--harness exec|acp`, `--image`, `--verify`, `--prompt`, `--chore-mode`, `--otlp-endpoint`) against a host UDS proxy or fleet control server, recording a reproducible git `BaseCommit` snapshot when `HEAD` exists and emitting local inference `usage` in `--json` output when available.
- `oap show` (unreleased): Summarize one local or remote (`--server`) run with worker, harness, runner, exit status, latest sequence cursor, `Changes` state, `Verification` state, pending governance gate commands, viewer deep link (when `--server` is set), and `--json` output.
- `oap bench`: Clean-room A/B replay across variants pinned to a snapshot `BaseCommit` (`replay`, `list`, and `show` support local `--state-dir` or remote `--server`/`--token-env`; `replay` adds `--repo` and `--allow-remote-prep-override`, scoring with three-way `PASS`/`AMBIGUOUS`/`FAIL` verdicts and accountability gates).
- `oap doctor`: Read-only preflight diagnostics for Docker, SELinux (`runcon`/`spc_t`), Unix socket path budgets, `oap.yaml`/`.oap.yaml` configs, SQLite health, and remote `oap server` `/api/v1/health` connectivity (`--require-docker`, `--config`, `--repo`, `--state-dir`, `--proxy-sock`, `--server`, `--token-env`, `--json`).
- `oap db`: Safe SQLite WAL maintenance (`status`, online `0600` `backup --to`, and lease/gate/publication-preserving `prune --older-than` with `--dry-run`; all accept `--state-dir` and `--json`).
- `oap server`: Start the self-hosted HTTP/SSE/WebSocket control plane, Prometheus `/metrics` endpoint, and embedded TypeScript session viewer (`--listen`, `--state-dir`, `--auth-token-env`, `--metrics-token-env`, `--oidc-issuer`/`--oidc-audience`/`--oidc-client-id`, `--oidc-viewer-group`/`--oidc-viewer-subject`, `--otlp-endpoint`, webhook secret envs, spawn bounds).
- `oap worker`: Connect outbound over WebSocket to `oap server` with zero inbound listening ports (`--server`, `--id`, `--label`, `--max-concurrent`, `--runner`, `--config`, `--proxy-sock`, `--provider-kinds`).
- `oap workers`: List online fleet workers, labels, and active run counts (`--server`, `--token-env`, `--json`).
- `oap cancel`: Cancel a queued or running control-plane run cleanly (`--server`, `--token-env`, `--json`).
- `oap schedule`: Manage and run recurring chore cron schedules (`add`, `list`, `remove`, `run-due`).
- `oap spawn`: Spawn a depth/fanout-bounded child run (pausing at an `accountability` Gate by default) under a parent run.
- `oap steer`: Deliver mid-run checkpoint guidance (`oap steer <run-id> <message>` positional form is unreleased; `--run`/`--message` flags work in `v0.5.0`) to an active control-plane run; reports accepted state until `steer.delivered` or `steer.failed` confirms the outcome.
- `oap runs`: List recorded local or remote (`--server`) runs (`WORKER` column and `-` for unset runner or non-terminal exit are unreleased; `--limit`, `--state-dir`, `--token-env`, `--json`).
- `oap logs`: Print or follow (`-f`) host-filtered event transcripts for a local or remote (`--server`) run (`--after-seq` and empty-terminal notices are unreleased; `--json` emits array or NDJSON when following).
- `oap diff`: Output the host-verified git patch produced by a local or remote (`--server`) run (fails closed for blocked runs).
- `oap gate`: Inspect and resolve human-attention governance gates (`list`, `approve`, `reject`, `stats` tracking `meat_proxy` infrastructure gaps).
- `oap publish`: Enforce monotonic base-branch `.oap.yaml` policy, intent-bound approvals when required, atomic chore pacing reservations, `publish_window` contracts, local verify diagnostics, and credential-free repo `verify` (`--verify-runner auto|docker|direct|command`; `docker` enforces `--network none`, `command` delegates isolation to the plugin, and `direct` runs on the host with a stripped environment), then push branch and open Draft PR via host-only credentials with crash-safe `status`/`resume` subcommands and host-pull remote parity with best-effort publication receipt sync back to `--server` (warns on sync failure without failing publication; `--server`, `--publisher git-local|github|command`, plus `--github-app-*` or `--github-oauth-*` delegated tokens).
- `oap version`: Print build version and target platform (`--json` supported).
- `oap proxy`: Start the host UDS inference and MCP proxy (`--sock`, `--upstream-sock`, `--provider-kinds`, `--config`, `--audit-log`, `--chore-mode`).
- `oap shim`: Bridge loopback HTTP/SSE (`--listen 127.0.0.1:<port>`) to the mounted UDS socket (`--sock`) and exec `-- <command...>`. Container deployments that run `oap shim` as PID 1 should launch with `--init` (or an equivalent init reaper) so terminated grandchild processes do not remain zombies.

## Repository configuration (`.oap.yaml`)

Optional `.oap.yaml` in a target repository configures sandbox and governance defaults:

```yaml
image: python:3.13-slim
harness: exec
verify: "pytest -q"
allowed_paths:
  - internal/**
denied_paths:
  - .github/**
pacing_budget:
  max_pending_per_human: 5
  max_outbound_per_channel_hour: 10
publish_window:
  timezone: America/Los_Angeles
  days: [mon, tue, wed, thu, fri]
  start: "09:00"
  end: "17:00"
```

## Security model

- Host credentials (LLM keys, Git tokens, MCP secrets) stay on the host; containers receive only `oap-placeholder-token`, and `oap server` stays push-credential-free via host-pull `oap publish --server`.
- Publish verification enforces monotonic policy anchored to the unpatched `baseCommit` `.oap.yaml` (local/CLI overlays can only tighten rules or add verify commands), runs Phase-1 setup only on the unpatched base tree, and requires `docker` (`--network none`) or a `command` runner plugin in Chore Mode with zero silent fallback to host `direct` (Craft Mode `auto` selects `direct` with a stripped environment when no image or Dockerfile is configured).
- Publish approvals (when required) are bound to a canonical `PublishIntent` SHA-256 digest (invalidating stale fresh-publish approvals if the target base advances, while `publish resume` pins the recorded `baseCommit`), Chore pacing uses atomic SQLite reservations, and OIDC browser revocations and PKCE single-use flows persist across restarts.
- Repository `.mcp.json` files are ignored and fail closed by default; only host-allowlisted `mcp_servers` are mediated over UDS.
- Outbound `oap worker` connects outward via WebSocket/HTTPS with zero inbound listening ports.
- Host proxies run under SELinux `spc_t` when launched for confined Docker sandboxes on enforcing Linux hosts.
- Craft Mode runs with zero duration, request, or spend limits and strictly preempts queued Chore jobs (`craft > chore`); `--chore-mode` enforces unattended circuit breakers (`max_duration`, `max_requests`, optional spend caps).
- Boundary errors never echo raw tokens, headers, secrets, or untrusted payloads.
- Workspace diffs and host-trusted integrity state are extracted atomically from host-trusted baseline git snapshots before `verify` runs (never invoking host `git` on untrusted `WorkDir/.git`), failing closed on escaping symlinks, secrets, canary leaks, `.mcp.json` files, or post-verify mutations to baseline-tracked or agent-patched files (ordinary new build/test artifacts remain permitted; mutation comparison runs after successful verification) across `oap run`, `oap worker`, and `oap bench`.
- Remote `oap bench replay --server` reconciles Docker preparation and verify config against the operator's local `base_commit` `.oap.yaml` and fails closed on discrepancies unless `--allow-remote-prep-override` is explicitly set.
- Viewer/Operator OIDC RBAC keeps viewer principals read-only across API and UI (mutating API routes fail closed with `403`, except `POST /auth/logout`), `--metrics-token-env` isolates Prometheus scrape tokens strictly to `/metrics` (never authorizing `/api/v1/*` or `/ws/worker`), and cross-host publication receipt sync preserves immutable published receipts; the corresponding abstract authorization and receipt-sync invariants are checked with Z3 (`formal/smt/rbac_metrics.smt2`).
- Across both direct provider proxy routes and `--upstream-sock` forwarding (`internal/proxy/forwarder.go`), mid-stream upstream read errors abort downstream chunked framing without flushing held secret-prefix bytes to containers; `--upstream-sock` forwarding also aborts on mid-stream secret/canary detection (direct provider routes redact known secrets inline).

## License

Apache License, Version 2.0. See [LICENSE](LICENSE). Bundled Paper Mono font is licensed under the SIL Open Font License 1.1 (`internal/ui/dist/assets/OFL.txt`).
