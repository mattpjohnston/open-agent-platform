# Open Agent Platform (`oap`)

Open Agent Platform runs coding agent harnesses inside credential-free sandboxes and routes model traffic through a host-side Unix domain socket proxy.

## Architecture overview

- `cmd/oap`: Cobra CLI entrypoint with `version`, `proxy`, `shim`, `run`, `runs`, `logs`, `diff`, `gate`, `publish`, and global `--json`.
- `internal/domain`: Zero-I/O value types (`Run`, `RepoConfig`, `PacingBudget`, `PublishWindow`, `Event`, `Policy`, `Gate`, `AuditEntry`, `ProviderSpec`, `PluginProtocol`), lifecycle state machines, and refinement types (`RunID`, `GateID`, `SafeRelPath`, `ValidPolicy`).
- `internal/security`: Pure-Go RE2 `SecretBackstop`, symlink-escape and honey-token canary egress checks, value-free boundary errors, runtime invariant checks (`CheckInvariant`), and append-only JSONL `AuditLog`.
- `internal/proxy`: Host UDS HTTP/SSE proxy (`anthropic`, `openai`, `gemini`, `openai-compat`), declarative YAML providers via `oap.yaml`, `oap.plugin.v1` external auth-signer plugins, unattended `--chore-mode` circuit breakers, and `oap shim` loopback-to-UDS forwarder.
- `internal/store`: Pure-Go SQLite WAL persistence (`modernc.org/sqlite`), transactional lifecycle enforcement, per-run `transcript.jsonl`, atomic host-verified `diff.patch`, and governance gate/pacing tables.
- `internal/sandbox`: Host-trusted snapshot worktrees, `.oap.yaml` loader, offline `--network none` Docker runner, `direct` runner, and `oap.plugin.v1` `command` runner plugin.
- `internal/harness`: Streaming `exec` adapter and JSON-RPC 2.0 ACP (`acp`) adapter with host backstop redaction and canary abort.
- `internal/gate`: Deterministic diff path-scope guard (`allowed_paths`/`denied_paths`), `PacingBudget` backpressure, `publish_window` evaluator, and typed gate queue (`taste`, `accountability`, `meat_proxy`).
- `internal/scm`: `Publisher` interface (`git-local`, `github` for GitHub.com/GHES via host `GIT_ASKPASS`, `oap.plugin.v1` `command`) and split-credential host publish pipeline.
- `tools/`, `formal/smt/`, `evals/`: Embedded AST architecture/invariant checks (`archcheck`), AST refactors (`codemod`), AST mutation testing (`mutate`), Z3 SMT-LIB2 formal proofs (`verify-formal`), deterministic simulation replay (DST), native Go fuzzing, differential `git apply` tests, golden snapshots, and deterministic eval graders.
- `examples/ralph-loop`: Stdlib-only Python 3 loop client proving zero-SDK execution over `oap shim`.

## Deterministic Engineering Harness & Quick Start

Install the repository git hooks once, then use the tiered verification commands:

```bash
./scripts/install-hooks   # configures git core.hooksPath=.githooks
./scripts/test-fast       # fast inner loop: archcheck, Z3, vet, -short tests (<10s)
./scripts/test            # full 12-gate pre-push & CI check (race, lint, mutate >=85%, reproducible build, evals)
./scripts/test-deep       # native fuzzers, 200-seed DST replay, extended mutation sweep
./scripts/eval --deterministic   # verify agent-judgment graders and negative controls
CGO_ENABLED=0 go build ./cmd/oap
```

Available developer tools:

- `go run ./tools/archcheck`: enforces layer DAG, allowed `go.mod` deps, zero CGO, value-free boundary errors, dated `//nolint`, dead-export detection, and repo hygiene.
- `go run ./tools/codemod --list`: AST codemod engine (`--check` / `--apply`).
- `go run ./tools/mutate --gate --min-score 85`: parallel AST semantic mutation tester.
- `./scripts/verify-formal`: proves core policy, lifecycle, diff-mode, governance, and credential-isolation invariants with Z3.

## CLI commands

- `oap run`: Launch a sandboxed run (`--repo`, `--runner docker|direct|command`, `--harness exec|acp`, `--image`, `--verify`, `--prompt`, `--chore-mode`) against a host UDS proxy and persist transcripts and host-verified diffs.
- `oap runs`: List recorded local runs (`--limit`, `--state-dir`, `--json`).
- `oap logs`: Print or follow (`-f`) host-filtered event transcripts for a run (`--json` emits array or NDJSON when following).
- `oap diff`: Output the host-verified git patch produced by a run (fails closed for blocked runs).
- `oap gate`: Inspect and resolve human-attention governance gates (`list`, `approve`, `reject`, `stats` tracking `meat_proxy` infrastructure gaps).
- `oap publish`: Verify diff scope, chore pacing/window contracts, and stripped-env repo `verify`, then push branch and open Draft PR via host-only credentials (`--publisher git-local|github|command`).
- `oap version`: Print build version and target platform (`--json` supported).
- `oap proxy`: Start the host UDS proxy (`--sock`, `--config`, `--audit-log`, `--chore-mode`).
- `oap shim`: Bridge loopback HTTP/SSE (`--listen 127.0.0.1:<port>`) to the mounted UDS socket (`--sock`) and exec `-- <command...>`. Container deployments that run `oap shim` as PID 1 should launch with `--init` (or an equivalent init reaper) so terminated grandchild processes do not remain zombies.

## Repository configuration (`.oap.yaml`)

Optional `.oap.yaml` in a target repository configures sandbox and governance defaults cleanly:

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

- Host credentials stay on the host; containers receive only `oap-placeholder-token`.
- Host proxies run under SELinux `spc_t` when launched for confined Docker sandboxes on enforcing Linux hosts.
- Craft Mode runs with zero duration, request, or spend limits; `--chore-mode` enforces unattended circuit breakers (`max_duration`, `max_requests`, and optional spend caps).
- Boundary errors never echo raw tokens, headers, secrets, or untrusted payloads.
- Workspace diffs are computed strictly from host-trusted baseline git snapshots, failing closed on escaping symlinks, secrets, canary leaks, or `.mcp.json` files.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
