# Agent instructions for open-agent-platform

Open Agent Platform (`oap`) is a single Go module building a static `CGO_ENABLED=0` binary from `cmd/oap` with embedded Solid 2.0 cockpit assets (`internal/ui`).

Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for product scope, UI/UX bar, and threat model.

## Layout

- `cmd/oap`: Cobra CLI (`version`, `proxy`, `shim`, `run`, `craft`, `runs`, `logs`, `diff`, `gate`, `publish`, `server`, `worker`, `workers`, `cancel`, `schedule`, `spawn`, `steer`, `bench`, `routing`, `doctor`, `db`, `--json`).
- `internal/domain`: Pure zero-I/O value types, lifecycle state machines, and refinement types (`RunID`, `GateID`, `WorkerID`, `ScheduleID`, `TriggerID`, `BenchID`, `SafeRelPath`, `ValidPolicy`, `RunSnapshot`, `ScorerResult`, `BenchReport`).
- `internal/security`: Linear-time RE2 `SecretBackstop`, egress symlink/canary checks, value-free errors, runtime `CheckInvariant`, JSONL `AuditLog`.
- `internal/proxy`: Host UDS proxy, provider registry, YAML `oap.yaml`, `oap.plugin.v1` signer hook, chore circuit breaker, `mcp_proxy.go` UDS MCP mediator, `execd.go` static sandbox-hands executor, `oap shim` & `oap-mcp`.
- `internal/store`: Pure-Go SQLite WAL store (`modernc.org/sqlite`), JSONL transcripts, verified diffs, gates, schedules, steer messages, and webhook deliveries.
- `internal/sandbox`: Host-trusted snapshot worktrees, `.oap.yaml`, `docker`/`direct`/`command` runners.
- `internal/harness`: Streaming `exec`, `acp`, and Tier-1 Dual-Mode BYO `CraftHarness` adapters (`claude`, `codex`, `pi`, upgraded `acp`) with redaction and canary abort.
- `internal/nativeagent`: Pure-Go Host-Brain / Sandbox-Hands reference harness (`--harness native`, `frontier`/`assisted` profiles, direct host provider SSE clients, append-only `context_edit`, live resource meter).
- `internal/craft`: Persistent tree-structured `oap craft` sessions, zero-config repo detection, offline verify-and-repair, stagnation fingerprints, `exit 2` hooks, curated `/handoff`, and bounded cross-family review.
- `internal/gate`: Diff path-scope guard, `PacingBudget` backpressure, `publish_window` evaluator, typed human-attention queue.
- `internal/routing`: Ordered role-table router, read-only `pace` allowance & companion inspector (`pace`/`baro`/`cede`), cross-family enforcement, and atomic concurrent allowance claims.
- `internal/scm`: Pluggable publishers (`git-local`, `github` with host `GIT_ASKPASS`, `oap.plugin.v1` `command`) and split-credential publish pipeline.
- `internal/control`: Self-hosted `oap server` (HTTP/SSE/WebSocket), outbound-only `oap worker`, `craft > chore` `PriorityQueue`, HMAC webhooks, `CronScheduler`, `--repos` fan-out, and `spawn`/`steer`.
- `internal/auth`: Zero-dep OIDC RS256/ES256/EdDSA JWT/JWKS verifier and delegated GitHub App / OAuth token exchange providers.
- `internal/telemetry`: Pure stdlib OTLP/HTTP GenAI trace span exporter with SecretBackstop and Canary scrubbing.
- `internal/bench`: Clean-room `BaseCommit` detached A/B replay engine and three-way (`PASS`/`AMBIGUOUS`/`FAIL`) `verify` + `oap.plugin.v1` scorers.
- `internal/ui`, `web/`, & `apps/desktop`: Solid 2.0 + Vite 8 embedded coding cockpit & responsive PWA (`./scripts/build-web` -> `//go:embed`) plus optional thin Tauri 2 desktop shell.
- `tools/`, `formal/smt/`, `evals/`: AST checks (`archcheck`, `codemod`, `mutate`), Z3 SMT-LIB2 proofs (`./scripts/verify-formal`), and eval suite (`./scripts/eval`).

## Hard invariants (enforced in code & CI)

- Never edit `scripts/retired-names.txt`, weaken `scripts/names-guard`, or commit `.mcp.json` or real secrets.
- Enforced automatically by `tools/archcheck`, `.golangci.yml`, `formal/smt/`, and `tools/mutate --gate`:
  - Layer DAG & zero-I/O purity of `internal/domain`.
  - Direct deps in `go.mod` limited to stdlib, `cobra`, `yaml.v3`, `modernc.org/sqlite`, `coder/websocket`; zero CGO; zero `math/rand` in prod.
  - Value-free boundary errors, zero dead `internal/` exports, dated `//nolint`, `AGENTS.md` < 100 lines.
  - Craft Mode strictly unlimited and preempts Chore (`craft > chore`); outbound workers bind zero inbound ports; host owns diffs & `.mcp.json` fails closed.

## Agent judgment (beyond mechanical tools)

- In the session viewer, keep the run, worker and selection visible as output arrives. Follow the tail only while the reader is there. Use proportional text for explanations and Paper Mono as the reference for times, identifiers and output. Test optional duospacing on short activity summaries only. Preserve literal spacing, punctuation and copy behaviour in commands, logs and diffs. Keep routine activity neutral and pair exceptions with text.

- Design deep modules with narrow interfaces; make illegal states unrepresentable with refinement types.
- Delete dead code and legacy patterns immediately so agents never copy stale idioms.
- Write behavioral, contract, differential, or property tests (avoid brittle mocks); run `go run ./tools/codemod --apply` for repo-wide AST refactors.

## Verification workflow

Use [`.agents/skills/verify-open-agent-platform/SKILL.md`](.agents/skills/verify-open-agent-platform/SKILL.md) to verify user-facing CLI, proxy/MCP, craft, fleet, benchmark, or cockpit UI changes end to end against an isolated local stack (fake model/MCP backend, UDS proxy/shim, `oap server`, outbound worker, Solid 2.0 cockpit, preserved evidence, and cleanup) before opening a PR; update its steps in the same PR if behavior changes.

```bash
# Focused inner loop
go test -count=1 ./internal/routing   # substitute the package you changed
./scripts/verify-formal          # Z3 SMT-LIB2 proofs only
pnpm --dir web test -- <file>    # targeted Vitest suite (after pnpm --dir web install)

# Pre-commit subset. This includes all short Go tests and can take minutes.
./scripts/test-fast

# Full local gate (13-gate pre-push: race, golangci-lint, web format/lint/typecheck/knip/dist/bundle-size/Vitest, 1MB SLA, mutate >=85%, reproducible static build + 34 MB ceiling, deterministic evals)
./scripts/test

# Repo extras & CI-only checks
./scripts/install-hooks          # one-time local hook install (.githooks)
./scripts/build-web              # rebuild Solid 2.0 cockpit assets into internal/ui/dist
pnpm --dir web test:e2e          # real Chromium Playwright cockpit E2E
./scripts/test-deep              # codemod --check, 200-seed DST, native fuzzers, extended mutate (--all >=80%)
# CI also runs: actionlint, markdownlint-cli2, LICENSE check, gitleaks, govulncheck, go mod tidy -diff, pnpm --dir web audit --prod --audit-level=high, and PR baseline-shrink diffs.
```
