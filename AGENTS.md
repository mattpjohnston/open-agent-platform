# Agent instructions for open-agent-platform

Open Agent Platform (`oap`) is a single Go module building a static `CGO_ENABLED=0` binary from `cmd/oap`.

## Layout

- `cmd/oap`: Cobra CLI (`version`, `proxy`, `shim`, `run`, `runs`, `logs`, `diff`, `gate`, `publish`, `--json`).
- `internal/domain`: Pure zero-I/O value types, lifecycle state machines, and refinement types (`RunID`, `GateID`, `SafeRelPath`, `ValidPolicy`).
- `internal/security`: Linear-time RE2 `SecretBackstop`, egress symlink/canary checks, value-free errors, runtime `CheckInvariant`, JSONL `AuditLog`.
- `internal/proxy`: Host UDS proxy, provider registry, YAML config, `oap.plugin.v1` signer hook, chore circuit breaker, `oap shim`.
- `internal/store`: Pure-Go SQLite WAL store (`modernc.org/sqlite`), JSONL transcripts, verified diffs, and typed governance gates.
- `internal/sandbox`: Host-trusted snapshot worktrees, `.oap.yaml`, `docker`/`direct`/`command` runners.
- `internal/harness`: Streaming `exec` and ACP (`acp`) adapters with redaction and canary abort.
- `internal/gate`: Diff path-scope guard, `PacingBudget` backpressure, `publish_window` evaluator, typed human-attention queue.
- `internal/scm`: Pluggable publishers (`git-local`, `github` with host `GIT_ASKPASS`, `oap.plugin.v1` `command`) and split-credential publish pipeline.
- `tools/`: Zero-external-dep Go AST tools (`archcheck`, `codemod`, `mutate`).
- `formal/smt/`: Z3 SMT-LIB2 proofs (`./scripts/verify-formal`).
- `evals/`: Deterministic and agent-comparison evaluation suite (`./scripts/eval`).

## Hard invariants (enforced in code & CI)

- Never edit `scripts/retired-names.txt`, weaken `scripts/names-guard`, or commit `.mcp.json` or real secrets.
- Enforced automatically by `tools/archcheck`, `.golangci.yml`, `formal/smt/`, and `tools/mutate --gate`:
  - Layer DAG & zero-I/O purity of `internal/domain`.
  - Direct deps in `go.mod` limited to stdlib, `cobra`, `yaml.v3`, `modernc.org/sqlite`; zero CGO; zero `math/rand` in prod.
  - Value-free boundary errors, zero dead `internal/` exports, dated `//nolint`, `AGENTS.md` < 100 lines.
  - Craft Mode strictly unlimited (circuit breakers only with `--chore-mode`); host-owned diff extraction only.

## Agent judgment (beyond mechanical tools)

- Design deep modules with narrow interfaces; make illegal states unrepresentable with refinement types.
- Delete dead code and legacy patterns immediately so agents never copy stale idioms.
- Write behavioral, contract, differential, or property tests (avoid brittle mocks); run `go run ./tools/codemod --apply` for repo-wide AST refactors.

## Verification workflow

```bash
./scripts/install-hooks   # one-time local hook install (.githooks)
./scripts/test-fast       # pre-commit fast check (<10s)
./scripts/test            # authoritative 12-gate pre-push / CI suite
./scripts/test-deep       # fuzzing + 200-seed DST + extended mutation sweep
```
