# Security and threat model

OAP separates host control from sandbox execution (`Host-Brain / Sandbox-Hands`). All external inputs, model outputs, repository files, and webhook payloads are treated as untrusted until validated at a boundary.

## In-scope threats and boundaries

1. **Secret leakage and egress (`internal/security`, `internal/proxy`):**
   - Linear-time RE2 `SecretBackstop` (1 MB adversarial timing SLA enforced in CI), canary abort checks, symlink egress checks, and value-free boundary errors prevent secret disclosure in logs, transcripts, diffs, and OTLP spans.
   - Banned `.mcp.json` files fail closed in `tools/archcheck` and CI so untrusted repos cannot smuggle MCP server configs.
2. **Host-brain / sandbox-hands isolation (`internal/sandbox`, `internal/harness`, `internal/nativeagent`):**
   - The `docker` runner isolates untrusted agent commands inside containers; the `direct` runner executes directly on the host in a snapshot workspace with credentials stripped and no container boundary (`oap craft` defaults to `direct` unless `--runner docker` is passed; `oap publish --verify-runner auto` also selects `direct` for Craft runs with no image or Dockerfile). The host UDS proxy (`oap shim`, `oap-mcp`, `execd.go`) mediates tool and provider calls.
   - Host owns diffs and publication credentials (`GIT_ASKPASS` split-credential publish in `internal/scm`); sandboxed processes never receive host publish tokens.
3. **Control-plane and auth boundaries (`internal/control`, `internal/auth`):**
   - Outbound-only `oap worker` processes bind zero inbound listening ports.
   - Authentication is mandatory on non-loopback `oap server` listeners (`internal/control/server.go`): both operator auth (optional zero-dependency OIDC RS256/ES256/EdDSA JWT/JWKS verification or static bearer token) and a worker token are required, alongside HMAC-signed webhooks. CLI-minted GitHub App tokens cover the whole installation (`Repositories` scoping exists in `internal/auth` but is not exposed by `cmd/oap/publish.go`).
4. **Formal, static, and supply-chain guarantees:**
   - Acyclic package DAG, pure zero-I/O `internal/domain`, zero CGO, zero `math/rand` in production, Z3 SMT-LIB2 proofs (`./scripts/verify-formal`), AST mutation gate (`>=85%` on PRs), reproducible static binary build check.
   - Minimal direct Go deps allowlist, `go mod tidy -diff`, `govulncheck`, `gitleaks`, `knip`, and `pnpm audit`.
   - `Craft Mode` remains strictly unlimited and preempts `Chore` (`craft > chore`) so background jobs cannot starve human-driven sessions.

## Out of scope

- Host-side execution under the `direct` runner (or `command` runner without container isolation) and kernel/container-runtime 0-day escapes beyond the configured OCI/Docker sandbox.
- Compromised host root or local OS user account with direct read/write access to the SQLite WAL store, UDS sockets, or host environment credentials.
- Third-party LLM provider infrastructure security after authorized API calls leave the host.

## Reporting

Report security issues privately to the repository owner without pasting live tokens, canary values, or private transcripts.
