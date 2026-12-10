# Open Agent Platform (`oap`)

Open Agent Platform runs coding agent harnesses inside credential-free sandboxes and routes model traffic through a host-side Unix domain socket proxy.

## Architecture overview

- `cmd/oap`: Cobra CLI entrypoint with `version`, `proxy`, `shim`, `run`, `runs`, `logs`, `diff`, and global `--json`.
- `internal/domain`: Zero-I/O value types (`Run`, `RepoConfig`, `Event`, `Policy`, `Gate`, `AuditEntry`, `ProviderSpec`, and `PluginProtocol`).
- `internal/security`: Pure-Go RE2 `SecretBackstop`, symlink-escape and honey-token canary egress checks, value-free boundary errors, and append-only JSONL `AuditLog`.
- `internal/proxy`: Host UDS HTTP/SSE proxy (`anthropic`, `openai`, `gemini`, `openai-compat`), declarative YAML providers via `oap.yaml`, `oap.plugin.v1` external auth-signer plugins, unattended `--chore-mode` circuit breakers, and `oap shim` loopback-to-UDS forwarder.
- `internal/store`: Pure-Go SQLite WAL persistence (`modernc.org/sqlite`), per-run `transcript.jsonl`, and atomic host-verified `diff.patch`.
- `internal/sandbox`: Host-trusted snapshot worktrees, `.oap.yaml` loader, offline `--network none` Docker runner, `direct` runner, and `oap.plugin.v1` `command` runner plugin.
- `internal/harness`: Streaming `exec` adapter and JSON-RPC 2.0 ACP (`acp`) adapter with host backstop redaction and canary abort.
- `examples/ralph-loop`: Stdlib-only Python 3 loop client proving zero-SDK execution over `oap shim`.

## Quick start

Build the static binary and run the full check suite:

```bash
./scripts/test
CGO_ENABLED=0 go build ./cmd/oap
```

## CLI commands

- `oap run`: Launch a sandboxed run (`--repo`, `--runner docker|direct|command`, `--harness exec|acp`, `--image`, `--verify`, `--prompt`, `--chore-mode`) against a host UDS proxy and persist transcripts and host-verified diffs.
- `oap runs`: List recorded local runs (`--limit`, `--state-dir`, `--json`).
- `oap logs`: Print or follow (`-f`) host-filtered event transcripts for a run (`--json` emits array or NDJSON when following).
- `oap diff`: Output the host-verified git patch produced by a run (fails closed for blocked runs).
- `oap version`: Print build version and target platform (`--json` supported).
- `oap proxy`: Start the host UDS proxy (`--sock`, `--config`, `--audit-log`, `--chore-mode`).
- `oap shim`: Bridge loopback HTTP/SSE (`--listen 127.0.0.1:<port>`) to the mounted UDS socket (`--sock`) and exec `-- <command...>`. Container deployments that run `oap shim` as PID 1 should launch with `--init` (or an equivalent init reaper) so terminated grandchild processes do not remain zombies.

## Repository configuration (`.oap.yaml`)

Optional `.oap.yaml` in a target repository configures sandbox defaults cleanly:

```yaml
image: python:3.13-slim
harness: exec
verify: "pytest -q"
```

## Security model

- Host credentials stay on the host; containers receive only `oap-placeholder-token`.
- Host proxies run under SELinux `spc_t` when launched for confined Docker sandboxes on enforcing Linux hosts.
- Craft Mode runs with zero duration, request, or spend limits; `--chore-mode` enforces unattended circuit breakers (`max_duration`, `max_requests`, and optional spend caps).
- Boundary errors never echo raw tokens, headers, secrets, or untrusted payloads.
- Workspace diffs are computed strictly from host-trusted baseline git snapshots, failing closed on escaping symlinks, secrets, canary leaks, or `.mcp.json` files.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
