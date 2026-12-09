# Open Agent Platform (`oap`)

Open Agent Platform runs coding agent harnesses inside credential-free sandboxes and routes model traffic through a host-side Unix domain socket proxy.

## Architecture overview

- `cmd/oap`: Cobra CLI entrypoint with `version`, `proxy`, `shim`, and global `--json`.
- `internal/domain`: Zero-I/O value types (`Run`, `Event`, `Policy`, `Gate`, `AuditEntry`, `ProviderSpec`, and `PluginProtocol`).
- `internal/security`: Pure-Go RE2 `SecretBackstop`, symlink-escape and honey-token canary egress checks, value-free boundary errors, and append-only JSONL `AuditLog`.
- `internal/proxy`: Host UDS HTTP/SSE proxy (`anthropic`, `openai`, `gemini`, `openai-compat`), declarative YAML providers via `oap.yaml`, `oap.plugin.v1` external auth-signer plugins, unattended `--chore-mode` circuit breakers, and `oap shim` loopback-to-UDS forwarder.

## Quick start

Build the static binary and run the full check suite:

```bash
./scripts/test
CGO_ENABLED=0 go build ./cmd/oap
```

## CLI commands

- `oap version`: Print build version and target platform (`--json` supported).
- `oap proxy`: Start the host UDS proxy (`--sock`, `--config`, `--audit-log`, `--chore-mode`).
- `oap shim`: Bridge loopback HTTP/SSE (`--listen 127.0.0.1:<port>`) to the mounted UDS socket (`--sock`) and exec `-- <command...>`. Container deployments that run `oap shim` as PID 1 should launch with `--init` (or an equivalent init reaper) so terminated grandchild processes do not remain zombies.

## Security model

- Host credentials stay on the host; containers receive only `oap-placeholder-token`.
- Craft Mode runs with zero duration, request, or spend limits.
- Chore Mode (`--chore-mode`) enforces unattended circuit breakers (`max_duration`, `max_requests`, and optional spend caps).
- Boundary errors never echo raw tokens, headers, secrets, or untrusted payloads.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
