# Agent instructions for open-agent-platform

Open Agent Platform (`oap`) is a single Go module building a static `CGO_ENABLED=0` binary from `cmd/oap`.

## Layout

- `cmd/oap`: Cobra CLI (`version`, `proxy`, `shim`, `run`, `runs`, `logs`, `diff`, global `--json`).
- `internal/domain`: pure value types (`Run`, `RepoConfig`, `Event`, `Policy`, `Gate`, `AuditEntry`, `ProviderSpec`, `PluginProtocol`) with zero I/O.
- `internal/security`: linear-time RE2 `SecretBackstop`, symlink and canary egress checks, value-free errors, and JSONL audit log.
- `internal/proxy`: host UDS HTTP/SSE proxy, provider registry, YAML provider config, `oap.plugin.v1` external signer hook, chore circuit breaker, and `oap shim` forwarder.
- `internal/store`: pure-Go SQLite WAL store (`modernc.org/sqlite`) + JSONL transcripts and atomic verified diffs.
- `internal/sandbox`: host-trusted git snapshot/diff extraction, `.oap.yaml` loader, and pluggable runners (`docker`, `direct`, `command` `oap.plugin.v1`).
- `internal/harness`: streaming `exec` and ACP JSON-RPC (`acp`) adapters with host backstop redaction and canary abort.
- `examples/ralph-loop`: minimal Python 3 stdlib-only loop demonstrating unmodified client execution over `oap shim`.

## Hard invariants

- Never edit `scripts/retired-names.txt` or weaken `scripts/names-guard`.
- Never commit `.mcp.json` files anywhere in the repository.
- Never commit real or realistic secret strings; synthesize test attack tokens at runtime.
- Keep direct Go dependencies minimal: Go stdlib, `github.com/spf13/cobra`, `gopkg.in/yaml.v3`, and `modernc.org/sqlite`. Never import cloud SDKs or enable CGO.
- Keep boundary errors strictly value-free; never echo raw tokens, headers, payloads, or host credentials in errors, logs, or container responses.
- Keep Craft Mode free of request, duration, and spend limits; enforce circuit breakers only when `--chore-mode` is enabled.
- Never diff or extract patches using untrusted container `.git` metadata; extract diffs strictly from host-owned baseline snapshots.
- Keep `AGENTS.md` under 100 lines.

## Verification

Run these commands from the repository root after changes:

```bash
./scripts/test
python3 scripts/names-guard
```
