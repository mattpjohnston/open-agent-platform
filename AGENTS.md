# Agent instructions for open-agent-platform

Open Agent Platform (`oap`) is a single Go module building a static `CGO_ENABLED=0` binary from `cmd/oap`.

## Layout

- `cmd/oap`: Cobra CLI (`version`, `proxy`, `shim`, global `--json`).
- `internal/domain`: pure value types and policy invariants with zero I/O.
- `internal/security`: linear-time RE2 `SecretBackstop`, symlink and canary egress checks, value-free errors, and JSONL audit log.
- `internal/proxy`: host UDS HTTP/SSE proxy, provider registry, YAML provider config, `oap.plugin.v1` external signer hook, chore circuit breaker, and `oap shim` forwarder.

## Hard invariants

- Never edit `scripts/retired-names.txt` or weaken `scripts/names-guard`.
- Never commit `.mcp.json` files anywhere in the repository.
- Never commit real or realistic secret strings; synthesize test attack tokens at runtime.
- Keep direct Go dependencies minimal for Milestone 1: Go stdlib, `github.com/spf13/cobra`, and `gopkg.in/yaml.v3` only. Never import cloud SDKs or enable CGO.
- Keep boundary errors strictly value-free; never echo raw tokens, headers, payloads, or host credentials in errors, logs, or container responses.
- Keep Craft Mode free of request, duration, and spend limits; enforce circuit breakers only when `--chore-mode` is enabled.
- Keep `AGENTS.md` under 100 lines.

## Verification

Run these commands from the repository root after changes:

```bash
./scripts/test
python3 scripts/names-guard
```
