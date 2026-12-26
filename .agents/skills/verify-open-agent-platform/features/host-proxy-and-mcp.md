# Host UDS proxy, shim & MCP mediation

Open Agent Platform keeps LLM API keys and MCP credentials strictly on the host inside `oap proxy`, bridging sandboxed child processes over a Unix domain socket via `oap shim` with `oap-placeholder-token`, mediating allowlisted MCP tools while blocking unlisted tools and preventing host secret leaks into child environments or audit logs.

## Sub-features

- `doctor-preflight` verifies Unix socket path budget, `oap.yaml` config validity, SQLite state health, and authenticated server/metrics connectivity via `oap doctor`.
- `shim-secret-strip` replaces host `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` with `oap-placeholder-token` in the shimmed child process environment.
- `proxy-llm-injection` swaps `oap-placeholder-token` for the host-side synthetic OpenAI key on the host proxy before forwarding `/openai/v1/chat/completions` to the fake model backend.
- `proxy-mcp-allowlist` mediates allowlisted MCP tool `search_docs` (`200`, `mediated: true`) while failing closed (`403`) on unlisted destructive tool `wipe_all`.
- `proxy-audit-redaction` writes JSONL proxy audit entries without recording raw host API key plaintext.

## How to get to it (user POV)

- Run `oap doctor --proxy-sock <sock> --config <oap.yaml> --state-dir <state> --server <url> --token-env <env> --metrics-token-env <env>` in a terminal.
- Run `oap proxy --sock <sock> --config <oap.yaml> --audit-log <jsonl>` on the host.
- Run `oap shim --sock <sock> --listen 127.0.0.1:0 -- <command...>` to execute a command with placeholder credentials over loopback bridged to the host UDS socket.

## Driving it with verify-open-agent-platform

Preconditions:

- `VERIFY=.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform` and `RUN_DIR` point to a launched verification run with a fresh `./oap` binary.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.

- **Run `oap doctor` preflight against the live proxy, config, state, and server.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "ok=true" --assert-stdout-contains "proxy_config" --assert-stdout-contains "control_server" --assert-stdout-contains "control_metrics" --evidence host-proxy/cli-doctor.json -- --json doctor --proxy-sock "{proxy_sock}" --config "{oap_yaml}" --state-dir "{state_dir}" --server "{server_url}" --token-env "{op_token_env}" --metrics-token-env "{metrics_token_env}"`. Exit code is `0` and `oap doctor` confirms `"ok": true` across `proxy_config`, `unix_socket`, `state_dir`, `control_server`, `control_rbac`, and `control_metrics`.
- **Execute a credential-stripped child through `oap shim` and verify LLM injection, MCP allowlisting, and audit redaction.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "placeholder_only=true" --assert "host_secret_leaked=false" --assert "llm_status=200" --assert "llm_content=ok-from-fake-model" --assert "mcp_allowed_status=200" --assert "mcp_allowed_mediated=true" --assert "mcp_denied_status=403" --assert-file-not-contains "{proxy_audit}={openai_key}" --assert-file-not-contains "{proxy_audit}={anthropic_key}" --evidence host-proxy/shim-proxy-mcp.json -- shim --sock "{proxy_sock}" --listen 127.0.0.1:0 -- "{self_exe}" _shim-probe`. The shimmed child sees only `oap-placeholder-token`, receives `ok-from-fake-model` from the fake model backend via host key injection, gets `200` (`mediated: true`) for `search_docs`, gets `403` for unlisted `wipe_all`, and leaves zero raw host keys in the proxy audit log.

## Gotchas

- Real external provider endpoints (Anthropic, OpenAI, Gemini), external MCP servers, `oap.plugin.v1` external auth-signer plugins, and Docker + SELinux `spc_t` container isolation (`--require-docker`) are **not covered**; this recipe exercises the real host UDS proxy and `oap shim` against the local fake model/MCP backend.
- Unix domain socket paths on Linux must stay within the `sun_path` budget (<= 107 bytes); `launch` automatically falls back to a short `/tmp/oap-v-<hash>/p.sock` path when `--run-dir` is deeply nested and removes it during `cleanup`.
