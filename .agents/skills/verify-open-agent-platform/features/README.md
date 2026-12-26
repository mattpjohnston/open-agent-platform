# Open Agent Platform verification map

This directory is the maintained source for verifying user-facing behavior of Open Agent Platform (`oap`) across its static Go CLI, host UDS inference/MCP proxy and shim, self-hosted control plane server, outbound-only worker, and embedded Solid 2.0 coding cockpit. Read this index before driving the app, then run the feature files in order as recipes.

## Baseline preconditions

- Build a fresh static binary before launching: `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o ./oap ./cmd/oap` (and run `./scripts/build-web` first if `web/` changed).
- Set `VERIFY=.agents/skills/verify-open-agent-platform/scripts/verify-open-agent-platform` and pick a fresh, nonexistent temporary run directory, for example `RUN_DIR="/tmp/oap-verify-$(date +%s)-$$"`.
- Launch isolated local instances using a temporary SQLite state directory, disposable local fixture git repos, synthetic run-scoped tokens, and the local fake model/MCP backend:
  `"$VERIFY" launch --run-dir "$RUN_DIR"`
- Run `"$VERIFY" doctor --run-dir "$RUN_DIR"` and require `"ok": true` (fresh binary and web bundle, matching SHA-256, live processes, owned localhost ports, `workers_online >= 1`, zero worker listen ports, and HTTP `200` on `/`).
- Never drive an instance that was not started by this verification run. Never point verification at `~/.oap`, real API keys, production webhooks, remote relays, or external accounts.

## Driving conventions

- Start every recipe from the baseline launched state unless its preconditions say otherwise.
- Prefer accessible roles, labels, and `data-testid` handles over coordinates or DOM order.
- Treat every command in a feature file as literal; keep quoted names, flags, placeholders, and assertions unchanged.
- Run CLI checks through `"$VERIFY" cli --run-dir "$RUN_DIR" ... -- <oap args>`.
- Run control API, metrics, and webhook checks through `"$VERIFY" api --run-dir "$RUN_DIR" ...`.
- Run cockpit UI checks through `"$VERIFY" browser --run-dir "$RUN_DIR" ...`.
- Always finish with `"$VERIFY" cleanup --run-dir "$RUN_DIR"`. Cleanup removes scratch state and stops only this run's processes; it never removes `$RUN_DIR/evidence/`.

## Proof and skip reporting

- Capture the user action and the resulting state, not only the final screen.
- UI proof includes an ARIA snapshot (`*.aria.txt`) and a screenshot (`*.png`) showing Open Agent Platform identity and resulting state.
- CLI and API proof includes the exact command or URL, exit code or HTTP status, payload SHA-256 digest, raw response body, and checked assertions in `$RUN_DIR/evidence/`.
- Mutation proof includes a second read-only view or on-disk verification (such as `oap craft show`, `oap show`, `GET /api/v1/sessions`, `GET /api/v1/benchmarks`, or scanning `oap.db*` for zero secret plaintext).
- Record any feature requiring external credentials, Docker images, OIDC providers, remote relays, or desktop packaging in the feature's `Gotchas` as **not covered**.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify-open-agent-platform` starts with `Preconditions:` and uses labeled bullets pairing each user action with an exact runnable command and observable result.
4. `Gotchas` lists traps, missing preconditions, and current coverage boundaries.

## Features

- [Host UDS proxy, shim & MCP mediation](./host-proxy-and-mcp.md) covers `oap doctor` preflight, host UDS inference credential injection via `oap shim`, placeholder-only child env stripping, host-allowlisted MCP tool mediation, unlisted MCP tool `403` blocking, and value-free proxy audit logs.
- [Native Craft verify-and-repair & session tree](./craft-verify-and-repair.md) covers `oap craft --harness native` automatic offline verify-and-repair against the local fake Anthropic SSE backend, `craft list`/`show`, non-destructive `fork`/`rewind`, curated cross-family `handoff` reflected in `GET /api/v1/sessions`, and fail-closed `exit 2` policy hooks.
- [Fleet control plane, outbound worker & governance gates](./fleet-control-and-gates.md) covers operator vs `/metrics` bearer isolation, online outbound-only `oap worker` dispatch, remote `oap run`/`show`/`logs`/`diff`, gate-paused `oap spawn` and `oap gate approve`, `oap schedule` CRUD, and HMAC-signed GitHub webhooks.
- [Embedded coding cockpit web UI & human approvals](./cockpit-web-ui.md) covers Solid 2.0 cockpit bearer login, `New Session` modal trust/billing badges, interactive tool permission approval, host-bound private secret submission with zero SQLite/API persistence, browser curated `/handoff`, and section navigation.
- [Clean-room A/B benchmark replay & diff review](./bench-and-diff-review.md) covers `BaseCommit`-pinned `oap bench replay` across Anthropic frontier, OpenAI assisted, and BYO exec variants with `oap bench list` and `/api/v1/benchmarks` parity, plus browser Diff Workspace scopes (`Turn-only` vs `Branch vs Base`), Split/Unified layouts, and inline review comment chips.
