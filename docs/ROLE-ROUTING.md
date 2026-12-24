# Role Routing and Allowance Awareness

Open Agent Platform (`oap`) routes work by **role** (`author`, `reviewer`, `planner`, `chore`, or custom role names) across ordered candidate choices declared in `oap.yaml`, using optional read-only allowance readings from `pace` and atomic concurrent allowance claims in SQLite.

## Dual-Mode and Provider Terms Boundaries

Role routing strictly preserves OAP's Dual-Mode trust boundary and current provider terms of service:

- **Mode A (`native_local`, `billing_source: local_auth`):** Runs unmodified official agent CLIs (`claude`, `codex`, `pi`, `acp`) using the operator's own local login inside an isolated host snapshot worktree with offline verification. OAP **never** reads `~/.claude`, `~/.codex`, `~/.gemini`, or other CLI credential directories directly, **never** proxies consumer OAuth tokens through the UDS proxy, **never** rotates across multiple consumer accounts, and **never** injects subscription tokens into a container sandbox.
- **Mode B (`vault_sandbox`, `billing_source: vault_proxy`):** Runs agents inside a credential-free `--network none` container sandbox where commercial API keys (Anthropic, OpenAI, Gemini, OpenAI-compatible gateways, or `oap.plugin.v1` signers) are injected strictly on the host over a Unix domain socket. Choices marked `vault_sandbox` cannot declare `local_auth` or consumer subscription billing, and choices marked `native_local` cannot declare `vault_proxy` billing.

## Configuration (`oap.yaml`)

Define ordered candidate tables under `routing:` in `oap.yaml` (strict schema validation rejects unknown fields, invalid role/choice IDs, and credential/rotation keys):

```yaml
routing:
  pace_max_age_sec: 300
  claim_ttl_sec: 1800
  roles:
    author:
      choices:
        - id: author-claude
          harness: claude
          model: claude-sonnet-4-6
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: native_local
          billing_source: local_auth
        - id: author-codex
          harness: codex
          model: gpt-5-codex
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: native_local
          billing_source: local_auth
    reviewer:
      require_different_family: true
      choices:
        - id: reviewer-codex
          harness: codex
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: native_local
          billing_source: local_auth
        - id: reviewer-claude
          harness: claude
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: native_local
          billing_source: local_auth
    chore:
      min_headroom: 0.10
      choices:
        - id: chore-openai
          harness: exec
          provider: openai
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: vault_sandbox
          billing_source: vault_proxy
          max_concurrent_claims: 2
```

When `oap.yaml` omits `routing:`, OAP uses built-in safe defaults covering `author`, `reviewer` (`require_different_family: true`), `planner`, and `chore` (`min_headroom: 0.10`).

## Selection Rules and Invariants

1. **Manual Override Precedence:** Explicit `--harness`, `--model`, or `--choice` overrides win over ordered selection and are recorded with `manual_override: true`. Cross-family review (`require_different_family: true` with an author family / `--exclude-family`) and trust-mode alignment are still enforced fail-closed even on manual overrides.
2. **Ordered Walkthrough and Skip Provenance:** Every passed-over candidate is recorded in `routing_decision.skipped` (persisted in SQLite `runs.routing_decision_json` and `craft_sessions.routing_decision_json`) with a structured reason:
   - `trust_mode_mismatch`
   - `harness_unavailable`
   - `same_model_family`
   - `pace_exhausted`
   - `pace_headroom_low`
   - `allowance_claimed`
3. **Read-Only Pace Integration:** OAP invokes `pace status --format json` with a bounded 3-second timeout and parses **stdout only** (stderr warnings are discarded). Missing `pace` binary, non-zero exit, malformed JSON, `source_health != "live_local"`, `state.status != "active"`, or readings older than `pace_max_age_sec` (default 300s) degrade safely to `unknown` so OAP works cleanly without `pace` installed.
4. **Craft Mode Never Capped:** In Craft Mode (`craft`), routing prefers healthy choices with available headroom and open claim slots, but if every hard-eligible choice is exhausted or claimed, Craft Mode still selects the first hard-eligible choice and records `note: "allowance_bypassed_craft_mode"`.
5. **Chore Mode Allowance Protection and Atomic Claims:** In Chore Mode (`chore`), choices that are exhausted (`used >= 1.0` or `pace.kind == "exhausted"`), below `min_headroom`, or at their active claim capacity are skipped. Concurrent starts coordinate through SQLite `routing_claims` inside atomic `BEGIN IMMEDIATE` transactions (pruning expired claims before counting and inserting) and release claims automatically on completion, cancellation, failure, or expiry.

## CLI and Control-Plane Endpoints

- Inspect routing decisions without acquiring claims:

  ```bash
  oap routing check --mode chore --config oap.yaml --json
  oap routing check --role reviewer --exclude-family claude --json
  ```

- Route local or remote runs:

  ```bash
  oap run --role chore --chore-mode --config oap.yaml --runner direct -- sh -c "echo ok"
  oap craft start --role author --review-role reviewer "Fix parser edge case"
  ```

- Read-only control-plane inspection (accessible to both Viewer and Operator roles):
  - `GET /api/v1/routing/status` — active role routing policy, sanitized read-only Pace allowance snapshot, and active concurrent claims.
  - `GET /api/v1/system/status` — read-only companion CLI availability (`pace`, `baro`, `cede`), degrading cleanly to `"unavailable"` when binaries are absent.
- `POST /api/v1/runs` accepts optional `"role"` and `"exclude_family"` fields and persists the resolved `routing_decision` on each created run.

Formal safety invariants for Craft uncapped execution, cross-family enforcement, atomic claim bounds, Chore protection, and Dual-Mode token isolation are verified in [formal/smt/role_routing.smt2](../formal/smt/role_routing.smt2).
