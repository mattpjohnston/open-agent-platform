# OAP v2 security and threat model

- **Status.** Normative threat model and failure boundaries for OAP v2
- **Related specs.** [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [PROTOCOL.md](PROTOCOL.md)

Open Agent Platform v2 (`oap`) treats all repository files, model outputs, tool outputs, remote network peers, and webhook payloads as **untrusted until validated at a host-owned boundary**. Security guarantees are enforced mechanically in Rust types, OS containment, cryptography, and HTTP headers, not by prompt instructions.

---

## 1. Dual-mode execution boundary (`Native Local` vs. `Vault Sandbox`)

OAP enforces an explicit, non-downgradable `TrustMode` on every workspace and thread so consumer OAuth terms and container isolation boundaries are never blurred.

| Boundary property | Mode A, `Native Local` (`native_local`) | Mode B, `Vault Sandbox` (`vault_sandbox`, future) |
| --- | --- | --- |
| **Workspace kinds** | `LocalDir`, `GitWorktree` | Future sandboxed runtimes (`rpc.rs` and `worker.rs` reject `ContainerSandbox` and `CloudOrb` today) |
| **Credential model** | Drives unmodified official CLIs (`claude`, `codex`, `pi`, `acp`: `opencode`, `agy`, `copilot`) with the operator's own local CLI login. | Strictly commercial API keys, AWS Bedrock, Google Vertex, Azure Foundry, or self-hosted/air-gapped gateways held on the trusted host and injected over a host Unix domain socket proxy. |
| **Hard prohibitions** | OAP **never** reads `~/.claude`, `~/.codex`, `~/.gemini`, or other CLI auth directories, **never** hashes, stores, pools, or proxies consumer OAuth tokens, and **never** injects consumer login tokens into containers. | Sandbox processes receive **zero real credentials** (only placeholder tokens) and **zero direct internet egress** (`--network none`). `VaultSandbox` fails closed if configured with consumer `local_auth` billing or credentials. |
| **Mechanical outer guards** | Isolated git worktrees (when selected), digest-keyed workspace trust grants (`workspace.trust_status` / `workspace.grant_trust`) preserving stock user CLI configs once trusted and failing closed whenever configs are untrusted or modified, explicit `--permission-mode`, `SecretBackstop` + `OAP_CANARY_TOKEN` honey env-var scanning, approval mediation. | Planned full container containment (`Host-Brain / Sandbox-Hands`), strict CLI isolation flags (`--bare --strict-mcp-config`, `--disable hooks --disable plugins -c mcp_servers={}`, `--no-extensions --no-mcp`, isolated XDG dirs), host-extracted diffs, symlink egress blocking, `SecretBackstop` + proxy-level API credential canary abort, split-credential publishing. |

---

## 2. Host-Owned Credentials, `.mcp.json`, and Diff Integrity

### 2.1 Host-Owned Credentials & Split-Credential Publishing
- LLM provider API keys, Git push credentials (`GIT_ASKPASS`), and GitHub/Forge tokens reside strictly on the trusted host (or platform secret store) and never enter sandboxed workspaces, prompts, SQLite transcripts, logs, or wire errors.
- **Child-process token scrubbing (`env_remove("OAP_AUTH_TOKEN")`).** Every subprocess spawned by `oap-server`, including harness adapters (`oap-harness`), interactive PTY shells (`oap-pty`), and host Git commands (`oap-worktree`), explicitly strips `OAP_AUTH_TOKEN` (`cmd.env_remove("OAP_AUTH_TOKEN")`) from its inherited environment so untrusted repositories, tools, or terminal sessions can never harvest the server bearer token.
- `git.commit` and `git.open_pr` execute on the trusted host using host-owned credentials. For non-full-access agent flows, repository Git hooks (`pre-push`, `reference-transaction`, `hook.<name>.command`) are disabled (`-c core.hooksPath=/dev/null` plus configured hook disables) unless explicitly approved by content digest.

### 2.2 Repository Config Trust Grants & `.mcp.json` Fail-Closed Policy
- Untrusted repository agent/MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `opencode.json`, `opencode.jsonc`, `.codex/config.toml`, `.codex/hooks.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.pi/mcp.json`, `.pi/settings.json`, `.opencode/`, and `.pi/extensions/`) are **never auto-trusted or auto-executed**.
- **Mode A (`Native Local`):** Preserves stock user CLI configurations once the operator explicitly grants trust for the exact SHA-256 config fingerprint (`workspace.trust_status` / `workspace.grant_trust`, atomically bound with the command receipt and TOCTOU digest check). Fingerprinting is capped at **4,096 entries / 16 MiB**: if exceeded, `truncated: true` is returned and `workspace.grant_trust`, turn execution, and `pty.open(attach_thread_id)` all fail closed even if a prior grant exists. Within those bounds, any added, removed, edited, or symlink-target-modified config invalidates the grant and fails closed across both turn execution and agent-launching terminal attach (`pty.open` with `attach_thread_id`).
- **Mode B (`Vault Sandbox`):** Unconditionally enforces strict CLI isolation flags (`--bare --strict-mcp-config` for `claude`, `--disable hooks --disable plugins -c mcp_servers={}` for `codex`, `--no-extensions --no-mcp` for `pi`, and isolated temporary XDG dirs for `acp`) and rejects workspaces with detected repo configs fail-closed.
- OAP's own loader ignores repo `.mcp.json` files today (`crates/oap-guidance/src/skills.rs:909-924`). Under `NativeLocal`, stock CLIs proceed only after explicit SHA-256 digest trust (`workspace.grant_trust`). Full host-mediated per-tool MCP policy (`allow` / `ask` / `deny`) and `requiresUserInteraction` enforcement over `oap-mcp` are Stage 2 requirements (`#150`) whenever optional host-allowlisted MCP execution is enabled.

### 2.3 Linear-Time `SecretBackstop` and Honey-Token Canary
- **Linear-time scanning (`O(n)`):** `SecretBackstop` uses Rust's finite-automaton `regex` engine (immune to catastrophic backtracking / ReDoS; 1 MB adversarial input latency SLA enforced in CI) to inspect harness streams, tool outputs, diffs, and optional trace exports before persistence or broadcast.
- **Honey-token canary (unconditional fail-closed, Dual-Mode scoped):**
  - **Mode A (`NativeLocal`):** OAP plants a per-session, OS-entropy `OAP_CANARY_TOKEN` honey environment variable into spawned harness child processes to catch accidental or prompt-injected environment exfiltration.
  - **Mode B (`VaultSandbox`, Phase 3):** Adds full proxy-level API credential canaries across the host Unix domain socket proxy boundary in addition to process-level scanning.
  - Any appearance of an active canary in harness stdout/stderr, tool output, or candidate diffs triggers an immediate **`security.blocked`** abort across **both** Craft and Chore modes. `worker.rs` creates the hidden checkpoint ref first, scans candidate diff bytes before recording acceptance, and deletes the hidden ref on block or scan error (cleanup failures are surfaced explicitly).
- **Ordinary secret detections:** In unattended Chore mode, any `SecretBackstop` hit aborts fail-closed (`security.blocked`). In interactive Craft mode, matching lines are scrubbed and recorded as `security.redacted` without ever echoing matched secret text into events, logs, or follow-up prompts.

### 2.4 Host-Extracted Diffs and Workspace Containment
- Under planned `VaultSandbox` support (future Mode B), diffs will be extracted by the host from a host-trusted snapshot/staging tree. The host will **never** invoke host `git` against an untrusted `WorkDir/.git` (preventing untrusted `.git/config` `core.fsmonitor`, `core.sshCommand`, or hook code execution on the host).
- Workspace read/write boundary helpers resolve canonical paths and reject symlink escapes outside the workspace root.
- **Host-verified `Restack` invariant (shipped in Wave 4):** Any automated commit restack is accepted only after the host verifies cryptographic Git tree equality (`tree_before == tree_after`).
- **Worktree rollback and removal proofs (Stage 1 `#148`, Stage 1b `#156`):**
  - **Add (`add_worktree`):** Refuses empty, `/`, symlink target, unresolved or non-directory parent traversal (`..`), unresolved `$HOME`, `$HOME`/ancestor, and repo-root/ancestor targets (resolving a single absolute destination against `repo_root` and re-validating after creating missing parent directories); pins starting OIDs with `--no-track`; validates repo/worktree/`includeIf` config before checkout; verifies `.git <-> gitdir <-> commondir` backlinks, effective git/common/toplevel directories, and an untouched no-checkout slot before `read-tree -m -u`; rolls back tainted/failed checkouts (including empty-index partial checkout failures where all surviving paths match the pinned checkout) and re-verifies final `(branch, head)` identity.
  - **Safe removal & checked/tainted rollback:** Inspects the full unfiltered worktree registry reconciled against `<common_dir>/worktrees/`; verifies backlinks and effective directories; refuses main, bare, locked, repo-root/ancestor, `$HOME`/ancestor, unresolved-home, `/`, symlink, or nested-worktree-containing directories; preserves literal trailing `\r` on Unix so a path ending in `\r` cannot redirect to a sibling directory; sanitizes inherited `GIT_*` environment overrides (including `GIT_CONFIG`, `GIT_ATTR_SOURCE`, `GIT_DIFF_OPTS`, `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_COUNT`, and `GIT_TRACE*`, and explicitly setting `GIT_TRACE2=0`, `GIT_TRACE2_EVENT=0`, and `GIT_TRACE2_PERF=0` to silence configured `trace2.*Target` settings); verifies `(branch, head)` identity (distinguishing unborn vs. commit); refuses pending operations, any non-empty `COMMIT_EDITMSG` that does not byte-for-byte match `HEAD`'s commit body (preserving failed amends and ambiguous interactive comment/scissors drafts), `TAG_EDITMSG`, `NOTES_EDITMSG`, and live or dangling private refs (`refs/worktree/*`, `refs/bisect/*`, `refs/rewritten/*`, and non-standard root refs across both `files` and `reftable`); verifies nested `.git` absence and uninitialized submodule emptiness; runs Git-native zero-stat cleanliness verification using pinned tree attributes (covering `core.trustctime=false`, `core.filemode=false`, `core.ignorecase=true`, `sparse-checkout`, `eol=crlf`, `core.symlinks=false`, and `working-tree-encoding`) plus exact pinned comparison for `ident` regular files and materialized `core.symlinks=false` mode-`120000` files; feeds large stdin lists via rewound temp files so Git subprocess pipes cannot deadlock; rechecks ownership/identity/inventory immediately before ref mutation and removal; deletes created branches atomically via `update-ref --stdin` with `show-ref --exists` shadow-tag safety; and never falls back to recursive `fs::remove_dir_all`.
  - **Explicit Force removal (`remove_worktree(..., true)`):** Deliberate operator override that skips working-tree cleanliness and pending-operation checks while still enforcing all target ownership, non-main/bare/locked, `$HOME`/`/`/repo-ancestor/symlink, backlink, inventory, and nested-worktree guards (including walking for nested `.git` entries owned by other repositories before reclamation and removal), preserving unmerged `HEAD` commits under `refs/oap/reclaimed/<ts>-<id>` (re-verifying ownership before ref write and before removal), and invoking `git worktree remove --force` (never `fs::remove_dir_all`).
- **Base-branch-only review rules (Stage 2 `#157`):** Automated cross-family review loads `.agents/checks/*.md` (plus `BUGBOT.md` and `.grok/SECURITY_REVIEW.md` compatibility) strictly from the pinned base branch (`git show <base_sha>:<path>`), never the pull request head, and enforces monotonic downgrade-only `autofix.mode`.

---

## 3. Control-Plane, Worker, and Browser Boundaries

### 3.1 Outbound-Only Workers (Zero Inbound Ports)
- Remote `oap worker` processes connect strictly **outbound** to `oap-server` (or over in-process `pair-transport` PQ QUIC) and bind **zero inbound listening ports**.

### 3.2 Mandatory Non-Loopback Authentication, Anti-CSWSH Checks, & Value-Free Errors
- `oap-server` defaults to dedicated loopback address **`127.0.0.1:47319`** (avoiding collision with common frontend preview servers such as `4173` and isolating loopback browser origin storage) and permits unauthenticated local access **only** on loopback (`127.0.0.1` / `::1`) when no auth token is configured.
- **Anti-DNS-rebinding (`Host`) and anti-CSWSH (`Origin`) guards:**
  - HTTP and WebSocket handlers on loopback binds validate the `Host` header against loopback hostnames (`127.0.0.1`, `localhost`, `[::1]`), rejecting DNS-rebinding hosts with HTTP `403 Forbidden`.
  - `GET /ws` upgrades validate the `Origin` header when present, rejecting cross-origin web pages with HTTP `403 Forbidden` to prevent Cross-Site WebSocket Hijacking (CSWSH) even when loopback auth is omitted (allowing same-origin loopback origins, explicit Tauri desktop origins, and native CLI clients omitting `Origin`).
- Binding any non-loopback address (`0.0.0.0`, LAN, or public interface) **refuses to start** unless bearer-token authentication is configured today (`crates/oap-server/src/config.rs`). OIDC RS256/ES256/EdDSA JWT/JWKS (`#108`) and authenticated `pair-transport` peer grants (`#153`) are planned Stage 3/4 non-loopback alternatives.
- All bearer tokens, SAS digits, join tokens, and webhook HMAC digests use constant-time comparison (`subtle::ConstantTimeEq`).
- **Value-free boundary errors.** Validation, auth, and security errors return structured `RpcErrorCode` identifiers and field or rule names only. They never reflect rejected tokens, header values, canary strings, or secret fragments.
- `GET /ws?token=...` query parameters are **rejected with HTTP `401 Unauthorized`** so credentials never appear in URLs or logs. Browser sessions exchange a bearer token via `POST /api/v1/auth/exchange` for an `HttpOnly; SameSite=Strict` `oap_session` cookie (adding `Secure` on HTTPS), while native CLI clients authenticate with `Authorization: Bearer <token>`.

### 3.3 Strict CSP, Non-`cwd` Asset Resolution, Self-Hosted Assets, and Sandboxed Previews
- **Non-`cwd` `web/dist` resolution:** `oap-server` never implicitly serves static UI assets from the current working directory (`./web/dist`), preventing an untrusted repository containing a `web/dist/` directory from hijacking the cockpit when `oap` is launched from that directory. Static cockpit assets resolve strictly from an explicit `--web-dist` / config path, a trusted install location relative to the executable, or compiled-in embedded assets.
- `oap-server` serves the embedded Solid 2.0 cockpit (`web/dist`) with:
  ```http
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  ```
- **Zero external CDNs:** Paper Mono (`/fonts/paper.woff2`) and Instrument Sans (`/fonts/sans.woff2`) are self-hosted directly from `web/public/fonts/`.
- **Zero inline scripts/styles and zero production `.js.map` files** in `web/dist/`.
- **Session-scoped prompt recall:** Cockpit prompt recall history is stored in `sessionStorage` rather than persistent `localStorage` so historical prompts do not persist indefinitely on shared loopback origins.
- **Sandboxed HTML prototypes and widgets (Stage 3, `#153`):** Interactive HTML renders inside a doubly restricted opaque-origin iframe (`sandbox="allow-scripts"`, strictly omitting `allow-same-origin`) with response CSP `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'` (explicitly forbidding `https:` script/style/connect egress and `'unsafe-eval'`), 1 MiB state cap, user-confirmed `application/octet-stream` downloads, and frame error reporting back to the agent.
- **Permanently rejected patterns:** Unconfirmed agent-installed server-side JS plugins (arbitrary host code execution), long-lived `localStorage` bearer tokens, residential-IP browser proxying, OS browser cookie or passkey reuse, blind cap-based worktree deletion ignoring `git status`, and cloud-hosted agent loops running over self-hosted workers are permanently forbidden.

### 3.4 Private Local State Permissions (`0700` / `0600`), Read-Only User Configs, & Exclusive Writer Lock
- When `oap-store` creates parent directories for a file-backed SQLite database on Unix, it creates them with mode **`0700`**.
- **Read-only user config tolerance (Stage 1, `#148`):** OAP never writes to or `chmod`s user or system config directories, so read-only regular config directories and files (`0555`/`0444` mounts or copies) work without mutation. It refuses group-writable or world-writable (`mode & 0o022 != 0`) and symlinked config files and directories fail-closed for `$XDG_CONFIG_HOME/oap/harnesses.json` and user/system guidance and skill directories, while preserving user-tier individual skill symlinks inside `<user_skills>/<name>` when their resolved directory and `SKILL.md` satisfy `mode & 0o022 == 0`. For config roots, `AGENTS.md`, rules, and `harnesses.json`, symlink-based config managers (such as home-manager links into `/nix/store`, which is typically group-writable `1775`) are rejected unless materialized as read-only regular files; supporting immutable store symlinks would be a separate policy decision.
- At database open time, `<db_path>`, `<db_path>-wal`, `<db_path>-shm`, and `<db_path>.lock` are tightened to mode **`0600`** on Unix so session transcripts, command receipts, and workspace metadata remain unreadable to other local OS users.
- Writable control-plane processes (`oap server`, `oap db rotate-epoch`) open the database via `SqliteEventStore::open_exclusive`, acquiring an OS advisory exclusive lock on `<db_path>.lock` (via safe stdlib `File::try_lock`) and failing closed immediately (`DatabaseLocked`) if another writer is active, while read-only diagnostics (`oap doctor`) use non-locking read-only connections.

---

## 4. Post-Quantum Remote Pairing (`oap-pair` + `pair-core`)

In Stage 3 (`#153`), `crates/oap-pair` will link `pair-core` directly in-process over `iroh` (`1.7.0`, `tls-ring-ml-kem`) with six cryptographic and authorization invariants. None of these invariants is active in Stage 1 builds because `crates/oap-pair` is excluded from the workspace until Stage 3 (`oap pair status --json` reports `deferred_stage3`). Today, `crates/oap-pair` provides a `pair-core` state and policy facade covering the identity, invite, SAS, scope, and policy parts of invariants 1 through 5; `iroh` transport wiring, active-stream revocation teardown, and invariant 6 are Stage 3 work (`#153`):

1. **Strict `X25519MLKEM768` only (zero classical downgrade):**
   - Both client and server TLS configurations use `pair_core::pq::strict_pq_provider()` (`noq::crypto::rustls::X25519MLKEM768`) and assert strict compliance at startup via `verify_strict_pq_provider()`.
   - Any peer or relay offering only classical key exchange (`X25519`, `secp256r1`, etc.) is hard-rejected during the TLS 1.3 handshake (covered by negative handshake tests using `classical_only_provider_for_testing()`).
2. **Authenticated Ed25519 identity & separated peer stores:**
   - Each device generates an Ed25519 `IdentityKeypair` / `EndpointId` stored atomically at mode `0600` rejecting symlinks (`pair_core::fs_secure`).
   - Inbound trust (`TrustedPeerStore` in `trusted_peers.json`) is strictly separated from outbound known hosts (`KnownHostStore` in `known_hosts.json`) so joining a remote host never grants reverse inbound authority on the joiner.
3. **Single-use crash-safe invites & `#fragment` secrecy:**
   - Each `PairInvite` carries a fresh 256-bit CSPRNG `join_token` and expiration timestamp, sent strictly inside the established PQ QUIC tunnel.
   - PWA invite URLs place the binary invite strictly in the URL `#fragment` (never sent to HTTP origins or logged), which the cockpit strips from browser history before its first network call.
   - Host stores only the SHA-256 hash of `join_token` (`HostInviteStore`). The first verified peer atomically locks `reserved_by`; any second peer presenting the same token receives `InviteAlreadyUsed`, while the original joiner can retry idempotently via its `0600` `PendingJoin` record.
4. **6-digit TLS EKM SAS & local-only `403` approval:**
   - Both endpoints derive a 6-digit `SasCode` via HKDF-SHA256 from 32 bytes of RFC 8446 TLS Exporter Keying Material (`label = "pair-v1-sas"`, `context = "pair-transport/v1"`) bound in canonical role order `(host_eid, client_eid)` with bias-free rejection sampling and constant-time verification.
   - `Capability::LocalPairingAdmin` is **never** included in any remote `GrantScope`. Pairing approval, rejection, and peer revocation are strictly local operations (CLI / local UDS / loopback admin); any remote peer attempting pairing confirmation or policy mutation receives HTTP **`403 Forbidden`** / RPC `forbidden`.
5. **Least-privilege scopes, fail-closed OS policy, and immediate revocation:**
   - Remote peer grants enforce explicit `GrantScope` subsets (`oap_viewer` → read-only; `oap_operator` → read + approve + steer/control; `oap_worker` → worker session only).
   - Optional OS-managed `device-policy.jsonc` is parsed with `#[serde(deny_unknown_fields)]`, rejecting symlinks, group/world-writable modes (`mode & 0o022 != 0`), malformed JSONC, or invalid URLs by failing closed to `DevicePolicy::disabled()` (`remote_pairing_enabled = false`).
   - Revoking a peer persists `revoked: true` atomically (`0600`), tears down active streams immediately, and rejects all subsequent requests.
   - Blind relay tokens (`rat_v1`, Ed25519-signed and bound to `eid`, `rgn`, `exp`) authorize relay packet forwarding only and NEVER authenticate an OAP session; relays observe only PQ-encrypted QUIC frames.
6. **Stage 3 relay access invariants (planned in `#153`, not yet enforced; adapted from Pi Roam Radius sharing Rules 1 and 2):**
   - **Host decides, relay mirrors (Rule 1):** The OAP host computes the full authorized `{ users, admissions }` set and sends it to the relay on every change and connect. Revocation removes the member from the next full set.
   - **Channel-bound relayed tokens (Rule 2):** A relayed sign-in token is accepted only when its sign-in matches the relay channel's authenticated principal, preventing one person's token from working under another's relay cookie.
   - **GET-safe invites and zero existence oracle:** `GET` requests on invite links never redeem tokens (protecting against email and chat link scanners), and denied lookups return identical responses for missing, hidden, and forbidden targets.

---

## 5. Zero Default Telemetry and Supply-Chain Posture

- **Zero default telemetry.** `oap` emits no usage analytics, no crash reports, no update-check pings, and no external credential-file scans. Optional OTLP trace export is disabled by default and passes through `SecretBackstop` + canary scrubbing before leaving the host.
- **Static & formal gates:**
  - Rust workspace enforces `unsafe_code = "forbid"`, `clippy::all = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"` in production code.
  - Symbolic security and orchestration invariants are verified with Z3 SMT-LIB2 proofs under `formal/smt/` (`orchestrator_tx.smt2`, `dual_mode_boundary.smt2`, `pairing_boundary.smt2`, `context_tree_and_restack.smt2`, `secret_and_sandbox.smt2`), complemented by runtime, integration, fuzz, and negative-handshake tests.

---

## 6. Explicitly Out-of-Scope Threats

To keep engineering reviews focused on realistic user and operational failures, the following threats are explicitly outside OAP's security boundary:

1. **Kernel, hypervisor, and container-runtime 0-day escapes:** Exploits escaping a properly configured Linux/macOS/Windows kernel, rootless Podman/Docker OCI runtime, or microVM beyond the configured `--network none` sandbox boundary.
2. **Compromised host `root` or local OS user account:** An attacker who already holds interactive read/write execution as `root` or the local OS user owning the SQLite WAL database, `0600` identity/peer files, Unix domain sockets, or host environment variables.
3. **Third-party provider infrastructure after authorized egress:** Compromise or data retention inside an external LLM API provider or Git forge once an explicitly authorized API request or push leaves the host.
4. **Mode A (`LocalDir` / `GitWorktree`) host-user execution.** By design, Mode A (`Native Local`) runs official local CLIs (`claude`, `codex`, `pi`, `acp`) and operator-opened interactive PTY shells as the local OS user inside the host filesystem. Workloads requiring OS or network isolation from the host must wait for future Mode B (`VaultSandbox`) support.
5. **Concurrent local-OS-user TOCTOU interleaving against Git/POSIX worktree operations.** Consistent with §6.2, for safe removal, checked rollback, and add-failure rollback, OAP guarantees preservation of quiescent user work matching the checks in §2.4 and re-verifies ownership, identity, and inventory immediately before ref mutation and removal (explicit `Force` removal intentionally skips cleanliness and pending-operation checks while preserving unmerged `HEAD` commits under `refs/oap/reclaimed/...`). OAP explicitly excludes adversarial local-OS-user mutators using `PATH` wrappers, `inotify`/`/proc/<pid>/fd` mid-validation writes, lock-bypassing raw `.git/index` copies, or external mutations during final POSIX/Git removal or `HEAD`-write syscalls.

---

## 7. Reporting Security Issues

Report vulnerabilities privately to the repository maintainer without including live API keys, bearer tokens, canary values, `join_token` strings, or private session transcripts.
