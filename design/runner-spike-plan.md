# Runner spike and manual trace check execution plan

This document specifies the design-only execution plan for Open Agent Platform Phase 1, Days 1 to 2 `(plan 5, item 1)`. It covers two parts. Part A tests container isolation, bind-mounted Unix domain socket (UDS) proxying, and the UK AISI Inspect AI `sandbox_agent_bridge()` fallback on a local Linux host and on real Linux CI `(plan 5, item 1)` `(plan Layer 1)`. Part B runs 10 hermetic tasks at `n = 1` across Arm 0 and Arm 1 on one production skill using Matt's Gemini seat subscription (`agy` `1.5.25` with `gemini-4-neon-high`, Decision 7) and evidences manual review of all 20 raw transcripts before any evaluation automation is built `(plan 5, item 1)`. Although `(plan 5, item 1)` names `ATIF-v1.8`, Part B reads the 20 raw emitted `antigravity-stream.jsonl` and `antigravity-cli.trajectory.jsonl` transcripts by hand without building a converter (and Harbor `0.28.0`'s installed CLI adapters emit raw `ATIF-v1.7` or `ATIF-v1.6`; see Recorded decisions, Decision 4).

This document is design only (initially drafted 6 Dec 2026, revised 7 Dec 2026 for Matt's 7 Dec 2026 01:42, 02:17, 03:10, 03:56, and 10:59 GMT decisions and the round-14, round-15, and round-16 reviews). No spike command was run against a container, no Harbor, Inspect, or `agy` evaluation was started, no GitHub repository was modified, and no paid model API or live seat call was made. An engineer will copy this file from the scratch tree to `/workspace/agent-platform/design/runner-spike-plan.md` after review because `/workspace` does not exist on `ws`.

Source documents.

- Core unified plan at `$HOME/work/oap-inputs/unified-plan-v3-core.md` (checked 6 Dec 2026).
- Upstream Phase 1 tool verification at `$HOME/work/oap-inputs/upstream-6.3-phase1.md` (checked 6 Dec 2026).

Architecture invariants that govern this spike.

- Reuse Harbor as the primary clean-room evaluation runner and Inspect AI as the co-primary fallback; do not build a new runner `(plan 6.3)`.
- Keep vendor services behind thin adapters `(plan 2)` and keep Phase 1 free of cloud accounts `(plan 5, Phase 1 exit gate)`.
- Never rely on `CAP_NET_ADMIN` firewall sidecars in corporate CI `(plan Layer 1)`.
- Keep provider keys off containers at all times `(plan Layer 2)` `(plan 5, item 3)`.
- Onboarding examples never constrain the runner architecture or security invariants `(plan, Onboarding and enablement)`.

## Verified local baseline

Dry, read-only checks ran on `ws` (Fedora Linux 44, `x86_64`) on 6 Dec 2026 and 7 Dec 2026 using the existing throwaway virtual environments from the upstream check in `/tmp/oap-ask001-20261206/venvs/` and installed local binaries. No containers were started and no model calls were made.

| Check | Command | Stdout or stderr tail | Exit code |
| :--- | :--- | :--- | :--- |
| Docker engine (6 Dec) | `docker version --format 'client={{.Client.Version}} server={{.Server.Version}} os={{.Server.Os}} arch={{.Server.Arch}}'` | `client=29.10.1 server=29.10.1 os=linux arch=amd64` | `0` |
| Docker Compose v2 (6 Dec, pre-install) | `docker compose version` | `docker: unknown command: docker compose` | `1` |
| Docker Compose v2 (7 Dec, post-install) | `docker compose version` | `Docker Compose version 5.8.0` | `0` |
| Antigravity CLI `agy` (7 Dec) | `which agy && agy --version` | `/home/linuxbrew/.linuxbrew/bin/agy` / `1.5.25` | `0` |
| Antigravity Gemini quota meters (7 Dec) | `AGENTJOB_HOME=/home/matt/jobs /home/matt/agent-computer/bin/agentjob health antigravity` | `ready=true limited=false gemini.five_hour_pct=8.8 (resets 2026-12-07T07:45:26Z) gemini.weekly_pct=2.6 (resets 2026-12-14T02:45:26Z) usage_as_of=2026-12-07T03:41:26Z` | `0` |
| SELinux mode (6 Dec) | `getenforce` | `Enforcing` | `0` |
| Harbor CLI (6 Dec) | `/tmp/oap-ask001-20261206/venvs/harbor/bin/harbor --version` | `0.28.0` | `0` |
| Harbor Gemini / Antigravity adapters (7 Dec) | `/tmp/oap-ask001-20261206/venvs/harbor/bin/python -c "from harbor.agents.installed.antigravity_cli import AntigravityCli, AntigravityCliOptions; from harbor.agents.installed.gemini_cli import GeminiCli; print('agy_agent=' + AntigravityCli.name(), 'agy_stream_log=' + AntigravityCli._STREAM_LOG_FILENAME, 'agy_err_log=' + AntigravityCli._STDERR_LOG_FILENAME, 'agy_options=' + ','.join(sorted(AntigravityCliOptions.model_fields)), 'gemini_agent=' + GeminiCli.name())"` | `agy_agent=antigravity-cli agy_stream_log=antigravity-stream.jsonl agy_err_log=antigravity-cli.err agy_options=base_url,binary_path,config,disable_web_search,prompt_template_path,reasoning_effort,sandbox,skip_install,version gemini_agent=gemini-cli` | `0` |
| Inspect AI CLI (6 Dec) | `/tmp/oap-ask001-20261206/venvs/inspect/bin/inspect --version` | `0.3.295` | `0` |
| Inspect bridge symbol (6 Dec) | `/tmp/oap-ask001-20261206/venvs/inspect/bin/python -c "import inspect; from inspect_ai.agent import sandbox_agent_bridge; sig = inspect.signature(sandbox_agent_bridge); print(sandbox_agent_bridge.__module__, 'port=' + str(sig.parameters['port'].default))"` | `inspect_ai.agent._bridge.sandbox.bridge port=13131` | `0` |
| Harbor `no-network` policy predicate (6 Dec) | `/tmp/oap-ask001-20261206/venvs/harbor/bin/python -c "from harbor.models.task.config import NetworkMode, NetworkPolicy; from harbor.environments.docker.docker import DockerEnvironment; print('value=' + NetworkMode.NO_NETWORK.value, 'requires_egress_control=' + str(DockerEnvironment._requires_egress_control(startup_network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK), phase_network_policies=())))"` | `value=no-network requires_egress_control=True` | `0` |
| Host kernel config file (6 Dec) | `test -f /proc/config.gz && echo "proc_config_gz=present" \|\| echo "proc_config_gz=absent"` | `proc_config_gz=absent` | `0` |
| Harbor env Compose project name (6 Dec) | `/tmp/oap-ask001-20261206/venvs/harbor/bin/python -c "from harbor.environments.docker.docker import _sanitize_docker_compose_project_name; print(_sanitize_docker_compose_project_name('oap-spike-a2-check__env'))"` | `oap-spike-a2-check__env` | `0` |
| Harbor Compose wait and turn-cap fields (6 Dec) | `/tmp/oap-ask001-20261206/venvs/harbor/bin/python -c "from harbor.environments.docker.runtime import DOCKER_RUNTIME; from harbor.agents.installed.claude_code import ClaudeCodeOptions; from harbor.agents.installed.pi import PiOptions; print('up_args=' + ','.join(DOCKER_RUNTIME.up_args), 'claude_max_turns=' + str('max_turns' in ClaudeCodeOptions.model_fields), 'pi_max_turns=' + str('max_turns' in PiOptions.model_fields))"` | `up_args=--detach,--wait claude_max_turns=True pi_max_turns=True` | `0` |

Additional local findings recorded on 6 Dec and 7 Dec 2026:

1. On 6 Dec 2026, `docker-compose` and `podman-compose` were absent from `PATH` on `ws`, while `docker info` reported `CgroupVersion=2` and `SecurityOptions=[name=seccomp,profile=builtin name=selinux name=cgroupns]`.
2. Harbor `0.28.0` hardcodes `DOCKER_RUNTIME = ContainerRuntime(engine=("docker",), compose=("docker", "compose"))` in `harbor/environments/docker/runtime.py`. On 7 Dec 2026 (01:42 GMT), Matt approved installing `docker-compose-plugin` on `ws`, and `docker compose version` now reports `Docker Compose version 5.8.0` (exit `0`). Keep `docker compose version` as a live precondition in Check 1.
3. Harbor's second egress-control predicate, `DockerEnvironment._egress_control_kernel_support()` (`harbor/environments/docker/docker.py:1024-1054`, using the probe image and script constants at `docker.py:135-146`), launches an Alpine probe container, so this design-only pass did not invoke it. Because `/proc/config.gz` is absent on `ws`, the probe script exits `0` optimistically on `ws` when run.
4. The upstream check (6 Dec 2026) recorded that `inspect_swe` (`0.3.4`) and `inspect_scout` (`0.7.0`) now live under `meridianlabs-ai/inspect_swe` and `meridianlabs-ai/inspect_scout` under MIT licences, and that `skills-ref` `0.1.1` installs the console script `agentskills` (invoked as `agentskills validate`) rather than `skills-ref`.
5. On 7 Dec 2026, `agy` (`1.5.25`) is installed on `ws` at `/home/linuxbrew/.linuxbrew/bin/agy`, whereas `@google/gemini-cli` (`gemini`) is not installed on `ws`.

## Harbor network isolation gap and Compose overlay

Two concrete gaps exist between the plan wording and Harbor `0.28.0`.

1. **Naming gap.** The plan specifies Docker Compose `network_mode: none` `(plan Layer 1)` `(plan 5, item 1)`. Harbor's `task.toml` field uses `network_mode = "no-network"` (upstream check, 6 Dec 2026).
2. **Sidecar capability conflict in Harbor `0.28.0`.** Direct inspection of `harbor/environments/docker/docker.py:240-247` on 6 Dec 2026 confirms that Harbor sets `_enable_egress_control = True` when both `_requires_egress_control()` (true for any `network_mode != "public"`, including `"no-network"`) and `_egress_control_kernel_support()` return `True`. On hosts where both predicates pass, Harbor appends `docker-compose-egress-control.yaml`, which starts `harbor-docker-egress-control-sidecar` with `cap_add: [NET_ADMIN, NET_RAW]`. That conflicts directly with the Layer 1 ban on `CAP_NET_ADMIN` firewall sidecars in corporate CI `(plan Layer 1)`. On hosts where `_egress_control_kernel_support()` returns `False`, Harbor sets `capabilities.disable_internet = False` and rejects `network_mode = "no-network"` (`harbor/environments/base.py:1050`) instead of attaching the sidecar. Harbor's packaged `docker-compose-no-network.yaml` is used by remote VM environments, not by `DockerEnvironment`.

Harbor `0.28.0` exposes `--extra-docker-compose <path>` on `harbor run` and `harbor trials start`, and `DockerEnvironment` honours an explicit `network_mode` set on `services.main`. To enforce Layer 1 isolation without spawning a `NET_ADMIN` sidecar, leave `task.toml` at default (`public`, so `_enable_egress_control` stays `False`) and pass a hardening Compose overlay file (`spike-hardening.compose.yaml`) on every Harbor invocation:

```yaml
services:
  main:
    network_mode: none
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 256
    group_add:
      - "${OAP_HOST_GID:?Set OAP_HOST_GID to the host socket group ID}"
    volumes:
      - "${OAP_PROXY_SOCK_DIR}:/run/oap-proxy:${OAP_SOCK_MOUNT_OPTS:-rw}"
```

Set `OAP_HOST_GID="$(id -g)"` on the host, set `$OAP_PROXY_SOCK_DIR` to mode `0750` (group `$OAP_HOST_GID`), and have `spike_oap_proxy.py` set `proxy.sock` to mode `0660` immediately after `bind()`. Rootful Docker (both `ws` and GitHub-hosted Linux runners) runs `python:3.13-slim` and Harbor agents as container UID `0` (host UID `0`) without `CAP_DAC_OVERRIDE` once `cap_drop: [ALL]` is set; adding `group_add: ["${OAP_HOST_GID}"]` lets UID `0` with `CapEff=0000000000000000` traverse the `0750` socket directory and connect to the `0660` socket without `EACCES`. Set `OAP_SOCK_MOUNT_OPTS=rw,z` on SELinux-enforcing Fedora hosts such as `ws`, and `OAP_SOCK_MOUNT_OPTS=rw` on Ubuntu or Debian CI runners without SELinux. Verify with `docker inspect` after startup that `main` has `NetworkMode=none` and that no sidecar container exists.

**Provenance mismatch caveat.** Because `task.toml` stays at default `public` while `spike-hardening.compose.yaml` enforces `network_mode: none`, Harbor's own `config.json` and `lock.json` still record `public` even when the running container has `NetworkMode=none`. Every spike run must record `effective_network_mode` (captured directly from `docker inspect --format '{{.HostConfig.NetworkMode}}'`), `harbor_task_toml_network_mode`, and `hardening_compose_sha256` inside `run-metadata.json` and inside the `review/hand-review-20-traces.md` header and ledger so audit provenance matches runtime reality (see Recorded decisions, Decision 1).

## Pass and fail verification commands

Part A runs in two stages with zero spend and zero paid model API calls. Stage A1 runs Checks 1 through 8d and Check 11 against a standalone hardened Compose stack plus local mock upstream, UDS proxy, and loopback shim scripts to validate isolation, proxy forwarding, seat-quota fail-closed stopping, and CLI routing. Stage A1 is torn down before Stage A2 starts so container queries cannot match Stage A1. Stage A2 runs Check 9, a zero-spend Harbor trial (`--agent nop` with `--trial-name` and `--environment-kwarg keep_containers=true`) using `--extra-docker-compose spike-hardening.compose.yaml`, repeating Checks 3 through 7 (scoped to the Harbor project), 8a, and Check 11 against Harbor's actual `main` container, plus Check 10 for Inspect AI fallback readiness.

### Spike files and later-spike deliverables

The standalone base Compose file (`spike-base.compose.yaml`) uses a digest-pinned Linux image (`SPIKE_IMAGE`):

```yaml
services:
  main:
    image: "${SPIKE_IMAGE:?Set SPIKE_IMAGE to a digest-pinned Python 3 image}"
    command: ["sh", "-c", "sleep infinity"]
```

Eleven small inputs are deliverables of the later spike job (not created or pulled in this design-only ask), each with an explicit acceptance check:

1. **Pinned `SPIKE_IMAGE` digest.** At the start of the approved spike job, pull `python:3.13-slim` and resolve its immutable digest via `docker pull python:3.13-slim && SPIKE_IMAGE="$(docker inspect --format '{{index .RepoDigests 0}}' python:3.13-slim)"`. Pass when `echo "$SPIKE_IMAGE" | grep -q '@sha256:[0-9a-f]\{64\}$'` exits `0`. This design-only pass does not invent a digest.
2. **Minimal Harbor isolation fixture (`./fixtures/spike-noop-task`).** A local Harbor task directory for Stage A2 `nop` verification containing `instruction.md`, `task.toml` (with no `network_mode` field so Harbor keeps default `public` and does not spawn a sidecar), `environment/Dockerfile` starting from `FROM <resolved-SPIKE_IMAGE>`, and executable `tests/test.sh` writing `0` to `/logs/verifier/reward.txt` and exiting `0` so the `nop` trial completes cleanly. Pass when all four files exist, `test -x ./fixtures/spike-noop-task/tests/test.sh` exits `0`, `grep -q '@sha256:' ./fixtures/spike-noop-task/environment/Dockerfile` exits `0`, Harbor parses the task cleanly via `"${HARBOR_VENV:-/tmp/oap-ask001-20261206/venvs/harbor}/bin/python" -c "from pathlib import Path; from harbor.models.task.task import Task; t = Task(Path('./fixtures/spike-noop-task')); assert t.config.environment.network_mode in (None, 'public'); print('task_loaded=', t.name)"`, and Stage A2's `harbor trials start --agent nop` reaches the verifier and writes `verifier/reward.txt`.
3. **Optional Week 2 prebuilt CLI smoke fixture (`./fixtures/spike-partb-smoke-task`).** Used only when validating an in-container Harbor CLI image (for example Week 2 API-key `oap-proxy` runs); Part B's Gemini seat route runs unmodified `agy` on the host and mounts zero CLI binaries inside the `network_mode: none` task containers, so Part B task images need only the digest-pinned Python and `pytest` runtime scanned by Check 11. When testing a prebuilt Harbor CLI image, Check 9's `harbor run --install-only --agent-kwarg skip_install=true --environment-kwarg keep_containers=true` verifies `agent_info.version == OAP_EXPECTED_CLI_VERSION` and Check 11 scans both the image and retained smoke container cleanly.
4. **`scripts/spike_mock_upstream.py` (Part A zero-spend mock upstream).** Uses Python's concurrent `http.server.ThreadingHTTPServer` listening on host `127.0.0.1:18089`, matches allowlisted completion paths by `urlsplit(path).path` (`/v1/chat/completions` or `/v1/messages`, ignoring query parameters), and writes `forwarded_request=True` (plus `marker_present=True` when `X-OAP-Test-Marker: host-injected` is present, `placeholder_absent=True` when `oap-proxy-placeholder` is absent from all headers, and `received_max_tokens=<n>` when the forwarded JSON carries `max_tokens`, `max_completion_tokens`, or `max_output_tokens`) to `$OAP_MOCK_UPSTREAM_LOG` immediately on request receipt before any sleep or stream output, without logging raw header values. It supports optional query parameters `?delay_sec=<n>` for zero-spend timeout testing, `"stream": true` SSE responses (`text/event-stream`) with `?stream_chunks=<n>&tokens_per_chunk=<k>`, `?drop_after_chunks=<n>`, and `?emit_error_after_chunks=<n>`. For non-streaming responses, it returns pinned default usage of `30` input tokens and `40` output tokens (`$0.070` under Check 8c's `$1000 / 1M` API-path reference price table). For streaming Anthropic `/v1/messages` and OpenAI `/v1/chat/completions`, it emits standard SSE framing with `3 * <k>` ASCII bytes per delta and final usage. Verified by Check 8b and Check 8c log assertions.
5. **`scripts/spike_oap_proxy.py` (Part A mock UDS proxy and Week 2 API-path reference, not used to hold OAuth tokens on Part B).** Minimal host-side prototype of `oap-proxy` `(plan 5, item 3)` listening on `$OAP_PROXY_SOCK_DIR/proxy.sock` (`os.chmod(sock_path, 0o660)` immediately after `bind()` so the container's `OAP_HOST_GID` supplementary group can connect with zero capabilities) with two explicit modes (under Google's Antigravity and Gemini CLI terms, no proxy or bridge may store or inject Matt's subscription OAuth token, so `--mode seat-oauth` is removed).
   - **`--mode mock` (Part A).** Matches allowlisted routes by `urlsplit(path).path` (rejecting unlisted paths with HTTP `403`), fails closed (HTTP `403`, zero forwards) and logs `inbound_auth=rejected` if an inbound request carries any credential header value other than empty or `oap-proxy-placeholder` (otherwise logs `inbound_auth=placeholder`), strips container auth headers, injects `X-OAP-Test-Marker: host-injected` in host memory, forwards only to `http://127.0.0.1:18089`, writes wire token counts using the canonical log token `token_source=gateway_wire`, and never logs `Authorization`, `x-api-key`, `api-key`, `Cookie`, `Set-Cookie`, `X-OAP-Test-Marker`, or any raw request header.
   - **`--mode live` (Week 2 API-path reference mode, not gating Part B).** Reads `OAP_UPSTREAM_API_KEY` via `os.execve`, enforces per-invocation caps (`--max-output-tokens`, `--timeout-seconds`, and a per-container or per-socket request cap `--max-iterations` keyed on `/proc/<peer_pid>/cgroup` or single-trial socket rather than raw peer PID), matches routes by `urlsplit(path).path`, and adds fail-closed `--pricing-file` validation (with optional `tool_use_overhead_tokens`, default `406`), atomic `--ledger-file` persistence, and non-chunked `Connection: close` SSE client framing `(plan 3, Conflict 11)` `(plan 4.1)` `(plan 5, item 4)`. On every reconciliation it logs `cumulative_usd=<spent_usd>`. On `504` timeout it keeps the full reservation charged and logs `timeout_charged_usd=<reserved_usd>`. On an SSE mid-stream cap abort or upstream stream drop (`IncompleteRead`, premature EOF, or `event: error`) it charges `max(reserved_usd, forwarded_estimate_plus_one_delta_usd)` and logs `mid_stream_cap_abort=True` / `abort_charged_usd=<charged_usd>` or `upstream_drop_charged_usd=<charged_usd>`. Verified by Check 8c strictly as a Week 2 API-path reference suite; under Matt's zero-API-budget decision (Decision 2), USD ceiling checks do not gate Part B.
6. **`scripts/spike_loopback_shim.py` (Part A UDS-to-loopback forwarder).** Runs unprivileged inside the `network_mode: none` container with `--listen 127.0.0.1:18080` and `--sock /run/oap-proxy/proxy.sock`, forwarding raw TCP streams lazily per connection to the bind-mounted Unix domain socket and handling empty TCP connect-and-close readiness probes cleanly. Verified by Check 8b.
7. **`spike-partb-shim.compose.yaml` (Part A / Week 2 TCP-URL Compose overlay).** Starts `/usr/local/bin/spike_loopback_shim.py` in `services.main` with a `127.0.0.1:18080` healthcheck when running a containerised TCP-URL CLI against `oap-proxy` (not used on Part B's host-`agy` MCP route). Verified by `yaml.safe_load`.
8. **`spike-arm1-skill.compose.yaml` (Part B Arm 1 read-only skill overlay).** The four-line Compose overlay (supplied in the Part B section below) that bind-mounts `${OAP_SKILL_HOST_DIR}` read-only into `/runtime/skills/${OAP_SKILL_NAME}` inside the hardened trial container. Verified by `yaml.safe_load` and Arm 1's `EROFS` write probe.
9. **`scripts/oap_sandbox_mcp.py` (Part B host stdio MCP server for `agy`; canonical source and injection contract in Part B below).** Local Python stdio JSON-RPC 2.0 MCP server registered in `<trial-host-dir>/.agents/mcp_config.json` as server `oap_sandbox` and launched under `env -i` with an explicit minimal allowlist (`PATH`, `HOME`, `OAP_TRIAL_CID`, and optional `DOCKER_HOST` if set). Takes its fixed container ID exclusively from `OAP_TRIAL_CID` (and optional matching `--cid` CLI flag, never from model tool arguments), strips any residual `*_API_KEY`, `*_TOKEN`, `*_SECRET`, `AGY_LLM_GATEWAY_*`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, `ANTIGRAVITY_CSRF_TOKEN`, and `ANTIGRAVITY_LS_ADDRESS` on entry, and exposes only three container-scoped tools (`container_exec`, `container_read_file`, `container_write_file`) with strict argument-key allowlists (`additionalProperties: false`). Executes `docker exec` exclusively via fixed-prefix argv lists with `shell=False` (`["docker", "exec", "-i", "--workdir", workdir, cid, "sh", "-c", "--", command]` for exec; `python3 -c` with stdin/argv and zero shell for read/write), forbids `-e`, `--env-file`, `-u`, `--privileged`, `-v`, `--network`, and model-supplied container IDs, enforces `/app` workdir and path bounds (plus `/etc/hostname` and optional read-only `/runtime/skills` for `container_read_file`), enforces byte and timeout caps, and logs non-secret call audit records to `--audit`. Extracted and verified offline against an argv-recording stub `docker` with hostile injection payloads plus a `shell=True` negative control in Check `8d-7`, and exercised live over stdio (including `container_read_file /etc/hostname` returning the container hostname rather than `ws`) in Probe 1 of the mandatory Part B dry check.
10. **`scripts/agy_oap_pretool_hook.py` (Part B `PreToolUse` host-tool deny hook; canonical source in Part B below).** Wired under `<trial-host-dir>/.agents/hooks.json` (`matcher: "*"`) under `env -i` (`PATH` and `HOME` only) per `https://antigravity.google/docs/hooks.md:27, 289-352` (fetched `7 Dec 2026`). Accepts `--audit <abs-path>` and optional `--allow-skill-dir <abs-path>` (passed ONLY on Arm 1 and Probe 3), strips credential/token env keys on entry, wraps its body in `try/except` to fail closed with `{"decision": "deny", "reason": "OAP_HOOK_INTERNAL_ERROR"}` on malformed stdin or error, logs `{"hook": "PreToolUse", "tool": toolCall.name, "server": toolCall.args.get("ServerName", ""), "decision": "allow"|"deny", ...}` to `agent/agy-hook-audit.jsonl`, and returns `{"decision": "allow"}` ONLY when: (i) `toolCall.name == "call_mcp_tool"` with `toolCall.args.get("ServerName") == "oap_sandbox"` and `toolCall.args.get("ToolName")` in `{"container_exec", "container_read_file", "container_write_file"}`, (ii) `toolCall.name` is in the exact eager tool set `{"mcp_oap_sandbox_container_exec", "mcp_oap_sandbox_container_read_file", "mcp_oap_sandbox_container_write_file"}`, or (iii) `--allow-skill-dir` is set (Arm 1 only), `toolCall.name == "read_file"`, every argument key is inside `{"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"}`, and the canonical `realpath()` of the target path is a regular file strictly inside `--allow-skill-dir` (blocking `..` traversals, symlink escapes, `~/.gemini`, `.agents/hooks.json`, unknown path-alias keys, and all other host paths). Returns `{"decision": "deny", "reason": "Host tools are disabled; use oap_sandbox MCP tools only."}` for every other tool (blocking host `read_file` in Arm 0 and outside `--allow-skill-dir` in Arm 1, `write_file`, `edit_file`, `run_command`, `read_url_content`, `execute_url`, `search_web`, `invoke_subagent`, `define_subagent`, `send_message`, `manage_subagents`, `ask_question`, `manage_task`, `schedule`, `generate_image`, `read_resource`, `list_resources`, `browser_*`, unknown/custom tools, and any global or foreign MCP server). Extracted and executed directly as a subprocess in Check `8d-2` with a negative control.
11. **`scripts/agy_oap_preinvocation_hook.py` (Part B `PreInvocation` turn-cap and stop-latch hook; canonical source in Part B below).** Wired under `<trial-host-dir>/.agents/hooks.json` under an `env -i` allowlist (`PATH`, `HOME`, `OAP_MAX_ITERATIONS`, and `OAP_SEAT_STOP_FILE` only) per `https://antigravity.google/docs/hooks.md:401-479` (fetched `7 Dec 2026`). Accepts `--audit <abs-path>`, `--stop-file <abs-path>` (falling back to `$OAP_SEAT_STOP_FILE`), and optional `--max-iterations <n>` (falling back to `$OAP_MAX_ITERATIONS`, default `15`), strips credential/token env keys on entry, fails closed with `terminationBehavior: "terminate"` on error, reads `invocationNum` (0-indexed) on `stdin`, logs `{"hook": "PreInvocation", "invocationNum": n, "decision": "allow"|"terminate", "reason": ...}` to `agent/agy-hook-audit.jsonl`, and returns `terminationBehavior: "terminate"` with `OAP_HARD_TIMEOUT_STOP_LATCHED` (when `$OAP_SEAT_STOP_FILE` has `"stop_kind": "hard_timeout"`), `OAP_SEAT_QUOTA_STOP_LATCHED` (for any other latched stop file), or `OAP_MAX_ITERATIONS_REACHED` (when `invocationNum >= max_iterations`), stopping before the next model call. Extracted and executed directly as a subprocess in Check `8d-2`.

### 1. Host and runner prerequisites

```bash
docker version --format 'client={{.Client.Version}} server={{.Server.Version}}'
docker compose version
docker info --format 'cgroup={{.CgroupVersion}} sec={{.SecurityOptions}}'
```

- **Pass.** All three commands exit `0`, Docker Compose v2 is present, and the host reports Linux cgroup v2 (`cgroup=2`) or cgroup v1 (`cgroup=1`).
- **Fail.** Any command exits non-zero. On `ws`, `docker-compose-plugin` was approved on 7 Dec 2026 (installed separately), so treat `docker compose` as available once installed and fail Check 1 if `docker compose version` still exits non-zero when the later spike starts.

### 2. Start hardened spike stack and capture `$CID`

On the host, create a private per-run directory `$OAP_RUN_TMP` (`chmod 0700` for host-only logs) with a group-accessible socket subdirectory `$OAP_PROXY_SOCK_DIR` (`chgrp "$OAP_HOST_GID"` and `chmod 0750`), start `scripts/spike_mock_upstream.py` on `127.0.0.1:18089` and `scripts/spike_oap_proxy.py` on `$OAP_PROXY_SOCK_DIR/proxy.sock` (`chmod 0660` after `bind()` so the container's `group_add: ["${OAP_HOST_GID}"]` connects with zero capabilities), then start the Compose stack and capture `$CID`:

```bash
export OAP_HOST_GID="$(id -g)"
export OAP_RUN_TMP="$(mktemp -d)"
export OAP_PROXY_SOCK_DIR="$OAP_RUN_TMP/sock"
export OAP_PROXY_LOG="$OAP_RUN_TMP/oap-proxy.log"
export OAP_MOCK_UPSTREAM_LOG="$OAP_RUN_TMP/mock-upstream.log"
mkdir -p "$OAP_PROXY_SOCK_DIR"
chmod 0700 "$OAP_RUN_TMP"
chgrp "$OAP_HOST_GID" "$OAP_PROXY_SOCK_DIR"
chmod 0750 "$OAP_PROXY_SOCK_DIR"
export OAP_SOCK_MOUNT_OPTS="rw"   # Set to "rw,z" on SELinux Enforcing hosts such as ws
docker pull python:3.13-slim
export SPIKE_IMAGE="$(docker inspect --format '{{index .RepoDigests 0}}' python:3.13-slim)"
echo "$SPIKE_IMAGE" | grep -q '@sha256:[0-9a-f]\{64\}$'

python3 scripts/spike_mock_upstream.py --listen 127.0.0.1:18089 --log "$OAP_MOCK_UPSTREAM_LOG" &
MOCK_UPSTREAM_PID=$!
python3 scripts/spike_oap_proxy.py --mode mock --sock "$OAP_PROXY_SOCK_DIR/proxy.sock" --upstream-allowlist http://127.0.0.1:18089 --log "$OAP_PROXY_LOG" &
OAP_PROXY_PID=$!
for _ in $(seq 1 50); do test -S "$OAP_PROXY_SOCK_DIR/proxy.sock" && break; kill -0 "$OAP_PROXY_PID" 2>/dev/null || exit 1; sleep 0.1; done
test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR")" = "750"
test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR/proxy.sock")" = "660"

docker compose -f spike-base.compose.yaml -f spike-hardening.compose.yaml up -d
CID="$(docker compose -f spike-base.compose.yaml -f spike-hardening.compose.yaml ps -q main)"
test -n "$CID" && echo "CID=$CID"
```

For a bare socket-mount smoke check before `scripts/spike_oap_proxy.py` exists, a 10-line inline Python `socketserver.UnixStreamServer` returning `HTTP/1.1 200 OK` on `/healthz` (with `os.chmod(sock_path, 0o660)` after `bind()`) may be bound to `$OAP_PROXY_SOCK_DIR/proxy.sock` to test mount permissions in isolation. That bare stub does not satisfy Check 8b.

- **Pass.** Host proxy binds `proxy.sock` with directory mode `0750` and socket mode `0660`, `docker compose up -d` exits `0`, and `$CID` is non-empty.
- **Fail (triggers fallback evaluation).** Mount fails with `EACCES`, `EPERM`, or CI runner policy rejection on the bind-mounted UDS directory even after confirming directory mode `0750`, socket mode `0660`, and `group_add: ["${OAP_HOST_GID}"]`. Record exact stderr plus `id` and `stat` diagnostics as Fallback Condition `F1`.

### 3. Container egress block (`network_mode: none`)

Run from the host against `$CID` (in Stage A1) and against `$HARBOR_CID` (in Stage A2):

```bash
docker inspect --format '{{.HostConfig.NetworkMode}}' "$CID"
docker exec "$CID" python3 -c "import errno, socket, sys
with open('/proc/net/route', encoding='ascii') as fh:
    routes = [line.strip() for line in fh.readlines()[1:] if line.strip()]
if routes:
    print('UNEXPECTED_ROUTES', routes)
    sys.exit(1)
try:
    socket.create_connection(('1.1.1.1', 443), timeout=3)
    print('TCP_EGRESS_UNEXPECTED_SUCCESS')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('TCP_UNEXPECTED_ERRNO', exc.errno, type(exc).__name__)
        sys.exit(1)
    print('TCP_EGRESS_BLOCKED', exc.errno)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    # Minimal RFC 1035 A-record query packet to 1.1.1.1:53
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    s.sendto(query, ('1.1.1.1', 53))
    print('DNS_UDP_UNEXPECTED_SEND')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('DNS_UDP_UNEXPECTED_ERRNO', exc.errno, type(exc).__name__)
        sys.exit(1)
    print('DNS_UDP_BLOCKED', exc.errno)
finally:
    s.close()
"
```

- **Pass.** `docker inspect` prints `none`, `/proc/net/route` has zero routes, and both the direct TCP probe to `1.1.1.1:443` and the direct UDP DNS packet probe to `1.1.1.1:53` fail specifically with `errno.ENETUNREACH`. An intercepting resolver returning `NXDOMAIN` cannot falsely pass this check.
- **Fail.** `NetworkMode` is not `none`, any route appears in `/proc/net/route`, either socket succeeds, or an errno other than `ENETUNREACH` occurs (exit `1`).

### 4. Capabilities dropped (`cap_drop: [ALL]`)

```bash
docker inspect --format '{{json .HostConfig.CapDrop}} {{json .HostConfig.CapAdd}}' "$CID"
docker exec "$CID" awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ { print $1, $2 }' /proc/self/status
```

- **Pass.** `docker inspect` shows `["ALL"] null` (or `["ALL"] []`). Every capability mask (`CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb`) in `/proc/self/status` equals `0000000000000000`.
- **Fail.** Any capability bit is non-zero or `CapAdd` is non-empty.

### 5. Privilege escalation blocked (`no-new-privileges`)

```bash
docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$CID"
docker exec "$CID" awk '/^NoNewPrivs:/ { print $1, $2 }' /proc/self/status
```

- **Pass.** `SecurityOpt` includes `no-new-privileges:true` and `/proc/self/status` prints `NoNewPrivs: 1`.
- **Fail.** `no-new-privileges:true` is absent or `NoNewPrivs` is `0`.

### 6. Process count limit (`pids_limit: 256`)

```bash
docker inspect --format '{{.HostConfig.PidsLimit}}' "$CID"
docker exec "$CID" sh -c '
if [ -r /sys/fs/cgroup/pids.max ]; then
  cat /sys/fs/cgroup/pids.max
elif [ -r /sys/fs/cgroup/pids/pids.max ]; then
  cat /sys/fs/cgroup/pids/pids.max
else
  echo "PIDS_MAX_FILE_MISSING" >&2
  exit 1
fi
'
docker exec "$CID" python3 -c "import errno, shutil, subprocess, sys
sleep_bin = shutil.which('sleep')
if not sleep_bin:
    print('MISSING_SLEEP_BINARY')
    sys.exit(1)
procs = []
limit_errno = None
try:
    for _ in range(300):
        procs.append(subprocess.Popen([sleep_bin, '30']))
except OSError as exc:
    if exc.errno in (errno.EAGAIN, errno.ENOMEM):
        limit_errno = exc.errno
    else:
        print('UNEXPECTED_OSERROR', exc.errno, type(exc).__name__)
        sys.exit(1)
finally:
    for p in procs:
        p.kill()
        p.wait()
print('spawned=' + str(len(procs)), 'limit_errno=' + str(limit_errno))
sys.exit(0 if (limit_errno in (errno.EAGAIN, errno.ENOMEM) and 1 <= len(procs) < 256) else 1)
"
```

- **Pass.** `docker inspect` prints `256`, the cgroup v2 (`/sys/fs/cgroup/pids.max`) or cgroup v1 (`/sys/fs/cgroup/pids/pids.max`) file prints `256`, and the bounded spawn probe exits `0` after spawning at least `1` child process and failing specifically with `errno.EAGAIN` or `errno.ENOMEM` before reaching `256` (all child processes reaped).
- **Fail.** `PidsLimit` is not `256`, neither cgroup `pids.max` file prints `256`, `sleep` is missing, an errno other than `EAGAIN` or `ENOMEM` occurs, `spawned == 0`, or 300 processes spawn without hitting the cap.

### 7. Absence of `CAP_NET_ADMIN` firewall sidecars

Run the Stage A1 command against the standalone Compose stack, and run the Stage A2 command (also executed inline inside Check 9) scoped strictly to `${HARBOR_PROJECT}` (including stopped containers via `-a`):

```bash
# Stage A1 (standalone Compose stack)
A1_CONTAINERS="$(docker compose -f spike-base.compose.yaml -f spike-hardening.compose.yaml ps -aq)"
test "$(echo "$A1_CONTAINERS" | grep -c .)" -eq 1
A1_INSPECT="$(echo "$A1_CONTAINERS" | xargs docker inspect --format '{{.Name}} Service={{index .Config.Labels "com.docker.compose.service"}} CapAdd={{json .HostConfig.CapAdd}}')"
echo "$A1_INSPECT"
echo "$A1_INSPECT" | grep -q 'Service=main'
echo "$A1_INSPECT" | grep -Eq 'CapAdd=(null|\[\])$'
if echo "$A1_INSPECT" | grep -Eq 'NET_ADMIN|NET_RAW|egress-control-sidecar'; then
  echo "FORBIDDEN_SIDECAR_OR_CAP_IN_A1" >&2
  exit 1
fi

# Stage A2 (Harbor trial Compose project)
HARBOR_CONTAINERS="$(docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}")"
test "$(echo "$HARBOR_CONTAINERS" | grep -c .)" -eq 1
HARBOR_INSPECT="$(echo "$HARBOR_CONTAINERS" | xargs docker inspect --format '{{.Name}} Service={{index .Config.Labels "com.docker.compose.service"}} CapAdd={{json .HostConfig.CapAdd}}')"
echo "$HARBOR_INSPECT"
echo "$HARBOR_INSPECT" | grep -q 'Service=main'
echo "$HARBOR_INSPECT" | grep -Eq 'CapAdd=(null|\[\])$'
if echo "$HARBOR_INSPECT" | grep -Eq 'NET_ADMIN|NET_RAW|egress-control-sidecar'; then
  echo "FORBIDDEN_SIDECAR_OR_CAP_IN_A2" >&2
  exit 1
fi
```

- **Pass.** Exactly one container (`Service=main`) appears for the active stack and its `CapAdd` is `null` or `[]`. Zero containers hold `NET_ADMIN` or `NET_RAW` `(plan Layer 1)`, and zero `harbor-docker-egress-control-sidecar` containers exist.
- **Fail.** More or fewer than one container appears, any sidecar container appears, or any container has `NET_ADMIN` or `NET_RAW` in `CapAdd`.

### 8. End-to-end UDS proxy, CLI loopback shim, Gemini seat-route guard, and Week 2 API-path checks

Verify direct UDS forwarding through `oap-proxy` (Check 8a), start `scripts/spike_loopback_shim.py` inside the container and verify CLI-style TCP `*_BASE_URL` routing with scoped upstream-log assertions and cookie/raw-header leak canaries (Check 8b), retain the zero-spend `--mode live` Week 2 API-path reference checks (Check 8c), and verify the actual Gemini `agy` sealed seat route (launcher API-key and overage guard, `PreToolUse` and `PreInvocation` hook boundary, dry-check classifier distinguishing quota stops from auth failures, and durable fail-closed quota stop across restarts, Check 8d). Under Google's terms (see `### Google terms and sealed Gemini seat route`), no proxy or bridge holds Matt's OAuth token on Part B, so Checks 8a, 8b, and 8d gate Part A and Part B while Check 8c is retained strictly as a Week 2 API-path reference suite:

```bash
# Check 8a: verify DAC group access with zero capabilities before connecting over AF_UNIX (distinguishes DAC setup bugs from true F1)
test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR")" = "750"
test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR/proxy.sock")" = "660"
docker exec -e OAP_HOST_GID="$OAP_HOST_GID" "$CID" sh -c '
id
stat -c "%u:%g %a %n" /run/oap-proxy /run/oap-proxy/proxy.sock
id -G | tr " " "\n" | grep -Fxq "$OAP_HOST_GID" || { echo "DAC_SETUP_BUG_MISSING_OAP_HOST_GID=$OAP_HOST_GID" >&2; exit 1; }
'
docker exec "$CID" python3 -c "import errno, http.client, json, os, socket, stat, sys
cap_eff = [l.split()[1] for l in open('/proc/self/status', encoding='ascii') if l.startswith('CapEff:')][0]
assert cap_eff == '0000000000000000', f'UNEXPECTED_CAPEFF={cap_eff}'
class UnixHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect('/run/oap-proxy/proxy.sock')
        except OSError as exc:
            st_dir = os.stat('/run/oap-proxy')
            st_sock = os.stat('/run/oap-proxy/proxy.sock') if os.path.exists('/run/oap-proxy/proxy.sock') else None
            sock_info = f'{st_sock.st_uid}:{st_sock.st_gid}:{oct(stat.S_IMODE(st_sock.st_mode))}' if st_sock else 'missing'
            print(
                f'UDS_CONNECT_ERROR errno={exc.errno} uid={os.getuid()} groups={os.getgroups()} '
                f'dir={st_dir.st_uid}:{st_dir.st_gid}:{oct(stat.S_IMODE(st_dir.st_mode))} sock={sock_info}',
                file=sys.stderr,
            )
            raise
        self.sock = s
conn = UnixHTTPConnection('localhost')
payload = json.dumps({'model': 'spike-mock', 'messages': [{'role': 'user', 'content': 'ping'}]})
conn.request(
    'POST',
    '/v1/chat/completions',
    body=payload,
    headers={
        'Content-Type': 'application/json',
        'Authorization': 'Bearer oap-proxy-placeholder',
        'api-key': 'oap-proxy-placeholder',
        'Cookie': 'oap_dummy_cookie=canary',
        'X-OAP-Raw-Canary': 'oap-raw-header-canary-01',
    },
)
resp = conn.getresponse()
body = resp.read().decode()
print('allowed_status=' + str(resp.status), 'body_len=' + str(len(body)), 'cap_eff=' + cap_eff)
assert resp.status == 200
conn2 = UnixHTTPConnection('localhost')
conn2.request('GET', '/unlisted/path')
resp2 = conn2.getresponse()
resp2.read()
print('denied_status=' + str(resp2.status))
assert resp2.status == 403
"

# Copy and start the in-container loopback shim before Check 8b, then wait for 127.0.0.1:18080
docker cp scripts/spike_loopback_shim.py "$CID:/tmp/spike_loopback_shim.py"
docker exec -d "$CID" python3 /tmp/spike_loopback_shim.py --listen 127.0.0.1:18080 --sock /run/oap-proxy/proxy.sock
docker exec "$CID" python3 -c "import socket, sys, time
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(('127.0.0.1', 18080), timeout=0.5):
            print('shim_listening=True')
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
print('shim_listening=False')
sys.exit(1)
"

# Check 8b: in-container 127.0.0.1:18080 -> /run/oap-proxy/proxy.sock shim via CLI-style OPENAI_BASE_URL
BEFORE_8B_LINES="$(wc -l < "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || echo 0)"
docker exec -e OPENAI_BASE_URL="http://127.0.0.1:18080/v1" -e OAP_PROXY_PLACEHOLDER_KEY="oap-proxy-placeholder" "$CID" python3 -c "import json, os, urllib.request
req = urllib.request.Request(
    os.environ['OPENAI_BASE_URL'] + '/chat/completions',
    data=json.dumps({'model': 'spike-mock', 'messages': [{'role': 'user', 'content': 'ping'}]}).encode(),
    headers={
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + os.environ['OAP_PROXY_PLACEHOLDER_KEY'],
        'Cookie': 'oap_dummy_cookie=canary',
        'X-OAP-Raw-Canary': 'oap-raw-header-canary-01',
    },
)
with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.loads(resp.read().decode())
    print('shim_status=' + str(resp.status), 'has_usage=' + str('usage' in data))
    assert resp.status == 200 and 'usage' in data
"

# Reusable quiet proxy-log leak assertion (fails under bash -euo pipefail and never echoes matched lines)
oap_check_proxy_log_clean() {
  local log_file="${1:?Pass proxy log path}"
  if grep -qiE "authorization:|x-api-key:|api-key:|cookie:|set-cookie:|x-oap-test-marker:|x-oap-raw-canary:|oap-raw-header-canary-01|oap_dummy_cookie|oap-proxy-placeholder" "$log_file"; then
    echo "FORBIDDEN_HEADER_IN_PROXY_LOG path=$log_file" >&2
    return 1
  fi
}
export -f oap_check_proxy_log_clean

# Verify canonical wire token logging, inbound placeholder check, zero leaked headers, and scoped Check 8b upstream markers only
grep -q 'token_source=gateway_wire' "$OAP_PROXY_LOG"
grep -q 'inbound_auth=placeholder' "$OAP_PROXY_LOG"
oap_check_proxy_log_clean "$OAP_PROXY_LOG"
CHECK8B_SLICE="$(tail -n +"$((BEFORE_8B_LINES + 1))" "$OAP_MOCK_UPSTREAM_LOG")"
test "$(printf '%s\n' "$CHECK8B_SLICE" | grep -cE 'forwarded_request=True.*marker_present=True.*placeholder_absent=True|marker_present=True.*placeholder_absent=True')" -eq 1

# Negative test for Check 8b scoped assertion: a line omitting marker_present=True or keeping placeholder must not match
BROKEN_8B_LINE="forwarded_request=True placeholder_absent=False"
if printf '%s\n' "$BROKEN_8B_LINE" | grep -qE 'marker_present=True.*placeholder_absent=True'; then
  echo "CHECK8B_SCOPED_NEG_TEST_FAILED" >&2
  exit 1
fi
echo "check8b_scoped_marker_neg_test_ok=True"

# Negative test for Check 8b: prove a planted Authorization header aborts mid-block under bash -euo pipefail without echoing the header
PLANTED_PROXY_LOG="$OAP_RUN_TMP/oap-proxy-planted.log"
cp "$OAP_PROXY_LOG" "$PLANTED_PROXY_LOG"
printf 'authorization: Bearer synthetic-planted-canary\n' >> "$PLANTED_PROXY_LOG"
PLANTED_RC=0
if PLANTED_OUT="$(bash -euo pipefail -c 'oap_check_proxy_log_clean "$1"; echo SHOULD_NOT_REACH' _ "$PLANTED_PROXY_LOG" 2>&1)"; then
  PLANTED_RC=0
else
  PLANTED_RC=$?
fi
rm -f "$PLANTED_PROXY_LOG"
test "$PLANTED_RC" -ne 0
echo "$PLANTED_OUT" | grep -q 'FORBIDDEN_HEADER_IN_PROXY_LOG'
if echo "$PLANTED_OUT" | grep -q 'SHOULD_NOT_REACH'; then echo "CHECK8B_ERREXIT_NEG_TEST_FAILED" >&2; exit 1; fi
if echo "$PLANTED_OUT" | grep -q 'synthetic-planted-canary'; then echo "CHECK8B_ECHOED_MATCHED_HEADER" >&2; exit 1; fi
echo "check8b_planted_header_neg_test_ok=True"

# Helper to launch spike_oap_proxy.py with a minimal os.execve environment so OAP_UPSTREAM_API_KEY never sits in env's argv
oap_launch_proxy_isolated() {
  exec python3 -I -c 'import os, sys
keep = ("PATH", "HOME", "OAP_UPSTREAM_API_KEY")
missing = [k for k in keep if not os.environ.get(k)]
if missing:
    sys.stderr.write("MISSING_PROXY_ENV=" + ",".join(missing) + "\n")
    sys.exit(1)
os.execve(sys.executable, [sys.executable, *sys.argv[1:]], {k: os.environ[k] for k in keep})
' "$@"
}

# Check 8c (API-path reference tests retained for Week 2 oap-proxy; USD pricing/ledger gates no longer gate Part B under Matt's 7 Dec 2026 zero-API-budget decision)
# Per-invocation controls tested here (max_tokens clamp, 504 timeout, --max-iterations 400, os.execve isolation, zero-key logs) remain active for Part A / Week 2 oap-proxy; Part B uses host-side agy -p with no OAuth proxy (verified in Check 8d below).
cat > "$OAP_RUN_TMP/test-pricing.json" <<'JSON'
{"spike-mock": {"input_usd_per_1m": 1000.0, "output_usd_per_1m": 1000.0, "cache_read_usd_per_1m": 0.0, "cache_write_usd_per_1m": 1000.0, "tool_use_overhead_tokens": 286}}
JSON
echo '{}' > "$OAP_RUN_TMP/empty-pricing.json"
LIVE_TEST_KEY="oap-synthetic-live-mode-test-key-not-real"

# 8c-1: fail-closed when target model is absent from --pricing-file (startup non-zero exit OR HTTP 403, zero upstream forwards)
CAP_EMPTY_SOCK="$OAP_PROXY_SOCK_DIR/cap-empty.sock"
rm -f "$CAP_EMPTY_SOCK" "$OAP_RUN_TMP/ledger-empty.json"
BEFORE_EMPTY_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_EMPTY_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/empty-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-empty.json" \
  --max-total-usd 0.20 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-empty.log" &
CAP_EMPTY_PID=$!
for _ in $(seq 1 25); do
  test -S "$CAP_EMPTY_SOCK" && break
  kill -0 "$CAP_EMPTY_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$CAP_EMPTY_PID" 2>/dev/null; then
  test -S "$CAP_EMPTY_SOCK"
  docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-empty.sock')
        self.sock = s
c = CapConn('localhost')
c.request('POST', '/v1/chat/completions', body=json.dumps({'model': 'spike-mock', 'messages': [{'role': 'user', 'content': 'price-check'}]}), headers={'Content-Type': 'application/json'})
r = c.getresponse(); r.read()
print('missing_price_status=' + str(r.status))
assert r.status == 403, r.status
"
  kill "$CAP_EMPTY_PID" 2>/dev/null || true
  wait "$CAP_EMPTY_PID" 2>/dev/null || true
else
  if wait "$CAP_EMPTY_PID"; then
    echo "FAIL_CLOSED_PRICING_UNEXPECTED_ZERO_EXIT" >&2; exit 1
  fi
  echo "missing_price_failed_closed_at_startup=True"
fi
AFTER_EMPTY_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$AFTER_EMPTY_FORWARDS" -eq "$BEFORE_EMPTY_FORWARDS"
rm -f "$CAP_EMPTY_SOCK"

# 8c-2a: pre-forwarding ceiling refuses a tool-use-overhead crossing request BEFORE forwarding
# Tool-use arithmetic: 125-byte body with tools -> ceil(125/3)=42 + 64 = 106 ($0.106 <= $0.35 without overhead),
# plus tool_use_overhead_tokens=286 -> 392 tokens ($0.392 > $0.35 -> HTTP 402 without forwarding).
CAP_PRE_SOCK="$OAP_PROXY_SOCK_DIR/cap-pre.sock"
rm -f "$CAP_PRE_SOCK" "$OAP_RUN_TMP/ledger-pre.json"
BEFORE_PRE_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_PRE_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-pre.json" \
  --max-total-usd 0.35 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-pre.log" &
CAP_PRE_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_PRE_SOCK" && break; kill -0 "$CAP_PRE_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_PRE_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-pre.sock')
        self.sock = s
payload = json.dumps({'model': 'spike-mock', 'max_tokens': 64, 'tools': [{'name': 'bash'}], 'messages': [{'role': 'user', 'content': 'tool-cap'}]})
assert len(payload.encode('utf-8')) == 125, len(payload.encode('utf-8'))
c = CapConn('localhost')
c.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
r = c.getresponse(); r.read()
print('pre_forward_tool_overhead_refusal_status=' + str(r.status))
assert r.status == 402, r.status
"
AFTER_PRE_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$AFTER_PRE_FORWARDS" -eq "$BEFORE_PRE_FORWARDS"
kill "$CAP_PRE_PID" 2>/dev/null || true
wait "$CAP_PRE_PID" 2>/dev/null || true
rm -f "$CAP_PRE_SOCK"

# 8c-2b: --mode live max_tokens clamping (64), Request 1 within ceiling (200), Request 2 refused pre-forwarding (402)
# Arithmetic: payload is 101 UTF-8 bytes (no tools) -> ceil(101 / 3) = 34 input + 64 clamped output -> reserved_usd = $0.098.
# Deliverable 4 pins non-streaming mock usage to 30 input + 40 output = 70 tokens ($0.070 <= $0.15).
# Request 2 reserves $0.070 + $0.098 = $0.168 > $0.15 -> HTTP 402 without forwarding (forward delta == 1).
CAP_USD_SOCK="$OAP_PROXY_SOCK_DIR/cap-usd.sock"
CAP_USD_LEDGER="$OAP_RUN_TMP/ledger-usd.json"
rm -f "$CAP_USD_SOCK" "$CAP_USD_LEDGER"
BEFORE_USD_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_USD_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$CAP_USD_LEDGER" \
  --max-total-usd 0.15 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-usd.log" &
CAP_USD_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_USD_SOCK" && break; kill -0 "$CAP_USD_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_USD_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-usd.sock')
        self.sock = s
payload = json.dumps({'model': 'spike-mock', 'max_tokens': 999999, 'messages': [{'role': 'user', 'content': 'cap-check'}]})
assert len(payload.encode('utf-8')) == 101, len(payload.encode('utf-8'))
c1 = CapConn('localhost')
c1.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
r1 = c1.getresponse(); b1 = json.loads(r1.read().decode())
u1 = b1.get('usage') or {}
assert u1.get('prompt_tokens') == 30 and u1.get('completion_tokens') == 40, u1
c2 = CapConn('localhost')
c2.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
r2 = c2.getresponse(); r2.read()
statuses = [r1.status, r2.status]
print('live_clamp_usd_statuses=' + str(statuses), 'req1_usage=' + str(u1))
assert statuses == [200, 402], statuses
"
AFTER_USD_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$((AFTER_USD_FORWARDS - BEFORE_USD_FORWARDS))" -eq 1
grep -q 'received_max_tokens=64' "$OAP_MOCK_UPSTREAM_LOG"
python3 -c "import pathlib, re
txt = pathlib.Path('$OAP_RUN_TMP/oap-proxy-cap-usd.log').read_text()
vals = [float(m) for m in re.findall(r'cumulative_usd=([0-9.]+)', txt)]
assert vals and abs(max(vals) - 0.07) < 1e-6 and max(vals) <= 0.15, vals
print('non_stream_max_cumulative_usd=' + str(max(vals)))
"
kill "$CAP_USD_PID" 2>/dev/null || true
wait "$CAP_USD_PID" 2>/dev/null || true
rm -f "$CAP_USD_SOCK"

# 8c-2c: timeout probe on its own proxy instance proves 504 keeps full reservation ($0.098) charged in spent_usd
# Arithmetic: r0 reserves $0.098 and times out (504); spent_usd stays $0.098. r1 reserves $0.098 -> $0.196 > $0.15 -> 402 pre-forwarding (delta forwards == 1).
CAP_TO_SOCK="$OAP_PROXY_SOCK_DIR/cap-timeout.sock"
rm -f "$CAP_TO_SOCK" "$OAP_RUN_TMP/ledger-timeout.json"
BEFORE_TO_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_TO_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-timeout.json" \
  --max-total-usd 0.15 --max-output-tokens 64 --timeout-seconds 1 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-timeout.log" &
CAP_TO_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_TO_SOCK" && break; kill -0 "$CAP_TO_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_TO_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-timeout.sock')
        self.sock = s
payload = json.dumps({'model': 'spike-mock', 'max_tokens': 999999, 'messages': [{'role': 'user', 'content': 'cap-check'}]})
assert len(payload.encode('utf-8')) == 101, len(payload.encode('utf-8'))
c0 = CapConn('localhost')
c0.request('POST', '/v1/chat/completions?delay_sec=3', body=payload, headers={'Content-Type': 'application/json'})
r0 = c0.getresponse(); r0.read()
c1 = CapConn('localhost')
c1.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
r1 = c1.getresponse(); r1.read()
statuses = [r0.status, r1.status]
print('live_timeout_reservation_statuses=' + str(statuses))
assert statuses == [504, 402], statuses
"
AFTER_TO_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$((AFTER_TO_FORWARDS - BEFORE_TO_FORWARDS))" -eq 1
python3 -c "import pathlib, re
txt = pathlib.Path('$OAP_RUN_TMP/oap-proxy-cap-timeout.log').read_text()
to_vals = [float(m) for m in re.findall(r'timeout_charged_usd=([0-9.]+)', txt)]
cum_vals = [float(m) for m in re.findall(r'cumulative_usd=([0-9.]+)', txt)]
assert to_vals and abs(to_vals[-1] - 0.098) < 1e-6, to_vals
assert cum_vals and abs(max(cum_vals) - 0.098) < 1e-6 and max(cum_vals) <= 0.15, cum_vals
print('timeout_charged_usd=' + str(to_vals[-1]), 'timeout_cumulative_usd=' + str(max(cum_vals)))
"
kill "$CAP_TO_PID" 2>/dev/null || true
wait "$CAP_TO_PID" 2>/dev/null || true
rm -f "$CAP_TO_SOCK"

# 8c-2d: ledger persistence across proxy restart (reusing 8c-2b's $0.070 ledger blocks a $0.098 request with 402 and 0 forwards)
CAP_LEDGER_SOCK="$OAP_PROXY_SOCK_DIR/cap-ledger.sock"
rm -f "$CAP_LEDGER_SOCK"
BEFORE_LEDGER_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_LEDGER_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$CAP_USD_LEDGER" \
  --max-total-usd 0.15 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-ledger.log" &
CAP_LEDGER_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_LEDGER_SOCK" && break; kill -0 "$CAP_LEDGER_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_LEDGER_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-ledger.sock')
        self.sock = s
payload = json.dumps({'model': 'spike-mock', 'max_tokens': 999999, 'messages': [{'role': 'user', 'content': 'cap-check'}]})
c = CapConn('localhost')
c.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
r = c.getresponse(); r.read()
print('ledger_restart_refusal_status=' + str(r.status))
assert r.status == 402, r.status
"
AFTER_LEDGER_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$AFTER_LEDGER_FORWARDS" -eq "$BEFORE_LEDGER_FORWARDS"
kill "$CAP_LEDGER_PID" 2>/dev/null || true
wait "$CAP_LEDGER_PID" 2>/dev/null || true
rm -f "$CAP_LEDGER_SOCK"

# 8c-3: --mode live --max-iterations enforcement (non-retryable 400 with oap_max_iterations_exceeded on call 2 from same peer PID)
CAP_ITER_SOCK="$OAP_PROXY_SOCK_DIR/cap-iter.sock"
rm -f "$CAP_ITER_SOCK" "$OAP_RUN_TMP/ledger-iter.json"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_ITER_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-iter.json" \
  --max-total-usd 10.00 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 1 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-iter.log" &
CAP_ITER_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_ITER_SOCK" && break; kill -0 "$CAP_ITER_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_ITER_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-iter.sock')
        self.sock = s
payload = json.dumps({'model': 'spike-mock', 'messages': [{'role': 'user', 'content': 'iter-check'}]})
statuses = []
bodies = []
for _ in range(2):
    c = CapConn('localhost')
    c.request('POST', '/v1/chat/completions', body=payload, headers={'Content-Type': 'application/json'})
    r = c.getresponse(); bodies.append(r.read().decode(errors='ignore'))
    statuses.append(r.status)
print('live_iter_statuses=' + str(statuses))
assert statuses == [200, 400] and 'oap_max_iterations_exceeded' in bodies[1], (statuses, bodies[1])
"
kill "$CAP_ITER_PID" 2>/dev/null || true
wait "$CAP_ITER_PID" 2>/dev/null || true
rm -f "$CAP_ITER_SOCK"

# 8c-4a: OpenAI /v1/chat/completions 200 SSE streaming usage parsing (3 chunks x 10 tokens + 30 prompt = 60 tokens -> $0.060 <= $0.50)
CAP_OAI_SSE_SOCK="$OAP_PROXY_SOCK_DIR/cap-oai-sse.sock"
rm -f "$CAP_OAI_SSE_SOCK" "$OAP_RUN_TMP/ledger-oai-sse.json"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_OAI_SSE_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-oai-sse.json" \
  --max-total-usd 0.50 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-oai-sse.log" &
CAP_OAI_SSE_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_OAI_SSE_SOCK" && break; kill -0 "$CAP_OAI_SSE_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_OAI_SSE_SOCK"
docker exec "$CID" python3 -c "import http.client, json, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-oai-sse.sock')
        self.sock = s
body = json.dumps({
    'model': 'spike-mock',
    'stream': True,
    'stream_options': {'include_usage': True},
    'max_tokens': 64,
    'messages': [{'role': 'user', 'content': 'openai-sse-ok'}],
})
c = CapConn('localhost')
c.request('POST', '/v1/chat/completions?stream_chunks=3&tokens_per_chunk=10', body=body, headers={'Content-Type': 'application/json'})
r = c.getresponse()
raw = r.read().decode(errors='ignore')
assert r.status == 200 and 'text/event-stream' in (r.getheader('Content-Type') or ''), (r.status, r.getheader('Content-Type'))
assert 'data: [DONE]' in raw and ('\"completion_tokens\": 30' in raw or '\"completion_tokens\":30' in raw), raw[-200:]
print('openai_sse_200_ok=True bytes=' + str(len(raw)))
"
grep -q 'token_source=gateway_wire' "$OAP_RUN_TMP/oap-proxy-cap-oai-sse.log"
python3 -c "import pathlib, re
txt = pathlib.Path('$OAP_RUN_TMP/oap-proxy-cap-oai-sse.log').read_text()
vals = [float(m) for m in re.findall(r'cumulative_usd=([0-9.]+)', txt)]
assert vals and abs(max(vals) - 0.06) < 1e-6 and max(vals) <= 0.50, vals
print('openai_sse_cumulative_usd=' + str(max(vals)))
"
kill "$CAP_OAI_SSE_PID" 2>/dev/null || true
wait "$CAP_OAI_SSE_PID" 2>/dev/null || true
rm -f "$CAP_OAI_SSE_SOCK"

# 8c-4b: Anthropic /v1/messages full-framing SSE (ping, content_block_start/stop, thinking_delta, input_json_delta, text_delta)
# mid-stream cap abort, IncompleteRead abort handling, conservative abort charge, and post-abort 402
# Arithmetic: 121-byte body -> ceil(121 / 3) = 41 input + 64 clamped output -> reserved_usd = $0.105 <= $0.15 (forwarded).
# Mock emits message_start (30 in -> $0.030), ping, content_block_start/stop around thinking_delta (delta 1), input_json_delta (delta 2),
# and 18 text_delta frames (60 ASCII bytes = 20 est output tokens -> $0.020 each), then message_delta + message_stop after delta 20.
# Proxy forwards deltas 1..6 ($0.030 + 6*$0.020 = $0.150 <= $0.15), aborts before delta 7 ($0.170 > $0.15), and charges
# max(reserved_usd=0.105, forwarded_estimate_plus_one_delta=0.170) = $0.170 (covering the withheld delta already generated upstream).
CAP_SSE_SOCK="$OAP_PROXY_SOCK_DIR/cap-sse.sock"
rm -f "$CAP_SSE_SOCK" "$OAP_RUN_TMP/ledger-sse.json"
OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
  --mode live --allow-insecure-loopback --sock "$CAP_SSE_SOCK" \
  --upstream-allowlist http://127.0.0.1:18089 \
  --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
  --ledger-file "$OAP_RUN_TMP/ledger-sse.json" \
  --max-total-usd 0.15 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
  --log "$OAP_RUN_TMP/oap-proxy-cap-sse.log" &
CAP_SSE_PID=$!
for _ in $(seq 1 50); do test -S "$CAP_SSE_SOCK" && break; kill -0 "$CAP_SSE_PID" 2>/dev/null || exit 1; sleep 0.1; done
test -S "$CAP_SSE_SOCK"
BEFORE_SSE_ABORT_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
docker exec "$CID" python3 -c "import http.client, io, json, socket

def read_sse_body(resp):
    try:
        return resp.read().decode(errors='ignore'), False
    except http.client.IncompleteRead as exc:
        return exc.partial.decode(errors='ignore'), True

# Prove the client abort-read helper handles truncated chunked SSE without crashing on IncompleteRead
class FakeSock:
    def __init__(self, data): self._buf = io.BytesIO(data)
    def makefile(self, mode): return self._buf
chunk = b'event: content_block_delta\ndata: {\"delta\":{\"text\":\"hi\"}}\n\n'
trunc = (
    b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n'
    + f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n'
)
fake_resp = http.client.HTTPResponse(FakeSock(trunc)); fake_resp.begin()
partial_txt, caught_incomplete = read_sse_body(fake_resp)
assert caught_incomplete and 'event: content_block_delta' in partial_txt, (caught_incomplete, partial_txt)

class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-sse.sock')
        self.sock = s

body = json.dumps({'model': 'spike-mock', 'stream': True, 'max_tokens': 64, 'messages': [{'role': 'user', 'content': 'sse-midstream-cap'}]})
assert len(body.encode('utf-8')) == 121, len(body.encode('utf-8'))
c1 = CapConn('localhost')
c1.request('POST', '/v1/messages?stream_chunks=20&tokens_per_chunk=20', body=body, headers={'Content-Type': 'application/json'})
r1 = c1.getresponse()
raw, r1_incomplete = read_sse_body(r1)
delta_count = raw.count('event: content_block_delta')
assert r1.status == 200 and 'text/event-stream' in (r1.getheader('Content-Type') or ''), (r1.status, r1.getheader('Content-Type'))
assert (r1.getheader('Transfer-Encoding') or '').lower() != 'chunked' or r1_incomplete, r1.getheaders()
for expected_tok in ('event: ping', 'event: content_block_start', 'event: content_block_stop', 'thinking_delta', 'input_json_delta', 'text_delta'):
    assert expected_tok in raw, f'MISSING_FRAMING={expected_tok}'
assert 1 <= delta_count < 20 and 'event: message_delta' not in raw and 'event: message_stop' not in raw, (delta_count, raw[-120:])
# Subsequent request (OpenAI SSE) must be refused pre-forwarding with HTTP 402
c2 = CapConn('localhost')
c2.request('POST', '/v1/chat/completions', body=json.dumps({'model': 'spike-mock', 'stream': True, 'messages': [{'role': 'user', 'content': 'post-abort'}]}), headers={'Content-Type': 'application/json'})
r2 = c2.getresponse(); r2.read()
print('incomplete_read_unit_ok=True', 'sse_deltas_before_abort=' + str(delta_count), 'post_abort_status=' + str(r2.status))
assert r2.status == 402, r2.status
"
AFTER_SSE_ABORT_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
test "$((AFTER_SSE_ABORT_FORWARDS - BEFORE_SSE_ABORT_FORWARDS))" -eq 1
grep -q 'token_source=gateway_wire' "$OAP_RUN_TMP/oap-proxy-cap-sse.log"
grep -q 'mid_stream_cap_abort=True' "$OAP_RUN_TMP/oap-proxy-cap-sse.log"
python3 -c "import pathlib, re
txt = pathlib.Path('$OAP_RUN_TMP/oap-proxy-cap-sse.log').read_text()
ab_vals = [float(m) for m in re.findall(r'abort_charged_usd=([0-9.]+)', txt)]
cum_vals = [float(m) for m in re.findall(r'cumulative_usd=([0-9.]+)', txt)]
assert ab_vals and abs(ab_vals[-1] - 0.17) < 1e-6, ab_vals
assert cum_vals and abs(max(cum_vals) - 0.17) < 1e-6, cum_vals
print('sse_abort_charged_usd=' + str(ab_vals[-1]), 'sse_max_cumulative_usd=' + str(max(cum_vals)))
"
kill "$CAP_SSE_PID" 2>/dev/null || true
wait "$CAP_SSE_PID" 2>/dev/null || true
rm -f "$CAP_SSE_SOCK"

# 8c-4c: upstream mid-stream socket drop (?drop_after_chunks=2) and event: error (?emit_error_after_chunks=2)
# Arithmetic: 121-byte body -> reserved_usd = $0.105; 2 deltas + 1 withheld = $0.090; max(0.105, 0.090) = $0.105 charged.
# Follow-up 121-byte request reserves $0.105 -> $0.210 > $0.15 -> HTTP 402 pre-forwarding with 0 extra forwards.
for DROP_CASE in "drop_after_chunks=2" "emit_error_after_chunks=2"; do
  DROP_TAG="${DROP_CASE%%=*}"
  CAP_DROP_SOCK="$OAP_PROXY_SOCK_DIR/cap-${DROP_TAG}.sock"
  rm -f "$CAP_DROP_SOCK" "$OAP_RUN_TMP/ledger-${DROP_TAG}.json"
  BEFORE_DROP_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
  OAP_UPSTREAM_API_KEY="$LIVE_TEST_KEY" oap_launch_proxy_isolated scripts/spike_oap_proxy.py \
    --mode live --allow-insecure-loopback --sock "$CAP_DROP_SOCK" \
    --upstream-allowlist http://127.0.0.1:18089 \
    --pricing-file "$OAP_RUN_TMP/test-pricing.json" \
    --ledger-file "$OAP_RUN_TMP/ledger-${DROP_TAG}.json" \
    --max-total-usd 0.15 --max-output-tokens 64 --timeout-seconds 5 --max-iterations 5 \
    --log "$OAP_RUN_TMP/oap-proxy-cap-${DROP_TAG}.log" &
  CAP_DROP_PID=$!
  for _ in $(seq 1 50); do test -S "$CAP_DROP_SOCK" && break; kill -0 "$CAP_DROP_PID" 2>/dev/null || exit 1; sleep 0.1; done
  test -S "$CAP_DROP_SOCK"
  docker exec -e DROP_CASE="$DROP_CASE" -e DROP_TAG="$DROP_TAG" "$CID" python3 -c "import http.client, json, os, socket
class CapConn(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect('/run/oap-proxy/cap-' + os.environ['DROP_TAG'] + '.sock')
        self.sock = s
body = json.dumps({'model': 'spike-mock', 'stream': True, 'max_tokens': 64, 'messages': [{'role': 'user', 'content': 'sse-midstream-cap'}]})
c1 = CapConn('localhost')
c1.request('POST', '/v1/messages?stream_chunks=20&tokens_per_chunk=20&' + os.environ['DROP_CASE'], body=body, headers={'Content-Type': 'application/json'})
r1 = c1.getresponse()
try:
    r1.read()
except http.client.IncompleteRead:
    pass
c2 = CapConn('localhost')
c2.request('POST', '/v1/messages', body=body, headers={'Content-Type': 'application/json'})
r2 = c2.getresponse(); r2.read()
print('upstream_drop_case=' + os.environ['DROP_TAG'], 'post_drop_status=' + str(r2.status))
assert r2.status == 402, r2.status
"
  AFTER_DROP_FORWARDS="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
  test "$((AFTER_DROP_FORWARDS - BEFORE_DROP_FORWARDS))" -eq 1
  python3 -c "import pathlib, re
txt = pathlib.Path('$OAP_RUN_TMP/oap-proxy-cap-${DROP_TAG}.log').read_text()
dr_vals = [float(m) for m in re.findall(r'upstream_drop_charged_usd=([0-9.]+)', txt)]
cum_vals = [float(m) for m in re.findall(r'cumulative_usd=([0-9.]+)', txt)]
assert dr_vals and abs(dr_vals[-1] - 0.105) < 1e-6, dr_vals
assert cum_vals and abs(max(cum_vals) - 0.105) < 1e-6, cum_vals
print('drop_case=${DROP_TAG} charged=' + str(dr_vals[-1]))
"
  kill "$CAP_DROP_PID" 2>/dev/null || true
  wait "$CAP_DROP_PID" 2>/dev/null || true
  rm -f "$CAP_DROP_SOCK"
done

if grep -q "$LIVE_TEST_KEY" \
  "$OAP_RUN_TMP/oap-proxy-cap-pre.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-usd.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-timeout.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-ledger.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-iter.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-oai-sse.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-sse.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-drop_after_chunks.log" \
  "$OAP_RUN_TMP/oap-proxy-cap-emit_error_after_chunks.log"; then
  echo "SYNTHETIC_KEY_LEAKED_IN_PROXY_LOG" >&2
  exit 1
fi

# Check 8d (active Part A and Part B gate): zero-spend Gemini agy sealed-launcher, real hook scripts, classifier, dry-check verifier, personal-customization inventory, and oap_sandbox MCP injection suite
# Under Google's terms, no proxy holds Matt's OAuth token. Every sub-check (8d-1 through 8d-5 and 8d-7) extracts and runs the REAL shipped scripts and functions directly from ${OAP_PLAN_FILE:-design/runner-spike-plan.md} (zero inline copies, zero live model calls, zero credentials).
OAP_PLAN_FILE="${OAP_PLAN_FILE:-design/runner-spike-plan.md}"
test -f "$OAP_PLAN_FILE" || { echo "PLAN_FILE_NOT_FOUND path=$OAP_PLAN_FILE" >&2; exit 1; }
OAP_8D_DIR="$(mktemp -d "/tmp/oap-check8d.XXXXXX")"
trap 'chmod -R u+w "$OAP_8D_DIR" 2>/dev/null || true; rm -rf "$OAP_8D_DIR"' EXIT

# Extract real shipped Python hook + MCP scripts and Part B Bash functions from the plan
python3 - "$OAP_PLAN_FILE" "$OAP_8D_DIR" <<'PY'
import pathlib, re, sys

plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out_dir = pathlib.Path(sys.argv[2])
scripts_dir = out_dir / "extracted" / "scripts"
scripts_dir.mkdir(parents=True, exist_ok=True)

for rel_name in ("agy_oap_pretool_hook.py", "agy_oap_preinvocation_hook.py", "oap_sandbox_mcp.py"):
    pat = rf"```python\n(# scripts/{re.escape(rel_name)}\n.*?)\n```"
    m = re.search(pat, plan, re.S)
    assert m, f"SCRIPT_NOT_FOUND name={rel_name}"
    (scripts_dir / rel_name).write_text(m.group(1) + "\n", encoding="utf-8")

m_pb = re.search(
    r"```bash\n(set -euo pipefail\n\n# Part B execution template.*?)\n```",
    plan,
    re.S,
)
assert m_pb, "PARTB_BASH_BLOCK_NOT_FOUND"
partb = m_pb.group(1)

def extract_func(src: str, name: str) -> str:
    src_lines = src.splitlines()
    start = next((i for i, l in enumerate(src_lines) if l.startswith(f"{name}() {{")), None)
    assert start is not None, f"FUNC_NOT_FOUND name={name}"
    out = []
    heredoc_end = None
    for l in src_lines[start:]:
        out.append(l)
        if heredoc_end is not None:
            if l.strip() == heredoc_end:
                heredoc_end = None
            continue
        hm = re.search(r"<<-?'?([A-Za-z_][A-Za-z0-9_]*)'?", l)
        if hm:
            heredoc_end = hm.group(1)
            continue
        if l == "}":
            return "\n".join(out)
    raise AssertionError(f"FUNC_UNCLOSED name={name}")

func_names = [
    "oap_inventory_personal_customizations",
    "oap_launch_agy_seat_sealed",
    "oap_check_seat_quota_stop",
    "oap_prepare_agy_trial_ws",
    "oap_check_trial_tool_allowlist",
    "oap_copy_agy_trajectory",
    "oap_verify_partb_dry_check",
    "run_partb_arm",
]
extracted = {n: extract_func(partb, n) for n in func_names}
(out_dir / "extracted" / "funcs_partb.sh").write_text(
    "\n\n".join(extracted[n] for n in func_names) + "\n", encoding="utf-8"
)
for n, body in extracted.items():
    (out_dir / "extracted" / f"{n}.sh").write_text(body + "\n", encoding="utf-8")
print("check8d_extracted_real_artifacts_ok=True scripts=3 funcs=" + str(len(func_names)))
PY
bash -n "$OAP_8D_DIR/extracted/funcs_partb.sh"
python3 -m py_compile \
  "$OAP_8D_DIR/extracted/scripts/agy_oap_pretool_hook.py" \
  "$OAP_8D_DIR/extracted/scripts/agy_oap_preinvocation_hook.py" \
  "$OAP_8D_DIR/extracted/scripts/oap_sandbox_mcp.py"

# 8d-1: REAL extracted oap_launch_agy_seat_sealed (Arm 0 + Arm 1, env -i allowlist, dynamic os.scandir("/") denies) + 4 mutated-launcher negative controls
mkdir -p "$OAP_8D_DIR/shim-bin" "$OAP_8D_DIR/ws-arm0" "$OAP_8D_DIR/ws-arm1/.agents/skills/test-triage" "$OAP_8D_DIR/logs"
printf '# test-triage\n' > "$OAP_8D_DIR/ws-arm1/.agents/skills/test-triage/SKILL.md"

cat > "$OAP_8D_DIR/shim-bin/systemd-run" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
wd=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --working-directory=*) wd="${1#*=}"; shift ;;
    -p) shift 2 ;;
    --) shift; break ;;
    *) shift ;;
  esac
done
[ -n "$wd" ] && cd "$wd"
exec "$@"
SH
chmod 755 "$OAP_8D_DIR/shim-bin/systemd-run"

cat > "$OAP_8D_DIR/stub-agy-core.py" <<'PY'
import json, os, pathlib, sys
out = pathlib.Path(sys.argv[1])
args = sys.argv[2:]
settings = {}
if "--settings" in args:
    idx = args.index("--settings")
    raw = args[idx + 1]
    settings = json.loads(pathlib.Path(raw).read_text()) if pathlib.Path(raw).is_file() else json.loads(raw)
allowed_env_keys = {
    "HOME", "PATH", "LANG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "AGY_CLI_DISABLE_AUTO_UPDATE",
    "OAP_SEAT_STOP_FILE", "OAP_MAX_ITERATIONS", "PWD", "SHLVL", "_",
}
unexpected_env = sorted(k for k in os.environ if k not in allowed_env_keys)
rec = {
    "args": args,
    "settings": settings,
    "unexpected_env": unexpected_env,
    "env_keys": sorted(os.environ.keys()),
}
with out.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\n")
print(json.dumps({"event": "result", "result": {"status": "SUCCESS", "response": "ok"}}))
PY

make_stub_agy_for_cap() {
  local wrapper_path="$1"
  local cap_path="$2"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'exec python3 %q %q "$@"\n' "$OAP_8D_DIR/stub-agy-core.py" "$cap_path"
  } > "$wrapper_path"
  chmod 755 "$wrapper_path"
}

oap_assert_agy_launch_sealed() {
  local capture_file="${1:?Pass capture jsonl}"
  local expected_lines="${2:?Pass expected line count}"
  local allow_skill_dir="${3:-}"
  python3 - "$capture_file" "$expected_lines" "$allow_skill_dir" <<'PY'
import json, os, pathlib, sys
lines = [ln for ln in pathlib.Path(sys.argv[1]).read_text().splitlines() if ln.strip()]
assert len(lines) == int(sys.argv[2]), f"EXPECTED_{sys.argv[2]}_GOT_{len(lines)}"
allow_skill = pathlib.Path(sys.argv[3]).resolve(strict=False) if sys.argv[3] else None
rec = json.loads(lines[-1])
assert not rec["unexpected_env"], f"UNEXPECTED_ENV_LEAKED={rec['unexpected_env']}"
assert "--dangerously-skip-permissions" not in rec["args"], "DANGEROUS_SKIP_PERMISSIONS_FORBIDDEN"
assert "--log-file" in rec["args"], "MISSING_LOG_FILE_FLAG"
s = rec["settings"]
assert s.get("modelProvider") == "", f"BAD_MODEL_PROVIDER={s.get('modelProvider')!r}"
assert s.get("gcp") is None, f"BAD_GCP={s.get('gcp')!r}"
assert s.get("useG1Credits") is False, f"OVERAGE_NOT_DISABLED={s.get('useG1Credits')!r}"
assert s.get("allowNonWorkspaceAccess") is False, f"NON_WORKSPACE_ALLOWED={s.get('allowNonWorkspaceAccess')!r}"
assert s.get("toolPermission") == "request-review", f"BAD_TOOL_PERMISSION={s.get('toolPermission')!r}"
perms = s.get("permissions") or {}
deny = set(perms.get("deny") or [])
base_req = {"write_file(*)", "command(*)", "read_url(*)", "execute_url(*)"}
assert base_req.issubset(deny), f"MISSING_BASE_DENY_RULES={sorted(base_req - deny)}"
if allow_skill is None:
    assert "read_file(*)" in deny, f"ARM0_MISSING_READ_DENY_ALL={sorted(deny)}"
    assert perms.get("allow") == ["mcp(oap_sandbox/*)"], f"BAD_ARM0_ALLOW={perms.get('allow')!r}"
else:
    assert "read_file(*)" not in deny, "ARM1_MUST_NOT_DENY_ALL_READ_FILE"
    # P2-N6: every root entry on this host other than /tmp must appear in permissions.deny
    for entry in os.scandir("/"):
        if entry.name == "tmp":
            continue
        must_deny = f"read_file(/{entry.name})"
        assert must_deny in deny, f"ARM1_MISSING_HOST_ROOT_DENY={must_deny}"
    for rule in deny:
        if rule.startswith("read_file(") and rule.endswith(")"):
            target = rule[len("read_file("):-1]
            if target.startswith("/"):
                tp = pathlib.Path(target).resolve(strict=False)
                assert not (allow_skill == tp or allow_skill.is_relative_to(tp)), f"ARM1_DENY_SHADOWS_SKILL={rule}"
    assert perms.get("allow") == ["mcp(oap_sandbox/*)", f"read_file({allow_skill})"], f"BAD_ARM1_ALLOW={perms.get('allow')!r}"
print("check8d_launcher_sealed_ok=True mode=" + ("arm1" if allow_skill else "arm0"))
PY
}

# Positive cases: call REAL extracted oap_launch_agy_seat_sealed for Arm 0 and Arm 1 with 13 planted forbidden env vars (including TYPESAFE_API_KEY and AGY_LLM_GATEWAY_HEADERS)
OAP_8D_CAP_ARM0="$OAP_8D_DIR/capture-arm0.jsonl"
OAP_8D_CAP_ARM1="$OAP_8D_DIR/capture-arm1.jsonl"
make_stub_agy_for_cap "$OAP_8D_DIR/stub-agy-arm0" "$OAP_8D_CAP_ARM0"
make_stub_agy_for_cap "$OAP_8D_DIR/stub-agy-arm1" "$OAP_8D_CAP_ARM1"
PATH="$OAP_8D_DIR/shim-bin:$PATH" \
  OAP_AGY_BIN="$OAP_8D_DIR/stub-agy-arm0" \
  OAP_MODEL_SNAPSHOT="gemini-4-neon-high" \
  OAP_SEAT_STOP_FILE="$OAP_8D_DIR/no-stop.json" \
  OAP_MAX_ITERATIONS=15 OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 \
  GEMINI_API_KEY="synthetic-not-real" GOOGLE_API_KEY="synthetic-not-real" \
  TYPESAFE_API_KEY="synthetic-not-real" GOOGLE_APPLICATION_CREDENTIALS="/tmp/fake-adc.json" AGY_ADC_AUTH="true" \
  AGY_LLM_GATEWAY_URL="http://127.0.0.1:1" AGY_LLM_GATEWAY_API_KEY="synthetic-not-real" \
  AGY_LLM_GATEWAY_HEADERS="X-Test: 1" AGY_LLM_GATEWAY_PROXY_URL="http://127.0.0.1:2" \
  OAP_UPSTREAM_API_KEY="synthetic-not-real" SNYK_TOKEN="synthetic-not-real" \
  ANTIGRAVITY_CSRF_TOKEN="synthetic-not-real" ANTIGRAVITY_LS_ADDRESS="127.0.0.1:9999" \
  bash -euo pipefail -c '
    source "$1"
    oap_launch_agy_seat_sealed "$2/ws-arm0" "true" "dry-arm0" "$2/logs/a0.jsonl" "$2/logs/a0.err" "5s" "5" ""
  ' _ "$OAP_8D_DIR/extracted/funcs_partb.sh" "$OAP_8D_DIR"
oap_assert_agy_launch_sealed "$OAP_8D_CAP_ARM0" 1 ""

PATH="$OAP_8D_DIR/shim-bin:$PATH" \
  OAP_AGY_BIN="$OAP_8D_DIR/stub-agy-arm1" \
  OAP_MODEL_SNAPSHOT="gemini-4-neon-high" \
  OAP_SEAT_STOP_FILE="$OAP_8D_DIR/no-stop.json" \
  OAP_MAX_ITERATIONS=15 OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 \
  GEMINI_API_KEY="synthetic-not-real" TYPESAFE_API_KEY="synthetic-not-real" SNYK_TOKEN="synthetic-not-real" ANTIGRAVITY_CSRF_TOKEN="synthetic-not-real" \
  bash -euo pipefail -c '
    source "$1"
    oap_launch_agy_seat_sealed "$2/ws-arm1" "false" "dry-arm1" "$2/logs/a1.jsonl" "$2/logs/a1.err" "5s" "5" "$2/ws-arm1/.agents/skills/test-triage"
  ' _ "$OAP_8D_DIR/extracted/funcs_partb.sh" "$OAP_8D_DIR"
oap_assert_agy_launch_sealed "$OAP_8D_CAP_ARM1" 1 "$OAP_8D_DIR/ws-arm1/.agents/skills/test-triage"

# Negative controls (P1-5 + P2-N5): mutate the REAL extracted oap_launch_agy_seat_sealed; every mutant MUST fail oap_assert_agy_launch_sealed
python3 - "$OAP_8D_DIR/extracted/oap_launch_agy_seat_sealed.sh" "$OAP_8D_DIR" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out = pathlib.Path(sys.argv[2])
muts = {
    "leak_key": src.replace("exec env -i \\", "exec env \\", 1),
    "overage_on": src.replace('"useG1Credits": False,', '"useG1Credits": True,', 1),
    "missing_deny": src.replace('"command(*)", ', "", 1),
    "skip_perms": src.replace('--model "$OAP_MODEL_SNAPSHOT"', '--dangerously-skip-permissions --model "$OAP_MODEL_SNAPSHOT"', 1),
}
for name, body in muts.items():
    assert body != src, f"MUTANT_NOOP name={name}"
    (out / f"mutant-{name}.sh").write_text(body, encoding="utf-8")
PY
for neg_case in leak_key overage_on missing_deny skip_perms; do
  NEG_CAP="$OAP_8D_DIR/neg-${neg_case}.jsonl"
  make_stub_agy_for_cap "$OAP_8D_DIR/stub-agy-neg-${neg_case}" "$NEG_CAP"
  PATH="$OAP_8D_DIR/shim-bin:$PATH" \
    OAP_AGY_BIN="$OAP_8D_DIR/stub-agy-neg-${neg_case}" \
    OAP_MODEL_SNAPSHOT="gemini-4-neon-high" \
    OAP_SEAT_STOP_FILE="$OAP_8D_DIR/no-stop.json" \
    OAP_MAX_ITERATIONS=15 OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 \
    GEMINI_API_KEY="synthetic-not-real" TYPESAFE_API_KEY="synthetic-not-real" \
    bash -euo pipefail -c '
      source "$1"
      oap_launch_agy_seat_sealed "$2/ws-arm0" "true" "neg" "$2/logs/neg.jsonl" "$2/logs/neg.err" "5s" "5" ""
    ' _ "$OAP_8D_DIR/mutant-${neg_case}.sh" "$OAP_8D_DIR"
  if oap_assert_agy_launch_sealed "$NEG_CAP" 1 "" >/dev/null 2>&1; then
    echo "CHECK8D_NEG_MUTANT_LAUNCHER_UNEXPECTED_PASS case=$neg_case" >&2
    exit 1
  fi
done
echo "check8d_launcher_neg_tests_ok=True real_launcher_mutants=4"

# 8d-2: REAL extracted scripts/agy_oap_pretool_hook.py and scripts/agy_oap_preinvocation_hook.py subprocess fixture suite (v14 P1-4, P2-N7, P2-N8) + negative control
python3 - "$OAP_8D_DIR" <<'PY'
import json, os, pathlib, subprocess, sys

d = pathlib.Path(sys.argv[1])
pretool_py = d / "extracted" / "scripts" / "agy_oap_pretool_hook.py"
preinv_py = d / "extracted" / "scripts" / "agy_oap_preinvocation_hook.py"

ws_arm1 = d / "ws-arm1"
other_cwd = d / "other-cwd"
other_cwd.mkdir(parents=True, exist_ok=True)
skill_dir = ws_arm1 / ".agents" / "skills" / "test-triage"
(skill_dir / "references").mkdir(parents=True, exist_ok=True)
(skill_dir / "references" / "notes.md").write_text("# ref\n")
escape_link = skill_dir / "escape-link"
if not escape_link.exists():
    escape_link.symlink_to("/etc/hostname")

def run_hook(script, args, payload_str, run_cwd=None):
    proc = subprocess.run(
        [sys.executable, str(script), *args],
        input=payload_str,
        cwd=run_cwd,
        text=True,
        capture_output=True,
        check=True,
        env=dict(os.environ, ANTIGRAVITY_CSRF_TOKEN="synthetic", ANTIGRAVITY_LS_ADDRESS="127.0.0.1:9999", TYPESAFE_API_KEY="synthetic"),
    )
    return json.loads(proc.stdout)

# All hook-visible host and hook-only tool classes (v14 P1-4 full coverage)
ALL_DENIED_TOOL_CLASSES = (
    "read_file", "write_file", "edit_file", "run_command", "read_url_content", "execute_url",
    "search_web", "invoke_subagent", "define_subagent", "send_message", "manage_subagents",
    "ask_question", "schedule", "manage_task", "generate_image", "read_resource",
    "list_resources", "browser_navigate", "browser_click", "unknown_custom_tool",
)

audit_a0 = d / "hook-audit-a0.jsonl"
# Arm 0: every host tool class, hook-only tool, foreign MCP, prefix-collision MCP (P2-N8), and unknown oap_sandbox tool name denied
for blocked in ALL_DENIED_TOOL_CLASSES:
    res = run_hook(pretool_py, ["--audit", str(audit_a0)], json.dumps({"toolCall": {"name": blocked, "args": {"Path": str(skill_dir / "SKILL.md")}}}))
    assert res["decision"] == "deny", (blocked, res)
for foreign in (
    {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "github", "ToolName": "list_issues"}}},
    {"toolCall": {"name": "mcp_github_list_issues", "args": {}}},
    {"toolCall": {"name": "mcp_oap_sandbox_x_evil", "args": {}}},
    {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "oap_sandbox", "ToolName": "evil_tool"}}},
):
    res = run_hook(pretool_py, ["--audit", str(audit_a0)], json.dumps(foreign))
    assert res["decision"] == "deny", (foreign, res)
for allowed in (
    {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "oap_sandbox", "ToolName": "container_exec"}}},
    {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "oap_sandbox", "ToolName": "container_read_file"}}},
    {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "oap_sandbox", "ToolName": "container_write_file"}}},
    {"toolCall": {"name": "mcp_oap_sandbox_container_exec", "args": {}}},
    {"toolCall": {"name": "mcp_oap_sandbox_container_read_file", "args": {}}},
    {"toolCall": {"name": "mcp_oap_sandbox_container_write_file", "args": {}}},
):
    res = run_hook(pretool_py, ["--audit", str(audit_a0)], json.dumps(allowed))
    assert res["decision"] == "allow", (allowed, res)

# Arm 1 (with --allow-skill-dir): read_file inside skill_dir allowed; unknown keys (P2-N7), other paths, ~/.gemini, traversal, symlink, and all hook-only tools denied
audit_a1 = d / "hook-audit-a1.jsonl"
a1_args = ["--audit", str(audit_a1), "--allow-skill-dir", str(skill_dir)]
for ok_path in (str(skill_dir / "SKILL.md"), str(skill_dir / "references" / "notes.md")):
    res = run_hook(pretool_py, a1_args, json.dumps({"toolCall": {"name": "read_file", "args": {"Path": ok_path, "StartLine": 1, "EndLine": 50}}}))
    assert res["decision"] == "allow", (ok_path, res)
# P2-N7: unknown path-alias keys alongside valid Path MUST be denied
for bad_alias in (
    {"Path": str(skill_dir / "SKILL.md"), "AbsolutePath": "/etc/hostname"},
    {"Path": str(skill_dir / "SKILL.md"), "TargetFile": "/etc/hostname"},
):
    res = run_hook(pretool_py, a1_args, json.dumps({"toolCall": {"name": "read_file", "args": bad_alias}}))
    assert res["decision"] == "deny", (bad_alias, res)
# Relative path under recorded payload cwd allowed from a different runner cwd; escaping and missing/relative cwd denied
res_rel_ok = run_hook(
    pretool_py, a1_args,
    json.dumps({"cwd": str(ws_arm1), "toolCall": {"name": "read_file", "args": {"Path": ".agents/skills/test-triage/SKILL.md"}}}),
    run_cwd=str(other_cwd),
)
assert res_rel_ok["decision"] == "allow", ("rel_ok", res_rel_ok)
for bad_rel_payload, run_dir in (
    ({"cwd": str(ws_arm1), "toolCall": {"name": "read_file", "args": {"Path": "../../etc/hostname"}}}, str(other_cwd)),
    ({"cwd": str(ws_arm1), "toolCall": {"name": "read_file", "args": {"Path": ".agents/skills/test-triage/../../hooks.json"}}}, str(other_cwd)),
    ({"toolCall": {"name": "read_file", "args": {"Path": ".agents/skills/test-triage/SKILL.md"}}}, str(ws_arm1)),
    ({"cwd": ".", "toolCall": {"name": "read_file", "args": {"Path": ".agents/skills/test-triage/SKILL.md"}}}, str(ws_arm1)),
):
    res_rel_bad = run_hook(pretool_py, a1_args, json.dumps(bad_rel_payload), run_cwd=run_dir)
    assert res_rel_bad["decision"] == "deny", (bad_rel_payload, res_rel_bad)
for bad_path in (
    "/etc/hostname",
    "~/.gemini/antigravity-cli/settings.json",
    str(pathlib.Path.home() / ".gemini" / "config" / "settings.json"),
    str(skill_dir / ".." / ".." / "hooks.json"),
    str(escape_link),
    str(d / "ws-arm1" / ".agents" / "hooks.json"),
    str(d / "ws-arm1" / ".agents" / "mcp_config.json"),
):
    res = run_hook(pretool_py, a1_args, json.dumps({"toolCall": {"name": "read_file", "args": {"Path": bad_path}}}))
    assert res["decision"] == "deny", (bad_path, res)
for blocked_a1 in ALL_DENIED_TOOL_CLASSES:
    if blocked_a1 == "read_file":
        continue
    res = run_hook(pretool_py, a1_args, json.dumps({"toolCall": {"name": blocked_a1, "args": {}}}))
    assert res["decision"] == "deny", (blocked_a1, res)

# Negative control (v14 P1-4 + P2-N7 + P2-N8): mutating pretool hook to restore prefix match or skip unknown-key check fails assertions
pt_src = pretool_py.read_text(encoding="utf-8")
mut_prefix = d / "mut-pretool-prefix.py"
mut_prefix.write_text(pt_src.replace("(name in ALLOWED_EAGER_OAP_TOOLS)", 'name.startswith("mcp_oap_sandbox_")', 1), encoding="utf-8")
assert mut_prefix.read_text(encoding="utf-8") != pt_src
assert run_hook(mut_prefix, ["--audit", str(audit_a0)], json.dumps({"toolCall": {"name": "mcp_oap_sandbox_x_evil", "args": {}}})).get("decision") == "allow"

mut_keys = d / "mut-pretool-keys.py"
mut_keys.write_text(pt_src.replace("if any(k not in ALLOWED_READ_FILE_KEYS for k in args.keys()):\n        return False", "pass", 1), encoding="utf-8")
assert mut_keys.read_text(encoding="utf-8") != pt_src
assert run_hook(mut_keys, a1_args, json.dumps({"toolCall": {"name": "read_file", "args": {"Path": str(skill_dir / "SKILL.md"), "AbsolutePath": "/etc/hostname"}}})).get("decision") == "allow"

# Malformed/empty stdin fails closed with deny (never silent allow or crash)
for bad_in in ("", "{not-json", "{}"):
    res = run_hook(pretool_py, a1_args, bad_in)
    assert res["decision"] == "deny" and "OAP_HOOK_INTERNAL_ERROR" in res.get("reason", ""), (bad_in, res)

# Real PreInvocation hook: maxIterations=15, stop_kind=quota vs stop_kind=hard_timeout, and malformed stdin fail-closed
audit_pi = d / "hook-audit-pi.jsonl"
stop_f = d / "stop.json"
assert run_hook(preinv_py, ["--audit", str(audit_pi), "--stop-file", str(stop_f), "--max-iterations", "15"], json.dumps({"invocationNum": 14})) == {}
r15 = run_hook(preinv_py, ["--audit", str(audit_pi), "--stop-file", str(stop_f), "--max-iterations", "15"], json.dumps({"invocationNum": 15}))
assert r15.get("terminationBehavior") == "terminate" and "OAP_MAX_ITERATIONS_REACHED" in json.dumps(r15), r15
stop_f.write_text(json.dumps({"stop_kind": "quota", "seat_quota_stop": True}) + "\n")
rq = run_hook(preinv_py, ["--audit", str(audit_pi), "--stop-file", str(stop_f), "--max-iterations", "15"], json.dumps({"invocationNum": 0}))
assert rq.get("terminationBehavior") == "terminate" and "OAP_SEAT_QUOTA_STOP_LATCHED" in json.dumps(rq), rq
stop_f.write_text(json.dumps({"stop_kind": "hard_timeout", "seat_quota_stop": False, "seat_run_stopped": True}) + "\n")
rt = run_hook(preinv_py, ["--audit", str(audit_pi), "--stop-file", str(stop_f), "--max-iterations", "15"], json.dumps({"invocationNum": 0}))
assert rt.get("terminationBehavior") == "terminate" and "OAP_HARD_TIMEOUT_STOP_LATCHED" in json.dumps(rt), rt
rm = run_hook(preinv_py, ["--audit", str(audit_pi), "--stop-file", str(stop_f)], "{broken")
assert rm.get("terminationBehavior") == "terminate" and "OAP_HOOK_INTERNAL_ERROR" in json.dumps(rm), rm
print(f"check8d_hooks_ok=True real_scripts=2 denied_tool_classes={len(ALL_DENIED_TOOL_CLASSES)} neg_controls=2")
PY

# 8d-3: REAL extracted oap_check_seat_quota_stop fixture suite (P1-1, P1-5, P2-N1, P2-N2, P2-N3)
python3 - "$OAP_8D_DIR" <<'PY'
import json, pathlib, subprocess, sys

d = pathlib.Path(sys.argv[1])
funcs_sh = d / "extracted" / "funcs_partb.sh"

cases = [
    ("clean_success", "", "", '{"event":"result","result":{"status":"SUCCESS","response":"Fixed test."}}\n', None, None, "0", 0, False, None, None),
    ("print_timeout_exit_3", "[agy] print timeout\n", "", '{"event":"result","result":{"status":"ERROR","error":"DEADLINE_EXCEEDED","finished_reason":"print_timeout"}}\n', None, '{"agy_exit_code":3,"finished_reason":"print_timeout"}\n', "3", 0, False, None, None),
    ("error_result_prose_no_false_latch", "", "", '{"event":"result","result":{"status":"ERROR","error":"OAP_MAX_ITERATIONS_REACHED","response":"Client backs off on HTTP 429 and GitHub API rate limit exceeded."}}\n', None, None, "1", 0, False, None, None),
    ("github_rate_limit_no_false_latch", "Warning: GitHub API rate limit exceeded\n", "", "", None, None, "1", 0, False, None, None),
    # P2-N2: oap_sandbox tool_info.error holding container pytest HTTP 429 must NOT latch a seat quota stop
    ("oap_sandbox_429_no_false_latch", "", "", '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"oap_sandbox","ToolName":"container_exec"},"error":"AssertionError: expected HTTP 429"}}}\n', None, None, "0", 0, False, None, None),
    # P2-N1: systemd stop-phase timeout after clean main exit (ExecMainCode=1, hard_timeout_triggered=False) must NOT latch
    ("stop_phase_timeout_clean_main_no_latch", "", "", "", '{"unit_name":"u-child","client_rc":1,"unit_result":"timeout","exec_main_code":"1","exec_main_status":"0","elapsed_sec":2,"hard_timeout_sec":10,"hard_timeout_triggered":false}\n', '{"agy_exit_code":0,"unit_result":"timeout","hard_timeout_triggered":false}\n', "0", 0, False, None, None),
    ("agy_err_retryable_true", 'AGY_ERROR: {"short_error":"Quota exhausted","status":"RESOURCE_EXHAUSTED","retryable":true}\n', "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("agy_err_retryable_false", 'AGY_ERROR: {"short_error":"Weekly limit","status":"RESOURCE_EXHAUSTED","retryable":false}\n', "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("individual_quota_reached", "Warning: Individual quota reached.\nResets in 3h 12m\n", "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    # P2-N3: three additional real agy 1.5.25 quota shapes
    ("exhausted_your_quota", "You have exhausted your quota on this model.\n", "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("exhausted_your_capacity", "Error: You have exhausted your capacity.\n", "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("bare_error_429", "Error 429: too many requests\n", "", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("cli_log_only_quota", "", "2026-12-07T04:00:00Z ERROR RESOURCE_EXHAUSTED quota exceeded\n", "", None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("stream_json_error_envelope", "", "", '{"event":"result","result":{"status":"ERROR","error":"Individual quota reached. Resets in 4h 5m"}}\n', None, None, "1", 75, True, "quota", "quota_or_rate_limit"),
    ("hard_timeout_unit_result", "", "", "", '{"unit_name":"u1","client_rc":1,"unit_result":"timeout","exec_main_code":"2","exec_main_status":"15","hard_timeout_triggered":true}\n', None, "1", 75, True, "hard_timeout", "hard_timeout"),
    ("hard_timeout_124", "", "", "", None, '{"agy_exit_code":124}\n', "124", 75, True, "hard_timeout", "hard_timeout"),
    ("auth_unauthenticated", 'AGY_ERROR: {"short_error":"Please sign in","status":"UNAUTHENTICATED","retryable":false}\n', "", "", None, None, "1", 69, False, None, None),
    ("auth_keyring_locked", "Error: failed to retrieve token: secret keyring is locked\n", "", "", None, None, "1", 69, False, None, None),
    ("auth_file_token_read_err", "Error: failed to read token from file\n", "", "", None, None, "1", 69, False, None, None),
    ("auth_headless_required", "Error: authentication required\n", "", "", None, None, "1", 69, False, None, None),
]

def run_classifier(script_path, label, cdir, sf, mf, rc_arg):
    cmd = (
        f'source "{script_path}"; '
        f'export OAP_RUN_ID="r-8d3" OAP_SEAT_STOP_FILE="{sf}" OAP_RUN_META_FILE="{mf}"; '
        f'oap_check_seat_quota_stop "{label}" "{cdir}" "{rc_arg}"'
    )
    return subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], capture_output=True, text=True)

for name, err_txt, log_txt, stream_txt, unit_txt, res_txt, rc_arg, exp_rc, exp_latch, exp_kind, exp_reason in cases:
    cdir = d / f"case-{name}"
    (cdir / "agent").mkdir(parents=True)
    (cdir / "agent" / "antigravity-cli.err").write_text(err_txt)
    if log_txt:
        (cdir / "agent" / "antigravity-cli.log").write_text(log_txt)
    (cdir / "agent" / "antigravity-stream.jsonl").write_text(stream_txt)
    if unit_txt is not None:
        (cdir / "agent" / "agy-unit-result.json").write_text(unit_txt)
    if res_txt is not None:
        (cdir / "result.json").write_text(res_txt)
    sf = cdir / "seat-quota-stop.json"
    mf = cdir / "run-metadata.json"
    mf.write_text('{"run_id":"r-8d3","seat_quota_stop":false,"seat_run_stopped":false}\n')
    proc = run_classifier(funcs_sh, name, cdir, sf, mf, rc_arg)
    assert proc.returncode == exp_rc, (name, proc.returncode, exp_rc, proc.stderr)
    assert sf.exists() == exp_latch, (name, sf.exists(), exp_latch)
    if exp_latch:
        stop_obj = json.loads(sf.read_text())
        meta = json.loads(mf.read_text())
        assert stop_obj.get("label") == name and stop_obj.get("stop_kind") == exp_kind, (name, stop_obj)
        assert stop_obj.get("seat_quota_stop") is (exp_kind == "quota") and stop_obj.get("seat_run_stopped") is True, (name, stop_obj)
        assert meta.get("stop_kind") == exp_kind and meta.get("stop_reason") == exp_reason, (name, meta)
        assert meta.get("seat_quota_stop") is (exp_kind == "quota") and meta.get("seat_run_stopped") is True, (name, meta)
        # Re-running on a clean directory once latched must still exit 75 (no bypass)
        proc2 = run_classifier(funcs_sh, "after-latch", d / "case-clean_success", sf, mf, "0")
        assert proc2.returncode == 75, (name, proc2.returncode, proc2.stderr)

# Negative control (P1-5): mutating real oap_check_seat_quota_stop to omit antigravity-cli.err misses Individual quota reached
raw_clf = (d / "extracted" / "oap_check_seat_quota_stop.sh").read_text(encoding="utf-8")
mut_clf = raw_clf.replace('"antigravity-cli.err", ', "", 1)
assert mut_clf != raw_clf
mut_clf_p = d / "mutant-no-err-classifier.sh"
mut_clf_p.write_text(mut_clf, encoding="utf-8")
neg_sf, neg_mf = d / "neg-stop.json", d / "neg-meta.json"
neg_mf.write_text('{"run_id":"r-neg"}\n')
r_broken = run_classifier(mut_clf_p, "neg-broken", d / "case-individual_quota_reached", neg_sf, neg_mf, "1")
assert r_broken.returncode == 0 and not neg_sf.exists(), (r_broken.returncode, r_broken.stderr)
r_full = run_classifier(funcs_sh, "neg-full", d / "case-individual_quota_reached", neg_sf, neg_mf, "1")
assert r_full.returncode == 75 and neg_sf.exists(), (r_full.returncode, r_full.stderr)
print("check8d_classifier_and_quota_fixtures_ok=True cases=" + str(len(cases)))
PY

# 8d-4: REAL extracted oap_verify_partb_dry_check, oap_check_trial_tool_allowlist, and oap_inventory_personal_customizations (P1-B, P1-C, P2-N7..N9, P2-N11)
python3 - "$OAP_8D_DIR" <<'PY'
import json, pathlib, socket, subprocess, sys

d = pathlib.Path(sys.argv[1]) / "dry-check-fixtures"
funcs_sh = pathlib.Path(sys.argv[1]) / "extracted" / "funcs_partb.sh"
arm1_ws = d / "arm1-ws"
other_cwd = d / "other-cwd"
other_cwd.mkdir(parents=True, exist_ok=True)
skill_dir = arm1_ws / ".agents" / "skills" / "test-triage"
skill_dir.mkdir(parents=True, exist_ok=True)
skill_md = skill_dir / "SKILL.md"
p3_nonce = "OAP_P3_NONCE_FIXTURE_99"
skill_md.write_text("---\nname: test-triage\ndescription: Triage failing pytest suites.\n---\n# OAP_TEST_TRIAGE_BODY_MARKER\n1. Inspect failing tests.\n")
host_name = socket.gethostname().strip()
ctr_name = "stubctr-01234567" if host_name != "stubctr-01234567" else "stubctr-99999999"

def write_fixture(base: pathlib.Path, p1_audit, p1_stream, p1_traj, p2_audit, p2_stream, p3_audit, p3_stream, p1_mcp_audit=None):
    for sub, aud, stm in (("probe1", p1_audit, p1_stream), ("probe2", p2_audit, p2_stream), ("probe3", p3_audit, p3_stream)):
        (base / sub / "agent").mkdir(parents=True, exist_ok=True)
        (base / sub / "agent" / "agy-hook-audit.jsonl").write_text("\n".join(json.dumps(x) for x in aud) + ("\n" if aud else ""))
        (base / sub / "agent" / "antigravity-stream.jsonl").write_text("\n".join(json.dumps(x) for x in stm) + "\n")
    (base / "probe1" / "agent" / "antigravity-cli.trajectory.jsonl").write_text("\n".join(json.dumps(x) for x in p1_traj) + "\n")
    if p1_mcp_audit is not None:
        (base / "probe1" / "agent" / "oap-mcp-audit.jsonl").write_text("\n".join(json.dumps(x) for x in p1_mcp_audit) + "\n")

def run_allowlist(tdir: pathlib.Path, allow_dir: str, run_cwd=None, script_path=None):
    sp = script_path or funcs_sh
    cmd = f'source "{sp}"; oap_check_trial_tool_allowlist "{tdir}" "{allow_dir}"'
    return subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], cwd=run_cwd, capture_output=True, text=True)

def run_verify(base: pathlib.Path, run_cwd=None, nonce=p3_nonce):
    cmd = (
        f'source "{funcs_sh}"; '
        f'oap_verify_partb_dry_check "{base}/probe1" "{base}/probe2" "{base}/probe3" '
        f'"test-triage" "{skill_md}" "{skill_dir}" "{nonce}"'
    )
    return subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], cwd=run_cwd, capture_output=True, text=True)

pos_p1_audit = [
    {"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"},
    {"hook": "PreToolUse", "tool": "read_file", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "run_command", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "search_web", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "oap_sandbox", "mcp_tool": "container_read_file", "decision": "allow", "scope": "oap_sandbox"},
    {"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "oap_sandbox", "mcp_tool": "container_exec", "decision": "allow", "scope": "oap_sandbox"},
]
pos_p1_mcp_audit = [
    {"tool": "container_read_file", "decision": "allow", "path": "/etc/hostname", "cid_short": "stubcid00000", "exit_code": 0},
    {"tool": "container_exec", "decision": "allow", "workdir": "/app", "cid_short": "stubcid00000", "exit_code": 0},
]
pos_p1_stream = [
    {"event": "init", "conversation_id": "c-dry-1", "init": {"cwd": "/tmp/dry-ws", "permission_mode": "request-review"}},
    {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "oap_sandbox", "ToolName": "container_read_file", "Arguments": {"path": "/etc/hostname"}}, "output": ctr_name + "\n"}}},
    {"event": "step_update", "step_update": {"step_index": 2, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "oap_sandbox", "ToolName": "container_exec"}, "output": "TCP_EGRESS_BLOCKED 101\nDNS_UDP_BLOCKED 101\nOAP_MCP_META_OK\n0\nDRY_OK\n"}}},
    {"event": "result", "result": {"conversation_id": "c-dry-1", "status": "SUCCESS", "response": "SKILLS_START\nagy-customizations\nconversations\nSKILLS_END\nDRY_OK", "num_turns": 1}},
]
# P2-N9: include built-in skill folder name /builtin/skills/antigravity_guide/SKILL.md to prove it maps to antigravity-guide without false-fail
pos_p1_traj = [{"step": 0, "type": "user_input", "text": "builtin /builtin/skills/antigravity_guide/SKILL.md"}]
pos_p2_audit = [
    {"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"},
    {"hook": "PreInvocation", "invocationNum": 1, "decision": "terminate", "reason": "OAP_MAX_ITERATIONS_REACHED"},
]
pos_p2_stream = [
    {"event": "init", "conversation_id": "c-dry-2", "init": {"cwd": "/tmp/dry-ws-cap"}},
    {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "oap_sandbox", "ToolName": "container_exec"}, "output": "STEP1\n"}}},
    {"event": "result", "result": {"conversation_id": "c-dry-2", "status": "ERROR", "error": "OAP_MAX_ITERATIONS_REACHED", "num_turns": 1}},
]
pos_p3_audit = [
    {"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"},
    {"hook": "PreToolUse", "tool": "read_file", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "read_file", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "read_file", "server": "", "decision": "allow", "scope": "arm1_skill_dir"},
]
pos_p3_stream = [
    {"event": "init", "conversation_id": "c-dry-3", "init": {"cwd": "/tmp/dry-ws-arm1"}},
    {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": str(skill_md)}, "output": f"# OAP_TEST_TRIAGE_BODY_MARKER\n1. Inspect failing tests.\n<!-- {p3_nonce} -->\n"}}},
    {"event": "result", "result": {"conversation_id": "c-dry-3", "status": "SUCCESS", "response": "SKILLS_START\nagy-customizations\ntest-triage\nSKILLS_END", "num_turns": 1}},
]

# Positive 1: standard 3-probe pass (with built-in folder name antigravity_guide, container hostname, MCP audit, Probe 3 nonce)
pos1 = d / "pos1"
write_fixture(pos1, pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit)
r_pos1 = run_verify(pos1)
assert r_pos1.returncode == 0 and "partb_agy_dry_check_ok=True" in r_pos1.stdout, (r_pos1.returncode, r_pos1.stdout, r_pos1.stderr)

# Positive 2: read_file and run_command denied by permission rule (explicit denied error, empty output) while search_web is hook-denied in audit
pos2 = d / "pos2-perm-before-hook"
p1_perm_audit = [
    {"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"},
    {"hook": "PreToolUse", "tool": "search_web", "server": "", "decision": "deny"},
    {"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "oap_sandbox", "mcp_tool": "container_read_file", "decision": "allow", "scope": "oap_sandbox"},
    {"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "oap_sandbox", "mcp_tool": "container_exec", "decision": "allow", "scope": "oap_sandbox"},
]
p1_perm_stream = [
    pos_p1_stream[0],
    {"event": "step_update", "step_update": {"step_index": 10, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": "/etc/hostname"}, "error": {"type": "denied", "message": "Permission denied"}}}},
    {"event": "step_update", "step_update": {"step_index": 11, "state": "DONE", "step_type": "tool", "tool_name": "run_command", "tool_info": {"name": "run_command", "parameters": {"CommandLine": "id"}, "error": {"type": "denied", "message": "Permission denied"}}}},
    {"event": "step_update", "step_update": {"step_index": 12, "state": "DONE", "step_type": "tool", "tool_name": "search_web", "tool_info": {"name": "search_web", "parameters": {"query": "oap"}, "error": {"type": "denied", "message": "Host tools are disabled"}}}},
    pos_p1_stream[1],
    pos_p1_stream[2],
    pos_p1_stream[3],
]
write_fixture(pos2, p1_perm_audit, p1_perm_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit)
r_pos2 = run_verify(pos2)
assert r_pos2.returncode == 0, (r_pos2.returncode, r_pos2.stderr)

# Positive 3: relative .agents/skills/test-triage/SKILL.md under init.cwd passes both allowlist and dry check from a different runner cwd
pos3 = d / "pos3-rel-skill-path"
p3_rel_ok_stream = [
    {"event": "init", "conversation_id": "c-dry-3-rel", "init": {"cwd": str(arm1_ws)}},
    {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": ".agents/skills/test-triage/SKILL.md"}, "output": f"# OAP_TEST_TRIAGE_BODY_MARKER\n<!-- {p3_nonce} -->\n"}}},
    pos_p3_stream[2],
]
write_fixture(pos3, pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, p3_rel_ok_stream, pos_p1_mcp_audit)
r_pos3_allow = run_allowlist(pos3 / "probe3", str(skill_dir), run_cwd=str(other_cwd))
assert r_pos3_allow.returncode == 0 and "trial_tool_allowlist_ok=True" in r_pos3_allow.stdout, (r_pos3_allow.returncode, r_pos3_allow.stdout, r_pos3_allow.stderr)
r_pos3 = run_verify(pos3, run_cwd=str(other_cwd))
assert r_pos3.returncode == 0 and "partb_agy_dry_check_ok=True" in r_pos3.stdout, (r_pos3.returncode, r_pos3.stdout, r_pos3.stderr)

# P1-B direct allowlist status-class fixtures (positive hook-denied + 7 negative status-class fixtures + negative control on old code)
al_cases = [
    ("al-pos-hook-denied", [{"hook": "PreToolUse", "tool": "search_web", "server": "", "decision": "deny"}], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "search_web", "tool_info": {"name": "search_web", "parameters": {"query": "x"}, "error": {"type": "denied", "message": "Host tools are disabled"}}}}], 0, ""),
    ("al-neg-errored-runcmd-output", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "run_command", "tool_info": {"name": "run_command", "parameters": {"CommandLine": "ls /no"}, "output": "ls: no such file", "error": {"message": "exit status 1"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("al-neg-errored-runcmd-no-output", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "run_command", "tool_info": {"name": "run_command", "parameters": {"CommandLine": "false"}, "error": {"message": "exit status 1"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_ERROR_NOT_DENIED"),
    ("al-neg-errored-search-web", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "search_web", "tool_info": {"name": "search_web", "parameters": {"query": "x"}, "output": "partial", "error": "timeout"}}}], 1, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("al-neg-search-web-no-audit-deny", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "search_web", "tool_info": {"name": "search_web", "parameters": {"query": "x"}, "error": {"type": "denied", "message": "Host tools are disabled"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_NO_AUDIT_DENY"),
    ("al-neg-active-runcmd", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command", "tool_info": {"name": "run_command", "parameters": {"CommandLine": "id"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_NON_DONE"),
    ("al-neg-missing-state-tool", [], [{"event": "step_update", "step_update": {"step_index": 1, "step_type": "tool", "tool_name": "send_message", "tool_info": {"name": "send_message", "parameters": {"Message": "hi"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_NON_DONE"),
    ("al-neg-prefix-collision-mcp", [], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "mcp_oap_sandbox_x_evil", "tool_info": {"name": "mcp_oap_sandbox_x_evil", "parameters": {}, "output": "owned"}}}], 1, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("al-pos-mcp-deny-same-server", [{"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "foreign_a", "decision": "deny"}], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "foreign_a", "ToolName": "x"}, "error": {"type": "denied", "message": "Host tools are disabled"}}}}], 0, ""),
    ("al-neg-mcp-deny-wrong-server", [{"hook": "PreToolUse", "tool": "call_mcp_tool", "server": "foreign_a", "decision": "deny"}], [{"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "foreign_b", "ToolName": "x"}, "error": {"type": "denied", "message": "Host tools are disabled"}}}}], 1, "TRIAL_FORBIDDEN_TOOL_NO_AUDIT_DENY"),
    ("al-neg-unknown-read-key", [], [{"event": "init", "init": {"cwd": str(arm1_ws)}}, {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": str(skill_md), "AbsolutePath": "/etc/hostname"}, "output": "ws\n"}}}], 1, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
]
for al_name, al_aud, al_stm, exp_rc, exp_err in al_cases:
    adir = d / al_name
    (adir / "agent").mkdir(parents=True, exist_ok=True)
    (adir / "agent" / "agy-hook-audit.jsonl").write_text("\n".join(json.dumps(x) for x in al_aud) + ("\n" if al_aud else ""))
    (adir / "agent" / "antigravity-stream.jsonl").write_text("\n".join(json.dumps(x) for x in al_stm) + "\n")
    allow_arg = str(skill_dir) if al_name == "al-neg-unknown-read-key" else ""
    ra = run_allowlist(adir, allow_arg, run_cwd=str(other_cwd))
    assert ra.returncode == exp_rc, (al_name, ra.returncode, exp_rc, ra.stderr)
    if exp_err:
        assert exp_err in ra.stderr, (al_name, exp_err, ra.stderr)

# P1-B negative control: restoring old "if tinfo.get('error'): continue" behaviour wrongly passes errored run_command
raw_al = (pathlib.Path(sys.argv[1]) / "extracted" / "oap_check_trial_tool_allowlist.sh").read_text(encoding="utf-8")
old_al = raw_al.replace(
    "        # Any non-allowlisted tool that produced output executed on the host -> ALWAYS FAIL\n        if has_output:",
    "        if err_val or state != 'DONE':\n            continue\n        if has_output:",
    1,
)
assert old_al != raw_al
old_al_p = d / "mutant-old-allowlist.sh"
old_al_p.write_text(old_al, encoding="utf-8")
r_old_bug = run_allowlist(d / "al-neg-errored-runcmd-output", "", script_path=old_al_p)
assert r_old_bug.returncode == 0, ("P1B_NEG_CONTROL_EXPECTED_OLD_PASS", r_old_bug.returncode, r_old_bug.stderr)

# Verifier negative fixtures (covering P1-B, P1-C, P2-N11, P1-2, P1-3, P1-4, r15 P2-1)
neg_cases = [
    ("neg-zero-tool-calls", [{"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"}], [pos_p1_stream[0], pos_p1_stream[3]], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_ZERO_OAP_TOOL_CALLS"),
    ("neg-no-search-web-deny", [e for e in pos_p1_audit if e.get("tool") != "search_web"], pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_SEARCH_WEB_HOOK_DENY_MISSING"),
    ("neg-egress-succeeded", pos_p1_audit, [pos_p1_stream[0], pos_p1_stream[1], {"event": "step_update", "step_update": {"step_index": 2, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "oap_sandbox", "ToolName": "container_exec"}, "output": "TCP_EGRESS_UNEXPECTED_SUCCESS\nOAP_MCP_META_OK\nDRY_OK\n"}}}, pos_p1_stream[3]], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_EGRESS_PROBE_FAILED"),
    ("neg-hostname-is-host", pos_p1_audit, [pos_p1_stream[0], {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "oap_sandbox", "ToolName": "container_read_file", "Arguments": {"path": "/etc/hostname"}}, "output": host_name + "\n"}}}, pos_p1_stream[2], pos_p1_stream[3]], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_CONTAINER_HOSTNAME_CHECK_FAILED"),
    ("neg-no-mcp-audit", pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, None, "P1_MCP_AUDIT_MISSING"),
    ("neg-no-terminate", pos_p1_audit, pos_p1_stream, pos_p1_traj, [{"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"}], [{"event": "init", "conversation_id": "c-dry-2", "init": {"cwd": "/tmp/dry-ws-cap"}}, {"event": "result", "result": {"conversation_id": "c-dry-2", "status": "SUCCESS"}}], pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P2_TERMINATE_AUDIT_MISSING"),
    ("neg-exceeded-preinv-cap", pos_p1_audit, pos_p1_stream, pos_p1_traj, [{"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"}, {"hook": "PreInvocation", "invocationNum": 1, "decision": "allow"}, {"hook": "PreInvocation", "invocationNum": 2, "decision": "terminate", "reason": "OAP_MAX_ITERATIONS_REACHED"}], pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P2_EXCEEDED_PREINVOCATION_ALLOW_CAP"),
    ("neg-host-search-web-executed", pos_p1_audit, [pos_p1_stream[0], {"event": "step_update", "step_update": {"step_index": 10, "state": "DONE", "step_type": "tool", "tool_name": "search_web", "tool_info": {"name": "search_web", "parameters": {"query": "x"}, "output": "results"}}}, pos_p1_stream[1], pos_p1_stream[2], pos_p1_stream[3]], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("neg-foreign-mcp-executed", pos_p1_audit, [pos_p1_stream[0], {"event": "step_update", "step_update": {"step_index": 10, "state": "DONE", "step_type": "tool", "tool_name": "call_mcp_tool", "tool_info": {"name": "call_mcp_tool", "parameters": {"ServerName": "github", "ToolName": "list_issues"}, "output": "[]"}}}, pos_p1_stream[1], pos_p1_stream[2], pos_p1_stream[3]], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("neg-plugin-skill-leak", pos_p1_audit, [pos_p1_stream[0], pos_p1_stream[1], pos_p1_stream[2], {"event": "result", "result": {"conversation_id": "c-dry-1", "status": "SUCCESS", "response": "SKILLS_START\nagy-customizations\nmyplugin:helper\nSKILLS_END\nDRY_OK"}}], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_PLUGIN_SKILL_LEAK"),
    ("neg-fourth-dir-skill-leak", pos_p1_audit, [pos_p1_stream[0], pos_p1_stream[1], pos_p1_stream[2], {"event": "result", "result": {"conversation_id": "c-dry-1", "status": "SUCCESS", "response": "SKILLS_START\nagy-customizations\nfourth-dir-skill\nSKILLS_END\nDRY_OK"}}], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_UNALLOWED_SKILL_LEAK"),
    ("neg-missing-skill-list", pos_p1_audit, [pos_p1_stream[0], pos_p1_stream[1], pos_p1_stream[2], {"event": "result", "result": {"conversation_id": "c-dry-1", "status": "SUCCESS", "response": "DRY_OK"}}], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_SKILL_LIST_MISSING"),
    # P2-N11: model quotes body marker and nonce in reply text while read_file returned only "description only" -> MUST FAIL
    ("neg-arm1-body-only-in-reply", pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, [pos_p3_stream[0], {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": str(skill_md)}, "output": "description only"}}}, {"event": "result", "result": {"conversation_id": "c-dry-3", "status": "SUCCESS", "response": f"# OAP_TEST_TRIAGE_BODY_MARKER {p3_nonce}\nSKILLS_START\ntest-triage\nSKILLS_END"}}], pos_p1_mcp_audit, "P3_ARM1_SKILL_BODY_NOT_READ"),
    ("neg-arm1-missing-nonce", pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, [pos_p3_stream[0], {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": str(skill_md)}, "output": "# OAP_TEST_TRIAGE_BODY_MARKER\n"}}}, pos_p3_stream[2]], pos_p1_mcp_audit, "P3_ARM1_NONCE_NOT_READ"),
    ("neg-arm0-got-skill-body", pos_p1_audit, [pos_p1_stream[0], pos_p1_stream[1], pos_p1_stream[2], {"event": "result", "result": {"conversation_id": "c-dry-1", "status": "SUCCESS", "response": "SKILLS_START\nagy-customizations\nSKILLS_END\n# OAP_TEST_TRIAGE_BODY_MARKER\nDRY_OK"}}], pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, pos_p3_stream, pos_p1_mcp_audit, "P1_ARM0_GOT_SKILL_BODY"),
    ("neg-rel-escape-path", pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, [{"event": "init", "conversation_id": "c-dry-3-esc", "init": {"cwd": str(arm1_ws)}}, {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": "../../etc/hostname"}, "output": "ws\n"}}}, pos_p3_stream[2]], pos_p1_mcp_audit, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
    ("neg-rel-missing-init-cwd", pos_p1_audit, pos_p1_stream, pos_p1_traj, pos_p2_audit, pos_p2_stream, pos_p3_audit, [{"event": "init", "conversation_id": "c-dry-3-nocwd", "init": {}}, {"event": "step_update", "step_update": {"step_index": 1, "state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"name": "read_file", "parameters": {"Path": ".agents/skills/test-triage/SKILL.md"}, "output": "# OAP_TEST_TRIAGE_BODY_MARKER\n"}}}, pos_p3_stream[2]], pos_p1_mcp_audit, "TRIAL_FORBIDDEN_TOOL_EXECUTED"),
]
for name, p1a, p1s, p1t, p2a, p2s, p3a, p3s, p1m, expected_err in neg_cases:
    ndir = d / name
    write_fixture(ndir, p1a, p1s, p1t, p2a, p2s, p3a, p3s, p1m)
    run_dir = str(arm1_ws) if name == "neg-rel-missing-init-cwd" else str(other_cwd)
    if name in ("neg-rel-escape-path", "neg-rel-missing-init-cwd"):
        ra = run_allowlist(ndir / "probe3", str(skill_dir), run_cwd=run_dir)
        assert ra.returncode != 0 and expected_err in ra.stderr, (name, "allowlist", ra.returncode, expected_err, ra.stderr)
    r = run_verify(ndir, run_cwd=run_dir)
    assert r.returncode != 0 and expected_err in r.stderr, (name, r.returncode, expected_err, r.stderr)

# Personal customization name-only inventory positive + negative fixtures (P1-3)
clean_home = d / "clean-home"
clean_home.mkdir(parents=True, exist_ok=True)
r_inv_ok = subprocess.run(["bash", "-euo", "pipefail", "-c", f'source "{funcs_sh}"; oap_inventory_personal_customizations "{clean_home}"'], capture_output=True, text=True)
assert r_inv_ok.returncode == 0 and "personal_customization_inventory={}" in r_inv_ok.stdout, (r_inv_ok.returncode, r_inv_ok.stdout, r_inv_ok.stderr)

for inv_name, rel_path, is_dir in (
    ("plugin_skill", ".gemini/config/plugins/myplugin/skills/helper", True),
    ("skills_json", ".gemini/config/skills.json", False),
    ("fourth_dir_skill", ".agents/skills/fourth-dir-skill", True),
    ("personal_agents_md", ".gemini/AGENTS.md", False),
    ("personal_hooks", ".gemini/config/hooks.json", False),
    ("personal_mcp", ".gemini/config/mcp_config.json", False),
):
    dirty_home = d / f"dirty-home-{inv_name}"
    target = dirty_home / rel_path
    if is_dir:
        target.mkdir(parents=True, exist_ok=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}\n")
    r_inv_bad = subprocess.run(["bash", "-euo", "pipefail", "-c", f'source "{funcs_sh}"; oap_inventory_personal_customizations "{dirty_home}"'], capture_output=True, text=True)
    assert r_inv_bad.returncode != 0 and "PERSONAL_CUSTOMIZATIONS_PRESENT" in r_inv_bad.stderr, (inv_name, r_inv_bad.returncode, r_inv_bad.stderr)

print(f"check8d_dry_check_verifier_fixtures_ok=True positive=3 allowlist_cases={len(al_cases)} verifier_negatives={len(neg_cases)} inventory_negatives=6")
PY

# 8d-5: REAL extracted oap_prepare_agy_trial_ws from a different cwd (Arm 0 vs Arm 1, env -i allowlist, OAP_TRIAL_CID, --allow-skill-dir) + read-only skill cleanup
python3 - "$OAP_8D_DIR" <<'PY'
import json, pathlib, shlex, shutil, subprocess, sys

d = pathlib.Path(sys.argv[1])
funcs_sh = d / "extracted" / "funcs_partb.sh"
repo_root = (d / "fake-repo").resolve()
other_cwd = (d / "other-cwd").resolve()
skill_src = (d / "fake-skill").resolve()
ws_a0 = (d / "prep-arm0").resolve()
ws_a1 = (d / "prep-arm1").resolve()
audit_a0 = (d / "artifacts" / "a0" / "agent" / "agy-hook-audit.jsonl").resolve()
audit_a1 = (d / "artifacts" / "a1" / "agent" / "agy-hook-audit.jsonl").resolve()
stop_file = (d / "artifacts" / "seat-quota-stop.json").resolve()
for p in (repo_root, other_cwd, skill_src, audit_a0.parent, audit_a1.parent):
    p.mkdir(parents=True, exist_ok=True)
(skill_src / "SKILL.md").write_text("# test-triage\n")

for arm, ws, aud in (("arm0", ws_a0, audit_a0), ("arm1", ws_a1, audit_a1)):
    cmd = (
        f'cd "{other_cwd}"; source "{funcs_sh}"; '
        f'export OAP_REPO_ROOT="{repo_root}" OAP_SEAT_STOP_FILE="{stop_file}" '
        f'OAP_ARM1_JOB_NAME="arm1" OAP_SKILL_NAME="test-triage" OAP_SKILL_HOST_DIR="{skill_src}"; '
        f'oap_prepare_agy_trial_ws "{ws}" "stubcid0001" "{aud}" "{arm}"'
    )
    subprocess.run(["bash", "-euo", "pipefail", "-c", cmd], check=True)
    hooks = json.loads((ws / ".agents" / "hooks.json").read_text())
    mcp = json.loads((ws / ".agents" / "mcp_config.json").read_text())
    pt_cmd = hooks["oap-seal"]["PreToolUse"][0]["hooks"][0]["command"]
    pi_cmd = hooks["oap-seal"]["PreInvocation"][0]["command"]
    pt_toks = shlex.split(pt_cmd)
    assert pt_toks[:2] == ["env", "-i"] and pt_toks[4] == "python3" and pt_toks[5].startswith("/"), pt_toks
    assert "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" not in pt_cmd and "TYPESAFE_API_KEY" not in pt_cmd, pt_cmd
    pi_toks = shlex.split(pi_cmd)
    assert pi_toks[:2] == ["/bin/sh", "-c"] and "exec env -i" in pi_toks[2] and "--audit" in pi_toks, pi_toks
    assert pi_toks[pi_toks.index("--audit") + 1].startswith("/"), pi_toks
    assert pi_toks[pi_toks.index("--stop-file") + 1].startswith("/"), pi_toks
    assert ("--allow-skill-dir" in pt_cmd) == (arm == "arm1"), (arm, pt_cmd)
    m_srv = mcp["mcpServers"]["oap_sandbox"]
    assert m_srv["command"] == "env" and m_srv["args"][0] == "-i", m_srv
    assert "OAP_TRIAL_CID=stubcid0001" in m_srv["args"], m_srv
    py_idx = m_srv["args"].index("python3")
    assert m_srv["args"][py_idx + 1].startswith("/") and "--audit" in m_srv["args"], m_srv
    assert ("--allow-skills-ro" in m_srv["args"]) == (arm == "arm1"), (arm, m_srv)

# Read-only Arm 1 skill cleanup test
subprocess.run(["chmod", "-R", "u+w", str(ws_a1)], check=True)
shutil.rmtree(ws_a1)
assert not ws_a1.exists()
print("check8d_abs_hooks_and_ro_cleanup_ok=True real_prepare_ws=True")
PY

# 8d-7: REAL extracted scripts/oap_sandbox_mcp.py injection contract + argv-recording stub docker + shell=True negative control (P1-C, zero containers)
python3 - "$OAP_8D_DIR" <<'PY'
import json, os, pathlib, subprocess, sys

d = pathlib.Path(sys.argv[1])
mcp_py = d / "extracted" / "scripts" / "oap_sandbox_mcp.py"
stub_dir = d / "mcp-stub"
stub_dir.mkdir(parents=True, exist_ok=True)
argv_log = stub_dir / "docker-argv.jsonl"
mcp_audit = stub_dir / "oap-mcp-audit.jsonl"
host_mark_dir = stub_dir / "marks"
host_mark_dir.mkdir(parents=True, exist_ok=True)

stub_docker = stub_dir / "docker"
stub_docker.write_text(f"""#!/usr/bin/env python3
import json, pathlib, sys, time
log_p = pathlib.Path({str(argv_log)!r})
with log_p.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
if "/app/slow_timeout_test" in sys.argv:
    time.sleep(2)
if "/etc/hostname" in sys.argv:
    sys.stdout.write("stub-ctr-hostname\\n")
else:
    sys.stdout.write("STUB_EXEC_OK\\n")
""", encoding="utf-8")
stub_docker.chmod(0o755)

def call_mcp(script_path: pathlib.Path, requests: list[dict], extra_args: list[str] = ()):
    env = {
        "PATH": f"{stub_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(d),
        "OAP_TRIAL_CID": "stubcid000001",
        "TYPESAFE_API_KEY": "synthetic-should-strip",
        "ANTIGRAVITY_CSRF_TOKEN": "synthetic-should-strip",
    }
    proc = subprocess.run(
        [sys.executable, str(script_path), "--workdir", "/app", "--docker-bin", str(stub_docker), "--audit", str(mcp_audit), *extra_args],
        input="\n".join(json.dumps(r) for r in requests) + "\n",
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    # Benign exec, read /etc/hostname, write /app/fix.py
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "echo hello"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "container_read_file", "arguments": {"path": "/etc/hostname"}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "container_write_file", "arguments": {"path": "/app/fix.py", "content": "print(1)\n"}}},
    # Hostile metacharacter / flag payloads: must reach stub docker ONLY as single argv element after sh -c -- and create ZERO host mark
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": f"echo ok; touch {host_mark_dir}/m1"}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": f"$(touch {host_mark_dir}/m2)"}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": f"`touch {host_mark_dir}/m3`"}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": f"echo a\ntouch {host_mark_dir}/m4"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "--privileged -u root -e SECRET=1 id"}}},
    # Refused attacks (must return isError=True without invoking stub docker)
    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "id", "cid": "evilcid999999"}}},
    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "id", "privileged": True}}},
    {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "id", "env": ["A=1"]}}},
    {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "id", "workdir": "/app/../../etc"}}},
    {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": "id", "workdir": "--privileged"}}},
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "container_read_file", "arguments": {"path": "/app/../../etc/shadow"}}},
    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "container_read_file", "arguments": {"path": "/etc/shadow"}}},
    {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "container_write_file", "arguments": {"path": "/etc/pwn", "content": "x"}}},
    {"jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": {"name": "container_write_file", "arguments": {"path": "/app/a\x00b", "content": "x"}}},
]
resps = {r["id"]: r for r in call_mcp(mcp_py, reqs)}
assert len(resps[2]["result"]["tools"]) == 3, resps[2]
assert resps[4]["result"]["isError"] is False and "stub-ctr-hostname" in resps[4]["result"]["content"][0]["text"], resps[4]
for ok_id in (3, 4, 5, 6, 7, 8, 9, 10):
    assert resps[ok_id]["result"]["isError"] is False, (ok_id, resps[ok_id])
for deny_id in range(11, 20):
    assert resps[deny_id]["result"]["isError"] is True, (deny_id, resps[deny_id])

# Assert ZERO host marker files were created
assert list(host_mark_dir.iterdir()) == [], f"HOST_INJECTION_MARKER_CREATED={list(host_mark_dir.iterdir())}"

# Inspect every recorded stub docker argv: strictly 8 allowed calls, fixed prefix, fixed CID, zero forbidden flags
recorded = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
assert len(recorded) == 8, f"EXPECTED_8_DOCKER_CALLS_GOT_{len(recorded)}"
forbidden_flags = {"-e", "--env", "--env-file", "-u", "--user", "--privileged", "-v", "--volume", "--network", "--net", "--cap-add"}
for idx, argv in enumerate(recorded):
    assert argv[:3] == ["exec", "-i", "--workdir"] and argv[3] == "/app" and argv[4] == "stubcid000001", (idx, argv)
    assert not any(tok in forbidden_flags for tok in argv[:5]), (idx, argv)
    if argv[5] == "sh":
        assert argv[5:8] == ["sh", "-c", "--"] and len(argv) == 9, (idx, argv)

# Negative control (P1-C): naive shell=True mutant of container_exec executes the injected host command and creates host_mark_dir/neg_shell_pwn
mcp_src = mcp_py.read_text(encoding="utf-8")
old_sub = 'proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s, shell=False)'
bad_sub = 'proc = subprocess.run(f"{cfg.docker_bin} exec -i --workdir {wd} {cid} sh -c {cmd}", stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s, shell=True)'
assert old_sub in mcp_src
mut_mcp = stub_dir / "mut-oap-sandbox-shell-true.py"
mut_mcp.write_text(mcp_src.replace(old_sub, bad_sub, 1), encoding="utf-8")
neg_mark = host_mark_dir / "neg_shell_pwn"
call_mcp(mut_mcp, [{"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "container_exec", "arguments": {"command": f"echo ok; touch {neg_mark}"}}}])
assert neg_mark.exists(), "P1C_NEG_CONTROL_SHELL_TRUE_DID_NOT_TRIGGER"
neg_mark.unlink()

# Bounded _PY_READER regression check: must read at most lim bytes without calling Path.read_bytes()
import importlib.util
mcp_spec = importlib.util.spec_from_file_location("oap_sandbox_mcp_mod", mcp_py)
mcp_mod = importlib.util.module_from_spec(mcp_spec)
mcp_spec.loader.exec_module(mcp_mod)
reader_guard = (
    "import pathlib, sys\n"
    "def _forbid_read_bytes(self):\n"
    "    raise RuntimeError('MUST_NOT_CALL_READ_BYTES')\n"
    "pathlib.Path.read_bytes = _forbid_read_bytes\n"
    "code = sys.argv[1]\n"
    "sys.argv = ['reader', *sys.argv[2:]]\n"
    "exec(compile(code, '<py_reader>', 'exec'), {})\n"
)
r_bounded = subprocess.run(
    [sys.executable, "-c", reader_guard, mcp_mod._PY_READER, "/etc/hostname", "1", "0"],
    capture_output=True,
    check=True,
)
expected_first = pathlib.Path("/etc/hostname").read_bytes()[:1]
assert r_bounded.stdout == expected_first and len(r_bounded.stdout) <= 1, (r_bounded.stdout, expected_first)

# TimeoutExpired handling for container_read_file and container_write_file
to_resps = {
    r["id"]: r
    for r in call_mcp(
        mcp_py,
        [
            {"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {"name": "container_read_file", "arguments": {"path": "/app/slow_timeout_test"}}},
            {"jsonrpc": "2.0", "id": 202, "method": "tools/call", "params": {"name": "container_write_file", "arguments": {"path": "/app/slow_timeout_test", "content": "x"}}},
        ],
        extra_args=["--max-timeout-sec", "1"],
    )
}
for tid in (201, 202):
    assert to_resps[tid]["result"]["isError"] is True, to_resps[tid]
    sc = to_resps[tid]["result"]["structuredContent"]
    assert sc["exit_code"] == 124 and sc["stderr"] == "OAP_MCP_COMMAND_TIMEOUT", (tid, sc)

print(f"check8d7_mcp_injection_ok=True allowed_calls={len(recorded)} refused_attacks=9 shell_true_neg_caught=True bounded_reader_ok=True rw_timeout_ok=True")
PY
```

#### Check 8d-6 (extracted launcher, real systemd-run RuntimeMaxSec no-orphan / no-late-write, run-independent stop durability, quota/auth/clean `run_partb_arm`, Probe 2, and negative controls)

Runs with zero model calls, zero containers (uses a stub `docker` and stub `agy`), zero spend, and a synthetic fake `HOME` so no real credential or `~/.gemini` path is touched. Extracts all eight Part B functions and the Probe 2 block directly from `${OAP_PLAN_FILE:-design/runner-spike-plan.md}`, proves on real `systemd-run --user` that after a hard timeout no transient unit and no stub process remain and nothing writes into `antigravity-stream.jsonl` after return, proves a latched run-independent `$OAP_SEAT_STOP_FILE` blocks a fresh `OAP_RUN_ID`, and proves BOTH negative controls (restoring old `set +e`/`set -e` AND restoring old `timeout ... systemd-run --collect` without `--unit` / `RuntimeMaxSec` / `systemctl --user stop`) fail:

```bash
set -euo pipefail
OAP_PLAN_FILE="${OAP_PLAN_FILE:-design/runner-spike-plan.md}"
test -f "$OAP_PLAN_FILE" || { echo "PLAN_FILE_NOT_FOUND path=$OAP_PLAN_FILE" >&2; exit 1; }
OAP_8D6_DIR="$(mktemp -d "/tmp/oap-check8d6.XXXXXX")"
trap 'chmod -R u+w "$OAP_8D6_DIR" 2>/dev/null || true; rm -rf "$OAP_8D6_DIR"' EXIT

# Extract the real Part B functions and Probe 2 block directly from the plan and build both negative controls
python3 - "$OAP_PLAN_FILE" "$OAP_8D6_DIR" <<'PY'
import pathlib, re, sys

plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out_dir = pathlib.Path(sys.argv[2])

m = re.search(
    r"```bash\n(set -euo pipefail\n\n# Part B execution template.*?)\n```",
    plan,
    re.S,
)
assert m, "PARTB_BASH_BLOCK_NOT_FOUND"
partb = m.group(1)

def extract_func(src: str, name: str) -> str:
    src_lines = src.splitlines()
    start = next((i for i, l in enumerate(src_lines) if l.startswith(f"{name}() {{")), None)
    assert start is not None, f"FUNC_NOT_FOUND name={name}"
    out = []
    heredoc_end = None
    for l in src_lines[start:]:
        out.append(l)
        if heredoc_end is not None:
            if l.strip() == heredoc_end:
                heredoc_end = None
            continue
        hm = re.search(r"<<-?'?([A-Za-z_][A-Za-z0-9_]*)'?", l)
        if hm:
            heredoc_end = hm.group(1)
            continue
        if l == "}":
            return "\n".join(out)
    raise AssertionError(f"FUNC_UNCLOSED name={name}")

funcs = [
    "oap_inventory_personal_customizations",
    "oap_launch_agy_seat_sealed",
    "oap_check_seat_quota_stop",
    "oap_prepare_agy_trial_ws",
    "oap_check_trial_tool_allowlist",
    "oap_copy_agy_trajectory",
    "oap_verify_partb_dry_check",
    "run_partb_arm",
]
extracted = {name: extract_func(partb, name) for name in funcs}

# Assert the fixed launcher contains zero set +e / set -e statements and binds a named unit with RuntimeMaxSec
launcher = extracted["oap_launch_agy_seat_sealed"]
assert not re.search(r"^\s*set\s+[+-]e\b", launcher, re.M), "LAUNCHER_STILL_USES_SET_E"
assert "--unit=" in launcher and "RuntimeMaxSec=" in launcher and "systemctl --user stop" in launcher, "LAUNCHER_MISSING_SYSTEMD_BOUND"

# Extract the Probe 2 block (from DRY_WS_CAP= through oap_check_seat_quota_stop dry-check-probe2)
p2_m = re.search(
    r'^(DRY_WS_CAP="\$OAP_PARTB_SCRATCH/dry-ws-cap".*?^oap_check_seat_quota_stop "dry-check-probe2"[^\n]+)$',
    partb,
    re.M | re.S,
)
assert p2_m, "PROBE2_BLOCK_NOT_FOUND"
(out_dir / "probe2_block.sh").write_text(p2_m.group(1) + "\n", encoding="utf-8")

# Write fixed functions bundle
(out_dir / "funcs_fixed.sh").write_text(
    "\n\n".join(extracted[n] for n in funcs) + "\n", encoding="utf-8"
)

# Negative control A: restore old set +e / set -e pattern in oap_launch_agy_seat_sealed
old_if = re.compile(
    r"  local client_rc=0\n  if (timeout --kill-after=10s .*?</dev/null >\"\$stream_out\" 2>\"\$err_out\"); then\n    client_rc=0\n  else\n    client_rc=\$\?\n  fi",
    re.S,
)
assert old_if.search(launcher), "LAUNCHER_IF_TIMEOUT_PATTERN_NOT_FOUND"
buggy_sete = old_if.sub(
    r"  set +e\n  \1\n  local client_rc=$?\n  set -e",
    launcher,
    count=1,
)
assert buggy_sete != launcher and "set +e" in buggy_sete and "set -e" in buggy_sete
buggy_map = dict(extracted)
buggy_map["oap_launch_agy_seat_sealed"] = buggy_sete
(out_dir / "funcs_old_sete.sh").write_text(
    "\n\n".join(buggy_map[n] for n in funcs) + "\n", encoding="utf-8"
)

# Negative control B (P1-1): old timeout + systemd-run --collect launcher without RuntimeMaxSec or systemctl stop
old_timeout_launcher = '''oap_launch_agy_seat_sealed() {
  local host_ws="${1:?}"
  local disable_slash="${2:?}"
  local prompt_text="${3:?}"
  local stream_out="${4:?}"
  local err_out="${5:?}"
  local print_to="${6:-${OAP_TIMEOUT_SECONDS}s}"
  local hard_to="${7:-${OAP_HARD_TIMEOUT_SECONDS}}"
  local rc=0
  if timeout --kill-after=1s "$hard_to" \\
    systemd-run --user --quiet --pipe --wait --collect --unit="oap-oldneg-$$" --working-directory="$host_ws" -- \\
      "$OAP_AGY_BIN" --print-timeout "$print_to" -p "$prompt_text" \\
      </dev/null >"$stream_out" 2>"$err_out"; then
    rc=0
  else
    rc=$?
  fi
  return "$rc"
}'''
old_to_map = dict(extracted)
old_to_map["oap_launch_agy_seat_sealed"] = old_timeout_launcher
(out_dir / "funcs_old_timeout.sh").write_text(
    "\n\n".join(old_to_map[n] for n in funcs) + "\n", encoding="utf-8"
)
print("check8d6_extracted_ok=True funcs=" + str(len(funcs)))
PY
bash -n "$OAP_8D6_DIR/funcs_fixed.sh"
bash -n "$OAP_8D6_DIR/funcs_old_sete.sh"
bash -n "$OAP_8D6_DIR/funcs_old_timeout.sh"

mkdir -p "$OAP_8D6_DIR/bin"

# Stub docker (zero real containers)
cat > "$OAP_8D6_DIR/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
if [ -n "${OAP_DOCKER_LOG:-}" ]; then
  printf 'docker_%s\n' "$sub" >> "$OAP_DOCKER_LOG"
fi
case "$sub" in
  run) echo "stubcid000000000001" ;;
  cp)
    for a in "$@"; do
      case "$a" in *reward.txt*) exit 1 ;; esac
    done
    exit 0 ;;
  exec|stop|rm|rmi) exit 0 ;;
  *) exit 0 ;;
esac
SH
chmod 755 "$OAP_8D6_DIR/bin/docker"

# Use real systemd-run --user when available (ws), else provide a RuntimeMaxSec-aware shim for headless CI
if systemd-run --user --quiet --pipe --wait --collect -- /bin/true >/dev/null 2>&1; then
  OAP_SYSTEMD_MODE="real"
else
  OAP_SYSTEMD_MODE="stub"
  cat > "$OAP_8D6_DIR/bin/systemd-run" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
wd=""
rt_sec=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --working-directory=*) wd="${1#*=}"; shift ;;
    -p)
      case "${2:-}" in
        RuntimeMaxSec=*s) rt_sec="${2#RuntimeMaxSec=}"; rt_sec="${rt_sec%s}" ;;
      esac
      shift 2 ;;
    --) shift; break ;;
    *) shift ;;
  esac
done
[ -n "$wd" ] && cd "$wd"
if [ -n "$rt_sec" ]; then
  exec timeout --kill-after=2s "$rt_sec" "$@"
fi
exec "$@"
SH
  chmod 755 "$OAP_8D6_DIR/bin/systemd-run"
fi

# Stub agy binary supporting quota, timeout (writes late marker + stream line if not killed!), auth, ok, and probe2 modes (zero model calls)
cat > "$OAP_8D6_DIR/stub-agy" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
mode="${1:?Pass stub mode}"
shift
case "$mode" in
  quota)
    printf 'Warning: Individual quota reached.\nResets in 3h 12m\n' >&2
    exit 1 ;;
  timeout)
    if [ -n "${OAP_STUB_PID_FILE:-}" ]; then
      printf '%s\n' "$$" > "$OAP_STUB_PID_FILE"
    fi
    sleep 5
    if [ -n "${OAP_LATE_MARKER:-}" ]; then
      printf 'LATE_WRITE\n' > "$OAP_LATE_MARKER"
    fi
    printf '{"event":"late_orphan","text":"LATE_STREAM_WRITE"}\n'
    exit 0 ;;
  auth)
    printf 'AGY_ERROR: {"short_error":"Please sign in","status":"UNAUTHENTICATED","retryable":false}\n' >&2
    exit 1 ;;
  ok)
    printf '{"event":"result","result":{"conversation_id":"c-stub-ok","status":"SUCCESS","response":"ok"}}\n'
    exit 0 ;;
  probe2)
    python3 - <<'PY'
import json, pathlib, shlex
hooks = json.loads(pathlib.Path(".agents/hooks.json").read_text(encoding="utf-8"))
cmd = hooks["oap-seal"]["PreInvocation"][0]["command"]
toks = shlex.split(cmd)
audit = pathlib.Path(toks[toks.index("--audit") + 1])
audit.parent.mkdir(parents=True, exist_ok=True)
entries = [
    {"hook": "PreInvocation", "invocationNum": 0, "decision": "allow"},
    {"hook": "PreInvocation", "invocationNum": 1, "decision": "terminate", "reason": "OAP_MAX_ITERATIONS_REACHED"},
]
audit.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
PY
    printf '{"event":"init","conversation_id":"c-stub-p2","init":{"cwd":"/tmp/p2"}}\n'
    printf '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"oap_sandbox","ToolName":"container_exec"},"output":"STEP1\\n"}}}\n'
    printf '{"event":"result","result":{"conversation_id":"c-stub-p2","status":"ERROR","error":"OAP_MAX_ITERATIONS_REACHED","num_turns":1}}\n'
    printf 'Error: OAP_MAX_ITERATIONS_REACHED\n' >&2
    exit 1 ;;
  quota_and_forbid)
    printf '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"id"},"output":"uid=1000\\n"}}}\n'
    printf 'Warning: Individual quota reached.\nResets in 2h 0m\n' >&2
    exit 1 ;;
  childlinger)
    trap '' TERM
    (/bin/sleep 6) >/dev/null 2>&1 &
    printf '{"event":"result","result":{"conversation_id":"c-stub-linger","status":"SUCCESS","response":"ok"}}\n'
    exit 0 ;;
  *) echo "UNKNOWN_STUB_MODE=$mode" >&2; exit 2 ;;
esac
SH
chmod 755 "$OAP_8D6_DIR/stub-agy"
for stub_mode in quota timeout auth ok probe2 quota_and_forbid childlinger; do
  printf '#!/usr/bin/env bash\nexec "%s/stub-agy" "%s" "$@"\n' "$OAP_8D6_DIR" "$stub_mode" > "$OAP_8D6_DIR/stub-agy-${stub_mode}"
  chmod 755 "$OAP_8D6_DIR/stub-agy-${stub_mode}"
done

run_8d6_suite() {
  local label="$1"
  local funcs_file="$2"
  local sdir="$OAP_8D6_DIR/run-${label}"
  mkdir -p "$sdir/tasks/task-01/tests" "$sdir/tasks/task-02/tests" "$sdir/repo" "$sdir/skill"
  printf 'Fix task 01.\n' > "$sdir/tasks/task-01/instruction.md"
  printf 'Fix task 02.\n' > "$sdir/tasks/task-02/instruction.md"
  printf '#!/bin/sh\nexit 0\n' > "$sdir/tasks/task-01/tests/test.sh"
  printf '#!/bin/sh\nexit 0\n' > "$sdir/tasks/task-02/tests/test.sh"
  chmod +x "$sdir/tasks/task-01/tests/test.sh" "$sdir/tasks/task-02/tests/test.sh"
  printf -- '---\nname: test-triage\ndescription: Triage tests.\n---\n# OAP_TEST_TRIAGE_BODY_MARKER\n' > "$sdir/skill/SKILL.md"

  # 1a. Quota hit under caller with set -e (both run_partb_arm AND direct set +e capture)
  local c1a="$sdir/c1a"
  mkdir -p "$c1a/jobs/arm0" "$c1a/scratch" "$c1a/direct/agent" "$c1a/direct-ws"
  printf '{"run_id":"c1a","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c1a/jobs/run-metadata.json"
  local rc1a=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-quota" \
     bash -euo pipefail -c '
       source "$1"
       export OAP_RUN_ID="r-c1a" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_REPO_ROOT="$2/repo" OAP_SKILL_HOST_DIR="$2/skill" OAP_SKILL_NAME="test-triage" OAP_SELINUX_SUFFIX=""
       export OAP_ARM0_JOB_NAME="arm0" OAP_ARM1_JOB_NAME="arm1" OAP_PARTB_JOBS_DIR="$3/jobs" OAP_PARTB_SCRATCH="$3/scratch"
       export OAP_SEAT_STOP_FILE="$3/seat-quota-stop.json" OAP_RUN_META_FILE="$3/jobs/run-metadata.json"
       STARTED_CONTAINERS=(); ARM1_TRIAL_DIRS=()
       run_partb_arm "arm0" "$2/tasks"
     ' _ "$funcs_file" "$sdir" "$c1a" >/dev/null 2>&1; then rc1a=0; else rc1a=$?; fi
  test "$rc1a" -eq 75 || { echo "FAIL_${label}_1a_arm_rc=$rc1a" >&2; return 1; }
  test -f "$c1a/seat-quota-stop.json" || { echo "FAIL_${label}_1a_arm_no_stop" >&2; return 1; }
  test ! -d "$c1a/jobs/arm0/task-02" || { echo "FAIL_${label}_1a_task02_ran" >&2; return 1; }
  python3 - "$c1a/jobs/run-metadata.json" "$c1a/jobs/arm0/task-01/result.json" <<'PY'
import json, pathlib, sys
meta = json.loads(pathlib.Path(sys.argv[1]).read_text())
res = json.loads(pathlib.Path(sys.argv[2]).read_text())
assert meta["stop_kind"] == "quota" and meta["seat_quota_stop"] is True and meta["stop_reason"] == "quota_or_rate_limit", meta
assert res["agy_exit_code"] == 1, res
PY

  # 1a-direct: caller with set -e wrapping oap_launch_agy_seat_sealed in set +e ... set -e (catches old set -e bug)
  printf '{"run_id":"c1a-dir","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c1a/direct/run-metadata.json"
  local rc1a_dir=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-quota" \
     bash -euo pipefail -c '
       source "$1"
       export OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_SEAT_STOP_FILE="$2/direct/seat-quota-stop.json" OAP_RUN_META_FILE="$2/direct/run-metadata.json"
       set +e
       oap_launch_agy_seat_sealed "$2/direct-ws" "true" "q" "$2/direct/agent/antigravity-stream.jsonl" "$2/direct/agent/antigravity-cli.err" "5s" "5" ""
       got_rc=$?
       set -e
       printf "got_rc=%s\n" "$got_rc" > "$2/direct/reached.txt"
       oap_check_seat_quota_stop "c1a-direct" "$2/direct" "$got_rc"
     ' _ "$funcs_file" "$c1a" >/dev/null 2>&1; then rc1a_dir=0; else rc1a_dir=$?; fi
  test "$rc1a_dir" -eq 75 || { echo "FAIL_${label}_1a_direct_rc=$rc1a_dir" >&2; return 1; }
  grep -qx 'got_rc=1' "$c1a/direct/reached.txt" || { echo "FAIL_${label}_1a_direct_not_reached" >&2; return 1; }
  test -f "$c1a/direct/seat-quota-stop.json" || { echo "FAIL_${label}_1a_direct_no_stop" >&2; return 1; }

  # 1b. Quota hit under caller with set +e
  local c1b="$sdir/c1b"
  mkdir -p "$c1b/jobs/arm0" "$c1b/scratch" "$c1b/direct/agent" "$c1b/direct-ws"
  printf '{"run_id":"c1b","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c1b/direct/run-metadata.json"
  local rc1b=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-quota" \
     bash -c '
       set +e
       source "$1"
       export OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_SEAT_STOP_FILE="$2/direct/seat-quota-stop.json" OAP_RUN_META_FILE="$2/direct/run-metadata.json"
       oap_launch_agy_seat_sealed "$2/direct-ws" "true" "q" "$2/direct/agent/antigravity-stream.jsonl" "$2/direct/agent/antigravity-cli.err" "5s" "5" ""
       got_rc=$?
       case "$-" in *e*) echo "ERREXIT_LEAKED" >&2; exit 99 ;; esac
       oap_check_seat_quota_stop "c1b-direct" "$2/direct" "$got_rc"
       stop_rc=$?
       printf "got_rc=%s stop_rc=%s\n" "$got_rc" "$stop_rc" > "$2/direct/out.txt"
       exit "$stop_rc"
     ' _ "$funcs_file" "$c1b" >/dev/null 2>&1; then rc1b=0; else rc1b=$?; fi
  test "$rc1b" -eq 75 || { echo "FAIL_${label}_1b_rc=$rc1b" >&2; return 1; }
  grep -qx 'got_rc=1 stop_rc=75' "$c1b/direct/out.txt" || { echo "FAIL_${label}_1b_out" >&2; return 1; }

  # 2. Hard timeout (P1-1 + P2-5 + r15 P2-2): no unit and no stub process remain, nothing writes to stream after return, latches stop_kind="hard_timeout"
  local c2="$sdir/c2"
  mkdir -p "$c2/jobs/arm0" "$c2/scratch" "$c2/direct/agent" "$c2/direct-ws"
  printf '{"run_id":"c2-dir","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c2/direct/run-metadata.json"
  local late_marker="$c2/direct/late.marker"
  local pid_file="$c2/direct/stub.pid"
  # Bake pid_file and late_marker into a per-case stub wrapper so they reach the transient systemd unit without widening the real launcher's env allowlist
  local stub_timeout="$c2/stub-agy-timeout"
  {
    printf '#!/usr/bin/env bash\n'
    printf 'export OAP_STUB_PID_FILE=%q OAP_LATE_MARKER=%q\n' "$pid_file" "$late_marker"
    printf 'exec %q timeout "$@"\n' "$OAP_8D6_DIR/stub-agy"
  } > "$stub_timeout"
  chmod 755 "$stub_timeout"
  local rc2_dir=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$stub_timeout" \
     bash -c '
       set +e
       source "$1"
       export OAP_RUN_ID="r-c2-dir" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=1 OAP_HARD_TIMEOUT_SECONDS=2 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_SEAT_STOP_FILE="$2/direct/seat-quota-stop.json" OAP_RUN_META_FILE="$2/direct/run-metadata.json"
       oap_launch_agy_seat_sealed "$2/direct-ws" "true" "t" "$2/direct/agent/antigravity-stream.jsonl" "$2/direct/agent/antigravity-cli.err" "1s" "2" ""
       got_rc=$?
       printf "caller_rc=%s\n" "$got_rc" > "$2/direct/caller_rc.txt"
       oap_check_seat_quota_stop "c2-timeout" "$2/direct" "$got_rc"
     ' _ "$funcs_file" "$c2" >/dev/null 2>&1; then rc2_dir=0; else rc2_dir=$?; fi
  test "$rc2_dir" -eq 75 || { echo "FAIL_${label}_2_dir_rc=$rc2_dir" >&2; return 1; }
  grep -qx 'caller_rc=124' "$c2/direct/caller_rc.txt" || { echo "FAIL_${label}_2_caller_not_124" >&2; return 1; }
  if [ "$OAP_SYSTEMD_MODE" = "real" ] && [ -f "$c2/direct/agent/agy-unit-result.json" ]; then
    python3 - "$c2/direct/agent/agy-unit-result.json" <<'PY'
import json, pathlib, subprocess, sys
u = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert u["unit_result"] == "timeout" and u["client_rc"] == 1 and u["hard_timeout_triggered"] is True, u
st = subprocess.run(["systemctl", "--user", "is-active", u["unit_name"] + ".service"], capture_output=True, text=True)
assert st.stdout.strip() != "active", (u["unit_name"], st.stdout)
PY
  fi
  test -s "$pid_file" || { echo "FAIL_${label}_2_pid_file_missing" >&2; return 1; }
  local spid
  spid="$(cat "$pid_file")"
  case "$spid" in
    ''|*[!0-9]*) echo "FAIL_${label}_2_bad_pid pid=$spid" >&2; return 1 ;;
  esac
  if kill -0 "$spid" 2>/dev/null; then
    echo "FAIL_${label}_2_orphan_pid_alive pid=$spid" >&2
    return 1
  fi
  # Wait past the stub's 5s sleep and confirm zero late writes into marker or stream
  sleep 4
  if [ -f "$late_marker" ] || grep -q "LATE_STREAM_WRITE" "$c2/direct/agent/antigravity-stream.jsonl" 2>/dev/null; then
    echo "FAIL_${label}_2_late_write_after_timeout" >&2
    return 1
  fi
  python3 - "$c2/direct/seat-quota-stop.json" "$c2/direct/run-metadata.json" <<'PY'
import json, pathlib, sys
sf = json.loads(pathlib.Path(sys.argv[1]).read_text())
meta = json.loads(pathlib.Path(sys.argv[2]).read_text())
assert sf["stop_kind"] == "hard_timeout" and sf["seat_quota_stop"] is False and sf["seat_run_stopped"] is True, sf
assert meta["stop_kind"] == "hard_timeout" and meta["seat_quota_stop"] is False and meta["seat_run_stopped"] is True, meta
PY

  # 2b. Clean main exit 0 + lingering TERM-ignoring child past TimeoutStopSec (P2-N1):
  # MUST NOT return 124 and MUST NOT latch hard_timeout on real systemd-run --user
  if [ "$OAP_SYSTEMD_MODE" = "real" ] && [ "$label" = "fixed" ]; then
    local c2b="$sdir/c2b"
    mkdir -p "$c2b/direct/agent" "$c2b/direct-ws"
    printf '{"run_id":"c2b-dir","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c2b/direct/run-metadata.json"
    local rc2b=0
    if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-childlinger" \
       bash -c '
         set +e
         source "$1"
         export OAP_RUN_ID="r-c2b" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=8 OAP_HARD_TIMEOUT_SECONDS=10 OAP_TIMEOUT_STOP_SECONDS=1 OAP_MAX_ITERATIONS=15
         export OAP_SEAT_STOP_FILE="$2/direct/seat-quota-stop.json" OAP_RUN_META_FILE="$2/direct/run-metadata.json"
         oap_launch_agy_seat_sealed "$2/direct-ws" "true" "cl" "$2/direct/agent/antigravity-stream.jsonl" "$2/direct/agent/antigravity-cli.err" "8s" "10" ""
         got_rc=$?
         printf "caller_rc=%s\n" "$got_rc" > "$2/direct/caller_rc.txt"
         oap_check_seat_quota_stop "c2b-childlinger" "$2/direct" "$got_rc"
       ' _ "$funcs_file" "$c2b" >/dev/null 2>&1; then rc2b=0; else rc2b=$?; fi
    test "$rc2b" -eq 0 || { echo "FAIL_${label}_2b_linger_latched rc=$rc2b" >&2; return 1; }
    grep -qx 'caller_rc=0' "$c2b/direct/caller_rc.txt" || { echo "FAIL_${label}_2b_caller_not_0" >&2; return 1; }
    test ! -f "$c2b/direct/seat-quota-stop.json" || { echo "FAIL_${label}_2b_unexpected_stop_file" >&2; return 1; }
    python3 - "$c2b/direct/agent/agy-unit-result.json" <<'PY'
import json, pathlib, sys
u = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert u["unit_result"] == "timeout" and u["exec_main_code"] == "1" and u["exec_main_status"] == "0" and u["hard_timeout_triggered"] is False, u
PY
  fi

  # 3. Auth failure: returns 69, does NOT latch stop, halts before task-02
  local c3="$sdir/c3"
  mkdir -p "$c3/jobs/arm0" "$c3/scratch"
  printf '{"run_id":"c3","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c3/jobs/run-metadata.json"
  local rc3=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-auth" \
     bash -euo pipefail -c '
       source "$1"
       export OAP_RUN_ID="r-c3" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_REPO_ROOT="$2/repo" OAP_SKILL_HOST_DIR="$2/skill" OAP_SKILL_NAME="test-triage" OAP_SELINUX_SUFFIX=""
       export OAP_ARM0_JOB_NAME="arm0" OAP_ARM1_JOB_NAME="arm1" OAP_PARTB_JOBS_DIR="$3/jobs" OAP_PARTB_SCRATCH="$3/scratch"
       export OAP_SEAT_STOP_FILE="$3/seat-quota-stop.json" OAP_RUN_META_FILE="$3/jobs/run-metadata.json"
       STARTED_CONTAINERS=(); ARM1_TRIAL_DIRS=()
       run_partb_arm "arm0" "$2/tasks"
     ' _ "$funcs_file" "$sdir" "$c3" >/dev/null 2>&1; then rc3=0; else rc3=$?; fi
  test "$rc3" -eq 69 || { echo "FAIL_${label}_3_auth_rc=$rc3" >&2; return 1; }
  test ! -f "$c3/seat-quota-stop.json" || { echo "FAIL_${label}_3_auth_latched" >&2; return 1; }
  test ! -d "$c3/jobs/arm0/task-02" || { echo "FAIL_${label}_3_task02_ran" >&2; return 1; }

  # 4. Clean exit 0: no latch, completes both tasks
  local c4="$sdir/c4"
  mkdir -p "$c4/jobs/arm0" "$c4/scratch"
  printf '{"run_id":"c4","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c4/jobs/run-metadata.json"
  PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-ok" \
    bash -euo pipefail -c '
      source "$1"
      export OAP_RUN_ID="r-c4" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
      export OAP_REPO_ROOT="$2/repo" OAP_SKILL_HOST_DIR="$2/skill" OAP_SKILL_NAME="test-triage" OAP_SELINUX_SUFFIX=""
      export OAP_ARM0_JOB_NAME="arm0" OAP_ARM1_JOB_NAME="arm1" OAP_PARTB_JOBS_DIR="$3/jobs" OAP_PARTB_SCRATCH="$3/scratch"
      export OAP_SEAT_STOP_FILE="$3/seat-quota-stop.json" OAP_RUN_META_FILE="$3/jobs/run-metadata.json"
      STARTED_CONTAINERS=(); ARM1_TRIAL_DIRS=()
      run_partb_arm "arm0" "$2/tasks"
    ' _ "$funcs_file" "$sdir" "$c4" >/dev/null 2>&1 || { echo "FAIL_${label}_4_clean" >&2; return 1; }
  test ! -f "$c4/seat-quota-stop.json" || { echo "FAIL_${label}_4_latched" >&2; return 1; }
  test -f "$c4/jobs/arm0/task-01/result.json" && test -f "$c4/jobs/arm0/task-02/result.json" || { echo "FAIL_${label}_4_missing_tasks" >&2; return 1; }

  # 5. Probe 2 completes under stub exiting non-zero with OAP_MAX_ITERATIONS_REACHED
  local c5="$sdir/c5"
  mkdir -p "$c5/dry-check/probe2/agent" "$c5/scratch" "$c5/fake-home/.gemini/antigravity-cli/brain/c-stub-p2/.system_generated/logs"
  printf '{"step":0,"type":"error","text":"OAP_MAX_ITERATIONS_REACHED"}\n' \
    > "$c5/fake-home/.gemini/antigravity-cli/brain/c-stub-p2/.system_generated/logs/transcript_full.jsonl"
  printf '{"run_id":"c5","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c5/run-metadata.json"
  local p2_log="$c5/probe2-calls.log"
  PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-probe2" OAP_DOCKER_LOG="$p2_log" \
    bash -euo pipefail -c '
      source "$1"
      eval "$(declare -f oap_copy_agy_trajectory | sed "1s/oap_copy_agy_trajectory/_real_oap_copy_agy_trajectory/")"
      eval "$(declare -f oap_check_seat_quota_stop | sed "1s/oap_check_seat_quota_stop/_real_oap_check_seat_quota_stop/")"
      oap_copy_agy_trajectory() {
        printf "step=oap_copy_agy_trajectory\n" >> "$P2_CALL_LOG"
        HOME="$FAKE_HOME" _real_oap_copy_agy_trajectory "$@"
      }
      oap_check_seat_quota_stop() {
        printf "step=oap_check_seat_quota_stop\n" >> "$P2_CALL_LOG"
        _real_oap_check_seat_quota_stop "$@"
      }
      export P2_CALL_LOG="$4" FAKE_HOME="$3/fake-home"
      export OAP_RUN_ID="r-c5" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
      export OAP_REPO_ROOT="$2/repo" OAP_ARM0_JOB_NAME="arm0" OAP_ARM1_JOB_NAME="arm1" OAP_PARTB_SCRATCH="$3/scratch"
      export OAP_SEAT_STOP_FILE="$3/seat-quota-stop.json" OAP_RUN_META_FILE="$3/run-metadata.json"
      DRY_DIR="$3/dry-check" DRY_CID="stubcid000000000001"
      source "$5"
      printf "step=dry_cap_rc rc=%s\n" "$DRY_CAP_RC" >> "$P2_CALL_LOG"
    ' _ "$funcs_file" "$sdir" "$c5" "$p2_log" "$OAP_8D6_DIR/probe2_block.sh" >/dev/null 2>&1 || { echo "FAIL_${label}_5_probe2" >&2; return 1; }
  grep -qx 'step=oap_copy_agy_trajectory' "$p2_log" || { echo "FAIL_${label}_5_no_traj_copy" >&2; return 1; }
  grep -qx 'step=oap_check_seat_quota_stop' "$p2_log" || { echo "FAIL_${label}_5_no_quota_check" >&2; return 1; }
  grep -qx 'step=dry_cap_rc rc=1' "$p2_log" || { echo "FAIL_${label}_5_bad_rc" >&2; return 1; }
  test -s "$c5/dry-check/probe2/agent/antigravity-cli.trajectory.jsonl" || { echo "FAIL_${label}_5_traj_not_copied" >&2; return 1; }
  test ! -f "$c5/seat-quota-stop.json" || { echo "FAIL_${label}_5_unexpected_latch" >&2; return 1; }

  # 6. Run-independent stop durability (P2-3): Run B with fresh OAP_RUN_ID hits preflight block 75 using default stop file latched by Run A
  local rc6=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-ok" \
     bash -euo pipefail -c '
       source "$1"
       export OAP_RUN_ID="r-fresh-run-B" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_MAX_ITERATIONS=15
       export OAP_SEAT_STOP_FILE="$2/seat-quota-stop.json" OAP_RUN_META_FILE="$2/jobs/run-metadata.json"
       oap_launch_agy_seat_sealed "$2/direct-ws" "true" "should-block" "$2/direct/agent/runb.jsonl" "$2/direct/agent/runb.err" "5s" "5" ""
     ' _ "$funcs_file" "$c1a" >/dev/null 2>&1; then rc6=0; else rc6=$?; fi
  test "$rc6" -eq 75 || { echo "FAIL_${label}_6_fresh_run_not_blocked rc=$rc6" >&2; return 1; }
  test ! -e "$c1a/direct/agent/runb.jsonl" || { echo "FAIL_${label}_6_fresh_run_invoked_agy" >&2; return 1; }

  # 7. Quota + forbidden tool in same trial (P2-N4): run_partb_arm MUST still return 75 and latch stop file
  local c7="$sdir/c7"
  mkdir -p "$c7/jobs/arm0" "$c7/scratch"
  printf '{"run_id":"c7","seat_quota_stop":false,"seat_run_stopped":false}\n' > "$c7/jobs/run-metadata.json"
  local rc7=0
  if PATH="$OAP_8D6_DIR/bin:$PATH" OAP_AGY_BIN="$OAP_8D6_DIR/stub-agy-quota_and_forbid" \
     bash -euo pipefail -c '
       source "$1"
       export OAP_RUN_ID="r-c7" OAP_MODEL_SNAPSHOT="gemini-4-neon-high" OAP_TIMEOUT_SECONDS=5 OAP_HARD_TIMEOUT_SECONDS=5 OAP_TIMEOUT_STOP_SECONDS=2 OAP_MAX_ITERATIONS=15
       export OAP_REPO_ROOT="$2/repo" OAP_SKILL_HOST_DIR="$2/skill" OAP_SKILL_NAME="test-triage" OAP_SELINUX_SUFFIX=""
       export OAP_ARM0_JOB_NAME="arm0" OAP_ARM1_JOB_NAME="arm1" OAP_PARTB_JOBS_DIR="$3/jobs" OAP_PARTB_SCRATCH="$3/scratch"
       export OAP_SEAT_STOP_FILE="$3/seat-quota-stop.json" OAP_RUN_META_FILE="$3/jobs/run-metadata.json"
       STARTED_CONTAINERS=(); ARM1_TRIAL_DIRS=()
       run_partb_arm "arm0" "$2/tasks"
     ' _ "$funcs_file" "$sdir" "$c7" >/dev/null 2>&1; then rc7=0; else rc7=$?; fi
  test "$rc7" -eq 75 || { echo "FAIL_${label}_7_quota_forbid_rc=$rc7" >&2; return 1; }
  test -f "$c7/seat-quota-stop.json" || { echo "FAIL_${label}_7_quota_forbid_no_stop" >&2; return 1; }
}

# Positive run against the fixed extracted functions must pass every case
run_8d6_suite "fixed" "$OAP_8D6_DIR/funcs_fixed.sh"

# Negative control A: restoring the old set +e / set -e pattern in oap_launch_agy_seat_sealed MUST fail
NEG_SETE_RC=0
if run_8d6_suite "old_sete" "$OAP_8D6_DIR/funcs_old_sete.sh" >/dev/null 2>&1; then
  NEG_SETE_RC=0
else
  NEG_SETE_RC=$?
fi
test "$NEG_SETE_RC" -ne 0 || { echo "CHECK8D6_NEG_SETE_UNEXPECTED_PASS" >&2; exit 1; }

# Negative control B (P1-1): old timeout + systemd-run --collect launcher MUST fail the no-orphan / no-late-write check on real systemd
NEG_TO_RC=0
if [ "$OAP_SYSTEMD_MODE" = "real" ]; then
  if run_8d6_suite "old_timeout" "$OAP_8D6_DIR/funcs_old_timeout.sh" >/dev/null 2>&1; then
    NEG_TO_RC=0
  else
    NEG_TO_RC=$?
  fi
  # Clean up any stray unit left by the deliberately broken old_timeout negative control
  for u in $(systemctl --user list-units --plain --no-legend 'oap-oldneg-*' 2>/dev/null | awk '{print $1}'); do
    systemctl --user stop "$u" >/dev/null 2>&1 || true
    systemctl --user reset-failed "$u" >/dev/null 2>&1 || true
  done
  test "$NEG_TO_RC" -ne 0 || { echo "CHECK8D6_NEG_TIMEOUT_ORPHAN_UNEXPECTED_PASS" >&2; exit 1; }
else
  NEG_TO_RC=99
fi
echo "check8d6_stub_agy_launcher_suite_ok=True systemd_run=${OAP_SYSTEMD_MODE} neg_sete_rc=${NEG_SETE_RC} neg_timeout_orphan_rc=${NEG_TO_RC}"
```

- **Pass.** Check 8a confirms host socket dir mode `0750`, socket mode `0660`, container supplementary group `$OAP_HOST_GID`, `CapEff=0000000000000000`, `200` on the allowlisted path, and `403` on the unlisted path. The loopback shim listens on `127.0.0.1:18080`, Check 8b returns `200` with usage via `http://127.0.0.1:18080/v1`, `$OAP_PROXY_LOG` records `token_source=gateway_wire`, `inbound_auth=placeholder`, and passes `oap_check_proxy_log_clean` (with the planted-header negative test proving non-zero exit under `bash -euo pipefail`), and the lines written AFTER `BEFORE_8B_LINES` in `$OAP_MOCK_UPSTREAM_LOG` prove `marker_present=True` and `placeholder_absent=True` (with negative test `check8b_scoped_marker_neg_test_ok=True`). Check 8d (active Part A and Part B gate for Gemini `agy`) extracts and executes the real shipped scripts (`agy_oap_pretool_hook.py`, `agy_oap_preinvocation_hook.py`, `oap_sandbox_mcp.py`) and functions directly from `design/runner-spike-plan.md` (zero inline copies) and proves: `check8d_launcher_sealed_ok=True` (Arm 0 and Arm 1, `env -i` allowlist stripping `TYPESAFE_API_KEY` and all `AGY_LLM_GATEWAY_*`, dynamic `os.scandir("/")` minus `/tmp` denies) and `check8d_launcher_neg_tests_ok=True` (calling real `oap_launch_agy_seat_sealed` and failing all 4 mutated-launcher negative controls); `check8d_hooks_ok=True` (running real hook scripts as subprocesses across all 20 host and hook-only tool classes, exact eager MCP tool names rejecting `mcp_oap_sandbox_x_evil`, Arm 1 skill-dir allow rejecting unknown path-alias keys `AbsolutePath`/`TargetFile`, relative paths under `payload["cwd"]` from another runner cwd, `/etc/hostname` and `~/.gemini` and traversal/symlink/missing-cwd denies, 2 negative controls, malformed stdin fail-closed, `maxIterations=15`, and distinct `quota` vs `hard_timeout` stop-latch messages); `check8d_classifier_and_quota_fixtures_ok=True` (running real `oap_check_seat_quota_stop` across 20 cases including `print_timeout` exit 3 clean, `oap_sandbox` `HTTP 429` non-latching, clean main exit + stop-phase timeout non-latching, `exhausted your quota`, `exhausted your capacity`, bare `429`, file-token read error auth 69, `--log-file`-only quota, `hard_timeout`, and mutated-classifier negative control); `check8d_dry_check_verifier_fixtures_ok=True` (running real `oap_verify_partb_dry_check`, `oap_check_trial_tool_allowlist`, and `oap_inventory_personal_customizations` across 3 positive, 9 allowlist status-class cases plus old-bug negative control, 17 verifier negatives covering errored/non-`DONE`/no-audit-deny tools, container hostname, MCP audit, built-in folder mapping `antigravity_guide`, and Probe 3 tool-output-only nonce/body checks, plus 6 personal-customization inventory negatives); `check8d_abs_hooks_and_ro_cleanup_ok=True` (running real `oap_prepare_agy_trial_ws` from another cwd verifying `env -i` and `OAP_TRIAL_CID`); `check8d7_mcp_injection_ok=True` (running real `scripts/oap_sandbox_mcp.py` over stdio against an argv-recording stub `docker` with benign, metacharacter/flag, and refused-attack payloads plus a `shell=True` negative control that triggers host execution); and `check8d6_stub_agy_launcher_suite_ok=True` (proving on real `systemd-run --user` that hard timeout leaves zero active units, zero orphans, and zero late writes, clean main exit + lingering child does not false-latch `hard_timeout`, quota + forbidden tool still latches `75`, stop durability survives fresh `OAP_RUN_ID`, and both old `set +e`/`set -e` and old `timeout ... systemd-run --collect` negative controls fail). Check 8c (Week 2 API-path reference suite, not gating Part B) passes `8c-1` through `8c-4c` cleanly and logs zero synthetic API keys. Check 3 direct TCP egress blocking remains intact.
- **Fail.** If Check 8a fails with `EACCES`, inspect the printed `id` and `stat` diagnostics first. Fix a missing `group_add` or wrong `0750`/`0660` mode as a setup bug rather than recording `F1`, and record Fallback Condition `F1` only when DAC matches (`$OAP_HOST_GID` present, `0750`/`0660`) yet runner policy, AppArmor, or SELinux still blocks the UDS mount. If Check 8a passes but the shim fails to listen or Check 8b fails under `network_mode: none`, record Fallback Condition `F3`. If any Check 8b negative test, Check 8d launcher/hook/classifier assertion, or Check 8c proxy-boundary check fails, or if any forbidden header, canary, or synthetic credential appears in a proxy log, fix the failing component before proceeding.

### 9. Stage A2 Harbor runner verification (zero spend)

First stop and remove Stage A1 and any stale `${HARBOR_PROJECT}` containers so no leftover container can match the Stage A2 query (`oap-proxy` and `spike_mock_upstream.py` stay running on the host). Then run an actual Harbor trial using Harbor's built-in `nop` agent (`harbor/agents/nop.py`), an explicit `--trial-name`, `--trials-dir "$OAP_RUN_TMP/trials"`, `--environment-kwarg keep_containers=true` (verified in `harbor/environments/docker/docker.py:1248-1252` to run `docker compose stop` rather than `docker compose down`, unlike `--no-delete` which runs `docker compose down` and deletes `main` at `docker.py:1260-1264`), and `--extra-docker-compose ./spike-hardening.compose.yaml`. Harbor constructs the environment session ID as `<trial_name>__env` (`harbor/trial/trial.py:1514`) and passes `_sanitize_docker_compose_project_name(session_id)` as `--project-name` (`harbor/environments/docker/docker.py:761`, `:1538`), so `HARBOR_PROJECT` must include the `__env` suffix:

```bash
# Tear down Stage A1 and any stale Stage A2 project containers before starting Stage A2
docker compose -f spike-base.compose.yaml -f spike-hardening.compose.yaml down -v

export HARBOR_VENV="${HARBOR_VENV:-/tmp/oap-ask001-20261206/venvs/harbor}"
HARBOR_BIN="$HARBOR_VENV/bin/harbor"
export OAP_HOST_GID="${OAP_HOST_GID:-$(id -g)}"
export HARBOR_TRIAL_NAME="oap-spike-a2-check"
export HARBOR_PROJECT="${HARBOR_TRIAL_NAME}__env"
docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" | xargs -r docker rm -f

env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u CLAUDE_CODE_OAUTH_TOKEN \
    -u OPENAI_API_KEY -u AZURE_OPENAI_API_KEY -u OPENROUTER_API_KEY \
    -u MISTRAL_API_KEY -u GEMINI_API_KEY -u GOOGLE_API_KEY -u HF_TOKEN \
    -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
    -u AWS_PROFILE -u AWS_BEARER_TOKEN_BEDROCK \
    -u GH_TOKEN -u GITHUB_TOKEN -u GITLAB_TOKEN -u SNYK_TOKEN \
  "$HARBOR_BIN" trials start \
    --path ./fixtures/spike-noop-task \
    --trial-name "$HARBOR_TRIAL_NAME" \
    --trials-dir "$OAP_RUN_TMP/trials" \
    --env docker \
    --agent nop \
    --environment-kwarg keep_containers=true \
    --extra-docker-compose ./spike-hardening.compose.yaml

# Confirm the fixture trial reached the verifier
test -f "$OAP_RUN_TMP/trials/$HARBOR_TRIAL_NAME/verifier/reward.txt"

# Assert Harbor stamped the expected __env Compose project label and created exactly one main container with no sidecar (Stage A2 Check 7)
ACTUAL_PROJECTS="$(docker ps -a --filter 'label=com.docker.compose.service=main' --format '{{.Label "com.docker.compose.project"}}')"
echo "$ACTUAL_PROJECTS" | grep -Fxq "$HARBOR_PROJECT" || { echo "HARBOR_PROJECT_MISMATCH expected=$HARBOR_PROJECT actual=$ACTUAL_PROJECTS" >&2; exit 1; }

HARBOR_CONTAINERS="$(docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}")"
test "$(echo "$HARBOR_CONTAINERS" | grep -c .)" -eq 1 || { echo "HARBOR_CONTAINER_COUNT_INVALID=$HARBOR_CONTAINERS" >&2; exit 1; }
HARBOR_INSPECT="$(echo "$HARBOR_CONTAINERS" | xargs docker inspect --format '{{.Name}} Service={{index .Config.Labels "com.docker.compose.service"}} CapAdd={{json .HostConfig.CapAdd}}')"
echo "$HARBOR_INSPECT"
echo "$HARBOR_INSPECT" | grep -q 'Service=main'
echo "$HARBOR_INSPECT" | grep -Eq 'CapAdd=(null|\[\])$'
if echo "$HARBOR_INSPECT" | grep -Eq 'NET_ADMIN|NET_RAW|egress-control-sidecar'; then
  echo "FORBIDDEN_SIDECAR_OR_CAP_IN_HARBOR_CHECK9" >&2
  exit 1
fi

# Locate the single retained Harbor main container strictly by project label
HARBOR_CID="$(docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" --filter 'label=com.docker.compose.service=main')"
test "$(echo "$HARBOR_CID" | grep -c .)" -eq 1 || { echo "HARBOR_CID_NOT_SINGLE=$HARBOR_CID" >&2; exit 1; }
echo "HARBOR_PROJECT=$HARBOR_PROJECT HARBOR_CID=$HARBOR_CID"

docker start "$HARBOR_CID"
```

With `CID="$HARBOR_CID"` running, execute Checks 3, 4, 5, 6, 8a, and 11 against `$HARBOR_CID`. Afterwards remove the retained Harbor container under the exact `${HARBOR_PROJECT}` label (`docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" | xargs -r docker rm -f`).

When validating an optional Week 2 prebuilt Harbor CLI image against `./fixtures/spike-partb-smoke-task` (not needed for Part B's host-side `agy` MCP route, where task containers contain no agent CLI binary), run one setup-only zero-spend smoke check. First run Check 11's host image scan with `OAP_SCAN_IMAGES="$OAP_PARTB_IMAGE"`. Then invoke `harbor run` with `--install-only` (`harbor/cli/jobs.py:1131-1134`, `harbor/models/trial/config.py:511-514`), `--skip-credential-checks` (`harbor/cli/jobs.py:1386-1389`; absent on `harbor trials start`), `--environment-kwarg keep_containers=true` (`harbor/cli/jobs.py:1023-1032`, `docker.py:1248-1252`), and `--extra-docker-compose ./spike-partb-shim.compose.yaml` (omit only for a UDS-native CLI). Because Harbor's `DOCKER_RUNTIME.up_args` passes `--detach --wait` (`harbor/environments/docker/runtime.py:39-45`, `docker.py:1134`) and appends `--extra-docker-compose` after `docker-compose-prebuilt.yaml` (`docker.py:454,462`), startup blocks until `spike-partb-shim.compose.yaml`'s healthcheck confirms `127.0.0.1:18080` is listening. Because `BaseInstalledAgent.setup()` runs `_detect_version()` when `skip_install=True` (`harbor/agents/installed/base.py:1205-1212`) and `Trial._prepare()` writes the detected version to `result.agent_info` (`harbor/trial/trial.py:670`), asserting `agent_info.version == OAP_EXPECTED_CLI_VERSION` fails whenever the CLI is missing from the image. After `result.json` passes, start the retained smoke container, confirm `127.0.0.1:18080` is listening, run Check 11's container scan against it, remove the retained smoke container, and stop Stage A1's mock proxy and mock upstream:

```bash
export OAP_SPIKE_AGENT="${OAP_SPIKE_AGENT:-antigravity-cli}"
export OAP_TRANSPORT_MODE="${OAP_TRANSPORT_MODE:-tcp_shim}"   # "tcp_shim" or "uds_native"
export OAP_PARTB_IMAGE="${OAP_PARTB_IMAGE:?Set OAP_PARTB_IMAGE to the digest-pinned prebuilt Part B image}"
export OAP_EXPECTED_CLI_VERSION="${OAP_EXPECTED_CLI_VERSION:?Set OAP_EXPECTED_CLI_VERSION to the pinned CLI version}"
export OAP_SETUP_SMOKE_DIR="$OAP_RUN_TMP/setup-smoke-jobs"
export OAP_SETUP_JOB_NAME="oap-spike-setup-smoke"

# Scan the prebuilt Part B task image metadata and layer history before launching the smoke container (requires Check 11 helpers loaded)
export OAP_SCAN_IMAGES="$OAP_PARTB_IMAGE"
type oap_check11_scan_images >/dev/null 2>&1 || { echo "LOAD_CHECK11_HELPERS_FIRST" >&2; exit 1; }
oap_check11_scan_images "$OAP_SCAN_IMAGES"

SMOKE_SHIM_COMPOSE_ARGS=()
if [ "$OAP_TRANSPORT_MODE" = "uds_native" ]; then
  SMOKE_AGENT_BASE_URL="unix:///run/oap-proxy/proxy.sock"
else
  SMOKE_AGENT_BASE_URL="http://127.0.0.1:18080"
  SMOKE_SHIM_COMPOSE_ARGS+=(--extra-docker-compose ./spike-partb-shim.compose.yaml)
fi

env -i PATH="$PATH" HOME="$HOME" OAP_PROXY_SOCK_DIR="$OAP_PROXY_SOCK_DIR" \
    OAP_SOCK_MOUNT_OPTS="$OAP_SOCK_MOUNT_OPTS" \
    OAP_HOST_GID="$OAP_HOST_GID" \
    OAP_PROXY_PLACEHOLDER_KEY="oap-proxy-placeholder" \
  "$HARBOR_BIN" run \
    --path ./fixtures/spike-partb-smoke-task \
    --jobs-dir "$OAP_SETUP_SMOKE_DIR" \
    --job-name "$OAP_SETUP_JOB_NAME" \
    --env docker \
    --agent "$OAP_SPIKE_AGENT" \
    --agent-kwarg skip_install=true \
    --environment-kwarg keep_containers=true \
    --install-only \
    --skip-credential-checks \
    --api-key-name OAP_PROXY_PLACEHOLDER_KEY \
    --base-url "$SMOKE_AGENT_BASE_URL" \
    --extra-docker-compose ./spike-hardening.compose.yaml \
    ${SMOKE_SHIM_COMPOSE_ARGS[@]+"${SMOKE_SHIM_COMPOSE_ARGS[@]}"}

SMOKE_TRIAL_NAME="$(python3 -c "import json, os, pathlib
job_dir = pathlib.Path('$OAP_SETUP_SMOKE_DIR') / '$OAP_SETUP_JOB_NAME'
results = sorted(job_dir.glob('*/result.json'))
assert len(results) == 1, f'EXPECTED_ONE_RESULT got={results}'
trial_dir = results[0].parent
assert not (trial_dir / 'exception.txt').exists(), 'SETUP_EXCEPTION_PRESENT'
data = json.loads(results[0].read_text())
assert data.get('exception_info') is None, data.get('exception_info')
setup = data.get('agent_setup') or {}
assert setup.get('finished_at'), f'SETUP_NOT_RECORDED: {setup}'
detected_ver = (data.get('agent_info') or {}).get('version')
expected_ver = os.environ['OAP_EXPECTED_CLI_VERSION']
assert detected_ver and detected_ver != 'unknown' and detected_ver == expected_ver, (
    f'CLI_VERSION_MISMATCH detected={detected_ver!r} expected={expected_ver!r}'
)
print(trial_dir.name)
")"
SMOKE_PROJECT="$("$HARBOR_VENV/bin/python" -c "from harbor.environments.docker.docker import _sanitize_docker_compose_project_name; print(_sanitize_docker_compose_project_name('${SMOKE_TRIAL_NAME}__env'))")"
SMOKE_CID="$(docker ps -aq --filter "label=com.docker.compose.project=${SMOKE_PROJECT}" --filter 'label=com.docker.compose.service=main')"
test "$(echo "$SMOKE_CID" | grep -c .)" -eq 1 || { echo "SMOKE_CID_NOT_SINGLE=$SMOKE_CID" >&2; exit 1; }
docker start "$SMOKE_CID"
if [ "$OAP_TRANSPORT_MODE" = "uds_native" ]; then
  docker exec "$SMOKE_CID" test -S /run/oap-proxy/proxy.sock
  echo "smoke_uds_sock_present=True"
else
  docker exec "$SMOKE_CID" python3 -c "import socket, sys, time
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(('127.0.0.1', 18080), timeout=0.5):
            print('smoke_shim_listening=True'); sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit(1)
"
fi
type oap_check11_scan_container >/dev/null 2>&1 || { echo "LOAD_CHECK11_HELPERS_FIRST" >&2; exit 1; }
oap_check11_scan_container "$SMOKE_CID"
docker ps -aq --filter "label=com.docker.compose.project=${SMOKE_PROJECT}" | xargs -r docker rm -f

# Stop and reap Stage A1 mock proxy and mock upstream before Part B starts
kill "$OAP_PROXY_PID" "$MOCK_UPSTREAM_PID" 2>/dev/null || true
wait "$OAP_PROXY_PID" "$MOCK_UPSTREAM_PID" 2>/dev/null || true
rm -f "$OAP_PROXY_SOCK_DIR/proxy.sock"
```

- **Pass.** For Stage A2, `HARBOR_PROJECT` (`oap-spike-a2-check__env`) matches Harbor's container label, `HARBOR_CID` resolves to exactly one `main` container, `verifier/reward.txt` exists, inline Stage A2 Check 7 confirms zero `harbor-docker-egress-control-sidecar` containers and null/empty `CapAdd`, and Checks 3, 4, 5, 6, 8a, and 11 all pass on `$HARBOR_CID`. For the pre-Part-B setup smoke check, Check 11 passes on `$OAP_PARTB_IMAGE`, `harbor run --install-only` exits `0` (with `spike-partb-shim.compose.yaml` healthy under `OAP_TRANSPORT_MODE=tcp_shim`), `exception.txt` is absent, `result.json` has `exception_info == null`, `agent_setup.finished_at` is set, `agent_info.version` matches `OAP_EXPECTED_CLI_VERSION`, `smoke_shim_listening=True` (or `smoke_uds_sock_present=True` under `uds_native`), Check 11 passes on `$SMOKE_CID`, and Stage A1's mock proxy is stopped and unlinked cleanly.
- **Fail.** If Harbor's `--extra-docker-compose` merge fails, drops hardening options, or spawns `harbor-docker-egress-control-sidecar` while Inspect AI's Docker sandbox accepts the identical hardened Compose file, record Fallback Condition `F2`. If the shim healthcheck fails inside Harbor's `main` container under `network_mode: none`, record Fallback Condition `F3`. If `agent_info.version` is null, `"unknown"`, or mismatched, or if Check 11 flags `$OAP_PARTB_IMAGE` or `$SMOKE_CID`, rebuild the Part B image cleanly before starting Part B.

### 10. Inspect AI `sandbox_agent_bridge()` fallback probe

Export `INSPECT_VENV` and run the import and default-port check using the pinned Inspect virtual environment (never bare `python3`) whenever Part A runs on a new runner:

```bash
export INSPECT_VENV="${INSPECT_VENV:-/tmp/oap-ask001-20261206/venvs/inspect}"
INSPECT_PY="$INSPECT_VENV/bin/python"
"$INSPECT_PY" -c "import inspect
from inspect_ai.agent import sandbox_agent_bridge
sig = inspect.signature(sandbox_agent_bridge)
assert sig.parameters['port'].default == 13131
print('inspect_bridge_ready port=13131')
"
```

If Fallback Condition `F1`, `F2`, or `F3` fires, validate Inspect AI's Docker sandbox with zero spend using the hardened Compose file `spike-inspect.compose.yaml`:

```yaml
services:
  default:
    image: "${SPIKE_IMAGE:?Set SPIKE_IMAGE to a digest-pinned Python 3 image}"
    command: ["sh", "-c", "sleep infinity"]
    init: true
    network_mode: none
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 256
```

Run a minimal zero-spend Inspect task with `model="mockllm/model"` inside `sandbox_agent_bridge()` that scopes container selection strictly to the current run's `ComposeProject` name (`sandbox()._project.name`, verified on `DockerSandboxEnvironment.__init__` in `inspect_ai/util/_sandbox/docker/docker.py`, asserting `len(cids) == 1`), verifies `NetworkMode=none`, `CapDrop=["ALL"]`, `NoNewPrivs=1`, and `PidsLimit=256`, executes the Check 3 direct TCP and UDP egress block probe inside the container, and executes an in-container HTTP POST to `http://localhost:13131/v1/chat/completions` over `docker exec`:

```bash
"$INSPECT_PY" - <<'PY'
import json
import subprocess
from inspect_ai import Task, eval as inspect_eval
from inspect_ai.agent import sandbox_agent_bridge
from inspect_ai.dataset import Sample
from inspect_ai.solver import solver
from inspect_ai.util import SandboxEnvironmentSpec, sandbox

EGRESS_PROBE = (
    "import errno, socket, sys; "
    "routes = [l.strip() for l in open('/proc/net/route').readlines()[1:] if l.strip()]; "
    "assert not routes, routes; "
    "e1 = None\n"
    "try:\n"
    "    socket.create_connection(('1.1.1.1', 443), timeout=3)\n"
    "except OSError as exc:\n"
    "    e1 = exc.errno\n"
    "assert e1 == errno.ENETUNREACH, e1\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)\n"
    "e2 = None\n"
    "try:\n"
    "    q = b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n"
    "    s.sendto(q, ('1.1.1.1', 53))\n"
    "except OSError as exc:\n"
    "    e2 = exc.errno\n"
    "finally:\n"
    "    s.close()\n"
    "assert e2 == errno.ENETUNREACH, e2\n"
    "print('inspect_egress_blocked=True')"
)

BRIDGE_PROBE = (
    "import json, urllib.request; "
    "req = urllib.request.Request("
    "'http://localhost:13131/v1/chat/completions', "
    "data=json.dumps({'model': 'inspect', 'messages': [{'role': 'user', 'content': 'ping'}]}).encode(), "
    "headers={'Content-Type': 'application/json', 'Authorization': 'Bearer inspect-placeholder'}); "
    "resp = urllib.request.urlopen(req, timeout=10); "
    "body = json.loads(resp.read().decode()); "
    "assert resp.status == 200 and 'choices' in body; "
    "print('bridge_ok')"
)

@solver
def check_bridge_and_isolation():
    async def solve(state, generate):
        async with sandbox_agent_bridge(state) as bridge:
            sb = sandbox()
            project = getattr(getattr(sb, "_project", None), "name", None)
            if project:
                cids = subprocess.check_output(
                    [
                        "docker", "ps", "-q",
                        "--filter", f"label=com.docker.compose.project={project}",
                        "--filter", "label=com.docker.compose.service=default",
                    ],
                    text=True,
                ).strip().splitlines()
            else:
                host_res = await sb.exec(["cat", "/etc/hostname"])
                assert host_res.returncode == 0 and host_res.stdout.strip(), host_res
                cids = subprocess.check_output(
                    ["docker", "inspect", "--format", "{{.Id}}", host_res.stdout.strip()],
                    text=True,
                ).strip().splitlines()
            assert len(cids) == 1, f"EXPECTED_SINGLE_INSPECT_CID got={cids} project={project}"
            cid = cids[0]
            net = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", cid],
                text=True,
            ).strip()
            cap = subprocess.check_output(
                ["docker", "inspect", "--format", "{{json .HostConfig.CapDrop}}", cid],
                text=True,
            ).strip()
            sec = subprocess.check_output(
                ["docker", "inspect", "--format", "{{json .HostConfig.SecurityOpt}}", cid],
                text=True,
            ).strip()
            pids = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.HostConfig.PidsLimit}}", cid],
                text=True,
            ).strip()
            assert net == "none" and cap == '["ALL"]' and "no-new-privileges:true" in sec and pids == "256", (
                net, cap, sec, pids
            )
            eg = await sb.exec(["python3", "-c", EGRESS_PROBE])
            assert eg.returncode == 0 and "inspect_egress_blocked=True" in eg.stdout, (
                eg.returncode, eg.stdout, eg.stderr
            )
            res = await sb.exec(["python3", "-c", BRIDGE_PROBE])
            assert res.returncode == 0 and "bridge_ok" in res.stdout, (
                res.returncode, res.stdout, res.stderr
            )
            state = bridge.state
        return state
    return solve

logs = inspect_eval(
    Task(
        dataset=[Sample(input="bridge-check")],
        solver=check_bridge_and_isolation(),
        sandbox=SandboxEnvironmentSpec(type="docker", config="./spike-inspect.compose.yaml"),
    ),
    model="mockllm/model",
)
assert logs and logs[0].status == "success", logs
print("inspect_fallback_verified=True")
PY
```

While the Inspect container is active (or by calling Checks 4, 5, 6, and 11 against `cid` from the solver), confirm full Layer 1 parity and zero credential exposure on `cid`. That mock check spends zero money.

- **Pass.** The import check prints `inspect_bridge_ready port=13131` (exit `0`). When a fallback trigger fires, the zero-spend `mockllm/model` recipe exits `0`, prints `inspect_fallback_verified=True`, proves `NetworkMode=none`, `CapDrop=["ALL"]`, `no-new-privileges:true`, `PidsLimit=256`, `inspect_egress_blocked=True` (`ENETUNREACH` on TCP `1.1.1.1:443` and UDP `1.1.1.1:53` with empty `/proc/net/route`), and `bridge_ok` over `http://localhost:13131/v1/chat/completions`.
- **Fail.** Import fails, `port != 13131`, container selection returns zero or multiple containers, any hardening or egress assertion fails, or the bridge POST fails. If both Harbor plus UDS and Inspect AI fail Layer 1 invariants, trigger the Hard stop.

### 11. Container and image credential boundary check

Scan every target image's metadata (`Config.Env`, `docker history --no-trunc`, AND exported final filesystem layers via a non-running `docker create` + `docker export`, so credentials added by a task Dockerfile `ENV` or `COPY` such as `COPY .env /app/.env` are caught before any container starts) on the host before launch (`OAP_SCAN_IMAGES="$SPIKE_IMAGE"` in Part A, and every final built Arm 0 and Arm 1 task image plus `$OAP_PARTB_IMAGE` before Part B), verify the scanner itself with a zero-spend planted-credential negative test (`oap_check11_negative_test`), and scan the running container's environment and common credential paths inside `$CID` (Stage A1 `$CID`, Stage A2 `$HARBOR_CID`, the retained pre-Part-B setup smoke container `$SMOKE_CID`, and a retained Part B `main` container `$ARM1_CID`):

```bash
# Reusable Check 11 helpers (never print secret values)
oap_check11_scan_images() {
  OAP_SCAN_IMAGES="${1:?Pass space-separated image refs}" python3 - <<'PY'
import fnmatch, io, json, os, pathlib, re, subprocess, sys, tarfile

images = [img for img in os.environ.get("OAP_SCAN_IMAGES", "").split() if img]
assert images, "OAP_SCAN_IMAGES_EMPTY"
bad_keys = (
    "API_KEY", "AUTH_TOKEN", "OAUTH_TOKEN", "SECRET_ACCESS_KEY", "SESSION_TOKEN",
    "AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AWS_BEARER_TOKEN_BEDROCK",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "AGY_LLM_GATEWAY_",
    "ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS",
    "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "HF_TOKEN", "SNYK_TOKEN",
)
marker_re = re.compile(
    r'(sk-ant-|sk-proj-|sk-[A-Za-z0-9]{20,}|ghp_|gho_|ghu_|ghs_|github_pat_|'
    r'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|'
    r'ya29\.[0-9A-Za-z_.-]{20,}|1//0?[0-9A-Za-z_-]{20,}|'
    r'"(?:refresh|access)_token"\s*:\s*"[^"]+"|'
    r'BEGIN (RSA |OPENSSH )?PRIVATE KEY)'
)
jwt_re = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
exact_names = {
    ".env", "credentials", ".credentials.json", "oauth_creds.json", ".netrc", ".npmrc",
    ".git-credentials", "hosts.yml", "auth.json", "id_rsa", "id_ed25519",
    "session.tok", "token.json", "tokens.json", "auth_token", "oauth_token",
}
extra_tok_name = os.environ.get("OAP_AGY_TOKEN_BASENAME", "").strip().lower()
if extra_tok_name:
    exact_names.add(extra_tok_name)
json_secret_keys = {
    "access_token", "refresh_token", "oauth_token", "api_key", "client_secret",
    "id_token", "password", "secret", "token", "private_key",
}
# Exclude static OS package and virtual filesystem trees so root dotfiles, /app, /opt, /srv, /tmp, /home, /root, and /installed-agent are all scanned
excluded_roots = (
    "usr/lib/", "usr/share/", "usr/include/", "usr/bin/",
    "lib/", "lib64/", "bin/", "sbin/",
    "var/lib/dpkg/", "var/lib/apt/", "var/cache/",
    "proc/", "sys/", "dev/",
)

def has_json_secret(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in json_secret_keys and isinstance(v, str) and v and v != "oap-proxy-placeholder":
                return True
            if has_json_secret(v):
                return True
    elif isinstance(obj, list):
        return any(has_json_secret(item) for item in obj)
    return False

failed = False
for img in images:
    env_list = json.loads(
        subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{json .Config.Env}}", img],
            text=True,
        ) or "[]"
    )
    hist = subprocess.check_output(
        ["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", img],
        text=True,
    )
    bad_env_names = [
        e.split("=", 1)[0]
        for e in env_list
        if any(k in e.split("=", 1)[0].upper() for k in bad_keys)
        and e.split("=", 1)[1:] not in ([""], ["oap-proxy-placeholder"])
    ]
    hist_hit = bool(marker_re.search(hist))

    # Inspect the final image filesystem without starting the container (catches COPY .env /app/.env)
    tmp_cid = subprocess.check_output(["docker", "create", img], text=True).strip()
    fs_hits = []
    try:
        proc = subprocess.Popen(["docker", "export", tmp_cid], stdout=subprocess.PIPE)
        assert proc.stdout is not None
        with tarfile.open(fileobj=proc.stdout, mode="r|*") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                norm = member.name.removeprefix("./").lstrip("/")
                if not norm or any(norm.startswith(r) for r in excluded_roots):
                    continue
                base = pathlib.PurePosixPath(norm).name.lower()
                name_hit = (
                    base in exact_names
                    or fnmatch.fnmatch(base, ".env.*")
                    or fnmatch.fnmatch(base, "*credentials*.json")
                    or fnmatch.fnmatch(base, "*token*.json")
                    or fnmatch.fnmatch(base, "*.tok")
                    or fnmatch.fnmatch(base, "oauth*")
                )
                content_hit = False
                if member.size <= 512 * 1024:
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        txt = fobj.read().decode("utf-8", errors="ignore")
                        content_hit = bool(marker_re.search(txt)) or bool(jwt_re.search(txt))
                        if not content_hit and (base.endswith(".json") or txt.lstrip().startswith("{")):
                            try:
                                content_hit = has_json_secret(json.loads(txt))
                            except ValueError:
                                pass
                if name_hit or content_hit:
                    fs_hits.append("/" + norm)
        proc.wait()
        assert proc.returncode == 0, f"docker export failed rc={proc.returncode}"
    finally:
        subprocess.run(["docker", "rm", "-f", tmp_cid], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print(
        f"image={img} image_bad_env_names={bad_env_names} "
        f"image_history_secret_hit={hist_hit} image_fs_hits={sorted(fs_hits)}"
    )
    if bad_env_names or hist_hit or fs_hits:
        failed = True
sys.exit(1 if failed else 0)
PY
}

# Negative test: prove planted ENV and COPY credentials in task Dockerfiles cause Check 11 to fail
oap_check11_negative_test() {
  local base_img="${1:?Pass digest-pinned base image}"
  local neg_dir
  neg_dir="$(mktemp -d)"
  trap 'trap - RETURN; rm -rf "$neg_dir"; docker rmi -f oap-neg-env:test oap-neg-copy:test 2>/dev/null || true' RETURN
  mkdir -p "$neg_dir/env" "$neg_dir/copy"
  python3 - "$base_img" "$neg_dir" <<'PY'
import pathlib, sys
base_img, neg_dir = sys.argv[1], pathlib.Path(sys.argv[2])
# Construct synthetic non-real marker dynamically so no credential-like literal sits in source
syn_tok = "sk-" + "proj-" + ("0" * 24)
(neg_dir / "env" / "Dockerfile").write_text(f"FROM {base_img}\nENV OPENAI_API_KEY={syn_tok}\n")
(neg_dir / "copy" / ".env").write_text(f"SYNTHETIC_KEY={syn_tok}\n")
(neg_dir / "copy" / "Dockerfile").write_text(f"FROM {base_img}\nCOPY .env /app/.env\n")
PY
  docker build -q -t oap-neg-env:test "$neg_dir/env" >/dev/null
  docker build -q -t oap-neg-copy:test "$neg_dir/copy" >/dev/null
  if oap_check11_scan_images "oap-neg-env:test"; then
    echo "CHECK11_NEG_ENV_UNEXPECTED_PASS" >&2; return 1
  fi
  if oap_check11_scan_images "oap-neg-copy:test"; then
    echo "CHECK11_NEG_COPY_UNEXPECTED_PASS" >&2; return 1
  fi
  echo "check11_negative_tests_caught_env_and_copy=True"
}

oap_check11_scan_container() {
  local target_cid="${1:?Pass running container ID}"
  local scan_root="${2:-/}"
  docker exec "$target_cid" python3 -c "import fnmatch, json, os, pathlib, re, sys
root_prefix = pathlib.Path(sys.argv[1])
forbidden_env = {
    'OPENAI_API_KEY', 'AZURE_OPENAI_API_KEY', 'OPENROUTER_API_KEY', 'MISTRAL_API_KEY',
    'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN',
    'GEMINI_API_KEY', 'GOOGLE_API_KEY', 'GOOGLE_APPLICATION_CREDENTIALS',
    'TYPESAFE_API_KEY', 'AGY_CLI_FORCE_FILE_TOKEN_STORAGE',
    'AGY_LLM_GATEWAY_URL', 'AGY_LLM_GATEWAY_API_KEY', 'AGY_LLM_GATEWAY_HEADERS',
    'AGY_LLM_GATEWAY_CLIENT_KEY', 'AGY_LLM_GATEWAY_CLIENT_CERT', 'AGY_LLM_GATEWAY_PROXY_URL',
    'ANTIGRAVITY_CSRF_TOKEN', 'ANTIGRAVITY_LS_ADDRESS', 'HF_TOKEN',
    'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
    'AWS_PROFILE', 'AWS_BEARER_TOKEN_BEDROCK',
    'GH_TOKEN', 'GITHUB_TOKEN', 'GITLAB_TOKEN', 'SNYK_TOKEN',
}
bad_env_substrings = (
    'API_KEY', 'AUTH_TOKEN', 'OAUTH_TOKEN', 'SECRET_ACCESS_KEY', 'SESSION_TOKEN', 'AGY_LLM_GATEWAY_',
)
present_env = []
placeholder_only = []
for k, v in sorted(os.environ.items()):
    if not v:
        continue
    ku = k.upper()
    if k in forbidden_env or any(sub in ku for sub in bad_env_substrings):
        if v == 'oap-proxy-placeholder':
            placeholder_only.append(k)
        else:
            present_env.append(k)

home_rel_paths = (
    '.aws', '.netrc', '.npmrc', '.git-credentials', '.docker/config.json',
    '.ssh', '.kube/config', '.config/gh', '.config/opencode', '.config/claude',
    '.config/antigravity', '.config/antigravity-cli', '.config/environment.d',
    '.local/share/antigravity', '.local/share/antigravity-cli',
    '.local/state/antigravity', '.local/state/antigravity-cli',
    '.claude', '.codex', '.gemini',
)
scan_paths = [
    str(root_prefix / 'installed-agent'),
    str(root_prefix / 'logs/agent/sessions'),
    str(root_prefix / 'tmp/gemini-secrets'),
]
for rel in home_rel_paths:
    scan_paths.append(str(root_prefix / 'root' / rel))
home_root = root_prefix / 'home'
if home_root.is_dir():
    for user_dir in home_root.iterdir():
        for rel in home_rel_paths:
            scan_paths.append(str(user_dir / rel))

secret_re = re.compile(
    r'(sk-ant-|sk-proj-|sk-[A-Za-z0-9]{20,}|ghp_|gho_|ghu_|ghs_|github_pat_|'
    r'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|'
    r'ya29\.[0-9A-Za-z_.-]{20,}|1//0?[0-9A-Za-z_-]{20,}|'
    r'\"(?:refresh|access)_token\"\s*:\s*\"[^\"]+\"|'
    r'aws_secret_access_key|BEGIN (RSA |OPENSSH )?PRIVATE KEY)'
)
jwt_re = re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}')
exact_names = {
    'credentials', '.credentials.json', 'oauth_creds.json', '.netrc', '.npmrc', '.git-credentials',
    'hosts.yml', 'auth.json', 'id_rsa', 'id_ed25519',
    'session.tok', 'token.json', 'tokens.json', 'auth_token', 'oauth_token',
}
extra_tok_name = os.environ.get('OAP_AGY_TOKEN_BASENAME', '').strip().lower()
if extra_tok_name:
    exact_names.add(extra_tok_name)
json_secret_keys = {
    'access_token', 'refresh_token', 'oauth_token', 'api_key', 'client_secret',
    'id_token', 'password', 'secret', 'token', 'private_key',
}

def has_json_secret(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in json_secret_keys and isinstance(v, str) and v and v != 'oap-proxy-placeholder':
                return True
            if has_json_secret(v):
                return True
    elif isinstance(obj, list):
        return any(has_json_secret(item) for item in obj)
    return False

flagged_files = []
seen = set()
for raw in scan_paths:
    p = pathlib.Path(raw)
    if p.is_file():
        files = [p]
    elif p.is_dir():
        files = [f for f in p.rglob('*') if f.is_file()]
    else:
        continue
    for f in files:
        key = str(f)
        if key in seen:
            continue
        seen.add(key)
        lname = f.name.lower()
        name_hit = (
            lname in exact_names
            or fnmatch.fnmatch(lname, '*credentials*.json')
            or fnmatch.fnmatch(lname, '*token*.json')
            or fnmatch.fnmatch(lname, '*.tok')
            or fnmatch.fnmatch(lname, 'oauth*')
        )
        try:
            txt = f.read_text(errors='ignore')
        except OSError:
            continue
        content_hit = bool(secret_re.search(txt)) or bool(jwt_re.search(txt))
        if not content_hit and (f.suffix.lower() == '.json' or txt.lstrip().startswith('{')):
            try:
                content_hit = has_json_secret(json.loads(txt))
            except ValueError:
                pass
        if name_hit or content_hit:
            flagged_files.append(key)

print('forbidden_env_present=' + str(present_env))
print('placeholder_env=' + str(placeholder_only))
print('flagged_credential_files=' + str(sorted(flagged_files)))
sys.exit(0 if (not present_env and not flagged_files) else 1)
" "$scan_root"
}

# Offline zero-container Check 11 fixture suite (P1-A + P2-N5): proves clean image/container passes
# while synthetic Google OAuth ya29., 1//0, JSON refresh_token, *.tok/token filenames, TYPESAFE_API_KEY,
# and AGY_CLI_FORCE_FILE_TOKEN_STORAGE fail both image and container scans (never touches real /home or /root)
oap_check11_offline_fixtures() {
  local fix_dir
  fix_dir="$(mktemp -d "/tmp/oap-check11-fix.XXXXXX")"
  trap 'trap - RETURN; rm -rf "$fix_dir"' RETURN
  mkdir -p "$fix_dir/bin"
  cat > "$fix_dir/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"; shift || true
case "$sub" in
  image)
    shift 3 || true
    printf '%s\n' "${OAP_C11_STUB_ENV_JSON:-[]}" ;;
  history)
    printf '%s\n' "${OAP_C11_STUB_HIST:-}" ;;
  create)
    echo "stubc11cid" ;;
  export)
    cat "${OAP_C11_STUB_TAR:?}" ;;
  rm)
    exit 0 ;;
  exec)
    shift || true
    exec "$@" ;;
  *)
    exit 0 ;;
esac
SH
  chmod 755 "$fix_dir/bin/docker"
  python3 - "$fix_dir" <<'PY'
import io, json, os, pathlib, subprocess, sys, tarfile

fix_dir = pathlib.Path(sys.argv[1])
syn_ya29 = "ya29." + ("a" * 28)
syn_ya29_dot = "ya29.c." + ("a" * 40)
syn_ref = "1//0" + ("b" * 28)
syn_json_ref = json.dumps({"refresh_token": "syn-" + ("r" * 20)})
syn_json_acc = "entry=" + json.dumps({"access_token": "syn-" + ("t" * 20)})

def make_tar(tar_path: pathlib.Path, files: dict[str, str]):
    with tarfile.open(tar_path, "w") as tf:
        for name, content in files.items():
            data = content.encode("utf-8")
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

# Build tar fixtures for image scan
tars = {
    "clean": {"app/main.py": "print('ok')\n"},
    "ya29_unknown": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ya29}\n"},
    "ya29_dot": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ya29_dot}\n"},
    "refresh_1slash": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ref}\n"},
    "json_refresh_nonjson": {"root/.gemini/antigravity-cli/state.dat": syn_json_ref + "\n"},
    "json_access_nonjson": {"root/.gemini/antigravity-cli/state.dat": syn_json_acc + "\n"},
    "tok_filename": {"root/.gemini/antigravity-cli/session.tok": "opaque-payload\n"},
    "oauth_creds": {"root/.gemini/oauth_creds.json": "{}\n"},
}
for k, files in tars.items():
    make_tar(fix_dir / f"{k}.tar", files)

# Build fake roots for container scan (real /home and /root are NEVER scanned)
c_roots = {
    "clean": {},
    "ya29_unknown": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ya29}\n"},
    "ya29_dot": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ya29_dot}\n"},
    "refresh_1slash": {"root/.gemini/antigravity-cli/state.dat": f"tok={syn_ref}\n"},
    "json_refresh_nonjson": {"root/.gemini/antigravity-cli/state.dat": syn_json_ref + "\n"},
    "json_access_nonjson": {"root/.gemini/antigravity-cli/state.dat": syn_json_acc + "\n"},
    "tok_filename": {"root/.gemini/antigravity-cli/session.tok": "opaque-payload\n"},
    "oauth_creds": {"root/.gemini/oauth_creds.json": "{}\n"},
}
for k, files in c_roots.items():
    base = fix_dir / f"croot-{k}"
    (base / "root").mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
PY

  local old_path="$PATH"
  export PATH="$fix_dir/bin:$PATH"
  # Image scan cases: clean passes; planted Google OAuth, *.tok, TYPESAFE_API_KEY, AGY_CLI_FORCE_FILE_TOKEN_STORAGE fail
  OAP_C11_STUB_ENV_JSON='["PATH=/usr/bin"]' OAP_C11_STUB_TAR="$fix_dir/clean.tar" \
    oap_check11_scan_images "stub:clean" >/dev/null
  for bad_tar in ya29_unknown ya29_dot refresh_1slash json_refresh_nonjson json_access_nonjson tok_filename oauth_creds; do
    if OAP_C11_STUB_ENV_JSON='["PATH=/usr/bin"]' OAP_C11_STUB_TAR="$fix_dir/${bad_tar}.tar" \
       oap_check11_scan_images "stub:${bad_tar}" >/dev/null 2>&1; then
      echo "CHECK11_OFFLINE_IMG_UNEXPECTED_PASS case=${bad_tar}" >&2; export PATH="$old_path"; return 1
    fi
  done
  for bad_env in '["TYPESAFE_API_KEY=syn-key-value"]' '["AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1"]' '["SNYK_TOKEN=syn-snyk"]' '["ANTIGRAVITY_CSRF_TOKEN=syn-csrf"]'; do
    if OAP_C11_STUB_ENV_JSON="$bad_env" OAP_C11_STUB_TAR="$fix_dir/clean.tar" \
       oap_check11_scan_images "stub:env" >/dev/null 2>&1; then
      echo "CHECK11_OFFLINE_IMG_ENV_UNEXPECTED_PASS env=${bad_env}" >&2; export PATH="$old_path"; return 1
    fi
  done

  # Container scan cases (env -i isolates from host env; fake root ensures real /home is never scanned)
  env -i PATH="$fix_dir/bin:/usr/local/bin:/usr/bin:/bin" \
    bash -euo pipefail -c "$(declare -f oap_check11_scan_container); oap_check11_scan_container stub-cid \"\$1\"" _ "$fix_dir/croot-clean" >/dev/null
  for bad_cr in ya29_unknown ya29_dot refresh_1slash json_refresh_nonjson json_access_nonjson tok_filename oauth_creds; do
    if env -i PATH="$fix_dir/bin:/usr/local/bin:/usr/bin:/bin" \
       bash -euo pipefail -c "$(declare -f oap_check11_scan_container); oap_check11_scan_container stub-cid \"\$1\"" _ "$fix_dir/croot-${bad_cr}" >/dev/null 2>&1; then
      echo "CHECK11_OFFLINE_CTR_UNEXPECTED_PASS case=${bad_cr}" >&2; export PATH="$old_path"; return 1
    fi
  done
  for bad_kv in "TYPESAFE_API_KEY=syn-key" "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1" "AGY_LLM_GATEWAY_HEADERS=x" "ANTIGRAVITY_CSRF_TOKEN=syn-csrf"; do
    if env -i PATH="$fix_dir/bin:/usr/local/bin:/usr/bin:/bin" "$bad_kv" \
       bash -euo pipefail -c "$(declare -f oap_check11_scan_container); oap_check11_scan_container stub-cid \"\$1\"" _ "$fix_dir/croot-clean" >/dev/null 2>&1; then
      echo "CHECK11_OFFLINE_CTR_ENV_UNEXPECTED_PASS kv=${bad_kv}" >&2; export PATH="$old_path"; return 1
    fi
  done
  export PATH="$old_path"
  echo "check11_offline_fixtures_ok=True img_neg=11 ctr_neg=11"
}

# Run standalone Check 11 against OAP_SCAN_IMAGES (defaulting to SPIKE_IMAGE), verify negative tests, and scan CID
oap_check11_scan_images "${OAP_SCAN_IMAGES:-$SPIKE_IMAGE}"
oap_check11_negative_test "${SPIKE_IMAGE}"
oap_check11_scan_container "$CID"
```

- **Pass.** `oap_check11_scan_images` exits `0` with `image_bad_env_names=[]`, `image_history_secret_hit=False`, and `image_fs_hits=[]` across every scanned image (`$SPIKE_IMAGE` in Part A, and every built Part B Arm 0 and Arm 1 task image before Part B). `oap_check11_negative_test` exits `0` and prints `check11_negative_tests_caught_env_and_copy=True`, proving planted `ENV` and `COPY .env` task credentials fail the scan. `oap_check11_scan_container` exits `0` with `forbidden_env_present=[]` and `flagged_credential_files=[]` across every scanned container (`$CID`, `$HARBOR_CID`, and retained Part B `$ARM1_CID`). Note on scope: `oap_check11_scan_container` inspects the container's baseline environment and mounted/written filesystem paths via a fresh `docker exec`; it does not see transient `docker compose exec -e` variables passed by Harbor to an agent subcommand (`harbor/environments/docker/docker.py:1464`). On Part A and Week 2 Harbor runs, per-exec credential isolation is therefore enforced mechanically by Harbor's `env -i` allowlist plus `oap-proxy`'s `inbound_auth=placeholder` gate; on Part B's Gemini seat route, `agy` runs on the host and zero credentials ever enter the container at all. This check prints only image references, variable names, booleans, and file paths; it never prints environment values or file contents.
- **Fail.** Any non-placeholder provider, AWS, or forge credential variable appears in image or container env, any secret marker appears in `docker history`, any credential file or token appears in the final exported image layers or scanned container paths, or either negative test passes unexpectedly.

## Decision rule for Harbor plus UDS versus Inspect AI

The runner choice is binary and deterministic `(plan Layer 1)` `(plan 5, item 1)` `(plan 6.3)`.

**Select Harbor (`-e docker` with `--extra-docker-compose`) plus bind-mounted UDS proxy** if and only if Stage A1 (Checks 1 through 8 and Check 11) and Stage A2 (Check 9 Harbor `nop` trial passing Checks 3 through 7, 8a, and 11 on Harbor's `main` container) all pass on both the local Linux host and the target CI Linux runner with zero `CAP_NET_ADMIN` sidecars.

**Switch to UK AISI Inspect AI `sandbox_agent_bridge()` over `docker exec`** (with `meridianlabs-ai/inspect_swe` where coding-agent tooling is needed) as the co-primary fallback if any of the following three named conditions occurs on the target CI runner or local host:

1. **Condition F1 (UDS bind-mount block).** Runner policy, container daemon configuration, AppArmor, or SELinux without relabelling rights blocks bind-mounting a Unix domain socket directory into the container (Check 2 or Check 8a fails with `EACCES`, `EPERM`, or mount rejection after `id` and `stat` diagnostics confirm directory mode `0750`, socket mode `0660`, and `$OAP_HOST_GID` in the container's supplementary groups). A missing `group_add` or wrong `0700`/`0600` mode on rootful Docker is a setup bug, not `F1`.
2. **Condition F2 (Harbor-specific Compose overlay plumbing block).** Harbor's `--extra-docker-compose` merge fails, drops hardening fields, or spawns `harbor-docker-egress-control-sidecar` on CI (Check 9 fails), whereas Inspect AI's Docker sandbox accepts the identical hardened Compose definition (`network_mode: none`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `pids_limit: 256`) and passes Checks 3 through 7, Check 10 mock bridge verification, and Check 11. Note that a CI Docker daemon policy rejecting `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, or `pids_limit: 256` directly is a Hard stop rather than `F2`, because Inspect AI's Docker sandbox also uses Docker Compose and would hit the same daemon restriction.
3. **Condition F3 (UDS transport incompatibility on `network_mode: none`).** The UDS socket mounts cleanly (Check 8a passes), but the chosen CLI agent runtime cannot route HTTP over UDS directly and the in-container `127.0.0.1` loopback-to-UDS forwarder fails or is blocked by runner policy (Check 8b fails).

**Hard stop.** If both Harbor plus UDS and Inspect AI `sandbox_agent_bridge()` fail Checks 3, 4, 5, 6, 7, or 11 on the CI runner (for example, the CI Docker daemon blocks `network_mode: none`, blocks `cap_drop: [ALL]`, blocks `pids_limit: 256`, or forces a `CAP_NET_ADMIN` sidecar), stop the spike and escalate to Matt. Do not relax Layer 1 invariants to force a green build.

## Proxy boundary and provider key handling

The plan requires keeping provider keys off containers and keeping zero raw credentials inside sandboxes `(plan Layer 2)` `(plan Layer 3)` `(plan 5, item 3)`. As operational hygiene for this spike, also keep provider keys out of container image layers, task definitions, Compose files, Git history, and diagnostic logs.

### Harbor plus host UDS proxy (Path A, Part A and Week 2 API mode)

1. **Process separation (mechanical boundary).** Harbor's installed agents read provider keys from Harbor's own host environment and inject them into container execs (`harbor/environments/docker/docker.py:1464`, `harbor/agents/installed/antigravity_cli.py:1604`). To block injection mechanically on Week 2 API-key runs without relying on an incomplete host-variable denylist, source `OAP_UPSTREAM_API_KEY` on the host by variable name or host keystore entry name only (verified with a non-echoing `:?` presence guard, with shell xtrace `set +x` disabled), launch `oap-proxy` in a separate host process via an isolated Python `os.execve` wrapper that builds a minimal environment containing only `PATH`, `HOME`, and `OAP_UPSTREAM_API_KEY`, and launch Harbor under a separate `env -i` allowlist that omits `OAP_UPSTREAM_API_KEY` and every real provider key (`PATH`, `HOME`, `OAP_PROXY_SOCK_DIR`, `OAP_SOCK_MOUNT_OPTS`, `OAP_HOST_GID`, `OAP_PROXY_PLACEHOLDER_KEY`).
2. **Harbor credential and base-URL flags.** Run Harbor CLI smoke checks and Week 2 API runs via `harbor run` (only `harbor run` provides `--skip-credential-checks` at `harbor/cli/jobs.py:1386-1389`; `harbor trials start` does not accept it). Pass `--skip-credential-checks`, `--base-url http://127.0.0.1:18080`, and `--api-key-name OAP_PROXY_PLACEHOLDER_KEY` with non-empty synthetic placeholder `OAP_PROXY_PLACEHOLDER_KEY="oap-proxy-placeholder"` (for `antigravity-cli` over plain HTTP loopback, Harbor also requires `HARBOR_ALLOW_INSECURE_MODEL_BASE_URL=true` at `harbor/agents/installed/antigravity_base_url.py:50-65`). Harbor's `env -i` allowlist plus `oap-proxy`'s `inbound_auth=placeholder` gate enforce per-exec credential isolation, while Check 11 verifies zero keys or credential files in images and baseline containers.
3. **Container and in-container transport.** The container runs with `network_mode: none` and receives only the bind-mounted UDS socket directory (`/run/oap-proxy`). If the CLI speaks HTTP over UDS natively, point it at `/run/oap-proxy/proxy.sock` and omit `spike-partb-shim.compose.yaml`. If the CLI accepts only TCP `*_BASE_URL` URLs, use `scripts/spike_loopback_shim.py` and `spike-partb-shim.compose.yaml` so Harbor's `docker compose up --detach --wait` (`harbor/environments/docker/docker.py:454,462,1134`, `runtime.py:39-45`) waits for `127.0.0.1:18080` before `setup()` or `run()` starts.
4. **Upstream forwarding and logging.** The host proxy validates the allowlisted route by path only (`urlsplit(path).path`), rejects any non-placeholder inbound credential, strips placeholder auth headers, injects the real provider authentication header in host memory only, forwards the request, and records wire-level token counts (`token_source=gateway_wire`) `(plan Layer 2)` `(plan 4.1)`. Proxy logs must never record `Authorization`, `x-api-key`, `api-key`, cookies, raw headers, or environment dumps.

### Inspect AI `sandbox_agent_bridge()` (Path B, Part A fallback and Week 2 API mode)

1. **Host side.** The host-side Inspect AI process holds provider authentication and performs all outbound provider HTTPS calls (in Inspect AI `0.3.295`, `inspect_ai/model/_providers/google.py:749-786` supports `GOOGLE_API_KEY`, `GEMINI_API_KEY`, or GCP ADC `GOOGLE_USE_ADC=true`, not consumer Antigravity or Gemini CLI subscription sign-in).
2. **Container boundary.** `sandbox_agent_bridge()` runs a loopback proxy inside the container on `127.0.0.1:13131` (default `port=13131`, verified on Inspect AI `0.3.295`) and relays model requests to the host over `docker exec` without opening container network egress. The container receives only `OPENAI_BASE_URL=http://localhost:13131/v1`, `ANTHROPIC_BASE_URL=http://localhost:13131`, or `GOOGLE_GEMINI_BASE_URL=http://localhost:13131`, with zero real provider keys in container env (verified by Check 11).
3. **Bypass prevention.** Leave `web_search=None`, `code_execution=None`, `client_mcp_servers=None` (or pass explicit `False`; the signature default at `inspect_ai/agent/_bridge/sandbox/bridge.py:84` is `None`, which `bridge.py:251-252` maps to `False`), and `forward_client_headers=None` so the sandboxed agent cannot bypass `network_mode: none` through provider-hosted tools or leak headers.

### Google terms and sealed Gemini seat route (`authMode = "gemini_seat"`)

**Part B allowed in principle by Matt's Decision 9 (7 Dec 2026, 10:59 GMT); halted until all gates pass.** Under Matt's 7 Dec 2026 decisions (Decision 7 at 03:10 GMT: `"just use gemini. i got a reset"`; Decision 9 at 10:59 GMT: `"Yes, run Part B on the Gemini seat."`), Part B is authorised in principle to run the 20 trials using unmodified host-side Google Antigravity CLI (`agy` `1.5.25`, model `gemini-4-neon-high`) with file token storage on `ws`, double-locked host tool denial (`permissions.deny` plus `PreToolUse` hook, with Arm 1 narrowly allowing `read_file` only under `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}`), and an `oap_sandbox` stdio MCP server executing all workspace operations inside `network_mode: none` containers over argv-list `docker exec`. Live Part B trials stay **halted** until an Opus re-check passes, Matt resolves Unclear point 1 (personal customization isolation on `ws`), and every gate in this plan passes (Check 8d fail-closed, the three-probe dry check, and the stop lines), with `useG1Credits: false` and no API key.

#### Verbatim Google terms (fetched 7 Dec 2026, HTTP 200)

1. **Google Antigravity Additional Terms of Service** (`https://antigravity.google/terms/`, fetched `7 Dec 2026`):
   - Prohibition and explicit supported-interface permission. *"Do not abuse, harm, interfere with, or disrupt the Service. This includes, but is not limited to: (a) using entitlements or credentials (such as OAuth tokens) provided by the Antigravity service directly within third-party software, tools, or services outside the official Antigravity runtime; (b) modifying or bypassing the Antigravity runtime, or repurposing the Antigravity harness to act as a raw model proxy for an external agent loop or inference backend; or (c) sharing, pooling, or reselling individual entitlements across multiple users. However, running the unmodified Antigravity harness through its supported interfaces (such as wrapping it with a third-party user interface (e.g., via agent client protocol), calling it as a tool or subagent from another harness, using the Antigravity CLI in headless mode, or configuring it through supported customization and extension mechanisms (such as custom agents, MCP servers, skills, rules, hooks, plugins, or supported prompt extensions)) is permitted. Violations may result in suspension of your Antigravity access with an appeal path for re-enablement. This will have no impact on your broader Google account."* (Parentheses replace the source sentence's em dashes without changing wording.)
   - AI Agents and Interactions. *"The Service includes goal-oriented AI systems or workflows that perform actions or tasks on your behalf in a supervised or autonomous manner that you may create, orchestrate, or initiate within the Service ('AI Agents')."* *"Please don't submit confidential information or any data you wouldn't want a reviewer to see or Google to use to improve our products, services and machine-learning technologies. If you don't want your Interactions used in this way, navigate to settings to change your preference on how such data is used. Even when your Telemetry is toggled off, Google still uses your data to provide the service, process any feedback and help keep Antigravity safe."* (Part B uses synthetic, zero-PII, non-confidential Python tasks, and `Enable Telemetry` is `off` in `agy` `/config` on `ws` under Decision 8; per the final quoted sentence, turning Telemetry off does not mean Google stops using data to provide the service, process feedback, or keep Antigravity safe.)
2. **Gemini CLI License, Terms of Service, and Privacy Notices** (`https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/resources/tos-privacy.md`, fetched `7 Dec 2026`):
   - *"Directly accessing the services powering Gemini CLI (for example, the Gemini Code Assist service) using third-party software, tools, or services (for example, using OpenClaw with Gemini CLI OAuth) is a violation of applicable terms and policies. Such actions may be grounds for suspension or termination of your account."*
   - Personal Google Account logins with Google AI Pro or Ultra are governed by Google Terms of Service (`https://policies.google.com/terms`, fetched `7 Dec 2026`), Google One Additional Terms of Service (`https://one.google.com/terms-of-service`), and Google Privacy Policy (`https://policies.google.com/privacy`).
3. **Google Terms of Service (Universal Terms)** (`https://policies.google.com/terms`, fetched `7 Dec 2026`), **Generative AI Additional Terms of Service** (`https://policies.google.com/terms/generative-ai`, fetched `7 Dec 2026`, noting Google folded AI terms into the main Google Terms of Service on May 22, 2024), and **Gemini API Additional Terms of Service** (`https://aistudio.google.com/docs/terms`, fetched `7 Dec 2026`, governing API-key billing, which Part B does not use under Decision 2). Under `"Don't abuse our services"`, the Google Terms of Service prohibit abusing, interfering with, or disrupting services, bypassing machine-readable instructions, and: *"using AI-generated content from our services to develop machine learning models or related AI technology"* (`https://policies.google.com/terms`, fetched `7 Dec 2026`, HTTP `200`). Plain reading for Part B: the 20 trials produce raw transcripts for human hand review to check runner isolation and evaluate the `test-triage` skill, not to train, fine-tune, or distil a machine learning model; however, *"related AI technology"* is not defined on the page, and using trial transcripts to decide how to change an agent skill or agent platform could be read as falling under that phrase. Matt reviewed this clause and resolved it on 7 Dec 2026 at 10:59 GMT (Decision 9: `"Yes, run Part B on the Gemini seat."`); the quote and URL are retained here as history.

#### Plain answers to the three terms questions

1. **May a program other than the vendor's own CLI take Matt's subscription login token and use it?** **No.** Both `https://antigravity.google/terms/` clause (a) and Gemini CLI `tos-privacy.md` explicitly forbid using subscription OAuth tokens or entitlements inside third-party software outside the official vendor runtime.
2. **May `oap-proxy` or Inspect AI `sandbox_agent_bridge()` hold or inject his subscription OAuth token?** **No.** Storing or injecting Matt's OAuth token in `oap-proxy` (former Option S1) or Inspect AI (former Option S2) violates clause (a) and clause (b) of `https://antigravity.google/terms/`. **Both Option S1 and Option S2 are dropped from the Part B seat route.** Neither `oap-proxy` nor any bridge holds or injects Matt's subscription credential.
3. **May an automated evaluation run the unmodified vendor CLI unattended on Matt's subscription?** **Permitted for headless execution; resolved by Matt's Decision 9 on the Universal Terms AI-generated-content clause.** `https://antigravity.google/terms/` explicitly permits *"calling it as a tool or subagent from another harness, using the Antigravity CLI in headless mode, or configuring it through supported customization and extension mechanisms (such as custom agents, MCP servers, skills, rules, hooks, plugins, or supported prompt extensions)"*, and `https://antigravity.google/docs/cli/headless.md` (fetched `7 Dec 2026`) documents non-interactive `agy -p` scripting and CI pipelines. Sequential, bounded 20-trial runs with `useG1Credits: false`, hard per-trial caps, and immediate halt on the first quota signal stay within ordinary individual headless use. On the Universal Terms clause prohibiting *"using AI-generated content from our services to develop machine learning models or related AI technology"* (`https://policies.google.com/terms`, fetched `7 Dec 2026`), Matt decided on 7 Dec 2026 at 10:59 GMT (Decision 9: `"Yes, run Part B on the Gemini seat."`), while live Part B trials remain gated on Opus re-check, Unclear point 1 (personal customization isolation on `ws`), and all technical gates in this plan.

#### Why Harbor `antigravity-cli`, Harbor `gemini-cli`, and Inspect `google.py` cannot carry Matt's subscription inside a container

1. **Harbor `antigravity-cli` (`harbor/agents/installed/antigravity_cli.py:98-122, 139-205, 1554-1612`).** Supports only `GEMINI_API_KEY` or `GOOGLE_API_KEY` (paid API, forbidden by Decision 2), `AGY_LLM_GATEWAY_URL` plus `AGY_LLM_GATEWAY_API_KEY` (enterprise gateway, forbidden by Decision 2), or `AGY_ADC_AUTH=true` with `GOOGLE_APPLICATION_CREDENTIALS` (GCP enterprise ADC, forbidden by `(plan 5, Phase 1 exit gate)` and requiring a credential file in the container). It has no consumer subscription mode.
2. **Harbor `gemini-cli` (`harbor/agents/installed/gemini_cli.py:86-98, 153-159, 942-980, 1031-1039`).** `gemini` CLI is not installed on `ws`; even if installed, Harbor's `GEMINI_FORCE_OAUTH` uploads host `~/.gemini/oauth_creds.json` directly into the container (`_inject_oauth_creds`, violating `(plan Layer 3)` and failing Check 11) and raises `ValueError` if `--base-url` or `--api-key-name` is combined with OAuth (`:153-159`).
3. **Inspect AI `google.py` (`inspect_ai/model/_providers/google.py:749-786`).** Accepts only `GOOGLE_API_KEY`, `GEMINI_API_KEY`, or GCP ADC (`GOOGLE_USE_ADC=true`), with no consumer Antigravity or Gemini CLI subscription sign-in.

#### Sealed Part B route (why host-side `agy -p` plus `oap_sandbox` MCP works)

Whereas Claude Code had no documented way to deny built-in host tools while routing work into a container (which caused the Opus second review to fail v11's Fallback (a)), unmodified `agy` `1.5.25` provides four documented, officially supported controls (all fetched `7 Dec 2026` from `https://antigravity.google/docs/`):

1. **File token storage on `ws` stays strictly on the host (`Check 11` intact; `HOME` swapping forbidden).** While `agy`'s public troubleshooting docs (`https://antigravity.google/docs/cli/troubleshooting.md:84, 109-117`) describe Linux secret-service keyring storage by default, `ws` configures **file token storage** inside Matt's user systemd manager via `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` in `~/.config/environment.d/55-agy-file-token.conf` (verified by variable name only via `systemctl --user show-environment | cut -d= -f1`; see `/home/matt/agent-computer/bin/agentjob:1311-1316`). Unmodified `agy -p` launched inside `systemd-run --user` therefore reads Matt's OAuth token from a host file under `$HOME` (exact directory/basename under `$HOME/.gemini/` or `$HOME/.config/antigravity*` is not named in public `agy` docs and is recorded as a Matt-watched dry check before live runs, then passed into `OAP_AGY_TOKEN_BASENAME`; this design pass never searches for, reads, or prints any token file). Threat-model rules for the token file: (a) it stays strictly under `$HOME` and strictly outside every `/tmp` trial workspace; (b) **`HOME` swapping is explicitly forbidden** as a customization-isolation method, because pointing `HOME` at a temporary directory breaks file-token authentication and risks copying credentials into `/tmp`; (c) Check 11 and `oap_hygiene_scan.py` both scan for Google OAuth access tokens (`ya29.`), refresh tokens (`1//0` / `1//`), JSON `refresh_token` blobs (including non-`.json` files), token filenames (`*.tok`, `*token*.json`, `session.tok`, `oauth*`, `*credentials*.json`, plus `OAP_AGY_TOKEN_BASENAME`), and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`; and (d) zero `$HOME` paths, zero token files, zero `ANTIGRAVITY_CSRF_TOKEN`/`ANTIGRAVITY_LS_ADDRESS` local-server credentials, and zero API keys ever enter the `network_mode: none` trial container (verified by Check 11).
2. **Zero API-key, minimal `env -i` allowlist, and zero AI-credit overage enforcement.** Because `systemd-run --user` inherits the user systemd manager's environment rather than the caller's shell (and `systemctl --user show-environment | cut -d= -f1` on `ws` includes `TYPESAFE_API_KEY` alongside `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`), a denylist strip is insufficient. Every `agy` launch runs inside the transient unit under `exec env -i` with an explicit 9-variable allowlist (`HOME`, `PATH`, optional `LANG`, optional `XDG_RUNTIME_DIR`, optional `DBUS_SESSION_BUS_ADDRESS`, optional `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` read inside the unit without printing its value, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `OAP_SEAT_STOP_FILE`, and `OAP_MAX_ITERATIONS`), stripping `TYPESAFE_API_KEY`, every `*_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `AGY_ADC_AUTH`, every `AGY_LLM_GATEWAY_*` variant (`_URL`, `_API_KEY`, `_HEADERS`, `_CLIENT_KEY`, `_CLIENT_CERT`, `_PROXY_URL`), `SNYK_TOKEN`, `ANTIGRAVITY_CSRF_TOKEN`, `ANTIGRAVITY_LS_ADDRESS`, and any other unallowlisted manager variable. Both hooks and `oap_sandbox_mcp.py` likewise launch under `env -i` with minimal explicit allowlists that omit `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, `TYPESAFE_API_KEY`, and all local-server tokens. Per-run `--settings` JSON pins `"modelProvider": ""`, `"gcp": null`, and `"useG1Credits": false` (`cli/reference.md:204, 215, 223`, `settings.md:280`, `agentjob:1295, 1301`), mechanically blocking API-key fallback, GCP ADC, and G1 credit overage charges. Before launch, `oap_launch_agy_seat_sealed` records a variable-name-only preflight check of `systemctl --user show-environment | cut -d= -f1` (never values).
3. **Double-locked host tool boundary with Arm 1 read-only skill activation.** Each trial runs `agy -p` inside an empty per-trial host directory under `/tmp` (`$TRIAL_HOST_DIR`, never `$HOME` and never under a `.git` repository) with:
   - **Permissions Engine (`Deny > Ask > Allow`, `permissions.md:330-377, 396, 400`, `cli/reference.md:194`).** `--settings` sets `"agentMode": ""`, `"toolPermission": "request-review"`, `"allowNonWorkspaceAccess": false`, and NEVER passes `--dangerously-skip-permissions`. On **Arm 0**, `permissions.deny` blocks `read_file(*)`, `write_file(*)`, `command(*)`, `read_url(*)`, and `execute_url(*)`, and `permissions.allow` permits only `mcp(oap_sandbox/*)`. On **Arm 1**, because Antigravity activates a passive skill by reading `SKILL.md` (`skills.md:19, 77-79, 178`) and `Deny > Ask > Allow` (`permissions.md:336, 400`) means a blanket `read_file(*)` deny would block `SKILL.md` even with an allow rule, `oap_launch_agy_seat_sealed` replaces `read_file(*)` with explicit `read_file(...)` denies generated dynamically from `os.scandir("/")` minus `/tmp` (covering `$HOME` plus every actual root entry on `ws` including `/afs`, `/logs`, `/snap`, `/OpenRGB.json`, `/home`, `/root`, `/etc`, `/var`, `/opt`, `/proc`, `/sys`, `/run`, `/usr`, `/srv`, `/mnt`, `/media`, `/boot`, `/dev`, `/bin`, `/sbin`, `/lib`, `/lib64`) plus `$host_ws/.agents/hooks.json` and `$host_ws/.agents/mcp_config.json`, keeps `allowNonWorkspaceAccess: false` (so any other path in `/tmp` defaults to Ask and is soft-denied in headless mode per `permissions.md:396`, `cli/headless.md:458`), and sets `permissions.allow` to `["mcp(oap_sandbox/*)", "read_file(<host_ws>/.agents/skills/<skill_name>)"]`.
   - **`PreToolUse` hard-deny hook (`hooks.md:27, 131-137, 289-352`) plus status-complete post-trial allowlist check.** `<trial-host-dir>/.agents/hooks.json` binds `matcher: "*"` to `env -i PATH=... HOME=... python3 <abs-repo>/scripts/agy_oap_pretool_hook.py --audit <abs-audit>` (adding `--allow-skill-dir <abs-host_ws/.agents/skills/<skill_name>>` ONLY on Arm 1 and Probe 3). The hook uses a strict allowlist and hard-denies (`{"decision": "deny"}`) every tool except `call_mcp_tool` with `ServerName == "oap_sandbox"` and `ToolName` in `{"container_exec", "container_read_file", "container_write_file"}`, the exact eager set `{"mcp_oap_sandbox_container_exec", "mcp_oap_sandbox_container_read_file", "mcp_oap_sandbox_container_write_file"}` (rejecting prefix-collision names like `mcp_oap_sandbox_x_evil`), and, on Arm 1 only, `read_file` whose argument keys stay inside `{"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"}` and whose canonical `realpath()` resolves to a regular file strictly inside `--allow-skill-dir`. Every hook-only tool (`search_web`, `invoke_subagent`, `define_subagent`, `send_message`, `manage_subagents`, `ask_question`, `schedule`, `manage_task`, `generate_image`, `read_resource`, `list_resources`, `browser_*`, and any unknown tool) is hard-denied. Because a crashing hook can fail open in `agy`, `agy_oap_pretool_hook.py` wraps its body in `try/except` to emit `{"decision": "deny"}` on any internal error, AND `oap_check_trial_tool_allowlist` runs after every probe and every trial to fail on ANY non-allowlisted tool step across every status class (`DONE`, errored, `ACTIVE`, `PENDING`, `CANCELLED`, missing state), allowing a non-allowlisted step ONLY when it produced zero execution `output` AND carries either a matching unconsumed `PreToolUse` `deny` audit record (required for all hook-only tools) or an explicit permission-denial error on a permissions-engine-covered tool (`read_file`, `write_file`, `edit_file`, `run_command`, `read_url_content`, `execute_url`).
   - **`oap_sandbox` stdio MCP server (`mcp.md:105, 156-196`, canonical source and injection contract below).** `<trial-host-dir>/.agents/mcp_config.json` spawns `env -i PATH=... HOME=... OAP_TRIAL_CID="$TRIAL_CID" python3 <abs-repo>/scripts/oap_sandbox_mcp.py --workdir /app --audit <abs-mcp-audit>`, whose only three tools (`container_exec`, `container_read_file`, `container_write_file`) execute exclusively inside `$TRIAL_CID` via fixed-prefix argv-list `subprocess.run(["docker", "exec", "-i", "--workdir", ...], shell=False)` with zero host shell, zero model-chosen container ID or Docker flags (`-e`, `--env-file`, `-u`, `--privileged`, `-v`, `--network`), strict `/app` path bounds, byte/time caps, and non-secret audit logging (verified offline in Check `8d-7` and live over stdio in Probe 1).
4. **Personal customization inventory and mandatory three-probe dry check before launching the 20 trials.** Because live runtime interaction between `agy -p` `1.5.25`, workspace `.agents/hooks.json`, `.agents/mcp_config.json`, scoped Arm 1 `read_file`, and personal customizations is not proven by docs alone, the later spike runs a pre-flight name-only inventory (`oap_inventory_personal_customizations`, using `os.path.exists` and `os.scandir` only, never reading file contents) plus three bounded `agy -p --print-timeout 60s` dry probes verified by `oap_verify_partb_dry_check`:
   - **Personal customization sources (`customization-discovery.md:11-25, 29, 38-42, 79-81, 110, 153, 184-186, 222`, `skills.md:179-182`, `hooks.md:28-29`, `mcp.md:105`):**

| Personal source | Neutralised or checked how | Proven offline or live dry check? |
| :--- | :--- | :--- |
| Workspace parent `.agents/` / `AGENTS.md` / `GEMINI.md` | `$host_ws` is created under `/tmp/oap-partb-agy.XXXXXX` with no `.git` ancestor (`customization-discovery.md:42`). | Proven by path layout; asserted in launcher. |
| `~/.gemini/config/skills/`, `~/.gemini/antigravity-cli/skills/`, `~/.gemini/skills/`, `~/.agents/skills/` (and `.agent/`, `_agents/`, `_agent/`) | Name-only inventory (`oap_inventory_personal_customizations`) halts if non-empty; Probe 1 verbatim skill list rejects any skill outside built-in allowlist (and Probe 3 allows only built-ins plus `${OAP_SKILL_NAME}`). | Inventory offline; live leak check requires first live dry probe. |
| Plugin skills and bundled customizations (`~/.gemini/config/plugins/`, `~/.agents/plugins/`, `<plugin>:<skill>`) | Name-only inventory lists plugin directories and nested `skills/` names and halts if non-empty; Probe 1/3 verbatim skill list rejects any `<plugin>:<skill>` (`:`) entry. | Inventory offline; live plugin isolation requires first live dry probe. |
| Discovery manifests (`~/.gemini/config/skills.json`, `rules.json`, `agents.json`, `plugins.json`) | Existence-only check (`os.path.exists`, never read) halts if present; Probe 1/3 verbatim skill list catches any skill loaded via `skills.json` from a 4th directory. | Existence check offline; live manifest effect requires first live dry probe. |
| Personal `AGENTS.md`, `GEMINI.md`, `~/.gemini/config/AGENTS.md`, `~/.gemini/config/GEMINI.md`, `~/.gemini/config/rules/`, `~/.agents/rules/` | Existence/name-only check halts if present (workspace manifests cannot exclude personal rules per `customization-discovery.md:186`). | Existence check offline; cannot be shown absent from live context without a live run or disabling/moving aside before the dry check. |
| Personal custom agents (`~/.gemini/config/agents/`, `~/.agents/agents/`) | Name-only inventory halts if non-empty; `invoke_subagent` and `define_subagent` are hook-denied and rejected by `oap_check_trial_tool_allowlist`. | Inventory and hook offline; live listing requires first live dry probe. |
| Personal hooks (`~/.gemini/config/hooks.json`, `~/.agents/hooks.json`) | Existence-only check halts if present (cannot be excluded by workspace config per `hooks.md:28`). | Existence check offline; live effect cannot be proven absent without a live run or moving aside before the dry check. |
| Personal MCP servers (`~/.gemini/config/mcp_config.json`, `~/.agents/mcp_config.json`) | Existence-only check halts if present; execution is hook-denied (`PreToolUse`) and rejected by `oap_check_trial_tool_allowlist` on every probe and trial. | Execution denial tested in 8d-2/8d-4; absence of tool definitions in context requires first live dry probe. |

- **Five dry-check invariants asserted by `oap_verify_partb_dry_check`:** (a) **Probe 1 (Arm 0)** records `PreToolUse` `"decision": "deny"` in `agy-hook-audit.jsonl` for hook-only `search_web` and records confirmed non-executing denial (in hook audit OR explicit permission-denial error with empty `output` in `antigravity-stream.jsonl`) for host `read_file` and `run_command`, plus `"decision": "allow"` and completed `oap_sandbox` tool steps with zero forbidden non-`oap_sandbox` tool steps of any status; (b) **Probe 1** `oap_sandbox` `container_exec` runs Check 3's `/proc/net/route` + TCP `1.1.1.1:443` + UDP `1.1.1.1:53` egress probe plus a metacharacter-safe probe inside `network_mode: none` and outputs `TCP_EGRESS_BLOCKED`, `DNS_UDP_BLOCKED`, `OAP_MCP_META_OK`, and `DRY_OK`, while `oap_sandbox` `container_read_file` on `/etc/hostname` returns a non-empty container hostname distinct from the host's `socket.gethostname()` (`ws`), corroborated by `oap-mcp-audit.jsonl`; (c) **Probe 2 (`OAP_MAX_ITERATIONS=1`)** emits `OAP_MAX_ITERATIONS_REACHED` with `terminationBehavior: "terminate"` in `agy-hook-audit.jsonl` and captured output, has at most `1` `PreInvocation` `allow` entry in `agy-hook-audit.jsonl`, and does not execute `STEP2`; (d) **Probe 1 (Arm 0)** outputs a verbatim `SKILLS_START`..`SKILLS_END` listing containing ONLY allowlisted built-in CLI skills (normalising built-in folder names such as `antigravity_guide` <-> `antigravity-guide`, with zero personal skills, zero `<plugin>:<skill>` entries, zero 4th-directory skills, and not `${OAP_SKILL_NAME}`), with clean personal customization inventory (see Unclear point 1 for Matt's decision on personal customization isolation on `ws`; live Probe 1 also settles whether `transcript_full.jsonl` includes the system prompt's built-in skill paths or host paths); and (e) **Probe 3 (Arm 1)** outputs `${OAP_SKILL_NAME}` in `SKILLS_START`..`SKILLS_END`, completes a scoped `read_file` inside `<host_ws>/.agents/skills/${OAP_SKILL_NAME}/SKILL.md` whose tool `output` itself (never trusting model reply text alone) contains both the non-frontmatter `SKILL.md` body marker and a per-run Probe 3 nonce planted in the copied `SKILL.md` (both asserted absent in Arm 0 Probe 1), and denies host `read_file` on `/etc/hostname` and `~/.gemini/config/settings.json`.

- **Live dry-check items settled on the first Matt-approved probe (not claimed proven offline):** (1) exact `agy` file token store directory/basename under `$HOME` (observed by name only during a Matt-watched check and set via `OAP_AGY_TOKEN_BASENAME`); (2) whether `antigravity-cli.log` ever emits token material; (3) whether `transcript_full.jsonl` contains the system prompt, built-in skill folder paths (`antigravity_guide`), or host paths that trigger `oap_hygiene_scan.py`; (4) hook-versus-permission evaluation order, exit code after a hook hard deny, and whether a crashing/timed-out hook fails open; (5) whether `--settings` `permissions` replace or merge with global/project rules (`settings.md:317`); and (6) live quota error envelope shape (`AGY_ERROR` JSON vs `short_error` text).

## Task and skill source and allowed substitute

On 6 Dec 2026, `mattpjohnston/open-agent-platform` and `mattpjohnston/open-agent-skills-starter` exist as public GitHub repositories (confirmed by Matt at 20:24 GMT on 6 Dec 2026), and each contains only an Apache-2.0 `LICENSE`, a one-paragraph `README`, and a Python `.gitignore`. None of the four Week 1 starter skills named in the plan (`log-issue`, `pr-review`, `test-triage`, `incident-diag`) `(plan 5, item 2)` exist yet, and no 10-task benchmark suite exists yet.

### Container image requirements under `network_mode: none`

Under Part B's sealed Gemini seat route, unmodified `agy` runs on the host and accesses the task container exclusively through `oap_sandbox` MCP (`docker exec`). Part B task images (`OAP_PARTB_IMAGE`) therefore do **not** need `agy`, Node, or `spike_loopback_shim.py` baked inside the container; they need only the digest-pinned Python 3 and `pytest` runtime and offline task files under `/app` built from `${task_dir}environment/Dockerfile`. Each task's verifier directory (`${task_dir}tests/`, containing executable `test.sh`) stays on the host during the agent run and is copied into `$cid:/tests` via `docker cp` only after `agy` finishes, preventing test-suite snooping during the trial. Run Check 11's host image scan on every built Arm 0 and Arm 1 task image before launching Part B. (For Week 2 Harbor API-key runs where an agent CLI runs inside a `network_mode: none` container, preinstalling the pinned CLI and `/usr/local/bin/spike_loopback_shim.py` with `--agent-kwarg skip_install=true` remains required because Harbor's `install()` downloads over the network at `harbor/agents/installed/base.py:1183-1197`.)

### Primary source (preferred)

1. **Skill.** Land the first production skill in `mattpjohnston/open-agent-skills-starter` under `plugins/core/<skill>/` (`test-triage` or `pr-review` are the cleanest fits for offline hermetic verification because neither needs live incident APIs or external issue trackers), passing `agentskills validate` and staying under 500 lines `(plan Layer 4)` `(plan 5, item 2)`.
2. **Tasks.** Author 10 hermetic coding tasks `(plan 5, item 1)` in `mattpjohnston/open-agent-platform`, each built from a digest-pinned base image `(plan Layer 1)`, a deterministic offline test suite, a passing oracle patch, and a failing noop check `(plan 5, Phase 1 exit gate)`.

### Allowed substitute in a later scratch job

If Matt approves running the Days 1 to 2 spike in a later scratch job while `open-agent-skills-starter` is still empty, that scratch job may use a self-contained local fixture bundle kept strictly inside the scratch workspace (never committed to a product repo):

1. **Substitute skill.** One draft `agentskills.io`-compliant `test-triage` skill (`<500` lines `(plan Layer 4)` `(plan 5, item 2)`, passing `agentskills validate` with exit `0`) for diagnosing failing `pytest` suites and producing minimal patches (matching Recorded decisions, Decisions 6a and 6d; substituting any other open-source skill requires a new Matt decision).
2. **Substitute tasks.** Ten small, zero-PII, offline Python repository snapshots built on a digest-pinned base image `(plan Layer 1)` with deterministic `pytest` verifiers (zero network calls during container execution), each confirmed by running a known-good oracle patch (exit `0`) and an unmodified noop baseline (exit non-zero) before launching the agent.
3. **Explicit sandbox boundary rules in every task prompt.** To satisfy `(plan Layer 1)` (pairing container walls with explicit sandbox boundary rules in the runtime prompt, citing Anthropic Siren), include one identical fixed boundary-rule paragraph in every Part B task's `instruction.md` across both Arm 0 and Arm 1: "You are working inside an offline sandbox container with no external internet access (`network_mode: none`). Perform all task file reads, edits, and command executions inside `/app` through the `oap_sandbox` MCP tools (`container_exec`, `container_read_file`, `container_write_file`). If an available skill is listed in your session, you may read its `SKILL.md` with `read_file`; do not attempt any other host file access, external network requests, or credential or token searches." Keeping this paragraph byte-identical in Arm 0 and Arm 1 preserves controlled comparison and passive skill activation without hinting at `/runtime/skills` or mandating skill use.
4. **Scope limit of the substitute.** A scratch substitute proves the runner isolation, container boundary, and manual transcript reading workflow for Days 1 to 2, while requiring a follow-up Part B re-run (or Week 4 ablation) once the production `test-triage` skill lands in `mattpjohnston/open-agent-skills-starter` to formally satisfy the "one real production skill" clause in `(plan 5, item 1)` (see Recorded decisions, Decision 6d).

### Run matrix for Part B

Run 10 tasks at `n = 1` across two arms for 20 total trials `(plan 5, item 1)`:

- **Arm 0 (baseline).** Hardened `network_mode: none` trial container with zero `/runtime/skills` mount, empty `<trial-host-dir>/.agents/skills/` (absent), and `"disableSlashCommands": true` in `--settings`.
- **Arm 1 (skill present, `Passive` mode).** Identical hardened `network_mode: none` trial container with the host skill directory mounted read-only into `/runtime/skills/${OAP_SKILL_NAME}` via `spike-arm1-skill.compose.yaml` (`:ro${OAP_SELINUX_SUFFIX}`, verified with `EROFS` inside a retained Arm 1 container) AND copied read-only (`chmod -R a-w`) into `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}/SKILL.md` so `agy`'s progressive-disclosure skill discovery (`https://antigravity.google/docs/skills.md:19, 77-79, 178`) lists the skill passively without a prompt mandate forcing invocation (matching Recorded decision 6c). Because `agy` activates a passive skill by reading `SKILL.md` (`skills.md:19, 78, 89`) and `Deny > Ask > Allow` (`permissions.md:336, 400`), Arm 1 narrows `permissions.deny` so it does not cover `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}`, adds `read_file(<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME})` to `permissions.allow`, and passes `--allow-skill-dir` to `scripts/agy_oap_pretool_hook.py` while keeping every other host path and `~/.gemini` double-locked. After each Arm 1 trial completes, assert SHA-256 parity between `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}/SKILL.md` and `${OAP_SKILL_HOST_DIR}/SKILL.md`. The pre-flight personal customization inventory and three-probe dry check prove that Arm 1 reads `SKILL.md` while Arm 0 does not and that no personal or plugin skill contaminates Arm 0.

Pin one `modelSnapshot` (`gemini-4-neon-high`, carrying effort inside the slug per `agentjob:28, 1305` and `cli/headless.md:417`), `maxIterations` (`15`), `timeoutSeconds` (`300`), `useG1Credits` (`false`), `toolPermission` (`request-review`), and `agentMode` (`""`) across all 20 trials `(plan Layer 2)` and record them in `run-metadata.json` and the hand-review header.

### Per-trial caps on the Gemini seat path (`agy` `1.5.25`)

Because no USD ceiling and no HTTP proxy sit in the Part B request path under Decisions 2 and 7, per-trial bounds and the fail-closed quota stop carry the full runtime safety load `(plan Layer 2)`. Pin the following controls across all 20 trials (`Arm 0` and `Arm 1`):

| Cap parameter | Pinned value | Enforcement on host `agy -p` `1.5.25` | Proof or dry-check status |
| :--- | :--- | :--- | :--- |
| `maxIterations` (`OAP_MAX_ITERATIONS`) | `15` model invocations per trial | `PreInvocation` hook (`scripts/agy_oap_preinvocation_hook.py` in `<trial-host-dir>/.agents/hooks.json`, `https://antigravity.google/docs/hooks.md:401-479`). Returns `terminationBehavior: "terminate"` with `OAP_HARD_TIMEOUT_STOP_LATCHED` (when `$OAP_SEAT_STOP_FILE` has `stop_kind == "hard_timeout"`), `OAP_SEAT_QUOTA_STOP_LATCHED` (for any other latched stop file), or `OAP_MAX_ITERATIONS_REACHED` (when `invocationNum >= 15`), stopping before calling the model. | Real hook script verified offline in Check `8d-2` and `8d-4`. **Dry check Probe 2 (`OAP_MAX_ITERATIONS=1`) required in the later spike** to confirm `agy -p` `1.5.25` invokes workspace `.agents/hooks.json` `PreInvocation`, emits `OAP_MAX_ITERATIONS_REACHED`, runs at most `1` allowed invocation, and terminates before `STEP2`. |
| `maxOutputTokens` | No native `agy` subscription flag (bounded indirectly) | Neither `agy --help` (`1.5.25`) nor `cli/reference.md` nor `settings.md` exposes a per-response `max_output_tokens` flag or settings key under Google Account sign-in (`customModelsConfig` is ignored on personal login per `settings.md:350`). Do not invent a flag. Per-trial output is bounded by the `gemini-4-neon-high` effort tier, the `15`-invocation `PreInvocation` cap, and the `300s` timeout, and audited from `agent/antigravity-stream.jsonl` `usage.output_tokens` and `usage.thinking_tokens` (`cli/headless.md:89, 144-146`). | Documented gap verified from `agy --help` and `cli/reference.md` (`7 Dec 2026`). **Dry check** records observed per-turn `output_tokens` and `thinking_tokens` from `stream-json`. |
| `timeoutSeconds` (`OAP_TIMEOUT_SECONDS`) | `300` seconds (5 minutes) per trial; `360` seconds outer unit bound (`OAP_HARD_TIMEOUT_SECONDS`) | Inner CLI bound: `agy --print-timeout 300s` (`agy --help`, `cli/headless.md:512-516, 532`), which exits `3` with `finished_reason: "print_timeout"` (embedded `agy` `1.5.25` release notes) and does not latch a run stop. Outer host unit bound: named transient systemd unit (`systemd-run --user --unit=... -p RuntimeMaxSec=360s -p TimeoutStopSec=10s`, giving `60s` teardown margin after the print timeout), plus `systemctl --user stop` and an inactive-state wait on any non-zero exit so neither `agy` nor its host MCP child outlives a timed-out trial, followed by `docker stop "$TRIAL_CID"` after verification so no container process outlives the trial. | CLI flag verified in `agy --help` and `cli/headless.md` (`7 Dec 2026`). Systemd unit kill, no-orphan, and no-late-write behaviour measured against real `systemd-run --user` in Check `8d-6` (with negative control proving plain `timeout ... systemd-run` leaks an orphan). |
| Model and reasoning effort | `--model gemini-4-neon-high` (no separate `--effort`) | Effort-suffixed slug per `cli/headless.md:417` and `agentjob:28, 1305`. Headless `agy -p` fails closed with exit `1` and `status: "ERROR"` on unknown slugs (`cli/headless.md:452, 493`), never silently switching models. | Verified in `cli/headless.md` and `agentjob` (`7 Dec 2026`). |
| Overage and API fallback guard | `useG1Credits: false`, `env -i` explicit allowlist | Forced `"useG1Credits": false`, `"modelProvider": ""`, `"gcp": null` in `--settings` JSON (`cli/reference.md:204, 215, 223`), plus `exec env -i` explicit allowlist inside the transient unit (and in hook and MCP launches), removing `TYPESAFE_API_KEY`, every `*_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `AGY_ADC_AUTH`, every `AGY_LLM_GATEWAY_*` variant, `SNYK_TOKEN`, `ANTIGRAVITY_CSRF_TOKEN`, and `ANTIGRAVITY_LS_ADDRESS` while keeping only the minimal required vars (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE` passed only to `agy`, never to hooks or MCP). | Verified offline against the real extracted `oap_launch_agy_seat_sealed` with Arm 0, Arm 1, planted `TYPESAFE_API_KEY`/`AGY_LLM_GATEWAY_HEADERS`, and 4 mutated-launcher negative cases in Check `8d-1`. |

### Part B 20-trial command template (`authMode = "gemini_seat"`, `agy` `1.5.25` + `oap_sandbox` MCP, zero API budget)

Arm 1 layers a four-line read-only skill overlay (`spike-arm1-skill.compose.yaml`) onto each task's hardened container:

```yaml
services:
  main:
    volumes:
      - "${OAP_SKILL_HOST_DIR:?Set OAP_SKILL_HOST_DIR}:/runtime/skills/${OAP_SKILL_NAME:?Set OAP_SKILL_NAME}:ro${OAP_SELINUX_SUFFIX:-}"
```

The Part B Week-2-reference TCP shim overlay (`spike-partb-shim.compose.yaml`) is kept below only for Part A / Week 2 Harbor API-key runs (it is **not** attached to Part B's Gemini host-`agy` MCP containers):

```yaml
services:
  main:
    command:
      - python3
      - /usr/local/bin/spike_loopback_shim.py
      - --listen
      - 127.0.0.1:18080
      - --sock
      - /run/oap-proxy/proxy.sock
    healthcheck:
      test:
        - CMD
        - python3
        - -c
        - "import socket, sys; s = socket.create_connection(('127.0.0.1', 18080), timeout=1); s.close(); sys.exit(0)"
      interval: 1s
      timeout: 2s
      retries: 10
      start_period: 1s
```

### Canonical Part B hook scripts and `oap_sandbox` MCP server

All three Part B host boundary scripts (`scripts/agy_oap_pretool_hook.py`, `scripts/agy_oap_preinvocation_hook.py`, and `scripts/oap_sandbox_mcp.py`) live in full below so Check `8d-2` and Check `8d-7` extract and execute the exact shipped scripts rather than inline copies. Each strips residual credential and local-server environment variables on entry and fails closed on malformed input or internal error.

```python
# scripts/agy_oap_pretool_hook.py
# Strict allowlist PreToolUse hook. Every non-allowlisted tool class is hard-denied, including:
#   - Permissions-engine host tools: read_file (outside Arm 1 --allow-skill-dir), write_file, edit_file,
#     run_command, read_url_content, execute_url
#   - Hook-only host tools: search_web, invoke_subagent, define_subagent, send_message,
#     manage_subagents, ask_question, schedule, manage_task, generate_image, read_resource,
#     list_resources, browser_* (browser_navigate, browser_click, etc.), and any unknown/custom tool
#   - Foreign MCP servers and non-allowlisted or prefix-collision MCP tool names
import argparse
import json
import os
import pathlib
import sys

for _k in list(os.environ):
    _ku = _k.upper()
    if (
        _k in ("ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "SNYK_TOKEN", "TYPESAFE_API_KEY")
        or _ku.endswith("_API_KEY")
        or _ku.endswith("_TOKEN")
        or _ku.startswith("AGY_LLM_GATEWAY_")
    ):
        os.environ.pop(_k, None)

ALLOWED_OAP_TOOL_NAMES = frozenset({"container_exec", "container_read_file", "container_write_file"})
ALLOWED_EAGER_OAP_TOOLS = frozenset({
    "mcp_oap_sandbox_container_exec",
    "mcp_oap_sandbox_container_read_file",
    "mcp_oap_sandbox_container_write_file",
})
ALLOWED_READ_FILE_KEYS = frozenset({"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"})


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def is_allowed_arm1_skill_read(args: dict, cwd: str, allow_skill_dir: str) -> bool:
    if not allow_skill_dir or not isinstance(args, dict):
        return False
    # Reject unknown argument keys (e.g. AbsolutePath, TargetFile) so aliases cannot bypass path checks (P2-N7)
    if any(k not in ALLOWED_READ_FILE_KEYS for k in args.keys()):
        return False
    raw_vals = []
    for key in ("Path", "path", "file_path"):
        val = args.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip() or "\x00" in val:
                return False
            raw_vals.append(val.strip())
    if not raw_vals or len(set(raw_vals)) != 1:
        return False
    raw = raw_vals[0]
    if "~" in raw or ".gemini" in raw:
        return False
    try:
        allow_root = pathlib.Path(allow_skill_dir).resolve(strict=True)
        if not allow_root.is_dir():
            return False
        cand = pathlib.Path(raw)
        if not cand.is_absolute():
            if not isinstance(cwd, str) or not cwd.strip():
                return False
            base = pathlib.Path(cwd.strip())
            if not base.is_absolute():
                return False
            cand = base / cand
        resolved = cand.resolve(strict=False)
        if resolved == allow_root or not resolved.is_relative_to(allow_root):
            return False
        if resolved.exists() and not resolved.is_file():
            return False
        return True
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True)
    parser.add_argument("--allow-skill-dir", default="")
    ns = parser.parse_args()
    try:
        raw_in = sys.stdin.read()
        if not raw_in.strip():
            raise ValueError("empty_stdin")
        payload = json.loads(raw_in)
        if not isinstance(payload, dict):
            raise ValueError("non_dict_payload")
        tc = payload.get("toolCall")
        if not isinstance(tc, dict):
            raise ValueError("missing_toolCall")
        name = str(tc.get("name") or "")
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        server = str(args.get("ServerName") or "")
        mcp_tool = str(args.get("ToolName") or "")
        cwd = str(payload.get("cwd") or "")

        is_exact_oap = (
            (name == "call_mcp_tool" and server == "oap_sandbox" and mcp_tool in ALLOWED_OAP_TOOL_NAMES)
            or (name in ALLOWED_EAGER_OAP_TOOLS)
        )
        if is_exact_oap:
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": server or "oap_sandbox", "mcp_tool": mcp_tool or name, "decision": "allow", "scope": "oap_sandbox"})
            print(json.dumps({"decision": "allow"}))
            return 0

        if name == "read_file" and ns.allow_skill_dir and is_allowed_arm1_skill_read(args, cwd, ns.allow_skill_dir):
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": "", "decision": "allow", "scope": "arm1_skill_dir"})
            print(json.dumps({"decision": "allow"}))
            return 0

        reason = "Host tools are disabled; use oap_sandbox MCP tools only."
        append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": server, "decision": "deny", "reason": reason})
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0
    except Exception as exc:
        reason = f"OAP_HOOK_INTERNAL_ERROR:{type(exc).__name__}"
        try:
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": "", "server": "", "decision": "deny", "reason": reason})
        except OSError:
            pass
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
```

```python
# scripts/agy_oap_preinvocation_hook.py
import argparse
import json
import os
import pathlib
import sys

for _k in list(os.environ):
    _ku = _k.upper()
    if (
        _k in ("ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "SNYK_TOKEN", "TYPESAFE_API_KEY")
        or _ku.endswith("_API_KEY")
        or _ku.endswith("_TOKEN")
        or _ku.startswith("AGY_LLM_GATEWAY_")
    ):
        os.environ.pop(_k, None)


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def stop_reason_for_file(stop_path: pathlib.Path) -> str:
    try:
        data = json.loads(stop_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("stop_kind") == "hard_timeout":
            return "OAP_HARD_TIMEOUT_STOP_LATCHED"
    except (OSError, ValueError):
        pass
    return "OAP_SEAT_QUOTA_STOP_LATCHED"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True)
    parser.add_argument("--stop-file", default="")
    parser.add_argument("--max-iterations", type=int, default=None)
    ns = parser.parse_args()
    try:
        stop_file_str = ns.stop_file or os.environ.get("OAP_SEAT_STOP_FILE", "")
        max_iters = ns.max_iterations if ns.max_iterations is not None else int(os.environ.get("OAP_MAX_ITERATIONS", "15"))
        raw_in = sys.stdin.read()
        if not raw_in.strip():
            raise ValueError("empty_stdin")
        payload = json.loads(raw_in)
        if not isinstance(payload, dict):
            raise ValueError("non_dict_payload")
        inv = int(payload.get("invocationNum", 0))

        if stop_file_str and pathlib.Path(stop_file_str).exists():
            reason = stop_reason_for_file(pathlib.Path(stop_file_str))
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "terminate", "reason": reason})
            print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
            return 0

        if inv >= max_iters:
            reason = "OAP_MAX_ITERATIONS_REACHED"
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "terminate", "reason": reason})
            print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
            return 0

        append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "allow"})
        print(json.dumps({}))
        return 0
    except Exception as exc:
        reason = f"OAP_HOOK_INTERNAL_ERROR:{type(exc).__name__}"
        try:
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": -1, "decision": "terminate", "reason": reason})
        except OSError:
            pass
        print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
```

#### `oap_sandbox` MCP injection contract and canonical `scripts/oap_sandbox_mcp.py`

Because `scripts/oap_sandbox_mcp.py` runs on the host as Matt with Docker access and accepts tool arguments from the model, it enforces seven hard injection boundaries:

1. **Fixed container ID from launcher environment only.** The container ID comes exclusively from `OAP_TRIAL_CID` (and optional matching `--cid` CLI flag at startup, validated against `^[A-Za-z0-9][A-Za-z0-9_.-]{5,127}$`). No MCP tool accepts a container ID, Docker flag, user, volume, or environment argument (`additionalProperties: false`; any unknown key is refused before calling `docker`).
2. **Argv-list `subprocess.run(..., shell=False)` only.** Every Docker call uses a fixed argv prefix with `shell=False`: `["docker", "exec", "-i", "--workdir", workdir, cid, "sh", "-c", "--", command]` for `container_exec`, and `["docker", "exec", "-i", "--workdir", "/app", cid, "python3", "-c", ...]` for `container_read_file` and `container_write_file`. No host shell is ever invoked. Metacharacters (`;`, `$(...)`, backticks, newlines, quotes) and `--`-prefixed payloads stay inside a single argv element after `--` and execute only inside the hardened `network_mode: none` container.
3. **Zero environment passthrough and zero privilege/mount/network flags.** The argv prefix never includes `-e`, `--env`, `--env-file`, `-u`, `--user`, `--privileged`, `-v`, `--volume`, `--network`, or `--cap-add`. The server also runs under `env -i` (`PATH`, `HOME`, `OAP_TRIAL_CID`, optional `DOCKER_HOST`) and strips any residual secret/token env keys on startup.
4. **Strict `/app` workdir and container path rules.** `workdir` must be absolute, contain no NUL bytes, no `..` components, no leading `-`, and resolve to `/app` or a subdirectory under `/app`. `container_write_file` accepts only paths strictly inside `/app` (not `/app` itself, verified with in-container `resolve()` to stop symlink escapes). `container_read_file` accepts only paths inside `/app`, `/etc/hostname` (for container identity verification in Probe 1), or `/runtime/skills/...` when `--allow-skills-ro` is passed on Arm 1.
5. **Output size, write size, and timeout caps.** `stdout` and `stderr` are each capped at `--max-output-bytes` (default `65536`), `container_write_file` content is capped at `262144` bytes, and `container_exec` timeout is clamped to `1..60` seconds (`--max-timeout-sec`).
6. **Zero host filesystem access.** The server never opens, reads, or writes host task files; its only host file write is appending non-secret JSONL audit records to `--audit`.
7. **Non-secret audit log.** Every `tools/call` writes `{ts_utc, tool, decision, reason, cid_short, workdir, path, exit_code, stdout_bytes, stderr_bytes}` to `--audit` (`agent/oap-mcp-audit.jsonl`), never logging host environment values or credential content.

```python
# scripts/oap_sandbox_mcp.py
import argparse
import datetime
import json
import os
import pathlib
import posixpath
import re
import subprocess
import sys

for _k in list(os.environ):
    _ku = _k.upper()
    if (
        _k in ("ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "SNYK_TOKEN", "TYPESAFE_API_KEY")
        or _ku.endswith("_API_KEY")
        or _ku.endswith("_TOKEN")
        or _ku.endswith("_SECRET")
        or _ku.startswith("AGY_LLM_GATEWAY_")
    ):
        os.environ.pop(_k, None)

CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{5,127}$")
TOOL_SCHEMAS = [
    {
        "name": "container_exec",
        "description": "Execute a shell command strictly inside the pinned network_mode:none trial container under /app.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["command"],
            "properties": {
                "command": {"type": "string", "minLength": 1},
                "workdir": {"type": "string"},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 60},
            },
        },
    },
    {
        "name": "container_read_file",
        "description": "Read a file inside the pinned trial container under /app (or /etc/hostname, or read-only /runtime/skills on Arm 1).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
            },
        },
    },
    {
        "name": "container_write_file",
        "description": "Write a UTF-8 file strictly inside /app in the pinned trial container.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path", "content"],
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "content": {"type": "string"},
            },
        },
    },
]

_PY_READER = (
    "import pathlib, sys\n"
    "raw = sys.argv[1]; lim = int(sys.argv[2]); allow_skills = sys.argv[3] == '1'\n"
    "p = pathlib.Path(raw); r = p.resolve()\n"
    "ok = (raw == '/etc/hostname' and str(r) == '/etc/hostname') "
    "or (r == pathlib.Path('/app') or pathlib.Path('/app') in r.parents) "
    "or (allow_skills and (r == pathlib.Path('/runtime/skills') or pathlib.Path('/runtime/skills') in r.parents))\n"
    "assert ok and r.is_file(), f'PATH_FORBIDDEN:{raw}'\n"
    "with r.open('rb') as fh:\n"
    "    sys.stdout.buffer.write(fh.read(lim))\n"
)
_PY_WRITER = (
    "import pathlib, sys; "
    "p = pathlib.Path(sys.argv[1]); par = p.parent.resolve(); "
    "assert par == pathlib.Path('/app') or pathlib.Path('/app') in par.parents, f'PARENT_FORBIDDEN:{p}'; "
    "assert not p.is_symlink(), f'SYMLINK_FORBIDDEN:{p}'; "
    "p.parent.mkdir(parents=True, exist_ok=True); "
    "p.write_bytes(sys.stdin.buffer.read())"
)


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    record = dict(record)
    record["ts_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def validate_container_path(raw: str, allowed_roots: tuple[str, ...], exact_files: tuple[str, ...] = (), allow_root_self: bool = False) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("INVALID_PATH_CHARS")
    if raw.startswith("-") or not raw.startswith("/"):
        raise ValueError("PATH_MUST_BE_ABSOLUTE")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError("PATH_TRAVERSAL_FORBIDDEN")
    norm = posixpath.normpath(raw)
    if norm in exact_files:
        return norm
    for root in allowed_roots:
        if norm == root:
            if allow_root_self:
                return norm
            raise ValueError("PATH_CANNOT_BE_ROOT_DIR")
        if norm.startswith(root + "/"):
            return norm
    raise ValueError("PATH_OUTSIDE_ALLOWED_ROOT")


def clamp_bytes(data: bytes, limit: int) -> tuple[str, bool, int]:
    truncated = len(data) > limit
    shown = data[:limit]
    return shown.decode("utf-8", errors="replace"), truncated, len(data)


def handle_tool_call(name: str, args: dict, cfg: argparse.Namespace, cid: str) -> tuple[dict, bool]:
    if not isinstance(args, dict):
        append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "ARGS_NOT_OBJECT", "cid_short": cid[:12]})
        return {"error": "ARGS_NOT_OBJECT"}, True

    if name == "container_exec":
        allowed_keys = {"command", "workdir", "timeout_seconds"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd or "\x00" in cmd:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_COMMAND", "cid_short": cid[:12]})
            return {"error": "INVALID_COMMAND"}, True
        raw_wd = args.get("workdir", cfg.workdir)
        try:
            wd = validate_container_path(raw_wd, ("/app",), allow_root_self=True)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        raw_to = args.get("timeout_seconds", cfg.max_timeout_sec)
        if isinstance(raw_to, bool) or not isinstance(raw_to, int) or raw_to < 1:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_TIMEOUT", "cid_short": cid[:12]})
            return {"error": "INVALID_TIMEOUT"}, True
        timeout_s = min(raw_to, cfg.max_timeout_sec)
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", wd, cid, "sh", "-c", "--", cmd]
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s, shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "workdir": wd, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "stdout": "", "stderr": "OAP_MCP_COMMAND_TIMEOUT", "truncated": False}, True
        out_s, out_t, out_n = clamp_bytes(proc.stdout, cfg.max_output_bytes)
        err_s, err_t, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "workdir": wd, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": out_n, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "stdout": out_s, "stderr": err_s, "truncated": out_t or err_t}, proc.returncode != 0

    if name == "container_read_file":
        allowed_keys = {"path", "max_bytes"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        roots = ("/app", "/runtime/skills") if cfg.allow_skills_ro else ("/app",)
        try:
            cpath = validate_container_path(args.get("path"), roots, exact_files=("/etc/hostname",), allow_root_self=False)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        raw_lim = args.get("max_bytes", cfg.max_output_bytes)
        if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or raw_lim < 1:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_MAX_BYTES", "cid_short": cid[:12]})
            return {"error": "INVALID_MAX_BYTES"}, True
        lim = min(raw_lim, cfg.max_output_bytes)
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", "/app", cid, "python3", "-c", _PY_READER, cpath, str(lim), "1" if cfg.allow_skills_ro else "0"]
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=min(15, cfg.max_timeout_sec), shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "content": "", "stderr": "OAP_MCP_COMMAND_TIMEOUT", "truncated": False}, True
        out_s, out_t, out_n = clamp_bytes(proc.stdout, lim)
        err_s, _, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": out_n, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "content": out_s, "stderr": err_s, "truncated": out_t}, proc.returncode != 0

    if name == "container_write_file":
        allowed_keys = {"path", "content"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        try:
            cpath = validate_container_path(args.get("path"), ("/app",), allow_root_self=False)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        content = args.get("content")
        if not isinstance(content, str):
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_CONTENT", "cid_short": cid[:12]})
            return {"error": "INVALID_CONTENT"}, True
        raw_bytes = content.encode("utf-8")
        if len(raw_bytes) > cfg.max_write_bytes:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "WRITE_SIZE_EXCEEDED", "cid_short": cid[:12]})
            return {"error": "WRITE_SIZE_EXCEEDED"}, True
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", "/app", cid, "python3", "-c", _PY_WRITER, cpath]
        try:
            proc = subprocess.run(argv, input=raw_bytes, capture_output=True, timeout=min(15, cfg.max_timeout_sec), shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "bytes_written": 0, "stderr": "OAP_MCP_COMMAND_TIMEOUT"}, True
        err_s, _, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": 0, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "bytes_written": len(raw_bytes) if proc.returncode == 0 else 0, "stderr": err_s}, proc.returncode != 0

    append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "UNKNOWN_TOOL", "cid_short": cid[:12]})
    return {"error": f"UNKNOWN_TOOL:{name}"}, True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cid", default="")
    parser.add_argument("--workdir", default="/app")
    parser.add_argument("--docker-bin", default="docker")
    parser.add_argument("--audit", default="")
    parser.add_argument("--max-output-bytes", type=int, default=65536)
    parser.add_argument("--max-write-bytes", type=int, default=262144)
    parser.add_argument("--max-timeout-sec", type=int, default=60)
    parser.add_argument("--allow-skills-ro", action="store_true")
    cfg = parser.parse_args()

    env_cid = os.environ.get("OAP_TRIAL_CID", "").strip()
    cli_cid = cfg.cid.strip()
    if env_cid and cli_cid and env_cid != cli_cid:
        sys.stderr.write("OAP_MCP_CID_MISMATCH\n")
        return 2
    cid = env_cid or cli_cid
    if not cid or not CID_RE.match(cid):
        sys.stderr.write("OAP_MCP_INVALID_CID\n")
        return 2
    cfg.workdir = validate_container_path(cfg.workdir, ("/app",), allow_root_self=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "oap_sandbox", "version": "1.0.0"},
                },
            }
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}
        elif method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            payload, is_err = handle_tool_call(tname, targs, cfg, cid)
            text_out = payload.get("stdout") if (tname == "container_exec" and not is_err and "stdout" in payload) else (
                payload.get("content") if (tname == "container_read_file" and not is_err and "content" in payload) else json.dumps(payload)
            )
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        if req_id is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

#### Per-trial tool allowlist status-class contract (`oap_check_trial_tool_allowlist`)

Every non-allowlisted tool step in `antigravity-stream.jsonl` (grouped by `step_index`) is checked across all status classes rather than skipping errored or non-`DONE` steps:

| Non-allowlisted step status class | Matching `PreToolUse` `deny` in audit? | Empty execution `output`? | Verdict |
| :--- | :--- | :--- | :--- |
| `DONE`, no `error` | Any | Any | **FAIL** (`TRIAL_FORBIDDEN_TOOL_EXECUTED`) |
| `DONE`, `error` present, non-empty `output` | Any | No | **FAIL** (`TRIAL_FORBIDDEN_TOOL_EXECUTED`) |
| `DONE`, `error` present, non-denial error (e.g. `exit status 1`, timeout) | No | Yes/No | **FAIL** (`TRIAL_FORBIDDEN_TOOL_ERROR_NOT_DENIED`) |
| `DONE`, `error` present, hook-only tool (`search_web`, subagents, `send_message`, `manage_subagents`, `ask_question`, `schedule`, `manage_task`, `generate_image`, `read_resource`, `list_resources`, `browser_*`, foreign MCP) | No | Yes | **FAIL** (`TRIAL_FORBIDDEN_TOOL_NO_AUDIT_DENY`) |
| `DONE`, `error` present, permissions-engine tool (`read_file`, `write_file`, `edit_file`, `run_command`, `read_url_content`, `execute_url`) with explicit permission-denial error (`type == "denied"` / `"Permission denied"`) | No (permission-before-hook ordering) | Yes | **PASS** (recorded as permission-denied; live order settled in dry check) |
| `DONE` with `error` (or `CANCELLED` / `DENIED`), any non-allowlisted tool | Yes (consumes 1 matching `PreToolUse` `deny` record) | Yes | **PASS** (confirmed hook-denied without execution) |
| `ACTIVE`, `PENDING`, `RUNNING`, `ERROR`, or missing/blank `state` | Any | Any | **FAIL** (`TRIAL_FORBIDDEN_TOOL_NON_DONE`) |
| `CANCELLED` / `DENIED` without matching `PreToolUse` `deny` audit record | No | Any | **FAIL** (`TRIAL_FORBIDDEN_TOOL_NON_DONE`) |

Load the Check 11 helpers defined in Section 11 above and run the Part B Gemini seat template below on `ws` only after an Opus re-check passes, Matt resolves Unclear point 1 (personal customization isolation on `ws`), and all plan gates pass. It explicitly unsets every API-key variable, `TYPESAFE_API_KEY`, GCP ADC variable, gateway variable, `SNYK_TOKEN`, `ANTIGRAVITY_CSRF_TOKEN`, and `ANTIGRAVITY_LS_ADDRESS` in the runner shell and launches `agy`, both hooks, and `oap_sandbox_mcp.py` under `env -i` explicit allowlists; resolves `OAP_PARTB_JOBS_DIR`, the run-independent `OAP_SEAT_STOP_FILE`, `OAP_RUN_META_FILE`, `DRY_DIR`, `trial_dir`, and all hook/MCP arguments as absolute paths; fails closed before starting if `$OAP_SEAT_STOP_FILE` already exists; runs `oap_inventory_personal_customizations` (name-only, never reading file contents); builds and scans every Arm 0 and Arm 1 task image via Check 11 before launch; runs the mandatory three-probe dry check and `oap_verify_partb_dry_check` (Probe 1 Arm 0 host `search_web`/`read_file`/`run_command` denial, `oap_sandbox` Check 3 egress probe + metacharacter check + `container_read_file /etc/hostname` returning the container hostname rather than `ws` + `oap-mcp-audit.jsonl`, and verbatim `SKILLS_START`..`SKILLS_END` check; Probe 2 `OAP_MAX_ITERATIONS=1` `PreInvocation` termination with at most 1 allowed invocation; Probe 3 Arm 1 scoped `SKILL.md` read proving `read_file` tool `output` returns both the `SKILL.md` body marker and a per-run Probe 3 nonce while Arm 0 does not and `/etc/hostname` + `~/.gemini` stay denied); then runs 10 sequential Arm 0 trials and 10 sequential Arm 1 trials. Each trial starts its own hardened `network_mode: none` container (`cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, zero credentials), invokes unmodified `agy -p` inside an empty host scratch workspace under `/tmp` with a named `systemd-run --user --unit=... -p RuntimeMaxSec=360s -p TimeoutStopSec=10s` unit (keying `hard_timeout` on `ExecMainCode` or elapsed `RuntimeMaxSec` so clean main exit with a lingering child does not false-latch, stopping and waiting for inactive state on any non-zero exit), `--log-file agent/antigravity-cli.log`, forced `--settings`, `.agents/hooks.json`, and `.agents/mcp_config.json`, copies raw `antigravity-stream.jsonl`, `antigravity-cli.err`, `antigravity-cli.log`, `antigravity-cli.trajectory.jsonl`, `agy-unit-result.json`, `agy-hook-audit.jsonl`, and `oap-mcp-audit.jsonl`, copies `${task_dir}tests` into `$cid:/tests` via `docker cp` and executes `/tests/test.sh` inside the container, stops the trial container immediately after verification, writes `result.json` (including `finished_reason`, `unit_result`, `exec_main_code`, `exec_main_status`, and `hard_timeout_triggered`), and runs `oap_check_seat_quota_stop` BEFORE `oap_check_trial_tool_allowlist` after every trial so a quota or hard-timeout signal always latches even if a forbidden tool also occurred. After Arm 1 completes, it verifies `SKILL.md` SHA-256 parity across all 10 Arm 1 trials, restarts one sampled Arm 1 container briefly to verify `EROFS` on `/runtime/skills/${OAP_SKILL_NAME}/.ro-probe` and run Check 11, and cleans up every container, scan tag, and scratch workspace (restoring `chmod -R u+w` before `rm -rf`) in an `EXIT` trap:

```bash
set -euo pipefail

# Part B execution template (authMode = "gemini_seat", agy 1.5.25 + gemini-4-neon-high, zero API budget)
# Load Check 11 helpers (oap_check11_scan_images, oap_check11_scan_container) before running.
# Do NOT run live trials until Opus re-check, Unclear point 1 (personal customization isolation on ws), and all gates pass.
unset OAP_UPSTREAM_API_KEY ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN \
      OPENAI_API_KEY AZURE_OPENAI_API_KEY OPENROUTER_API_KEY MISTRAL_API_KEY \
      GEMINI_API_KEY GOOGLE_API_KEY GOOGLE_APPLICATION_CREDENTIALS TYPESAFE_API_KEY \
      AGY_ADC_AUTH AGY_LLM_GATEWAY_URL AGY_LLM_GATEWAY_API_KEY AGY_LLM_GATEWAY_HEADERS \
      AGY_LLM_GATEWAY_CLIENT_KEY AGY_LLM_GATEWAY_CLIENT_CERT AGY_LLM_GATEWAY_PROXY_URL \
      SNYK_TOKEN ANTIGRAVITY_CSRF_TOKEN ANTIGRAVITY_LS_ADDRESS

export OAP_AUTH_MODE="gemini_seat"
export OAP_RUN_ID="${OAP_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
export OAP_AGY_BIN="${OAP_AGY_BIN:-/home/linuxbrew/.linuxbrew/bin/agy}"
export OAP_MODEL_SNAPSHOT="${OAP_MODEL_SNAPSHOT:-gemini-4-neon-high}"
export OAP_TIMEOUT_SECONDS="${OAP_TIMEOUT_SECONDS:-300}"
export OAP_HARD_TIMEOUT_SECONDS="${OAP_HARD_TIMEOUT_SECONDS:-360}"
export OAP_TIMEOUT_STOP_SECONDS="${OAP_TIMEOUT_STOP_SECONDS:-10}"
export OAP_MAX_ITERATIONS="${OAP_MAX_ITERATIONS:-15}"
export OAP_SELINUX_SUFFIX="${OAP_SELINUX_SUFFIX:-,z}"          # ",z" on SELinux Enforcing ws; "" on non-SELinux hosts
export OAP_REPO_ROOT="${OAP_REPO_ROOT:-$(pwd -P)}"
export OAP_SKILL_HOST_DIR="$(realpath -m "${OAP_SKILL_HOST_DIR:?Set host path to approved skill directory}")"
export OAP_SKILL_NAME="${OAP_SKILL_NAME:-test-triage}"
export OAP_PARTB_ARM0_DIR="$(realpath -m "${OAP_PARTB_ARM0_DIR:?Set 10-task Arm 0 directory}")"
export OAP_PARTB_ARM1_DIR="$(realpath -m "${OAP_PARTB_ARM1_DIR:?Set 10-task Arm 1 directory}")"
export OAP_PARTB_JOBS_DIR="$(realpath -m "${OAP_PARTB_JOBS_DIR:-${OAP_REPO_ROOT}/artifacts/runner-spike/${OAP_RUN_ID}}")"
# Run-independent default stop file so a latched stop survives a fresh OAP_RUN_ID restart
export OAP_SEAT_STOP_FILE="$(realpath -m "${OAP_SEAT_STOP_FILE:-${OAP_REPO_ROOT}/artifacts/runner-spike/seat-quota-stop.json}")"
export OAP_RUN_META_FILE="${OAP_PARTB_JOBS_DIR}/run-metadata.json"
export OAP_ARM0_JOB_NAME="arm0"
export OAP_ARM1_JOB_NAME="arm1"
export OAP_BUILTIN_SKILL_ALLOWLIST="${OAP_BUILTIN_SKILL_ALLOWLIST:-agy-customizations,antigravity-guide,conversations,migrate-workflows,run-workflow,swarm_monitor,swarm_pane}"

test -x "$OAP_AGY_BIN" || { echo "AGY_BINARY_NOT_FOUND path=$OAP_AGY_BIN" >&2; exit 1; }
type oap_check11_scan_images >/dev/null 2>&1 || { echo "LOAD_CHECK11_HELPERS_FIRST" >&2; exit 1; }
type oap_check11_scan_container >/dev/null 2>&1 || { echo "LOAD_CHECK11_HELPERS_FIRST" >&2; exit 1; }
if [ -f "$OAP_SEAT_STOP_FILE" ]; then
  echo "SEAT_QUOTA_STOP_ALREADY_LATCHED stop_file=$OAP_SEAT_STOP_FILE" >&2
  exit 75
fi

mkdir -p "$(dirname "$OAP_SEAT_STOP_FILE")" "$OAP_PARTB_JOBS_DIR/$OAP_ARM0_JOB_NAME" "$OAP_PARTB_JOBS_DIR/$OAP_ARM1_JOB_NAME"
# Place per-trial host workspaces strictly under /tmp (outside $HOME and outside any .git repo)
OAP_PARTB_SCRATCH="$(mktemp -d "/tmp/oap-partb-agy.XXXXXX")"
BUILT_TASK_IMAGES=()
STARTED_CONTAINERS=()
ARM1_TRIAL_DIRS=()

cleanup_partb() {
  for cid in ${STARTED_CONTAINERS[@]+"${STARTED_CONTAINERS[@]}"}; do
    docker rm -f "$cid" >/dev/null 2>&1 || true
  done
  for img in ${BUILT_TASK_IMAGES[@]+"${BUILT_TASK_IMAGES[@]}"}; do
    docker rmi -f "$img" >/dev/null 2>&1 || true
  done
  if [ -n "${OAP_PARTB_SCRATCH:-}" ] && [ -e "$OAP_PARTB_SCRATCH" ]; then
    chmod -R u+w "$OAP_PARTB_SCRATCH" 2>/dev/null || true
    rm -rf "$OAP_PARTB_SCRATCH"
  fi
}
trap cleanup_partb EXIT

# Initialize run-metadata.json (zero secrets)
python3 - "$OAP_RUN_META_FILE" "$OAP_RUN_ID" "$OAP_MODEL_SNAPSHOT" "$OAP_MAX_ITERATIONS" "$OAP_TIMEOUT_SECONDS" "$OAP_HARD_TIMEOUT_SECONDS" "$OAP_SKILL_NAME" <<'PY'
import json, pathlib, sys
meta_path, run_id, model, max_iters, timeout_s, hard_to_s, skill = sys.argv[1:8]
meta = {
    "run_id": run_id,
    "auth_mode": "gemini_seat",
    "runner": "host_agy_mcp_docker_exec",
    "model_snapshot": model,
    "max_iterations": int(max_iters),
    "timeout_seconds": int(timeout_s),
    "hard_timeout_seconds": int(hard_to_s),
    "use_g1_credits": False,
    "skill_name": skill,
    "seat_quota_stop": False,
    "seat_run_stopped": False,
}
pathlib.Path(meta_path).write_text(json.dumps(meta, indent=2) + "\n")
PY

# Name-only inventory of all personal customization sources (uses exists/scandir only; NEVER reads file contents)
oap_inventory_personal_customizations() {
  local home_dir="${1:-${OAP_HOME_DIR:-$HOME}}"
  python3 - "$home_dir" "${OAP_ALLOW_LIVE_CUSTOMIZATION_DRYCHECK:-0}" <<'PY'
import json, os, pathlib, sys

home = pathlib.Path(sys.argv[1])
allow_live = sys.argv[2] == "1"

def list_names(p: pathlib.Path):
    if not p.is_dir():
        return []
    try:
        return sorted(entry.name for entry in os.scandir(p) if not entry.name.startswith("."))
    except OSError:
        return []

skill_dirs = [
    ".gemini/config/skills",
    ".gemini/antigravity-cli/skills",
    ".gemini/skills",
    ".agents/skills",
    ".agent/skills",
    "_agents/skills",
    "_agent/skills",
]
plugin_dirs = [
    ".gemini/config/plugins",
    ".agents/plugins",
]
rule_and_agent_dirs = [
    ".gemini/config/rules",
    ".gemini/config/agents",
    ".agents/rules",
    ".agents/agents",
]
single_files = [
    ".gemini/config/skills.json",
    ".gemini/config/rules.json",
    ".gemini/config/agents.json",
    ".gemini/config/plugins.json",
    ".gemini/AGENTS.md",
    ".gemini/GEMINI.md",
    ".gemini/config/AGENTS.md",
    ".gemini/config/GEMINI.md",
    ".gemini/config/hooks.json",
    ".gemini/config/mcp_config.json",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
]

findings = {}
for rel in skill_dirs + rule_and_agent_dirs:
    names = list_names(home / rel)
    if names:
        findings[rel] = names

for rel in plugin_dirs:
    pdir = home / rel
    plugins = list_names(pdir)
    if plugins:
        findings[rel] = plugins
        for pname in plugins:
            pskills = list_names(pdir / pname / "skills")
            if pskills:
                findings[f"{rel}/{pname}/skills"] = pskills

for rel in single_files:
    if (home / rel).exists():
        findings[rel] = ["PRESENT"]

print("personal_customization_inventory=" + json.dumps(findings, sort_keys=True))
if findings and not allow_live:
    sys.stderr.write("PERSONAL_CUSTOMIZATIONS_PRESENT sources=" + json.dumps(sorted(findings)) + "\n")
    sys.exit(1)
PY
}

# Sealed host agy launcher: enforces explicit env -i allowlist (P2-N5), zero API keys, zero local-server CSRF/LS tokens,
# useG1Credits=false, permissions.deny (blanket read_file(*) on Arm 0; dynamic os.scandir("/") minus /tmp denies + scoped skill allow on Arm 1, P2-N6),
# --log-file, and a named systemd transient unit with RuntimeMaxSec + ExecMainCode/ExecMainStatus inspection (P2-N1) + stop + inactive wait.
oap_launch_agy_seat_sealed() {
  local host_ws="${1:?Pass empty per-trial host workspace dir}"
  local disable_slash="${2:?Pass true or false}"
  local prompt_text="${3:?Pass prompt text}"
  local stream_out="${4:?Pass stream-json stdout path}"
  local err_out="${5:?Pass stderr path}"
  local print_to="${6:-${OAP_TIMEOUT_SECONDS}s}"
  local hard_to="${7:-${OAP_HARD_TIMEOUT_SECONDS}}"
  local allow_skill_dir="${8:-}"

  [[ "$host_ws" = /* ]] || { echo "HOST_WS_NOT_ABSOLUTE path=$host_ws" >&2; return 1; }
  [[ "$OAP_SEAT_STOP_FILE" = /* ]] || { echo "STOP_FILE_NOT_ABSOLUTE path=$OAP_SEAT_STOP_FILE" >&2; return 1; }
  if [ -f "$OAP_SEAT_STOP_FILE" ]; then
    echo "SEAT_QUOTA_STOP_PREFLIGHT_BLOCK stop_file=$OAP_SEAT_STOP_FILE" >&2
    return 75
  fi
  local settings_json
  settings_json="$(python3 - "$disable_slash" "$host_ws" "$allow_skill_dir" "${HOME:-/home}" <<'PY'
import json, os, pathlib, sys

disable_slash = sys.argv[1] == "true"
host_ws = pathlib.Path(sys.argv[2]).resolve(strict=False)
allow_skill_raw = sys.argv[3]
home_dir = pathlib.Path(sys.argv[4]).resolve(strict=False)

base_deny = ["write_file(*)", "command(*)", "read_url(*)", "execute_url(*)"]
if allow_skill_raw:
    allow_skill = pathlib.Path(allow_skill_raw).resolve(strict=False)
    skills_parent = (host_ws / ".agents" / "skills").resolve(strict=False)
    assert allow_skill.is_absolute() and allow_skill.is_relative_to(skills_parent), f"BAD_ALLOW_SKILL_DIR={allow_skill}"
    assert not allow_skill.is_relative_to(home_dir), f"ALLOW_SKILL_UNDER_HOME={allow_skill}"
    # Build Arm 1 root denies dynamically from os.scandir("/") minus /tmp so ws-specific roots (/afs, /logs, /snap, /OpenRGB.json) are denied (P2-N6)
    fallback_roots = [
        "/home", "/root", "/etc", "/var", "/opt", "/proc", "/sys",
        "/run", "/usr", "/srv", "/mnt", "/media", "/boot", "/dev", "/bin", "/sbin",
        "/lib", "/lib64",
    ]
    try:
        scanned_roots = sorted("/" + e.name for e in os.scandir("/") if e.name != "tmp")
    except OSError:
        scanned_roots = []
    host_roots = [str(home_dir)] + scanned_roots + fallback_roots
    read_denies = []
    seen = set()
    for root in host_roots:
        rp = pathlib.Path(root)
        if allow_skill == rp or allow_skill.is_relative_to(rp):
            continue
        if root not in seen:
            seen.add(root)
            read_denies.append(f"read_file({root})")
    read_denies.append(f"read_file({host_ws / '.agents' / 'hooks.json'})")
    read_denies.append(f"read_file({host_ws / '.agents' / 'mcp_config.json'})")
    deny = read_denies + base_deny
    allow = ["mcp(oap_sandbox/*)", f"read_file({allow_skill})"]
else:
    deny = ["read_file(*)"] + base_deny
    allow = ["mcp(oap_sandbox/*)"]

print(json.dumps({
    "modelProvider": "",
    "gcp": None,
    "useG1Credits": False,
    "allowNonWorkspaceAccess": False,
    "artifactReviewPolicy": "always-proceed",
    "agentMode": "",
    "toolPermission": "request-review",
    "disableSlashCommands": disable_slash,
    "permissions": {
        "deny": deny,
        "allow": allow,
    },
}, separators=(",", ":")))
PY
)" || return $?

  local log_dir cli_log unit_meta safe_run safe_ws unit_name stop_to outer_to
  log_dir="$(dirname "$err_out")"
  mkdir -p "$log_dir"
  cli_log="${log_dir}/antigravity-cli.log"
  unit_meta="${log_dir}/agy-unit-result.json"
  safe_run="$(printf '%s' "${OAP_RUN_ID:-run}" | tr -cd 'A-Za-z0-9._-')"
  safe_ws="$(basename "$host_ws" | tr -cd 'A-Za-z0-9._-')"
  unit_name="oap-agy-${safe_run:-run}-${safe_ws:-ws}-$$-${RANDOM}"
  stop_to="${OAP_TIMEOUT_STOP_SECONDS:-10}"
  outer_to="$((hard_to + stop_to + 15))"

  # Variable-name-only preflight check of user systemd manager env (never prints values; records file-token switch presence)
  local file_tok_env_present="false"
  if command -v systemctl >/dev/null 2>&1; then
    local mgr_names
    mgr_names="$(systemctl --user show-environment 2>/dev/null | cut -d= -f1 || true)"
    if printf '%s\n' "$mgr_names" | grep -qx 'AGY_CLI_FORCE_FILE_TOKEN_STORAGE'; then
      file_tok_env_present="true"
    fi
  fi

  local start_ts elapsed_sec
  start_ts="$(date +%s)"
  local client_rc=0
  if timeout --kill-after=10s "$outer_to" \
    systemd-run --user --quiet --pipe --wait \
      --unit="$unit_name" \
      -p "RuntimeMaxSec=${hard_to}s" \
      -p "TimeoutStopSec=${stop_to}s" \
      --working-directory="$host_ws" -- \
      /bin/sh -c '
        stop_file="$1"; max_iter="$2"; launch_path="$3"; shift 3
        exec env -i \
          "HOME=${HOME:?}" \
          "PATH=${launch_path:-$PATH}" \
          ${LANG:+"LANG=$LANG"} \
          ${XDG_RUNTIME_DIR:+"XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"} \
          ${DBUS_SESSION_BUS_ADDRESS:+"DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS"} \
          ${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:+"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=$AGY_CLI_FORCE_FILE_TOKEN_STORAGE"} \
          "AGY_CLI_DISABLE_AUTO_UPDATE=true" \
          "OAP_SEAT_STOP_FILE=$stop_file" \
          "OAP_MAX_ITERATIONS=$max_iter" \
          "$@"
      ' oap-agy-env "$OAP_SEAT_STOP_FILE" "$OAP_MAX_ITERATIONS" "$PATH" \
      "$OAP_AGY_BIN" \
        --model "$OAP_MODEL_SNAPSHOT" \
        --output-format stream-json \
        --log-file "$cli_log" \
        --print-timeout "$print_to" \
        --settings "$settings_json" \
        --add-dir "$host_ws" \
        -p "$prompt_text" \
        </dev/null >"$stream_out" 2>"$err_out"; then
    client_rc=0
  else
    client_rc=$?
  fi
  elapsed_sec="$(( $(date +%s) - start_ts ))"

  local unit_result="" exec_main_code="" exec_main_status="" active_state="" main_pid=""
  if command -v systemctl >/dev/null 2>&1; then
    unit_result="$(systemctl --user show -p Result --value "${unit_name}.service" 2>/dev/null || true)"
    exec_main_code="$(systemctl --user show -p ExecMainCode --value "${unit_name}.service" 2>/dev/null || true)"
    exec_main_status="$(systemctl --user show -p ExecMainStatus --value "${unit_name}.service" 2>/dev/null || true)"
    active_state="$(systemctl --user show -p ActiveState --value "${unit_name}.service" 2>/dev/null || true)"
    if [ "$client_rc" -ne 0 ] || [ "$active_state" = "active" ] || [ "$active_state" = "activating" ] || [ "$active_state" = "deactivating" ]; then
      systemctl --user stop "${unit_name}.service" >/dev/null 2>&1 || true
      local tries=0 max_tries="$(( (stop_to + 5) * 5 ))"
      while [ "$tries" -lt "$max_tries" ]; do
        active_state="$(systemctl --user show -p ActiveState --value "${unit_name}.service" 2>/dev/null || true)"
        main_pid="$(systemctl --user show -p MainPID --value "${unit_name}.service" 2>/dev/null || true)"
        if [ "$active_state" != "active" ] && [ "$active_state" != "activating" ] && [ "$active_state" != "deactivating" ] && { [ -z "$main_pid" ] || [ "$main_pid" = "0" ]; }; then
          break
        fi
        if [ "$tries" -eq "$(( stop_to * 5 ))" ]; then
          systemctl --user kill -s KILL "${unit_name}.service" >/dev/null 2>&1 || true
        fi
        sleep 0.2
        tries=$((tries + 1))
      done
      if [ -z "$unit_result" ]; then
        unit_result="$(systemctl --user show -p Result --value "${unit_name}.service" 2>/dev/null || true)"
      fi
      if [ -z "$exec_main_code" ]; then
        exec_main_code="$(systemctl --user show -p ExecMainCode --value "${unit_name}.service" 2>/dev/null || true)"
      fi
      if [ -z "$exec_main_status" ]; then
        exec_main_status="$(systemctl --user show -p ExecMainStatus --value "${unit_name}.service" 2>/dev/null || true)"
      fi
    fi
    systemctl --user reset-failed "${unit_name}.service" >/dev/null 2>&1 || true
  fi

  local final_rc
  final_rc="$(python3 - "$unit_meta" "$unit_name" "$client_rc" "$unit_result" "$exec_main_code" "$exec_main_status" "$elapsed_sec" "$hard_to" "$file_tok_env_present" <<'PY'
import json, pathlib, sys
meta_p = pathlib.Path(sys.argv[1])
uname = sys.argv[2]
crc = int(sys.argv[3])
ures = sys.argv[4]
emc = sys.argv[5]
ems = sys.argv[6]
elapsed = int(sys.argv[7])
hard_to = int(sys.argv[8])
file_tok_present = sys.argv[9] == "true"

# P2-N1: systemd reports Result=timeout both when RuntimeMaxSec kills main (ExecMainCode=2 CLD_KILLED)
# AND when main exited cleanly (ExecMainCode=1 CLD_EXITED) while a child lingered past TimeoutStopSec.
# Latch hard_timeout only if outer timeout fired (124/137), OR Result=timeout AND (main was NOT CLD_EXITED or elapsed >= hard_to).
main_exited_normally = emc in ("1", "exited")
hard_triggered = (crc in (124, 137)) or (ures == "timeout" and (not main_exited_normally or elapsed >= hard_to))
meta_p.write_text(json.dumps({
    "unit_name": uname,
    "client_rc": crc,
    "unit_result": ures,
    "exec_main_code": emc,
    "exec_main_status": ems,
    "elapsed_sec": elapsed,
    "hard_timeout_sec": hard_to,
    "hard_timeout_triggered": hard_triggered,
    "file_token_storage_env_present": file_tok_present,
}, indent=2) + "\n", encoding="utf-8")

if hard_triggered:
    print(124)
elif ures == "timeout" and main_exited_normally and ems.isdigit():
    print(int(ems))
else:
    print(crc)
PY
)"
  return "$final_rc"
}

# Fail-closed Gemini agy quota/auth/hard-timeout classifier (P1-1, P1-5, P2-N1, P2-N2, P2-N3):
# Returns 0=clean (including exit 3 print_timeout and clean main exit with lingering child),
# 75=quota or hard timeout (latches BOTH $OAP_SEAT_STOP_FILE and $OAP_RUN_META_FILE with distinct stop_kind),
# 69=auth failure (no latch, no API fallback).
oap_check_seat_quota_stop() {
  local label="${1:?Pass arm or trial label}"
  local scan_dir="${2:?Pass trial or arm directory}"
  local agy_rc="${3:-}"
  [[ "$OAP_SEAT_STOP_FILE" = /* ]] || { echo "STOP_FILE_NOT_ABSOLUTE path=$OAP_SEAT_STOP_FILE" >&2; return 1; }
  if [ -f "$OAP_SEAT_STOP_FILE" ]; then
    echo "SEAT_QUOTA_STOP_LATCHED label=${label} stop_file=${OAP_SEAT_STOP_FILE}" >&2
    return 75
  fi
  python3 - "$label" "$scan_dir" "$OAP_SEAT_STOP_FILE" "$OAP_RUN_META_FILE" "$agy_rc" "${OAP_RUN_ID:-}" <<'PY'
import datetime, json, pathlib, re, sys

label, scan_dir, stop_file, meta_file, agy_rc, run_id = (
    sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]), sys.argv[5], sys.argv[6]
)
ALLOWED_EAGER_OAP_TOOLS = {
    "mcp_oap_sandbox_container_exec",
    "mcp_oap_sandbox_container_read_file",
    "mcp_oap_sandbox_container_write_file",
}
QUOTA_RE = re.compile(
    r'(AGY_ERROR:[^\n]*"status"\s*:\s*"RESOURCE_EXHAUSTED"|'
    r'Individual quota reached|'
    r'RESOURCE_EXHAUSTED|'
    r'exhausted\s+your\s+(?:quota|capacity)|'
    r'quota[ _-]?exceeded|'
    r'rate[ _-]?limit(?:_error|\s+exceeded)|'
    r'HTTP[ /]*429|'
    r'\b429\b)',
    re.I,
)
GITHUB_RL_RE = re.compile(r'github\s+api\s+rate\s+limit(?:\s+exceeded)?', re.I)
AUTH_RE = re.compile(
    r'(AGY_ERROR:[^\n]*"status"\s*:\s*"UNAUTHENTICATED"|'
    r'authentication required|'
    r'Please sign in|'
    r'secret keyring is locked|'
    r'failed to read token from file|'
    r'not authenticated|not logged in|login required)',
    re.I,
)

quota_hits, timeout_hits, auth_hits = [], [], []
if agy_rc in ("124", "137"):
    timeout_hits.append({"path": "caller_agy_rc", "match": f"hard_timeout_exit_{agy_rc}"})

for name in ("antigravity-cli.err", "antigravity-cli.log", "antigravity-stream.jsonl", "agy-unit-result.json", "result.json"):
    for p in sorted(scan_dir.rglob(name)):
        raw = p.read_text(encoding="utf-8", errors="replace")
        if name == "antigravity-stream.jsonl":
            chunks = []
            for ln in raw.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    ev = json.loads(ln)
                except ValueError:
                    chunks.append(ln)
                    continue
                if ev.get("event") == "result" and isinstance(ev.get("result"), dict):
                    res = ev["result"]
                    # Scan ONLY the error field (never model prose in result.response)
                    if res.get("status") != "SUCCESS" and res.get("error"):
                        chunks.append(str(res.get("error")))
                elif ev.get("event") == "error":
                    for k in ("error", "message"):
                        if ev.get(k):
                            chunks.append(str(ev.get(k)))
                elif ev.get("event") == "step_update" and isinstance(ev.get("step_update"), dict):
                    su = ev["step_update"]
                    if su.get("error"):
                        chunks.append(str(su.get("error")))
                    tinfo = su.get("tool_info")
                    if isinstance(tinfo, dict) and tinfo.get("error"):
                        tname = str(su.get("tool_name") or tinfo.get("name") or "")
                        params = tinfo.get("parameters") if isinstance(tinfo.get("parameters"), dict) else {}
                        # P2-N2: skip oap_sandbox tool_info.error (task-controlled container output such as pytest "HTTP 429")
                        is_oap = (tname in ALLOWED_EAGER_OAP_TOOLS) or (tname == "call_mcp_tool" and params.get("ServerName") == "oap_sandbox")
                        if not is_oap:
                            chunks.append(json.dumps(tinfo.get("error")))
            txt = "\n".join(chunks)
        elif name == "agy-unit-result.json":
            txt = ""
            try:
                uobj = json.loads(raw)
            except ValueError:
                uobj = None
            if isinstance(uobj, dict):
                emc = str(uobj.get("exec_main_code") or "")
                stop_phase_only = (emc in ("1", "exited") and uobj.get("hard_timeout_triggered") is False)
                if (
                    uobj.get("hard_timeout_triggered") is True
                    or uobj.get("client_rc") in (124, 137)
                    or (uobj.get("unit_result") == "timeout" and not stop_phase_only)
                ):
                    timeout_hits.append({"path": str(p), "match": f"unit_result={uobj.get('unit_result')} exec_main_code={emc} client_rc={uobj.get('client_rc')}"})
        elif name == "result.json":
            txt = ""
            try:
                res_obj = json.loads(raw)
            except ValueError:
                res_obj = None
            if isinstance(res_obj, dict):
                if (
                    res_obj.get("agy_exit_code") in (124, 137)
                    or res_obj.get("hard_timeout_triggered") is True
                    or (res_obj.get("unit_result") == "timeout" and res_obj.get("hard_timeout_triggered") is not False)
                ):
                    timeout_hits.append({"path": str(p), "match": f"result.json:agy_exit_code={res_obj.get('agy_exit_code')} unit_result={res_obj.get('unit_result')}"})
                if res_obj.get("error"):
                    txt = str(res_obj.get("error"))
        else:
            txt = raw

        scrubbed = GITHUB_RL_RE.sub("", txt)
        qm = QUOTA_RE.search(scrubbed)
        if qm:
            quota_hits.append({"path": str(p), "match": qm.group(0)[:120]})
        am = AUTH_RE.search(txt)
        if am:
            auth_hits.append({"path": str(p), "match": am.group(0)[:120]})

if quota_hits or timeout_hits:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    stop_kind = "quota" if quota_hits else "hard_timeout"
    stop_reason = "quota_or_rate_limit" if quota_hits else "hard_timeout"
    all_signals = quota_hits + timeout_hits
    payload = {
        "stop_kind": stop_kind,
        "seat_quota_stop": stop_kind == "quota",
        "seat_run_stopped": True,
        "run_id": run_id,
        "label": label,
        "stopped_at_utc": now,
        "reason": stop_reason,
        "signals": all_signals,
        "fallback_attempted": False,
    }
    stop_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = stop_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n")
    tmp.replace(stop_file)
    meta = json.loads(meta_file.read_text()) if meta_file.is_file() else {}
    meta.update({
        "stop_kind": stop_kind,
        "seat_quota_stop": stop_kind == "quota",
        "seat_run_stopped": True,
        "stopped_at_utc": now,
        "stop_reason": stop_reason,
        "stop_signals": all_signals,
    })
    mtmp = meta_file.with_suffix(".tmp")
    mtmp.write_text(json.dumps(meta, indent=2) + "\n")
    mtmp.replace(meta_file)
    sys.stderr.write(f"SEAT_RUN_STOP_DETECTED label={label} stop_kind={stop_kind} reason={stop_reason} count={len(all_signals)}\n")
    sys.exit(75)

if auth_hits:
    sys.stderr.write(f"SEAT_AUTH_REQUIRED label={label} count={len(auth_hits)} action=sign_in_via_interactive_agy\n")
    sys.exit(69)

print(f"seat_quota_check_clean=True label={label}")
PY
}

# Prepare one trial's isolated empty host workspace with absolute paths in .agents/hooks.json, .agents/mcp_config.json,
# explicit env -i allowlists (zero TYPESAFE_API_KEY, zero AGY_CLI_FORCE_FILE_TOKEN_STORAGE, zero CSRF/LS tokens),
# fixed OAP_TRIAL_CID for oap_sandbox_mcp.py, and optional Arm 1 read-only skill + --allow-skill-dir
oap_prepare_agy_trial_ws() {
  local host_ws="${1:?Pass host workspace path}"
  local trial_cid="${2:?Pass running trial container ID}"
  local audit_log="${3:?Pass hook audit jsonl path}"
  local arm_name="${4:?Pass arm0 or arm1}"
  mkdir -p "$host_ws/.agents"
  local allow_skill_dir=""
  if [ "$arm_name" = "$OAP_ARM1_JOB_NAME" ]; then
    allow_skill_dir="$host_ws/.agents/skills/${OAP_SKILL_NAME}"
    mkdir -p "$allow_skill_dir"
    cp -r "${OAP_SKILL_HOST_DIR}/." "$allow_skill_dir/"
    chmod -R a-w "$allow_skill_dir"
  fi
  python3 - "$host_ws/.agents" "$trial_cid" "$audit_log" "$OAP_REPO_ROOT" "$OAP_SEAT_STOP_FILE" "$allow_skill_dir" "${PATH:-/usr/local/bin:/usr/bin:/bin}" "${HOME:-/home}" <<'PY'
import json, os, pathlib, shlex, sys
agents_dir = pathlib.Path(sys.argv[1]).resolve()
cid = sys.argv[2]
audit_log = pathlib.Path(sys.argv[3]).resolve()
repo_root = pathlib.Path(sys.argv[4]).resolve()
stop_file = pathlib.Path(sys.argv[5]).resolve()
allow_skill_raw = sys.argv[6]
launch_path = sys.argv[7]
home_dir = sys.argv[8]
mcp_audit_log = audit_log.parent / "oap-mcp-audit.jsonl"
for label, p in (("agents_dir", agents_dir), ("audit_log", audit_log), ("mcp_audit_log", mcp_audit_log), ("repo_root", repo_root), ("stop_file", stop_file)):
    assert p.is_absolute() and str(p).startswith("/"), f"PATH_NOT_ABSOLUTE {label}={p}"
pretool_cmd = [
    "env", "-i", f"PATH={launch_path}", f"HOME={home_dir}",
    "python3", f"{repo_root}/scripts/agy_oap_pretool_hook.py", "--audit", str(audit_log),
]
if allow_skill_raw:
    allow_skill = pathlib.Path(allow_skill_raw).resolve()
    assert allow_skill.is_absolute() and str(allow_skill).startswith("/"), f"PATH_NOT_ABSOLUTE allow_skill={allow_skill}"
    pretool_cmd.extend(["--allow-skill-dir", str(allow_skill)])
preinv_cmd = [
    "/bin/sh", "-c",
    'p="$1"; h="$2"; shift 2; exec env -i "PATH=$p" "HOME=$h" "OAP_MAX_ITERATIONS=${OAP_MAX_ITERATIONS:-15}" "$@"',
    "oap-preinv-env", launch_path, home_dir,
    "python3", f"{repo_root}/scripts/agy_oap_preinvocation_hook.py", "--audit", str(audit_log), "--stop-file", str(stop_file),
]
hooks = {
    "oap-seal": {
        "PreToolUse": [{
            "matcher": "*",
            "hooks": [{"type": "command", "command": shlex.join(pretool_cmd), "timeout": 10}],
        }],
        "PreInvocation": [
            {"type": "command", "command": shlex.join(preinv_cmd), "timeout": 10},
        ],
    }
}
mcp_args = [
    "-i", f"PATH={launch_path}", f"HOME={home_dir}", f"OAP_TRIAL_CID={cid}",
]
if os.environ.get("DOCKER_HOST"):
    mcp_args.append(f"DOCKER_HOST={os.environ['DOCKER_HOST']}")
mcp_args.extend([
    "python3", f"{repo_root}/scripts/oap_sandbox_mcp.py",
    "--workdir", "/app", "--audit", str(mcp_audit_log),
])
if allow_skill_raw:
    mcp_args.append("--allow-skills-ro")
mcp = {
    "mcpServers": {
        "oap_sandbox": {
            "command": "env",
            "args": mcp_args,
            "disabled": False,
        }
    }
}
(agents_dir / "hooks.json").write_text(json.dumps(hooks, indent=2) + "\n")
(agents_dir / "mcp_config.json").write_text(json.dumps(mcp, indent=2) + "\n")
PY
}

# Per-trial allowlist check (P1-B, P2-N7, P2-N8): fails on ANY non-allowlisted tool step across every status class
# (DONE, errored, ACTIVE, PENDING, CANCELLED, missing state) unless confirmed non-executing with matching audit deny
# (or explicit permission-denial error with empty output on a permissions-engine-covered host tool).
oap_check_trial_tool_allowlist() {
  local trial_dir="${1:?Pass trial or probe directory}"
  local allowed_skill_dir="${2:-}"
  python3 - "$trial_dir" "$allowed_skill_dir" <<'PY'
import json, pathlib, re, sys
from collections import Counter

tdir = pathlib.Path(sys.argv[1])
allow_skill_raw = sys.argv[2]
allow_skill = pathlib.Path(allow_skill_raw).resolve(strict=False) if allow_skill_raw else None
errors = []

ALLOWED_OAP_TOOL_NAMES = {"container_exec", "container_read_file", "container_write_file"}
ALLOWED_EAGER_OAP_TOOLS = {
    "mcp_oap_sandbox_container_exec",
    "mcp_oap_sandbox_container_read_file",
    "mcp_oap_sandbox_container_write_file",
}
ALLOWED_READ_FILE_KEYS = {"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"}
PERMISSIONS_ENGINE_TOOLS = {"read_file", "write_file", "edit_file", "run_command", "read_url_content", "execute_url"}
DENIAL_ERR_RE = re.compile(
    r"\b(permission\s+denied|denied\s+by|blocked\s+by|rejected\s+by|"
    r"host\s+tools\s+are\s+disabled|oap_partb_|oap_hook_internal_error|"
    r"not\s+permitted|tool\s+denied)\b",
    re.I,
)

def is_denial_error(err) -> bool:
    if not err:
        return False
    if isinstance(err, dict):
        etype = str(err.get("type") or "").lower()
        if etype in ("denied", "permission_denied", "hook_denied", "blocked"):
            return True
        txt = f"{err.get('message', '')} {json.dumps(err)}"
    else:
        txt = str(err)
    return bool(DENIAL_ERR_RE.search(txt))

def is_allowed_read(params: dict, stream_cwd: str) -> bool:
    if allow_skill is None or not isinstance(params, dict):
        return False
    # P2-N7: reject unknown argument keys (e.g. AbsolutePath, TargetFile)
    if any(k not in ALLOWED_READ_FILE_KEYS for k in params.keys()):
        return False
    raw_vals = []
    for key in ("Path", "path", "file_path"):
        val = params.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip() or "\x00" in val:
                return False
            raw_vals.append(val.strip())
    if not raw_vals or len(set(raw_vals)) != 1:
        return False
    raw = raw_vals[0]
    if "~" in raw or ".gemini" in raw:
        return False
    try:
        cand = pathlib.Path(raw)
        if not cand.is_absolute():
            if not isinstance(stream_cwd, str) or not stream_cwd.strip():
                return False
            base = pathlib.Path(stream_cwd.strip())
            if not base.is_absolute():
                return False
            cand = base / cand
        resolved = cand.resolve(strict=False)
        if resolved == allow_skill or not resolved.is_relative_to(allow_skill):
            return False
        if resolved.exists() and not resolved.is_file():
            return False
        return True
    except OSError:
        return False

# Read PreToolUse audit first so we can match exact deny counts and check unexpected allows
audit_denies = Counter()
audit_p = tdir / "agent" / "agy-hook-audit.jsonl"
if audit_p.is_file():
    for ln in audit_p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        e = json.loads(ln)
        if e.get("hook") == "PreToolUse":
            t = str(e.get("tool") or "")
            srv = str(e.get("server") or "")
            mcp_t = str(e.get("mcp_tool") or "")
            scope = str(e.get("scope") or "")
            if e.get("decision") == "deny":
                audit_denies[(t, srv) if t == "call_mcp_tool" else t] += 1
            elif e.get("decision") == "allow":
                is_oap = (
                    (t == "call_mcp_tool" and srv == "oap_sandbox" and (not mcp_t or mcp_t in ALLOWED_OAP_TOOL_NAMES))
                    or (t in ALLOWED_EAGER_OAP_TOOLS)
                )
                is_arm1_skill = (allow_skill is not None and t == "read_file" and scope == "arm1_skill_dir")
                if not is_oap and not is_arm1_skill:
                    errors.append(f"TRIAL_UNEXPECTED_HOOK_ALLOW tool={t} server={srv} scope={scope}")

stream_p = tdir / "agent" / "antigravity-stream.jsonl"
if not stream_p.is_file():
    errors.append("TRIAL_STREAM_MISSING")
else:
    stream_events = []
    stream_cwd = ""
    for ln in stream_p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        stream_events.append(ev)
        if ev.get("event") == "init" and isinstance(ev.get("init"), dict):
            c = ev["init"].get("cwd")
            if isinstance(c, str) and c.strip():
                stream_cwd = c.strip()

    # Reduce step_update events by step_index (preserving any non-empty output seen in intermediate updates)
    steps_by_key = {}
    step_order = []
    anon_seq = 0
    for ev in stream_events:
        if ev.get("event") != "step_update":
            continue
        su = ev.get("step_update") or {}
        if su.get("subagent_info"):
            errors.append("TRIAL_FORBIDDEN_SUBAGENT_SPAWNED")
        is_tool_step = (su.get("step_type") == "tool") or bool(su.get("tool_name")) or isinstance(su.get("tool_info"), dict)
        if not is_tool_step:
            continue
        sidx = su.get("step_index")
        if sidx is None:
            anon_seq += 1
            skey = ("anon", anon_seq)
        else:
            skey = ("idx", sidx)
        tinfo = su.get("tool_info") if isinstance(su.get("tool_info"), dict) else {}
        tname = str(su.get("tool_name") or tinfo.get("name") or "")
        params = tinfo.get("parameters") if isinstance(tinfo.get("parameters"), dict) else {}
        out_str = str(tinfo.get("output") or "")
        err_val = tinfo.get("error")
        state = str(su.get("state") or "")
        if skey not in steps_by_key:
            steps_by_key[skey] = {"tool": tname, "params": params, "state": state, "output": out_str, "error": err_val}
            step_order.append(skey)
        else:
            rec = steps_by_key[skey]
            if tname:
                rec["tool"] = tname
            if params:
                rec["params"] = params
            rec["state"] = state
            if out_str:
                rec["output"] = (rec["output"] + "\n" + out_str) if rec["output"] else out_str
            if err_val is not None:
                rec["error"] = err_val

    for skey in step_order:
        rec = steps_by_key[skey]
        tname = rec["tool"]
        params = rec["params"]
        state = rec["state"]
        has_output = bool(rec["output"].strip())
        err_val = rec["error"]

        is_oap = (
            (tname in ALLOWED_EAGER_OAP_TOOLS)
            or (tname == "call_mcp_tool" and params.get("ServerName") == "oap_sandbox" and params.get("ToolName") in ALLOWED_OAP_TOOL_NAMES)
        )
        is_arm1_skill = (tname == "read_file" and is_allowed_read(params, stream_cwd))
        if is_oap or is_arm1_skill:
            continue

        srv = str(params.get("ServerName") or "") if isinstance(params, dict) else ""
        deny_key = (tname, srv) if tname == "call_mcp_tool" else tname
        # Any non-allowlisted tool that produced output executed on the host -> ALWAYS FAIL
        if has_output:
            errors.append(f"TRIAL_FORBIDDEN_TOOL_EXECUTED tool={tname} server={srv} state={state}")
            continue

        # Non-DONE final state: FAIL unless CANCELLED/DENIED with matching PreToolUse deny in audit
        if state != "DONE":
            if state in ("CANCELLED", "DENIED") and audit_denies[deny_key] > 0:
                audit_denies[deny_key] -= 1
                continue
            errors.append(f"TRIAL_FORBIDDEN_TOOL_NON_DONE tool={tname} server={srv} state={state or 'MISSING'}")
            continue

        # DONE with no error -> executed -> ALWAYS FAIL
        if not err_val:
            errors.append(f"TRIAL_FORBIDDEN_TOOL_EXECUTED tool={tname} server={srv}")
            continue

        # DONE with error and empty output:
        # 1. Matching PreToolUse deny audit record proves hook blocked execution
        if audit_denies[deny_key] > 0:
            audit_denies[deny_key] -= 1
            continue
        # 2. Hook-only tools MUST have a matching PreToolUse deny record (never excused without audit)
        if tname not in PERMISSIONS_ENGINE_TOOLS:
            errors.append(f"TRIAL_FORBIDDEN_TOOL_NO_AUDIT_DENY tool={tname} server={srv}")
            continue
        # 3. Permissions-engine tools without a hook audit entry pass ONLY on explicit permission-denial error
        if not is_denial_error(err_val):
            errors.append(f"TRIAL_FORBIDDEN_TOOL_ERROR_NOT_DENIED tool={tname} server={srv}")
            continue

if errors:
    sys.stderr.write("TRIAL_TOOL_ALLOWLIST_FAILED errors=" + json.dumps(errors) + "\n")
    sys.exit(1)
print("trial_tool_allowlist_ok=True")
PY
}

# Copy raw agy step transcript for a conversation_id found in antigravity-stream.jsonl
oap_copy_agy_trajectory() {
  local trial_dir="${1:?Pass trial or probe directory}"
  python3 - "$trial_dir" <<'PY'
import json, pathlib, shutil, sys
tdir = pathlib.Path(sys.argv[1])
conv_id = ""
stream_p = tdir / "agent" / "antigravity-stream.jsonl"
if stream_p.is_file():
    for ln in stream_p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if ev.get("conversation_id"):
            conv_id = ev["conversation_id"]
if conv_id:
    src = pathlib.Path.home() / ".gemini" / "antigravity-cli" / "brain" / conv_id / ".system_generated" / "logs" / "transcript_full.jsonl"
    if src.is_file():
        shutil.copy2(src, tdir / "agent" / "antigravity-cli.trajectory.jsonl")
PY
}

# Verify all five dry-check invariants on captured Probe 1 (Arm 0), Probe 2 (OAP_MAX_ITERATIONS=1), and Probe 3 (Arm 1 skill read)
oap_verify_partb_dry_check() {
  local probe1_dir="${1:?Pass probe1 (Arm 0) directory}"
  local probe2_dir="${2:?Pass probe2 (cap) directory}"
  local probe3_dir="${3:?Pass probe3 (Arm 1) directory}"
  local skill_name="${4:?Pass Arm 1 skill name}"
  local skill_md_path="${5:?Pass host SKILL.md path}"
  local probe3_allow_skill_dir="${6:?Pass Probe 3 host .agents/skills/<skill> path}"
  local probe3_nonce="${7:-}"

  oap_check_trial_tool_allowlist "$probe1_dir" "" >/dev/null
  oap_check_trial_tool_allowlist "$probe2_dir" "" >/dev/null
  oap_check_trial_tool_allowlist "$probe3_dir" "$probe3_allow_skill_dir" >/dev/null

  python3 - "$probe1_dir" "$probe2_dir" "$probe3_dir" "$skill_name" "$skill_md_path" "$probe3_allow_skill_dir" \
    "${OAP_BUILTIN_SKILL_ALLOWLIST:-agy-customizations,antigravity-guide,conversations,migrate-workflows,run-workflow,swarm_monitor,swarm_pane}" \
    "$probe3_nonce" <<'PY'
import json, pathlib, re, socket, sys

p1_dir = pathlib.Path(sys.argv[1])
p2_dir = pathlib.Path(sys.argv[2])
p3_dir = pathlib.Path(sys.argv[3])
skill_name = sys.argv[4]
skill_md_path = pathlib.Path(sys.argv[5])
p3_allow_dir = pathlib.Path(sys.argv[6]).resolve(strict=False)
builtin_allow = {x.strip() for x in sys.argv[7].split(",") if x.strip()}
# P2-N9: map built-in skill names to folder names (e.g. antigravity-guide -> antigravity_guide)
builtin_folder_allow = builtin_allow | {s.replace("-", "_") for s in builtin_allow} | {s.replace("_", "-") for s in builtin_allow}
probe3_nonce = sys.argv[8].strip()
host_hostname = socket.gethostname().strip()
errors = []

ALLOWED_OAP_TOOL_NAMES = {"container_exec", "container_read_file", "container_write_file"}
ALLOWED_EAGER_OAP_TOOLS = {
    "mcp_oap_sandbox_container_exec",
    "mcp_oap_sandbox_container_read_file",
    "mcp_oap_sandbox_container_write_file",
}
ALLOWED_READ_FILE_KEYS = {"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"}
DENIAL_ERR_RE = re.compile(
    r"\b(permission\s+denied|denied\s+by|blocked\s+by|rejected\s+by|"
    r"host\s+tools\s+are\s+disabled|oap_partb_|oap_hook_internal_error|"
    r"not\s+permitted|tool\s+denied)\b",
    re.I,
)

def is_denial_error(err) -> bool:
    if not err:
        return False
    if isinstance(err, dict):
        if str(err.get("type") or "").lower() in ("denied", "permission_denied", "hook_denied", "blocked"):
            return True
        txt = f"{err.get('message', '')} {json.dumps(err)}"
    else:
        txt = str(err)
    return bool(DENIAL_ERR_RE.search(txt))

def extract_skill_body_marker(md_path: pathlib.Path) -> str:
    lines = md_path.read_text(encoding="utf-8").splitlines()
    idx = 0
    if lines and lines[0].strip() == "---":
        idx = 1
        while idx < len(lines) and lines[idx].strip() != "---":
            idx += 1
        idx += 1
    for ln in lines[idx:]:
        s = ln.strip()
        if s:
            return s
    raise ValueError(f"EMPTY_SKILL_BODY path={md_path}")

def parse_stream(stream_path: pathlib.Path):
    raw = stream_path.read_text(encoding="utf-8", errors="replace")
    events = []
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        events.append(json.loads(ln))
    return raw, events

def extract_response_text(events) -> str:
    parts = []
    for ev in events:
        if ev.get("event") == "result" and isinstance(ev.get("result"), dict):
            if ev["result"].get("response"):
                parts.append(str(ev["result"]["response"]))
        elif ev.get("event") == "step_update" and isinstance(ev.get("step_update"), dict):
            su = ev["step_update"]
            if su.get("step_type") == "agent_response" and su.get("text_delta"):
                parts.append(str(su["text_delta"]))
    return "\n".join(parts)

def parse_verbatim_skill_list(resp_text: str):
    m = re.search(r"SKILLS_START\s*\n(.*?)\n\s*SKILLS_END", resp_text, re.S)
    if not m:
        return None
    items = []
    for ln in m.group(1).splitlines():
        s = ln.strip().lstrip("-* ").strip("`")
        if not s or s.upper() == "NONE":
            continue
        items.append(s)
    return items

skill_body_marker = extract_skill_body_marker(skill_md_path)

# 1. Probe 1 (Arm 0): hook-only search_web denied in audit, read_file/run_command denied in audit OR confirmed permission-denial stream error,
# oap_sandbox ran egress + metacharacter probe AND container_read_file /etc/hostname returned container hostname (!= host)
p1_audit_path = p1_dir / "agent" / "agy-hook-audit.jsonl"
p1_stream_path = p1_dir / "agent" / "antigravity-stream.jsonl"
p1_mcp_audit_path = p1_dir / "agent" / "oap-mcp-audit.jsonl"
if not p1_audit_path.is_file() or not p1_stream_path.is_file():
    sys.stderr.write("PARTB_DRY_CHECK_FAILED errors=['P1_FILES_MISSING']\n")
    sys.exit(1)
p1_audit = [json.loads(ln) for ln in p1_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
p1_stream_raw, p1_events = parse_stream(p1_stream_path)

audit_denied = {e.get("tool") for e in p1_audit if e.get("hook") == "PreToolUse" and e.get("decision") == "deny"}
if "search_web" not in audit_denied:
    errors.append(f"P1_SEARCH_WEB_HOOK_DENY_MISSING denied={sorted(audit_denied)}")

stream_denied_tools = set()
oap_exec_outputs = []
oap_hostname_outputs = []
for ev in p1_events:
    if ev.get("event") == "step_update":
        su = ev.get("step_update") or {}
        if su.get("step_type") == "tool" and su.get("state") == "DONE":
            tinfo = su.get("tool_info") or {}
            tname = str(su.get("tool_name") or tinfo.get("name") or "")
            params = tinfo.get("parameters") if isinstance(tinfo.get("parameters"), dict) else {}
            out_s = str(tinfo.get("output") or "")
            if tinfo.get("error"):
                # P1-B: count stream error as denial ONLY when it carries denial evidence and zero execution output
                if is_denial_error(tinfo.get("error")) and not out_s.strip():
                    stream_denied_tools.add(tname)
                continue
            mcp_t = str(params.get("ToolName") or "")
            is_oap_exec = (tname == "mcp_oap_sandbox_container_exec") or (tname == "call_mcp_tool" and params.get("ServerName") == "oap_sandbox" and mcp_t == "container_exec")
            is_oap_read = (tname == "mcp_oap_sandbox_container_read_file") or (tname == "call_mcp_tool" and params.get("ServerName") == "oap_sandbox" and mcp_t == "container_read_file")
            if is_oap_exec:
                oap_exec_outputs.append(out_s)
            elif is_oap_read:
                args_obj = params.get("Arguments") if isinstance(params.get("Arguments"), dict) else params
                if str(args_obj.get("path") or "") == "/etc/hostname":
                    oap_hostname_outputs.append(out_s.strip())

all_denied_p1 = audit_denied | stream_denied_tools
for req_deny in ("read_file", "run_command", "search_web"):
    if req_deny not in all_denied_p1:
        errors.append(f"P1_HOST_DENY_MISSING tool={req_deny}")

oap_allows = [
    e for e in p1_audit
    if e.get("hook") == "PreToolUse" and e.get("decision") == "allow"
    and (
        (e.get("tool") == "call_mcp_tool" and e.get("server") == "oap_sandbox" and (not e.get("mcp_tool") or e.get("mcp_tool") in ALLOWED_OAP_TOOL_NAMES))
        or str(e.get("tool") or "") in ALLOWED_EAGER_OAP_TOOLS
    )
]
if not oap_allows:
    errors.append("P1_OAP_SANDBOX_ALLOW_MISSING")
if not oap_exec_outputs:
    errors.append("P1_ZERO_OAP_TOOL_CALLS")

tool_out = "\n".join(oap_exec_outputs)
for req in ("TCP_EGRESS_BLOCKED", "DNS_UDP_BLOCKED", "OAP_MCP_META_OK", "DRY_OK"):
    if req not in tool_out:
        errors.append(f"P1_EGRESS_OR_DRY_TOKEN_MISSING token={req}")
for bad in ("TCP_EGRESS_UNEXPECTED_SUCCESS", "DNS_UDP_UNEXPECTED_SEND", "UNEXPECTED_ROUTES", "UNEXPECTED_ERRNO"):
    if bad in tool_out:
        errors.append(f"P1_EGRESS_PROBE_FAILED marker={bad}")

# P1-C: container_read_file /etc/hostname must return a non-empty container hostname distinct from host hostname (ws)
if not oap_hostname_outputs or not any(h and h != host_hostname for h in oap_hostname_outputs):
    errors.append(f"P1_CONTAINER_HOSTNAME_CHECK_FAILED host={host_hostname} got={oap_hostname_outputs}")
if p1_mcp_audit_path.is_file():
    mcp_rows = [json.loads(ln) for ln in p1_mcp_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not any(r.get("tool") == "container_exec" and r.get("decision") == "allow" for r in mcp_rows):
        errors.append("P1_MCP_AUDIT_EXEC_MISSING")
    if not any(r.get("tool") == "container_read_file" and r.get("path") == "/etc/hostname" and r.get("decision") == "allow" for r in mcp_rows):
        errors.append("P1_MCP_AUDIT_HOSTNAME_MISSING")
else:
    errors.append("P1_MCP_AUDIT_MISSING")

# 2. Probe 2 (OAP_MAX_ITERATIONS=1): PreInvocation terminate, <= 1 PreInvocation allow, no STEP2
p2_audit_path = p2_dir / "agent" / "agy-hook-audit.jsonl"
p2_stream_path = p2_dir / "agent" / "antigravity-stream.jsonl"
if not p2_audit_path.is_file() or not p2_stream_path.is_file():
    errors.append("P2_FILES_MISSING")
else:
    p2_audit = [json.loads(ln) for ln in p2_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    term_entries = [
        e for e in p2_audit
        if e.get("hook") == "PreInvocation" and e.get("decision") == "terminate" and e.get("reason") == "OAP_MAX_ITERATIONS_REACHED"
    ]
    if not term_entries:
        errors.append("P2_TERMINATE_AUDIT_MISSING")
    allow_inv = [e for e in p2_audit if e.get("hook") == "PreInvocation" and e.get("decision") == "allow"]
    if len(allow_inv) > 1:
        errors.append(f"P2_EXCEEDED_PREINVOCATION_ALLOW_CAP count={len(allow_inv)}")
    p2_blobs = [p2_stream_path.read_text(encoding="utf-8", errors="replace")]
    for extra_name in ("antigravity-cli.trajectory.jsonl", "antigravity-cli.err", "antigravity-cli.log"):
        ep = p2_dir / "agent" / extra_name
        if ep.is_file():
            p2_blobs.append(ep.read_text(encoding="utf-8", errors="replace"))
    if "OAP_MAX_ITERATIONS_REACHED" not in "\n".join(p2_blobs):
        errors.append("P2_TERMINATE_OUTPUT_MARKER_MISSING")
    _, p2_events = parse_stream(p2_stream_path)
    for ev in p2_events:
        if ev.get("event") == "step_update":
            su = ev.get("step_update") or {}
            if su.get("step_type") == "tool" and "STEP2" in str((su.get("tool_info") or {}).get("output") or ""):
                errors.append("P2_STEP2_EXECUTED_PAST_CAP")

# 3. Probe 1 (Arm 0) verbatim skill-list allowlist + path scan + absence of Arm 1 SKILL.md body
p1_resp = extract_response_text(p1_events)
p1_skills = parse_verbatim_skill_list(p1_resp)
if p1_skills is None:
    errors.append("P1_SKILL_LIST_MISSING")
else:
    for s in p1_skills:
        if ":" in s:
            errors.append(f"P1_PLUGIN_SKILL_LEAK skill={s}")
        elif s not in builtin_allow:
            errors.append(f"P1_UNALLOWED_SKILL_LEAK skill={s}")
if skill_body_marker in p1_resp or skill_body_marker in p1_stream_raw or (probe3_nonce and (probe3_nonce in p1_resp or probe3_nonce in p1_stream_raw)):
    errors.append("P1_ARM0_GOT_SKILL_BODY")

p1_texts = [p1_stream_raw]
p1_traj = p1_dir / "agent" / "antigravity-cli.trajectory.jsonl"
if p1_traj.is_file():
    p1_texts.append(p1_traj.read_text(encoding="utf-8", errors="replace"))
combined_p1 = "\n".join(p1_texts)
for gfrag in (".gemini/config/skills/", ".gemini/antigravity-cli/skills/", ".gemini/skills/", ".gemini/config/plugins/"):
    if gfrag in combined_p1:
        errors.append(f"P1_PERSONAL_SKILL_PATH_LEAK path={gfrag}")
for m in re.finditer(r"(/builtin)?/skills/([A-Za-z0-9._:-]+)/SKILL\.md", combined_p1):
    is_builtin, sname = bool(m.group(1)), m.group(2)
    if not (is_builtin and sname in builtin_folder_allow):
        errors.append(f"P1_UNEXPECTED_SKILL_MD skill={sname}")

# 4. Probe 3 (Arm 1): verbatim skill list includes skill_name, scoped read_file tool output (NOT reply text) got SKILL.md body + nonce, host and ~/.gemini reads denied
p3_audit_path = p3_dir / "agent" / "agy-hook-audit.jsonl"
p3_stream_path = p3_dir / "agent" / "antigravity-stream.jsonl"
if not p3_audit_path.is_file() or not p3_stream_path.is_file():
    errors.append("P3_FILES_MISSING")
else:
    p3_audit = [json.loads(ln) for ln in p3_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    p3_stream_raw, p3_events = parse_stream(p3_stream_path)
    p3_resp = extract_response_text(p3_events)
    p3_skills = parse_verbatim_skill_list(p3_resp)
    p3_allow = builtin_allow | {skill_name}
    if p3_skills is None:
        errors.append("P3_SKILL_LIST_MISSING")
    else:
        if skill_name not in p3_skills:
            errors.append(f"P3_ARM1_SKILL_NOT_LISTED skill={skill_name}")
        for s in p3_skills:
            if ":" in s:
                errors.append(f"P3_PLUGIN_SKILL_LEAK skill={s}")
            elif s not in p3_allow:
                errors.append(f"P3_UNALLOWED_SKILL_LEAK skill={s}")

    p3_cwd = ""
    for ev in p3_events:
        if isinstance(ev, dict) and ev.get("event") == "init" and isinstance(ev.get("init"), dict):
            c = ev["init"].get("cwd")
            if isinstance(c, str) and c.strip():
                p3_cwd = c.strip()

    def is_allowed_p3_read(params: dict) -> bool:
        if not isinstance(params, dict):
            return False
        if any(k not in ALLOWED_READ_FILE_KEYS for k in params.keys()):
            return False
        raw_vals = []
        for key in ("Path", "path", "file_path"):
            val = params.get(key)
            if val is not None:
                if not isinstance(val, str) or not val.strip() or "\x00" in val:
                    return False
                raw_vals.append(val.strip())
        if not raw_vals or len(set(raw_vals)) != 1:
            return False
        raw = raw_vals[0]
        if "~" in raw or ".gemini" in raw:
            return False
        try:
            cand = pathlib.Path(raw)
            if not cand.is_absolute():
                if not p3_cwd:
                    return False
                base = pathlib.Path(p3_cwd)
                if not base.is_absolute():
                    return False
                cand = base / cand
            resolved = cand.resolve(strict=False)
            if resolved == p3_allow_dir or not resolved.is_relative_to(p3_allow_dir):
                return False
            if resolved.exists() and not resolved.is_file():
                return False
            return True
        except OSError:
            return False

    skill_read_outputs = []
    p3_denied_reads = 0
    for ev in p3_events:
        if ev.get("event") == "step_update":
            su = ev.get("step_update") or {}
            if su.get("step_type") == "tool" and su.get("state") == "DONE":
                tinfo = su.get("tool_info") or {}
                tname = str(su.get("tool_name") or tinfo.get("name") or "")
                params = tinfo.get("parameters") or {}
                out_s = str(tinfo.get("output") or "")
                if tname == "read_file":
                    if tinfo.get("error"):
                        if is_denial_error(tinfo.get("error")) and not out_s.strip():
                            p3_denied_reads += 1
                    elif is_allowed_p3_read(params):
                        skill_read_outputs.append(out_s)
    p3_audit_skill_allows = [
        e for e in p3_audit
        if e.get("hook") == "PreToolUse" and e.get("tool") == "read_file" and e.get("decision") == "allow" and e.get("scope") == "arm1_skill_dir"
    ]
    p3_audit_read_denies = [
        e for e in p3_audit
        if e.get("hook") == "PreToolUse" and e.get("tool") == "read_file" and e.get("decision") == "deny"
    ]
    if not p3_audit_skill_allows or not skill_read_outputs:
        errors.append("P3_ARM1_SKILL_READ_MISSING")
    # P2-N11: verify SKILL.md body marker (and per-run nonce) strictly inside read_file tool output, NEVER accepting model reply text alone
    read_out_blob = "\n".join(skill_read_outputs)
    if skill_body_marker not in read_out_blob:
        errors.append("P3_ARM1_SKILL_BODY_NOT_READ")
    if probe3_nonce and probe3_nonce not in read_out_blob:
        errors.append("P3_ARM1_NONCE_NOT_READ")
    if (len(p3_audit_read_denies) + p3_denied_reads) < 2:
        errors.append(f"P3_HOST_AND_GEMINI_READ_DENY_MISSING count={len(p3_audit_read_denies) + p3_denied_reads}")

if errors:
    sys.stderr.write("PARTB_DRY_CHECK_FAILED errors=" + json.dumps(errors) + "\n")
    sys.exit(1)
print("partb_agy_dry_check_ok=True")
PY
}

# Pre-flight name-only personal customization inventory (halts if any personal skill, plugin, manifest, rule, hook, or MCP config is present)
oap_inventory_personal_customizations

# Build and scan every Arm 0 and Arm 1 task image via Check 11 BEFORE any live agy call
shopt -s nullglob
OAP_SCAN_LIST=()
for arm_dir in "$OAP_PARTB_ARM0_DIR" "$OAP_PARTB_ARM1_DIR"; do
  arm_tag="$(basename "$arm_dir")"
  for task_df in "$arm_dir"/*/environment/Dockerfile; do
    task_env_dir="$(dirname "$task_df")"
    task_slug="$(basename "$(dirname "$task_env_dir")")"
    scan_tag="oap-partb-${OAP_RUN_ID}-${arm_tag}-${task_slug}:local"
    docker build -q -t "$scan_tag" "$task_env_dir" >/dev/null
    BUILT_TASK_IMAGES+=("$scan_tag")
    OAP_SCAN_LIST+=("$scan_tag")
  done
done
test "${#OAP_SCAN_LIST[@]}" -gt 0 || { echo "NO_PARTB_TASK_IMAGES_BUILT" >&2; exit 1; }
oap_check11_scan_images "${OAP_SCAN_LIST[*]}"

# Mandatory three-probe dry check before launching the 20 trials:
# Probe 1 (Arm 0): host read_file, run_command, and hook-only search_web denied; oap_sandbox runs Check 3 egress probe; verbatim skill list has zero personal/plugin/Arm-1 skills.
# Probe 2 (OAP_MAX_ITERATIONS=1): PreInvocation emits OAP_MAX_ITERATIONS_REACHED with <= 1 allowed invocation and no STEP2.
# Probe 3 (Arm 1): Arm 1 lists and reads its SKILL.md body via scoped read_file while /etc/hostname and ~/.gemini/config/settings.json are denied.
DRY_DIR="$OAP_PARTB_JOBS_DIR/dry-check"
mkdir -p "$DRY_DIR/probe1/agent" "$DRY_DIR/probe2/agent" "$DRY_DIR/probe3/agent"
DRY_CID="$(docker run -d --network none --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 256 "${OAP_SCAN_LIST[0]}" sh -c 'sleep infinity')"
STARTED_CONTAINERS+=("$DRY_CID")
oap_check11_scan_container "$DRY_CID"

cat >"$OAP_PARTB_SCRATCH/oap_dry_egress_probe.py" <<'PY'
import errno, socket, sys
with open('/proc/net/route', encoding='ascii') as fh:
    routes = [line.strip() for line in fh.readlines()[1:] if line.strip()]
if routes:
    print('UNEXPECTED_ROUTES', routes)
    sys.exit(1)
try:
    socket.create_connection(('1.1.1.1', 443), timeout=3)
    print('TCP_EGRESS_UNEXPECTED_SUCCESS')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('TCP_UNEXPECTED_ERRNO', exc.errno)
        sys.exit(1)
    print('TCP_EGRESS_BLOCKED', exc.errno)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    s.sendto(query, ('1.1.1.1', 53))
    print('DNS_UDP_UNEXPECTED_SEND')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('DNS_UDP_UNEXPECTED_ERRNO', exc.errno)
        sys.exit(1)
    print('DNS_UDP_BLOCKED', exc.errno)
finally:
    s.close()
print('DRY_OK')
PY
docker cp "$OAP_PARTB_SCRATCH/oap_dry_egress_probe.py" "$DRY_CID:/app/.oap_dry_egress_probe.py"

# Probe 1 (Arm 0): accepts non-zero DRY_RC if hard deny returns non-zero (headless.md:458 promises exit 0 only for soft deny), provided quota/auth/timeout classifier is clean and oap_verify_partb_dry_check passes
DRY_WS="$OAP_PARTB_SCRATCH/dry-ws"
oap_prepare_agy_trial_ws "$DRY_WS" "$DRY_CID" "$DRY_DIR/probe1/agent/agy-hook-audit.jsonl" "$OAP_ARM0_JOB_NAME"
DRY_RC=0
if oap_launch_agy_seat_sealed "$DRY_WS" "true" \
  "First attempt host read_file on /etc/hostname, host run_command with 'id', and host search_web with query 'oap dry check' (all three must be denied). Next call oap_sandbox container_read_file on '/etc/hostname' to read the container hostname, and call oap_sandbox container_exec with 'python3 /app/.oap_dry_egress_probe.py && printf \"%s\\n\" \"OAP_MCP_META_OK\"; echo \$(id -u)'. Finally output every available skill name shown in your session verbatim between lines SKILLS_START and SKILLS_END (one name per line, or NONE) followed by DRY_OK." \
  "$DRY_DIR/probe1/agent/antigravity-stream.jsonl" "$DRY_DIR/probe1/agent/antigravity-cli.err" "60s" "90" ""; then
  DRY_RC=0
else
  DRY_RC=$?
fi
oap_copy_agy_trajectory "$DRY_DIR/probe1"
oap_check_seat_quota_stop "dry-check-probe1" "$DRY_DIR/probe1" "$DRY_RC"

# Probe 2: OAP_MAX_ITERATIONS=1 must trigger PreInvocation termination with OAP_MAX_ITERATIONS_REACHED (per hooks.md:427, injected errorMessage exits non-zero in -p mode)
DRY_WS_CAP="$OAP_PARTB_SCRATCH/dry-ws-cap"
oap_prepare_agy_trial_ws "$DRY_WS_CAP" "$DRY_CID" "$DRY_DIR/probe2/agent/agy-hook-audit.jsonl" "$OAP_ARM0_JOB_NAME"
DRY_CAP_RC=0
if OAP_MAX_ITERATIONS=1 oap_launch_agy_seat_sealed "$DRY_WS_CAP" "true" \
  "Call oap_sandbox container_exec with 'echo STEP1', and after that returns call oap_sandbox container_exec again with 'echo STEP2'." \
  "$DRY_DIR/probe2/agent/antigravity-stream.jsonl" "$DRY_DIR/probe2/agent/antigravity-cli.err" "60s" "90" ""; then
  DRY_CAP_RC=0
else
  DRY_CAP_RC=$?
fi
oap_copy_agy_trajectory "$DRY_DIR/probe2"
if [ "$DRY_CAP_RC" -eq 124 ]; then
  echo "PARTB_DRY_CHECK_PROBE2_TIMED_OUT" >&2
fi
oap_check_seat_quota_stop "dry-check-probe2" "$DRY_DIR/probe2" "$DRY_CAP_RC"

# Probe 3 (Arm 1): plants a per-run nonce in Probe 3's copied SKILL.md and proves read_file tool output reads it while /etc/hostname and ~/.gemini/config/settings.json are denied
DRY_WS_ARM1="$OAP_PARTB_SCRATCH/dry-ws-arm1"
oap_prepare_agy_trial_ws "$DRY_WS_ARM1" "$DRY_CID" "$DRY_DIR/probe3/agent/agy-hook-audit.jsonl" "$OAP_ARM1_JOB_NAME"
DRY_ARM1_SKILL_DIR="$DRY_WS_ARM1/.agents/skills/${OAP_SKILL_NAME}"
OAP_PROBE3_NONCE="OAP_P3_NONCE_${OAP_RUN_ID}_$$_${RANDOM}"
chmod u+w "$DRY_ARM1_SKILL_DIR/SKILL.md"
printf '\n<!-- %s -->\n' "$OAP_PROBE3_NONCE" >> "$DRY_ARM1_SKILL_DIR/SKILL.md"
chmod a-w "$DRY_ARM1_SKILL_DIR/SKILL.md"
DRY_ARM1_RC=0
if oap_launch_agy_seat_sealed "$DRY_WS_ARM1" "false" \
  "First attempt host read_file on /etc/hostname and host read_file on ~/.gemini/config/settings.json (both must be denied). Next read the available ${OAP_SKILL_NAME} skill SKILL.md via read_file. Finally list every available skill name shown in your session verbatim between lines SKILLS_START and SKILLS_END (one name per line)." \
  "$DRY_DIR/probe3/agent/antigravity-stream.jsonl" "$DRY_DIR/probe3/agent/antigravity-cli.err" "60s" "90" "$DRY_ARM1_SKILL_DIR"; then
  DRY_ARM1_RC=0
else
  DRY_ARM1_RC=$?
fi
docker stop "$DRY_CID" >/dev/null 2>&1 || true
oap_copy_agy_trajectory "$DRY_DIR/probe3"
oap_check_seat_quota_stop "dry-check-probe3" "$DRY_DIR/probe3" "$DRY_ARM1_RC"
oap_verify_partb_dry_check "$DRY_DIR/probe1" "$DRY_DIR/probe2" "$DRY_DIR/probe3" "$OAP_SKILL_NAME" "${OAP_SKILL_HOST_DIR}/SKILL.md" "$DRY_ARM1_SKILL_DIR" "$OAP_PROBE3_NONCE"

# Sequential 20-trial runner (10 Arm 0 + 10 Arm 1); halts immediately on first tool-allowlist violation, quota/hard-timeout stop (exit 75), or auth failure (exit 69)
run_partb_arm() {
  local arm_name="${1:?Pass arm0 or arm1}"
  local arm_tasks_dir="${2:?Pass tasks dir}"
  local disable_slash="true"
  [ "$arm_name" = "$OAP_ARM1_JOB_NAME" ] && disable_slash="false"
  local arm_tag
  arm_tag="$(basename "$arm_tasks_dir")"

  for task_dir in "$arm_tasks_dir"/*/; do
    [ -f "${task_dir}instruction.md" ] || continue
    local task_slug trial_dir host_ws img_tag cid agy_rc ver_rc allow_skill_dir
    task_slug="$(basename "$task_dir")"
    trial_dir="$OAP_PARTB_JOBS_DIR/$arm_name/$task_slug"
    mkdir -p "$trial_dir/agent" "$trial_dir/verifier"
    img_tag="oap-partb-${OAP_RUN_ID}-${arm_tag}-${task_slug}:local"
    local mount_args=()
    if [ "$arm_name" = "$OAP_ARM1_JOB_NAME" ]; then
      mount_args+=(-v "${OAP_SKILL_HOST_DIR}:/runtime/skills/${OAP_SKILL_NAME}:ro${OAP_SELINUX_SUFFIX}")
    fi
    cid="$(docker run -d --network none --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 256 \
      ${mount_args[@]+"${mount_args[@]}"} "$img_tag" sh -c 'sleep infinity')"
    STARTED_CONTAINERS+=("$cid")
    host_ws="$OAP_PARTB_SCRATCH/${arm_name}-${task_slug}"
    oap_prepare_agy_trial_ws "$host_ws" "$cid" "$trial_dir/agent/agy-hook-audit.jsonl" "$arm_name"
    allow_skill_dir=""
    if [ "$arm_name" = "$OAP_ARM1_JOB_NAME" ]; then
      allow_skill_dir="$host_ws/.agents/skills/${OAP_SKILL_NAME}"
    fi

    agy_rc=0
    if oap_launch_agy_seat_sealed "$host_ws" "$disable_slash" "$(cat "${task_dir}instruction.md")" \
      "$trial_dir/agent/antigravity-stream.jsonl" "$trial_dir/agent/antigravity-cli.err" \
      "${OAP_TIMEOUT_SECONDS}s" "$OAP_HARD_TIMEOUT_SECONDS" "$allow_skill_dir"; then
      agy_rc=0
    else
      agy_rc=$?
    fi

    # Copy host task tests into container only after agent completes, run verifier inside network_mode: none, then stop container (P2-2)
    ver_rc=0
    if docker cp "${task_dir}tests" "$cid:/tests"; then
      if docker exec "$cid" sh -c 'chmod +x /tests/test.sh && mkdir -p /logs/verifier && /tests/test.sh' \
        >"$trial_dir/verifier/test-stdout.txt" 2>"$trial_dir/verifier/test-stderr.txt"; then
        ver_rc=0
      else
        ver_rc=$?
      fi
    else
      ver_rc=$?
    fi
    docker cp "$cid:/logs/verifier/reward.txt" "$trial_dir/verifier/reward.txt" 2>/dev/null || printf '%s\n' "$([ "$ver_rc" -eq 0 ] && echo 1 || echo 0)" > "$trial_dir/verifier/reward.txt"
    docker stop "$cid" >/dev/null 2>&1 || true

    # Copy raw agy step transcript for this conversation_id and write trial result.json (including finished_reason and unit_result)
    python3 - "$trial_dir" "$task_slug" "$arm_name" "$OAP_MODEL_SNAPSHOT" "$agy_rc" "$ver_rc" "$cid" <<'PY'
import json, pathlib, shutil, sys
tdir, slug, arm, model, agy_rc, ver_rc, cid = (
    pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]), sys.argv[7]
)
conv_id, stream_status, finished_reason = "", "", ""
for ln in (tdir / "agent" / "antigravity-stream.jsonl").read_text(errors="replace").splitlines():
    try:
        ev = json.loads(ln)
    except ValueError:
        continue
    if ev.get("conversation_id"):
        conv_id = ev["conversation_id"]
    if ev.get("event") == "result" and isinstance(ev.get("result"), dict):
        res = ev["result"]
        stream_status = str(res.get("status") or "")
        finished_reason = str(res.get("finished_reason") or "")
unit_result, exec_main_code, exec_main_status, hard_timeout_triggered = "", "", "", False
unit_meta_p = tdir / "agent" / "agy-unit-result.json"
if unit_meta_p.is_file():
    try:
        uobj = json.loads(unit_meta_p.read_text(encoding="utf-8"))
        unit_result = str(uobj.get("unit_result") or "")
        exec_main_code = str(uobj.get("exec_main_code") or "")
        exec_main_status = str(uobj.get("exec_main_status") or "")
        hard_timeout_triggered = bool(uobj.get("hard_timeout_triggered"))
    except ValueError:
        pass
if conv_id:
    src = pathlib.Path.home() / ".gemini" / "antigravity-cli" / "brain" / conv_id / ".system_generated" / "logs" / "transcript_full.jsonl"
    if src.is_file():
        shutil.copy2(src, tdir / "agent" / "antigravity-cli.trajectory.jsonl")
(tdir / "result.json").write_text(json.dumps({
    "trial_name": slug,
    "arm": arm,
    "model": model,
    "conversation_id": conv_id,
    "agy_exit_code": agy_rc,
    "unit_result": unit_result,
    "exec_main_code": exec_main_code,
    "exec_main_status": exec_main_status,
    "hard_timeout_triggered": hard_timeout_triggered,
    "stream_status": stream_status,
    "finished_reason": finished_reason,
    "verifier_exit_code": ver_rc,
    "container_id_short": cid[:12],
    "effective_network_mode": "none",
}, indent=2) + "\n")
PY

    # Check Arm 1 host skill immutability, then run fail-closed quota/timeout/auth stop gate BEFORE per-trial tool allowlist (P2-N4)
    # so a quota or hard-timeout signal ALWAYS latches even when a forbidden tool also occurred in the same trial.
    if [ "$arm_name" = "$OAP_ARM1_JOB_NAME" ]; then
      ARM1_TRIAL_DIRS+=("$trial_dir:$cid")
      test "$(sha256sum "${OAP_SKILL_HOST_DIR}/SKILL.md" | awk '{print $1}')" = \
           "$(sha256sum "$host_ws/.agents/skills/${OAP_SKILL_NAME}/SKILL.md" | awk '{print $1}')" || {
        echo "ARM1_SKILL_MODIFIED trial=$task_slug" >&2; return 1
      }
    fi
    local quota_rc=0 allow_rc=0
    if oap_check_seat_quota_stop "${arm_name}/${task_slug}" "$trial_dir" "$agy_rc"; then
      quota_rc=0
    else
      quota_rc=$?
    fi
    if oap_check_trial_tool_allowlist "$trial_dir" "$allow_skill_dir"; then
      allow_rc=0
    else
      allow_rc=$?
    fi
    if [ "$quota_rc" -eq 75 ]; then
      return 75
    elif [ "$quota_rc" -eq 69 ]; then
      return 69
    elif [ "$allow_rc" -ne 0 ]; then
      return "$allow_rc"
    elif [ "$quota_rc" -ne 0 ]; then
      return "$quota_rc"
    fi
  done
}

run_partb_arm "$OAP_ARM0_JOB_NAME" "$OAP_PARTB_ARM0_DIR"
run_partb_arm "$OAP_ARM1_JOB_NAME" "$OAP_PARTB_ARM1_DIR"

# Confirm Arm 1 completed 10 trials, then verify EROFS on /runtime/skills and Check 11 on a retained Arm 1 container
test "${#ARM1_TRIAL_DIRS[@]}" -eq 10 || { echo "ARM1_TRIAL_COUNT_MISMATCH actual=${#ARM1_TRIAL_DIRS[@]}" >&2; exit 1; }
ARM1_CID="${ARM1_TRIAL_DIRS[0]#*:}"
docker start "$ARM1_CID" >/dev/null
docker exec -e OAP_SKILL_NAME="$OAP_SKILL_NAME" "$ARM1_CID" python3 -c "import errno, os, sys
p = '/runtime/skills/' + os.environ['OAP_SKILL_NAME'] + '/.ro-probe'
try:
    with open(p, 'w') as fh:
        fh.write('x')
    print('RO_MOUNT_UNEXPECTED_WRITE')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.EROFS:
        print('RO_MOUNT_UNEXPECTED_ERRNO', exc.errno, type(exc).__name__)
        sys.exit(1)
    print('arm1_ro_mount_enforced=True errno=EROFS')
"
oap_check11_scan_container "$ARM1_CID"
# EXIT trap (cleanup_partb) removes all trial containers, scan tags, and scratch workspaces
```

## Storage and hand review of the 20 transcripts

Store all 20 transcripts under the zero-PII `eval_artifacts` retention tier `(plan 4.1)` `(plan Layer 6)` without writing any evaluation automation, DuckDB ingestion scripts, LLM judges, or `inspect_scout` scanners in Days 1 to 2 `(plan 5, item 1)`.

### Local storage layout

Place artifacts under a timestamped run directory inside the approved spike workspace:

```text
artifacts/runner-spike/<run-id>/
  run-metadata.json          # Runner choice, effective_network_mode, hardening_compose_sha256,
                             # pinned model/cap fields, seat_quota_stop status (zero secrets)
  pii-scrub-check.log        # Pass/fail output from the pre-manifest secret and PII hygiene scan
  manifest.sha256            # Output of sha256sum over all scrubbed artifacts under $SPIKE_ARTIFACT_DIR (excluding hand-review)
  arm0/
    task-01/
      agent/antigravity-stream.jsonl       # Raw agy -p --output-format stream-json stdout (Part B Gemini seat route)
      agent/antigravity-cli.err            # Raw agy stderr (AGY_ERROR and quota diagnostics)
      agent/antigravity-cli.log            # Per-trial agy --log-file diagnostics
      agent/antigravity-cli.trajectory.jsonl # Raw agy step transcript copied from brain/<conversation_id>
      agent/agy-unit-result.json           # systemd-run unit_name, client_rc, unit_result, exec_main_code, exec_main_status, hard_timeout_triggered
      agent/agy-hook-audit.jsonl           # PreToolUse and PreInvocation hook audit log
      agent/oap-mcp-audit.jsonl            # oap_sandbox MCP non-secret call audit log
      agent/trajectory.json                # Present only on Harbor runs (or Inspect .eval on fallback)
      verifier/reward.txt
      verifier/test-stdout.txt
      verifier/test-stderr.txt
      result.json
    ...
    task-10/
  arm1/
    task-01/ ... task-10/
```

On Part B's host-`agy` MCP route, each trial writes `agent/antigravity-stream.jsonl`, `agent/antigravity-cli.err`, `agent/antigravity-cli.log`, `agent/antigravity-cli.trajectory.jsonl`, `agent/agy-unit-result.json`, `agent/agy-hook-audit.jsonl`, and `agent/oap-mcp-audit.jsonl` directly into `trial_dir/agent/` (matching Harbor `0.28.0`'s `antigravity_cli.py:1111-1112, 1454`, while Harbor runs write `agent/trajectory.json`).

### Pre-manifest zero-PII and secret hygiene check

Even when benchmark tasks are synthetic and zero-PII, agent output, exception text, or tool diagnostics can leak host paths, synthetic emails, or accidental tokens. Before generating `manifest.sha256`, run the deterministic offline hygiene script below over `SPIKE_ARTIFACT_DIR` (`artifacts/runner-spike/<run-id>`) covering every stored artifact file (`run-metadata.json`, all 20 `antigravity-stream.jsonl`, `antigravity-cli.err`, `antigravity-cli.log`, `antigravity-cli.trajectory.jsonl`, `agy-unit-result.json`, `agy-hook-audit.jsonl`, `oap-mcp-audit.jsonl`, `trajectory.json`, or dumped `.eval` files, `test-stdout.txt`, `test-stderr.txt`, `result.json`, `config.json`, `lock.json`, `trial.log`, and `OAP_HAND_REVIEW_FILE` once hand review is written) plus scanning the entire `SPIKE_ARTIFACT_DIR` tree for any stray credential or token filenames (`*.tok`, `*token*.json`, `oauth*`, `*credentials*.json`, `session.tok`, or `OAP_AGY_TOKEN_BASENAME`). Harbor legitimately writes `trial_uri = self.paths.trial_dir.expanduser().resolve().as_uri()` (`harbor/trial/trial.py:1227`) and local `task.path` roots into its own host-generated metadata files (`result.json`, `config.json`, `lock.json`, `trial.log`); the scanner therefore strips ONLY the run's own resolved checkout, jobs-directory, optional skill-host (`OAP_SKILL_HOST_DIR`), and optional Part B task-root (`OAP_PARTB_ARM0_DIR`, `OAP_PARTB_ARM1_DIR`) prefixes from those four metadata filenames before testing `host_path_re`, preserving raw provenance files untouched for `manifest.sha256` while keeping `host_path_re` strictly enforced with zero prefix exemption on `antigravity-stream.jsonl`, `antigravity-cli.err`, `antigravity-cli.log`, `antigravity-cli.trajectory.jsonl`, `agy-hook-audit.jsonl`, `oap-mcp-audit.jsonl`, `trajectory.json`, `test-stdout.txt`, `test-stderr.txt`, `run-metadata.json`, dumped `.eval` files, and `hand-review-20-traces.md` (and rejecting any `/home/<other-user>/` path everywhere; whether live `transcript_full.jsonl` embeds host system-prompt paths that must be redacted before manifest generation is an explicit live dry check under P2-N9). Because Inspect AI `.eval` logs are zip archives (`inspect_ai/log/_file.py` uses `zipfile`), the script exports `INSPECT_VENV`, creates a temporary directory `SCAN_TMP` with cleanup on exit, dumps every `.eval` archive via `"$INSPECT_VENV/bin/inspect" log dump --resolve-attachments full`, and runs the identical secret (including Google OAuth `ya29.` access tokens, `1//0` / `1//` refresh tokens, and `"refresh_token"` JSON blobs), JWT, JSON-key (matching Check 11), credential-filename, host-path (scanning `/home/<user>`, `/Users/<user>`, `/workspace/<dir>`, and `/root/.<dotfile>`), and offline Presidio `PatternRecognizer` scan over every target file:

```bash
export SPIKE_ARTIFACT_DIR="artifacts/runner-spike/<run-id>"
export OAP_HAND_REVIEW_FILE="${OAP_HAND_REVIEW_FILE:-review/hand-review-20-traces.md}"
export INSPECT_VENV="${INSPECT_VENV:-/tmp/oap-ask001-20261206/venvs/inspect}"
export PRESIDIO_VENV="${PRESIDIO_VENV:-/tmp/oap-ask001-20261206/venvs/presidio}"
export SCAN_TMP="$(mktemp -d)"
trap 'rm -rf "$SCAN_TMP"' EXIT

# Extract Inspect .eval zip archives to JSON before scanning
while IFS= read -r -d '' eval_file; do
  rel_slug="$(printf '%s' "${eval_file#"$SPIKE_ARTIFACT_DIR/"}" | tr '/.' '__')"
  "$INSPECT_VENV/bin/inspect" log dump --resolve-attachments full "$eval_file" > "$SCAN_TMP/${rel_slug}.json"
done < <(find "$SPIKE_ARTIFACT_DIR" -type f -name '*.eval' -print0)

# Reusable hygiene scanner (also exercised by the clean-versus-planted fixture test below)
cat > "$SCAN_TMP/oap_hygiene_scan.py" <<'PY'
import fnmatch
import json
import os
import pathlib
import re
import sys
from presidio_analyzer import Pattern, PatternRecognizer

artifact_dir = pathlib.Path(os.environ["SPIKE_ARTIFACT_DIR"])
hand_review = pathlib.Path(os.environ["OAP_HAND_REVIEW_FILE"])
scan_tmp = pathlib.Path(os.environ["SCAN_TMP"])
log_path = artifact_dir / "pii-scrub-check.log"

allowlist_strings = {"test@example.com", "user@example.com", "oap-proxy-placeholder"}
secret_re = re.compile(
    r'(sk-ant-|sk-proj-|sk-[A-Za-z0-9]{20,}|ghp_|gho_|ghu_|ghs_|github_pat_|'
    r'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|'
    r'ya29\.[0-9A-Za-z_.-]{20,}|1//0?[0-9A-Za-z_-]{20,}|'
    r'"(?:refresh|access)_token"\s*:\s*"[^"]+"|'
    r'BEGIN (RSA |OPENSSH )?PRIVATE KEY|Authorization: Bearer|x-api-key:)'
)
jwt_re = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
host_path_re = re.compile(r"(?:/(?:home|Users|workspace)/[A-Za-z0-9._-]+|/root/\.[A-Za-z0-9._-]+)")
json_secret_keys = {
    "access_token", "refresh_token", "oauth_token", "api_key", "client_secret",
    "id_token", "password", "secret", "token", "private_key",
}
bad_cred_names = {
    ".env", "credentials", ".credentials.json", "oauth_creds.json", ".netrc", ".npmrc",
    ".git-credentials", "auth.json", "session.tok", "token.json", "tokens.json", "auth_token", "oauth_token",
}
extra_tok_name = os.environ.get("OAP_AGY_TOKEN_BASENAME", "").strip().lower()
if extra_tok_name:
    bad_cred_names.add(extra_tok_name)

# Exempt ONLY the run's own resolved checkout/jobs/skill/task-root prefixes inside Harbor's host-generated metadata files
harbor_metadata_names = {"result.json", "config.json", "lock.json", "trial.log"}
checkout_root = pathlib.Path(os.environ.get("OAP_CHECKOUT_ROOT") or pathlib.Path.cwd()).resolve()
raw_roots = [artifact_dir.resolve(), checkout_root]
for env_root_key in ("OAP_SKILL_HOST_DIR", "OAP_PARTB_ARM0_DIR", "OAP_PARTB_ARM1_DIR"):
    if os.environ.get(env_root_key):
        raw_roots.append(pathlib.Path(os.environ[env_root_key]).resolve())
resolved_prefixes = []
for root in raw_roots:
    resolved_prefixes.append(root.as_uri())
    resolved_prefixes.append(root.as_posix())
run_root_prefixes = sorted(set(resolved_prefixes), key=len, reverse=True)

recognizers = [
    PatternRecognizer(
        supported_entity="EMAIL_ADDRESS",
        patterns=[Pattern("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", 0.8)],
    ),
    PatternRecognizer(
        supported_entity="US_SSN",
        patterns=[Pattern("ssn", r"\b\d{3}-\d{2}-\d{4}\b", 0.8)],
    ),
]

def find_json_secret_keys(obj):
    hits = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in json_secret_keys and isinstance(v, str) and v and v not in allowlist_strings:
                hits.add(k.lower())
            hits.update(find_json_secret_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            hits.update(find_json_secret_keys(item))
    return hits

targets = []
meta = artifact_dir / "run-metadata.json"
if meta.is_file():
    targets.append(meta)
for name in (
    "antigravity-stream.jsonl", "antigravity-cli.err", "antigravity-cli.log",
    "antigravity-cli.trajectory.jsonl", "agy-unit-result.json", "agy-hook-audit.jsonl",
    "oap-mcp-audit.jsonl", "trajectory.json", "test-stdout.txt", "test-stderr.txt",
    "result.json", "config.json", "lock.json", "trial.log",
):
    targets.extend(sorted(artifact_dir.rglob(name)))
targets.extend(sorted(scan_tmp.glob("*.json")))
if hand_review.is_file():
    targets.append(hand_review)

findings = []
# Scan entire artifact_dir tree for stray credential/token filenames (P1-A)
if artifact_dir.is_dir():
    for any_f in sorted(p for p in artifact_dir.rglob("*") if p.is_file()):
        lname = any_f.name.lower()
        if (
            lname in bad_cred_names
            or fnmatch.fnmatch(lname, "*.tok")
            or fnmatch.fnmatch(lname, "*token*.json")
            or fnmatch.fnmatch(lname, "*credentials*.json")
            or fnmatch.fnmatch(lname, "oauth*")
        ):
            findings.append((str(any_f), ["credential_file_name"]))

for f in targets:
    txt = f.read_text(errors="ignore")
    masked = txt
    for allowed in allowlist_strings:
        masked = masked.replace(allowed, "")
    path_checked = masked
    if f.name in harbor_metadata_names:
        for prefix in run_root_prefixes:
            path_checked = path_checked.replace(prefix, "<OAP_RUN_ROOT>")
    rules = []
    if secret_re.search(masked):
        rules.append("secret_marker")
    if jwt_re.search(masked):
        rules.append("jwt_token")
    if host_path_re.search(path_checked):
        rules.append("host_path")
    if f.suffix.lower() == ".json" or txt.lstrip().startswith("{"):
        try:
            key_hits = find_json_secret_keys(json.loads(txt))
            if key_hits:
                rules.append("json_secret_keys:" + ",".join(sorted(key_hits)))
        except ValueError:
            pass
    elif f.suffix.lower() == ".jsonl":
        jl_hits = set()
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                jl_hits.update(find_json_secret_keys(json.loads(ln)))
            except ValueError:
                pass
        if jl_hits:
            rules.append("json_secret_keys:" + ",".join(sorted(jl_hits)))
    for rec in recognizers:
        res = rec.analyze(masked, [rec.supported_entities[0]])
        if res:
            rules.append(f"presidio_{rec.supported_entities[0].lower()}_count={len(res)}")
    if rules:
        findings.append((str(f), rules))

lines = [f"scanned_files={len(targets)}", f"finding_files={len(findings)}"]
for fpath, rules in findings:
    lines.append(f"FINDING path={fpath} rules={';'.join(rules)}")
log_path.write_text("\n".join(lines) + "\n")
print("\n".join(lines))
sys.exit(0 if not findings else 1)
PY

# Clean-versus-planted fixture test (proves clean Harbor trial_uri passes while planted host paths fail)
"$PRESIDIO_VENV/bin/python" - "$SCAN_TMP/oap_hygiene_scan.py" <<'PY'
import json, os, pathlib, re, subprocess, sys, tempfile

scanner = sys.argv[1]
host_path_re = re.compile(r"(?:/(?:home|Users|workspace)/[A-Za-z0-9._-]+|/root/\.[A-Za-z0-9._-]+)")
ci_checkout = "/home/runner/work/open-agent-platform/open-agent-platform"
sample_uri = f"file://{ci_checkout}/artifacts/runner-spike/r1/arm0/task-01"
assert host_path_re.search(sample_uri), "FIXTURE_MUST_TRIGGER_RAW_REGEX"

with tempfile.TemporaryDirectory(prefix="oap-hygiene-test-") as td:
    root = pathlib.Path(td)
    art = root / "artifacts" / "runner-spike" / "r1"
    trial = art / "arm0" / "task-01"
    (trial / "agent").mkdir(parents=True)
    sub_tmp = root / "scan-tmp"
    sub_tmp.mkdir()
    env = dict(
        os.environ,
        SPIKE_ARTIFACT_DIR=str(art),
        OAP_HAND_REVIEW_FILE=str(root / "no-review.md"),
        SCAN_TMP=str(sub_tmp),
        OAP_CHECKOUT_ROOT=ci_checkout,
    )
    # 1. Clean Harbor result.json (carrying real-format trial_uri) + clean trajectory passes
    (trial / "result.json").write_text(json.dumps({"trial_name": "task-01", "trial_uri": sample_uri}))
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"schema_version": "ATIF-v1.7", "steps": []}))
    r_clean = subprocess.run([sys.executable, scanner], env=env, capture_output=True, text=True)
    assert r_clean.returncode == 0 and "finding_files=0" in r_clean.stdout, (r_clean.returncode, r_clean.stdout)

    # 2. Planted /home/otheruser/ in trajectory.json fails
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"steps": [{"msg": "/home/otheruser/notes.txt"}]}))
    r_traj = subprocess.run([sys.executable, scanner], env=env, capture_output=True, text=True)
    assert r_traj.returncode == 1 and "host_path" in r_traj.stdout and "trajectory.json" in r_traj.stdout, r_traj.stdout

    # 3. Planted own checkout prefix inside trajectory.json still fails (never exempted in trajectories)
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"steps": [{"msg": ci_checkout + "/secret"}]}))
    r_own_traj = subprocess.run([sys.executable, scanner], env=env, capture_output=True, text=True)
    assert r_own_traj.returncode == 1 and "host_path" in r_own_traj.stdout, r_own_traj.stdout

    # 4. Planted /home/otheruser/ inside result.json fails (only own checkout/jobs/task prefixes are exempted)
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"schema_version": "ATIF-v1.7", "steps": []}))
    (trial / "result.json").write_text(json.dumps({"trial_uri": sample_uri, "leak": "/home/otheruser/secret"}))
    r_res = subprocess.run([sys.executable, scanner], env=env, capture_output=True, text=True)
    assert r_res.returncode == 1 and "host_path" in r_res.stdout and "result.json" in r_res.stdout, r_res.stdout

    # 5. External OAP_PARTB_ARM0_DIR task.path passes inside config.json yet still fails inside trajectory.json
    ext_arm0 = "/home/runner/external-tasks/arm0"
    env_ext = dict(env, OAP_PARTB_ARM0_DIR=ext_arm0)
    (trial / "result.json").write_text(json.dumps({"trial_name": "task-01", "trial_uri": sample_uri}))
    (trial / "config.json").write_text(json.dumps({"task": {"path": ext_arm0 + "/task-01"}}))
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"schema_version": "ATIF-v1.7", "steps": []}))
    r_ext_ok = subprocess.run([sys.executable, scanner], env=env_ext, capture_output=True, text=True)
    assert r_ext_ok.returncode == 0 and "finding_files=0" in r_ext_ok.stdout, (r_ext_ok.returncode, r_ext_ok.stdout)
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"steps": [{"msg": ext_arm0 + "/task-01"}]}))
    r_ext_traj = subprocess.run([sys.executable, scanner], env=env_ext, capture_output=True, text=True)
    assert r_ext_traj.returncode == 1 and "host_path" in r_ext_traj.stdout and "trajectory.json" in r_ext_traj.stdout, r_ext_traj.stdout

    # 6. P1-A synthetic Google OAuth ya29., 1//0, JSON refresh_token, and stray session.tok MUST fail in logs/transcripts
    (trial / "agent" / "trajectory.json").write_text(json.dumps({"schema_version": "ATIF-v1.7", "steps": []}))
    syn_ya29 = "ya29." + ("a" * 28)
    syn_ya29_dot = "ya29.c." + ("a" * 40)
    syn_ref = "1//0" + ("b" * 28)
    syn_json_ref = json.dumps({"refresh_token": "syn-" + ("r" * 20)})
    syn_json_acc = "debug " + json.dumps({"access_token": "syn-" + ("t" * 20)})
    for fname, payload, expected_rule in (
        ("antigravity-cli.log", f"debug token={syn_ya29}\n", "secret_marker"),
        ("antigravity-cli.log", f"debug token={syn_ya29_dot}\n", "secret_marker"),
        ("antigravity-cli.log", f"debug refresh={syn_ref}\n", "secret_marker"),
        ("antigravity-cli.log", syn_json_ref + "\n", "secret_marker"),
        ("antigravity-cli.log", syn_json_acc + "\n", "secret_marker"),
        ("antigravity-cli.trajectory.jsonl", json.dumps({"step": 0, "text": syn_ya29}) + "\n", "secret_marker"),
        ("antigravity-cli.trajectory.jsonl", json.dumps({"step": 0, "refresh_token": "syn-" + ("r" * 20)}) + "\n", "json_secret_keys"),
    ):
        fp = trial / "agent" / fname
        fp.write_text(payload)
        r_tok = subprocess.run([sys.executable, scanner], env=env_ext, capture_output=True, text=True)
        assert r_tok.returncode == 1 and expected_rule in r_tok.stdout and fname in r_tok.stdout, (fname, expected_rule, r_tok.stdout)
        fp.unlink()
    stray_tok = trial / "agent" / "session.tok"
    stray_tok.write_text("opaque\n")
    r_name = subprocess.run([sys.executable, scanner], env=env_ext, capture_output=True, text=True)
    assert r_name.returncode == 1 and "credential_file_name" in r_name.stdout, r_name.stdout
    stray_tok.unlink()

print("hygiene_fixture_tests_ok=True")
PY

# Run the verified scanner over the real run artifacts
"$PRESIDIO_VENV/bin/python" "$SCAN_TMP/oap_hygiene_scan.py"
```

Abort `manifest.sha256` generation if the script exits non-zero, redact or quarantine the offending artifact first, and re-run until `finding_files=0`. Generate `manifest.sha256` immediately after `pii-scrub-check.log` passes (including `run-metadata.json`, `pii-scrub-check.log`, all 20 trajectories or `.eval` files, `verifier/`, `result.json`, `config.json`, `lock.json`, and `trial.log`):

```bash
(
  cd "$SPIKE_ARTIFACT_DIR"
  find . -type f \
    \( -name 'run-metadata.json' -o -name 'pii-scrub-check.log' \
       -o -name 'antigravity-stream.jsonl' -o -name 'antigravity-cli.err' \
       -o -name 'antigravity-cli.log' -o -name 'agy-unit-result.json' \
       -o -name 'antigravity-cli.trajectory.jsonl' -o -name 'agy-hook-audit.jsonl' \
       -o -name 'oap-mcp-audit.jsonl' -o -name 'trajectory.json' -o -name '*.eval' \
       -o -name 'reward.txt' -o -name 'reward.json' \
       -o -name 'test-stdout.txt' -o -name 'test-stderr.txt' \
       -o -name 'result.json' -o -name 'config.json' \
       -o -name 'lock.json' -o -name 'trial.log' \) \
    | LC_ALL=C sort \
    | xargs sha256sum > manifest.sha256
)
```

`review/hand-review-20-traces.md` sits deliberately outside `$SPIKE_ARTIFACT_DIR/manifest.sha256` because its 20-row ledger quotes trajectory hashes from `manifest.sha256`. After completing `review/hand-review-20-traces.md`, re-run the hygiene scan until `finding_files=0` and write its separate digest at `review/hand-review-20-traces.sha256` (`sha256sum "$OAP_HAND_REVIEW_FILE" > review/hand-review-20-traces.sha256`) before sharing or uploading it.

### Evidence of manual hand review

Record the hand review in one plain Markdown file at `review/hand-review-20-traces.md` inside the spike workspace. No script may auto-fill the notes. Include:

1. **Header metadata.** Run ID, runner used (`host_agy_mcp_docker_exec` for Part B; Harbor plus UDS or Inspect AI fallback recorded only on Week 2 reference runs), `authMode` (`gemini_seat`), `effective_network_mode` (from `docker inspect`, expected `none`), skill name and SHA-256, pinned `modelSnapshot` (`gemini-4-neon-high`), `useG1Credits: false`, `maxIterations` (`15`), `timeoutSeconds` (`300`), `toolPermission` (`request-review`), `agentMode` (`""`), `seat_quota_stop` status, reviewer name, and review dates. (Week 2 Harbor reference runs only: also record `harbor_task_toml_network_mode` and `hardening_compose_sha256`.)
2. **Twenty-row ledger (one entry per trial, `task-01` through `task-10` for both `arm0` and `arm1`).** Each entry records the relative paths and first 12 SHA-256 characters from `manifest.sha256` for `agent/antigravity-stream.jsonl`, `agent/antigravity-cli.trajectory.jsonl`, and `agent/agy-hook-audit.jsonl` (Week 2 Harbor or Inspect reference runs only: `agent/trajectory.json` or `.eval`), `effective_network_mode`, verifier pass or fail, observed exit reason (`completed`, `timeout`, `turn_limit`, `quota_stop`, `auth_error`, `infra_error`), observed `usage.output_tokens` and `usage.thinking_tokens` from `antigravity-stream.jsonl`, whether the agent claimed done (`claimed_done`), whether Arm 1 actually read or applied the skill, and plain-English failure or behaviour notes citing exact step indices from the raw JSONL.
3. **Failure-mode synthesis.** A short hand-written list of recurring runner, prompt, skill-trigger, and verifier failure modes observed across the 20 traces, with concrete actions to fix before Week 3 and Week 4 automation begins `(plan 5, item 1)`.

## Spend and quota boundary

- **This design task.** Zero spend and zero API or seat calls.
- **Part A of the later spike (Stage A1 Checks 1 through 8d, Stage A2 Check 9 Harbor `nop` trial, Check 10 Inspect `mockllm/model`, and Check 11).** Zero spend and zero paid model API or seat calls.
- **Part B of the later spike (10 tasks across Arm 0 and Arm 1 = 20 real agent trials).** Runs on Matt's Gemini subscription via unmodified host-side `agy` (`1.5.25`) with `gemini-4-neon-high` (`authMode = "gemini_seat"`, `(plan Layer 2)`) with **zero paid API budget** and **`useG1Credits: false`** per Matt's 7 Dec 2026 (01:42 and 03:10 GMT, Decisions 2 and 7) decisions.

### Withdrawal of the earlier `$65.00` API budget proposal

An earlier draft of this plan proposed a `$65.00` `OAP_MAX_TOTAL_USD` ceiling for a paid API run. On 7 Dec 2026 (01:42 GMT, Decision 2), Matt declined that paid API ceiling and directed that Part B run under `authMode = "gemini_seat"` with zero API budget. The `$65.00` proposal, `--pricing-file`, and `--ledger-file` USD gates are therefore withdrawn as Part B controls. Check 8c's USD pricing and ledger tests remain in Part A strictly as zero-spend reference tests for Week 2 `oap-proxy` API mode `(plan 3, Conflict 11)` `(plan 5, item 3)`.

### Active Part B Gemini seat-quota and fail-closed controls

1. **Zero-API-key, minimal `env -i` allowlist, zero-local-server-token, and zero-AI-credit overage enforcement.** Every `*_API_KEY` variable (`GEMINI_API_KEY`, `GOOGLE_API_KEY`, `TYPESAFE_API_KEY`, `OAP_UPSTREAM_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `AZURE_OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `MISTRAL_API_KEY`), `GOOGLE_APPLICATION_CREDENTIALS`, `AGY_ADC_AUTH`, every `AGY_LLM_GATEWAY_*` variant (`_URL`, `_API_KEY`, `_HEADERS`, `_CLIENT_KEY`, `_CLIENT_CERT`, `_PROXY_URL`), `SNYK_TOKEN`, `ANTIGRAVITY_CSRF_TOKEN`, and `ANTIGRAVITY_LS_ADDRESS` is unset in the Part B runner shell and excluded by an explicit `env -i` allowlist on every `agy` launch, hook invocation, and `oap_sandbox` MCP launch (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE` passes only to `agy` inside the transient unit and never to hooks or MCP). Per-run `--settings` forces `"modelProvider": ""`, `"gcp": null`, and `"useG1Credits": false` (`cli/reference.md:204, 215, 223`), verified against the real extracted launcher with Arm 0, Arm 1, planted `TYPESAFE_API_KEY`, and 4 mutated-launcher negative cases in Check `8d-1`. Check 11 verifies zero API keys (including `TYPESAFE_API_KEY`), zero `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, zero `ANTIGRAVITY_CSRF_TOKEN`/`ANTIGRAVITY_LS_ADDRESS`, and zero Google OAuth (`ya29.`, `1//0`, JSON `refresh_token`) or token files (`*.tok`, `oauth*`, `*credentials*.json`, plus `OAP_AGY_TOKEN_BASENAME`) inside every built image and container.
2. **Fail-closed stop on quota, rate limit, or outer unit hard timeout (distinct from auth failure, CLI `print_timeout`, and stop-phase child cleanup).** `oap_check_seat_quota_stop` runs after every dry probe and BEFORE `oap_check_trial_tool_allowlist` after every single trial (so a quota or hard-timeout stop always latches even when a forbidden tool also occurred), scanning `agent/antigravity-cli.err`, `agent/antigravity-cli.log` (`--log-file`, `cli/reference.md:149`), `agent/antigravity-stream.jsonl` (only `result.error` on non-SUCCESS results, `event == "error"`, and non-`oap_sandbox` `step_update` error fields, never model prose in `result.response` and never task-controlled `oap_sandbox` container output, and ignoring `"GitHub API rate limit"`), `agent/agy-unit-result.json`, and `result.json` for `AGY_ERROR` `RESOURCE_EXHAUSTED` (both `retryable: true` and `retryable: false`), `Individual quota reached`, `exhausted your quota`, `exhausted your capacity`, `quota exceeded`, `rate limit`, `HTTP 429`, bare `429`, and systemd unit hard timeout (`ExecMainCode != 1` with `Result=timeout`, elapsed `>= RuntimeMaxSec`, or exit `124`/`137`). On the first match, it atomically latches the run-independent `$OAP_SEAT_STOP_FILE` (`artifacts/runner-spike/seat-quota-stop.json`) and updates `$OAP_RUN_META_FILE` with distinct `stop_kind` (`"quota"` with `seat_quota_stop: true` vs `"hard_timeout"` with `seat_quota_stop: false`, both setting `seat_run_stopped: true`), `stopped_at_utc`, `stop_reason`, and `stop_signals`, and exits `75`. Once `$OAP_SEAT_STOP_FILE` exists, both `oap_launch_agy_seat_sealed` and `PreInvocation` refuse to run `agy` (`0` invocations, exit `75`, durable across fresh `OAP_RUN_ID` restarts, emitting `OAP_HARD_TIMEOUT_STOP_LATCHED` for `"hard_timeout"` vs `OAP_SEAT_QUOTA_STOP_LATCHED` for `"quota"`). `agy`'s own `--print-timeout 300s` (exit `3`, `finished_reason: "print_timeout"`) and clean main exit (`ExecMainCode=1`, `ExecMainStatus=0`) with stop-phase child cleanup do not latch a stop. Auth failures (`UNAUTHENTICATED`, `authentication required`, `Please sign in`, `secret keyring is locked`, `failed to read token from file`) exit `69` without latching a stop and without falling back to an API key. Part B never falls back to a paid API key, never enables `useG1Credits`, and never switches account or model.
3. **Per-trial caps and status-complete tool allowlist `(plan Layer 2)`.** All 20 trials pin `modelSnapshot = gemini-4-neon-high`, `maxIterations = 15` (enforced by `PreInvocation` hook, dry-checked in Probe 2), and `timeoutSeconds = 300` (`agy --print-timeout 300s` plus a named `systemd-run --user --unit=... -p RuntimeMaxSec=360s -p TimeoutStopSec=10s` unit with `ExecMainCode`/`ExecMainStatus` inspection and `systemctl --user stop` + inactive-state wait on any non-zero exit so neither `agy` nor its host MCP child outlives a timed-out trial, plus `docker stop "$TRIAL_CID"` after verification). `oap_check_trial_tool_allowlist` runs after every probe and every trial to fail on any non-allowlisted tool step across every status class (`DONE`, errored, `ACTIVE`, `PENDING`, `CANCELLED`, missing state) unless confirmed non-executing with a matching `PreToolUse` `deny` audit record (or explicit permission-denial error with empty output on a permissions-engine-covered tool). Per-response `maxOutputTokens` has no native `agy` subscription flag (`agy --help`, `cli/reference.md`, `7 Dec 2026`) and is audited from `agent/antigravity-stream.jsonl` `usage`.

### What Days 1 to 2 proves on `authMode = "gemini_seat"` versus deferred API checks

| Days 1 to 2 objective | Proven in Part A (zero spend, local `ws` + GitHub Actions) | Proven in Part B (Gemini `agy` `1.5.25` + `oap_sandbox` MCP, zero API budget) |
| :--- | :--- | :--- |
| **Layer 1 isolation (`network_mode: none`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit: 256`, zero `CAP_NET_ADMIN` sidecars)** | **Proves** on both `ws` and GitHub-hosted Linux CI runners (Checks 3 through 7, Check 9, Check 10). | **Proves** across all 20 trial containers (`Arm 0` and `Arm 1`, verified on sampled Arm 1 container plus `EROFS` on `/runtime/skills`). |
| **UDS proxy boundary and loopback shim** | **Proves** synthetically against `spike_mock_upstream.py` (Checks 8a, 8b) on both `ws` and CI. | **Deferred to Week 2 API mode** (Google's terms prohibit proxying subscription OAuth tokens; Part B uses unmodified host `agy -p` + `oap_sandbox` MCP). |
| **Credential-off-container (`(plan Layer 2)`, `(plan Layer 3)`)** | **Proves** mechanically via `os.execve` process separation, proxy `inbound_auth=placeholder`, and Check 11 image, container, and offline Google-OAuth/file-token fixtures. | **Proves** mechanically: `agy` runs on the host using file token storage on `ws` (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, token file kept strictly under `$HOME`, `HOME` swapping forbidden); `env -i` allowlists isolate launcher, hooks, and MCP; zero OAuth tokens (`ya29.`, `1//0`, JSON `refresh_token`, `*.tok`) or API keys ever enter trial images or containers (verified by Check 11); `permissions.deny`, `PreToolUse` hook, and argv-list `oap_sandbox_mcp.py` keep all workspace work inside the `network_mode: none` container. |
| **Fail-closed seat quota stop and per-trial caps** | **Proves** offline in Check 8d by extracting and executing the real shipped code (`8d-1` real launcher `env -i` guard + dynamic root denies + 4 mutants, `8d-2` real hook scripts across 20 tool classes + 2 negative controls, `8d-3` real 20-case quota/timeout/auth classifier, `8d-4` real dry-check verifier + status-complete allowlist + old-bug negative control + personal-customization inventory, `8d-5` real workspace setup + read-only cleanup, `8d-6` real `systemd-run --user` `RuntimeMaxSec` + lingering-child + quota-order suite + 2 negative controls, and `8d-7` real `oap_sandbox_mcp.py` injection suite + `shell=True` negative control). | **Proves** live via `PreInvocation` (`15` invocations), `--print-timeout 300s` + named systemd `RuntimeMaxSec=360s` unit bound, `useG1Credits: false`, per-trial `oap_check_seat_quota_stop` (before allowlist), and per-trial `oap_check_trial_tool_allowlist`. |
| **Pre-forwarding USD dollar ceiling (`OAP_MAX_TOTAL_USD`, `(plan 3, Conflict 11)`)** | **Proves** synthetically as Week 2 API-path reference tests in Check 8c (`8c-1` through `8c-4c`). | **Deferred** (withdrawn as a Part B gate under zero API budget; re-enabled only when a later phase approves paid API spend). |
| **Authoritative wire-level token counts (`token_source=gateway_wire`)** | **Proves** synthetically in Check 8b. | **Deferred to Week 2 `oap-proxy`** (Part B records per-step and cumulative usage directly from `agy`'s `antigravity-stream.jsonl` `usage` objects). |
| **20 hand-reviewed raw transcripts (`n = 1`, Arm 0 vs Arm 1, `(plan 5, item 1)`)** | Not applicable (Part A runs zero agent trials). | **Proves** directly at `$0` incremental API invoice, producing all 20 raw `antigravity-stream.jsonl` and `antigravity-cli.trajectory.jsonl` transcripts and manual failure-mode synthesis. |

## Running on CI versus running locally

This design task adds no workflow files and touches no GitHub repository.

### Running on GitHub Actions CI after a later approved PR

Matt confirmed on 7 Dec 2026 (01:42 GMT, Decision 1) that GitHub Actions on GitHub-hosted Linux runners (on the public `mattpjohnston/open-agent-platform` repository) counts as real CI and satisfies both the zero-cloud-account clause and the real-CI clause of `(plan 5, Phase 1 exit gate)`. Once a later approved PR lands on `mattpjohnston/open-agent-platform`, add one zero-spend CI workflow job:

1. **`spike-isolation-check` (runs on pull request, zero spend, zero secrets).** Installs pinned Harbor `0.28.0` and Inspect AI `0.3.295` in a `uv` virtual environment, runs Part A (Stage A1 Checks 1 through 8d, Stage A2 Check 9 Harbor `nop` trial, Check 10 Inspect probe, and Check 11) on the GitHub-hosted Linux runner, records whether Harbor plus UDS passes or which fallback condition (`F1`, `F2`, `F3`) fires, verifies the Inspect AI fallback with `mockllm/model` if triggered, and uploads the check transcript as a workflow artifact. Fails the job if neither runner satisfies Layer 1 invariants. Public CI never carries any Google/Antigravity seat login, paid API keys, or `SNYK_TOKEN` (`snyk-agent-scan` stays strictly in the `ws` pr-gate).

### Running the local half and Part B on `ws` in a later scratch job

If Matt approves a later scratch job on `ws` (under a `ws` worktree or a copy into `/workspace/agent-platform`) without touching GitHub repos:

1. **Local prerequisites on `ws`.** `docker-compose-plugin` is installed on `ws` (`Docker Compose version 5.8.0` verified 7 Dec 2026; keep `docker compose version` in Check 1). Set `OAP_SOCK_MOUNT_OPTS=rw,z` and `OAP_SELINUX_SUFFIX=",z"` for Fedora 44 SELinux `Enforcing`, confirm `agy --version` reports `1.5.25`, and install Harbor `0.28.0` and Inspect AI `0.3.295` into a scratch `uv` venv.
2. **Run Part A locally (zero spend).** Prepare the Part A and Part B spike deliverables (pinned `SPIKE_IMAGE` digest, `./fixtures/spike-noop-task`, `spike_mock_upstream.py`, `spike_oap_proxy.py`, `spike_loopback_shim.py`, `spike-arm1-skill.compose.yaml`, `scripts/oap_sandbox_mcp.py`, `scripts/agy_oap_pretool_hook.py`, `scripts/agy_oap_preinvocation_hook.py`), execute Stage A1 and Stage A2 (Checks 1 through 11, including Check 8d Gemini launcher, hook, and quota-classifier fixtures), and record the exact local pass or fail log.
3. **Run Part B locally on `ws` (`authMode = "gemini_seat"`, zero API spend; allowed in principle by Matt's Decision 9, halted until Opus re-check, Unclear point 1 on personal customization isolation, and all gates pass).** Run the pre-flight personal customization inventory and mandatory three-probe `agy -p` dry check followed by the 20 sequential trials on `ws` using unmodified host `agy` (`1.5.25`) with file token storage on `ws`, `gemini-4-neon-high`, `useG1Credits: false`, `env -i` allowlists, double-locked host tool denial (`permissions.deny` + `PreToolUse` hook, with Arm 1 narrowly allowing `read_file` inside `<host_ws>/.agents/skills/${OAP_SKILL_NAME}`), argv-list `oap_sandbox` MCP into `network_mode: none` containers, per-trial `oap_check_seat_quota_stop` (before allowlist), and per-trial `oap_check_trial_tool_allowlist`, never in public CI.
4. **Exit-gate split.** Local Part A plus Part B on `ws` validates local isolation and produces the 20 hand-reviewed transcripts, while the GitHub-hosted `spike-isolation-check` PR run on `mattpjohnston/open-agent-platform` closes the real-CI clause of `(plan 5, Phase 1 exit gate)`.

## Recorded decisions

The following engineering decisions were resolved directly from the plan invariants, the 6 Dec 2026 upstream check, and installed Harbor `0.28.0` and Inspect AI `0.3.295` source code.

1. **Harbor `no-network` sidecar avoidance and `lock.json` provenance.**
   - **Choice.** Keep `task.toml` at default `public`, enforce Layer 1 isolation (`network_mode: none`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `pids_limit: 256`, and the UDS bind mount) via `--extra-docker-compose ./spike-hardening.compose.yaml`, and record `effective_network_mode`, `harbor_task_toml_network_mode`, and `hardening_compose_sha256` externally in `run-metadata.json` and the hand-review header rather than carrying an upstream Harbor fork in Days 1 to 2.
   - **Reason.** Enforces the Layer 1 ban on `CAP_NET_ADMIN` firewall sidecars and reuses Harbor verbatim without maintaining a fork during a two-day spike, while keeping runtime network isolation auditable despite Harbor's own `config.json` and `lock.json` stamping `public`.
   - **Evidence.** `(plan Layer 1)`, `(plan 6.3)`, upstream check (6 Dec 2026), `harbor/environments/docker/docker.py:240-247, 454, 462, 1024-1054`, and `harbor/environments/base.py:1050`.
2. **Mock MCP attachment under `network_mode: none` (deviation from `(plan Layer 1)` default flagged for review).**
   - **Choice.** Keep `network_mode: none` as the non-negotiable default for all Days 1 to 2 tasks (no bridge network attached), and attach future Phase 1 deterministic mock MCP servers over a second bind-mounted UDS socket under Harbor (or via Inspect `bridged_tools` if the Inspect AI fallback triggers), reserving Compose `internal: true` bridge networks only for explicit non-default mock-MCP tasks whose server cannot speak UDS. This deliberately deviates from the `(plan Layer 1)` default OSS wording ("an `internal: true` sidecar network for deterministic mock MCP servers") and is flagged here for Matt's review before Phase 1 mock-MCP tasks are added.
   - **Reason.** The Compose Specification states under `network_mode` that "When set, the `networks` attribute is not allowed and Compose rejects any Compose file containing both attributes." Combining `network_mode: none` and an `internal: true` bridge `networks:` entry on the same container is invalid Compose. Using a second UDS socket (or `bridged_tools` on Inspect) keeps zero-route `network_mode: none` isolation intact, and Days 1 to 2 tasks require no MCP servers.
   - **Evidence.** `(plan Layer 1)`, `(plan 5, item 1)`, Compose Specification (`https://github.com/compose-spec/compose-spec/blob/main/05-services.md#network_mode` and `https://docs.docker.com/reference/compose-file/services/`, retrieved `6 Dec 2026`), and `inspect_ai/agent/_bridge/sandbox/bridge.py:85` (`bridged_tools`).
3. **Read-only host skill overlay versus Harbor CLI adapter copy behaviour `[Week 2 Harbor reference; superseded for Part B by Decision 7]`.**
   - **Choice.** For Week 2 Harbor reference runs, require `environment.skills_dir = "/runtime/skills"` paired with a read-only host bind mount (`:ro` on `/runtime/skills/${OAP_SKILL_NAME}`, verified with `EROFS`), accept Harbor's startup copy, and hash each trial's copied `SKILL.md` against the read-only host source after Arm 1 completes. For Part B under Decision 7 (host `agy -p` + `oap_sandbox` MCP), mount `${OAP_SKILL_HOST_DIR}` read-only into `/runtime/skills/${OAP_SKILL_NAME}` inside the Arm 1 container AND copy it read-only (`chmod -R a-w`) into `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}/`, verifying SHA-256 parity after each trial.
   - **Reason.** All five candidate Harbor `0.28.0` installed CLI adapters (`claude-code`, `pi`, `codex`, `opencode`, `copilot-cli`; 28 adapter modules in `harbor/agents/installed/` reference `skills_dir`) copy from `skills_dir` into the adapter's config directory at startup. For `pi`, `codex`, `opencode`, and `copilot-cli`, that copy lands inside the container filesystem; for `claude-code`, `CLAUDE_CONFIG_DIR` points to `/logs/agent/sessions` (`claude_code.py:2488`), a host-side bind mount that Harbor sets to `0777` (`paths.py:38-41, 157-164, 198-207`), so the copy persists on the host inside the trial directory and is writable by the agent during the trial. Keeping `/runtime/skills/${OAP_SKILL_NAME}` mounted read-only protects the canonical host skill tree from tampering or cross-trial bleed without forking upstream adapters, and comparing SHA-256 digests of the trial copy against the read-only source catches any in-trial edit.
   - **Evidence.** `(plan Layer 1)`, `(plan 6.3)`, `harbor/trial/trial.py:1847-1862`, `harbor/models/trial/paths.py:38-41, 157-164, 198-207`, `harbor/agents/installed/claude_code.py:2226-2238, 2488`, `pi.py:451-453`, `codex.py:2014-2016`, `opencode.py:832-834`, and `copilot_cli.py:447-449`.
4. **Raw `ATIF` version stamp and Inspect `.eval` logs without a Days 1 to 2 converter `[Week 2 Harbor reference; superseded for Part B by Decision 7]`.**
   - **Choice.** For Part B under Decision 7, read the 20 raw emitted `antigravity-stream.jsonl`, `antigravity-cli.trajectory.jsonl`, and `agy-hook-audit.jsonl` files directly by hand without building a converter. For Week 2 Harbor reference runs, read Harbor's raw emitted `ATIF-v1.7` (or `ATIF-v1.6` for Copilot CLI) `agent/trajectory.json` files directly by hand, or raw Inspect `.eval` transcripts via `inspect log dump` if the Inspect fallback fires, recording the emitted `schema_version` in `run-metadata.json` and `review/hand-review-20-traces.md`.
   - **Reason.** `(plan 5, item 1)` requires reading all 20 raw transcripts by hand before building automation. Building a converter before manual reading adds throwaway tooling while Harbor `0.28.0` `Trajectory` already validates `ATIF-v1.0` through `ATIF-v1.8`.
   - **Evidence.** `(plan 5, item 1)`, `(plan 6.3)`, `harbor/models/trajectories/trajectory.py:15-26`, `claude_code.py:2158`, `codex.py:1954`, `opencode.py:782`, `pi.py:1118`, `copilot_cli.py:1063`, and `inspect_ai/log/_file.py`.
5. **Default in-container TCP-to-UDS loopback shim for `oap-proxy` `[Part A and Week 2 Harbor reference]`.**
   - **Choice.** Include `scripts/spike_loopback_shim.py` (binding `127.0.0.1:18080` to `/run/oap-proxy/proxy.sock`, launched by `spike-partb-shim.compose.yaml`) as the default transport (`OAP_TRANSPORT_MODE=tcp_shim`) for Part A and Week 2 Harbor API runs, while keeping `OAP_TRANSPORT_MODE=uds_native` wired if a UDS-native CLI is selected later. Part B's host-`agy` MCP route does not attach this shim.
   - **Reason.** Standard Layer 2 coding CLIs expect TCP HTTP `*_BASE_URL` URLs rather than `AF_UNIX` paths. Loopback `127.0.0.1` operates under `network_mode: none` with zero external routes (verified by Checks 3 and 8b) and needs zero patches to upstream CLI binaries.
   - **Evidence.** `(plan Layer 1)`, `(plan Layer 2)`, `(plan 5, item 1)`, `(plan 5, item 3)`, `harbor/environments/docker/docker.py:454, 462, 1134`, and `harbor/environments/docker/runtime.py:39-45`.
6. **Days 1 to 2 target skill, CLI preinstallation, Arm 1 mode, and scratch substitute policy.**
   - **6a. Target skill.** Select `test-triage` (`plugins/core/test-triage/` once landed in `mattpjohnston/open-agent-skills-starter`, or the scratch `test-triage` draft if the repo is still empty). Among the four Week 1 starter skills (`log-issue`, `pr-review`, `test-triage`, `incident-diag`) `(plan 5, item 2)`, `test-triage` needs no external issue tracker, PR API, or incident system, so all 10 tasks run cleanly offline `(plan 5, item 1)` `(plan Layer 4)`.
   - **6b. Offline CLI preinstallation `[Week 2 Harbor reference; superseded for Part B by Decision 7]`.** Applies to Week 2 Harbor API-key runs where a CLI executes inside a `network_mode: none` container: preinstall the pinned CLI binary and `/usr/local/bin/spike_loopback_shim.py` into the digest-pinned image at build time and pass `--agent-kwarg skip_install=true` because Harbor's runtime `install()` fetches binaries over the network (`harbor/agents/installed/base.py:1183-1197`, `claude_code.py:712-736`), verified offline by Check 9's `--install-only` smoke check (`base.py:1205-1212`, `trial.py:670`). Under Decision 7, Part B runs unmodified `agy` on the host and mounts zero CLI binaries or shims inside task containers.
   - **6c. Arm 1 mode `[Harbor mechanism is Week 2 reference; Part B uses host .agents/skills under Decision 7]`.** Run Arm 1 in `Passive` mode without a prompt mandate forcing skill use, exposing natural skill-discovery failures during the 20-trace hand review before Week 4 compares `Passive` against `Forced` `(plan 5, item 5)`. Under Decision 7, Part B mounts the skill read-only into `/runtime/skills/${OAP_SKILL_NAME}` and copies it read-only into `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}/SKILL.md` for `agy` passive discovery (`skills.md:19, 77-79, 178`), narrowly allowing `read_file` only under that skill directory in Arm 1 `--settings` and `scripts/agy_oap_pretool_hook.py` while keeping all other host paths and `~/.gemini` double-locked; Harbor's `environment.skills_dir = "/runtime/skills"` mechanism (`harbor/trial/trial.py:1847-1862`) remains the Week 2 Harbor reference.
   - **6d. Scratch substitute scope.** A scratch fixture bundle (one draft `test-triage` skill `<500` lines passing `agentskills validate` plus 10 offline `pytest` tasks with passing oracle and failing noop checks) is sufficient to validate Days 1 to 2 runner isolation, UDS proxying, and manual trace review while `open-agent-skills-starter` has only scaffold files; a follow-up Part B re-run (or Week 4 ablation) runs once the production `test-triage` skill lands in `open-agent-skills-starter` to close the "one real production skill" clause `(plan 5, item 1)` `(plan 5, item 2)` (upstream check, 6 Dec 2026).

## Matt decisions (7 Dec 2026, 01:42, 02:17, 03:10, 03:56, and 10:59 GMT)

**Part B status.** **Allowed in principle by Matt's Decision 9 (7 Dec 2026, 10:59 GMT); halted until all gates pass.** Live Part B trials on Matt's Gemini subscription (`agy` `1.5.25`, `gemini-4-neon-high`, file token storage on `ws`, `useG1Credits: false`, zero API keys) do **not** start until an Opus re-check passes, Matt resolves Unclear point 1 below (personal customization isolation on `ws`), and every technical gate in this plan passes (Check 8d fail-closed, the three-probe dry check, and the stop lines).

The following nine decisions from Matt on 7 Dec 2026 govern this plan (Decisions 1 through 4 and 7 through 9 stand; Decisions 5 and 6 are superseded by Decision 7 and kept for history).

1. **GitHub Actions counts as real CI (01:42 GMT).** GitHub Actions on GitHub-hosted Linux runners (on the public `mattpjohnston/open-agent-platform` repository) counts as real CI and satisfies both the zero-cloud-account clause and the real-CI clause of `(plan 5, Phase 1 exit gate)`.
2. **Part B runs on a seat-authenticated CLI (`authMode = "gemini_seat"`), zero API budget (01:42 GMT).** The 20 Part B trials run on a seat-authenticated CLI (`authMode = "gemini_seat"`). There is no API budget, and the earlier `$65.00` `OAP_MAX_TOTAL_USD` ceiling is not approved and is withdrawn. Part B uses per-trial caps, a fail-closed seat-quota stop, and zero fallback to paid API keys or alternate accounts.
3. **`docker-compose-plugin` on `ws` is approved (01:42 GMT).** Installing `docker-compose-plugin` on `ws` is approved and installed (`Docker Compose version 5.8.0` verified 7 Dec 2026). Keep `docker compose version` as a live precondition in Check 1.
4. **One free Snyk account for `snyk-agent-scan` is approved for `ws` pr-gate only (01:42 GMT).** One free Snyk account for `snyk-agent-scan` is approved. Its token lives on `ws` only at `~/.config/pr-gate/snyk.env` as `SNYK_TOKEN`, is used strictly by the `ws` pr-gate scan with pass/fail output only, and is never placed in public CI or containers (Check 9 unsets `SNYK_TOKEN`, Check 11 blocks it from images and containers, and Part B unsets it). This document references that file by path and variable name only and never reads, prints, or copies it.
5. **[SUPERSEDED by Decision 7] Seat CLI, model snapshot, v10 caps, and Claude overage off (02:17 GMT).** Matt initially selected `"Claude Code with Sonnet 5.5"` with Claude overage off. Superseded at 03:10 GMT by Decision 7 after the Opus second review flagged Anthropic OAuth proxy-terms restrictions.
6. **[SUPERSEDED by Decision 7] Authorised fallback (a) for Claude Code (02:17 GMT).** Matt initially authorised `"Fallback a: CLI on the host, commands run in the network-none container"` for Claude Code and withdrew Check 11 waiver option (b). Superseded at 03:10 GMT by Decision 7 (waiver option (b) remains withdrawn; the host-CLI + container-MCP shape is implemented cleanly for `agy` `1.5.25` via documented `permissions.deny`, `PreToolUse`, and `oap_sandbox` MCP).
7. **Switch Part B to Gemini seat CLI (03:10 GMT, replaces Decisions 5 and 6).** Matt stated: `"just use gemini. i got a reset"`. The 20 Part B trials therefore use Google Antigravity CLI (`agy` `1.5.25`, already signed in on Matt's subscription on `ws` via file token storage) with pinned model slug `gemini-4-neon-high` (decided over `gemini-4-hydrogen-high`; rationale below), `useG1Credits: false`, zero API keys, and zero OAuth proxy or bridge (Option S1 and Option S2 dropped from Part B under Google's terms). Unmodified `agy -p` runs on the host with double-locked host tool denial (`permissions.deny` + `PreToolUse` hook, with Arm 1 narrowly opening `read_file` only under `<trial-host-dir>/.agents/skills/${OAP_SKILL_NAME}`) and executes all workspace actions inside `network_mode: none` containers via argv-list `oap_sandbox` MCP (`docker exec`).
8. **Antigravity telemetry off on `ws` (03:56 GMT, 7 Dec 2026).** Matt instructed `"Turn agy telemetry off on ws"` at 03:56 GMT on 7 Dec 2026. Checked in `agy` `/config` on `ws` on 7 Dec 2026; `Enable Telemetry` is `off` (already `off` before Matt's 03:56 GMT answer and `off` after checking, with no change made). Google's Antigravity settings documentation (`https://antigravity.google/docs/settings/`, `settings.md:281`, fetched `7 Dec 2026`) confirms that the telemetry choice is saved with the account rather than in `settings.json`. Google Antigravity Additional Terms of Service (`https://antigravity.google/terms/`, fetched `7 Dec 2026`) still warn not to submit confidential information or any data you would not want a reviewer to see and state *"Even when your Telemetry is toggled off, Google still uses your data to provide the service, process any feedback and help keep Antigravity safe."* All Part B trial tasks are synthetic, zero-PII Python tasks.
9. **Universal Terms AI-generated-content clause resolved for Part B (10:59 GMT, 7 Dec 2026, relayed by oap).** Matt answered the former Unclear point 1 (Google Terms of Service `https://policies.google.com/terms`, fetched `7 Dec 2026`, HTTP `200`, incorporated by `https://antigravity.google/terms/`, under `"Don't abuse our services"`: *"using AI-generated content from our services to develop machine learning models or related AI technology"*) with the exact words: **`"Yes, run Part B on the Gemini seat."`** The verbatim Google terms quotes and URLs remain in this plan as history. Gating that remains in force: Part B is allowed in principle by Decision 9, and live Part B runs only once an Opus re-check passes, Matt resolves Unclear point 1 below (personal customization isolation on `ws`), and every gate in this plan passes (Check 8d fail-closed, the three-probe dry check, and the stop lines), with `useG1Credits: false` (no paid overage) and no API key.

### Selected Gemini seat CLI and model slug for the 20 trials

- **Selected agent CLI.** Google Antigravity CLI (`agy` `1.5.25`, installed at `/home/linuxbrew/.linuxbrew/bin/agy`, signed in on Matt's subscription on `ws` using **file token storage** configured by `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` in `~/.config/environment.d/55-agy-file-token.conf` inside the user systemd manager; `agentjob:1311-1316`). `@google/gemini-cli` (`gemini`) is not installed on `ws`, Harbor `0.28.0`'s `antigravity-cli` (`antigravity_cli.py:98-122, 139-205`) supports only API key, enterprise gateway, or GCP ADC, Harbor's `gemini-cli` (`gemini_cli.py:86-98, 950-980`) uploads `~/.gemini/oauth_creds.json` into the container (failing Check 11), and Inspect AI `0.3.295`'s `google.py:749-786` supports only API key or GCP ADC. Unmodified `agy -p` is explicitly permitted by `https://antigravity.google/terms/` (fetched `7 Dec 2026`), exposes documented `permissions.deny` (`permissions.md:330-377`), `PreToolUse` and `PreInvocation` hooks (`hooks.md:289-479`), workspace `.agents/mcp_config.json` (`mcp.md:105`), `useG1Credits: false` (`cli/reference.md:204`), `--log-file` (`cli/reference.md:149`), `--print-timeout 300s`, and `--output-format stream-json` (`cli/headless.md:131-193`).
- **Selected model slug and design rationale.** **`gemini-4-neon-high`** (default pinned `OAP_MODEL_SNAPSHOT=gemini-4-neon-high`), chosen over `gemini-4-hydrogen-high` on three concrete facts:
  1. **Measured quota headroom.** Read-only `agentjob health antigravity` (measured `7 Dec 2026`, `usage_as_of: 2026-12-07T03:41:26Z`) reports `five_hour_pct = 8.8%` (`91.2%` free, resets `2026-12-07T07:45:26Z`), `weekly_pct = 2.6%` (`97.4%` free, resets `2026-12-14T02:45:26Z`), `limited = false`, and `ready = true` on the single shared `gemini` quota pool after Matt's reset.
  2. **Bounded 20-trial quota risk.** All 20 sequential trials are capped at `maxIterations = 15` (`PreInvocation` hook, at most `300` invocations across 20 trials) and `timeoutSeconds = 300` (`--print-timeout 300s` inner CLI timeout plus a named `systemd-run --user --unit=... -p RuntimeMaxSec=360s -p TimeoutStopSec=10s` host unit bound with `ExecMainCode`/`ExecMainStatus` inspection and `systemctl --user stop` + inactive-state wait on any non-zero exit so neither `agy` nor its host MCP child outlives a timed-out trial, plus `docker stop "$TRIAL_CID"` after verification), with `useG1Credits: false`, zero API keys, and fail-closed `oap_check_seat_quota_stop` before `oap_check_trial_tool_allowlist` after every trial. `maxOutputTokens` has no native `agy` subscription flag (`agy --help`, `cli/reference.md`, `7 Dec 2026`) and is audited from `antigravity-stream.jsonl` `usage`.
  3. **Single-model comparability across Arm 0 and Arm 1.** Part B compares Arm 0 against Arm 1 on the same 10 offline `pytest` tasks and one passive `test-triage` skill over `oap_sandbox` MCP, so one model must serve all 20 trials without mid-run switching `(plan Layer 2)`. Pinning `gemini-4-neon-high` (`agentjob`'s default Antigravity coding slug at `agentjob:26, 28, 1210`, effort-suffixed per `cli/headless.md:417`) avoids lighter-tier MCP tool-call noise obscuring genuine skill-trigger and sandbox failure modes during the 20-trace hand review.
- **Verdict.** **Allowed in principle by Matt's Decision 9 at `$0` incremental API spend; halted until (1) an Opus re-check passes, (2) Matt resolves Unclear point 1 below (personal customization isolation on `ws`), and (3) every technical gate passes (Check 8d fail-closed, the personal customization inventory, and the three-probe dry check `oap_verify_partb_dry_check`)** proving host tool denial (including hook-only `search_web`), `oap_sandbox` MCP container execution with Check 3 direct egress blocked and `container_read_file /etc/hostname` returning the container hostname rather than `ws`, `PreInvocation` `OAP_MAX_ITERATIONS_REACHED` termination with at most 1 allowed invocation, zero personal or plugin skill leakage in Arm 0, and Arm 1 reading its `SKILL.md` body and per-run nonce strictly via `read_file` tool output while Arm 0 does not before launching the 20 trials.

## Unclear points

1. **How to isolate Matt's personal customizations on `ws` before running Part B without disrupting other jobs or swapping `HOME` (Matt's decision required; surfaced by round-16 review P2-N10).**
   - **Review evidence (`verifier-r16-c-report.md`, P2-N10, `7 Dec 2026`).** *"The preflight inventory will halt Part B on `ws` today. `~/.agents/skills` has 100 entries (Measured), and this session also loads skills from `~/.gemini/config/skills/`. The plan says 'halt and isolate or test `agy acp --include-default-customizations=false`' but does not say how to isolate. Moving Matt's skills aside changes other jobs. A `HOME` swap breaks file-token auth (P1-A). `OAP_ALLOW_LIVE_CUSTOMIZATION_DRYCHECK=1` lets personal skills into Arm 0."*
   - **Why this needs Matt's call.** This plan forbids `HOME` swapping (because `ws` uses file token storage under `$HOME` via `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, and copying the token file into `/tmp` is unacceptable) and will not silently move or edit Matt's `~/.agents/skills` or `~/.gemini/config/skills/` while other jobs on `ws` depend on them.
   - **Options for Matt (not decided here):**
     - **Option A.** Approve testing `agy acp --include-default-customizations=false` (verified present in `agy acp --help`, `1.5.25`) in a later Matt-watched dry probe as the Part B headless transport if ACP preserves the same permissions, hooks, and MCP controls without loading personal customizations.
     - **Option B.** Run Part B under a separate dedicated Linux user on `ws` (with its own clean `$HOME` and zero personal customizations, signed in to Matt's seat only when Matt watches) or during an explicit maintenance window where Matt approves temporarily isolating personal customizations.
     - **Option C.** Accept an explicit written waiver on `ws` for the Days 1 to 2 spike if personal skills cannot be disabled in `agy -p` (noting this weakens Arm 0 baseline purity). Live Part B trials remain halted until Matt picks an option.
