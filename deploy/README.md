# Production Deployment Guide

This directory contains minimal, hardened templates for running `oap server` and outbound-only `oap worker` fleets.

## Files

- `systemd/oap-server.service`: Non-root systemd unit for `oap server` listening on loopback (`127.0.0.1:8080`) behind a TLS reverse proxy.
- `systemd/oap-worker.service`: Non-root outbound-only `oap worker` unit (zero inbound listening ports) with `oap doctor` preflight verification.
- `Containerfile`: Multi-stage reproducible static `CGO_ENABLED=0` container build running as `nonroot:nonroot` on `distroless/static-debian12`.

## Security Boundaries

1. **Terminate TLS at a reverse proxy** (Caddy, nginx, Envoy) in front of `oap server` (`127.0.0.1:8080`):
   - Enable WebSocket upgrades for `/ws/worker`.
   - Disable response buffering for SSE live logs (`/api/v1/runs/{id}/events?stream=1`).
   - Require HTTPS and configure `--auth-token-env` (or `--oidc-*`) plus `--worker-auth-token-env` (or per-worker `--worker-token-env workerID=ENV_VAR`) before exposing non-loopback endpoints.
   - When running `deploy/Containerfile`, supply `OAP_AUTH_TOKEN` and `OAP_WORKER_TOKEN` via environment variables and mount persistent storage at `/var/lib/oap` (owned by UID/GID `65532`).
2. **Keep `oap server` strictly Git-push credential-free**:
   - Store Git/GitHub push tokens only on an operator host or dedicated publisher host, and publish fleet diffs via host-pull `oap publish --server <url> --token-env <ENV> --run <id>`.
3. **Fedora / RHEL SELinux Enforcing workers**:
   - `oap worker --runner docker` launches per-run host UDS proxies under `runcon -t spc_t` so confined `container_t` sandboxes can connect to the mounted UDS socket.
   - `oap-worker.service` sets `SELinuxContext=-system_u:system_r:container_runtime_t:s0` (the leading `-` is ignored on non-SELinux hosts) so PID 1 starts the worker in a domain allowed to transition to `spc_t` instead of `unconfined_service_t`.
   - Do **not** enable `NoNewPrivileges=yes` or seccomp-implying directives (`LockPersonality`, `RestrictAddressFamilies`, `ProtectKernelModules`, `ProtectKernelTunables`) on `oap-worker.service` on SELinux-enforcing hosts (`PR_SET_NO_NEW_PRIVS` blocks `runcon -t spc_t` domain transitions with `EPERM`).
   - Keep `PrivateTmp=no` on `oap-worker.service` so host `dockerd` can bind-mount `/tmp/oap-wrk-*` sockets.
   - Verify preflight readiness (including Docker daemon reachability) before enabling the service:

```bash
oap doctor --require-docker --config /etc/oap/oap.yaml --state-dir /var/lib/oap-worker
```

## Day-2 SQLite WAL Operations

Inspect schema integrity, take online owner-only (`0600`) backups without stopping `oap server`, and prune expired terminal transcripts/diffs safely:

```bash
oap db status --state-dir /var/lib/oap
oap db backup --state-dir /var/lib/oap --to /var/backups/oap/oap-$(date +%Y%m%d).db
oap db prune --state-dir /var/lib/oap --older-than 30d --dry-run
oap db prune --state-dir /var/lib/oap --older-than 30d
```

`oap db prune` never deletes active/leased runs, pending governance gates, in-flight or `reconciliation_required` publications, run summaries, or OIDC revocation records.
