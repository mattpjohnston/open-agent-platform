# Open Agent Platform (`oap`)

Open Agent Platform is a single static `CGO_ENABLED=0` Go binary (`cmd/oap`) with an embedded Solid 2.0 cockpit and responsive PWA (`internal/ui`, `web/`) plus an optional thin Tauri 2 desktop shell (`apps/desktop`). See [VISION.md](VISION.md) and [ROADMAP.md](ROADMAP.md) for direction and milestones.

## What OAP is for

Make autonomous and interactive agent runs **resumable, inspectable, supervised, and auditable** across CLI, server, outbound workers, and cockpit. People retain authority over diffs, gates, credentials, and publication while background chores run under strict pacing budgets and yield immediately to interactive Craft Mode (`craft > chore`).

## Non-goals

- **System/resource investigation (belongs to Baro):** no OS telemetry dashboarding beyond read-only companion status reads.
- **Allowance pacing UI (belongs to Pace):** OAP reads `pace` allowance metadata for routing/backpressure rather than duplicating quota dashboards.
- **Host memory admission enforcement (belongs to Cede):** OAP orchestrates agent runs and sandboxes; it does not replace host cgroup scheduling.
- **Cloud SDK lock-in:** zero AWS/GCP/Azure SDKs in core (`golangci-lint` `depguard`). Core direct Go dependencies stay limited to stdlib, `cobra`, `yaml.v3`, `modernc.org/sqlite`, and `coder/websocket`.
- **Silent autonomous publication:** host-owned diffs and explicit gate/publish workflows remain mandatory.

## Quality and honesty bar

- Encode illegal states in pure `internal/domain` refinement types (`RunID`, `GateID`, `WorkerID`, `SafeRelPath`, `ValidPolicy`).
- Verify real invariants with deterministic tooling (`tools/archcheck`, `formal/smt/` Z3 proofs, `tools/mutate --gate`, reproducible static build SHA-256 check, race tests, Playwright cockpit E2E, and 1 MB `SecretBackstop` timing SLA).
- Never weaken `scripts/names-guard`, `scripts/retired-names.txt`, or dated `//nolint` rules to pass CI.
