# open-agent-platform

Open Agent Platform's modular workspace monorepo. It holds the platform contracts, core engines, CLI, and swappable adapters in one repository so cross-layer type changes can ship together under one CI contract-test matrix, while still publishing independently installable packages so adopters can install only the adapters they need.

## Runner spike (ASK-003 Part A)

The zero-spend container isolation and boundary spike lives under `design/runner-spike-plan.md`, `scripts/`, `fixtures/spike-noop-task/`, and the root Compose files.

Run Stage A1 (Checks 1 to 8d and Check 11) with no model calls or API keys:

```bash
./scripts/spike-partA.sh a1
```

Run Stage A2 (Check 9 Harbor `nop` trial and Check 10 Inspect AI `mockllm` fallback) after installing `harbor==0.28.0` and `inspect-ai==0.3.295` into an external virtual environment such as `$HOME/work/oap-spike-venv`:

```bash
./scripts/spike-partA.sh a2
```

Logs write to `spike-logs/` (gitignored). Defects found in the plan or repository during Part A are recorded in [spike/FINDINGS.md](spike/FINDINGS.md). Part B is not run here and stays gated.
