# Conformance

This directory holds repository-wide conformance tests that verify workspace layout and cross-package contracts.

## Running tests

Run the full check suite from the repository root.

```bash
./scripts/test
```

## Current checks

`test_workspace_layout.py` verifies the Phase 1 workspace invariants.

- Top-level directories `packages/`, `adapters/`, `conformance/`, and `docs/` exist.
- All seven Phase 1 workspace packages import cleanly from the repository.
- Every workspace member `pyproject.toml` declares `Apache-2.0` licence metadata.
- `AGENTS.md` exists and contains strictly fewer than 100 lines.
- No `.mcp.json` file exists anywhere in the repository.
