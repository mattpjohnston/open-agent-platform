# Open Agent Platform agent guide

This repository holds the Open Agent Platform `uv` workspace.

## Workspace layout

The workspace contains seven Phase 1 packages and two top-level support directories.

- `packages/oap-contracts` holds platform schemas and contract models.
- `packages/oap-core` holds shared platform core modules.
- `packages/oap-cli` holds the `oap` command-line interface.
- `packages/oap-eval` holds evaluation runner and store interfaces.
- `packages/oap-coding-agent` holds the coding agent workflow package.
- `packages/oap-workflow` holds the domain workflow package.
- `adapters/oap-adapter-local` holds the Phase 1 local adapters.
- `conformance/` holds workspace and cross-package contract tests.
- `docs/` holds the Diataxis documentation tree.

## Repository invariants

1. Keep employer and adopter names out of code, docs, commits, and pull requests.
2. Keep vendor integrations behind adapter interfaces under `adapters/`. Core packages stay vendor-neutral.
3. Use zero cloud accounts and zero paid external APIs in Phase 1 development and CI.
4. Reuse the upstream tools listed in plan section 6.3 instead of reimplementing them.
5. Never delete, disable, skip, or weaken any CI step, linter, or test to pass a check.
6. Keep `AGENTS.md` strictly under 100 lines.
7. Keep `.mcp.json` files out of the repository.
8. Declare `license = "Apache-2.0"` in every workspace package `pyproject.toml`.

## Toolchain

Python `3.13` is pinned in `.python-version`. Manage environments and dependencies with `uv`, and commit `uv.lock`.

## Local verification

Run these checks from the repository root before opening or updating a pull request.

```bash
./scripts/test
python3 scripts/names-guard
```

`./scripts/test` runs `uv run --frozen --all-packages ruff check .` and then `uv run --frozen --all-packages pytest`.

`python3 scripts/names-guard` checks all tracked text files against `scripts/retired-names.txt`. Never modify `scripts/retired-names.txt` or `scripts/names-guard` without an explicit decision.
