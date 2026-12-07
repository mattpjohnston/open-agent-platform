# Open Agent Platform repository invariants

This repository contains the single Apache-2.0 Python 3.13 package `oap` under `src/oap/`, managed with `uv`.

## Verification commands

Run both commands before opening or updating a pull request:

```bash
./scripts/test
python3 scripts/names-guard
```

`./scripts/test` bans committed `.mcp.json` files and runs `ruff check`, `ruff format --check`, strict `mypy`, and `pytest` from the locked environment in `uv.lock`.

## Hard invariants

- Never commit `.mcp.json` files anywhere in the repository.
- Never edit `scripts/retired-names.txt`. Never write employer names or retired tokens in code, tests, fixtures, docs, commits, or PR text.
- Never commit secrets or secret-shaped strings. Build synthetic redaction tokens at runtime inside tests.
- Keep zero cloud SDK imports (`boto3`, `google.cloud`, `azure`, `databricks`) and zero SSH clients inside `src/oap/`.
- Enforce boundary safety in `oap.evidence`: read-only leases (`read_only=True`), secret redaction before storage (`Provenance.redaction_applied=True`), append-only audit logs, and immutable content-addressed facts.
- Defer PII redaction (Presidio) to Phase 2 behind the `Redactor` protocol.
- Test public API behavior rather than private helpers.
- Keep `src/oap/` small, typed under strict `mypy`, and limited to the active slice.
