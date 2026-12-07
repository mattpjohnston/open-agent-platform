---
name: release-check
description: Verify release readiness for a repository. Use when preparing a tagged release or verifying artifacts.
license: Apache-2.0
---

# Release check

See [the release checklist](references/checklist.md) for artifact rules.

## Steps

1. Run the repository linter rather than checking formatting by eye.

   ```bash
   uv run ruff check .
   ```

   Verify the command exits with status `0` and prints `All checks passed!`.

2. Run the automated test suite.

   ```bash
   uv run pytest
   ```

   Expect exit code `0`.

## Error recovery

| Failure | Cause | Recovery action |
| :--- | :--- | :--- |
| Non-zero test exit | Regression in tracked files | Inspect the failing test output, fix the root cause, and rerun step 1. |
| Missing checklist file | Incomplete checkout | Restore tracked files from Git before continuing. |

## Stop and escalation

Stop and report to the repository owner if two consecutive runs fail with the same mismatch or required tools are unavailable.
