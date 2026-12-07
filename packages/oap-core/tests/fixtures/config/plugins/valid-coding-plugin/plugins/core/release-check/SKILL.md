---
name: release-check
description: Verify release readiness for a repository. Use when preparing a tagged release or checking artifacts.
license: Apache-2.0
---

# Release check

See [the verification checklist](references/checklist.md) for artifact rules.

## Steps

1. Run the repository verification suite on tracked files.

   ```bash
   python3 -m unittest discover -s tests
   ```

   Verify the command exits with status `0` and prints `OK`.

2. Write the check summary to a unique temporary directory and confirm it exists.

   ```bash
   tmpdir="$(mktemp -d)"
   printf '%s\n' "ok" > "${tmpdir}/summary.txt"
   ```

   Expect exit code `0` and a non-empty file at `${tmpdir}/summary.txt`.

## Error recovery

| Failure | Cause | Recovery action |
| :--- | :--- | :--- |
| Non-zero test exit | Regression in tracked files | Inspect the failing output, fix the root cause, and rerun step 1. |
| Missing checklist | Incomplete checkout | Restore tracked files from Git before continuing. |

## Stop and escalation

Stop and escalate to the repository owner if two consecutive runs fail with the same mismatch or required tools are unavailable.
