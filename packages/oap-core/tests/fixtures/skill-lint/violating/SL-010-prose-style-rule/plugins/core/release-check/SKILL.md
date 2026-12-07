---
name: release-check
description: Verify release readiness for a repository. Use when preparing a tagged release or verifying artifacts.
license: Apache-2.0
---

# Release check

See [the release checklist](references/checklist.md) for artifact rules.

## Steps

1. Run the verification check on tracked files.

   ```bash
   python3 -m unittest discover -s tests
   ```

   Verify the command exits with status `0` and prints `OK`.

2. Write the check report to a unique temporary directory and confirm the file exists.

   ```bash
   tmpdir="$(mktemp -d)"
   printf '%s\n' "ok" > "${tmpdir}/report.txt"
   ```

   Expect exit code `0` and a non-empty file at `${tmpdir}/report.txt`.

## Style notes

Always remember to manually check formatting and keep imports sorted before opening a pull request.

## Error recovery

| Failure | Cause | Recovery action |
| :--- | :--- | :--- |
| Non-zero test exit | Regression in tracked files | Inspect the failing test output, fix the root cause, and rerun step 1. |
| Missing checklist file | Incomplete checkout | Restore tracked files from Git before continuing. |

## Stop and escalation

Stop and report to the repository owner if two consecutive runs fail with the same mismatch or required tools are unavailable.
