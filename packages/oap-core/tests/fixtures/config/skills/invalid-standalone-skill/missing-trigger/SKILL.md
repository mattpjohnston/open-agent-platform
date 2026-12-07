---
name: missing-trigger
description: General repository helper.
license: Apache-2.0
---

# Missing trigger

## Steps

1. Run the repository verification check.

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
| Non-zero test exit | Regression in tracked files | Fix the failure and rerun step 1. |

## Stop and escalation

Stop and escalate to the repository owner if two consecutive runs fail.
