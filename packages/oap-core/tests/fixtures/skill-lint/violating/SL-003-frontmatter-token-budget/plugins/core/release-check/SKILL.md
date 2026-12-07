---
name: release-check
description: Verify release readiness across repositories. Use when preparing tags. scope_01 scope_02 scope_03 scope_04 scope_05 scope_06 scope_07 scope_08 scope_09 scope_10 scope_11 scope_12 scope_13 scope_14 scope_15 scope_16 scope_17 scope_18 scope_19 scope_20 scope_21 scope_22 scope_23 scope_24 scope_25 scope_26 scope_27 scope_28 scope_29 scope_30 scope_31 scope_32 scope_33 scope_34 scope_35 scope_36 scope_37 scope_38 scope_39 scope_40 scope_41 scope_42 scope_43 scope_44 scope_45 scope_46 scope_47 scope_48 scope_49 scope_50 scope_51 scope_52 scope_53 scope_54 scope_55 scope_56 scope_57 scope_58 scope_59 scope_60 scope_61 scope_62 scope_63 scope_64 scope_65 scope_66 scope_67 scope_68 scope_69 scope_70 scope_71 scope_72 scope_73 scope_74
license: Apache-2.0
compatibility: runtime_01 runtime_02 runtime_03 runtime_04 runtime_05 runtime_06 runtime_07 runtime_08 runtime_09 runtime_10 runtime_11 runtime_12 runtime_13 runtime_14 runtime_15 runtime_16 runtime_17 runtime_18 runtime_19 runtime_20 runtime_21 runtime_22 runtime_23 runtime_24 runtime_25 runtime_26 runtime_27 runtime_28 runtime_29 runtime_30 runtime_31 runtime_32 runtime_33 runtime_34 runtime_35 runtime_36 runtime_37 runtime_38 runtime_39 runtime_40 runtime_41 runtime_42 runtime_43 runtime_44
metadata:
  note-a: meta_a_01 meta_a_02 meta_a_03 meta_a_04 meta_a_05 meta_a_06 meta_a_07 meta_a_08 meta_a_09 meta_a_10 meta_a_11 meta_a_12 meta_a_13 meta_a_14 meta_a_15 meta_a_16 meta_a_17 meta_a_18 meta_a_19 meta_a_20 meta_a_21 meta_a_22 meta_a_23 meta_a_24 meta_a_25 meta_a_26 meta_a_27 meta_a_28 meta_a_29 meta_a_30 meta_a_31 meta_a_32 meta_a_33 meta_a_34
  note-b: meta_b_01 meta_b_02 meta_b_03 meta_b_04 meta_b_05 meta_b_06 meta_b_07 meta_b_08 meta_b_09 meta_b_10 meta_b_11 meta_b_12 meta_b_13 meta_b_14 meta_b_15 meta_b_16 meta_b_17 meta_b_18 meta_b_19 meta_b_20 meta_b_21 meta_b_22 meta_b_23 meta_b_24 meta_b_25 meta_b_26 meta_b_27 meta_b_28 meta_b_29 meta_b_30 meta_b_31 meta_b_32 meta_b_33 meta_b_34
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

## Error recovery

| Failure | Cause | Recovery action |
| :--- | :--- | :--- |
| Non-zero test exit | Regression in tracked files | Inspect the failing test output, fix the root cause, and rerun step 1. |
| Missing checklist file | Incomplete checkout | Restore tracked files from Git before continuing. |

## Stop and escalation

Stop and report to the repository owner if two consecutive runs fail with the same mismatch or required tools are unavailable.
