---
name: guard-gamma
description: Verify release readiness for a repository. Use when preparing a tagged release or verifying artifacts.
license: Apache-2.0
---

# Guard gamma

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

## Operational notes

- Guidance entry 001 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 002 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 003 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 004 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 005 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 006 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 007 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 008 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 009 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 010 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 011 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 012 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 013 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 014 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 015 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 016 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 017 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 018 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 019 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 020 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 021 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 022 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 023 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 024 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 025 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 026 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 027 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 028 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 029 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 030 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 031 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 032 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 033 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 034 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 035 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 036 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 037 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 038 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 039 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 040 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 041 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 042 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 043 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 044 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 045 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 046 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 047 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 048 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 049 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 050 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 051 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 052 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 053 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 054 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 055 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 056 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 057 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 058 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 059 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 060 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 061 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 062 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 063 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 064 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 065 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 066 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 067 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 068 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 069 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 070 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 071 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 072 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 073 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 074 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 075 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 076 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 077 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 078 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 079 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 080 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 081 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 082 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 083 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 084 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 085 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 086 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 087 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 088 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 089 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 090 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 091 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 092 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 093 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 094 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 095 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 096 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 097 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 098 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 099 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 100 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 101 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 102 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 103 explains deterministic repository hygiene and reproducible output validation across local workflows.
- Guidance entry 104 explains deterministic repository hygiene and reproducible output validation across local workflows.

## Error recovery

| Failure | Cause | Recovery action |
| :--- | :--- | :--- |
| Non-zero test exit | Regression in tracked files | Inspect the failing test output, fix the root cause, and rerun step 1. |
| Missing checklist file | Incomplete checkout | Restore tracked files from Git before continuing. |

## Stop and escalation

Stop and report to the repository owner if two consecutive runs fail with the same mismatch or required tools are unavailable.
