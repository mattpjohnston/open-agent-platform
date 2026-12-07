#!/usr/bin/env bash
set -euo pipefail

if [[ ! -f output.txt ]]; then
  echo "missing output.txt" >&2
  exit 1
fi

actual="$(cat output.txt)"
if [[ "${actual}" != "HELLO OAP" ]]; then
  echo "expected 'HELLO OAP', got '${actual}'" >&2
  exit 1
fi

echo "verifier: ok"
