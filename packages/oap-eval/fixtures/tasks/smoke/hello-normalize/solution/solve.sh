#!/usr/bin/env bash
set -euo pipefail

tr '[:lower:]' '[:upper:]' < input.txt | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' > output.txt
