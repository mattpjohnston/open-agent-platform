#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-/home/matt/work/open-agent-platform/oap-bsh-neon/worktree}"
BASE_SHA="${2:-69cf76f92a08fbd0560de1e197b70cbcdba2e5cb}"
AFTER_SHA="${3:-$(git -C "$REPO_DIR" rev-parse HEAD)}"
OUT_DIR="${4:-/tmp/oap-backstop-harden/writer-out}"
PIN_CPU="${PIN_CPU:-15}"
COUNT="${COUNT:-20}"
ROUNDS="${ROUNDS:-2}"

mkdir -p "$OUT_DIR"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export GOTOOLCHAIN=local
unset GOFLAGS

BS="$(command -v benchstat || echo /home/matt/work/scratch/oap-backstop-diag/gobin/benchstat)"
if [[ ! -x "$BS" ]]; then
  echo "benchstat not found at $BS" >&2
  exit 1
fi

TMP_BUILD="$(mktemp -d)"
trap 'rm -rf "$TMP_BUILD"' EXIT

mkdir -p "$TMP_BUILD/before" "$TMP_BUILD/after"
git -C "$REPO_DIR" archive "$BASE_SHA" | tar -x -C "$TMP_BUILD/before"
git -C "$REPO_DIR" archive "$AFTER_SHA" | tar -x -C "$TMP_BUILD/after"

# Build each test binary once.
(cd "$TMP_BUILD/before" && go test -c -o "$TMP_BUILD/security-before.test" ./internal/security)
(cd "$TMP_BUILD/after" && go test -c -o "$TMP_BUILD/security-after.test" ./internal/security)

# Build a second before binary with ONLY the dense pct-url benchmark added in a
# separate file (leaving before's backstop.go untouched) so benchstat can compare
# the exact dense slow path before vs after.
cat << 'EOF' > "$TMP_BUILD/before/internal/security/bench_dense_before_test.go"
package security_test

import (
	"bytes"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func BenchmarkSecretBackstopPeriodicPctURLDense1MB(b *testing.B) {
	backstop := security.NewSecretBackstop()
	const oneMB = 1 << 20
	payload := bytes.Repeat(append(bytes.Repeat([]byte("ab://c:123456@d "), 3800/16), []byte("%20")...), oneMB/3800)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		if len(backstop.Scan(payload)) == 0 {
			b.Fatal("expected matches")
		}
	}
}
EOF
(cd "$TMP_BUILD/before" && go test -c -o "$TMP_BUILD/security-before-bench.test" ./internal/security)

{
  echo "timestamp_utc=$(date -u +%FT%TZ)"
  echo "base_sha=$BASE_SHA"
  echo "after_sha=$AFTER_SHA"
  echo "pin_cpu=$PIN_CPU"
  echo "count_per_round=$COUNT"
  echo "rounds=$ROUNDS"
  echo "go_version=$(go version)"
  echo "benchstat=$BS"
  echo "nproc=$(nproc)"
  echo "uptime=$(uptime)"
  sha256sum "$TMP_BUILD/security-before.test" "$TMP_BUILD/security-after.test" "$TMP_BUILD/security-before-bench.test"
} | tee "$OUT_DIR/env.txt"

run_one() {
  local mode="$1"
  local round="$2"
  local side="$3"
  local bin="$TMP_BUILD/security-${side}.test"
  local log="$OUT_DIR/test-${mode}-r${round}-${side}.log"
  local load="$OUT_DIR/test-${mode}-r${round}-${side}.load"

  { echo "=== ${mode} r${round} ${side} start $(date -u +%FT%TZ)"; uptime; } > "$load"
  set +e
  if [[ "$mode" == "pinned" ]]; then
    GOMAXPROCS=1 taskset -c "$PIN_CPU" "$bin" \
      -test.run '^TestSecretBackstopAdversarial1MBTiming$' \
      -test.v \
      -test.count="$COUNT" > "$log" 2>&1
    rc=$?
  else
    "$bin" \
      -test.run '^TestSecretBackstopAdversarial1MBTiming$' \
      -test.v \
      -test.count="$COUNT" > "$log" 2>&1
    rc=$?
  fi
  set -e
  echo "exit=$rc" >> "$log"
  { echo "=== ${mode} r${round} ${side} end $(date -u +%FT%TZ) exit=$rc"; uptime; } >> "$load"
  echo "[${mode} r${round} ${side}] exit=${rc}"
}

# Interleaved ABBA rounds so both commits see the same machine load.
for mode in pinned unpinned; do
  for round in $(seq 1 "$ROUNDS"); do
    if (( round % 2 == 1 )); then
      run_one "$mode" "$round" before
      run_one "$mode" "$round" after
    else
      run_one "$mode" "$round" after
      run_one "$mode" "$round" before
    fi
  done
done

# Interleaved benchmarks (-bench BenchmarkSecretBackstop -count=10) + benchstat.
: > "$OUT_DIR/bench-before.txt"
: > "$OUT_DIR/bench-after.txt"
: > "$OUT_DIR/bench-dense-before.txt"
: > "$OUT_DIR/bench-dense-after.txt"

echo "=== Running BenchmarkSecretBackstop (-count=10) ==="
"$TMP_BUILD/security-before.test" -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=10 > "$OUT_DIR/bench-before.txt" 2>&1
"$TMP_BUILD/security-after.test"  -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=10 > "$OUT_DIR/bench-after.txt" 2>&1
"$BS" "$OUT_DIR/bench-before.txt" "$OUT_DIR/bench-after.txt" > "$OUT_DIR/benchstat-suite.txt" 2>&1

echo "=== Running dense pct-url benchmark comparison (-count=10, interleaved 2x5) ==="
for br in 1 2; do
  if (( br % 2 == 1 )); then
    "$TMP_BUILD/security-before-bench.test" -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=5 >> "$OUT_DIR/bench-dense-before.txt" 2>&1
    "$TMP_BUILD/security-after.test"        -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=5 >> "$OUT_DIR/bench-dense-after.txt" 2>&1
  else
    "$TMP_BUILD/security-after.test"        -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=5 >> "$OUT_DIR/bench-dense-after.txt" 2>&1
    "$TMP_BUILD/security-before-bench.test" -test.run '^$' -test.bench 'BenchmarkSecretBackstop' -test.benchmem -test.count=5 >> "$OUT_DIR/bench-dense-before.txt" 2>&1
  fi
done
"$BS" "$OUT_DIR/bench-dense-before.txt" "$OUT_DIR/bench-dense-after.txt" > "$OUT_DIR/benchstat-dense.txt" 2>&1

python3 "$SCRIPT_DIR/summarize.py" "$OUT_DIR" | tee "$OUT_DIR/summary.txt"
echo "Proof run complete. Outputs in $OUT_DIR"
