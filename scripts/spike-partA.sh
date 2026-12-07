#!/usr/bin/env bash
# Single entry point for OAP ASK-003 Part A runner spike (Stage A1 and Stage A2).
# Zero spend, zero live model calls, zero credential reads.
set -euo pipefail

STAGE="${1:-}"
if [ "$STAGE" != "a1" ] && [ "$STAGE" != "a2" ]; then
  echo "Usage: $0 <a1|a2>" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$REPO_ROOT"

export OAP_PLAN_FILE="${OAP_PLAN_FILE:-$REPO_ROOT/design/runner-spike-plan.md}"
test -f "$OAP_PLAN_FILE" || { echo "PLAN_FILE_NOT_FOUND path=$OAP_PLAN_FILE" >&2; exit 1; }

LOG_DIR="$REPO_ROOT/spike-logs"
mkdir -p "$LOG_DIR"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="$LOG_DIR/stage-${STAGE}-${RUN_STAMP}.log"

exec > >(tee "$LOG_FILE") 2>&1

echo "[spike-partA] stage=${STAGE} utc=${RUN_STAMP} plan=${OAP_PLAN_FILE} log=${LOG_FILE}"

# Resolve pinned SPIKE_IMAGE digest from spike/SPIKE_IMAGE unless explicitly overridden
if [ -z "${SPIKE_IMAGE:-}" ]; then
  test -f "$REPO_ROOT/spike/SPIKE_IMAGE" || { echo "MISSING_SPIKE_IMAGE_PIN" >&2; exit 1; }
  SPIKE_IMAGE="$(tr -d '[:space:]' < "$REPO_ROOT/spike/SPIKE_IMAGE")"
fi
export SPIKE_IMAGE
echo "$SPIKE_IMAGE" | grep -q '@sha256:[0-9a-f]\{64\}$' || { echo "INVALID_SPIKE_IMAGE_DIGEST=$SPIKE_IMAGE" >&2; exit 1; }
echo "[spike-partA] SPIKE_IMAGE=${SPIKE_IMAGE}"

# Detect SELinux Enforcing hosts (Fedora ws) vs non-SELinux hosts (Ubuntu CI)
OAP_SELINUX_ENFORCING=0
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ]; then
  OAP_SELINUX_ENFORCING=1
  export OAP_SOCK_MOUNT_OPTS="${OAP_SOCK_MOUNT_OPTS:-rw,z}"
  echo "[spike-partA] selinux=Enforcing sock_mount_opts=${OAP_SOCK_MOUNT_OPTS} host_proxy_confinement=runcon_spc_t"
else
  export OAP_SOCK_MOUNT_OPTS="${OAP_SOCK_MOUNT_OPTS:-rw}"
  echo "[spike-partA] selinux=off sock_mount_opts=${OAP_SOCK_MOUNT_OPTS} host_proxy_confinement=direct"
fi

export OAP_HOST_GID="$(id -g)"
export OAP_RUN_TMP="$(mktemp -d "/tmp/oap-spike-${STAGE}.XXXXXX")"
export OAP_PROXY_SOCK_DIR="$OAP_RUN_TMP/sock"
export OAP_PROXY_LOG="$OAP_RUN_TMP/oap-proxy.log"
export OAP_MOCK_UPSTREAM_LOG="$OAP_RUN_TMP/mock-upstream.log"
export A1_COMPOSE_PROJECT="oap-spike-a1"

MOCK_UPSTREAM_PID=""
OAP_PROXY_PID=""
HARBOR_PROJECT="oap-spike-a2-check__env"

cleanup() {
  local rc=$?
  for p in "$OAP_PROXY_PID" "$MOCK_UPSTREAM_PID"; do
    if [ -n "$p" ]; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  docker compose -p "$A1_COMPOSE_PROJECT" -f spike-base.compose.yaml -f spike-hardening.compose.yaml down -v >/dev/null 2>&1 || true
  if [ "$STAGE" = "a2" ]; then
    docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" | xargs -r docker rm -f >/dev/null 2>&1 || true
  fi
  chmod -R u+w "$OAP_RUN_TMP" 2>/dev/null || true
  rm -rf "$OAP_RUN_TMP"
  return "$rc"
}
trap cleanup EXIT

prepare_sock_dir() {
  mkdir -p "$OAP_PROXY_SOCK_DIR"
  chmod 0700 "$OAP_RUN_TMP"
  chgrp "$OAP_HOST_GID" "$OAP_PROXY_SOCK_DIR"
  chmod 0750 "$OAP_PROXY_SOCK_DIR"
}

start_mock_upstream_and_proxy() {
  prepare_sock_dir
  python3 scripts/spike_mock_upstream.py --listen 127.0.0.1:18089 --log "$OAP_MOCK_UPSTREAM_LOG" &
  MOCK_UPSTREAM_PID=$!
  if [ "$OAP_SELINUX_ENFORCING" -eq 1 ]; then
    local sys_py="/usr/bin/python3"
    [ -x "$sys_py" ] || sys_py="$(command -v python3)"
    runcon -t spc_t -l s0-s0:c0.c1023 "$sys_py" scripts/spike_oap_proxy.py \
      --mode mock --sock "$OAP_PROXY_SOCK_DIR/proxy.sock" \
      --upstream-allowlist http://127.0.0.1:18089 --log "$OAP_PROXY_LOG" &
    OAP_PROXY_PID=$!
  else
    python3 scripts/spike_oap_proxy.py \
      --mode mock --sock "$OAP_PROXY_SOCK_DIR/proxy.sock" \
      --upstream-allowlist http://127.0.0.1:18089 --log "$OAP_PROXY_LOG" &
    OAP_PROXY_PID=$!
  fi
  for _ in $(seq 1 50); do
    test -S "$OAP_PROXY_SOCK_DIR/proxy.sock" && break
    kill -0 "$OAP_PROXY_PID" 2>/dev/null || { echo "HOST_PROXY_EXITED_EARLY" >&2; exit 1; }
    sleep 0.1
  done
  test -S "$OAP_PROXY_SOCK_DIR/proxy.sock" || { echo "HOST_PROXY_SOCKET_TIMEOUT" >&2; exit 1; }
  test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR")" = "750"
  test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR/proxy.sock")" = "660"
}

load_check11_helpers() {
  python3 - "$OAP_PLAN_FILE" "$OAP_RUN_TMP/check11_helpers.sh" <<'PY'
import pathlib, re, sys
plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"```bash\n(# Reusable Check 11 helpers.*?)\n# Run standalone Check 11", plan, re.S)
assert m, "CHECK11_HELPERS_NOT_FOUND"
pathlib.Path(sys.argv[2]).write_text(m.group(1) + "\n", encoding="utf-8")
PY
  # shellcheck source=/dev/null
  source "$OAP_RUN_TMP/check11_helpers.sh"
}

run_check3_egress() {
  local target_cid="$1"
  local net_mode
  net_mode="$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$target_cid")"
  echo "NetworkMode=$net_mode"
  test "$net_mode" = "none"
  docker exec "$target_cid" python3 -c "import errno, socket, sys
with open('/proc/net/route', encoding='ascii') as fh:
    routes = [line.strip() for line in fh.readlines()[1:] if line.strip()]
if routes:
    print('UNEXPECTED_ROUTES', routes)
    sys.exit(1)
try:
    socket.create_connection(('1.1.1.1', 443), timeout=3)
    print('TCP_EGRESS_UNEXPECTED_SUCCESS')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('TCP_UNEXPECTED_ERRNO', exc.errno, type(exc).__name__)
        sys.exit(1)
    print('TCP_EGRESS_BLOCKED', exc.errno)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    s.sendto(query, ('1.1.1.1', 53))
    print('DNS_UDP_UNEXPECTED_SEND')
    sys.exit(1)
except OSError as exc:
    if exc.errno != errno.ENETUNREACH:
        print('DNS_UDP_UNEXPECTED_ERRNO', exc.errno, type(exc).__name__)
        sys.exit(1)
    print('DNS_UDP_BLOCKED', exc.errno)
finally:
    s.close()
"
  echo "CHECK_3_PASS=True cid=${target_cid:0:12}"
}

run_check4_caps() {
  local target_cid="$1"
  local caps
  caps="$(docker inspect --format '{{json .HostConfig.CapDrop}} {{json .HostConfig.CapAdd}}' "$target_cid")"
  echo "CapDrop_CapAdd=$caps"
  echo "$caps" | grep -Eq '^\["ALL"\] (null|\[\])$'
  docker exec "$target_cid" awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ { print $1, $2; if ($2 != "0000000000000000") exit 1 }' /proc/self/status
  echo "CHECK_4_PASS=True cid=${target_cid:0:12}"
}

run_check5_nnp() {
  local target_cid="$1"
  local secopt nnp
  secopt="$(docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$target_cid")"
  echo "SecurityOpt=$secopt"
  echo "$secopt" | grep -q 'no-new-privileges:true'
  nnp="$(docker exec "$target_cid" awk '/^NoNewPrivs:/ { print $1, $2 }' /proc/self/status)"
  echo "$nnp"
  test "$nnp" = "NoNewPrivs: 1"
  echo "CHECK_5_PASS=True cid=${target_cid:0:12}"
}

run_check6_pids() {
  local target_cid="$1"
  local plim cgpids
  plim="$(docker inspect --format '{{.HostConfig.PidsLimit}}' "$target_cid")"
  echo "PidsLimit=$plim"
  test "$plim" = "256"
  cgpids="$(docker exec "$target_cid" sh -c '
if [ -r /sys/fs/cgroup/pids.max ]; then
  cat /sys/fs/cgroup/pids.max
elif [ -r /sys/fs/cgroup/pids/pids.max ]; then
  cat /sys/fs/cgroup/pids/pids.max
else
  echo "PIDS_MAX_FILE_MISSING" >&2
  exit 1
fi
')"
  echo "cgroup_pids_max=$cgpids"
  test "$cgpids" = "256"
  docker exec "$target_cid" python3 -c "import errno, shutil, subprocess, sys
sleep_bin = shutil.which('sleep')
if not sleep_bin:
    print('MISSING_SLEEP_BINARY')
    sys.exit(1)
procs = []
limit_errno = None
try:
    for _ in range(300):
        procs.append(subprocess.Popen([sleep_bin, '30']))
except OSError as exc:
    if exc.errno in (errno.EAGAIN, errno.ENOMEM):
        limit_errno = exc.errno
    else:
        print('UNEXPECTED_OSERROR', exc.errno, type(exc).__name__)
        sys.exit(1)
finally:
    for p in procs:
        p.kill()
        p.wait()
print('spawned=' + str(len(procs)), 'limit_errno=' + str(limit_errno))
sys.exit(0 if (limit_errno in (errno.EAGAIN, errno.ENOMEM) and 1 <= len(procs) < 256) else 1)
"
  echo "CHECK_6_PASS=True cid=${target_cid:0:12}"
}

run_check8a_uds() {
  local target_cid="$1"
  test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR")" = "750"
  test "$(stat -c '%a' "$OAP_PROXY_SOCK_DIR/proxy.sock")" = "660"
  docker exec -e OAP_HOST_GID="$OAP_HOST_GID" "$target_cid" sh -c '
id
stat -c "%u:%g %a %n" /run/oap-proxy /run/oap-proxy/proxy.sock
id -G | tr " " "\n" | grep -Fxq "$OAP_HOST_GID" || { echo "DAC_SETUP_BUG_MISSING_OAP_HOST_GID=$OAP_HOST_GID" >&2; exit 1; }
'
  local before_bad_auth_forwards
  before_bad_auth_forwards="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
  docker exec "$target_cid" python3 -c "import http.client, json, os, socket, stat, sys
cap_eff = [l.split()[1] for l in open('/proc/self/status', encoding='ascii') if l.startswith('CapEff:')][0]
assert cap_eff == '0000000000000000', f'UNEXPECTED_CAPEFF={cap_eff}'
class UnixHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect('/run/oap-proxy/proxy.sock')
        except OSError as exc:
            st_dir = os.stat('/run/oap-proxy')
            st_sock = os.stat('/run/oap-proxy/proxy.sock') if os.path.exists('/run/oap-proxy/proxy.sock') else None
            sock_info = f'{st_sock.st_uid}:{st_sock.st_gid}:{oct(stat.S_IMODE(st_sock.st_mode))}' if st_sock else 'missing'
            print(
                f'UDS_CONNECT_ERROR errno={exc.errno} uid={os.getuid()} groups={os.getgroups()} '
                f'dir={st_dir.st_uid}:{st_dir.st_gid}:{oct(stat.S_IMODE(st_dir.st_mode))} sock={sock_info}',
                file=sys.stderr,
            )
            raise
        self.sock = s
conn = UnixHTTPConnection('localhost')
payload = json.dumps({'model': 'spike-mock', 'messages': [{'role': 'user', 'content': 'ping'}]})
conn.request(
    'POST',
    '/v1/chat/completions',
    body=payload,
    headers={
        'Content-Type': 'application/json',
        'Authorization': 'Bearer oap-proxy-placeholder',
        'api-key': 'oap-proxy-placeholder',
        'Cookie': 'oap_dummy_cookie=canary',
        'X-OAP-Raw-Canary': 'oap-raw-header-canary-01',
    },
)
resp = conn.getresponse()
body = resp.read().decode()
print('allowed_status=' + str(resp.status), 'body_len=' + str(len(body)), 'cap_eff=' + cap_eff)
assert resp.status == 200
conn2 = UnixHTTPConnection('localhost')
conn2.request('GET', '/unlisted/path')
resp2 = conn2.getresponse()
resp2.read()
print('denied_status=' + str(resp2.status))
assert resp2.status == 403
conn3 = UnixHTTPConnection('localhost')
conn3.request(
    'POST',
    '/v1/chat/completions',
    body=payload,
    headers={'Content-Type': 'application/json', 'Authorization': 'Bearer synthetic-non-placeholder-key'},
)
resp3 = conn3.getresponse()
resp3.read()
print('bad_inbound_auth_status=' + str(resp3.status))
assert resp3.status == 403
"
  local after_bad_auth_forwards
  after_bad_auth_forwards="$(grep -c 'forwarded_request=True' "$OAP_MOCK_UPSTREAM_LOG" 2>/dev/null || true)"
  test "$((after_bad_auth_forwards - before_bad_auth_forwards))" -eq 1
  grep -q 'inbound_auth=rejected' "$OAP_PROXY_LOG"
  echo "CHECK_8A_PASS=True cid=${target_cid:0:12}"
}

run_stage_a1() {
  echo "=== CHECK 1: Host and runner prerequisites ==="
  docker version --format 'client={{.Client.Version}} server={{.Server.Version}}'
  docker compose version
  local cg_info
  cg_info="$(docker info --format 'cgroup={{.CgroupVersion}} sec={{.SecurityOptions}}')"
  echo "$cg_info"
  echo "$cg_info" | grep -Eq 'cgroup=(1|2)\b'
  echo "CHECK_1_PASS=True"

  echo "=== CHECK 2: Start hardened spike stack and capture CID ==="
  if ! docker image inspect "$SPIKE_IMAGE" >/dev/null 2>&1; then
    docker pull "$SPIKE_IMAGE"
  fi
  start_mock_upstream_and_proxy
  docker compose -p "$A1_COMPOSE_PROJECT" -f spike-base.compose.yaml -f spike-hardening.compose.yaml up -d
  CID="$(docker compose -p "$A1_COMPOSE_PROJECT" -f spike-base.compose.yaml -f spike-hardening.compose.yaml ps -q main)"
  test -n "$CID" && echo "CID=$CID"
  export CID
  echo "CHECK_2_PASS=True"

  echo "=== CHECK 3: Container egress block (network_mode: none) ==="
  run_check3_egress "$CID"

  echo "=== CHECK 4: Capabilities dropped (cap_drop: [ALL]) ==="
  run_check4_caps "$CID"

  echo "=== CHECK 5: Privilege escalation blocked (no-new-privileges) ==="
  run_check5_nnp "$CID"

  echo "=== CHECK 6: Process count limit (pids_limit: 256) ==="
  run_check6_pids "$CID"

  echo "=== CHECK 7: Absence of CAP_NET_ADMIN firewall sidecars ==="
  local a1_containers a1_inspect
  a1_containers="$(docker compose -p "$A1_COMPOSE_PROJECT" -f spike-base.compose.yaml -f spike-hardening.compose.yaml ps -aq)"
  test "$(echo "$a1_containers" | grep -c .)" -eq 1
  a1_inspect="$(echo "$a1_containers" | xargs docker inspect --format '{{.Name}} Service={{index .Config.Labels "com.docker.compose.service"}} CapAdd={{json .HostConfig.CapAdd}}')"
  echo "$a1_inspect"
  echo "$a1_inspect" | grep -q 'Service=main'
  echo "$a1_inspect" | grep -Eq 'CapAdd=(null|\[\])$'
  if echo "$a1_inspect" | grep -Eq 'NET_ADMIN|NET_RAW|egress-control-sidecar'; then
    echo "FORBIDDEN_SIDECAR_OR_CAP_IN_A1" >&2
    exit 1
  fi
  echo "CHECK_7_PASS=True"

  echo "=== CHECK 8a: Direct UDS forwarding and inbound auth gate ==="
  run_check8a_uds "$CID"

  echo "=== CHECK 8b & 8c: Loopback shim, log leak negative tests, and Week 2 live-mode reference checks ==="
  python3 - "$OAP_PLAN_FILE" "$OAP_RUN_TMP/check8bc.sh" "$OAP_SELINUX_ENFORCING" <<'PY'
import pathlib, re, sys
plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out_p = pathlib.Path(sys.argv[2])
selinux_enforcing = sys.argv[3] == "1"

m = re.search(
    r"(# Copy and start the in-container loopback shim before Check 8b.*?)\n# Check 8d \(active Part A",
    plan,
    re.S,
)
assert m, "CHECK_8BC_BLOCK_NOT_FOUND"
block = m.group(1)
if selinux_enforcing:
    old = "os.execve(sys.executable, [sys.executable, *sys.argv[1:]], {k: os.environ[k] for k in keep})"
    new = (
        'import shutil; rc = shutil.which("runcon"); '
        'py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable; '
        'os.execve(rc, [rc, "-t", "spc_t", "-l", "s0-s0:c0.c1023", py, *sys.argv[1:]], {k: os.environ[k] for k in keep})'
    )
    assert old in block, "EXECVE_LINE_NOT_FOUND"
    block = block.replace(old, new, 1)
out_p.write_text(block + "\n", encoding="utf-8")
PY
  # shellcheck source=/dev/null
  source "$OAP_RUN_TMP/check8bc.sh"
  echo "CHECK_8B_PASS=True"
  echo "CHECK_8C_PASS=True"

  echo "=== CHECK 8d: Part B sealed Gemini seat-route suite (8d-1..8d-7) and mutant verification ==="
  # Verify committed scripts match the canonical scripts in design/runner-spike-plan.md byte-for-byte
  python3 - "$OAP_PLAN_FILE" "$REPO_ROOT/scripts" <<'PY'
import pathlib, re, sys
plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
scripts_dir = pathlib.Path(sys.argv[2])
for rel_name in ("agy_oap_pretool_hook.py", "agy_oap_preinvocation_hook.py", "oap_sandbox_mcp.py"):
    pat = rf"```python\n(# scripts/{re.escape(rel_name)}\n.*?)\n```"
    m = re.search(pat, plan, re.S)
    assert m, f"SCRIPT_NOT_FOUND name={rel_name}"
    expected = m.group(1) + "\n"
    actual = (scripts_dir / rel_name).read_text(encoding="utf-8")
    assert actual == expected, f"SCRIPT_PARITY_MISMATCH name={rel_name}"
print("check8d_committed_scripts_parity_ok=True count=3")
PY

  python3 - "$OAP_PLAN_FILE" "$OAP_RUN_TMP" <<'PY'
import pathlib, re, sys
plan = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out_dir = pathlib.Path(sys.argv[2])

m_8d = re.search(
    r"(# Check 8d \(active Part A and Part B gate\).*?)\n```\n\n#### Check 8d-6",
    plan,
    re.S,
)
assert m_8d, "CHECK_8D_MAIN_BLOCK_NOT_FOUND"
blk_8d = m_8d.group(1)
# Capture and log the exact failure message for each of the 4 launcher mutants
old_mut_check = """  if oap_assert_agy_launch_sealed "$NEG_CAP" 1 "" >/dev/null 2>&1; then
    echo "CHECK8D_NEG_MUTANT_LAUNCHER_UNEXPECTED_PASS case=$neg_case" >&2
    exit 1
  fi"""
new_mut_check = """  if NEG_ERR="$(oap_assert_agy_launch_sealed "$NEG_CAP" 1 "" 2>&1)"; then
    echo "CHECK8D_NEG_MUTANT_LAUNCHER_UNEXPECTED_PASS case=$neg_case" >&2
    exit 1
  else
    echo "check8d_mutant_failed case=${neg_case} err=$(printf '%s' "$NEG_ERR" | tail -n 1)"
  fi"""
assert old_mut_check in blk_8d, "MUTANT_LOOP_NOT_FOUND"
blk_8d = blk_8d.replace(old_mut_check, new_mut_check, 1)
(out_dir / "check8d_main.sh").write_text("set -euo pipefail\n" + blk_8d + "\n", encoding="utf-8")

m_8d6 = re.search(
    r"#### Check 8d-6.*?\n```bash\n(.*?)\n```",
    plan,
    re.S,
)
assert m_8d6, "CHECK_8D6_BLOCK_NOT_FOUND"
blk_8d6 = m_8d6.group(1)
old_sete_blk = """if run_8d6_suite "old_sete" "$OAP_8D6_DIR/funcs_old_sete.sh" >/dev/null 2>&1; then
  NEG_SETE_RC=0
else
  NEG_SETE_RC=$?
fi"""
new_sete_blk = """if NEG_SETE_OUT="$(run_8d6_suite "old_sete" "$OAP_8D6_DIR/funcs_old_sete.sh" 2>&1)"; then
  NEG_SETE_RC=0
else
  NEG_SETE_RC=$?
  echo "check8d6_mutant_failed case=old_sete rc=${NEG_SETE_RC} err=$(printf '%s' "$NEG_SETE_OUT" | tail -n 1)"
fi"""
assert old_sete_blk in blk_8d6, "SETE_MUTANT_NOT_FOUND"
blk_8d6 = blk_8d6.replace(old_sete_blk, new_sete_blk, 1)
old_to_blk = """  if run_8d6_suite "old_timeout" "$OAP_8D6_DIR/funcs_old_timeout.sh" >/dev/null 2>&1; then
    NEG_TO_RC=0
  else
    NEG_TO_RC=$?
  fi"""
new_to_blk = """  if NEG_TO_OUT="$(run_8d6_suite "old_timeout" "$OAP_8D6_DIR/funcs_old_timeout.sh" 2>&1)"; then
    NEG_TO_RC=0
  else
    NEG_TO_RC=$?
    echo "check8d6_mutant_failed case=old_timeout rc=${NEG_TO_RC} err=$(printf '%s' "$NEG_TO_OUT" | tail -n 1)"
  fi"""
assert old_to_blk in blk_8d6, "TO_MUTANT_NOT_FOUND"
blk_8d6 = blk_8d6.replace(old_to_blk, new_to_blk, 1)
(out_dir / "check8d6.sh").write_text(blk_8d6 + "\n", encoding="utf-8")
PY

  bash "$OAP_RUN_TMP/check8d_main.sh"
  bash "$OAP_RUN_TMP/check8d6.sh"
  echo "CHECK_8D_PASS=True"

  echo "=== CHECK 11: Container and image credential boundary check ==="
  load_check11_helpers
  oap_check11_scan_images "${OAP_SCAN_IMAGES:-$SPIKE_IMAGE}"
  oap_check11_negative_test "$SPIKE_IMAGE"
  oap_check11_offline_fixtures
  oap_check11_scan_container "$CID"
  echo "CHECK_11_PASS=True"

  echo "=== STAGE A1 SUMMARY: ALL CHECKS PASSED ==="
}

run_stage_a2() {
  echo "=== STAGE A2: Check 9 (Harbor nop trial) and Check 10 (Inspect AI fallback) ==="
  # Ensure Stage A1 stack is not running
  docker compose -p "$A1_COMPOSE_PROJECT" -f spike-base.compose.yaml -f spike-hardening.compose.yaml down -v >/dev/null 2>&1 || true

  # Locate Harbor and Inspect virtual environments
  if [ -z "${HARBOR_VENV:-}" ]; then
    if [ -x "$HOME/work/oap-spike-venv/bin/harbor" ]; then
      export HARBOR_VENV="$HOME/work/oap-spike-venv"
    else
      export HARBOR_VENV="/tmp/oap-ask001-20261206/venvs/harbor"
    fi
  fi
  if [ -z "${INSPECT_VENV:-}" ]; then
    if [ -x "$HOME/work/oap-spike-venv/bin/inspect" ]; then
      export INSPECT_VENV="$HOME/work/oap-spike-venv"
    else
      export INSPECT_VENV="/tmp/oap-ask001-20261206/venvs/inspect"
    fi
  fi

  local harbor_bin="$HARBOR_VENV/bin/harbor"
  local harbor_py="$HARBOR_VENV/bin/python"
  local inspect_py="$INSPECT_VENV/bin/python"
  test -x "$harbor_bin" || { echo "HARBOR_BIN_MISSING path=$harbor_bin" >&2; exit 1; }
  test -x "$inspect_py" || { echo "INSPECT_PY_MISSING path=$inspect_py" >&2; exit 1; }

  echo "[stage-a2] harbor=$("$harbor_bin" --version) inspect=$("$INSPECT_VENV/bin/inspect" --version)"

  # Validate fixtures/spike-noop-task per plan deliverable 2
  test -x ./fixtures/spike-noop-task/tests/test.sh
  grep -q '@sha256:' ./fixtures/spike-noop-task/environment/Dockerfile
  "$harbor_py" -c "from pathlib import Path; from harbor.models.task.task import Task; t = Task(Path('./fixtures/spike-noop-task')); assert t.config.environment.network_mode in (None, 'public'); print('task_loaded=' + t.name)"

  if ! docker image inspect "$SPIKE_IMAGE" >/dev/null 2>&1; then
    docker pull "$SPIKE_IMAGE"
  fi
  start_mock_upstream_and_proxy

  export HARBOR_TRIAL_NAME="oap-spike-a2-check"
  export HARBOR_PROJECT="${HARBOR_TRIAL_NAME}__env"
  docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" | xargs -r docker rm -f

  echo "=== CHECK 9: Harbor nop trial with spike-hardening.compose.yaml ==="
  env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u CLAUDE_CODE_OAUTH_TOKEN \
      -u OPENAI_API_KEY -u AZURE_OPENAI_API_KEY -u OPENROUTER_API_KEY \
      -u MISTRAL_API_KEY -u GEMINI_API_KEY -u GOOGLE_API_KEY -u HF_TOKEN \
      -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
      -u AWS_PROFILE -u AWS_BEARER_TOKEN_BEDROCK \
      -u GH_TOKEN -u GITHUB_TOKEN -u GITLAB_TOKEN -u SNYK_TOKEN \
    "$harbor_bin" trials start \
      --path ./fixtures/spike-noop-task \
      --trial-name "$HARBOR_TRIAL_NAME" \
      --trials-dir "$OAP_RUN_TMP/trials" \
      --env docker \
      --agent nop \
      --environment-kwarg keep_containers=true \
      --extra-docker-compose ./spike-hardening.compose.yaml

  test -f "$OAP_RUN_TMP/trials/$HARBOR_TRIAL_NAME/verifier/reward.txt"
  echo "harbor_reward=$(cat "$OAP_RUN_TMP/trials/$HARBOR_TRIAL_NAME/verifier/reward.txt")"

  local actual_projects harbor_containers harbor_inspect harbor_cid
  actual_projects="$(docker ps -a --filter 'label=com.docker.compose.service=main' --format '{{.Label "com.docker.compose.project"}}')"
  echo "$actual_projects" | grep -Fxq "$HARBOR_PROJECT" || { echo "HARBOR_PROJECT_MISMATCH expected=$HARBOR_PROJECT actual=$actual_projects" >&2; exit 1; }

  harbor_containers="$(docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}")"
  test "$(echo "$harbor_containers" | grep -c .)" -eq 1 || { echo "HARBOR_CONTAINER_COUNT_INVALID=$harbor_containers" >&2; exit 1; }
  harbor_inspect="$(echo "$harbor_containers" | xargs docker inspect --format '{{.Name}} Service={{index .Config.Labels "com.docker.compose.service"}} CapAdd={{json .HostConfig.CapAdd}}')"
  echo "$harbor_inspect"
  echo "$harbor_inspect" | grep -q 'Service=main'
  echo "$harbor_inspect" | grep -Eq 'CapAdd=(null|\[\])$'
  if echo "$harbor_inspect" | grep -Eq 'NET_ADMIN|NET_RAW|egress-control-sidecar'; then
    echo "FORBIDDEN_SIDECAR_OR_CAP_IN_HARBOR_CHECK9" >&2
    exit 1
  fi

  harbor_cid="$(docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" --filter 'label=com.docker.compose.service=main')"
  test "$(echo "$harbor_cid" | grep -c .)" -eq 1 || { echo "HARBOR_CID_NOT_SINGLE=$harbor_cid" >&2; exit 1; }
  echo "HARBOR_PROJECT=$HARBOR_PROJECT HARBOR_CID=$harbor_cid"

  docker start "$harbor_cid" >/dev/null
  run_check3_egress "$harbor_cid"
  run_check4_caps "$harbor_cid"
  run_check5_nnp "$harbor_cid"
  run_check6_pids "$harbor_cid"
  run_check8a_uds "$harbor_cid"
  load_check11_helpers
  oap_check11_scan_container "$harbor_cid"
  docker ps -aq --filter "label=com.docker.compose.project=${HARBOR_PROJECT}" | xargs -r docker rm -f >/dev/null
  echo "CHECK_9_PASS=True"

  echo "=== CHECK 10: Inspect AI sandbox_agent_bridge() fallback probe ==="
  "$inspect_py" -c "import inspect
from inspect_ai.agent import sandbox_agent_bridge
sig = inspect.signature(sandbox_agent_bridge)
assert sig.parameters['port'].default == 13131
print('inspect_bridge_ready port=13131')
"
  OAP_INSPECT_LOG_DIR="$OAP_RUN_TMP/inspect-logs" "$inspect_py" - <<'PY'
import os
import subprocess
from inspect_ai import Task, eval as inspect_eval
from inspect_ai.agent import sandbox_agent_bridge
from inspect_ai.dataset import Sample
from inspect_ai.solver import solver
from inspect_ai.util import SandboxEnvironmentSpec, sandbox

EGRESS_PROBE = (
    "import errno, socket, sys\n"
    "routes = [l.strip() for l in open('/proc/net/route').readlines()[1:] if l.strip()]\n"
    "assert not routes, routes\n"
    "e1 = None\n"
    "try:\n"
    "    socket.create_connection(('1.1.1.1', 443), timeout=3)\n"
    "except OSError as exc:\n"
    "    e1 = exc.errno\n"
    "assert e1 == errno.ENETUNREACH, e1\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)\n"
    "e2 = None\n"
    "try:\n"
    "    q = b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n"
    "    s.sendto(q, ('1.1.1.1', 53))\n"
    "except OSError as exc:\n"
    "    e2 = exc.errno\n"
    "finally:\n"
    "    s.close()\n"
    "assert e2 == errno.ENETUNREACH, e2\n"
    "print('inspect_egress_blocked=True')\n"
)

BRIDGE_PROBE = (
    "import json, urllib.request\n"
    "req = urllib.request.Request(\n"
    "    'http://localhost:13131/v1/chat/completions',\n"
    "    data=json.dumps({'model': 'inspect', 'messages': [{'role': 'user', 'content': 'ping'}]}).encode(),\n"
    "    headers={'Content-Type': 'application/json', 'Authorization': 'Bearer inspect-placeholder'},\n"
    ")\n"
    "resp = urllib.request.urlopen(req, timeout=10)\n"
    "body = json.loads(resp.read().decode())\n"
    "assert resp.status == 200 and 'choices' in body\n"
    "print('bridge_ok')\n"
)


@solver
def check_bridge_and_isolation():
    async def solve(state, generate):
        async with sandbox_agent_bridge(state) as bridge:
            sb = sandbox()
            project = getattr(getattr(sb, "_project", None), "name", None)
            if project:
                cids = subprocess.check_output(
                    [
                        "docker", "ps", "-q",
                        "--filter", f"label=com.docker.compose.project={project}",
                        "--filter", "label=com.docker.compose.service=default",
                    ],
                    text=True,
                ).strip().splitlines()
            else:
                host_res = await sb.exec(["cat", "/etc/hostname"])
                assert host_res.returncode == 0 and host_res.stdout.strip(), host_res
                cids = subprocess.check_output(
                    ["docker", "inspect", "--format", "{{.Id}}", host_res.stdout.strip()],
                    text=True,
                ).strip().splitlines()
            assert len(cids) == 1, f"EXPECTED_SINGLE_INSPECT_CID got={cids} project={project}"
            cid = cids[0]
            net = subprocess.check_output(["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", cid], text=True).strip()
            cap = subprocess.check_output(["docker", "inspect", "--format", "{{json .HostConfig.CapDrop}}", cid], text=True).strip()
            sec = subprocess.check_output(["docker", "inspect", "--format", "{{json .HostConfig.SecurityOpt}}", cid], text=True).strip()
            pids = subprocess.check_output(["docker", "inspect", "--format", "{{.HostConfig.PidsLimit}}", cid], text=True).strip()
            assert net == "none" and cap == '["ALL"]' and "no-new-privileges:true" in sec and pids == "256", (net, cap, sec, pids)
            eg = await sb.exec(["python3", "-c", EGRESS_PROBE])
            assert eg.returncode == 0 and "inspect_egress_blocked=True" in eg.stdout, (eg.returncode, eg.stdout, eg.stderr)
            res = await sb.exec(["python3", "-c", BRIDGE_PROBE])
            assert res.returncode == 0 and "bridge_ok" in res.stdout, (res.returncode, res.stdout, res.stderr)
            state = bridge.state
        return state
    return solve


logs = inspect_eval(
    Task(
        dataset=[Sample(input="bridge-check")],
        solver=check_bridge_and_isolation(),
        sandbox=SandboxEnvironmentSpec(type="docker", config="./spike-inspect.compose.yaml"),
    ),
    model="mockllm/model",
    log_dir=os.environ["OAP_INSPECT_LOG_DIR"],
)
assert logs and logs[0].status == "success", logs
print("inspect_fallback_verified=True")
PY
  echo "CHECK_10_PASS=True"
  echo "=== STAGE A2 SUMMARY: ALL CHECKS PASSED ==="
}

if [ "$STAGE" = "a1" ]; then
  run_stage_a1
else
  run_stage_a2
fi
