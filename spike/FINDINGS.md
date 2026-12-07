# ASK-003 Part A runner spike findings

This file records defects found in the repository or in [runner-spike-plan.md](../design/runner-spike-plan.md) while building and running Part A.

## 1. SELinux enforcing host blocks `container_t` UDS `connectto` to `unconfined_t`

- **Where.** Plan section "Harbor network isolation gap and Compose overlay" and Check 8a on Fedora 44 (`ws`, `getenforce = Enforcing`).
- **What happened.** Setting `OAP_SOCK_MOUNT_OPTS=rw,z` relabelled `/run/oap-proxy` and `/run/oap-proxy/proxy.sock` to `system_u:object_r:container_file_t:s0`, and `group_add: ["${OAP_HOST_GID}"]` with `0750`/`0660` modes satisfied DAC permissions (`open('/run/oap-proxy/rwfile', 'r+b')` succeeded from inside the container). Connecting to `proxy.sock` still failed with `PermissionError: [Errno 13] Permission denied` because Unix domain socket `connect()` checks SELinux `unix_stream_socket:connectto` against the host listener process domain (`unconfined_t`), which Fedora's `container-selinux` policy denies for `container_t`.
- **Root-cause fix.** Keep the untrusted agent container confined in `container_t:s0:cX,cY` (do not set `label:disable`). On SELinux enforcing hosts, `scripts/spike-partA.sh` launches the host-side `scripts/spike_oap_proxy.py` via `runcon -t spc_t -l s0-s0:c0.c1023` using `/usr/bin/python3` (`bin_t`, because Homebrew's `user_home_t` interpreter is rejected under `runcon` transition). Fedora's installed `container-selinux` policy permits `container_t` to connect to `spc_t` over `unix_stream_socket` (`/usr/share/selinux/devel/include/services/container.if:661`). On non-SELinux runners (`ubuntu-latest`), `runcon` is not used and `OAP_SOCK_MOUNT_OPTS=rw` applies.

## 2. Active contract tokens were listed in `scripts/retired-names.txt`

- **Where.** `scripts/retired-names.txt` on `origin/main` (lines 5 and 24).
- **What happened.** `python3 scripts/names-guard` failed on `design/runner-spike-plan.md` with 10 hits on `authtrack` and 12 hits on `seat_subscription`. Neither term is retired. In `naming-v2.md`, `Track S` was dropped in favour of `seat_subscription`, the v5 contracts keep `authTrack = "seat_subscription"`, and the Part A brief mandates keeping `authTrack = "seat_subscription"`.
- **Root-cause fix.** Removed only `authtrack` and `seat_subscription` from `scripts/retired-names.txt` and left the remaining 27 retired tokens untouched.

## 3. Markdown lint errors in `design/runner-spike-plan.md`

- **Where.** `design/runner-spike-plan.md` lines 37, 3063, and 3065.
- **What happened.** `markdownlint-cli2` reported 5 errors. Line 37 had an unescaped `||` inside a table code span (`MD056`, `MD060`), and lines 3063 and 3065 had 3-space list indentation after a table (`MD007`).
- **Root-cause fix.** Escaped `\|\|` in the line 37 table cell and removed the 3 leading spaces on lines 3063 and 3065 without altering `.markdownlint-cli2.yaml` or any embedded code block.

## 4. Client disconnect handling on mock upstream timeout

- **Where.** `scripts/spike_mock_upstream.py` during Check 8c-2c (`?delay_sec=3` against a 1-second proxy timeout).
- **What happened.** When the proxy closed the upstream socket on timeout, writing the delayed response raised an unhandled `BrokenPipeError` traceback on stderr.
- **Root-cause fix.** Handled `OSError` inside `MockUpstreamHandler._send_json()` so simulated timeouts close cleanly.

## 5. Inspect AI `inspect_eval` log directory in Check 10

- **Where.** Plan Check 10 (`inspect_eval(...)` without `log_dir`).
- **What happened.** Omitting `log_dir` writes an untracked `./logs/` directory inside the repository working tree.
- **Root-cause fix.** Pass `log_dir="$OAP_RUN_TMP/inspect-logs"` in `scripts/spike-partA.sh a2` so Stage A2 leaves the repository working tree clean.

## 6. Leaking `RETURN` traps in Check 11 Bash helpers under `set -u`

- **Where.** `design/runner-spike-plan.md` lines 2708 (`oap_check11_negative_test`) and 2864 (`oap_check11_offline_fixtures`).
- **What happened.** Both functions set `trap '...' RETURN` referencing a `local` variable (`neg_dir`, `fix_dir`) without resetting `trap - RETURN`. In Bash, a `RETURN` trap persists after the helper returns and fires again when the enclosing function (`run_stage_a1`) returns, failing under `set -u` with `fix_dir: unbound variable`.
- **Root-cause fix.** Prefixed both traps with `trap - RETURN;` in `design/runner-spike-plan.md`.
