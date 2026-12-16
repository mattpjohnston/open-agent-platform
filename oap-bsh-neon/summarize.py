#!/usr/bin/env python3
import glob
import os
import re
import statistics as st
import sys

out_dir = sys.argv[1] if len(sys.argv) > 1 else "."

TIMING_RE = re.compile(
    r"(\S+) \(\d+ bytes, race=\w+\): median=(\S+) min=(\S+) max=(\S+)"
)
SUB_PASS_RE = re.compile(
    r"^\s*--- PASS: TestSecretBackstopAdversarial1MBTiming/(\S+) ", re.M
)
SUB_FAIL_RE = re.compile(
    r"^\s*--- FAIL: TestSecretBackstopAdversarial1MBTiming/(\S+) ", re.M
)
PARENT_PASS_RE = re.compile(
    r"^--- PASS: TestSecretBackstopAdversarial1MBTiming ", re.M
)
PARENT_FAIL_RE = re.compile(
    r"^--- FAIL: TestSecretBackstopAdversarial1MBTiming ", re.M
)


def to_ms(val: str) -> float:
    if val.endswith("ms"):
        return float(val[:-2])
    if val.endswith("µs") or val.endswith("us"):
        return float(val[:-2]) / 1000.0
    if val.endswith("ns"):
        return float(val[:-2]) / 1e6
    if val.endswith("s"):
        return float(val[:-1]) * 1000.0
    raise ValueError(f"unexpected duration: {val}")


print("=== Per-log summary ===")
rows = {}  # (mode, side, subtest) -> list of (med_ms, min_ms, max_ms)
sub_fails = {}  # (mode, side, subtest) -> count
parent_totals = {}  # (mode, side) -> [pass, fail]

for path in sorted(glob.glob(os.path.join(out_dir, "test-*.log"))):
    name = os.path.basename(path)
    parts = name.replace(".log", "").split("-")
    # test-<mode>-r<round>-<side>
    mode, side = parts[1], parts[3]
    text = open(path, encoding="utf-8").read()
    p_pass = len(PARENT_PASS_RE.findall(text))
    p_fail = len(PARENT_FAIL_RE.findall(text))
    pt = parent_totals.setdefault((mode, side), [0, 0])
    pt[0] += p_pass
    pt[1] += p_fail
    failed_subs = SUB_FAIL_RE.findall(text)
    for sub in failed_subs:
        sub_fails[(mode, side, sub)] = sub_fails.get((mode, side, sub), 0) + 1
    last_line = text.strip().splitlines()[-1] if text.strip() else ""
    uniq_fails = ",".join(sorted(set(failed_subs))) or "-"
    print(
        f"{name:34} parent PASS={p_pass:2d} FAIL={p_fail:2d} failed_subtests={uniq_fails} {last_line}"
    )
    for line in text.splitlines():
        m = TIMING_RE.search(line)
        if m:
            sub = m.group(1)
            rows.setdefault((mode, side, sub), []).append(
                (to_ms(m.group(2)), to_ms(m.group(3)), to_ms(m.group(4)))
            )

print("\n=== Parent totals ===")
for mode in ("pinned", "unpinned"):
    for side in ("before", "after"):
        p, f = parent_totals.get((mode, side), [0, 0])
        print(f"{mode:8} {side:6} executions={p+f:3d} pass={p:3d} fail={f:3d}")

subtests = sorted({sub for (_, _, sub) in rows})
for mode in ("pinned", "unpinned"):
    print(f"\n=== Mode: {mode} (ms) ===")
    print(
        f"{'subtest':56} {'commit':6} {'execs':>5} {'fails':>5} {'med(med)':>9} {'med(max)':>9} {'worst_max':>10} {'max>=50':>7}"
    )
    for sub in subtests:
        for side in ("before", "after"):
            vals = rows.get((mode, side, sub), [])
            if not vals:
                continue
            fails = sub_fails.get((mode, side, sub), 0)
            med_med = st.median(v[0] for v in vals)
            med_max = st.median(v[2] for v in vals)
            worst_max = max(v[2] for v in vals)
            ge50 = sum(1 for v in vals if v[2] >= 50.0)
            print(
                f"{sub:56} {side:6} {len(vals):5d} {fails:5d} {med_med:9.2f} {med_max:9.2f} {worst_max:10.2f} {ge50:7d}"
            )
