#!/usr/bin/env python3
"""Reference oap.plugin.v1 ProofRig PR-01..03 held-out fault scorer (oap-score-proofrig).

Invokes `proofrig eval` strictly offline (`--network=none --pull=never`) against
withheld fault schedules, reads the emitted `run-record/v1` JSON artifact, and
maps it fail-closed onto OAP's three-way PASS / AMBIGUOUS / FAIL verdict contract.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROTOCOL = "oap.plugin.v1"
RECORD_SCHEMA = "run-record/v1"
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def emit_error(msg: str) -> int:
    return emit({"protocol": PROTOCOL, "error": sanitize(msg)})


def sanitize(text: str, max_len: int = 240) -> str:
    cleaned = CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def diff_has_forbidden_paths(diff_text: str) -> str | None:
    if "\x00" in diff_text:
        return "diff contains NUL bytes"
    for raw_line in diff_text.splitlines():
        if not raw_line.startswith(("diff --git ", "--- ", "+++ ")):
            continue
        lower = raw_line.lower()
        if "/.mcp.json" in lower or " .mcp.json" in lower or lower.endswith(".mcp.json"):
            return "diff introduces forbidden .mcp.json file"
        if "/.git/" in lower or " .git/" in lower or "/../" in lower or " ../" in lower:
            return "diff attempts forbidden .git or parent traversal path"
    return None


def verdict(
    verdict_str: str,
    score: float,
    summary: str,
    *,
    needs_human_gate: bool = False,
    metadata: dict[str, str] | None = None,
) -> int:
    payload: dict[str, object] = {
        "protocol": PROTOCOL,
        "scorer": "oap-score-proofrig",
        "verdict": verdict_str,
        "score": score,
        "summary": sanitize(summary),
    }
    if needs_human_gate:
        payload["needs_human_gate"] = True
    if metadata:
        payload["metadata"] = {
            sanitize(str(k), 64): sanitize(str(v), 128)
            for k, v in metadata.items()
            if str(k).strip()
        }
    return emit(payload)


def parse_timeout() -> int:
    raw = os.environ.get("PROOFRIG_TIMEOUT_S", "120").strip()
    try:
        val = int(raw)
        return max(5, min(val, 600))
    except ValueError:
        return 120


def map_run_record(record: object, rc: int) -> int:
    if not isinstance(record, dict):
        return verdict("FAIL", 0.0, "proofrig emitted non-object run-record/v1")

    schema = str(record.get("schema") or record.get("record_version") or "").strip()
    if schema != RECORD_SCHEMA:
        return verdict("FAIL", 0.0, f"unexpected proofrig record schema: {schema or 'missing'}")

    scenario_id = str(record.get("scenario_id") or os.environ.get("PROOFRIG_SCENARIO_ID", "")).strip()
    raw_verdict = str(record.get("verdict") or record.get("status") or "").strip().upper()
    summary = str(record.get("summary") or "").strip()

    passed_sched = record.get("fault_schedules_passed")
    total_sched = record.get("fault_schedules_total")
    inv_failed = record.get("invariants_failed", 0)
    if not isinstance(passed_sched, int) or isinstance(passed_sched, bool):
        return verdict("FAIL", 0.0, "run-record/v1 missing integer fault_schedules_passed")
    if not isinstance(total_sched, int) or isinstance(total_sched, bool):
        return verdict("FAIL", 0.0, "run-record/v1 missing integer fault_schedules_total")
    if not isinstance(inv_failed, int) or isinstance(inv_failed, bool) or inv_failed < 0:
        return verdict("FAIL", 0.0, "run-record/v1 missing valid invariants_failed")

    meta = {
        "schema": RECORD_SCHEMA,
        "isolation": "network=none,pull=never",
        "fault_schedules_passed": str(passed_sched),
        "fault_schedules_total": str(total_sched),
        "invariants_failed": str(inv_failed),
    }
    if scenario_id:
        meta["scenario_id"] = scenario_id

    if raw_verdict == "FAIL" or inv_failed > 0:
        return verdict(
            "FAIL",
            0.0,
            summary or f"proofrig {scenario_id or 'eval'} failed ({passed_sched}/{total_sched} schedules, {inv_failed} invariant failures)",
            metadata=meta,
        )

    if raw_verdict in ("AMBIGUOUS", "INCONCLUSIVE", "PARTIAL") or total_sched == 0:
        return verdict(
            "AMBIGUOUS",
            0.5,
            summary or f"proofrig {scenario_id or 'eval'} returned ambiguous evidence requiring human review",
            needs_human_gate=True,
            metadata=meta,
        )

    if raw_verdict == "PASS" and rc == 0 and total_sched > 0 and passed_sched == total_sched and inv_failed == 0:
        return verdict(
            "PASS",
            1.0,
            summary or f"proofrig {scenario_id or 'eval'} passed {passed_sched}/{total_sched} withheld fault schedules",
            metadata=meta,
        )

    if passed_sched < total_sched:
        return verdict(
            "FAIL",
            0.0,
            summary or f"proofrig {scenario_id or 'eval'} passed only {passed_sched}/{total_sched} fault schedules",
            metadata=meta,
        )

    return verdict(
        "FAIL",
        0.0,
        summary or f"proofrig exited {rc} with unrecognized verdict {raw_verdict or 'empty'}",
        metadata=meta,
    )


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit_error("invalid JSON request")

    if not isinstance(req, dict):
        return emit_error("request must be a JSON object")
    if req.get("protocol") != PROTOCOL or req.get("op") != "score":
        return emit_error("unsupported protocol or op")

    raw_exit = req.get("exit_code", 0)
    if isinstance(raw_exit, bool) or not isinstance(raw_exit, int):
        return emit_error("exit_code must be an integer")
    if raw_exit != 0:
        return verdict("FAIL", 0.0, f"candidate variant exited with non-zero status {raw_exit}")

    raw_diff = req.get("diff", "")
    if raw_diff is None:
        diff_text = ""
    elif isinstance(raw_diff, str):
        diff_text = raw_diff
    else:
        return emit_error("diff must be a string")

    forbidden = diff_has_forbidden_paths(diff_text)
    if forbidden is not None:
        return verdict("FAIL", 0.0, forbidden)

    proofrig_bin = os.environ.get("PROOFRIG_BIN", "proofrig").strip() or "proofrig"
    pack_path = os.environ.get("PROOFRIG_PACK", "").strip()
    if not pack_path:
        return emit_error("PROOFRIG_PACK environment variable is required")

    scenario_id = os.environ.get("PROOFRIG_SCENARIO_ID", "").strip()
    timeout_s = parse_timeout()

    raw_work_dir = req.get("work_dir", "")
    work_dir = raw_work_dir.strip() if isinstance(raw_work_dir, str) else ""

    with tempfile.TemporaryDirectory(prefix="oap-proofrig-") as tmpdir:
        tmp = Path(tmpdir)
        patch_file = tmp / "candidate.patch"
        record_file = tmp / "run-record.json"
        patch_file.write_text(diff_text, encoding="utf-8")

        # Hard offline OCI grading invariant: always pass --network=none and --pull=never.
        argv = [
            proofrig_bin,
            "eval",
            "--pack",
            pack_path,
            "--patch",
            str(patch_file),
            "--network=none",
            "--pull=never",
            "--output",
            str(record_file),
        ]
        if scenario_id:
            argv.extend(["--scenario", scenario_id])
        if work_dir:
            wp = Path(work_dir)
            if not wp.is_symlink() and wp.is_dir():
                argv.extend(["--workdir", str(wp.resolve(strict=True))])

        iso_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(tmp),
            "TMPDIR": str(tmp),
            "LC_ALL": "C.UTF-8",
        }
        try:
            proc = subprocess.run(
                argv,
                cwd=str(tmp),
                env=iso_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_s,
                check=False,
            )
        except FileNotFoundError:
            return emit_error("proofrig binary not found")
        except subprocess.TimeoutExpired:
            return verdict("FAIL", 0.0, f"proofrig eval timed out after {timeout_s}s")
        except OSError:
            return emit_error("failed launching proofrig eval")

        raw_record = ""
        if record_file.is_file():
            try:
                raw_record = record_file.read_text(encoding="utf-8")
            except OSError:
                return verdict("FAIL", 0.0, "cannot read proofrig run-record/v1 artifact")
        elif proc.stdout.strip():
            raw_record = proc.stdout.strip()
        else:
            return verdict("FAIL", 0.0, f"proofrig produced no run-record/v1 output (exit {proc.returncode})")

        try:
            record = json.loads(raw_record)
        except json.JSONDecodeError:
            return verdict("FAIL", 0.0, "proofrig emitted malformed JSON run-record/v1")

        return map_run_record(record, proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
