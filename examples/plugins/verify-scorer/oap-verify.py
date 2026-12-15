#!/usr/bin/env python3
"""Reference oap.plugin.v1 three-way verifier plugin (oap-verify)."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

SENSITIVE_PREFIXES = (".github/", "formal/")
SENSITIVE_FILES = {"go.mod", "go.sum", "Dockerfile", ".oap.yaml"}


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def parse_diff(diff_text: str) -> tuple[list[str], int, bool, bool]:
    files: list[str] = []
    changed_lines = 0
    has_conflict = False
    has_mcp = False

    for line in diff_text.splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                continue
            if raw_path.startswith(("a/", "b/")):
                raw_path = raw_path[2:]
            files.append(raw_path)
            if Path(raw_path).name == ".mcp.json":
                has_mcp = True
            continue
        if line.startswith("diff --git "):
            if ".mcp.json" in line.split():
                has_mcp = True
            continue
        if line.startswith("+") or line.startswith("-"):
            changed_lines += 1
            if line.startswith("+"):
                added = line[1:]
                if added.startswith("<<<<<<< ") or added.rstrip() == "=======" or added.startswith(">>>>>>> "):
                    has_conflict = True
    return files, changed_lines, has_conflict, has_mcp


def run_verify_cmd(work_dir: str, verify_cmd: str) -> int:
    if not verify_cmd:
        return 0
    work_path = Path(work_dir)
    if not work_path.is_dir():
        return 1
    args = shlex.split(verify_cmd)
    if not args:
        return 0
    proc = subprocess.run(
        args,
        cwd=str(work_path),
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(work_path)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    return proc.returncode


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit({"protocol": "oap.plugin.v1", "error": "invalid JSON request"})

    if req.get("protocol") != "oap.plugin.v1" or req.get("op") != "score":
        return emit({"protocol": "oap.plugin.v1", "error": "unsupported protocol or op"})

    exit_code = int(req.get("exit_code", 0))
    if exit_code != 0:
        return emit({
            "protocol": "oap.plugin.v1",
            "scorer": "oap-verify",
            "verdict": "FAIL",
            "score": 0.0,
            "summary": f"variant exited with status {exit_code}",
        })

    diff_text = str(req.get("diff") or "")
    files, changed_lines, has_conflict, has_mcp = parse_diff(diff_text)
    if has_mcp:
        return emit({
            "protocol": "oap.plugin.v1",
            "scorer": "oap-verify",
            "verdict": "FAIL",
            "score": 0.0,
            "summary": "diff introduces forbidden .mcp.json file",
        })
    if has_conflict:
        return emit({
            "protocol": "oap.plugin.v1",
            "scorer": "oap-verify",
            "verdict": "FAIL",
            "score": 0.0,
            "summary": "diff contains unresolved git conflict markers",
        })

    verify_cmd = os.environ.get("OAP_VERIFY_CMD", "").strip()
    work_dir = str(req.get("work_dir") or "")
    if verify_cmd:
        rc = run_verify_cmd(work_dir, verify_cmd)
        if rc != 0:
            return emit({
                "protocol": "oap.plugin.v1",
                "scorer": "oap-verify",
                "verdict": "FAIL",
                "score": 0.0,
                "summary": f"OAP_VERIFY_CMD failed with status {rc}",
            })

    if not diff_text.strip():
        return emit({
            "protocol": "oap.plugin.v1",
            "scorer": "oap-verify",
            "verdict": "AMBIGUOUS",
            "score": 0.5,
            "needs_human_gate": True,
            "summary": "empty diff requires operator confirmation",
        })

    for rel in files:
        if rel in SENSITIVE_FILES or rel.startswith(SENSITIVE_PREFIXES):
            return emit({
                "protocol": "oap.plugin.v1",
                "scorer": "oap-verify",
                "verdict": "AMBIGUOUS",
                "score": 0.5,
                "needs_human_gate": True,
                "summary": f"sensitive path modified ({rel})",
            })

    max_lines_raw = os.environ.get("OAP_VERIFY_MAX_DIFF_LINES", "400").strip()
    try:
        max_lines = max(1, int(max_lines_raw))
    except ValueError:
        max_lines = 400

    if changed_lines > max_lines:
        return emit({
            "protocol": "oap.plugin.v1",
            "scorer": "oap-verify",
            "verdict": "AMBIGUOUS",
            "score": 0.5,
            "needs_human_gate": True,
            "summary": f"diff changed {changed_lines} lines (limit {max_lines})",
        })

    return emit({
        "protocol": "oap.plugin.v1",
        "scorer": "oap-verify",
        "verdict": "PASS",
        "score": 1.0,
        "summary": f"verified {len(set(files))} file(s), {changed_lines} changed line(s)",
    })


if __name__ == "__main__":
    raise SystemExit(main())
