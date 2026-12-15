#!/usr/bin/env python3
"""Reference oap.plugin.v1 external sandbox runner plugin."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def safe_exec_dir(work_dir: str, rel_dir: str) -> Path:
    root = Path(work_dir).resolve(strict=True)
    target = (root / rel_dir).resolve() if rel_dir and not Path(rel_dir).is_absolute() else Path(rel_dir or str(root)).resolve()
    if not target.is_relative_to(root):
        raise ValueError("exec directory escapes sandbox work_dir")
    return target


def build_clean_env(raw_pairs: list[str]) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for kv in raw_pairs:
        if "=" not in kv:
            continue
        k, v = kv.split("=", 1)
        if k:
            env[k] = v
    return env


def git_diff(work_dir: str) -> str:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "-C", work_dir, "add", "-N", "."], env=env, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    res = subprocess.run(["git", "-C", work_dir, "diff", "--no-ext-diff", "HEAD"], env=env, check=True, capture_output=True, text=True)
    return res.stdout


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit({"protocol": "oap.plugin.v1", "error": "invalid JSON request"})

    if req.get("protocol") != "oap.plugin.v1":
        return emit({"protocol": "oap.plugin.v1", "error": "unsupported plugin protocol"})

    op = req.get("op")
    if op == "prepare":
        repo_dir = str(req.get("repo_dir") or "")
        if not repo_dir or not Path(repo_dir).is_dir():
            return emit({"protocol": "oap.plugin.v1", "error": "repo_dir missing"})
        state_dir = tempfile.mkdtemp(prefix="oap-cmd-runner-")
        return emit({
            "protocol": "oap.plugin.v1",
            "meta": {"runner": "reference-command", "state_dir": state_dir},
        })

    if op == "start":
        work_dir = str(req.get("work_dir") or "")
        if not work_dir or not Path(work_dir).is_dir():
            return emit({"protocol": "oap.plugin.v1", "error": "work_dir missing"})
        return emit({"protocol": "oap.plugin.v1", "work_dir": work_dir})

    if op == "exec":
        work_dir = str(req.get("work_dir") or "")
        argv = [str(a) for a in (req.get("argv") or [])]
        if not argv:
            return emit({"protocol": "oap.plugin.v1", "error": "empty argv"})
        try:
            cwd = safe_exec_dir(work_dir, str(req.get("dir") or ""))
        except Exception:
            return emit({"protocol": "oap.plugin.v1", "error": "invalid exec dir"})
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=build_clean_env([str(x) for x in (req.get("env") or [])]),
            input=str(req.get("stdin") or ""),
            capture_output=True,
            text=True,
            check=False,
        )
        return emit({
            "protocol": "oap.plugin.v1",
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        })

    if op == "extract_diff":
        work_dir = str(req.get("work_dir") or "")
        if not work_dir or not Path(work_dir).is_dir():
            return emit({"protocol": "oap.plugin.v1", "error": "work_dir missing"})
        return emit({"protocol": "oap.plugin.v1", "diff": git_diff(work_dir)})

    if op == "destroy":
        meta = req.get("meta") or {}
        state_dir = str(meta.get("state_dir") or "")
        if state_dir.startswith(tempfile.gettempdir()):
            shutil.rmtree(state_dir, ignore_errors=True)
        return emit({"protocol": "oap.plugin.v1"})

    return emit({"protocol": "oap.plugin.v1", "error": f"unsupported op: {op}"})


if __name__ == "__main__":
    raise SystemExit(main())
