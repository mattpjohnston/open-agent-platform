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

PROTOCOL = "oap.plugin.v1"
STATE_PREFIX = "oap-cmd-runner-"
EXEC_TIMEOUT_SECS = 300


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def emit_error(msg: str) -> int:
    return emit({"protocol": PROTOCOL, "error": msg})


def validate_host_dir(raw: object) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("directory must be a non-empty string")
    candidate = Path(raw)
    if candidate.is_symlink():
        raise ValueError("directory symlink rejected")
    if not candidate.is_dir():
        raise ValueError("directory missing")
    return candidate.resolve(strict=True)


def safe_exec_dir(work_dir: object, rel_dir: object) -> Path:
    root = validate_host_dir(work_dir)
    if rel_dir is None or rel_dir == "":
        return root
    if not isinstance(rel_dir, str):
        raise ValueError("exec dir must be a string")
    rel_path = Path(rel_dir)
    if rel_path.is_absolute():
        raise ValueError("absolute exec dir rejected")
    target = (root / rel_path).resolve(strict=True)
    if not target.is_dir() or not target.is_relative_to(root):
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


def is_owned_state_dir(raw_path: object) -> Path | None:
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
        return None
    try:
        candidate = Path(raw_path)
        if not candidate.is_absolute() or ".." in candidate.parts:
            return None
        if not candidate.name.startswith(STATE_PREFIX) or candidate.is_symlink():
            return None
        temp_root = Path(tempfile.gettempdir()).resolve()
        parent_resolved = candidate.parent.resolve(strict=True)
        if parent_resolved != temp_root:
            return None
        if candidate.exists() and not candidate.is_symlink() and candidate.is_dir():
            return candidate
    except (OSError, ValueError):
        return None
    return None


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit_error("invalid JSON request")

    if not isinstance(req, dict):
        return emit_error("request must be a JSON object")

    if req.get("protocol") != PROTOCOL:
        return emit_error("unsupported plugin protocol")

    op = req.get("op")
    if not isinstance(op, str):
        return emit_error("missing operation")

    if op == "prepare":
        try:
            validate_host_dir(req.get("repo_dir"))
        except (ValueError, OSError) as err:
            return emit_error(f"invalid repo_dir: {err}")
        state_dir = tempfile.mkdtemp(prefix=STATE_PREFIX)
        return emit({
            "protocol": PROTOCOL,
            "meta": {"runner": "reference-command", "state_dir": state_dir},
        })

    if op == "start":
        try:
            validate_host_dir(req.get("work_dir"))
        except (ValueError, OSError):
            return emit_error("work_dir missing")
        return emit({"protocol": PROTOCOL, "work_dir": req["work_dir"]})

    if op == "exec":
        raw_argv = req.get("argv")
        if (
            not isinstance(raw_argv, list)
            or not raw_argv
            or not all(isinstance(a, str) for a in raw_argv)
            or not raw_argv[0].strip()
        ):
            return emit_error("invalid or empty argv")

        raw_env = req.get("env")
        if raw_env is None:
            raw_env = []
        if not isinstance(raw_env, list) or not all(isinstance(x, str) for x in raw_env):
            return emit_error("env must be a list of strings")

        stdin_val = req.get("stdin")
        if stdin_val is None:
            stdin_str = ""
        elif isinstance(stdin_val, str):
            stdin_str = stdin_val
        else:
            return emit_error("stdin must be a string")

        try:
            cwd = safe_exec_dir(req.get("work_dir"), req.get("dir"))
        except (ValueError, OSError):
            return emit_error("invalid exec dir")

        try:
            proc = subprocess.run(
                raw_argv,
                cwd=str(cwd),
                env=build_clean_env(raw_env),
                input=stdin_str,
                capture_output=True,
                text=True,
                timeout=EXEC_TIMEOUT_SECS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return emit_error("command execution timed out")
        except (OSError, ValueError) as err:
            msg = getattr(err, "strerror", None) or str(err) or "execution error"
            return emit_error(f"command execution failed: {msg}")

        return emit({
            "protocol": PROTOCOL,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        })

    if op == "extract_diff":
        try:
            validate_host_dir(req.get("work_dir"))
        except (ValueError, OSError):
            return emit_error("work_dir missing")
        # Return an empty diff so host CommandRunner.ExtractDiff falls back to
        # ExtractSnapshotDiff against HostGitDir instead of running git on the
        # agent-writable work_dir.
        return emit({"protocol": PROTOCOL, "diff": ""})

    if op == "destroy":
        meta = req.get("meta")
        if meta is not None and not isinstance(meta, dict):
            return emit_error("meta must be an object")
        if isinstance(meta, dict):
            target = is_owned_state_dir(meta.get("state_dir"))
            if target is not None:
                shutil.rmtree(target, ignore_errors=True)
        return emit({"protocol": PROTOCOL})

    return emit_error(f"unsupported op: {op}")


if __name__ == "__main__":
    raise SystemExit(main())
