# scripts/oap_sandbox_mcp.py
import argparse
import datetime
import json
import os
import pathlib
import posixpath
import re
import subprocess
import sys

for _k in list(os.environ):
    _ku = _k.upper()
    if (
        _k in ("ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "SNYK_TOKEN", "TYPESAFE_API_KEY")
        or _ku.endswith("_API_KEY")
        or _ku.endswith("_TOKEN")
        or _ku.endswith("_SECRET")
        or _ku.startswith("AGY_LLM_GATEWAY_")
    ):
        os.environ.pop(_k, None)

CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{5,127}$")
TOOL_SCHEMAS = [
    {
        "name": "container_exec",
        "description": "Execute a shell command strictly inside the pinned network_mode:none trial container under /app.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["command"],
            "properties": {
                "command": {"type": "string", "minLength": 1},
                "workdir": {"type": "string"},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 60},
            },
        },
    },
    {
        "name": "container_read_file",
        "description": "Read a file inside the pinned trial container under /app (or /etc/hostname, or read-only /runtime/skills on Arm 1).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
            },
        },
    },
    {
        "name": "container_write_file",
        "description": "Write a UTF-8 file strictly inside /app in the pinned trial container.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["path", "content"],
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "content": {"type": "string"},
            },
        },
    },
]

_PY_READER = (
    "import pathlib, sys\n"
    "raw = sys.argv[1]; lim = int(sys.argv[2]); allow_skills = sys.argv[3] == '1'\n"
    "p = pathlib.Path(raw); r = p.resolve()\n"
    "ok = (raw == '/etc/hostname' and str(r) == '/etc/hostname') "
    "or (r == pathlib.Path('/app') or pathlib.Path('/app') in r.parents) "
    "or (allow_skills and (r == pathlib.Path('/runtime/skills') or pathlib.Path('/runtime/skills') in r.parents))\n"
    "assert ok and r.is_file(), f'PATH_FORBIDDEN:{raw}'\n"
    "with r.open('rb') as fh:\n"
    "    sys.stdout.buffer.write(fh.read(lim))\n"
)
_PY_WRITER = (
    "import pathlib, sys; "
    "p = pathlib.Path(sys.argv[1]); par = p.parent.resolve(); "
    "assert par == pathlib.Path('/app') or pathlib.Path('/app') in par.parents, f'PARENT_FORBIDDEN:{p}'; "
    "assert not p.is_symlink(), f'SYMLINK_FORBIDDEN:{p}'; "
    "p.parent.mkdir(parents=True, exist_ok=True); "
    "p.write_bytes(sys.stdin.buffer.read())"
)


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    record = dict(record)
    record["ts_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def validate_container_path(raw: str, allowed_roots: tuple[str, ...], exact_files: tuple[str, ...] = (), allow_root_self: bool = False) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("INVALID_PATH_CHARS")
    if raw.startswith("-") or not raw.startswith("/"):
        raise ValueError("PATH_MUST_BE_ABSOLUTE")
    parts = raw.split("/")
    if ".." in parts:
        raise ValueError("PATH_TRAVERSAL_FORBIDDEN")
    norm = posixpath.normpath(raw)
    if norm in exact_files:
        return norm
    for root in allowed_roots:
        if norm == root:
            if allow_root_self:
                return norm
            raise ValueError("PATH_CANNOT_BE_ROOT_DIR")
        if norm.startswith(root + "/"):
            return norm
    raise ValueError("PATH_OUTSIDE_ALLOWED_ROOT")


def clamp_bytes(data: bytes, limit: int) -> tuple[str, bool, int]:
    truncated = len(data) > limit
    shown = data[:limit]
    return shown.decode("utf-8", errors="replace"), truncated, len(data)


def handle_tool_call(name: str, args: dict, cfg: argparse.Namespace, cid: str) -> tuple[dict, bool]:
    if not isinstance(args, dict):
        append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "ARGS_NOT_OBJECT", "cid_short": cid[:12]})
        return {"error": "ARGS_NOT_OBJECT"}, True

    if name == "container_exec":
        allowed_keys = {"command", "workdir", "timeout_seconds"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd or "\x00" in cmd:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_COMMAND", "cid_short": cid[:12]})
            return {"error": "INVALID_COMMAND"}, True
        raw_wd = args.get("workdir", cfg.workdir)
        try:
            wd = validate_container_path(raw_wd, ("/app",), allow_root_self=True)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        raw_to = args.get("timeout_seconds", cfg.max_timeout_sec)
        if isinstance(raw_to, bool) or not isinstance(raw_to, int) or raw_to < 1:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_TIMEOUT", "cid_short": cid[:12]})
            return {"error": "INVALID_TIMEOUT"}, True
        timeout_s = min(raw_to, cfg.max_timeout_sec)
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", wd, cid, "sh", "-c", "--", cmd]
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s, shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "workdir": wd, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "stdout": "", "stderr": "OAP_MCP_COMMAND_TIMEOUT", "truncated": False}, True
        out_s, out_t, out_n = clamp_bytes(proc.stdout, cfg.max_output_bytes)
        err_s, err_t, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "workdir": wd, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": out_n, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "stdout": out_s, "stderr": err_s, "truncated": out_t or err_t}, proc.returncode != 0

    if name == "container_read_file":
        allowed_keys = {"path", "max_bytes"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        roots = ("/app", "/runtime/skills") if cfg.allow_skills_ro else ("/app",)
        try:
            cpath = validate_container_path(args.get("path"), roots, exact_files=("/etc/hostname",), allow_root_self=False)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        raw_lim = args.get("max_bytes", cfg.max_output_bytes)
        if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or raw_lim < 1:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_MAX_BYTES", "cid_short": cid[:12]})
            return {"error": "INVALID_MAX_BYTES"}, True
        lim = min(raw_lim, cfg.max_output_bytes)
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", "/app", cid, "python3", "-c", _PY_READER, cpath, str(lim), "1" if cfg.allow_skills_ro else "0"]
        try:
            proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=min(15, cfg.max_timeout_sec), shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "content": "", "stderr": "OAP_MCP_COMMAND_TIMEOUT", "truncated": False}, True
        out_s, out_t, out_n = clamp_bytes(proc.stdout, lim)
        err_s, _, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": out_n, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "content": out_s, "stderr": err_s, "truncated": out_t}, proc.returncode != 0

    if name == "container_write_file":
        allowed_keys = {"path", "content"}
        unknown = sorted(set(args.keys()) - allowed_keys)
        if unknown:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": f"UNKNOWN_ARGS:{','.join(unknown)}", "cid_short": cid[:12]})
            return {"error": f"UNKNOWN_ARGS:{','.join(unknown)}"}, True
        try:
            cpath = validate_container_path(args.get("path"), ("/app",), allow_root_self=False)
        except ValueError as exc:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": str(exc), "cid_short": cid[:12]})
            return {"error": str(exc)}, True
        content = args.get("content")
        if not isinstance(content, str):
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "INVALID_CONTENT", "cid_short": cid[:12]})
            return {"error": "INVALID_CONTENT"}, True
        raw_bytes = content.encode("utf-8")
        if len(raw_bytes) > cfg.max_write_bytes:
            append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "WRITE_SIZE_EXCEEDED", "cid_short": cid[:12]})
            return {"error": "WRITE_SIZE_EXCEEDED"}, True
        argv = [cfg.docker_bin, "exec", "-i", "--workdir", "/app", cid, "python3", "-c", _PY_WRITER, cpath]
        try:
            proc = subprocess.run(argv, input=raw_bytes, capture_output=True, timeout=min(15, cfg.max_timeout_sec), shell=False)
        except subprocess.TimeoutExpired:
            append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": 124, "reason": "TIMEOUT"})
            return {"exit_code": 124, "bytes_written": 0, "stderr": "OAP_MCP_COMMAND_TIMEOUT"}, True
        err_s, _, err_n = clamp_bytes(proc.stderr, cfg.max_output_bytes)
        append_audit(cfg.audit, {"tool": name, "decision": "allow", "path": cpath, "cid_short": cid[:12], "exit_code": proc.returncode, "stdout_bytes": 0, "stderr_bytes": err_n})
        return {"exit_code": proc.returncode, "bytes_written": len(raw_bytes) if proc.returncode == 0 else 0, "stderr": err_s}, proc.returncode != 0

    append_audit(cfg.audit, {"tool": name, "decision": "deny", "reason": "UNKNOWN_TOOL", "cid_short": cid[:12]})
    return {"error": f"UNKNOWN_TOOL:{name}"}, True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cid", default="")
    parser.add_argument("--workdir", default="/app")
    parser.add_argument("--docker-bin", default="docker")
    parser.add_argument("--audit", default="")
    parser.add_argument("--max-output-bytes", type=int, default=65536)
    parser.add_argument("--max-write-bytes", type=int, default=262144)
    parser.add_argument("--max-timeout-sec", type=int, default=60)
    parser.add_argument("--allow-skills-ro", action="store_true")
    cfg = parser.parse_args()

    env_cid = os.environ.get("OAP_TRIAL_CID", "").strip()
    cli_cid = cfg.cid.strip()
    if env_cid and cli_cid and env_cid != cli_cid:
        sys.stderr.write("OAP_MCP_CID_MISMATCH\n")
        return 2
    cid = env_cid or cli_cid
    if not cid or not CID_RE.match(cid):
        sys.stderr.write("OAP_MCP_INVALID_CID\n")
        return 2
    cfg.workdir = validate_container_path(cfg.workdir, ("/app",), allow_root_self=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "oap_sandbox", "version": "1.0.0"},
                },
            }
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}
        elif method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            payload, is_err = handle_tool_call(tname, targs, cfg, cid)
            text_out = payload.get("stdout") if (tname == "container_exec" and not is_err and "stdout" in payload) else (
                payload.get("content") if (tname == "container_read_file" and not is_err and "content" in payload) else json.dumps(payload)
            )
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        if req_id is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
