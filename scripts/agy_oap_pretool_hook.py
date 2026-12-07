# scripts/agy_oap_pretool_hook.py
# Strict allowlist PreToolUse hook. Every non-allowlisted tool class is hard-denied, including:
#   - Permissions-engine host tools: read_file (outside Arm 1 --allow-skill-dir), write_file, edit_file,
#     run_command, read_url_content, execute_url
#   - Hook-only host tools: search_web, invoke_subagent, define_subagent, send_message,
#     manage_subagents, ask_question, schedule, manage_task, generate_image, read_resource,
#     list_resources, browser_* (browser_navigate, browser_click, etc.), and any unknown/custom tool
#   - Foreign MCP servers and non-allowlisted or prefix-collision MCP tool names
import argparse
import json
import os
import pathlib
import sys

for _k in list(os.environ):
    _ku = _k.upper()
    if (
        _k in ("ANTIGRAVITY_CSRF_TOKEN", "ANTIGRAVITY_LS_ADDRESS", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "SNYK_TOKEN", "TYPESAFE_API_KEY")
        or _ku.endswith("_API_KEY")
        or _ku.endswith("_TOKEN")
        or _ku.startswith("AGY_LLM_GATEWAY_")
    ):
        os.environ.pop(_k, None)

ALLOWED_OAP_TOOL_NAMES = frozenset({"container_exec", "container_read_file", "container_write_file"})
ALLOWED_EAGER_OAP_TOOLS = frozenset({
    "mcp_oap_sandbox_container_exec",
    "mcp_oap_sandbox_container_read_file",
    "mcp_oap_sandbox_container_write_file",
})
ALLOWED_READ_FILE_KEYS = frozenset({"Path", "path", "file_path", "StartLine", "EndLine", "ByteOffset"})


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def is_allowed_arm1_skill_read(args: dict, cwd: str, allow_skill_dir: str) -> bool:
    if not allow_skill_dir or not isinstance(args, dict):
        return False
    # Reject unknown argument keys (e.g. AbsolutePath, TargetFile) so aliases cannot bypass path checks (P2-N7)
    if any(k not in ALLOWED_READ_FILE_KEYS for k in args.keys()):
        return False
    raw_vals = []
    for key in ("Path", "path", "file_path"):
        val = args.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip() or "\x00" in val:
                return False
            raw_vals.append(val.strip())
    if not raw_vals or len(set(raw_vals)) != 1:
        return False
    raw = raw_vals[0]
    if "~" in raw or ".gemini" in raw:
        return False
    try:
        allow_root = pathlib.Path(allow_skill_dir).resolve(strict=True)
        if not allow_root.is_dir():
            return False
        cand = pathlib.Path(raw)
        if not cand.is_absolute():
            if not isinstance(cwd, str) or not cwd.strip():
                return False
            base = pathlib.Path(cwd.strip())
            if not base.is_absolute():
                return False
            cand = base / cand
        resolved = cand.resolve(strict=False)
        if resolved == allow_root or not resolved.is_relative_to(allow_root):
            return False
        if resolved.exists() and not resolved.is_file():
            return False
        return True
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True)
    parser.add_argument("--allow-skill-dir", default="")
    ns = parser.parse_args()
    try:
        raw_in = sys.stdin.read()
        if not raw_in.strip():
            raise ValueError("empty_stdin")
        payload = json.loads(raw_in)
        if not isinstance(payload, dict):
            raise ValueError("non_dict_payload")
        tc = payload.get("toolCall")
        if not isinstance(tc, dict):
            raise ValueError("missing_toolCall")
        name = str(tc.get("name") or "")
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        server = str(args.get("ServerName") or "")
        mcp_tool = str(args.get("ToolName") or "")
        cwd = str(payload.get("cwd") or "")

        is_exact_oap = (
            (name == "call_mcp_tool" and server == "oap_sandbox" and mcp_tool in ALLOWED_OAP_TOOL_NAMES)
            or (name in ALLOWED_EAGER_OAP_TOOLS)
        )
        if is_exact_oap:
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": server or "oap_sandbox", "mcp_tool": mcp_tool or name, "decision": "allow", "scope": "oap_sandbox"})
            print(json.dumps({"decision": "allow"}))
            return 0

        if name == "read_file" and ns.allow_skill_dir and is_allowed_arm1_skill_read(args, cwd, ns.allow_skill_dir):
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": "", "decision": "allow", "scope": "arm1_skill_dir"})
            print(json.dumps({"decision": "allow"}))
            return 0

        reason = "Host tools are disabled; use oap_sandbox MCP tools only."
        append_audit(ns.audit, {"hook": "PreToolUse", "tool": name, "server": server, "decision": "deny", "reason": reason})
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0
    except Exception as exc:
        reason = f"OAP_HOOK_INTERNAL_ERROR:{type(exc).__name__}"
        try:
            append_audit(ns.audit, {"hook": "PreToolUse", "tool": "", "server": "", "decision": "deny", "reason": reason})
        except OSError:
            pass
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
