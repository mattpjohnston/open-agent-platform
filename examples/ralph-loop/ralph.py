#!/usr/bin/env python3
"""Minimal coding-agent loop speaking standard OpenAI-compatible HTTP over oap shim."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SYSTEM_PROMPT = (
    "You are an autonomous software engineer editing files in the current workspace. "
    "Respond with a single JSON object matching: "
    '{"done": bool, "summary": str, "edits": [{"path": str, "content": str}]}. '
    "Only return relative paths inside the workspace."
)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Minimal Ralph loop client for oap")
    p.add_argument("--task", default=os.environ.get("OAP_PROMPT", ""), help="task prompt")
    p.add_argument("--model", default=os.environ.get("OAP_MODEL", "gpt-4o-mini"))
    p.add_argument("--max-iters", type=int, default=5)
    p.add_argument("--verify", default="", help="optional verify command run after edits")
    return p.parse_args()


def safe_write_path(root: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path or os.path.isabs(rel_path):
        raise ValueError(f"invalid relative edit path: {rel_path!r}")
    parts = Path(rel_path).parts
    if any(part in ("..", ".git", ".mcp.json", "") for part in parts):
        raise ValueError(f"forbidden path component in {rel_path!r}")
    raw_target = root / rel_path
    if raw_target.is_symlink():
        raise ValueError(f"refusing to write through symlink: {rel_path!r}")
    candidate = raw_target.resolve(strict=False)
    try:
        rel = candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"path escapes workspace root: {rel_path!r}") from exc
    if candidate == root or any(part in ("..", ".git", ".mcp.json") for part in rel.parts):
        raise ValueError(f"resolved path is forbidden: {rel_path!r}")
    return candidate


def extract_json_object(text: str) -> dict[str, object]:
    stripped = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, re.DOTALL)
    if fence:
        stripped = fence.group(1)
    data = json.loads(stripped)
    if not isinstance(data, dict):
        raise ValueError("model reply is not a JSON object")
    return data


def chat_completion(base_url: str, api_key: str, model: str, messages: list[dict[str, str]]) -> str:
    url = base_url.rstrip("/") + "/chat/completions"
    payload = json.dumps({"model": model, "messages": messages}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return str(body["choices"][0]["message"]["content"])


def run_verify(cmd: str) -> tuple[int, str]:
    if not cmd.strip():
        return 0, ""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, env=env)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, combined[:2000]


def main() -> int:
    args = parse_args()
    if not args.task.strip():
        print("ralph: missing --task or OAP_PROMPT", file=sys.stderr)
        return 2

    base_url = os.environ.get("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1")
    api_key = os.environ.get("OPENAI_API_KEY", "oap-placeholder-token")
    root = Path.cwd().resolve()
    messages: list[dict[str, str]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": args.task.strip()},
    ]

    for step in range(1, max(1, args.max_iters) + 1):
        try:
            reply_text = chat_completion(base_url, api_key, args.model, messages)
            reply = extract_json_object(reply_text)
        except (urllib.error.URLError, json.JSONDecodeError, KeyError, ValueError, OSError, IndexError, TypeError) as exc:
            print(f"ralph[iter {step}]: model error: {exc}", file=sys.stderr)
            return 1

        messages.append({"role": "assistant", "content": reply_text})
        edits = reply.get("edits") or []
        if not isinstance(edits, list):
            print(f"ralph[iter {step}]: invalid edits list", file=sys.stderr)
            return 1

        try:
            for item in edits:
                if not isinstance(item, dict):
                    continue
                target = safe_write_path(root, str(item.get("path", "")))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(str(item.get("content", "")), encoding="utf-8")
        except (ValueError, OSError) as exc:
            print(f"ralph[iter {step}]: unsafe edit rejected: {exc}", file=sys.stderr)
            return 1

        summary = str(reply.get("summary", "")).strip()
        print(f"ralph[iter {step}]: applied {len(edits)} edit(s): {summary}", flush=True)

        code, vout = run_verify(args.verify)
        if code == 0 and bool(reply.get("done", False)):
            print("ralph: verification passed; task complete", flush=True)
            return 0

        feedback = f"verify exit={code}\n{vout}" if code != 0 else "verify passed; set done=true if finished."
        messages.append({"role": "user", "content": feedback})

    print("ralph: reached max iterations without passing completion", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
