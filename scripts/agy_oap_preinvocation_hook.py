# scripts/agy_oap_preinvocation_hook.py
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


def append_audit(audit_path: str, record: dict) -> None:
    if not audit_path:
        return
    p = pathlib.Path(audit_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")


def stop_reason_for_file(stop_path: pathlib.Path) -> str:
    try:
        data = json.loads(stop_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("stop_kind") == "hard_timeout":
            return "OAP_HARD_TIMEOUT_STOP_LATCHED"
    except (OSError, ValueError):
        pass
    return "OAP_SEAT_QUOTA_STOP_LATCHED"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", required=True)
    parser.add_argument("--stop-file", default="")
    parser.add_argument("--max-iterations", type=int, default=None)
    ns = parser.parse_args()
    try:
        stop_file_str = ns.stop_file or os.environ.get("OAP_SEAT_STOP_FILE", "")
        max_iters = ns.max_iterations if ns.max_iterations is not None else int(os.environ.get("OAP_MAX_ITERATIONS", "15"))
        raw_in = sys.stdin.read()
        if not raw_in.strip():
            raise ValueError("empty_stdin")
        payload = json.loads(raw_in)
        if not isinstance(payload, dict):
            raise ValueError("non_dict_payload")
        inv = int(payload.get("invocationNum", 0))

        if stop_file_str and pathlib.Path(stop_file_str).exists():
            reason = stop_reason_for_file(pathlib.Path(stop_file_str))
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "terminate", "reason": reason})
            print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
            return 0

        if inv >= max_iters:
            reason = "OAP_MAX_ITERATIONS_REACHED"
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "terminate", "reason": reason})
            print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
            return 0

        append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": inv, "decision": "allow"})
        print(json.dumps({}))
        return 0
    except Exception as exc:
        reason = f"OAP_HOOK_INTERNAL_ERROR:{type(exc).__name__}"
        try:
            append_audit(ns.audit, {"hook": "PreInvocation", "invocationNum": -1, "decision": "terminate", "reason": reason})
        except OSError:
            pass
        print(json.dumps({"injectSteps": [{"errorMessage": {"userMessage": reason}}], "terminationBehavior": "terminate"}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
