#!/usr/bin/env python3
"""Reference oap.plugin.v1 external auth-signer plugin (HMAC-SHA256)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time

PROTOCOL = "oap.plugin.v1"


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def emit_error(msg: str) -> int:
    return emit({"protocol": PROTOCOL, "error": msg})


def has_control_or_newline(val: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit_error("invalid JSON request")

    if not isinstance(req, dict):
        return emit_error("request must be a JSON object")

    if req.get("protocol") != PROTOCOL or req.get("op") != "sign_request":
        return emit_error("unsupported protocol or op")

    secret = os.environ.get("OAP_SIGNER_SECRET", "").strip()
    if not secret:
        return emit_error("OAP_SIGNER_SECRET is unset")

    ts_override = os.environ.get("OAP_SIGNER_TIMESTAMP", "").strip()
    if ts_override:
        if not (ts_override.isascii() and ts_override.isdigit()):
            return emit_error("OAP_SIGNER_TIMESTAMP must be a non-negative ASCII integer")
        timestamp = ts_override
    else:
        timestamp = str(int(time.time()))

    raw_method = req.get("method", "POST")
    if raw_method is None:
        raw_method = "POST"
    if not isinstance(raw_method, str) or has_control_or_newline(raw_method):
        return emit_error("invalid method")
    method = raw_method.strip().upper()
    if not method or any(ch.isspace() for ch in method):
        return emit_error("invalid method")

    raw_url = req.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip() or has_control_or_newline(raw_url):
        return emit_error("invalid url")
    url = raw_url.strip()

    raw_body_sha = req.get("body_sha256", "")
    if raw_body_sha is None:
        raw_body_sha = ""
    if not isinstance(raw_body_sha, str) or has_control_or_newline(raw_body_sha):
        return emit_error("invalid body_sha256")
    body_sha256 = raw_body_sha.strip()

    canonical = f"{method}\n{url}\n{body_sha256}\n{timestamp}".encode("utf-8")
    sig_hex = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    return emit({
        "protocol": PROTOCOL,
        "headers": {
            "Authorization": "Bearer hmac-v1",
            "X-OAP-Signature": sig_hex,
            "X-OAP-Timestamp": timestamp,
        },
    })


if __name__ == "__main__":
    raise SystemExit(main())
