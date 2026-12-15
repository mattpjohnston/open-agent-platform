#!/usr/bin/env python3
"""Reference oap.plugin.v1 external auth-signer plugin (HMAC-SHA256)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time


def emit(payload: dict[str, object]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def main() -> int:
    try:
        req = json.load(sys.stdin)
    except Exception:
        return emit({"protocol": "oap.plugin.v1", "error": "invalid JSON request"})

    if req.get("protocol") != "oap.plugin.v1" or req.get("op") != "sign_request":
        return emit({"protocol": "oap.plugin.v1", "error": "unsupported protocol or op"})

    secret = os.environ.get("OAP_SIGNER_SECRET", "").strip()
    if not secret:
        return emit({"protocol": "oap.plugin.v1", "error": "OAP_SIGNER_SECRET is unset"})

    timestamp = os.environ.get("OAP_SIGNER_TIMESTAMP", "").strip() or str(int(time.time()))
    method = str(req.get("method") or "POST").upper()
    url = str(req.get("url") or "")
    body_sha256 = str(req.get("body_sha256") or "")

    canonical = f"{method}\n{url}\n{body_sha256}\n{timestamp}".encode("utf-8")
    sig_hex = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    return emit({
        "protocol": "oap.plugin.v1",
        "headers": {
            "Authorization": "Bearer hmac-v1",
            "X-OAP-Signature": sig_hex,
            "X-OAP-Timestamp": timestamp,
        },
    })


if __name__ == "__main__":
    raise SystemExit(main())
