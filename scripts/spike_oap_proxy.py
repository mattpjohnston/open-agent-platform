#!/usr/bin/env python3
"""Host-side Unix domain socket proxy prototype for ASK-003 Part A and Week 2 API mode."""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

ALLOWED_PATHS = frozenset({"/v1/chat/completions", "/v1/messages"})
PLACEHOLDER_TOKEN = "oap-proxy-placeholder"
CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key", "x-goog-api-key")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_TOKEN_KEYS = ("max_tokens", "max_completion_tokens", "max_output_tokens")


class BudgetLedger:
    """Thread-safe budget reservation, reconciliation, and atomic persistence."""

    def __init__(self, ledger_path: str, max_total_usd: float | None) -> None:
        self.ledger_path = Path(ledger_path) if ledger_path else None
        self.max_total_usd = max_total_usd
        self.lock = threading.Lock()
        self.spent_usd = 0.0
        self.in_flight_usd = 0.0
        self.iterations: dict[str, int] = {}
        if self.ledger_path and self.ledger_path.is_file():
            data = json.loads(self.ledger_path.read_text(encoding="utf-8"))
            self.spent_usd = float(data.get("spent_usd", 0.0))

    def _persist_locked(self) -> None:
        if not self.ledger_path:
            return
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.ledger_path.with_suffix(self.ledger_path.suffix + ".tmp")
        tmp.write_text(json.dumps({"spent_usd": round(self.spent_usd, 10)}) + "\n", encoding="utf-8")
        os.replace(tmp, self.ledger_path)

    def try_reserve(
        self,
        peer_key: str,
        max_iterations: int,
        reserved_usd: float,
    ) -> tuple[str | None, float]:
        with self.lock:
            if max_iterations > 0 and self.iterations.get(peer_key, 0) >= max_iterations:
                return "max_iterations", self.spent_usd
            if (
                self.max_total_usd is not None
                and self.spent_usd + self.in_flight_usd + reserved_usd > self.max_total_usd + 1e-12
            ):
                return "budget_exceeded", self.spent_usd
            self.iterations[peer_key] = self.iterations.get(peer_key, 0) + 1
            self.in_flight_usd += reserved_usd
            return None, self.spent_usd

    def snapshot_spent(self) -> float:
        with self.lock:
            return self.spent_usd

    def settle(self, reserved_usd: float, charged_usd: float) -> float:
        with self.lock:
            self.in_flight_usd = max(0.0, self.in_flight_usd - reserved_usd)
            self.spent_usd += charged_usd
            self._persist_locked()
            return self.spent_usd


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        sock_path: str,
        cfg: argparse.Namespace,
        upstream_url: str,
        pricing: dict[str, dict],
        ledger: BudgetLedger,
        api_key: str,
    ) -> None:
        self.sock_path = sock_path
        self.cfg = cfg
        self.upstream_url = upstream_url
        self.upstream_parts = urlsplit(upstream_url)
        self.pricing = pricing
        self.ledger = ledger
        self.api_key = api_key
        self.log_lock = threading.Lock()
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        super().__init__(sock_path, ProxyRequestHandler)
        os.chmod(sock_path, 0o660)

    def write_log(self, line: str) -> None:
        if not self.cfg.log:
            return
        path = Path(self.cfg.log)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()


def extract_peer_key(conn: socket.socket, fallback_sock: str) -> str:
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return f"sock:{fallback_sock}"
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, _uid, _gid = struct.unpack("3i", creds)
    except OSError:
        return f"sock:{fallback_sock}"
    cgroup_path = Path(f"/proc/{pid}/cgroup")
    try:
        cg = cgroup_path.read_text(encoding="utf-8", errors="ignore").strip()
        if cg:
            return f"cgroup:{cg}"
    except OSError:
        pass
    return f"pid:{pid}"


def compute_usd(
    pricing_row: dict,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> float:
    return (
        input_tokens * float(pricing_row.get("input_usd_per_1m", 0.0))
        + output_tokens * float(pricing_row.get("output_usd_per_1m", 0.0))
        + cache_read_tokens * float(pricing_row.get("cache_read_usd_per_1m", 0.0))
        + cache_write_tokens * float(pricing_row.get("cache_write_usd_per_1m", 0.0))
    ) / 1_000_000.0


def extract_sse_delta_text(event_name: str, data_obj: dict) -> str:
    if event_name == "content_block_delta" or data_obj.get("type") == "content_block_delta":
        delta = data_obj.get("delta") or {}
        if isinstance(delta, dict):
            for key in ("text", "thinking", "partial_json"):
                val = delta.get(key)
                if isinstance(val, str):
                    return val
    choices = data_obj.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            delta = first.get("delta") or {}
            if isinstance(delta, dict):
                parts = []
                for key in ("content", "reasoning_content"):
                    val = delta.get(key)
                    if isinstance(val, str):
                        parts.append(val)
                return "".join(parts)
    return ""


class ProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ThreadingUnixHTTPServer

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def address_string(self) -> str:
        return "unix-peer"

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()
        self.close_connection = True

    def _check_inbound_auth(self) -> tuple[bool, str]:
        saw_placeholder = False
        for hdr_name in CREDENTIAL_HEADERS:
            for val in self.headers.get_all(hdr_name) or []:
                cleaned = val.strip()
                if not cleaned:
                    continue
                if cleaned.lower().startswith("bearer "):
                    cleaned = cleaned[7:].strip()
                if not cleaned:
                    continue
                if cleaned != PLACEHOLDER_TOKEN:
                    return False, "rejected"
                saw_placeholder = True
        return True, ("placeholder" if saw_placeholder else "none")

    def _open_upstream_conn(self, timeout_s: float) -> http.client.HTTPConnection:
        parts = self.server.upstream_parts
        host = parts.hostname or "127.0.0.1"
        if parts.scheme == "https":
            return http.client.HTTPSConnection(host, parts.port or 443, timeout=timeout_s)
        return http.client.HTTPConnection(host, parts.port or 80, timeout=timeout_s)

    def _build_outbound_headers(self, path: str, stream: bool) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Connection": "close"}
        if stream:
            headers["Accept"] = "text/event-stream"
        if self.server.cfg.mode == "mock":
            headers["X-OAP-Test-Marker"] = "host-injected"
        else:
            if path == "/v1/messages":
                headers["x-api-key"] = self.server.api_key
            else:
                headers["Authorization"] = f"Bearer {self.server.api_key}"
        return headers

    def _handle_request(self) -> None:
        parts = urlsplit(self.path)
        if parts.path not in ALLOWED_PATHS:
            self.server.write_log(f"mode={self.server.cfg.mode} path={parts.path} status=403 reason=unlisted_path")
            self._send_json(403, {"error": "unlisted_path"})
            return

        auth_ok, auth_state = self._check_inbound_auth()
        if not auth_ok:
            self.server.write_log(
                f"mode={self.server.cfg.mode} path={parts.path} inbound_auth=rejected status=403"
            )
            self._send_json(403, {"error": "inbound_auth_rejected"})
            return

        content_length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        try:
            body_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(body_obj, dict):
            self._send_json(400, {"error": "body_must_be_object"})
            return

        model = str(body_obj.get("model") or "")
        is_stream = body_obj.get("stream") is True
        cfg = self.server.cfg

        pricing_row: dict | None = None
        reserved_usd = 0.0
        est_in_tokens = math.ceil(len(raw_body) / 3) if raw_body else 0

        if cfg.mode == "live":
            pricing_row = self.server.pricing.get(model)
            if not isinstance(pricing_row, dict):
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=403 reason=model_not_priced"
                )
                self._send_json(403, {"error": "model_not_priced"})
                return

            has_tools = bool(body_obj.get("tools") or body_obj.get("functions"))
            if has_tools:
                est_in_tokens += int(pricing_row.get("tool_use_overhead_tokens", 406))

            clamped_out = cfg.max_output_tokens
            if cfg.max_output_tokens > 0:
                found_key = False
                for key in MAX_TOKEN_KEYS:
                    if key in body_obj and isinstance(body_obj[key], int):
                        found_key = True
                        body_obj[key] = min(body_obj[key], cfg.max_output_tokens)
                        clamped_out = body_obj[key]
                if not found_key:
                    body_obj["max_tokens"] = cfg.max_output_tokens
                    clamped_out = cfg.max_output_tokens
            else:
                clamped_out = int(body_obj.get("max_tokens") or 0)

            reserved_usd = compute_usd(pricing_row, est_in_tokens, clamped_out)
            peer_key = extract_peer_key(self.connection, self.server.sock_path)
            refusal, spent_now = self.server.ledger.try_reserve(peer_key, cfg.max_iterations, reserved_usd)
            if refusal == "max_iterations":
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=400 reason=oap_max_iterations_exceeded"
                )
                self._send_json(400, {"error": {"type": "oap_max_iterations_exceeded", "message": "oap_max_iterations_exceeded"}})
                return
            if refusal == "budget_exceeded":
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=402 reason=budget_exceeded cumulative_usd={spent_now:.6f}"
                )
                self._send_json(402, {"error": "oap_budget_exceeded"})
                return

        forward_bytes = json.dumps(body_obj).encode("utf-8")
        upstream_path = parts.path + (f"?{parts.query}" if parts.query else "")
        out_headers = self._build_outbound_headers(parts.path, is_stream)

        conn = self._open_upstream_conn(cfg.timeout_seconds)
        try:
            conn.request("POST", upstream_path, body=forward_bytes, headers=out_headers)
            resp = conn.getresponse()
        except (TimeoutError, socket.timeout):
            conn.close()
            if cfg.mode == "live":
                spent = self.server.ledger.settle(reserved_usd, reserved_usd)
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=504 "
                    f"timeout_charged_usd={reserved_usd:.6f} cumulative_usd={spent:.6f}"
                )
            else:
                self.server.write_log(f"mode=mock path={parts.path} inbound_auth={auth_state} status=504")
            self._send_json(504, {"error": "upstream_timeout"})
            return
        except OSError:
            conn.close()
            if cfg.mode == "live":
                spent = self.server.ledger.settle(reserved_usd, reserved_usd)
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=502 "
                    f"upstream_drop_charged_usd={reserved_usd:.6f} cumulative_usd={spent:.6f}"
                )
            self._send_json(502, {"error": "upstream_connection_error"})
            return

        content_type = resp.getheader("Content-Type") or "application/json"
        if is_stream and resp.status == 200 and "text/event-stream" in content_type.lower():
            self._relay_sse(conn, resp, parts.path, auth_state, pricing_row, est_in_tokens, reserved_usd)
            return

        try:
            resp_bytes = resp.read()
        except (TimeoutError, socket.timeout):
            conn.close()
            if cfg.mode == "live":
                spent = self.server.ledger.settle(reserved_usd, reserved_usd)
                self.server.write_log(
                    f"mode=live path={parts.path} inbound_auth={auth_state} status=504 "
                    f"timeout_charged_usd={reserved_usd:.6f} cumulative_usd={spent:.6f}"
                )
            self._send_json(504, {"error": "upstream_timeout"})
            return
        finally:
            conn.close()

        in_tok = 0
        out_tok = 0
        cache_r = 0
        cache_w = 0
        try:
            resp_json = json.loads(resp_bytes.decode("utf-8"))
            usage = resp_json.get("usage") if isinstance(resp_json, dict) else None
            if isinstance(usage, dict):
                in_tok = int(usage.get("prompt_tokens", usage.get("input_tokens", 0)) or 0)
                out_tok = int(usage.get("completion_tokens", usage.get("output_tokens", 0)) or 0)
                cache_r = int(usage.get("cache_read_input_tokens", 0) or 0)
                cache_w = int(usage.get("cache_creation_input_tokens", 0) or 0)
        except (ValueError, TypeError):
            pass

        if cfg.mode == "live" and pricing_row is not None:
            actual_usd = compute_usd(pricing_row, in_tok, out_tok, cache_r, cache_w)
            spent = self.server.ledger.settle(reserved_usd, actual_usd)
            self.server.write_log(
                f"mode=live path={parts.path} inbound_auth={auth_state} status={resp.status} "
                f"token_source=gateway_wire input_tokens={in_tok} output_tokens={out_tok} "
                f"cumulative_usd={spent:.6f}"
            )
        else:
            self.server.write_log(
                f"mode=mock path={parts.path} inbound_auth={auth_state} status={resp.status} "
                f"token_source=gateway_wire input_tokens={in_tok} output_tokens={out_tok}"
            )

        self.send_response(resp.status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(resp_bytes)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp_bytes)
        self.wfile.flush()
        self.close_connection = True

    def _relay_sse(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        path: str,
        auth_state: str,
        pricing_row: dict | None,
        est_in_tokens: int,
        reserved_usd: float,
    ) -> None:
        cfg = self.server.cfg
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        spent_before = self.server.ledger.snapshot_spent() if cfg.mode == "live" else 0.0
        wire_in: int | None = None
        wire_out: int | None = None
        est_out = 0
        last_delta_est = 0
        saw_terminal = False
        saw_error = False
        mid_stream_aborted = False

        event_lines: list[bytes] = []

        def flush_event(lines: list[bytes]) -> str:
            nonlocal wire_in, wire_out, est_out, last_delta_est, saw_terminal, saw_error, mid_stream_aborted
            if not lines:
                return "ok"
            ev_name = ""
            data_parts: list[str] = []
            for raw_ln in lines:
                s = raw_ln.decode("utf-8", errors="replace").rstrip("\r\n")
                if s.startswith("event:"):
                    ev_name = s[6:].strip()
                elif s.startswith("data:"):
                    data_parts.append(s[5:].strip())
            data_str = "\n".join(data_parts)

            if ev_name == "error":
                saw_error = True
                return "error"

            if data_str == "[DONE]":
                saw_terminal = True
                self.wfile.write(b"".join(lines) + b"\n")
                self.wfile.flush()
                return "done"

            data_obj: dict | None = None
            if data_str:
                try:
                    parsed = json.loads(data_str)
                    if isinstance(parsed, dict):
                        data_obj = parsed
                except ValueError:
                    data_obj = None

            if data_obj is not None:
                if ev_name == "message_start" or data_obj.get("type") == "message_start":
                    msg = data_obj.get("message") or {}
                    usage = msg.get("usage") if isinstance(msg, dict) else None
                    if isinstance(usage, dict) and "input_tokens" in usage:
                        wire_in = int(usage["input_tokens"])
                elif ev_name == "message_delta" or data_obj.get("type") == "message_delta":
                    usage = data_obj.get("usage")
                    if isinstance(usage, dict) and "output_tokens" in usage:
                        wire_out = int(usage["output_tokens"])
                elif ev_name == "message_stop" or data_obj.get("type") == "message_stop":
                    saw_terminal = True
                elif isinstance(data_obj.get("usage"), dict):
                    usage = data_obj["usage"]
                    if "prompt_tokens" in usage:
                        wire_in = int(usage["prompt_tokens"])
                    if "completion_tokens" in usage:
                        wire_out = int(usage["completion_tokens"])

                delta_txt = extract_sse_delta_text(ev_name, data_obj)
                if delta_txt:
                    delta_est = math.ceil(len(delta_txt.encode("utf-8")) / 3)
                    last_delta_est = delta_est
                    if cfg.mode == "live" and pricing_row is not None and cfg.max_total_usd is not None:
                        in_basis = wire_in if wire_in is not None else est_in_tokens
                        next_cost = compute_usd(pricing_row, in_basis, est_out + delta_est)
                        if spent_before + next_cost > cfg.max_total_usd + 1e-12:
                            mid_stream_aborted = True
                            charged = max(reserved_usd, next_cost)
                            spent = self.server.ledger.settle(reserved_usd, charged)
                            self.server.write_log(
                                f"mode=live path={path} inbound_auth={auth_state} status=200 "
                                f"token_source=gateway_wire mid_stream_cap_abort=True "
                                f"abort_charged_usd={charged:.6f} cumulative_usd={spent:.6f}"
                            )
                            return "abort"
                    est_out += delta_est

            self.wfile.write(b"".join(lines) + b"\n")
            self.wfile.flush()
            return "ok"

        stream_read_error = False
        try:
            while True:
                raw_ln = resp.readline()
                if not raw_ln:
                    if event_lines:
                        outcome = flush_event(event_lines)
                        event_lines = []
                        if outcome in ("abort", "error", "done"):
                            break
                    break
                if raw_ln in (b"\n", b"\r\n"):
                    outcome = flush_event(event_lines)
                    event_lines = []
                    if outcome in ("abort", "error", "done"):
                        break
                else:
                    event_lines.append(raw_ln)
        except (http.client.IncompleteRead, TimeoutError, socket.timeout, OSError):
            stream_read_error = True
        finally:
            conn.close()

        if mid_stream_aborted:
            return

        if cfg.mode == "live" and pricing_row is not None:
            if saw_error or stream_read_error or not saw_terminal:
                in_basis = wire_in if wire_in is not None else est_in_tokens
                est_plus_one = compute_usd(pricing_row, in_basis, est_out + last_delta_est)
                charged = max(reserved_usd, est_plus_one)
                spent = self.server.ledger.settle(reserved_usd, charged)
                self.server.write_log(
                    f"mode=live path={path} inbound_auth={auth_state} status=200 "
                    f"token_source=gateway_wire upstream_drop_charged_usd={charged:.6f} "
                    f"cumulative_usd={spent:.6f}"
                )
                return

            final_in = wire_in if wire_in is not None else est_in_tokens
            final_out = wire_out if wire_out is not None else est_out
            actual_usd = compute_usd(pricing_row, final_in, final_out)
            spent = self.server.ledger.settle(reserved_usd, actual_usd)
            self.server.write_log(
                f"mode=live path={path} inbound_auth={auth_state} status=200 "
                f"token_source=gateway_wire input_tokens={final_in} output_tokens={final_out} "
                f"cumulative_usd={spent:.6f}"
            )
        else:
            self.server.write_log(
                f"mode=mock path={path} inbound_auth={auth_state} status=200 "
                f"token_source=gateway_wire input_tokens={wire_in or 0} output_tokens={wire_out or est_out}"
            )

    def do_POST(self) -> None:  # noqa: N802
        self._handle_request()

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request()


def validate_upstream(url: str, mode: str, allow_insecure_loopback: bool) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"Invalid upstream URL: {url}")
    if mode == "mock":
        if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS:
            raise ValueError("Mock mode only forwards to loopback HTTP upstreams")
    elif parts.scheme != "https":
        if not (allow_insecure_loopback and parts.hostname in LOOPBACK_HOSTS):
            raise ValueError("Live mode requires https unless --allow-insecure-loopback is set for loopback")
    return url.rstrip("/")


def main() -> int:
    parser = argparse.ArgumentParser(description="Host UDS proxy prototype for ASK-003 Part A.")
    parser.add_argument("--mode", choices=("mock", "live"), required=True)
    parser.add_argument("--sock", required=True)
    parser.add_argument("--upstream-allowlist", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--allow-insecure-loopback", action="store_true")
    parser.add_argument("--pricing-file", default="")
    parser.add_argument("--ledger-file", default="")
    parser.add_argument("--max-total-usd", type=float, default=None)
    parser.add_argument("--max-output-tokens", type=int, default=0)
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--max-iterations", type=int, default=0)
    cfg = parser.parse_args()

    allowlist = [u.strip() for u in cfg.upstream_allowlist.split(",") if u.strip()]
    if not allowlist:
        sys.stderr.write("EMPTY_UPSTREAM_ALLOWLIST\n")
        return 2
    upstream_url = validate_upstream(allowlist[0], cfg.mode, cfg.allow_insecure_loopback)

    pricing: dict[str, dict] = {}
    api_key = ""
    if cfg.mode == "live":
        api_key = os.environ.get("OAP_UPSTREAM_API_KEY", "").strip()
        if not api_key:
            sys.stderr.write("MISSING_OAP_UPSTREAM_API_KEY\n")
            return 2
        if not cfg.pricing_file or not Path(cfg.pricing_file).is_file():
            sys.stderr.write("MISSING_PRICING_FILE\n")
            return 2
        try:
            loaded = json.loads(Path(cfg.pricing_file).read_text(encoding="utf-8"))
        except ValueError:
            sys.stderr.write("INVALID_PRICING_JSON\n")
            return 2
        if not isinstance(loaded, dict) or not loaded:
            sys.stderr.write("EMPTY_PRICING_FILE\n")
            return 2
        pricing = loaded

    ledger = BudgetLedger(cfg.ledger_file, cfg.max_total_usd)
    server = ThreadingUnixHTTPServer(cfg.sock, cfg, upstream_url, pricing, ledger, api_key)

    def _shutdown(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.exists(cfg.sock):
            try:
                os.unlink(cfg.sock)
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
