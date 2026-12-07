#!/usr/bin/env python3
"""Zero-spend mock upstream HTTP server for ASK-003 Part A Checks 8a-8c."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ALLOWED_PATHS = frozenset({"/v1/chat/completions", "/v1/messages"})
PLACEHOLDER_TOKEN = "oap-proxy-placeholder"
TEST_MARKER_HEADER = "X-OAP-Test-Marker"
TEST_MARKER_VALUE = "host-injected"
MAX_TOKEN_KEYS = ("max_tokens", "max_completion_tokens", "max_output_tokens")


class MockUpstreamServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], log_path: str) -> None:
        super().__init__(server_address, MockUpstreamHandler)
        self.log_path = log_path
        self.log_lock = threading.Lock()

    def write_log(self, line: str) -> None:
        if not self.log_path:
            return
        path = Path(self.log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()


class MockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MockUpstreamServer

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def _write_sse(self, text: str) -> bool:
        try:
            self.wfile.write(text.encode("utf-8"))
            self.wfile.flush()
            return True
        except OSError:
            return False

    def _stream_openai(
        self,
        model: str,
        n_chunks: int,
        k_tokens: int,
        drop_after: int | None,
        error_after: int | None,
    ) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        chunk_text = "a" * (3 * k_tokens)
        for i in range(1, n_chunks + 1):
            frame = {
                "id": "chatcmpl-spike-mock",
                "object": "chat.completion.chunk",
                "model": model,
                "choices": [{"index": 0, "delta": {"content": chunk_text}, "finish_reason": None}],
            }
            if not self._write_sse(f"data: {json.dumps(frame)}\n\n"):
                return
            if drop_after is not None and i >= drop_after:
                return
            if error_after is not None and i >= error_after:
                err = {"type": "error", "error": {"type": "api_error", "message": "simulated upstream error"}}
                self._write_sse(f"event: error\ndata: {json.dumps(err)}\n\n")
                return

        out_tokens = n_chunks * k_tokens
        final_frame = {
            "id": "chatcmpl-spike-mock",
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [],
            "usage": {
                "prompt_tokens": 30,
                "completion_tokens": out_tokens,
                "total_tokens": 30 + out_tokens,
            },
        }
        if not self._write_sse(f"data: {json.dumps(final_frame)}\n\n"):
            return
        self._write_sse("data: [DONE]\n\n")

    def _stream_anthropic(
        self,
        model: str,
        n_chunks: int,
        k_tokens: int,
        drop_after: int | None,
        error_after: int | None,
    ) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        msg_start = {
            "type": "message_start",
            "message": {
                "id": "msg-spike-mock",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [],
                "usage": {"input_tokens": 30, "output_tokens": 0},
            },
        }
        if not self._write_sse(f"event: message_start\ndata: {json.dumps(msg_start)}\n\n"):
            return
        if not self._write_sse('event: ping\ndata: {"type": "ping"}\n\n'):
            return

        payload_bytes = 3 * k_tokens
        text_started = False
        for i in range(1, n_chunks + 1):
            if i == 1:
                if not self._write_sse(
                    'event: content_block_start\ndata: {"type": "content_block_start", "index": 0, '
                    '"content_block": {"type": "thinking", "thinking": ""}}\n\n'
                ):
                    return
                delta = {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "thinking_delta", "thinking": "t" * payload_bytes},
                }
                if not self._write_sse(f"event: content_block_delta\ndata: {json.dumps(delta)}\n\n"):
                    return
                if not self._write_sse(
                    'event: content_block_stop\ndata: {"type": "content_block_stop", "index": 0}\n\n'
                ):
                    return
            elif i == 2:
                if not self._write_sse(
                    'event: content_block_start\ndata: {"type": "content_block_start", "index": 1, '
                    '"content_block": {"type": "tool_use", "id": "tu_1", "name": "noop", "input": {}}}\n\n'
                ):
                    return
                delta = {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "input_json_delta", "partial_json": "j" * payload_bytes},
                }
                if not self._write_sse(f"event: content_block_delta\ndata: {json.dumps(delta)}\n\n"):
                    return
                if not self._write_sse(
                    'event: content_block_stop\ndata: {"type": "content_block_stop", "index": 1}\n\n'
                ):
                    return
            else:
                if not text_started:
                    if not self._write_sse(
                        'event: content_block_start\ndata: {"type": "content_block_start", "index": 2, '
                        '"content_block": {"type": "text", "text": ""}}\n\n'
                    ):
                        return
                    text_started = True
                delta = {
                    "type": "content_block_delta",
                    "index": 2,
                    "delta": {"type": "text_delta", "text": "a" * payload_bytes},
                }
                if not self._write_sse(f"event: content_block_delta\ndata: {json.dumps(delta)}\n\n"):
                    return

            if drop_after is not None and i >= drop_after:
                return
            if error_after is not None and i >= error_after:
                err = {"type": "error", "error": {"type": "api_error", "message": "simulated upstream error"}}
                self._write_sse(f"event: error\ndata: {json.dumps(err)}\n\n")
                return

        if text_started:
            if not self._write_sse(
                'event: content_block_stop\ndata: {"type": "content_block_stop", "index": 2}\n\n'
            ):
                return
        msg_delta = {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn"},
            "usage": {"output_tokens": n_chunks * k_tokens},
        }
        if not self._write_sse(f"event: message_delta\ndata: {json.dumps(msg_delta)}\n\n"):
            return
        self._write_sse('event: message_stop\ndata: {"type": "message_stop"}\n\n')

    def do_POST(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path not in ALLOWED_PATHS:
            self._send_json(404, {"error": "not_found"})
            return

        content_length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(content_length) if content_length > 0 else b""
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except ValueError:
            self._send_json(400, {"error": "invalid_json"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "body_must_be_object"})
            return

        marker_present = self.headers.get(TEST_MARKER_HEADER) == TEST_MARKER_VALUE
        placeholder_absent = all(
            PLACEHOLDER_TOKEN not in val for _, val in self.headers.items()
        )
        received_max_tokens = None
        for key in MAX_TOKEN_KEYS:
            if key in body and isinstance(body[key], int):
                received_max_tokens = body[key]
                break

        log_fields = [
            "forwarded_request=True",
            f"path={parts.path}",
            f"marker_present={marker_present}",
            f"placeholder_absent={placeholder_absent}",
        ]
        if received_max_tokens is not None:
            log_fields.append(f"received_max_tokens={received_max_tokens}")
        self.server.write_log(" ".join(log_fields))

        qs = parse_qs(parts.query)
        if "delay_sec" in qs:
            try:
                delay = max(0.0, float(qs["delay_sec"][0]))
            except ValueError:
                delay = 0.0
            if delay > 0:
                time.sleep(delay)

        model = str(body.get("model") or "spike-mock")
        if body.get("stream") is True:
            n_chunks = max(1, int(qs.get("stream_chunks", ["3"])[0]))
            k_tokens = max(1, int(qs.get("tokens_per_chunk", ["10"])[0]))
            drop_after = int(qs["drop_after_chunks"][0]) if "drop_after_chunks" in qs else None
            error_after = int(qs["emit_error_after_chunks"][0]) if "emit_error_after_chunks" in qs else None
            if parts.path == "/v1/messages":
                self._stream_anthropic(model, n_chunks, k_tokens, drop_after, error_after)
            else:
                self._stream_openai(model, n_chunks, k_tokens, drop_after, error_after)
            return

        if parts.path == "/v1/messages":
            self._send_json(
                200,
                {
                    "id": "msg-spike-mock",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": "pong"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 30, "output_tokens": 40},
                },
            )
        else:
            self._send_json(
                200,
                {
                    "id": "chatcmpl-spike-mock",
                    "object": "chat.completion",
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "pong"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 40, "total_tokens": 70},
                },
            )

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(404, {"error": "not_found"})


def parse_listen(raw: str) -> tuple[str, int]:
    host, sep, port_str = raw.rpartition(":")
    if not sep or not host:
        raise ValueError(f"Invalid --listen value: {raw}")
    return host, int(port_str)


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-spend mock upstream for ASK-003 Part A.")
    parser.add_argument("--listen", default="127.0.0.1:18089")
    parser.add_argument("--log", default=os.environ.get("OAP_MOCK_UPSTREAM_LOG", ""))
    args = parser.parse_args()

    addr = parse_listen(args.listen)
    server = MockUpstreamServer(addr, args.log)

    def _shutdown(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
