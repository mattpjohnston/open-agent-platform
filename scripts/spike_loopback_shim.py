#!/usr/bin/env python3
"""In-container TCP loopback to bind-mounted UDS forwarder for ASK-003 Part A."""

from __future__ import annotations

import argparse
import signal
import socket
import socketserver
import threading


def relay_one_way(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class LoopbackShimServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], sock_path: str) -> None:
        self.sock_path = sock_path
        super().__init__(server_address, LoopbackShimHandler)


class LoopbackShimHandler(socketserver.BaseRequestHandler):
    server: LoopbackShimServer

    def handle(self) -> None:
        client: socket.socket = self.request
        try:
            first_chunk = client.recv(65536)
        except OSError:
            return
        if not first_chunk:
            return

        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(self.server.sock_path)
            upstream.sendall(first_chunk)
            t1 = threading.Thread(target=relay_one_way, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=relay_one_way, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            upstream.close()


def parse_listen(raw: str) -> tuple[str, int]:
    host, sep, port_str = raw.rpartition(":")
    if not sep or not host:
        raise ValueError(f"Invalid --listen value: {raw}")
    return host, int(port_str)


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward 127.0.0.1 TCP to a Unix domain socket.")
    parser.add_argument("--listen", default="127.0.0.1:18080")
    parser.add_argument("--sock", default="/run/oap-proxy/proxy.sock")
    args = parser.parse_args()

    server = LoopbackShimServer(parse_listen(args.listen), args.sock)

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
