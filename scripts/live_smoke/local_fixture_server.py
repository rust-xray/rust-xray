#!/usr/bin/env python3
"""Deterministic local HTTP targets for the canonical live smoke runner."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

CHUNK_SIZE = 64 * 1024
CHUNK = bytes((index * 73 + 19) % 256 for index in range(CHUNK_SIZE))
XHTTP_PAYLOAD = bytes((index * 73 + 19) % 256 for index in range(65_536))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        print("canonical-fixture " + fmt % args, flush=True)

    def _send(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/quick":
            self._send(b"rust-xray canonical loopback fixture\n")
        elif path == "/download-10mb":
            self._send_repeated(10 * 1024 * 1024)
        elif path == "/download-100mb":
            self._send_repeated(100 * 1024 * 1024)
        elif path == "/xhttp-payload.bin":
            self._send(XHTTP_PAYLOAD)
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/echo":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        self._send(self.rfile.read(length))

    def _send_repeated(self, size: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Connection", "close")
        self.end_headers()
        remaining = size
        while remaining:
            block = CHUNK[: min(CHUNK_SIZE, remaining)]
            self.wfile.write(block)
            remaining -= len(block)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--xhttp-payload-path", required=True, type=Path)
    args = parser.parse_args()
    args.xhttp_payload_path.write_bytes(XHTTP_PAYLOAD)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"canonical-fixture listening host=127.0.0.1 port={server.server_port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
