#!/usr/bin/env python3
"""Deterministic HTTP target used to hold one Mux parent while another resumes."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event

RELEASE = Event()
PAYLOAD = bytes((i * 73 + 19) % 256 for i in range(65536))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if self.path.startswith("/hold/"):
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            if not RELEASE.wait(30):
                self.close_connection = True
                return
            self.wfile.write(b"HOLD")
            self.wfile.flush()
            print(f"hold completed path={self.path}", flush=True)
            return
        if self.path == "/payload.bin":
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(PAYLOAD)
            self.wfile.flush()
            print(f"payload delivered bytes={len(PAYLOAD)}", flush=True)
            return
        if self.path == "/release":
            RELEASE.set()
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"OK")
            return
        self.send_error(404)

    def log_message(self, fmt: str, *args: object) -> None:
        print(fmt % args, flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"zero-rtt mux target listening=127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
