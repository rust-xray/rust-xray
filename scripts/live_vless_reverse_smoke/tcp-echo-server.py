#!/usr/bin/env python3
"""Minimal TCP echo server for reverse live smoke."""

from __future__ import annotations

import socket
import sys


def main() -> int:
    port = int(sys.argv[1])
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    while True:
        conn, _peer = listener.accept()
        with conn:
            data = conn.recv(4096)
            if data:
                conn.sendall(data)


if __name__ == "__main__":
    raise SystemExit(main())
