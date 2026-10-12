#!/usr/bin/env python3
"""Raw TCP probe through SOCKS5 (Xray forward client) for reverse smoke."""

from __future__ import annotations

import socket
import struct
import sys


def socks5_connect(proxy_host: str, proxy_port: int, dest_host: str, dest_port: int) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=10.0)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS greeting failed")
    host_bytes = dest_host.encode("ascii")
    req = bytearray([0x05, 0x01, 0x00, 0x03, len(host_bytes)])
    req.extend(host_bytes)
    req.extend(struct.pack("!H", dest_port))
    sock.sendall(req)
    resp = sock.recv(4)
    if len(resp) < 2 or resp[1] != 0x00:
        raise RuntimeError(f"SOCKS connect failed: {resp!r}")
    atyp = resp[3]
    if atyp == 0x01:
        sock.recv(4 + 2)
    elif atyp == 0x03:
        length = sock.recv(1)[0]
        sock.recv(length + 2)
    elif atyp == 0x04:
        sock.recv(16 + 2)
    return sock


def main() -> int:
    if len(sys.argv) != 6:
        print(
            "usage: reverse-socks-probe.py SOCKS_HOST SOCKS_PORT DEST_HOST DEST_PORT PAYLOAD",
            file=sys.stderr,
        )
        return 2
    socks_host, socks_port_s, dest_host, dest_port_s, payload_s = sys.argv[1:]
    payload = payload_s.encode("ascii")
    sock = socks5_connect(socks_host, int(socks_port_s), dest_host, int(dest_port_s))
    try:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        response = sock.recv(4096)
    finally:
        sock.close()
    sys.stdout.write(response.decode("ascii", errors="replace"))
    return 0 if response == payload else 1


if __name__ == "__main__":
    raise SystemExit(main())
