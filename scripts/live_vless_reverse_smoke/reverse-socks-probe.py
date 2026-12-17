#!/usr/bin/env python3
"""Raw TCP probe through SOCKS5 (Xray forward client) for reverse smoke."""

from __future__ import annotations

import socket
import struct
import sys


def socks5_connect(proxy_host: str, proxy_port: int, dest_host: str, dest_port: int) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=10.0)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS greeting failed")
    host_bytes = dest_host.encode("ascii")
    req = bytearray([0x05, 0x01, 0x00, 0x03, len(host_bytes)])
    req.extend(host_bytes)
    req.extend(struct.pack("!H", dest_port))
    sock.sendall(req)
    resp = recv_exact(sock, 4)
    if resp[1] != 0x00:
        raise RuntimeError(f"SOCKS connect failed: {resp!r}")
    atyp = resp[3]
    if atyp == 0x01:
        recv_exact(sock, 4 + 2)
    elif atyp == 0x03:
        length = recv_exact(sock, 1)[0]
        recv_exact(sock, length + 2)
    elif atyp == 0x04:
        recv_exact(sock, 16 + 2)
    return sock


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise RuntimeError(f"connection closed after {len(chunks)} of {length} bytes")
        chunks.extend(part)
    return bytes(chunks)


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
        sock.settimeout(10.0)
        response = bytearray()
        while len(response) < len(payload):
            part = sock.recv(len(payload) - len(response))
            if not part:
                break
            response.extend(part)
    finally:
        sock.close()
    sys.stdout.write(response.decode("ascii", errors="replace"))
    return 0 if len(response) == len(payload) and response == payload else 1


if __name__ == "__main__":
    raise SystemExit(main())
