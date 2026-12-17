#!/usr/bin/env python3
"""Plain VLESS TCP client for reverse portal live smoke."""

from __future__ import annotations

import socket
import struct
import sys
import uuid


def build_vless_tcp_request(
    user_id: uuid.UUID, dest_host: str, dest_port: int, payload: bytes
) -> bytes:
    wire = bytearray()
    wire.append(0)  # version
    wire.extend(user_id.bytes)
    wire.append(0)  # addons length
    wire.append(0x01)  # TCP
    wire.extend(struct.pack("!H", dest_port))
    parts = dest_host.split(".")
    if len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
        wire.append(0x01)  # IPv4
        wire.extend(int(part) for part in parts)
    else:
        host_bytes = dest_host.encode("ascii")
        wire.append(0x02)  # domain
        wire.append(len(host_bytes))
        wire.extend(host_bytes)
    wire.extend(payload)
    return bytes(wire)


def read_vless_response_header(sock: socket.socket, timeout: float = 5.0) -> None:
    sock.settimeout(timeout)
    header = recv_exact(sock, 2)
    _version, addons_len = header
    if addons_len:
        recv_exact(sock, addons_len)


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise RuntimeError(f"connection closed after {len(chunks)} of {length} bytes")
        chunks.extend(part)
    return bytes(chunks)


def main() -> int:
    if len(sys.argv) != 7:
        print(
            "usage: reverse-tcp-probe.py PORTAL_HOST PORTAL_PORT USER_UUID DEST_HOST DEST_PORT PAYLOAD",
            file=sys.stderr,
        )
        return 2
    portal_host, portal_port_s, user_s, dest_host, dest_port_s, payload_s = sys.argv[1:7]
    portal_port = int(portal_port_s)
    dest_port = int(dest_port_s)
    user_id = uuid.UUID(user_s)
    payload = payload_s.encode("ascii")

    sock = socket.create_connection((portal_host, portal_port), timeout=5.0)
    try:
        sock.sendall(build_vless_tcp_request(user_id, dest_host, dest_port, payload))
        read_vless_response_header(sock)
        sock.settimeout(10.0)
        response = recv_exact(sock, len(payload))
    finally:
        sock.close()

    print(response.decode("ascii", errors="replace"))
    return 0 if response == payload else 1


if __name__ == "__main__":
    raise SystemExit(main())
