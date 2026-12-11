#!/usr/bin/env python3
"""Deterministic SOCKS probes for Freedom policy live smoke cases."""

from __future__ import annotations

import queue
import socket
import struct
import sys
import threading
import time
from pathlib import Path


def recv_exact(sock: socket.socket, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        part = sock.recv(size - len(out))
        if not part:
            raise RuntimeError("unexpected EOF during SOCKS handshake")
        out.extend(part)
    return bytes(out)


def socks_reply(sock: socket.socket) -> tuple[int, str, int]:
    head = recv_exact(sock, 4)
    if head[0] != 5:
        raise RuntimeError(f"bad SOCKS version in reply: {head[0]}")
    atyp = head[3]
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(sock, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
    elif atyp == 3:
        size = recv_exact(sock, 1)[0]
        host = recv_exact(sock, size).decode("ascii")
    else:
        raise RuntimeError(f"unsupported SOCKS address type: {atyp}")
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return head[1], host, port


def socks_udp_associate(port: int) -> tuple[socket.socket, socket.socket, tuple[str, int]]:
    control = socket.create_connection(("127.0.0.1", port), timeout=5)
    control.settimeout(5)
    control.sendall(b"\x05\x01\x00")
    if recv_exact(control, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS server refused no-auth method")
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    status, relay_host, relay_port = socks_reply(control)
    if status != 0:
        raise RuntimeError(f"SOCKS UDP ASSOCIATE failed with status {status}")
    relay_port = relay_port or port
    if relay_host in ("0.0.0.0", "::"):
        relay_host = "127.0.0.1"
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    # REALITY's target observation and accepted TLS setup can take about two
    # seconds before the first VLESS UDP response reaches this SOCKS relay.
    udp.settimeout(12)
    return control, udp, (relay_host, relay_port)


def socks_udp_request(host: str, port: int, payload: bytes) -> bytes:
    return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port) + payload


def decode_socks_udp(packet: bytes) -> bytes:
    if len(packet) < 4 or packet[:3] != b"\x00\x00\x00":
        raise RuntimeError("invalid SOCKS UDP response header")
    atyp = packet[3]
    offset = {1: 10, 4: 22}.get(atyp)
    if atyp == 3:
        if len(packet) < 5:
            raise RuntimeError("short SOCKS UDP domain response")
        offset = 7 + packet[4]
    if offset is None or len(packet) < offset:
        raise RuntimeError("invalid SOCKS UDP response address")
    return packet[offset:]


def log_has(path: Path, pattern: str) -> bool:
    try:
        return pattern in path.read_text(errors="replace")
    except FileNotFoundError:
        return False


def sustained_udp(port: int, target_host: str, target_port: int, log_path: Path, timeout_pattern: str) -> None:
    control, udp, relay = socks_udp_associate(port)
    packets = 0

    def exchange(index: int) -> None:
        nonlocal packets
        payload = f"freedom-policy-{index}".encode()
        udp.sendto(socks_udp_request(target_host, target_port, payload), relay)
        response, _ = udp.recvfrom(65535)
        actual = decode_socks_udp(response)
        if actual != payload:
            raise RuntimeError(f"UDP echo mismatch: expected {payload!r}, got {actual!r}")
        packets += 1

    try:
        # Complete REALITY/VLESS setup before timing sustained association
        # activity; the first response includes the camouflage handshake.
        exchange(packets)
        started = time.monotonic()
        while time.monotonic() - started < 4.2:
            exchange(packets)
            if log_has(log_path, timeout_pattern):
                raise RuntimeError("association expired while periodic uplink/downlink traffic continued")
            time.sleep(0.45)
        if packets < 8:
            raise RuntimeError(f"insufficient sustained echo packets: {packets}")
        print(f"sustained_echo_packets={packets} active_seconds={time.monotonic() - started:.2f}", flush=True)

        stopped = time.monotonic()
        while time.monotonic() - stopped < 4.5:
            if log_has(log_path, timeout_pattern):
                elapsed = time.monotonic() - stopped
                # Xray's ActivityTimer samples one activity update per window;
                # a last packet near a sample boundary can use the next full window.
                if elapsed < 2.3 or elapsed > 4.4:
                    raise RuntimeError(f"timeout outside configured sampled window: {elapsed:.2f}s")
                print(f"idle_expiry_seconds={elapsed:.2f}", flush=True)
                return
            time.sleep(0.05)
        raise RuntimeError("server did not log policy-driven idle completion")
    finally:
        udp.close()
        control.close()


def socks_connect(port: int, destination: tuple[str, int]) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS server refused no-auth method")
    host, target_port = destination
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", target_port))
    status, _, _ = socks_reply(sock)
    if status != 0:
        raise RuntimeError(f"SOCKS CONNECT failed with status {status}")
    return sock


def tcp_idle(port: int) -> None:
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target_host, target_port = target.getsockname()
    received: queue.Queue[bytes] = queue.Queue()
    accepted: queue.Queue[socket.socket] = queue.Queue()

    def serve() -> None:
        conn, _ = target.accept()
        accepted.put(conn)
        conn.settimeout(4)
        try:
            received.put(conn.recv(4096))
            while conn.recv(4096):
                pass
        except (TimeoutError, OSError):
            pass
        finally:
            conn.close()
            target.close()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    client = socks_connect(port, (target_host, target_port))
    try:
        client.sendall(b"freedom-policy-tcp")
        conn = accepted.get(timeout=5)
        payload = received.get(timeout=5)
        if payload != b"freedom-policy-tcp":
            raise RuntimeError(f"TCP target received unexpected payload: {payload!r}")
        conn.settimeout(5)
        started = time.monotonic()
        while True:
            data = client.recv(4096)
            if not data:
                break
        elapsed = time.monotonic() - started
        if elapsed < 1.0 or elapsed > 4.0:
            raise RuntimeError(f"TCP idle close outside expected outbound policy window: {elapsed:.2f}s")
        print(f"tcp_idle_close_seconds={elapsed:.2f}", flush=True)
    finally:
        client.close()
        try:
            conn.close()
        except UnboundLocalError:
            pass
        target.close()
        worker.join(timeout=1)


def main(argv: list[str]) -> int:
    if len(argv) == 6 and argv[1] == "sustained":
        sustained_udp(int(argv[2]), argv[3], int(argv[4]), Path(argv[5]), "")
        return 0
    if len(argv) == 7 and argv[1] == "sustained":
        sustained_udp(int(argv[2]), argv[3], int(argv[4]), Path(argv[5]), argv[6])
        return 0
    if len(argv) == 4 and argv[1] == "tcp-idle":
        tcp_idle(int(argv[2]))
        return 0
    print("usage: udp-policy-probes.py sustained SOCKS_PORT TARGET_HOST TARGET_PORT SERVER_LOG LOG_PATTERN", file=sys.stderr)
    print("       udp-policy-probes.py tcp-idle SOCKS_PORT SERVER_LOG", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except Exception as exc:
        print(f"probe failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
