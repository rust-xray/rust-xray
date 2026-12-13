#!/usr/bin/env python3
"""Exercise fresh and resumed Mux parents using the stock client's SOCKS port."""

from __future__ import annotations

import hashlib
import socket
import struct
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

EXPECTED = bytes((i * 73 + 19) % 256 for i in range(65536))


def exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise RuntimeError(f"early EOF: wanted {size}, got {len(chunks)}")
        chunks.extend(chunk)
    return bytes(chunks)


def connect_socks(proxy_port: int, target_port: int, path: str) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=15)
    sock.settimeout(30)
    sock.sendall(b"\x05\x01\x00")
    if exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS no-auth negotiation failed")
    sock.sendall(
        b"\x05\x01\x00\x01"
        + socket.inet_aton("127.0.0.1")
        + struct.pack("!H", target_port)
    )
    head = exact(sock, 4)
    if head[1] != 0:
        raise RuntimeError(f"SOCKS CONNECT failed: {head!r}")
    if head[3] == 1:
        exact(sock, 4)
    elif head[3] == 3:
        exact(sock, exact(sock, 1)[0])
    elif head[3] == 4:
        exact(sock, 16)
    else:
        raise RuntimeError(f"unsupported SOCKS address type: {head[3]}")
    exact(sock, 2)
    sock.sendall(
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
    )
    header = bytearray()
    while b"\r\n\r\n" not in header:
        byte = exact(sock, 1)
        header.extend(byte)
        if len(header) > 16384:
            raise RuntimeError("HTTP response headers exceeded bound")
    raw_headers, body_prefix = bytes(header).split(b"\r\n\r\n", 1)
    lines = raw_headers.split(b"\r\n")
    if not lines[0].startswith(b"HTTP/1.1 200"):
        raise RuntimeError(f"unexpected target response: {lines[0]!r}")
    content_length = next(
        int(line.split(b":", 1)[1].strip())
        for line in lines[1:]
        if line.lower().startswith(b"content-length:")
    )
    return sock, body_prefix


def read_body(sock: socket.socket, prefix: bytes, size: int) -> bytes:
    body = bytearray(prefix)
    while len(body) < size:
        part = sock.recv(size - len(body))
        if not part:
            raise RuntimeError(f"HTTP body ended early: wanted {size}, got {len(body)}")
        body.extend(part)
    return bytes(body)


def fetch_payload(proxy_port: int, target_port: int, path: Path) -> bytes:
    sock, prefix = connect_socks(proxy_port, target_port, "/payload.bin")
    try:
        body = read_body(sock, prefix, len(EXPECTED))
    finally:
        sock.close()
    if body != EXPECTED:
        raise RuntimeError("resumed Mux TCP response did not match the exact expected payload")
    path.write_bytes(body)
    print(f"resumed child payload bytes={len(body)} sha256={hashlib.sha256(body).hexdigest()}")
    return body


def udp_echo(proxy_port: int, udp_port: int, artifact_path: Path) -> None:
    probe = Path(__file__).resolve().parents[1] / "live_udp_smoke" / "udp-probes.py"
    result = subprocess.run(
        [sys.executable, str(probe), "echo", str(proxy_port), "127.0.0.1", str(udp_port), "4", "1000"],
        check=True,
        capture_output=True,
        text=True,
    )
    artifact_path.write_text(result.stdout)
    print(result.stdout, end="")


def open_udp_association(proxy_port: int, udp_port: int) -> tuple[socket.socket, socket.socket, tuple[str, int], bytes]:
    control = socket.create_connection(("127.0.0.1", proxy_port), timeout=15)
    control.settimeout(15)
    control.sendall(b"\x05\x01\x00")
    if exact(control, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS UDP XUDP negotiation failed")
    control.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
    reply = exact(control, 4)
    if reply[1] != 0:
        raise RuntimeError(f"SOCKS UDP ASSOCIATE failed: {reply!r}")
    if reply[3] == 1:
        bound = exact(control, 6)
    elif reply[3] == 4:
        bound = exact(control, 18)
    elif reply[3] == 3:
        bound = exact(control, exact(control, 1)[0] + 2)
    else:
        raise RuntimeError(f"unsupported SOCKS bound ATYP: {reply[3]}")
    relay = ("127.0.0.1", struct.unpack("!H", bound[-2:])[0] or proxy_port)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(15)
    target_header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_port)
    return control, udp, relay, target_header


def xudp_send_exact(
    udp: socket.socket,
    relay: tuple[str, int],
    target_header: bytes,
    payload: bytes,
) -> bytes:
    udp.sendto(target_header + payload, relay)
    response, _ = udp.recvfrom(65535)
    if not response.startswith(target_header):
        raise RuntimeError("XUDP SOCKS response destination header changed")
    actual = response[len(target_header):]
    if actual != payload:
        raise RuntimeError(f"XUDP datagram mismatch: expected {len(payload)}, got {len(actual)}")
    return actual


def xudp_association(
    proxy_port: int,
    udp_port: int,
    artifact_path: Path,
    rounds: int,
    hold: bool,
) -> tuple[socket.socket, socket.socket] | None:
    control, udp, relay, header = open_udp_association(proxy_port, udp_port)
    try:
        lines = []
        for index in range(rounds):
            size = (1, 17, 255, 1024)[index % 4]
            payload = bytes((index * 17 + offset) % 256 for offset in range(size))
            actual = xudp_send_exact(udp, relay, header, payload)
            digest = hashlib.sha256(actual).hexdigest()
            lines.append(f"xudp datagram round={index} bytes={size} sha256={digest} boundary=exact")
        artifact_path.write_text("\n".join(lines) + "\n")
        print(f"XUDP association verified datagrams={rounds} artifact={artifact_path}")
        if hold:
            return control, udp
        control.close()
        udp.close()
        return None
    except Exception:
        control.close()
        udp.close()
        raise


def main() -> int:
    if len(sys.argv) not in (4, 6):
        print("usage: zero-rtt-mux-probe.py <socks-port> <target-port> <artifact-dir> [tcp|generic-udp|mixed-mux|xudp <udp-port>]", file=sys.stderr)
        return 2
    proxy_port, target_port = int(sys.argv[1]), int(sys.argv[2])
    artifact_dir = Path(sys.argv[3])
    scenario = sys.argv[4] if len(sys.argv) == 6 else "tcp"
    udp_port = int(sys.argv[5]) if len(sys.argv) == 6 else 0
    holds: list[tuple[socket.socket, bytes]] = []
    udp_holds: list[tuple[socket.socket, socket.socket]] = []
    try:
        if scenario == "xudp":
            for index in (1, 2):
                held = xudp_association(
                    proxy_port,
                    udp_port,
                    artifact_dir / f"initial-xudp-{index}.log",
                    1,
                    True,
                )
                if held is None:
                    raise RuntimeError("initial XUDP association did not remain open")
                udp_holds.append(held)
                print(f"initial XUDP child held index={index}")
        else:
            for index in (1, 2):
                sock, prefix = connect_socks(proxy_port, target_port, f"/hold/{index}")
                holds.append((sock, prefix))
                print(f"initial Mux TCP child held index={index}")

        if scenario == "tcp":
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(fetch_payload, proxy_port, target_port, artifact_dir / f"resumed-child-{i}.body")
                    for i in (1, 2)
                ]
                for future in futures:
                    future.result(timeout=30)
        elif scenario == "generic-udp":
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(udp_echo, proxy_port, udp_port, artifact_dir / f"resumed-udp-{i}.log")
                    for i in (1, 2)
                ]
                for future in futures:
                    future.result(timeout=30)
        elif scenario == "mixed-mux":
            with ThreadPoolExecutor(max_workers=2) as pool:
                tcp = pool.submit(fetch_payload, proxy_port, target_port, artifact_dir / "resumed-child-tcp.body")
                udp = pool.submit(udp_echo, proxy_port, udp_port, artifact_dir / "resumed-child-udp.log")
                tcp.result(timeout=30)
                udp.result(timeout=30)
        elif scenario == "xudp":
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(
                        xudp_association,
                        proxy_port,
                        udp_port,
                        artifact_dir / f"resumed-xudp-{index}.log",
                        4,
                        False,
                    )
                    for index in (1, 2)
                ]
                for future in futures:
                    future.result(timeout=30)
        else:
            raise RuntimeError(f"unsupported Mux probe scenario: {scenario}")

        with urllib.request.urlopen(f"http://127.0.0.1:{target_port}/release", timeout=5) as response:
            if response.status != 200 or response.read() != b"OK":
                raise RuntimeError("local target release control failed")

        for index, (sock, prefix) in enumerate(holds, start=1):
            try:
                body = read_body(sock, prefix, 4)
                if body != b"HOLD":
                    raise RuntimeError(f"initial held child {index} response mismatch")
                print(f"initial child completed index={index} body={body!r}")
            finally:
                sock.close()
        for control, udp in udp_holds:
            control.close()
            udp.close()
        udp_holds.clear()
        print("initial and resumed Mux parent payloads verified exactly")
        return 0
    except Exception as exc:
        print(f"Mux 0-RTT probe failed: {exc}", file=sys.stderr)
        return 1
    finally:
        for sock, _ in holds:
            try:
                sock.close()
            except OSError:
                pass
        for control, udp in udp_holds:
            try:
                control.close()
                udp.close()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
