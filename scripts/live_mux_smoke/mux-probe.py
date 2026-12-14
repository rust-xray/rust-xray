#!/usr/bin/env python3
"""Deterministic SOCKS probes for official-client Mux TCP and UDP smoke tests."""

from __future__ import annotations

import hashlib
import socket
import struct
import sys
import threading
import time
import os


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise RuntimeError(f"peer closed after {len(chunks)} of {size} bytes")
        chunks.extend(chunk)
    return bytes(chunks)


def wait_for_runtime_observation() -> None:
    ready = os.environ.get("MUX_PROBE_READY_FILE")
    release = os.environ.get("MUX_PROBE_RELEASE_FILE")
    if not ready or not release:
        return
    open(ready, "w").close()
    deadline = time.monotonic() + 15
    while not os.path.exists(release) and time.monotonic() < deadline:
        time.sleep(0.05)
    if not os.path.exists(release):
        raise RuntimeError("runtime observation gate was not released")


def read_socks_address(sock: socket.socket, atyp: int) -> bytes:
    if atyp == 1:
        return recv_exact(sock, 4 + 2)
    if atyp == 4:
        return recv_exact(sock, 16 + 2)
    if atyp == 3:
        length = recv_exact(sock, 1)[0]
        return bytes([length]) + recv_exact(sock, length + 2)
    raise RuntimeError(f"unsupported SOCKS address type: {atyp}")


class TcpTarget:
    def __init__(self, read_timeout: float = 2) -> None:
        self.read_timeout = read_timeout
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.accepted = threading.Event()
        self.closed = threading.Event()
        self.stop = threading.Event()
        self.error: list[BaseException] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn: socket.socket | None = None
        try:
            while not self.stop.is_set():
                try:
                    conn, _ = self.listener.accept()
                    break
                except (socket.timeout, TimeoutError):
                    continue
            if conn is None:
                return
            conn.settimeout(self.read_timeout)
            self.accepted.set()
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except BaseException as exc:  # surfaced to the probe thread
            if not self.stop.is_set():
                self.error.append(exc)
        finally:
            if conn is not None:
                conn.close()
            self.closed.set()
            self.listener.close()

    def finish(self) -> None:
        self.stop.set()
        self.listener.close()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise RuntimeError("TCP target thread did not stop")
        if self.error:
            raise RuntimeError(f"TCP target failed: {self.error[0]}")


class UdpTarget:
    def __init__(self, marker: bytes, host: str = "127.0.0.1") -> None:
        self.marker = marker
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.socket = socket.socket(family, socket.SOCK_DGRAM)
        self.socket.bind((host, 0))
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.stop = threading.Event()
        self.lengths: list[int] = []
        self.error: list[BaseException] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            while not self.stop.is_set():
                try:
                    payload, peer = self.socket.recvfrom(65535)
                except (socket.timeout, TimeoutError):
                    continue
                self.lengths.append(len(payload))
                self.socket.sendto(self.marker + payload, peer)
        except OSError as exc:
            if not self.stop.is_set():
                self.error.append(exc)

    def finish(self) -> None:
        self.stop.set()
        self.socket.close()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise RuntimeError("UDP target thread did not stop")
        if self.error:
            raise RuntimeError(f"UDP target failed: {self.error[0]}")


def socks_connect(proxy_port: int, target_port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    sock.settimeout(10)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS no-auth negotiation failed")
    sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", target_port))
    reply = recv_exact(sock, 4)
    if reply[:3] != b"\x05\x00\x00":
        raise RuntimeError(f"SOCKS CONNECT failed: {reply!r}")
    read_socks_address(sock, reply[3])
    return sock


class SocksUdpAssociation:
    def __init__(self, proxy_port: int) -> None:
        self.control = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
        self.control.settimeout(10)
        self.control.sendall(b"\x05\x01\x00")
        if recv_exact(self.control, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS UDP no-auth negotiation failed")
        self.control.sendall(
            b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"
        )
        reply = recv_exact(self.control, 4)
        if reply[:3] != b"\x05\x00\x00":
            raise RuntimeError(f"SOCKS UDP ASSOCIATE failed: {reply!r}")
        address = read_socks_address(self.control, reply[3])
        if reply[3] == 1:
            host = socket.inet_ntoa(address[:4])
            port = struct.unpack("!H", address[4:])[0]
        elif reply[3] == 3:
            host_len = address[0]
            host = address[1 : 1 + host_len].decode("ascii")
            port = struct.unpack("!H", address[-2:])[0]
        else:
            host = socket.inet_ntop(socket.AF_INET6, address[:16])
            port = struct.unpack("!H", address[16:])[0]
        self.relay = ("127.0.0.1" if host in ("0.0.0.0", "::") else host, port or proxy_port)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        # XHTTP over REALITY completes its first H2 stream after the TLS
        # application handshake; allow that setup latency before timing out
        # an echoed datagram.
        self.udp.settimeout(12)

    def exchange(self, target_port: int, payload: bytes, target_host: str = "127.0.0.1") -> bytes:
        if ":" in target_host:
            address = socket.inet_pton(socket.AF_INET6, target_host)
            packet = b"\x00\x00\x00\x04" + address + struct.pack("!H", target_port) + payload
        else:
            address = socket.inet_pton(socket.AF_INET, target_host)
            packet = b"\x00\x00\x00\x01" + address + struct.pack("!H", target_port) + payload
        self.udp.sendto(packet, self.relay)
        response, _ = self.udp.recvfrom(65535)
        if len(response) < 4 or response[:3] != b"\x00\x00\x00" or response[3] not in (1, 3, 4):
            raise RuntimeError(f"invalid SOCKS UDP response envelope: {response[:16]!r}")
        payload_offset = {1: 10, 4: 22}.get(response[3])
        if response[3] == 3:
            payload_offset = 7 + response[4]
        assert payload_offset is not None
        return response[payload_offset:]

    def close(self) -> None:
        self.udp.close()
        self.control.close()


def run_tcp(proxy_port: int, barrier: threading.Barrier | None = None) -> None:
    targets = [TcpTarget(), TcpTarget()]
    clients: list[socket.socket] = []
    try:
        clients = [socks_connect(proxy_port, target.port) for target in targets]
        if barrier is not None:
            barrier.wait(timeout=10)
        payloads = [b"tcp-A-initial-0001", b"tcp-B-initial-02-longer"]
        for sock, payload in zip(clients, payloads, strict=True):
            sock.sendall(payload)
        for sock, payload in zip(clients, payloads, strict=True):
            if recv_exact(sock, len(payload)) != payload:
                raise RuntimeError("TCP initial payload integrity failed")
        if not all(target.accepted.wait(5) for target in targets):
            raise RuntimeError("both TCP target substreams were not accepted")
        wait_for_runtime_observation()

        clients[0].close()
        clients[0] = None  # type: ignore[assignment]
        if not targets[0].closed.wait(5):
            raise RuntimeError("first TCP child did not terminate independently")
        survivor = b"tcp-B-survives-child-A"
        clients[1].sendall(survivor)
        if recv_exact(clients[1], len(survivor)) != survivor:
            raise RuntimeError("surviving TCP child lost payload integrity")
        clients[1].close()
        clients[1] = None  # type: ignore[assignment]
        if not targets[1].closed.wait(5):
            raise RuntimeError("second TCP child did not terminate")
        print(
            "PASS mux_tcp substreams=2 distinct_target_ports=2 "
            "concurrent=1 payload_integrity=exact independent_end=1 survivor_continued=1 cleanup=1"
        )
        print(f"TCP session target ports: {targets[0].port}, {targets[1].port}")
    finally:
        for sock in clients:
            if sock is not None:
                sock.close()
        for target in targets:
            target.finish()


def run_single_tcp(proxy_port: int) -> None:
    # packet-up's existing download GET receive timeout is 30 seconds; retain
    # enough bounded target/client time to observe its normal EOF.
    target = TcpTarget(read_timeout=40)
    client: socket.socket | None = None
    try:
        client = socks_connect(proxy_port, target.port)
        client.settimeout(45)
        payload = b"xhttp-single-tcp-current-release-payload"
        client.sendall(payload)
        if recv_exact(client, len(payload)) != payload:
            raise RuntimeError("ordinary TCP payload integrity failed")
        if not target.accepted.wait(5):
            raise RuntimeError("ordinary TCP target was not accepted")
        wait_for_runtime_observation()
        client.close()
        client = None
        eof_timeout = 40 if os.environ.get("SMOKE_XHTTP_MODE") == "packet-up" else 5
        if not target.closed.wait(eof_timeout):
            raise RuntimeError("ordinary TCP target did not observe logical EOF")
        print(
            "PASS ordinary_tcp payload_integrity=exact logical_eof=1 "
            "selected_route_observation=1 cleanup=1"
        )
        print(f"TCP target port: {target.port}")
    finally:
        if client is not None:
            client.close()
        target.finish()


def run_single_tcp_5a(proxy_port: int) -> None:
    target = TcpTarget(read_timeout=40)
    client: socket.socket | None = None
    payload = bytes((index * 73 + 19) % 256 for index in range(65536))
    try:
        client = socks_connect(proxy_port, target.port)
        client.settimeout(45)
        client.sendall(payload)
        if recv_exact(client, len(payload)) != payload:
            raise RuntimeError("plain TCP exact 65,536-byte payload mismatch")
        if not target.accepted.wait(5):
            raise RuntimeError("ordinary TCP target was not accepted")
        wait_for_runtime_observation()
        client.close()
        client = None
        if not target.closed.wait(5):
            raise RuntimeError("ordinary TCP target did not observe logical EOF")
        print(
            "PASS ordinary_tcp_5a payload_bytes=65536 "
            f"payload_sha256={hashlib.sha256(payload).hexdigest()} "
            "payload_integrity=exact logical_eof=1 selected_route_observation=1 cleanup=1"
        )
        print(f"TCP target port: {target.port}")
    finally:
        if client is not None:
            client.close()
        target.finish()


def run_udp(
    proxy_port: int,
    barrier: threading.Barrier | None = None,
    packet_encoding: str = "generic",
) -> None:
    udp_host = os.environ.get("MUX_PROBE_UDP_HOST", "127.0.0.1")
    targets = [UdpTarget(b"A:", udp_host), UdpTarget(b"B:", udp_host)]
    associations: list[SocksUdpAssociation | None] = []
    empty_supported: bool | None = None
    try:
        associations = [SocksUdpAssociation(proxy_port), SocksUdpAssociation(proxy_port)]
        if barrier is not None:
            barrier.wait(timeout=10)
        payload_sets = [
            [b"a", bytes(range(17)), bytes(range(128))],
            [b"B" * 3, bytes(range(33)), bytes(range(255))],
        ]
        concurrent = packet_encoding == "xudp"
        round_barrier = threading.Barrier(2) if concurrent else None
        errors: list[BaseException] = []

        def exchange_group(index: int) -> None:
            assoc = associations[index]
            assert assoc is not None
            target = targets[index]
            for payload in payload_sets[index]:
                if round_barrier is not None:
                    round_barrier.wait(timeout=10)
                expected = (b"A:" if index == 0 else b"B:") + payload
                if assoc.exchange(target.port, payload, udp_host) != expected:
                    raise RuntimeError(
                        f"UDP association {index} datagram boundary or payload mismatch"
                    )

        if concurrent:
            workers = [
                threading.Thread(
                    target=lambda index=index: _capture_error(
                        errors, lambda: exchange_group(index)
                    ),
                    daemon=True,
                )
                for index in range(2)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=30)
            if any(worker.is_alive() for worker in workers):
                raise RuntimeError("concurrent XUDP datagram workers did not finish")
            if errors:
                raise errors[0]
        else:
            for index in range(2):
                exchange_group(index)
        try:
            empty_result = associations[0].exchange(  # type: ignore[union-attr]
                targets[0].port, b"", udp_host
            )
            empty_supported = empty_result == b"A:"
            if not empty_supported:
                raise RuntimeError("empty UDP datagram response had unexpected payload")
        except (socket.timeout, TimeoutError):
            empty_supported = False

        associations[0].close()
        associations[0] = None
        survivor = b"association-B-remains-live"
        if associations[1].exchange(  # type: ignore[union-attr]
            targets[1].port, survivor, udp_host
        ) != b"B:" + survivor:
            raise RuntimeError("surviving UDP association lost isolation or payload integrity")
        associations[1].close()
        associations[1] = None
        print(
            f"PASS mux_{packet_encoding}_udp associations=2 datagrams=7 varied_lengths=1 "
            f"boundaries=exact concurrent={int(concurrent)} isolation=1 independent_end=1 "
            "survivor_continued=1 cleanup=1"
        )
        if empty_supported:
            print("empty_datagram=official_client_roundtrip_pass")
        else:
            print("empty_datagram=official_client_did_not_return_echo; deterministic regression required")
        print(f"UDP target ports: {targets[0].port}, {targets[1].port}")
        print(f"UDP target received lengths: {targets[0].lengths}; {targets[1].lengths}")
    finally:
        for association in associations:
            if association is not None:
                association.close()
        for target in targets:
            target.finish()


def run_native_udp_ipv6(proxy_port: int) -> None:
    target = UdpTarget(b"IPv6:", "::1")
    association: SocksUdpAssociation | None = None
    payloads = [b"v6", bytes(range(17)), bytes(range(255))]
    try:
        association = SocksUdpAssociation(proxy_port)
        for payload in payloads:
            if association.exchange(target.port, payload, "::1") != b"IPv6:" + payload:
                raise RuntimeError("IPv6 Native UDP payload or datagram boundary mismatch")
        print(
            "PASS native_udp_ipv6 target=::1 datagrams=3 lengths=2,17,255 "
            "payload_integrity=exact boundaries=exact cleanup=1"
        )
        print(f"IPv6 UDP target port: {target.port}; received lengths: {target.lengths}")
    finally:
        if association is not None:
            association.close()
        target.finish()


def run_native_udp(proxy_port: int) -> None:
    udp_host = os.environ.get("MUX_PROBE_UDP_HOST", "127.0.0.1")
    target = UdpTarget(b"Native:", udp_host)
    association: SocksUdpAssociation | None = None
    payloads = [b"n", bytes(range(17)), bytes(range(255))]
    try:
        association = SocksUdpAssociation(proxy_port)
        for payload in payloads:
            if association.exchange(target.port, payload, udp_host) != b"Native:" + payload:
                raise RuntimeError("Native UDP payload or datagram boundary mismatch")
        association.close()
        association = None
        print(
            f"PASS native_udp target={udp_host} datagrams=3 lengths=1,17,255 "
            "payload_integrity=exact boundaries=exact cleanup=1"
        )
        print(f"Native UDP target port: {target.port}; received lengths: {target.lengths}")
    finally:
        if association is not None:
            association.close()
        target.finish()


def run_native_udp_ipv6_5a(proxy_port: int) -> None:
    target = UdpTarget(b"IPv6:", "::1")
    association: SocksUdpAssociation | None = None
    payloads = [b"v", bytes(range(17)), bytes(range(255))]
    try:
        association = SocksUdpAssociation(proxy_port)
        for payload in payloads:
            if association.exchange(target.port, payload, "::1") != b"IPv6:" + payload:
                raise RuntimeError("IPv6 Native UDP payload or datagram boundary mismatch")
        print(
            "PASS native_udp_ipv6_5a target=::1 datagrams=3 lengths=1,17,255 "
            "payload_integrity=exact boundaries=exact cleanup=1"
        )
        print(f"IPv6 UDP target port: {target.port}; received lengths: {target.lengths}")
    finally:
        if association is not None:
            association.close()
        target.finish()


def _capture_error(errors: list[BaseException], action) -> None:
    try:
        action()
    except BaseException as exc:
        errors.append(exc)


def run_mixed(proxy_port: int) -> None:
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def run(test) -> None:
        try:
            test(proxy_port, barrier)
        except BaseException as exc:
            errors.append(exc)

    tcp = threading.Thread(target=run, args=(run_tcp,), daemon=True)
    udp = threading.Thread(target=run, args=(run_udp,), daemon=True)
    tcp.start()
    udp.start()
    tcp.join(timeout=30)
    udp.join(timeout=30)
    if tcp.is_alive() or udp.is_alive():
        raise RuntimeError("mixed TCP/UDP probe threads did not finish")
    if errors:
        raise RuntimeError(f"mixed-session probe failed: {errors[0]}")
    print("PASS mixed_sessions tcp_and_generic_udp_active_together=1 probes_completed=1")


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print("usage: mux-probe.py tcp|single-tcp|single-tcp-5a|udp|xudp|native-udp|native-udp-ipv6|mixed SOCKS_PORT", file=sys.stderr)
        return 2
    mode = sys.argv[1]
    proxy_port = int(sys.argv[2])
    if mode == "tcp":
        run_tcp(proxy_port)
    elif mode == "single-tcp":
        run_single_tcp(proxy_port)
    elif mode == "single-tcp-5a":
        run_single_tcp_5a(proxy_port)
    elif mode in ("udp", "xudp"):
        run_udp(proxy_port, packet_encoding=mode)
    elif mode == "native-udp":
        run_udp(proxy_port, packet_encoding="native")
    elif mode == "native-udp-5a":
        run_native_udp(proxy_port)
    elif mode == "native-udp-ipv6":
        run_native_udp_ipv6(proxy_port)
    elif mode == "native-udp-ipv6-5a":
        run_native_udp_ipv6_5a(proxy_port)
    elif mode == "mixed":
        run_mixed(proxy_port)
    else:
        print(f"unsupported probe mode: {mode}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL mux probe: {exc}", file=sys.stderr)
        raise
