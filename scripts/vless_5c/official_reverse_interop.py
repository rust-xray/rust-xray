#!/usr/bin/env python3
"""Loopback Reverse role matrix using Xray 26.9.9 and the release binary."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any


OFFICIAL_XRAY_SHA256 = "7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c"
REVERSE_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
FORWARD_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REALITY_PRIVATE = "MKVGVTTvyEyI7hpl7vP7WKtRXLhH0JieCMHgFdn6A3s"
REALITY_PUBLIC = "oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg"
REALITY_SHORT_ID = "0123456789abcdef"
SERVER_NAME = "localhost"
REDACT_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
REDACT_SECRET = re.compile(r"(?i)(privateKey|password|token)(\s*[=:]\s*)[^,\s\"}]+")


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


_REALITY_TARGET_PATH = Path(__file__).resolve().parents[1] / "live_reality_smoke" / "reality-target-server.py"
_REALITY_TARGET_SPEC = importlib.util.spec_from_file_location(
    "rust_xray_reality_target", _REALITY_TARGET_PATH
)
if _REALITY_TARGET_SPEC is None or _REALITY_TARGET_SPEC.loader is None:
    raise RuntimeError(f"cannot load local REALITY target helper: {_REALITY_TARGET_PATH}")
_REALITY_TARGET = importlib.util.module_from_spec(_REALITY_TARGET_SPEC)
_REALITY_TARGET_SPEC.loader.exec_module(_REALITY_TARGET)


class RealityTarget:
    """Use the project's deterministic TLS 1.3 ServerHello source on loopback."""

    def __init__(self) -> None:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.listener.settimeout(0.25)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def _serve_connection(conn: socket.socket) -> None:
        with conn:
            try:
                conn.settimeout(2.0)
                header = bytearray()
                while len(header) < 5:
                    chunk = conn.recv(5 - len(header))
                    if not chunk:
                        return
                    header.extend(chunk)
                if header[0] != 0x16:
                    return
                remaining = int.from_bytes(header[3:5], "big")
                while remaining:
                    chunk = conn.recv(min(remaining, 4096))
                    if not chunk:
                        return
                    remaining -= len(chunk)
                conn.sendall(_REALITY_TARGET.build_server_hello())
            except OSError:
                return

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(
                target=self._serve_connection, args=(conn,), daemon=True
            ).start()

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=2)


class ManagedProcess:
    def __init__(self, label: str, command: list[str], env: dict[str, str], log_path: Path):
        self.label = label
        self.log_path = log_path
        self._log = log_path.open("wb")
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )

    def ensure_running(self) -> None:
        code = self.process.poll()
        if code is not None:
            raise RuntimeError(f"{self.label} exited early with status {code}")

    def stop(self) -> int:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                code = self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                code = self.process.wait(timeout=5)
        else:
            code = self.process.wait()
        self._log.close()
        return code

    def text(self) -> str:
        if not self._log.closed:
            self._log.flush()
        raw = self.log_path.read_text(errors="replace")
        raw = REDACT_SECRET.sub(r"\1\2<redacted>", raw)
        return REDACT_UUID.sub("<uuid>", raw)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_listener(processes: list[ManagedProcess], port: int, label: str, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for process in processes:
            process.ensure_running()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"{label} did not listen on 127.0.0.1:{port}")


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n")


def reality_inbound(tag: str, port: int, echo_port: int) -> dict[str, Any]:
    return {
        "tag": tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": {
            "clients": [
                # Empty flow is explicit: raw REALITY otherwise inherits the
                # project's Vision default, outside this stage's scope.
                {"id": REVERSE_ID, "email": "rvs", "flow": "", "reverse": {"tag": "rvs-out"}},
                {"id": FORWARD_ID, "email": "forward", "flow": ""},
            ],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "dest": f"127.0.0.1:{echo_port}",
                "serverNames": [SERVER_NAME],
                "privateKey": REALITY_PRIVATE,
                "shortIds": [REALITY_SHORT_ID],
                "maxTimeDiff": 0,
            },
        },
    }


def portal_config(kind: str, port: int, reality_target_port: int) -> dict[str, Any]:
    inbound = (
        reality_inbound("portal", port, reality_target_port)
        if kind == "rust-reality"
        else {
            "tag": "portal",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {"id": REVERSE_ID, "email": "rvs", "flow": "", "reverse": {"tag": "rvs-out"}},
                    {"id": FORWARD_ID, "email": "forward", "flow": ""},
                ],
                "decryption": "none",
            },
            "streamSettings": {"network": "raw", "security": "none"},
        }
    )
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [inbound],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["portal"], "outboundTag": "rvs-out"}],
        },
    }


def reality_client_settings(port: int) -> dict[str, Any]:
    return {
        "address": "127.0.0.1",
        "port": port,
        "id": REVERSE_ID,
        "encryption": "none",
        "reverse": {"tag": "bridge-in"},
    }


def bridge_config(kind: str, port: int, dummy_port: int, reality_target_port: int) -> dict[str, Any]:
    reality = kind == "rust-reality" or kind == "official-reality"
    security = "reality" if reality else "none"
    settings = reality_client_settings(port)
    reality_settings = {
        "serverName": SERVER_NAME,
        "publicKey": REALITY_PUBLIC,
        "shortId": REALITY_SHORT_ID,
        "fingerprint": "chrome",
    }
    outbound = {
        "tag": "portal",
        "protocol": "vless",
        "settings": settings,
        "streamSettings": {
            "network": "raw",
            "security": security,
            **({"realitySettings": reality_settings} if reality else {}),
        },
    }
    config = {
        "log": {"loglevel": "debug"},
        "inbounds": [],
        "outbounds": [
            outbound,
            {
                "tag": "direct",
                "protocol": "freedom",
                # Xray's integrated Reverse bridge applies a private-address
                # final rule by default. This local-only harness explicitly
                # permits the loopback echo target.
                "settings": {"finalRules": [{"action": "allow"}]},
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["bridge-in"], "outboundTag": "direct"}],
        },
    }
    if kind.startswith("rust-"):
        # The current executable requires a supported REALITY inbound to start.
        # It is an unused local listener; the Reverse parent leg uses the mode
        # chosen above and all test destinations remain loopback-only.
        config["inbounds"].append(
            reality_inbound("unused-local-reality", dummy_port, reality_target_port)
        )
    return config


def client_config(kind: str, port: int, socks_port: int) -> dict[str, Any]:
    reality = kind == "rust-reality"
    outbound = {
        "tag": "portal",
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": FORWARD_ID, "encryption": "none"}]}]
        },
        "streamSettings": {
            "network": "raw",
            "security": "reality" if reality else "none",
            **(
                {
                    "realitySettings": {
                        "serverName": SERVER_NAME,
                        "publicKey": REALITY_PUBLIC,
                        "shortId": REALITY_SHORT_ID,
                        "fingerprint": "chrome",
                    }
                }
                if reality
                else {}
            ),
        },
    }
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "probe", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [outbound],
    }


def recv_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError(f"received {len(data)} of {length} expected bytes")
        data.extend(chunk)
    return bytes(data)


def exchange(socks_port: int, payload: bytes, timeout: float = 5) -> dict[str, Any]:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise RuntimeError(f"SOCKS greeting mismatch: {greeting.hex()}")
        sock.sendall(
            b"\x05\x01\x00\x01\x7f\x00\x00\x01"
            + echo_port_global().to_bytes(2, "big")
        )
        response = recv_exact(sock, 4)
        if response[1] != 0:
            raise RuntimeError(f"SOCKS CONNECT failed with code {response[1]}")
        if response[3] == 1:
            recv_exact(sock, 6)
        elif response[3] == 3:
            recv_exact(sock, recv_exact(sock, 1)[0] + 2)
        elif response[3] == 4:
            recv_exact(sock, 18)
        else:
            raise RuntimeError(f"invalid SOCKS address type: {response[3]}")
        sock.sendall(payload)
        actual = recv_exact(sock, len(payload))
        return {"length": len(actual), "exact": actual == payload, "payload_sha256": hashlib.sha256(actual).hexdigest()}


_CURRENT_ECHO_PORT = 0


def echo_port_global() -> int:
    return _CURRENT_ECHO_PORT


def wait_for_exchange(processes: list[ManagedProcess], socks_port: int, payload: bytes, timeout: float = 15) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_error: str | None = None
    while time.monotonic() < deadline:
        for process in processes:
            process.ensure_running()
        try:
            result = exchange(socks_port, payload)
            if not result["exact"]:
                raise RuntimeError("payload bytes differed")
            return result
        except (OSError, EOFError, RuntimeError) as error:
            last_error = str(error)
            time.sleep(0.15)
    raise TimeoutError(f"payload exchange did not pass: {last_error}")


def count_log(text: str, fragment: str) -> int:
    return sum(fragment in line for line in text.splitlines())


def count_log_insensitive(text: str, fragment: str) -> int:
    needle = fragment.casefold()
    return sum(needle in line.casefold() for line in text.splitlines())


def registered_parent_count(
    portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str
) -> int:
    if bridge_kind.startswith("rust-"):
        return count_log_insensitive(bridge_text, "reverse bridge parent registered with portal")
    if portal_kind.startswith("rust-"):
        return count_log(portal_text, "Reverse portal opened internal UDP control session")
    return count_log(portal_text, "dispatching request to udp:reverse:0")


def control_session_open_count(
    portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str
) -> int:
    if bridge_kind.startswith("rust-"):
        return count_log(bridge_text, "has a registered control session")
    if portal_kind.startswith("rust-"):
        return count_log(portal_text, "Reverse portal opened internal UDP control session")
    return count_log(portal_text, "dispatching request to udp:reverse:0")


def child_terminal_end_count(portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str) -> int:
    if bridge_kind.startswith("rust-"):
        return len(re.findall(r'mux_id=\d+ status=End command_kind="close"', bridge_text))
    if bridge_kind.startswith("official-"):
        return len(re.findall(r"common/mux: session \d+ ends\.", bridge_text))
    if portal_kind.startswith("rust-"):
        return len(re.findall(r"mux client stream write half-closed session_id=\d+", portal_text))
    return 0


def run_case(
    name: str,
    portal_kind: str,
    bridge_kind: str,
    xray_bin: Path,
    rust_bin: Path,
    output_dir: Path,
    echo_port: int,
    stress_drain: bool = False,
) -> dict[str, Any]:
    global _CURRENT_ECHO_PORT
    _CURRENT_ECHO_PORT = echo_port
    with tempfile.TemporaryDirectory(prefix=f"{name}-") as temp_s:
        temp = Path(temp_s)
        portal_port, bridge_dummy_port, client_port = free_port(), free_port(), free_port()
        reality_target = RealityTarget()
        portal_path = temp / "portal.json"
        bridge_path = temp / "bridge.json"
        client_path = temp / "client.json"
        write_json(portal_path, portal_config(portal_kind, portal_port, reality_target.port))
        write_json(
            bridge_path,
            bridge_config(bridge_kind, portal_port, bridge_dummy_port, reality_target.port),
        )
        write_json(client_path, client_config(portal_kind, portal_port, client_port))

        env = os.environ.copy()
        env["RUST_LOG"] = "rust_xray=debug"
        processes: list[ManagedProcess] = []
        status: dict[str, int] = {}
        raw_logs: dict[str, Path] = {}
        try:
            portal_command = (
                [str(xray_bin), "run", "-config", str(portal_path)]
                if portal_kind == "official-plain"
                else [str(rust_bin), str(portal_path)]
            )
            portal = ManagedProcess("portal", portal_command, env, temp / "portal.log")
            processes.append(portal)
            raw_logs["portal"] = portal.log_path
            wait_listener(processes, portal_port, "portal")

            bridge_command = (
                [str(xray_bin), "run", "-config", str(bridge_path)]
                if bridge_kind.startswith("official-")
                else [str(rust_bin), str(bridge_path)]
            )
            bridge = ManagedProcess("bridge", bridge_command, env, temp / "bridge.log")
            processes.append(bridge)
            raw_logs["bridge"] = bridge.log_path
            if bridge_kind.startswith("rust-"):
                wait_listener(processes, bridge_dummy_port, "Rust bridge dummy REALITY inbound")

            client = ManagedProcess(
                "forward-client",
                [str(xray_bin), "run", "-config", str(client_path)],
                env,
                temp / "client.log",
            )
            processes.append(client)
            raw_logs["client"] = client.log_path
            wait_listener(processes, client_port, "forward client SOCKS")

            first = wait_for_exchange(processes, client_port, f"{name}-payload-1".encode())
            time.sleep(10.5)
            heartbeat = wait_for_exchange(processes, client_port, f"{name}-heartbeat-payload".encode())

            bridge_active_messages = count_log(bridge.text(), "state=Active")
            portal_active_messages = count_log(portal.text(), "ACTIVE control heartbeat")
            if bridge_kind.startswith("rust-") and bridge_active_messages < 2:
                raise RuntimeError("Rust bridge did not observe ACTIVE and its follow-up heartbeat")
            if portal_kind.startswith("rust-") and portal_active_messages < 2:
                raise RuntimeError("Rust portal did not send immediate and periodic ACTIVE messages")
            registration_count = registered_parent_count(
                portal_kind, bridge_kind, portal.text(), bridge.text()
            )
            control_open_count = control_session_open_count(
                portal_kind, bridge_kind, portal.text(), bridge.text()
            )
            if registration_count < 1:
                raise RuntimeError("no successful RVS parent registration was observable")
            if control_open_count < 1:
                raise RuntimeError("no Reverse Mux control channel establishment was observable")

            sequential = 2
            drain_seen = False
            replacement_seen = False
            if stress_drain:
                for index in range(255):
                    payload = f"{name}-sequential-{index:03}".encode()
                    result = wait_for_exchange(processes, client_port, payload, timeout=5)
                    if not result["exact"] or result["length"] != len(payload):
                        raise RuntimeError(f"sequential payload {index} mismatch")
                    sequential += 1

                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    portal_log = portal.text()
                    bridge_log = bridge.text()
                    drain_seen = "sent terminal DRAIN control message" in portal_log or "state=Drain" in bridge_log
                    replacement_seen = registered_parent_count(
                        portal_kind, bridge_kind, portal_log, bridge_log
                    ) >= 2
                    if drain_seen and replacement_seen:
                        break
                    for process in processes:
                        process.ensure_running()
                    time.sleep(0.1)
                if not drain_seen:
                    raise TimeoutError("DRAIN was not observed in either portal or bridge control log")
                if not replacement_seen:
                    raise TimeoutError("Rust bridge did not register a replacement after DRAIN")
                after_replacement = wait_for_exchange(
                    processes, client_port, f"{name}-after-replacement".encode()
                )
            else:
                after_replacement = None

            bridge_log = bridge.text()
            portal_log = portal.text()
            child_ends = child_terminal_end_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            child_end_deadline = time.monotonic() + 3
            while child_ends < 2 and time.monotonic() < child_end_deadline:
                for process in processes:
                    process.ensure_running()
                time.sleep(0.05)
                bridge_log = bridge.text()
                portal_log = portal.text()
                child_ends = child_terminal_end_count(
                    portal_kind, bridge_kind, portal_log, bridge_log
                )
            if child_ends < 2:
                raise RuntimeError(
                    f"expected terminal Mux End evidence for the initial payload and heartbeat children; observed {child_ends}"
                )
            registration_count = registered_parent_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            control_open_count = control_session_open_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            bridge_active_messages = count_log(bridge_log, "state=Active")
            portal_active_messages = count_log(portal_log, "ACTIVE control heartbeat")
            return {
                "case": name,
                "portal": portal_kind,
                "bridge": bridge_kind,
                "first_payload": first,
                "heartbeat_payload": heartbeat,
                "after_replacement_payload": after_replacement,
                "sequential_exact_payloads": sequential,
                "drain_observed": drain_seen,
                "replacement_observed": replacement_seen,
                "child_terminal_end_count": child_ends,
                "control_active_log_count": bridge_active_messages + portal_active_messages,
                "registration_log_count": registration_count,
                "control_session_open_count": control_open_count,
                "active_message_evidence": (
                    "direct log evidence"
                    if bridge_active_messages + portal_active_messages > 0
                    else "official reference path plus heartbeat payload continuity"
                ),
                "process_wait_status": status,
            }
        finally:
            for process in reversed(processes):
                try:
                    status[process.label] = process.stop()
                except Exception:
                    status[process.label] = -999
                safe_name = process.label
                sanitized = REDACT_UUID.sub("<uuid>", REDACT_SECRET.sub(r"\1\2<redacted>", process.log_path.read_text(errors="replace")))
                (output_dir / f"{name}-{safe_name}.log").write_text(sanitized)
            reality_target.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray-bin", type=Path, default=Path(os.environ.get("XRAY_BIN", "/private/tmp/vless-5c-xray-official/xray")))
    parser.add_argument("--rust-bin", type=Path, default=Path(os.environ.get("RUST_XRAY_BIN", "target/release/rust-xray")))
    parser.add_argument("--output-dir", type=Path, default=Path("../rust-xray-artifacts/vless-5c/official-interop"))
    parser.add_argument("--case", choices=("G01", "G02", "G03", "G04"))
    args = parser.parse_args()
    xray_bin = args.xray_bin.resolve()
    rust_bin = args.rust_bin.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if not xray_bin.is_file() or hashlib.sha256(xray_bin.read_bytes()).hexdigest() != OFFICIAL_XRAY_SHA256:
        raise SystemExit("official oracle must be Xray 26.9.9 with the pinned SHA-256")
    xray_version = subprocess.run(
        [str(xray_bin), "version"], check=True, text=True, capture_output=True
    ).stdout.strip()
    if "26.9.9" not in xray_version:
        raise SystemExit(f"official Xray version mismatch: {xray_version}")
    if not rust_bin.is_file():
        raise SystemExit(f"release executable missing: {rust_bin}")

    echo = EchoServer(("127.0.0.1", 0), EchoHandler)
    echo_port = echo.server_address[1]
    echo_thread = threading.Thread(target=echo.serve_forever, daemon=True)
    echo_thread.start()
    cases = [
        ("G01-official-portal-rust-bridge", "official-plain", "rust-plain", True),
        ("G02-rust-portal-official-bridge", "rust-reality", "official-reality", True),
        ("G03-rust-portal-rust-bridge", "rust-reality", "rust-reality", False),
        ("G04-official-reference", "official-plain", "official-plain", False),
    ]
    if args.case:
        cases = [case for case in cases if case[0].startswith(args.case)]
    results = []
    try:
        for name, portal_kind, bridge_kind, stress in cases:
            result = run_case(name, portal_kind, bridge_kind, xray_bin, rust_bin, output_dir, echo_port, stress)
            results.append(result)
            print(json.dumps(result, sort_keys=True))
    finally:
        echo.shutdown()
        echo.server_close()
        echo_thread.join(timeout=3)

    report = {
        "official_xray_version": "26.9.9",
        "official_xray_version_output": xray_version,
        "official_xray_sha256": OFFICIAL_XRAY_SHA256,
        "rust_release_sha256": hashlib.sha256(rust_bin.read_bytes()).hexdigest(),
        "echo_destination": "127.0.0.1 (dynamically allocated)",
        "results": results,
    }
    (output_dir / "role-matrix.json").write_text(json.dumps(report, indent=2) + "\n")
    print("official Reverse role matrix: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
