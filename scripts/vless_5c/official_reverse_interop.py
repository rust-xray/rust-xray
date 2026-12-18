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
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


OFFICIAL_XRAY_SHA256 = "7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c"
REVERSE_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
FORWARD_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REALITY_PRIVATE = "MKVGVTTvyEyI7hpl7vP7WKtRXLhH0JieCMHgFdn6A3s"
REALITY_PUBLIC = "oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg"
REALITY_SHORT_ID = "0123456789abcdef"
SERVER_NAME = "localhost"
REDACT_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
REDACT_SECRET = re.compile(r"(?i)(privateKey|password|token)(\s*[=:]\s*)[^,\s\"}]+")
CASE_DEADLINE_SECONDS = 300.0
EXCHANGE_TIMEOUT_SECONDS = 5.0


class ExchangeFailure(Exception):
    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category


@dataclass
class ExchangeCounters:
    attempted_exchanges: int = 0
    successful_exchanges: int = 0
    failed_exchanges: int = 0
    connection_failures: int = 0
    negotiation_failures: int = 0
    unexpected_eof: int = 0
    payload_mismatches: int = 0
    connection_resets: int = 0
    timeouts: int = 0
    readiness_retries: int = 0
    measured_retries: int = 0
    readiness_failures: list[dict[str, Any]] = field(default_factory=list)
    failure_events: list[dict[str, Any]] = field(default_factory=list)
    failure_record_path: Path | None = None

    def as_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result.pop("failure_record_path", None)
        return result

    def record_measured_failure(self, logical_exchange: int, failure: ExchangeFailure) -> None:
        self.failed_exchanges += 1
        field_name = {
            "connection_failure": "connection_failures",
            "negotiation_failure": "negotiation_failures",
            "unexpected_eof": "unexpected_eof",
            "payload_mismatch": "payload_mismatches",
            "connection_reset": "connection_resets",
            "timeout": "timeouts",
        }.get(failure.category)
        if field_name is None:
            field_name = "negotiation_failures"
        setattr(self, field_name, getattr(self, field_name) + 1)
        event = {
            "logical_exchange": logical_exchange,
            "category": failure.category,
            "message": sanitize_diagnostic(str(failure)),
        }
        self.failure_events.append(event)
        self.write_failure_record()

    def write_failure_record(self) -> None:
        if self.failure_record_path is None:
            return
        self.failure_record_path.write_text(
            json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n"
        )


def sanitize_diagnostic(value: str) -> str:
    return REDACT_UUID.sub("<uuid>", REDACT_SECRET.sub(r"\1\2<redacted>", value))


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


def wait_listener(
    processes: list[ManagedProcess],
    port: int,
    label: str,
    deadline: float,
    counters: ExchangeCounters,
) -> None:
    while time.monotonic() < deadline:
        for process in processes:
            process.ensure_running()
        try:
            with socket.create_connection(
                ("127.0.0.1", port), timeout=min(0.25, remaining_timeout(deadline))
            ):
                return
        except OSError as error:
            counters.readiness_retries += 1
            counters.readiness_failures.append(
                {
                    "attempt": counters.readiness_retries,
                    "phase": f"listener:{label}",
                    "category": "timeout" if isinstance(error, TimeoutError) else "connection_failure",
                    "message": sanitize_diagnostic(str(error)),
                }
            )
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.05, remaining))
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


def remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ExchangeFailure("timeout", "overall exchange deadline expired")
    return remaining


def recv_exact(sock: socket.socket, length: int, deadline: float, phase: str) -> bytes:
    data = bytearray()
    while len(data) < length:
        sock.settimeout(remaining_timeout(deadline))
        try:
            chunk = sock.recv(length - len(data))
        except socket.timeout as error:
            raise ExchangeFailure("timeout", f"{phase}: {error}") from error
        except ConnectionResetError as error:
            raise ExchangeFailure("connection_reset", f"{phase}: {error}") from error
        except OSError as error:
            raise ExchangeFailure("connection_failure", f"{phase}: {error}") from error
        if not chunk:
            category = "unexpected_eof" if phase == "payload" else "negotiation_failure"
            raise ExchangeFailure(category, f"{phase}: received {len(data)} of {length} expected bytes")
        data.extend(chunk)
    return bytes(data)


class SocksClient:
    """One negotiated SOCKS CONNECT; may carry multiple exact payloads."""

    def __init__(self, sock: socket.socket, deadline: float):
        self.sock = sock
        self.deadline = deadline

    @classmethod
    def connect(cls, socks_port: int, echo_port: int, deadline: float) -> SocksClient:
        try:
            sock = socket.create_connection(
                ("127.0.0.1", socks_port), timeout=remaining_timeout(deadline)
            )
        except socket.timeout as error:
            raise ExchangeFailure("timeout", f"SOCKS connect: {error}") from error
        except ConnectionResetError as error:
            raise ExchangeFailure("connection_reset", f"SOCKS connect: {error}") from error
        except OSError as error:
            raise ExchangeFailure("connection_failure", f"SOCKS connect: {error}") from error
        client = cls(sock, deadline)
        try:
            client._send(b"\x05\x01\x00", "SOCKS greeting")
            greeting = recv_exact(sock, 2, deadline, "negotiation")
            if greeting != b"\x05\x00":
                raise ExchangeFailure("negotiation_failure", f"SOCKS greeting mismatch: {greeting.hex()}")
            client._send(
                b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big"),
                "SOCKS CONNECT request",
            )
            response = recv_exact(sock, 4, deadline, "negotiation")
            if response[1] != 0:
                raise ExchangeFailure("negotiation_failure", f"SOCKS CONNECT failed with code {response[1]}")
            if response[3] == 1:
                recv_exact(sock, 6, deadline, "negotiation")
            elif response[3] == 3:
                name_length = recv_exact(sock, 1, deadline, "negotiation")[0]
                recv_exact(sock, name_length + 2, deadline, "negotiation")
            elif response[3] == 4:
                recv_exact(sock, 18, deadline, "negotiation")
            else:
                raise ExchangeFailure("negotiation_failure", f"invalid SOCKS address type: {response[3]}")
            return client
        except BaseException:
            sock.close()
            raise

    def _send(self, payload: bytes, phase: str) -> None:
        self.sock.settimeout(remaining_timeout(self.deadline))
        try:
            self.sock.sendall(payload)
        except socket.timeout as error:
            raise ExchangeFailure("timeout", f"{phase}: {error}") from error
        except ConnectionResetError as error:
            raise ExchangeFailure("connection_reset", f"{phase}: {error}") from error
        except OSError as error:
            raise ExchangeFailure("connection_failure", f"{phase}: {error}") from error

    def exchange(self, payload: bytes, deadline: float) -> bytes:
        self.deadline = deadline
        self._send(payload, "payload send")
        return recv_exact(self.sock, len(payload), deadline, "payload")

    def close(self) -> None:
        self.sock.close()


def measured_exchange(
    payload: bytes,
    operation: Callable[[], bytes],
    counters: ExchangeCounters,
    logical_exchange: int,
) -> dict[str, Any]:
    """Perform exactly one measured attempt and durably retain any failure."""
    counters.attempted_exchanges += 1
    try:
        actual = operation()
    except ExchangeFailure as failure:
        counters.record_measured_failure(logical_exchange, failure)
        raise
    except EOFError as error:
        failure = ExchangeFailure("unexpected_eof", str(error))
        counters.record_measured_failure(logical_exchange, failure)
        raise failure from error
    except socket.timeout as error:
        failure = ExchangeFailure("timeout", str(error))
        counters.record_measured_failure(logical_exchange, failure)
        raise failure from error
    except ConnectionResetError as error:
        failure = ExchangeFailure("connection_reset", str(error))
        counters.record_measured_failure(logical_exchange, failure)
        raise failure from error
    except OSError as error:
        failure = ExchangeFailure("connection_failure", str(error))
        counters.record_measured_failure(logical_exchange, failure)
        raise failure from error
    except RuntimeError as error:
        failure = ExchangeFailure("negotiation_failure", str(error))
        counters.record_measured_failure(logical_exchange, failure)
        raise failure from error
    if len(actual) != len(payload):
        failure = ExchangeFailure(
            "unexpected_eof",
            f"received {len(actual)} of {len(payload)} expected bytes",
        )
        counters.record_measured_failure(logical_exchange, failure)
        raise failure
    if actual != payload:
        failure = ExchangeFailure("payload_mismatch", "response bytes differ from request")
        counters.record_measured_failure(logical_exchange, failure)
        raise failure
    counters.successful_exchanges += 1
    return {
        "length": len(actual),
        "exact": True,
        "payload_sha256": hashlib.sha256(actual).hexdigest(),
    }


def readiness_probe(
    processes: list[ManagedProcess],
    socks_port: int,
    echo_port: int,
    payload: bytes,
    deadline: float,
    counters: ExchangeCounters,
) -> dict[str, Any]:
    """Bounded startup probing; attempts never enter measured counters."""
    last_failure: ExchangeFailure | None = None
    while time.monotonic() < deadline:
        for process in processes:
            process.ensure_running()
        attempt_deadline = min(deadline, time.monotonic() + EXCHANGE_TIMEOUT_SECONDS)
        try:
            client = SocksClient.connect(socks_port, echo_port, attempt_deadline)
            try:
                actual = client.exchange(payload, attempt_deadline)
            finally:
                client.close()
            if actual != payload:
                raise ExchangeFailure("payload_mismatch", "readiness probe response differs")
            return {
                "length": len(actual),
                "exact": True,
                "payload_sha256": hashlib.sha256(actual).hexdigest(),
            }
        except ExchangeFailure as failure:
            last_failure = failure
            counters.readiness_retries += 1
            counters.readiness_failures.append(
                {
                    "attempt": counters.readiness_retries,
                    "category": failure.category,
                    "message": sanitize_diagnostic(str(failure)),
                }
            )
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.05, remaining))
    detail = str(last_failure) if last_failure is not None else "deadline elapsed before first probe"
    raise TimeoutError(f"readiness probe did not pass before deadline: {detail}")


def measured_socks_exchange(
    socks_port: int,
    echo_port: int,
    payload: bytes,
    counters: ExchangeCounters,
    logical_exchange: int,
    overall_deadline: float,
    persistent: dict[str, SocksClient] | None = None,
) -> dict[str, Any]:
    attempt_deadline = min(
        overall_deadline, time.monotonic() + EXCHANGE_TIMEOUT_SECONDS
    )

    def operation() -> bytes:
        if persistent is not None:
            client = persistent.get("client")
            if client is None:
                client = SocksClient.connect(socks_port, echo_port, attempt_deadline)
                persistent["client"] = client
            return client.exchange(payload, attempt_deadline)
        client = SocksClient.connect(socks_port, echo_port, attempt_deadline)
        try:
            return client.exchange(payload, attempt_deadline)
        finally:
            client.close()

    return measured_exchange(payload, operation, counters, logical_exchange)


def measured_payload_sequence(
    payloads: list[bytes], measure: Callable[[bytes], dict[str, Any]]
) -> int:
    """Stop the measured run at its first failed logical exchange."""
    completed = 0
    for payload in payloads:
        measure(payload)
        completed += 1
    return completed


def wait_for_condition(
    processes: list[ManagedProcess],
    predicate: Callable[[], bool],
    deadline: float,
    description: str,
) -> None:
    while time.monotonic() < deadline:
        for process in processes:
            process.ensure_running()
        if predicate():
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    raise TimeoutError(f"timed out waiting for {description}")


def wait_control_readiness(
    processes: list[ManagedProcess],
    portal_kind: str,
    bridge_kind: str,
    portal: ManagedProcess,
    bridge: ManagedProcess,
    deadline: float,
) -> dict[str, Any]:
    """Wait for a registered, ACTIVE parent before measured exchanges begin."""
    source = lifecycle_source(portal_kind, bridge_kind)
    evidence: dict[str, Any] = {}

    def ready() -> bool:
        portal_text = portal.text()
        bridge_text = bridge.text()
        registrations = registered_parent_count(
            portal_kind, bridge_kind, portal_text, bridge_text
        )
        controls = control_session_open_count(
            portal_kind, bridge_kind, portal_text, bridge_text
        )
        evidence.update(
            registration_count=registrations,
            control_session_count=controls,
        )
        if registrations < 1 or controls < 1:
            return False
        if source is None:
            evidence["active_state"] = "official-reference-operational-probe-required"
            return True
        source_text = bridge_text if source == "bridge" else portal_text
        registered_ids = {
            event["parent_id"] for event in parent_registration_events(source_text, source)
        }
        active_ids = {
            event["parent_id"] for event in active_parent_events(source_text, source)
        }
        active_ids.intersection_update(registered_ids)
        evidence["active_parent_ids"] = sorted(active_ids)
        evidence["lifecycle_source"] = source
        return bool(active_ids)

    wait_for_condition(
        processes,
        ready,
        deadline,
        "RVS registration and ACTIVE control before measured traffic",
    )
    return evidence


def count_log(text: str, fragment: str) -> int:
    return sum(fragment in line for line in text.splitlines())


def count_log_insensitive(text: str, fragment: str) -> int:
    needle = fragment.casefold()
    return sum(needle in line.casefold() for line in text.splitlines())


def integer_field(line: str, field_name: str) -> int | None:
    match = re.search(rf"\b{re.escape(field_name)}=(\d+)\b", line)
    return int(match.group(1)) if match else None


def lifecycle_source(portal_kind: str, bridge_kind: str) -> str | None:
    if bridge_kind.startswith("rust-"):
        return "bridge"
    if portal_kind.startswith("rust-"):
        return "portal"
    return None


def parent_registration_events(text: str, source: str) -> list[dict[str, Any]]:
    marker = (
        "reverse bridge parent registered with portal"
        if source == "bridge"
        else "Reverse portal parent registration committed"
    )
    events = []
    for index, line in enumerate(text.splitlines()):
        parent_id = integer_field(line, "parent_id")
        if marker in line and parent_id not in (None, 0):
            events.append({"line_index": index, "parent_id": parent_id})
    return events


def active_parent_events(text: str, source: str) -> list[dict[str, Any]]:
    events = []
    for index, line in enumerate(text.splitlines()):
        parent_id = integer_field(line, "parent_id")
        if parent_id in (None, 0):
            continue
        active = (
            "Reverse bridge control message received" in line and "state=Active" in line
            if source == "bridge"
            else "Reverse portal sent ACTIVE control heartbeat" in line
        )
        if active:
            events.append({"line_index": index, "parent_id": parent_id})
    return events


def drain_parent_events(text: str, source: str) -> list[dict[str, Any]]:
    events = []
    for index, line in enumerate(text.splitlines()):
        parent_id = integer_field(line, "parent_id")
        if parent_id in (None, 0):
            continue
        draining = (
            "Reverse bridge control message received" in line and "state=Drain" in line
            if source == "bridge"
            else "Reverse portal sent terminal DRAIN control message" in line
        )
        if draining:
            events.append({"line_index": index, "parent_id": parent_id})
    return events


def application_child_events(text: str, source: str) -> list[dict[str, Any]]:
    marker = (
        "Reverse application child admitted"
        if source == "bridge"
        else "Reverse portal selected parent for application child"
    )
    parent_field = "reverse_parent_id" if source == "bridge" else "parent_id"
    events = []
    for index, line in enumerate(text.splitlines()):
        if marker not in line:
            continue
        parent_id = integer_field(line, parent_field)
        mux_id = integer_field(line, "mux_id")
        if parent_id not in (None, 0) and mux_id is not None:
            events.append(
                {"line_index": index, "parent_id": parent_id, "mux_id": mux_id}
            )
    return events


def lifecycle_evidence(
    portal_kind: str,
    bridge_kind: str,
    portal_text: str,
    bridge_text: str,
) -> tuple[str | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    source = lifecycle_source(portal_kind, bridge_kind)
    if source is None:
        return None, [], [], [], []
    text = bridge_text if source == "bridge" else portal_text
    return (
        source,
        parent_registration_events(text, source),
        active_parent_events(text, source),
        drain_parent_events(text, source),
        application_child_events(text, source),
    )


def ordered_replacement_evidence(
    text: str, source: str
) -> dict[str, Any] | None:
    registrations = parent_registration_events(text, source)
    drains = drain_parent_events(text, source)
    if not drains:
        return None
    drain = min(drains, key=lambda event: event["line_index"])
    inventory = [
        event["parent_id"]
        for event in registrations
        if event["line_index"] < drain["line_index"]
    ]
    inventory_set = set(inventory)
    replacements = [
        event
        for event in registrations
        if event["line_index"] > drain["line_index"]
        and event["parent_id"] not in inventory_set
    ]
    active = active_parent_events(text, source)
    replacement = next(
        (
            event
            for event in replacements
            if any(
                active_event["parent_id"] == event["parent_id"]
                and active_event["line_index"] >= event["line_index"]
                for active_event in active
            )
        ),
        None,
    )
    return {
        "drain": drain,
        "inventory_at_drain": inventory,
        "replacement": replacement,
    }


def registered_parent_count(
    portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str
) -> int:
    source = lifecycle_source(portal_kind, bridge_kind)
    if source == "bridge":
        return len(parent_registration_events(bridge_text, source))
    if source == "portal":
        return len(parent_registration_events(portal_text, source))
    return count_log(portal_text, "dispatching request to udp:reverse:0")


def control_session_open_count(
    portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str
) -> int:
    if bridge_kind.startswith("rust-"):
        return count_log(bridge_text, "has a registered control session")
    if portal_kind.startswith("rust-"):
        return count_log(portal_text, "Reverse portal opened internal UDP control session")
    return count_log(portal_text, "dispatching request to udp:reverse:0")


def official_reference_lifecycle_evidence(
    portal_text: str, bridge_text: str, measured_exchanges: int
) -> dict[str, Any]:
    """Record source-correlated official lifecycle observations without inventing IDs."""
    portal_lines = portal_text.splitlines()
    bridge_lines = bridge_text.splitlines()
    portal_control_dispatches = [
        index
        for index, line in enumerate(portal_lines)
        if "dispatching request to udp:reverse:0" in line
    ]
    bridge_control_opens = [
        index
        for index, line in enumerate(bridge_lines)
        if "received request for udp:reverse:0" in line
    ]
    bridge_control_ends = [
        index
        for index, line in enumerate(bridge_lines)
        if re.search(r"common/mux: session 1 ends\.", line)
    ]
    first_control_end = bridge_control_ends[0] if bridge_control_ends else None
    application_requests_before_end = (
        sum(
            "common/mux: received request for tcp:" in line
            for line in bridge_lines[:first_control_end]
        )
        if first_control_end is not None
        else 0
    )
    next_control_open = (
        next(
            (index for index in bridge_control_opens if index > first_control_end),
            None,
        )
        if first_control_end is not None
        else None
    )
    replacement_control_after_control_end = (
        first_control_end is not None
        and next_control_open is not None
        and len(bridge_control_opens) >= 2
        and len(portal_control_dispatches) >= 2
        and application_requests_before_end >= 257
        and measured_exchanges >= 257
    )
    return {
        "classification": "REFERENCE_ONLY_UNATTRIBUTED",
        "direct_drain_state_observed": False,
        "direct_parent_registration_identity_observed": False,
        "direct_replacement_active_state_observed": False,
        "direct_child_to_parent_attribution_observed": False,
        "portal_control_dispatch_count": len(portal_control_dispatches),
        "bridge_control_open_count": len(bridge_control_opens),
        "bridge_control_session_1_end_line": first_control_end,
        "application_requests_before_control_end": application_requests_before_end,
        "measured_exchanges_before_observation": measured_exchanges,
        "subsequent_control_open_line": next_control_open,
        "replacement_control_after_control_end": replacement_control_after_control_end,
        "evidence_limit": (
            "Xray 26.9.9 does not log Reverse ACTIVE/DRAIN states or stable parent IDs. "
            "The official bridge log shows its first control Mux child ending after at least "
            "257 application requests and a later control child opening; pinned source "
            "corroborates DRAIN at the lifetime threshold, but this cannot prove the new "
            "control belongs to a distinct replacement parent or attribute a later child."
        ),
    }


def child_terminal_end_count(portal_kind: str, bridge_kind: str, portal_text: str, bridge_text: str) -> int:
    if bridge_kind.startswith("rust-"):
        return len(re.findall(r'mux_id=\d+ status=End command_kind="close"', bridge_text))
    if bridge_kind.startswith("official-"):
        return len(re.findall(r"common/mux: session \d+ ends\.", bridge_text))
    if portal_kind.startswith("rust-"):
        return len(re.findall(r"mux client stream write half-closed session_id=\d+", portal_text))
    return 0


def rust_bridge_resource_counters(
    bridge_text: str,
    expected_healthy_children: int,
    exact_continuities: int,
) -> dict[str, Any]:
    lines = bridge_text.splitlines()
    spawned = [
        line for line in lines if "Reverse bridge worker task spawned" in line
    ]
    supervisor_stops = [
        line for line in lines if "Reverse bridge supervisor stopped" in line
    ]
    parent_cleanups = [
        line
        for line in lines
        if "Reverse parent resources cleaned up" in line
        and integer_field(line, "reverse_parent_id") not in (None, 0)
    ]
    final_supervisor = supervisor_stops[-1] if supervisor_stops else ""
    application_remaining = [
        integer_field(line, "remaining_application_sessions")
        for line in parent_cleanups
    ]
    control_remaining = [
        integer_field(line, "remaining_control_sessions") for line in parent_cleanups
    ]
    max_owned = max(
        (integer_field(line, "owned_workers") or 0 for line in spawned), default=0
    )
    max_pending = max(
        (integer_field(line, "pending_dials") or 0 for line in spawned), default=0
    )
    interrupted = max(0, expected_healthy_children - exact_continuities)
    remaining_owned = integer_field(final_supervisor, "remaining_owned_workers")
    remaining_tasks = integer_field(final_supervisor, "remaining_parent_tasks")
    remaining_application = max(application_remaining, default=None)
    remaining_control = max(control_remaining, default=None)
    clean = (
        bool(spawned)
        and bool(supervisor_stops)
        and bool(parent_cleanups)
        and max_owned <= 32
        and max_pending <= 1
        and interrupted == 0
        and remaining_owned == 0
        and remaining_tasks == 0
        and remaining_application == 0
        and remaining_control == 0
    )
    return {
        "maximum_simultaneous_owned_workers": max_owned,
        "maximum_pending_dials": max_pending,
        "premature_parent_terminations": 0 if interrupted == 0 else None,
        "interrupted_healthy_application_children": interrupted,
        "remaining_owned_workers": remaining_owned,
        "remaining_parent_tasks": remaining_tasks,
        "remaining_application_sessions": remaining_application,
        "remaining_control_sessions": remaining_control,
        "observed_parent_cleanup_events": len(parent_cleanups),
        "resource_evidence_complete": clean,
    }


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
    with tempfile.TemporaryDirectory(prefix=f"{name}-") as temp_s:
        temp = Path(temp_s)
        case_deadline = time.monotonic() + CASE_DEADLINE_SECONDS
        counters = ExchangeCounters(failure_record_path=output_dir / f"{name}.failure.json")
        logical_exchange = 0
        persistent: dict[str, SocksClient] = {}
        extra_persistent: list[dict[str, SocksClient]] = []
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
        case_result: dict[str, Any] | None = None
        try:
            portal_command = (
                [str(xray_bin), "run", "-config", str(portal_path)]
                if portal_kind == "official-plain"
                else [str(rust_bin), str(portal_path)]
            )
            portal = ManagedProcess("portal", portal_command, env, temp / "portal.log")
            processes.append(portal)
            raw_logs["portal"] = portal.log_path
            wait_listener(processes, portal_port, "portal", case_deadline, counters)

            bridge_command = (
                [str(xray_bin), "run", "-config", str(bridge_path)]
                if bridge_kind.startswith("official-")
                else [str(rust_bin), str(bridge_path)]
            )
            bridge = ManagedProcess("bridge", bridge_command, env, temp / "bridge.log")
            processes.append(bridge)
            raw_logs["bridge"] = bridge.log_path
            if bridge_kind.startswith("rust-"):
                wait_listener(
                    processes,
                    bridge_dummy_port,
                    "Rust bridge dummy REALITY inbound",
                    case_deadline,
                    counters,
                )

            client = ManagedProcess(
                "forward-client",
                [str(xray_bin), "run", "-config", str(client_path)],
                env,
                temp / "client.log",
            )
            processes.append(client)
            raw_logs["client"] = client.log_path
            wait_listener(processes, client_port, "forward client SOCKS", case_deadline, counters)

            control_readiness = wait_control_readiness(
                processes,
                portal_kind,
                bridge_kind,
                portal,
                bridge,
                min(case_deadline, time.monotonic() + 30),
            )

            readiness = readiness_probe(
                processes,
                client_port,
                echo_port,
                f"{name}-readiness".encode(),
                case_deadline,
                counters,
            )

            def measured(payload: bytes, keep_open: bool = False) -> dict[str, Any]:
                nonlocal logical_exchange
                logical_exchange += 1
                ends_before = (
                    child_terminal_end_count(
                        portal_kind, bridge_kind, portal.text(), bridge.text()
                    )
                    if source is not None and not keep_open
                    else None
                )
                result = measured_socks_exchange(
                    client_port,
                    echo_port,
                    payload,
                    counters,
                    logical_exchange,
                    case_deadline,
                    persistent if keep_open else None,
                )
                if ends_before is not None:
                    wait_for_condition(
                        processes,
                        lambda: child_terminal_end_count(
                            portal_kind, bridge_kind, portal.text(), bridge.text()
                        )
                        > ends_before,
                        min(case_deadline, time.monotonic() + 10),
                        "terminal cleanup of the completed one-shot application child",
                    )
                return result

            def measured_on_persistent(
                payload: bytes, owner: dict[str, SocksClient]
            ) -> dict[str, Any]:
                nonlocal logical_exchange
                logical_exchange += 1
                return measured_socks_exchange(
                    client_port,
                    echo_port,
                    payload,
                    counters,
                    logical_exchange,
                    case_deadline,
                    owner,
                )

            source = lifecycle_source(portal_kind, bridge_kind)
            source_text = bridge.text() if source == "bridge" else portal.text()
            initial_registration_events = (
                parent_registration_events(source_text, source) if source else []
            )
            initial_parent_ids = [
                event["parent_id"] for event in initial_registration_events
            ]
            if stress_drain and source and len(initial_parent_ids) != 1:
                raise RuntimeError(
                    "controlled low-concurrency fixture did not begin with exactly one parent: "
                    f"{initial_parent_ids}"
                )
            initial_parent_id = initial_parent_ids[0] if initial_parent_ids else None
            if stress_drain and source and initial_parent_id not in {
                event["parent_id"] for event in active_parent_events(source_text, source)
            }:
                raise RuntimeError("initial parent has no verified ACTIVE control event")
            initial_child_count = (
                len(application_child_events(source_text, source)) if source else 0
            )
            first = measured(f"{name}-payload-1".encode(), keep_open=True)
            if source:
                wait_for_condition(
                    processes,
                    lambda: len(
                        application_child_events(
                            bridge.text() if source == "bridge" else portal.text(), source
                        )
                    )
                    > initial_child_count,
                    min(case_deadline, time.monotonic() + 10),
                    "initial long-lived child attribution",
                )
                initial_children = application_child_events(
                    bridge.text() if source == "bridge" else portal.text(), source
                )
                initial_child_event = initial_children[initial_child_count]
                if initial_parent_id is not None and initial_child_event["parent_id"] != initial_parent_id:
                    raise RuntimeError("initial long-lived child did not use the initial parent")
            else:
                initial_child_event = None
            control_deadline = min(case_deadline, time.monotonic() + 15)
            if bridge_kind.startswith("rust-"):
                wait_for_condition(
                    processes,
                    lambda: count_log(bridge.text(), "state=Active") >= 2,
                    control_deadline,
                    "initial and periodic ACTIVE messages from Rust bridge",
                )
            elif portal_kind.startswith("rust-"):
                wait_for_condition(
                    processes,
                    lambda: count_log(portal.text(), "ACTIVE control heartbeat") >= 2,
                    control_deadline,
                    "initial and periodic ACTIVE messages from Rust portal",
                )
            heartbeat = measured(f"{name}-heartbeat-payload".encode(), keep_open=True)

            simultaneous_child_payloads: list[dict[str, Any]] = []
            simultaneous_child_events: list[dict[str, Any]] = []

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
            after_replacement = None
            replacement_record: dict[str, Any] | None = None
            inventory_at_drain: list[int] = []
            replacement_id: int | None = None
            replacement_child_event: dict[str, Any] | None = None
            reference_lifecycle_evidence: dict[str, Any] | None = None
            if stress_drain:
                sequential_payloads = [
                    f"{name}-sequential-{index:03}".encode()
                    for index in range(255)
                ]
                sequential += measured_payload_sequence(sequential_payloads, measured)

                deadline = min(case_deadline, time.monotonic() + 15)
                while time.monotonic() < deadline:
                    portal_log = portal.text()
                    bridge_log = bridge.text()
                    evidence_text = bridge_log if source == "bridge" else portal_log
                    if source:
                        replacement_record = ordered_replacement_evidence(evidence_text, source)
                        drain_seen = replacement_record is not None
                        replacement_seen = bool(
                            replacement_record
                            and replacement_record["replacement"] is not None
                        )
                    else:
                        reference_lifecycle_evidence = official_reference_lifecycle_evidence(
                            portal_log, bridge_log, counters.attempted_exchanges
                        )
                    reference_replacement_seen = bool(
                        reference_lifecycle_evidence
                        and reference_lifecycle_evidence[
                            "replacement_control_after_control_end"
                        ]
                    )
                    if (drain_seen and replacement_seen) or reference_replacement_seen:
                        break
                    for process in processes:
                        process.ensure_running()
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                if source:
                    if not drain_seen:
                        raise TimeoutError("DRAIN was not observed in the Rust lifecycle log")
                    if not replacement_seen:
                        raise TimeoutError("no distinct ACTIVE parent registered after the observed DRAIN")
                elif not reference_replacement_seen:
                    raise TimeoutError(
                        "official reference did not show a control-child end followed by a later control open"
                    )
                if source and replacement_record is not None:
                    drain_parent_id = replacement_record["drain"]["parent_id"]
                    replacement_id = replacement_record["replacement"]["parent_id"]
                    inventory_at_drain = replacement_record["inventory_at_drain"]
                    if drain_parent_id != initial_parent_id:
                        raise RuntimeError(
                            "DRAIN did not identify the original long-lived parent"
                        )
                    if inventory_at_drain != [initial_parent_id]:
                        raise RuntimeError(
                            "replacement fixture had a pre-existing worker at DRAIN: "
                            f"{inventory_at_drain}"
                        )
                    if replacement_id == initial_parent_id:
                        raise RuntimeError("replacement reused the original parent identity")
                    replacement_id = replacement_record["replacement"]["parent_id"]
                    child_count_before_replacement = len(
                        application_child_events(evidence_text, source)
                    )
                after_replacement = measured(f"{name}-after-replacement".encode())
                if source and replacement_record is not None:
                    wait_for_condition(
                        processes,
                        lambda: len(
                            application_child_events(
                                bridge.text() if source == "bridge" else portal.text(), source
                            )
                        )
                        > child_count_before_replacement,
                        min(case_deadline, time.monotonic() + 10),
                        "application child attribution to the replacement parent",
                    )
                    attributed_children = application_child_events(
                        bridge.text() if source == "bridge" else portal.text(), source
                    )
                    replacement_child_event = attributed_children[
                        child_count_before_replacement
                    ]
                    if replacement_child_event["parent_id"] != replacement_id:
                        raise RuntimeError(
                            "exact post-replacement exchange was routed through a different parent"
                        )

                # The original SOCKS stream remains attached to its original
                # draining parent while a new one-shot child uses the active
                # replacement. Neither operation retries on failure.
                original_continuity = measured(
                    f"{name}-original-child-after-replacement".encode(), keep_open=True
                )
                simultaneous_child_continuity = [
                    measured_on_persistent(
                        f"{name}-simultaneous-child-{child_index:02}-after-replacement".encode(),
                        child_owner,
                    )
                    for child_index, child_owner in enumerate(extra_persistent, start=1)
                ]
            else:
                original_continuity = None
                simultaneous_child_continuity = []

            if portal_kind.startswith("rust-") and bridge_kind.startswith("rust-"):
                simultaneous_events_before = (
                    len(
                        application_child_events(
                            bridge.text() if source == "bridge" else portal.text(), source
                        )
                    )
                    if source
                    else 0
                )
                for child_index in range(1, 32):
                    child_owner: dict[str, SocksClient] = {}
                    payload = f"{name}-simultaneous-child-{child_index:02}".encode()
                    simultaneous_child_payloads.append(
                        measured_on_persistent(payload, child_owner)
                    )
                    extra_persistent.append(child_owner)
                simultaneous_child_continuity = [
                    measured_on_persistent(
                        f"{name}-simultaneous-child-{child_index:02}-continuity".encode(),
                        child_owner,
                    )
                    for child_index, child_owner in enumerate(extra_persistent, start=1)
                ]
                if source:
                    wait_for_condition(
                        processes,
                        lambda: len(
                            application_child_events(
                                bridge.text() if source == "bridge" else portal.text(), source
                            )
                        )
                        >= simultaneous_events_before + 31,
                        min(case_deadline, time.monotonic() + 10),
                        "attribution of 31 simultaneous long-lived application children",
                    )
                    simultaneous_child_events = application_child_events(
                        bridge.text() if source == "bridge" else portal.text(), source
                    )[simultaneous_events_before : simultaneous_events_before + 31]

            bridge_log = bridge.text()
            portal_log = portal.text()
            child_ends_before_natural_close = child_terminal_end_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            owned_long_lived = [persistent, *extra_persistent]
            natural_close_count = sum(
                1 for owner in owned_long_lived if owner.get("client") is not None
            )
            for owner in owned_long_lived:
                client_stream = owner.pop("client", None)
                if client_stream is not None:
                    client_stream.close()
            child_ends = child_terminal_end_count(
                portal_kind, bridge_kind, portal.text(), bridge.text()
            )
            expected_child_ends = child_ends_before_natural_close + natural_close_count
            if child_ends < expected_child_ends:
                wait_for_condition(
                    processes,
                    lambda: child_terminal_end_count(
                        portal_kind, bridge_kind, portal.text(), bridge.text()
                    ) >= expected_child_ends,
                    min(case_deadline, time.monotonic() + 10),
                    "natural cleanup of all long-lived application children",
                )
                bridge_log = bridge.text()
                portal_log = portal.text()
                child_ends = child_terminal_end_count(
                    portal_kind, bridge_kind, portal_log, bridge_log
                )
            registration_count = registered_parent_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            control_open_count = control_session_open_count(
                portal_kind, bridge_kind, portal_log, bridge_log
            )
            bridge_active_messages = count_log(bridge_log, "state=Active")
            portal_active_messages = count_log(portal_log, "ACTIVE control heartbeat")
            if counters.attempted_exchanges != counters.successful_exchanges:
                raise RuntimeError("measured exchanges did not all complete exactly")
            if counters.failed_exchanges != 0 or counters.measured_retries != 0:
                raise RuntimeError("measured traffic recorded a failure or transparent retry")
            if stress_drain and counters.successful_exchanges < 257:
                raise RuntimeError("fewer than 257 exact measured exchanges completed")
            case_result = {
                "case": name,
                "status": (
                    "LIVE_VERIFIED" if source else "REFERENCE_ONLY_UNATTRIBUTED"
                ),
                "portal": portal_kind,
                "bridge": bridge_kind,
                "first_payload": first,
                "heartbeat_payload": heartbeat,
                "readiness_probe": readiness,
                "control_readiness": control_readiness,
                "after_replacement_payload": after_replacement,
                "original_child_continuity": original_continuity,
                "simultaneous_long_lived_children": 1 + len(extra_persistent),
                "simultaneous_child_initial_payloads": simultaneous_child_payloads,
                "simultaneous_child_continuity": simultaneous_child_continuity,
                "simultaneous_child_attribution": simultaneous_child_events,
                "sequential_exact_payloads": sequential,
                "drain_observed": drain_seen,
                "replacement_observed": replacement_seen,
                "initial_parent_id": initial_parent_id,
                "initial_registration_count": len(initial_parent_ids),
                "drain_parent_id": (
                    replacement_record["drain"]["parent_id"]
                    if replacement_record
                    else None
                ),
                "parent_inventory_at_drain": inventory_at_drain,
                "replacement_parent_id": replacement_id,
                "replacement_child_attribution": replacement_child_event,
                "ordered_replacement_evidence": replacement_record,
                "reference_lifecycle_evidence": reference_lifecycle_evidence,
                "lifecycle_evidence_source": source or "official-reference-unattributed",
                "lifecycle_evidence_classification": (
                    "LIVE_VERIFIED"
                    if source and replacement_record and replacement_child_event
                    else "REFERENCE_ONLY_UNATTRIBUTED"
                    if stress_drain and source is None
                    else "NOT_APPLICABLE"
                ),
                "child_terminal_end_count": child_ends,
                "control_active_log_count": bridge_active_messages + portal_active_messages,
                "registration_log_count": registration_count,
                "control_session_open_count": control_open_count,
                "exchange_counters": counters.as_dict(),
                "active_message_evidence": (
                    "direct log evidence"
                    if bridge_active_messages + portal_active_messages > 0
                    else "official reference path plus heartbeat payload continuity"
                ),
                "process_wait_status": status,
            }
            return case_result
        except Exception as error:
            counters.failure_events.append(
                {
                    "stage": "case",
                    "category": "case_failure",
                    "message": sanitize_diagnostic(str(error)),
                }
            )
            counters.write_failure_record()
            raise
        finally:
            original_client = persistent.pop("client", None)
            if original_client is not None:
                original_client.close()
            for process in reversed(processes):
                try:
                    status[process.label] = process.stop()
                except Exception:
                    status[process.label] = -999
                safe_name = process.label
                sanitized = sanitize_diagnostic(process.log_path.read_text(errors="replace"))
                (output_dir / f"{name}-{safe_name}.log").write_text(sanitized)
            reality_target.close()
            if case_result is not None:
                final_bridge_log = bridge.text() if "bridge" in locals() else ""
                final_portal_log = portal.text() if "portal" in locals() else ""
                if source == "bridge" and initial_parent_id is not None:
                    initial_parent_closed = any(
                        "Reverse parent resources cleaned up" in line
                        and integer_field(line, "reverse_parent_id") == initial_parent_id
                        for line in final_bridge_log.splitlines()
                    )
                elif source == "portal" and initial_parent_id is not None:
                    initial_parent_closed = any(
                        "Reverse portal parent registration closed" in line
                        and integer_field(line, "parent_id") == initial_parent_id
                        for line in final_portal_log.splitlines()
                    )
                else:
                    initial_parent_closed = False
                case_result["resource_cleanup"] = {
                    "all_spawned_processes_waited": len(status) == len(processes),
                    "process_wait_status": dict(status),
                    "all_processes_exit_zero": bool(status)
                    and all(code == 0 for code in status.values()),
                    "initial_parent_closed_by_shutdown": initial_parent_closed,
                    "parent_cleanup_evidence": (
                        "Reverse parent resource cleanup log"
                        if source == "bridge"
                        else "portal registration close log"
                        if source == "portal"
                        else "official process wait status only"
                    ),
                }
                if source == "bridge":
                    expected_children = 1 + len(extra_persistent)
                    exact_continuities = int(
                        bool(
                            case_result.get("original_child_continuity", {}).get(
                                "exact", False
                            )
                        )
                    ) + sum(
                        int(result.get("exact", False))
                        for result in case_result.get(
                            "simultaneous_child_continuity", []
                        )
                    )
                    resource_counters = rust_bridge_resource_counters(
                        final_bridge_log, expected_children, exact_continuities
                    )
                    case_result["resource_counters"] = resource_counters
                    if not resource_counters["resource_evidence_complete"]:
                        case_result["status"] = "FAIL"


def execute_cases(
    cases: list[tuple[str, str, str, bool]],
    runner: Callable[[str, str, str, bool], dict[str, Any]],
    failure_record_path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for name, portal_kind, bridge_kind, stress in cases:
        try:
            result = runner(name, portal_kind, bridge_kind, stress)
        except Exception as error:
            failure = {
                "case": name,
                "status": "FAIL",
                "error": sanitize_diagnostic(str(error)),
            }
            failures.append(failure)
            results.append(failure)
            failure_record_path.write_text(
                json.dumps({"failures": failures}, indent=2, sort_keys=True) + "\n"
            )
        else:
            results.append(result)
            if result.get("status") == "FAIL":
                failures.append(
                    {
                        "case": name,
                        "status": "FAIL",
                        "error": "final Reverse resource counters were incomplete or nonzero",
                    }
                )
                failure_record_path.write_text(
                    json.dumps({"failures": failures}, indent=2, sort_keys=True)
                    + "\n"
                )
    return results, failures, 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xray-bin", type=Path, default=Path(os.environ.get("XRAY_BIN", "/private/tmp/vless-5c-xray-official/xray")))
    parser.add_argument("--rust-bin", type=Path, default=Path(os.environ.get("RUST_XRAY_BIN", "target/release/rust-xray")))
    parser.add_argument("--output-dir", type=Path, default=Path("../rust-xray-artifacts/vless-5c.1/official-interop"))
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
        ("G02-rust-portal-official-bridge", "rust-plain", "official-plain", True),
        ("G03-rust-portal-rust-bridge", "rust-plain", "rust-plain", True),
        ("G04-official-reference", "official-plain", "official-plain", True),
    ]
    if args.case:
        cases = [case for case in cases if case[0].startswith(args.case)]
    runner = lambda name, portal_kind, bridge_kind, stress: run_case(
        name, portal_kind, bridge_kind, xray_bin, rust_bin, output_dir, echo_port, stress
    )
    try:
        results, failures, exit_code = execute_cases(
            cases, runner, output_dir / "case-failures.json"
        )
        for result in results:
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
        "case_failures": failures,
        "acceptance_status": "FAIL" if failures else "PARTIAL",
        "results": results,
    }
    (output_dir / "role-matrix.json").write_text(json.dumps(report, indent=2) + "\n")
    if exit_code:
        print(f"official Reverse role matrix: FAIL ({len(failures)} cases)")
        return 1
    if any(
        result.get("lifecycle_evidence_classification") == "REFERENCE_ONLY_UNATTRIBUTED"
        for result in results
    ):
        print("official Reverse role matrix: PARTIAL (official reference lifecycle is unattributed)")
        return 2
    report["acceptance_status"] = "PASS"
    (output_dir / "role-matrix.json").write_text(json.dumps(report, indent=2) + "\n")
    print("official Reverse role matrix: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
