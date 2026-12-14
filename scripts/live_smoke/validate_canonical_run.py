#!/usr/bin/env python3
"""Validate detailed evidence produced by one canonical live-smoke run."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from acceptance import aggregate

REQUIRED_SUITES = (
    "reality",
    "udp",
    "vless-encryption",
    "vless-encryption-0rtt",
    "vless-encryption-0rtt-random",
    "xhttp",
)
SUPPORTED_XHTTP_MODES = ("default", "auto", "stream-one", "packet-up", "stream-up", "auto-download")
ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
EXPECTED_CONDITIONAL_UDP = (
    "Vision + native UDP rejected",
    "QUIC/UDP443 smoke",
    "XUDP reattach",
)
EXPECTED_UDP_PASS = (
    "Native UDP",
    "Generic mux UDP DNS explicit route",
    "Generic mux UDP non-DNS",
    "XUDP",
    "XUDP multi-response",
    "XUDP + REALITY/Vision",
    "Native UDP IPv6",
    "Generic Mux UDP IPv6",
    "XUDP IPv6",
    "StatsService regression",
)


class EvidenceError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError as exc:
        raise EvidenceError(f"missing evidence file {path}: {exc}") from exc


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def int_field(pattern: str, text: str, label: str) -> int:
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        raise EvidenceError(f"missing {label} in evidence")
    return int(match.group(1))


def require_phase(text: str, label: str) -> None:
    pattern = rf"^PASS {re.escape(label)}$"
    require(re.search(pattern, text, re.MULTILINE) is not None, f"REALITY phase did not PASS: {label}")


def validate_0rtt(root: Path, suite: str) -> dict:
    text = read(root / suite / "suite.log")
    connection = re.search(
        r"connection evidence: initial conn_id=(\d+) 1-RTT; resumed conn_id=(\d+) accepted 0-RTT; flow=empty; command=tcp",
        text,
    )
    require(connection is not None, f"{suite}: actual resumed 0RTT connection evidence missing")
    require(connection.group(1) != connection.group(2), f"{suite}: 1RTT and resumed connection IDs are not distinct")
    payload = re.search(
        r"exact payload sha256 expected=([0-9a-f]{64}) initial=([0-9a-f]{64}) resumed=([0-9a-f]{64})",
        text,
    )
    require(payload is not None, f"{suite}: exact initial/resumed payload hashes missing")
    require(len(set(payload.groups())) == 1, f"{suite}: initial/resumed payload hashes differ")
    require("PASS: server log proves 0-RTT resume branch" in text, f"{suite}: server resume marker missing")
    require("connection 1 (expect 1-RTT)" in text and "connection 2 (expect 0-RTT resume" in text,
            f"{suite}: two-connection execution evidence missing")
    expected_mode = "random" if suite.endswith("random") else "native"
    require(f"0-RTT appearance mode: {expected_mode}" in text,
            f"{suite}: expected {expected_mode} appearance mode was not recorded")
    require("route stats: {" in text and "matrix-freedom" in text and "enc-fixture@example_test" in text,
            f"{suite}: outbound and authenticated-user accounting evidence missing")
    server_log = ANSI_CSI.sub("", read(root / suite / "case" / "server.log"))
    connection_ids = re.findall(r"REALITY accepted path started conn_id=(\d+)", server_log)
    require(len(connection_ids) == 2 and connection_ids[0] != connection_ids[1],
            f"{suite}: server log does not show two distinct accepted REALITY connections")
    require(server_log.count("VLESS encryption 1-RTT handshake complete") == 1,
            f"{suite}: server log does not show exactly one initial 1-RTT handshake")
    require(server_log.count("VLESS encryption 0-RTT resume accepted") == 1,
            f"{suite}: server log does not confirm exactly one actual resumed 0-RTT")
    expected_body = root / suite / "case" / "expected-payload.bin"
    initial_body = root / suite / "case" / "curl1.body"
    resumed_body = root / suite / "case" / "curl2.body"
    expected_hash = sha256(expected_body)
    require(all(path.is_file() and sha256(path) == expected_hash for path in (initial_body, resumed_body)),
            f"{suite}: saved initial/resumed payload bytes differ from the expected body")
    return {
        "initial_connection_id": int(connection_ids[0]),
        "resumed_connection_id": int(connection_ids[1]),
        "initial_payload_sha256": payload.group(2),
        "resumed_payload_sha256": payload.group(3),
        "payload_bytes": int_field(r"^exact payload bytes=(\d+)", text, f"{suite} payload size"),
        "server_confirmed_actual_resume": True,
        "mode": "random" if suite.endswith("random") else "native",
    }


def validate_xhttp(root: Path) -> dict:
    text = read(root / "xhttp" / "report.txt")
    blocks = {}
    for block in re.split(r"(?=^\[mode )", text, flags=re.MULTILINE):
        match = re.match(r"\[mode ([^\]]+)\]", block)
        if match:
            blocks[match.group(1)] = block
    require(set(blocks) == {*SUPPORTED_XHTTP_MODES, "packet-down"}, "XHTTP mode inventory is incomplete or unexpected")
    payload_hash = None
    for mode in SUPPORTED_XHTTP_MODES:
        block = blocks[mode]
        require("result: PASS" in block, f"XHTTP {mode} did not PASS")
        for marker in (
            "curl_socks_http: 200",
            "curl_http_http: 200",
            "curl_socks_payload_match: PASS",
            "curl_http_payload_match: PASS",
            "post_payload_close_outcomes: PASS",
        ):
            require(marker in block, f"XHTTP {mode} missing {marker}")
        hashes = re.findall(r"^(?:request_payload|expected_response|response_socks|response_http)_sha256: ([0-9a-f]{64})$",
                            block, re.MULTILINE)
        require(len(hashes) == 4 and len(set(hashes)) == 1, f"XHTTP {mode} payload hashes are missing or differ")
        payload_hash = payload_hash or hashes[0]
        require(hashes[0] == payload_hash, f"XHTTP {mode} payload differs from other supported modes")
        require(int_field(r"^xhttp_request_received: (\d+)", block, f"XHTTP {mode} request markers") >= 2,
                f"XHTTP {mode} lacks both server-side request markers")
        require(int_field(r"^xhttp_bridge_started: (\d+)", block, f"XHTTP {mode} bridge markers") >= 2,
                f"XHTTP {mode} lacks both server-side bridge markers")
        if mode in ("default", "auto", "stream-one", "stream-up", "auto-download"):
            require(int_field(r"^xhttp_bridge_completed: (\d+)", block, f"XHTTP {mode} bridge completion") >= 1,
                    f"XHTTP {mode} has no completed bridge")
        if mode == "packet-up":
            require(int_field(r"^packet_up_request_completed: (\d+)", block, "packet-up completed requests") >= 4,
                    "packet-up download request completions are below the accepted minimum")
            require(int_field(r"^packet_up_sessions_closed: (\d+)", block, "packet-up logical session closes") >= 2,
                    "packet-up logical sessions did not close")
        if mode == "stream-up":
            require(int_field(r"^packet_up_sessions_closed: (\d+)", block, "stream-up logical session closes") >= 2,
                    "stream-up logical sessions did not close for both client inbounds")
    packet_down = blocks["packet-down"]
    require("result: UNSUPPORTED" in packet_down and "classification: unsupported_mode" in packet_down,
            "XHTTP packet-down is not recorded as the expected unsupported client mode")
    require("h1_chunked_upload_unit_smoke: PASS" in text,
            "XHTTP HTTP/1.1 chunked upload unit smoke did not PASS")
    payload_file = root / "xhttp-request-payload.bin"
    require(payload_file.is_file() and payload_file.stat().st_size == 65536,
            "XHTTP deterministic request payload is missing or not 65,536 bytes")
    require(sha256(payload_file) == payload_hash, "XHTTP payload file hash differs from reported request/response hash")
    return {
        "supported_modes_passed": len(SUPPORTED_XHTTP_MODES),
        "exact_payload_comparisons": len(SUPPORTED_XHTTP_MODES) * 2,
        "payload_bytes": payload_file.stat().st_size,
        "payload_sha256": payload_hash,
        "packet_up_completed_requests": int_field(r"^packet_up_request_completed: (\d+)", blocks["packet-up"], "packet-up completed requests"),
        "packet_up_closed_sessions": int_field(r"^packet_up_sessions_closed: (\d+)", blocks["packet-up"], "packet-up logical session closes"),
        "packet_down": "EXPECTED_NEGATIVE_UNSUPPORTED",
    }


def validate(root: Path, expected_head: str, release_sha256: str, client_path: Path, client_sha256: str) -> dict:
    summary = json.loads(read(root / "summary.json"))
    require(summary.get("final_status") == "READY", "top-level smoke summary is not READY")
    require(summary.get("git_head") == expected_head, "summary HEAD differs from frozen published HEAD")
    require(summary.get("binary_sha256") == release_sha256, "summary release digest differs from frozen release")
    require(summary.get("xray_bin") == str(client_path), "summary Xray client path differs from frozen client")
    suites = summary.get("suites", [])
    require(tuple(item.get("suite") for item in suites) == REQUIRED_SUITES,
            "top-level suite inventory differs from mandatory contract")
    require(all(item.get("status") == "PASS" for item in suites), "a mandatory suite did not PASS")
    run_acceptance = aggregate(REQUIRED_SUITES, {item["suite"]: item["status"] for item in suites})
    require((run_acceptance.status, run_acceptance.exit_code) == ("READY", 0),
            "existing canonical acceptance validator did not return READY/0")
    require(summary.get("fixture_cleanup_status") == "PASS", "canonical fixture cleanup did not PASS")
    fixture_status = summary.get("fixture_process_status") or ""
    require("signal=TERM wait_status=143" in fixture_status and "fixture-port-rebind=PASS" in fixture_status,
            "canonical fixture intentional TERM/143 or listener rebind evidence missing")

    reality = read(root / "reality" / "report.txt")
    reality_counts = {
        "phase_pass": int_field(r"^phase_pass: (\d+)", reality, "REALITY phase passes"),
        "phase_fail": int_field(r"^phase_fail: (\d+)", reality, "REALITY phase failures"),
        "phase_skip_environment": int_field(r"^phase_skip_environment: (\d+)", reality, "REALITY environment skips"),
        "phase_skip_unsupported": int_field(r"^phase_skip_unsupported: (\d+)", reality, "REALITY unsupported skips"),
        "conditional": int_field(r"^phase_conditional: (\d+)", reality, "REALITY conditional rows"),
        "curl_pass": int_field(r"^curl_checks_passed: (\d+)", reality, "REALITY curl passes"),
        "curl_fail": int_field(r"^curl_checks_failed: (\d+)", reality, "REALITY curl failures"),
    }
    require(reality_counts["phase_fail"] == 0 and reality_counts["phase_skip_environment"] == 0
            and reality_counts["phase_skip_unsupported"] == 0 and reality_counts["curl_fail"] == 0,
            "REALITY phase has failure or skip counts")
    negative_labels = (
        'regression-bad-short-id-fallback: exit=56 http=000',
        'regression-bad-sni-fallback: exit=56 http=000',
        'wrong-uuid-rejected: exit=52 http=000',
        'flow-mismatch-empty-account-vision-client: exit=52 http=000',
        'flow-mismatch-vision-account-empty-client: exit=52 http=000',
    )
    for marker in negative_labels:
        require(marker in reality, f"REALITY expected negative result missing: {marker}")
    require_phase(reality, "Vision Mux TCP child rejected + TCP regression")
    mux_rejection = read(root / "reality" / "server.log")
    require(re.search(r"vision mux accepts only udp child substreams", mux_rejection, re.IGNORECASE) is not None,
            "Vision Mux TCP-child server rejection marker missing")

    udp = read(root / "udp" / "udp-report.txt")
    require("STATUS: READY" in udp, "UDP report is not READY")
    for scenario in EXPECTED_UDP_PASS:
        line = next((line for line in udp.splitlines() if line.startswith(f"| {scenario} |")), "")
        require(line and "| PASS |" in line, f"mandatory UDP scenario did not PASS: {scenario}")
    conditional_outcomes = {}
    for scenario in EXPECTED_CONDITIONAL_UDP:
        line = next((line for line in udp.splitlines() if line.startswith(f"| {scenario} |")), "")
        require(line, f"UDP conditional outcome missing: {scenario}")
        conditional_outcomes[scenario] = line.split("|")[6].strip()
    require(conditional_outcomes["Vision + native UDP rejected"] == "NOT REACHABLE FROM CURRENT CLIENT",
            "Vision native UDP was not classified as client-unreachable")
    require(conditional_outcomes["QUIC/UDP443 smoke"] == "BLOCKED BY EXTERNAL NETWORK",
            "external QUIC/UDP443 was not recorded as conditional network restriction")
    require(conditional_outcomes["XUDP reattach"] == "NEEDS ADDITIONAL LIVE VERIFICATION",
            "XUDP cross-parent reattach was not preserved as a live-verification limitation")

    encryption = read(root / "vless-encryption" / "suite.log")
    require("VLESS encryption live smoke matrix: PASS" in encryption, "VLESS Encryption matrix did not PASS")
    live_rows = re.findall(r"^MATRIX LIVE PASS PASS: .*$", encryption, re.MULTILINE)
    require(len(live_rows) == 8, f"expected eight live VLESS Encryption rows, found {len(live_rows)}")
    require(not re.search(r"^MATRIX LIVE PASS FAIL:", encryption, re.MULTILINE),
            "VLESS Encryption has a failed live row")
    require(re.search(r"^MATRIX LIVE PASS PASS: native 1RTT Vision 100 sequential 100/100$", encryption, re.MULTILINE)
            is not None, "Vision sequential 100/100 live assertion missing")
    require("TestRoute=mux-dns-alt" in udp and "selected_stats=" in udp and "default_uplink=0" in udp,
            "explicit routing selection and outbound statistics evidence missing")
    payload = root / "vless-encryption" / "payload.bin"
    expected_payload = root / "vless-encryption" / "expected-payload.bin"
    require(payload.is_file() and expected_payload.is_file() and payload.stat().st_size > 0
            and payload.stat().st_size == expected_payload.stat().st_size
            and sha256(payload) == sha256(expected_payload),
            "VLESS Encryption deterministic payload does not match expected bytes")

    native_0rtt = validate_0rtt(root, "vless-encryption-0rtt")
    random_0rtt = validate_0rtt(root, "vless-encryption-0rtt-random")
    xhttp = validate_xhttp(root)
    require(native_0rtt["initial_payload_sha256"] == random_0rtt["initial_payload_sha256"],
            "native and random 0RTT deterministic payloads differ")

    require(sha256(client_path) == client_sha256, "pinned official Xray client digest changed")
    require(sha256(Path("target/release/rust-xray")) == release_sha256,
            "frozen production release digest changed during canonical run")
    forbidden = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}]
    require(not forbidden, f"generated private key material remains after suite cleanup: {forbidden}")

    return {
        "status": "READY",
        "top_level_exit_status": 0,
        "suite_results": {item["suite"]: item["status"] for item in suites},
        "actual_counts": {
            "mandatory_suites_passed": len(suites),
            "reality": reality_counts,
            "udp_mandatory_local_scenarios_passed": len(EXPECTED_UDP_PASS),
            "udp_conditional_outcomes": conditional_outcomes,
            "vless_encryption_live_rows_passed": len(live_rows),
            "vision_sequential_requests": 100,
            "resumed_0rtt": {"native": native_0rtt, "random": random_0rtt},
            "xhttp": xhttp,
        },
        "expected_negatives": [*negative_labels, "Vision Mux TCP child rejected",
                               "XHTTP packet-down unsupported at pinned client config parser"],
        "conditional_scenarios": [
            *[line.strip() for line in reality.splitlines() if line.startswith("CONDITIONAL ")],
            *conditional_outcomes.values(),
        ],
        "runtime_markers": {
            "fixture_cleanup": "PASS",
            "local_ipv4_udp": "PASS",
            "local_ipv6_udp": "PASS",
            "explicit_route_and_stats": "PASS",
            "actual_resumed_native_0rtt": True,
            "actual_resumed_random_0rtt": True,
            "xhttp_packet_up_session_cleanup": "PASS",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--head", required=True)
    parser.add_argument("--release-sha256", required=True)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--client-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = validate(args.root, args.head, args.release_sha256, args.client, args.client_sha256)
    except (EvidenceError, json.JSONDecodeError, OSError, ValueError) as exc:
        result = {"status": "REJECTED", "error": str(exc)}
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
        return 1
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
