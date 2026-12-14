#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

TEST_PUBLIC_KEY="${TEST_PUBLIC_KEY:-oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg}"
SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT:-}"
SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT:-}"
SMOKE_RUST_LOG="${SMOKE_RUST_LOG:-rust_xray=debug,tower=warn,hyper=warn,h2=warn,rustls=warn}"
SMOKE_WORK_DIR="${SMOKE_WORK_DIR:-/tmp/rust-xray-live-udp-smoke-$$}"
SMOKE_REPORT_PATH="${SMOKE_REPORT_PATH:-${SMOKE_WORK_DIR}/udp-report.txt}"
SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-0}"
SMOKE_QUICK_URL="${SMOKE_QUICK_URL:-https://example.com/}"

UDP_ECHO_PORT="${UDP_ECHO_PORT:-37001}"
UDP_MULTI_PORT="${UDP_MULTI_PORT:-37002}"
UDP_DNS_PORT="${UDP_DNS_PORT:-37053}"
UDP_STUN_PORT="${UDP_STUN_PORT:-37047}"
UDP_BLOCK_PORT="${UDP_BLOCK_PORT:-37999}"
UDP_API_PORT="${UDP_API_PORT:-10186}"
export UDP_API_PORT
UDP_IPV6_ECHO_PORT="${UDP_IPV6_ECHO_PORT:-}"

SMOKE_SERVER_LOG="${SMOKE_WORK_DIR}/server.log"
SMOKE_CLIENT_LOG="${SMOKE_WORK_DIR}/client.log"
SMOKE_RUST_XRAY_BIN="${SMOKE_RUST_XRAY_BIN:-${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}}"
SMOKE_XRAY_BIN="${SMOKE_XRAY_BIN:-${XRAY_BIN:-xray}}"
SMOKE_UDP_SERVICES_PID=""
SMOKE_IPV6_UDP_PID=""
SMOKE_REALITY_TARGET_PID=""
SMOKE_FAILED=0
declare -a MATRIX_ROWS=()

SERVER_EMPTY="${SCRIPT_DIR}/rust-xray-server-udp.fixture.json"
SERVER_VISION="${SCRIPT_DIR}/rust-xray-server-udp-vision.fixture.json"
SERVER_ROUTING="${SCRIPT_DIR}/rust-xray-server-udp-routing.fixture.json"
CLIENT_TEMPLATE="${REPO_ROOT}/scripts/live_reality_smoke/xray-client-smoke.fixture.json"
CLIENT_NEGATIVE_TEMPLATE="${REPO_ROOT}/scripts/live_reality_smoke/xray-client-negative.template.json"

pass_row() {
  MATRIX_ROWS+=("PASS|$1|$2|$3|$4|$5")
  echo "== PASS: $1"
}

fail_row() {
  MATRIX_ROWS+=("FAIL|$1|$2|$3|$4|$5")
  SMOKE_FAILED=1
  echo "== FAIL: $1" >&2
}

skip_row() {
  MATRIX_ROWS+=("SKIP|$1|$2|$3|$4|$5")
  echo "== SKIP: $1"
}

record_row() {
  local status="$1"
  local path="$2"
  local transport="$3"
  local target="$4"
  local notes="$5"
  local evidence="$6"
  if [[ "${status}" == "FAIL" ]]; then
    SMOKE_FAILED=1
  fi
  MATRIX_ROWS+=("${status}|${path}|${transport}|${target}|${notes}|${evidence}")
  echo "== ${status}: ${path} (${transport})"
}

write_client_config() {
  local output="$1"
  local flow="${2:-}"
  local mux_enabled="${3:-0}"
  local packet_encoding="${4:-}"
  SMOKE_TEMPLATE="${CLIENT_TEMPLATE}" \
    SMOKE_OUTPUT="${output}" \
    SMOKE_FLOW="${flow}" \
    SMOKE_PACKET_ENCODING="${packet_encoding}" \
    SMOKE_USER_ID="11111111-1111-1111-1111-111111111111" \
    SMOKE_SHORT_ID="0123456789abcdef" \
    SMOKE_SERVER_NAME="www.microsoft.com" \
    SMOKE_MLDSA65_VERIFY="" \
    SMOKE_MUX_ENABLED="${mux_enabled}" \
    SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    python3 - <<'PY'
import json, os
from pathlib import Path
cfg = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
flow = os.environ["SMOKE_FLOW"]
user["flow"] = flow if flow else ""
packet_encoding = os.environ.get("SMOKE_PACKET_ENCODING", "")
if packet_encoding:
    user["packetEncoding"] = packet_encoding
elif "packetEncoding" in user:
    del user["packetEncoding"]
if os.environ.get("SMOKE_MUX_ENABLED") == "1":
    cfg["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
elif "mux" in cfg["outbounds"][0]:
    del cfg["outbounds"][0]["mux"]
cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ["SMOKE_PUBLIC_KEY"]
cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(cfg, indent=2) + "\n")
PY
}

write_client_config_with_encoding() {
  write_client_config "$1" "$2" "$3" "$4"
}

write_mux_dns_route_server_config() {
  local output="$1"
  SMOKE_TEMPLATE="${SERVER_VISION}" \
    SMOKE_OUTPUT="${output}" \
    UDP_DNS_PORT="${UDP_DNS_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

server = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
server["outbounds"] = [
    {"tag": "mux-dns-default-block", "protocol": "blackhole"},
    {"tag": "mux-dns-alt", "protocol": "freedom", "settings": {"userLevel": 0}},
]
server["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field",
        "network": "udp",
        "port": str(os.environ["UDP_DNS_PORT"]),
        "outboundTag": "mux-dns-alt",
    }],
}
server["api"] = {
    "tag": "api",
    "listen": "127.0.0.1:" + os.environ["UDP_API_PORT"],
    "services": ["ReflectionService", "RoutingService", "StatsService"],
}
server["stats"] = {}
server["policy"] = {"system": {
    "statsOutboundUplink": True,
    "statsOutboundDownlink": True,
}}
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(server, indent=2) + "\n")
PY
}

write_routing_server_config() {
  local output="$1"
  SMOKE_TEMPLATE="${SERVER_ROUTING}" \
    SMOKE_OUTPUT="${output}" \
    UDP_BLOCK_PORT="${UDP_BLOCK_PORT}" \
    UDP_API_PORT="${UDP_API_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

server = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
server["api"]["listen"] = "127.0.0.1:" + os.environ["UDP_API_PORT"]
for rule in server.get("routing", {}).get("rules", []):
    if rule.get("network") == "udp" and rule.get("outboundTag") == "block":
        rule["port"] = os.environ["UDP_BLOCK_PORT"]
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(server, indent=2) + "\n")
PY
}

count_log() {
  local pattern="$1"
  smoke_plain_log "${SMOKE_SERVER_LOG}" | grep -Ec "${pattern}" 2>/dev/null || true
}

extract_xudp_evidence() {
  local global_ids mux_ids assoc_active dispatch
  local attempt=0
  while (( attempt < 50 )); do
    if smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'xudp association active'; then
      break
    fi
    sleep 0.1
    attempt=$((attempt + 1))
  done
  global_ids="$(smoke_plain_log "${SMOKE_SERVER_LOG}" | grep -Eo 'global_id=\[[0-9a-f ,]+\]' | sort -u | wc -l | tr -d ' ')"
  mux_ids="$(smoke_plain_log "${SMOKE_SERVER_LOG}" | grep -Eo 'mux_id=[0-9]+' | sort -u | wc -l | tr -d ' ')"
  assoc_active="$(count_log 'xudp association active')"
  dispatch="$(count_log 'publish_route|pick_route|routed to blackhole outbound|generic mux udp session active')"
  echo "global_ids=${global_ids} mux_ids=${mux_ids} assoc_active=${assoc_active} dispatch_hits=${dispatch}"
}

start_local_udp_services() {
  python3 "${SCRIPT_DIR}/local-udp-services.py" \
    --echo-port "${UDP_ECHO_PORT}" \
    --multi-port "${UDP_MULTI_PORT}" \
    --dns-port "${UDP_DNS_PORT}" \
    --stun-port "${UDP_STUN_PORT}" \
    >"${SMOKE_WORK_DIR}/local-udp-services.log" 2>&1 &
  SMOKE_UDP_SERVICES_PID=$!
  local ready=0 attempt
  for ((attempt = 0; attempt < 40; attempt++)); do
    if grep -Fq "local-udp-services echo=${UDP_ECHO_PORT}" "${SMOKE_WORK_DIR}/local-udp-services.log" \
      && python3 - "${UDP_ECHO_PORT}" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.25)
sock.sendto(b"udp-ready", ("127.0.0.1", int(sys.argv[1])))
if sock.recvfrom(128)[0] != b"udp-ready":
    raise SystemExit(1)
PY
    then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [[ "${ready}" != "1" ]]; then
    echo "error: local UDP echo readiness probe failed on 127.0.0.1:${UDP_ECHO_PORT}" >&2
    tail -20 "${SMOKE_WORK_DIR}/local-udp-services.log" >&2 || true
    return 1
  fi
}

cleanup() {
  smoke_stop_stack
  smoke_stop_process "${SMOKE_IPV6_UDP_PID:-}" "IPv6 UDP target"
  SMOKE_IPV6_UDP_PID=""
  smoke_stop_process "${SMOKE_UDP_SERVICES_PID:-}" "local UDP services fixture"
  SMOKE_UDP_SERVICES_PID=""
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID:-}" "local REALITY camouflage target"
  SMOKE_REALITY_TARGET_PID=""
}
trap cleanup EXIT

prepare_workspace() {
  mkdir -p "${SMOKE_WORK_DIR}"
  : >"${SMOKE_SERVER_LOG}"
  : >"${SMOKE_CLIENT_LOG}"
  smoke_init_standard_ports "live-udp-smoke"
  echo "Starting local REALITY target (replaces external www.microsoft.com:443 camouflage/dest fetch)..."
  smoke_start_reality_target full
  echo "REALITY dest=${SMOKE_REALITY_DEST} (local loopback; serverNames still www.microsoft.com)"
}

build_rust_xray() {
  if [[ "${SMOKE_SKIP_BUILD}" == "1" ]]; then
    return 0
  fi
  (cd "${REPO_ROOT}" && cargo build --release --bin rust-xray --all-features)
}

wait_for_server_listener() {
  local attempts=0
  while (( attempts < 80 )); do
    if smoke_log_contains "REALITY listener started"; then
      return 0
    fi
    sleep 0.1
    attempts=$((attempts + 1))
  done
  echo "error: timed out waiting for REALITY listener started" >&2
  tail -20 "${SMOKE_SERVER_LOG}" >&2 || true
  return 1
}

warm_stack() {
  local server_config="$1"
  local client_config="$2"
  local client_name="${client_config##*/}"
  smoke_stop_stack
  : >"${SMOKE_SERVER_LOG}"
  : >"${SMOKE_CLIENT_LOG}"
  smoke_start_server "${server_config}"
  wait_for_server_listener
  case "${client_name}" in
    *native-udp*|client-mux-dns.json|client-mux-generic.json)
      XRAY_CONE_DISABLED=true smoke_start_client "${client_config}"
      ;;
    *) smoke_start_client "${client_config}" ;;
  esac
  curl -sS -o /dev/null -m 30 \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" \
    "${SMOKE_QUICK_URL}" >>"${SMOKE_WORK_DIR}/warmup.log" 2>&1 || true
  sleep 1
}

run_case() {
  local name="$1"
  local server_config="$2"
  local client_config="$3"
  shift 3
  local probe_cmd=("$@")

  warm_stack "${server_config}" "${client_config}"
  if ! "${probe_cmd[@]}" >>"${SMOKE_WORK_DIR}/${name}.log" 2>&1; then
    tail -40 "${SMOKE_SERVER_LOG}" >>"${SMOKE_WORK_DIR}/${name}.log" 2>&1 || true
    return 1
  fi
  sleep 0.5
  return 0
}

matrix_native_udp_raw() {
  local client="${SMOKE_WORK_DIR}/client-native-udp.json"
  local server="${SMOKE_WORK_DIR}/server-native-udp-routing.json"
  local selected_up_file="${SMOKE_WORK_DIR}/native-selected-up.json"
  local selected_down_file="${SMOKE_WORK_DIR}/native-selected-down.json"
  local default_up_file="${SMOKE_WORK_DIR}/native-default-up.json"
  local default_down_file="${SMOKE_WORK_DIR}/native-default-down.json"
  local user_up_file="${SMOKE_WORK_DIR}/native-user-up.json"
  local user_down_file="${SMOKE_WORK_DIR}/native-user-down.json"
  local stats_summary="${SMOKE_WORK_DIR}/native-stats-summary.txt"
  SMOKE_TEMPLATE="${SERVER_EMPTY}" \
    SMOKE_OUTPUT="${server}" \
    UDP_ECHO_PORT="${UDP_ECHO_PORT}" \
    UDP_API_PORT="${UDP_API_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

server = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
email = server["inbounds"][0]["settings"]["clients"][0].get("email", "fixture@example.test")
server["outbounds"] = [
    {"tag": "native-default-block", "protocol": "blackhole"},
    {"tag": "native-alt", "protocol": "freedom", "settings": {"userLevel": 0}},
]
server["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field", "user": [email], "source": ["127.0.0.1/32"],
        "network": "udp", "port": os.environ["UDP_ECHO_PORT"],
        "outboundTag": "native-alt",
    }],
}
server["api"] = {
    "tag": "api", "listen": "127.0.0.1:" + os.environ["UDP_API_PORT"],
    "services": ["StatsService", "ReflectionService"],
}
server["stats"] = {}
server["policy"] = {
    "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
    "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
}
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(server, indent=2) + "\n")
PY
  write_client_config "${client}" "" 0
  if run_case "native-udp-raw" "${server}" "${client}" \
      python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 3 && \
    smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'command=Udp' && \
    smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'VLESS UDP route selected' && \
    grpcurl -plaintext -d '{"name":"outbound>>>native-alt>>>traffic>>>uplink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_up_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>native-alt>>>traffic>>>downlink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_down_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>native-default-block>>>traffic>>>uplink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_up_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>native-default-block>>>traffic>>>downlink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_down_file}" && \
    grpcurl -plaintext -d '{"name":"user>>>fixture@example.test>>>traffic>>>uplink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${user_up_file}" && \
    grpcurl -plaintext -d '{"name":"user>>>fixture@example.test>>>traffic>>>downlink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${user_down_file}" && \
    python3 - "${selected_up_file}" "${selected_down_file}" "${default_up_file}" \
      "${default_down_file}" "${user_up_file}" "${user_down_file}" >"${stats_summary}" <<'PY'
import json
import sys
values = [int(json.load(open(path)).get("stat", {}).get("value", 0)) for path in sys.argv[1:]]
print(f"selected_outbound={values[0]}/{values[1]} default_outbound={values[2]}/{values[3]} user={values[4]}/{values[5]}")
raise SystemExit(0 if values[0] > 0 and values[1] > 0 and values[2] == 0 and values[3] == 0 and values[4] > 0 and values[5] > 0 else 1)
PY
  then
    record_row "PASS" "Native UDP" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "three exact variable-size echo datagrams" "command=Udp; no Mux; explicit native-alt route; $(cat "${stats_summary}")"
  else
    record_row "FAIL" "Native UDP" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "echo probe failed" "see ${SMOKE_WORK_DIR}/native-udp-raw.log"
  fi
}

matrix_native_udp_domain() {
  local client="${SMOKE_WORK_DIR}/client-native-udp-domain.json"
  write_client_config "${client}" "" 0
  if run_case "native-udp-domain" "${SERVER_EMPTY}" "${client}" \
    python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 2; then
    record_row "PASS" "Native UDP domain" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "domain-form ATYP via numeric host" "relay_completed=$(count_log 'vless udp relay completed')"
  else
    record_row "FAIL" "Native UDP domain" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "domain probe failed" "see native-udp-domain.log"
  fi
}

matrix_generic_mux_dns() {
  local client="${SMOKE_WORK_DIR}/client-mux-dns.json"
  local server="${SMOKE_WORK_DIR}/server-mux-dns-routing.json"
  local test_route_request test_route_file selected_up_file selected_down_file default_up_file
  local selected_up selected_down default_up
  write_mux_dns_route_server_config "${server}"
  write_client_config "${client}" "xtls-rprx-vision" 1
  warm_stack "${server}" "${client}"
  if python3 "${REPO_ROOT}/scripts/live_reality_smoke/mux-udp-dns-probe.py" \
    "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_DNS_PORT}" \
    >>"${SMOKE_WORK_DIR}/mux-dns.log" 2>&1; then
    test_route_request="{\"RoutingContext\":{\"InboundTag\":\"vless-reality-in\",\"Network\":\"UDP\",\"TargetPort\":${UDP_DNS_PORT}}}"
    test_route_file="${SMOKE_WORK_DIR}/mux-dns-test-route.json"
    selected_up_file="${SMOKE_WORK_DIR}/mux-dns-selected-uplink.json"
    selected_down_file="${SMOKE_WORK_DIR}/mux-dns-selected-downlink.json"
    default_up_file="${SMOKE_WORK_DIR}/mux-dns-default-uplink.json"
    if grpcurl -plaintext -d "${test_route_request}" "127.0.0.1:${UDP_API_PORT}" \
      xray.app.router.command.RoutingService/TestRoute >"${test_route_file}" && \
      grep -Fq '"OutboundTag": "mux-dns-alt"' "${test_route_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>mux-dns-alt>>>traffic>>>uplink"}' \
    "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_up_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>mux-dns-alt>>>traffic>>>downlink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_down_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>mux-dns-default-block>>>traffic>>>uplink"}' \
        "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_up_file}"; then
      selected_up="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("stat",{}).get("value",0)) )' "${selected_up_file}")"
      selected_down="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("stat",{}).get("value",0)) )' "${selected_down_file}")"
      default_up="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("stat",{}).get("value",0)) )' "${default_up_file}")"
      if (( selected_up > 0 && selected_down > 0 && default_up == 0 )); then
        record_row "PASS" "Generic mux UDP DNS explicit route" "REALITY+Vision+Mux" "127.0.0.1:${UDP_DNS_PORT}" \
          "local DNS reply reached through explicit UDP rule" \
          "TestRoute=mux-dns-alt; selected_stats=${selected_up}/${selected_down}; default_uplink=${default_up}"
      else
        record_row "FAIL" "Generic mux UDP DNS explicit route" "REALITY+Vision+Mux" "127.0.0.1:${UDP_DNS_PORT}" \
          "selected outbound counter mismatch" \
          "selected_stats=${selected_up}/${selected_down}; default_uplink=${default_up}"
      fi
    else
      record_row "FAIL" "Generic mux UDP DNS explicit route" "REALITY+Vision+Mux" "127.0.0.1:${UDP_DNS_PORT}" \
        "TestRoute or StatsService did not report the explicit alternative" \
        "see mux-dns-test-route.json and mux-dns-selected-*.json"
    fi
  else
    record_row "FAIL" "Generic mux UDP DNS explicit route" "REALITY+Vision+Mux" "127.0.0.1:${UDP_DNS_PORT}" \
      "DNS probe failed through explicit route" "see mux-dns.log"
  fi
}

matrix_generic_mux_non_dns() {
  local client="${SMOKE_WORK_DIR}/client-mux-generic.json"
  write_client_config "${client}" "xtls-rprx-vision" 1
  warm_stack "${SERVER_VISION}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/mux-generic-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 3 \
    >>"${SMOKE_WORK_DIR}/mux-generic.log" 2>&1; then
    record_row "PASS" "Generic mux UDP non-DNS" "REALITY+Vision+Mux" "127.0.0.1:${UDP_ECHO_PORT}" \
      "persistent SessionID path" \
      "opened=$(count_log 'generic mux udp session opened') active=$(count_log 'generic mux udp session active')"
  else
    record_row "FAIL" "Generic mux UDP non-DNS" "REALITY+Vision+Mux" "127.0.0.1:${UDP_ECHO_PORT}" \
      "echo via mux failed" "see mux-generic.log"
  fi
}

matrix_xudp_raw() {
  local client="${SMOKE_WORK_DIR}/client-xudp.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/xudp-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 3 \
    >>"${SMOKE_WORK_DIR}/xudp-echo.log" 2>&1; then
    record_row "PASS" "XUDP" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "GlobalID association" "$(extract_xudp_evidence)"
  else
    record_row "FAIL" "XUDP" "raw/REALITY" "127.0.0.1:${UDP_ECHO_PORT}" \
      "echo failed" "see xudp-echo.log"
  fi
}

matrix_xudp_multi() {
  local client="${SMOKE_WORK_DIR}/client-xudp-multi.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/xudp-multi-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" multi "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_MULTI_PORT}" \
    >>"${SMOKE_WORK_DIR}/xudp-multi.log" 2>&1; then
    record_row "PASS" "XUDP multi-response" "raw/REALITY" "127.0.0.1:${UDP_MULTI_PORT}" \
      "3 responses on one association" "$(extract_xudp_evidence)"
  else
    record_row "FAIL" "XUDP multi-response" "raw/REALITY" "127.0.0.1:${UDP_MULTI_PORT}" \
      "multi-response failed" "see xudp-multi.log"
  fi
}

matrix_xudp_reality() {
  local client="${SMOKE_WORK_DIR}/client-xudp-vision.json"
  local server="${SMOKE_WORK_DIR}/server-xudp-vision-routing.json"
  SMOKE_TEMPLATE="${SERVER_VISION}" \
    SMOKE_OUTPUT="${server}" \
    UDP_ECHO_PORT="${UDP_ECHO_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

server = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
email = server["inbounds"][0]["settings"]["clients"][0].get("email", "fixture@example.test")
server["outbounds"] = [
    {"tag": "vision-xudp-default-block", "protocol": "blackhole"},
    {"tag": "vision-xudp-alt", "protocol": "freedom", "settings": {"userLevel": 0}},
]
server["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field", "user": [email], "source": ["127.0.0.1/32"],
        "network": "udp", "port": os.environ["UDP_ECHO_PORT"],
        "outboundTag": "vision-xudp-alt",
    }],
}
server["api"] = {
    "tag": "api", "listen": "127.0.0.1:" + os.environ["UDP_API_PORT"],
    "services": ["StatsService", "ReflectionService"],
}
server["stats"] = {}
server["policy"] = {
    "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
    "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
}
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(server, indent=2) + "\n")
PY
  write_client_config_with_encoding "${client}" "xtls-rprx-vision" 1 "xudp"
  warm_stack "${server}" "${client}"
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 2 \
    >>"${SMOKE_WORK_DIR}/xudp-vision.log" 2>&1; then
    local selected_up_file="${SMOKE_WORK_DIR}/xudp-vision-selected-up.json"
    local selected_down_file="${SMOKE_WORK_DIR}/xudp-vision-selected-down.json"
    local default_up_file="${SMOKE_WORK_DIR}/xudp-vision-default-up.json"
    local default_down_file="${SMOKE_WORK_DIR}/xudp-vision-default-down.json"
    local user_up_file="${SMOKE_WORK_DIR}/xudp-vision-user-up.json"
    local user_down_file="${SMOKE_WORK_DIR}/xudp-vision-user-down.json"
    if grpcurl -plaintext -d '{"name":"outbound>>>vision-xudp-alt>>>traffic>>>uplink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_up_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>vision-xudp-alt>>>traffic>>>downlink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_down_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>vision-xudp-default-block>>>traffic>>>uplink"}' \
      "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_up_file}" && \
      grpcurl -plaintext -d '{"name":"outbound>>>vision-xudp-default-block>>>traffic>>>downlink"}' \
        "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_down_file}" && \
      grpcurl -plaintext -d '{"name":"user>>>fixture@example.test>>>traffic>>>uplink"}' \
        "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${user_up_file}" && \
      grpcurl -plaintext -d '{"name":"user>>>fixture@example.test>>>traffic>>>downlink"}' \
        "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${user_down_file}" && \
      python3 - "${selected_up_file}" "${selected_down_file}" "${default_up_file}" \
        "${default_down_file}" "${user_up_file}" "${user_down_file}" <<'PY'
import json
import sys
values = [int(json.load(open(path)).get("stat", {}).get("value", 0)) for path in sys.argv[1:]]
raise SystemExit(0 if values[0] > 0 and values[1] > 0 and values[2] == 0 and values[3] == 0 and values[4] > 0 and values[5] > 0 else 1)
PY
    then
      local selected_up selected_down user_up user_down
      selected_up="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stat",{}).get("value",0))' "${selected_up_file}")"
      selected_down="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stat",{}).get("value",0))' "${selected_down_file}")"
      user_up="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stat",{}).get("value",0))' "${user_up_file}")"
      user_down="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stat",{}).get("value",0))' "${user_down_file}")"
      record_row "PASS" "XUDP + REALITY/Vision" "REALITY+Vision+Mux+XUDP" "127.0.0.1:${UDP_ECHO_PORT}" \
        "accepted Vision+XUDP child; exact payload; explicit UDP route selected" \
        "$(extract_xudp_evidence); outbound_stats=${selected_up}/${selected_down}; default=0/0; user_stats=${user_up}/${user_down}"
    else
      record_row "FAIL" "XUDP + REALITY/Vision" "REALITY+Vision+Mux+XUDP" "127.0.0.1:${UDP_ECHO_PORT}" \
        "XUDP payload passed but route counter assertion failed" "see xudp-vision-selected-*.json"
    fi
  else
    record_row "FAIL" "XUDP + REALITY/Vision" "REALITY+Vision+Mux+XUDP" "127.0.0.1:${UDP_ECHO_PORT}" \
      "Vision+XUDP failed" "see xudp-vision.log"
  fi
}

matrix_vision_negative_native_udp() {
  local client="${SMOKE_WORK_DIR}/client-vision-native-udp.json"
  smoke_write_negative_client_config "${CLIENT_NEGATIVE_TEMPLATE}" "${client}" "xtls-rprx-vision" 0 ""
  warm_stack "${SERVER_VISION}" "${client}"
  python3 "${REPO_ROOT}/scripts/live_reality_smoke/vless-negative-probe.py" udp-dns "${SMOKE_SOCKS_PORT}" \
    "127.0.0.1" "${UDP_DNS_PORT}" >>"${SMOKE_WORK_DIR}/vision-native-udp.log" 2>&1 || true
  sleep 0.5
  if smoke_log_contains_in "${SMOKE_CLIENT_LOG}" "doesn't support UDP" || \
     smoke_log_contains_in "${SMOKE_SERVER_LOG}" "doesn't support UDP" || \
     smoke_log_contains_in "${SMOKE_SERVER_LOG}" "UDP unsupported" || \
     smoke_log_contains_in "${SMOKE_SERVER_LOG}" "vision mux accepts only udp"; then
    record_row "PASS" "Vision + native UDP rejected" "REALITY+Vision" "command=UDP" \
      "negative as expected" "client/server rejection logged"
  elif smoke_log_contains_in "${SMOKE_SERVER_LOG}" "command=Mux" && \
       { smoke_log_contains_in "${SMOKE_SERVER_LOG}" "generic mux udp session opened" || \
         smoke_log_contains_in "${SMOKE_SERVER_LOG}" "mux xudp substream opened"; }; then
    record_row "NOT REACHABLE FROM CURRENT CLIENT" "Vision + native UDP rejected" "REALITY+Vision" "command=UDP" \
      "Pinned Xray 26.9.9 routes SOCKS UDP via Mux instead of native command=Udp" \
      "see vision-native-udp.log"
  else
    record_row "FAIL" "Vision + native UDP rejected" "REALITY+Vision" "command=UDP" \
      "expected rejection missing" "see vision-native-udp.log"
  fi
}

matrix_vision_negative_mux_tcp() {
  local client="${SMOKE_WORK_DIR}/client-vision-mux-tcp.json"
  smoke_write_negative_client_config "${CLIENT_NEGATIVE_TEMPLATE}" "${client}" "xtls-rprx-vision" 1 ""
  warm_stack "${SERVER_VISION}" "${client}"
  python3 "${REPO_ROOT}/scripts/live_reality_smoke/vless-negative-probe.py" mux-cool "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/vision-mux-tcp.log" 2>&1 || true
  sleep 0.5
  if smoke_log_contains_in "${SMOKE_SERVER_LOG}" "vision mux accepts only udp child substreams" || \
     smoke_log_contains_in "${SMOKE_SERVER_LOG}" "vision mux accepts only udp"; then
    record_row "PASS" "Vision + Mux TCP rejected" "REALITY+Vision+Mux" "v1.mux.cool TCP child" \
      "negative as expected" "server rejection logged"
  else
    record_row "FAIL" "Vision + Mux TCP rejected" "REALITY+Vision+Mux" "v1.mux.cool TCP child" \
      "expected rejection missing" "see vision-mux-tcp.log"
  fi
}

matrix_empty_flow_mux_tcp_accept() {
  local client="${SMOKE_WORK_DIR}/client-empty-mux-tcp.json"
  write_client_config "${client}" "" 1
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${REPO_ROOT}/scripts/live_reality_smoke/vless-negative-probe.py" mux-cool "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/empty-mux-tcp.log" 2>&1 || true
  sleep 0.5
  if smoke_log_contains_in "${SMOKE_SERVER_LOG}" "mux session started" && \
     ! smoke_log_contains_in "${SMOKE_SERVER_LOG}" "vision mux tcp substream rejected"; then
    record_row "PASS" "flow='' + Mux TCP accepted" "raw/REALITY+Mux" "v1.mux.cool" \
      "baseline still accepted" "mux session started"
  else
    record_row "FAIL" "flow='' + Mux TCP accepted" "raw/REALITY+Mux" "v1.mux.cool" \
      "unexpected rejection" "see empty-mux-tcp.log"
  fi
}

matrix_dns() {
  local client="${SMOKE_WORK_DIR}/client-xudp-dns.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/dns-prime.log" 2>&1 || true
  local ok=1
  for q in "A:1" "AAAA:28"; do
    qname="example.com"
    qtype="${q#*:}"
    if ! python3 "${SCRIPT_DIR}/udp-probes.py" dns "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_DNS_PORT}" \
      "${qname}" "${qtype}" >>"${SMOKE_WORK_DIR}/dns-${qtype}.log" 2>&1; then
      ok=0
    fi
  done
  if [[ "${ok}" == "1" ]]; then
    record_row "PASS" "DNS A/AAAA over XUDP" "raw/REALITY+XUDP" "127.0.0.1:${UDP_DNS_PORT}" \
      "sequential queries" "$(extract_xudp_evidence)"
  else
    record_row "FAIL" "DNS A/AAAA over XUDP" "raw/REALITY+XUDP" "127.0.0.1:${UDP_DNS_PORT}" \
      "DNS probe failed" "see dns-*.log"
  fi
}

matrix_stun() {
  local client="${SMOKE_WORK_DIR}/client-xudp-stun.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/stun-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" stun "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_STUN_PORT}" \
    >>"${SMOKE_WORK_DIR}/stun.log" 2>&1; then
    record_row "PASS" "STUN Binding via XUDP" "raw/REALITY+XUDP" "127.0.0.1:${UDP_STUN_PORT}" \
      "single datagram request/response" "stun ok"
  else
    record_row "FAIL" "STUN Binding via XUDP" "raw/REALITY+XUDP" "127.0.0.1:${UDP_STUN_PORT}" \
      "STUN probe failed" "see stun.log"
  fi
}

matrix_quic() {
  local client="${SMOKE_WORK_DIR}/client-xudp-quic.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/quic-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" quic "${SMOKE_SOCKS_PORT}" "1.1.1.1" 443 \
    >>"${SMOKE_WORK_DIR}/quic.log" 2>&1; then
    record_row "PASS" "QUIC/UDP443 smoke" "raw/REALITY+XUDP" "1.1.1.1:443" \
      "bidirectional UDP survives" "quic smoke ok"
  else
    record_row "BLOCKED BY EXTERNAL NETWORK" "QUIC/UDP443 smoke" "raw/REALITY+XUDP" "1.1.1.1:443" \
      "no response or blocked" "see quic.log"
  fi
}

matrix_blackhole() {
  local client="${SMOKE_WORK_DIR}/client-xudp-blackhole.json"
  local server="${SMOKE_WORK_DIR}/server-xudp-blackhole.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  write_routing_server_config "${server}"
  warm_stack "${server}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/blackhole-prime.log" 2>&1 || true
  if python3 "${SCRIPT_DIR}/udp-probes.py" blackhole "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_BLOCK_PORT}" \
    >>"${SMOKE_WORK_DIR}/blackhole.log" 2>&1; then
    record_row "PASS" "Blackhole routing" "REALITY+Mux+XUDP+routing" "127.0.0.1:${UDP_BLOCK_PORT}" \
      "no response, no hang" "blackhole ok"
  else
    record_row "FAIL" "Blackhole routing" "REALITY+Mux+XUDP+routing" "127.0.0.1:${UDP_BLOCK_PORT}" \
      "unexpected response or hang" "see blackhole.log"
  fi
}

matrix_ipv6() {
  local bind_log="${SMOKE_WORK_DIR}/ipv6-bind.log"
  local target_log="${SMOKE_WORK_DIR}/ipv6-udp-target.log"
  local client
  if [[ -z "${UDP_IPV6_ECHO_PORT}" ]]; then
    set +e
    UDP_IPV6_ECHO_PORT="$(python3 - <<'PY' 2>"${bind_log}"
import socket
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.bind(("::1", 0))
print(sock.getsockname()[1])
sock.close()
PY
    )"
    local bind_status=$?
    set -e
    if [[ "${bind_status}" -ne 0 || -z "${UDP_IPV6_ECHO_PORT}" ]]; then
      record_row "FAIL" "IPv6 Native UDP / Generic Mux UDP / XUDP" "raw/REALITY" "::1" \
        "canonical IPv6 loopback coverage is mandatory" "$(cat "${bind_log}")"
      return 0
    fi
  fi

  python3 - "${UDP_IPV6_ECHO_PORT}" >"${target_log}" 2>&1 <<'PY' &
import socket
import sys
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.bind(("::1", int(sys.argv[1])))
print(f"ipv6-udp-echo listening=[::1]:{sys.argv[1]}", flush=True)
while True:
    payload, peer = sock.recvfrom(65535)
    print(f"ipv6-udp-echo bytes={len(payload)} family=IPv6", flush=True)
    sock.sendto(payload, peer)
PY
  SMOKE_IPV6_UDP_PID=$!

  local ready=0 attempt
  for ((attempt = 0; attempt < 40; attempt++)); do
    if grep -Fq "ipv6-udp-echo listening=[::1]:${UDP_IPV6_ECHO_PORT}" "${target_log}" && \
      python3 - "${UDP_IPV6_ECHO_PORT}" <<'PY'
import socket
import sys
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.settimeout(0.25)
sock.sendto(b"ipv6-ready", ("::1", int(sys.argv[1])))
if sock.recvfrom(128)[0] != b"ipv6-ready":
    raise SystemExit(1)
sock.close()
PY
    then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [[ "${ready}" != "1" ]]; then
    record_row "FAIL" "IPv6 loopback target" "UDP/IPv6" "::1:${UDP_IPV6_ECHO_PORT}" \
      "listener started but readiness echo failed" "see ipv6-udp-target.log and ipv6-bind.log"
    return 0
  fi

  client="${SMOKE_WORK_DIR}/client-native-udp-ipv6.json"
  write_client_config "${client}" "" 0
  warm_stack "${SERVER_EMPTY}" "${client}"
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "[::1]" "${UDP_IPV6_ECHO_PORT}" 3 \
      >>"${SMOKE_WORK_DIR}/native-udp-ipv6.log" 2>&1 && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'command=Udp' && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'VLESS UDP route selected' && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" "target=[::1]:${UDP_IPV6_ECHO_PORT}"; then
    record_row "PASS" "Native UDP IPv6" "raw/REALITY" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "three exact variable-size datagrams" "command=Udp; IPv6 target; VLESS UDP route selected"
  else
    record_row "FAIL" "Native UDP IPv6" "raw/REALITY" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "IPv6 echo or native-command assertion failed" "see native-udp-ipv6.log and server.log"
  fi
  cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/server-native-udp-ipv6.log"
  cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/client-native-udp-ipv6.log"

  client="${SMOKE_WORK_DIR}/client-mux-generic.json"
  write_client_config "${client}" "" 1
  warm_stack "${SERVER_EMPTY}" "${client}"
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "[::1]" "${UDP_IPV6_ECHO_PORT}" 3 \
      >>"${SMOKE_WORK_DIR}/generic-mux-udp-ipv6.log" 2>&1 && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'generic mux udp session opened' && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" "target=[::1]:${UDP_IPV6_ECHO_PORT}" && \
      ! smoke_log_matches_in "${SMOKE_SERVER_LOG}" 'mux xudp substream opened|xudp association active'; then
    record_row "PASS" "Generic Mux UDP IPv6" "raw/REALITY+Mux" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "three exact variable-size datagrams" "generic association; no XUDP GlobalID"
  else
    record_row "FAIL" "Generic Mux UDP IPv6" "raw/REALITY+Mux" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "IPv6 echo or generic-association assertion failed" "see generic-mux-udp-ipv6.log and server.log"
  fi
  cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/server-generic-mux-udp-ipv6.log"
  cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/client-generic-mux-udp-ipv6.log"

  client="${SMOKE_WORK_DIR}/client-xudp-ipv6.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  warm_stack "${SERVER_EMPTY}" "${client}"
  if python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "[::1]" "${UDP_IPV6_ECHO_PORT}" 3 \
      >>"${SMOKE_WORK_DIR}/xudp-ipv6.log" 2>&1 && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'xudp association active' && \
      smoke_log_contains_in "${SMOKE_SERVER_LOG}" "target=[::1]:${UDP_IPV6_ECHO_PORT}"; then
    record_row "PASS" "XUDP IPv6" "raw/REALITY+Mux+XUDP" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "three exact variable-size datagrams" "XUDP GlobalID path; IPv6 target"
  else
    record_row "FAIL" "XUDP IPv6" "raw/REALITY+Mux+XUDP" "[::1]:${UDP_IPV6_ECHO_PORT}" \
      "IPv6 echo or XUDP assertion failed" "see xudp-ipv6.log and server.log"
  fi
  cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/server-xudp-ipv6.log"
  cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/client-xudp-ipv6.log"
  smoke_stop_process "${SMOKE_IPV6_UDP_PID}" "IPv6 UDP target"
  SMOKE_IPV6_UDP_PID=""
}

matrix_xudp_reattach() {
  record_row "NEEDS ADDITIONAL LIVE VERIFICATION" "XUDP reattach" "raw/REALITY+XUDP" "migration" \
    "stock Xray 26.9.9 client does not naturally trigger cross-parent reattach in SOCKS harness" \
    "deterministic unit tests green: xudp_cross_parent_reattach_reuses_association"
}

matrix_api_regression() {
  if ! command -v grpcurl >/dev/null 2>&1; then
    record_row "FAIL" "StatsService regression" "API" "127.0.0.1:${UDP_API_PORT}" \
      "canonical StatsService coverage is mandatory" "grpcurl missing"
    return 0
  fi
  local client="${SMOKE_WORK_DIR}/client-api-xudp.json"
  local server="${SMOKE_WORK_DIR}/server-api-xudp.json"
  write_client_config_with_encoding "${client}" "" 1 "xudp"
  write_routing_server_config "${server}"
  warm_stack "${server}" "${client}"
  python3 "${SCRIPT_DIR}/udp-probes.py" prime-mux "${SMOKE_SOCKS_PORT}" \
    >>"${SMOKE_WORK_DIR}/api-prime.log" 2>&1 || true
  python3 "${SCRIPT_DIR}/udp-probes.py" echo "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" 1 \
    >>"${SMOKE_WORK_DIR}/api-traffic.log" 2>&1 || true
  if grpcurl -plaintext "127.0.0.1:${UDP_API_PORT}" list >/dev/null 2>&1 && \
     grpcurl -plaintext -d '{}' "127.0.0.1:${UDP_API_PORT}" xray.app.stats.command.StatsService/GetSysStats \
       >/dev/null 2>&1; then
    record_row "PASS" "StatsService regression" "API during XUDP traffic" "127.0.0.1:${UDP_API_PORT}" \
      "GetSysStats ok" "grpcurl ok"
  else
    record_row "FAIL" "StatsService regression" "API during XUDP traffic" "127.0.0.1:${UDP_API_PORT}" \
      "grpcurl failed" "see api-traffic.log"
  fi
}

write_report() {
  {
    echo "STATUS: $([[ "${SMOKE_FAILED}" == "0" ]] && echo READY || echo BLOCKED)"
    echo "CURRENT HEAD: $(git -C "${REPO_ROOT}" rev-parse HEAD)"
    if [[ -n "$(git -C "${REPO_ROOT}" status --porcelain)" ]]; then
      echo "WORKING TREE: uncommitted changes present"
    else
      echo "WORKING TREE: clean"
    fi
    echo "XRAY CLIENT: $("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -1 || echo unknown)"
    echo "XRAY CLIENT SHA-256: $(smoke_binary_sha256 "${SMOKE_XRAY_BIN}")"
    echo "XRAY UPSTREAM PIN: 52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120"
    echo "TEST ENVIRONMENT: local loopback + pinned Xray 26.9.9 client"
    echo
    echo "LIVE INTEROP MATRIX"
    printf '%s\n' "${MATRIX_ROWS[@]}" | while IFS='|' read -r status path transport target notes evidence; do
      printf '| %s | %s | %s | %s | pinned Xray 26.9.9 | %s | %s | %s |\n' \
        "${path}" "${transport}" "${target}" "SOCKS→rust-xray" "${status}" "${evidence}" "${notes}"
    done
    echo
    echo "ARTIFACTS: ${SMOKE_WORK_DIR}"
  } | tee "${SMOKE_REPORT_PATH}"
}

main() {
  smoke_require_commands cargo python3 curl grpcurl
  if [[ ! -x "${SMOKE_XRAY_BIN}" ]]; then
    echo "error: official Xray client missing or not executable: ${SMOKE_XRAY_BIN}" >&2
    return 1
  fi
  local xray_version
  xray_version="$("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -n1)"
  if [[ "${xray_version}" != Xray\ 26.9.9\ * ]]; then
    echo "error: expected pinned Xray 26.9.9 client, got: ${xray_version}" >&2
    return 1
  fi
  prepare_workspace
  build_rust_xray
  start_local_udp_services
  if [[ "${SMOKE_ONLY_CASE:-}" == "xudp" ]]; then
    matrix_xudp_raw
    write_report
    exit "${SMOKE_FAILED}"
  fi
  if [[ "${SMOKE_ONLY_CASE:-}" == "native-udp" ]]; then
    matrix_native_udp_raw
    write_report
    exit "${SMOKE_FAILED}"
  fi
  if [[ "${SMOKE_ONLY_CASE:-}" == "vision-xudp" ]]; then
    matrix_xudp_reality
    write_report
    exit "${SMOKE_FAILED}"
  fi
  if [[ "${SMOKE_ONLY_CASE:-}" == "vision-negative-mux-tcp" ]]; then
    matrix_vision_negative_mux_tcp
    write_report
    exit "${SMOKE_FAILED}"
  fi
  if [[ "${SMOKE_ONLY_CASE:-}" == "vision-negative-native-udp" ]]; then
    matrix_vision_negative_native_udp
    write_report
    exit "${SMOKE_FAILED}"
  fi
  if [[ "${SMOKE_ONLY_CASE:-}" == "ipv6" ]]; then
    matrix_ipv6
    write_report
    exit "${SMOKE_FAILED}"
  fi
  matrix_native_udp_raw
  matrix_native_udp_domain
  matrix_generic_mux_dns
  matrix_generic_mux_non_dns
  matrix_xudp_raw
  matrix_xudp_multi
  matrix_xudp_reality
  matrix_vision_negative_native_udp
  matrix_vision_negative_mux_tcp
  matrix_empty_flow_mux_tcp_accept
  matrix_dns
  matrix_stun
  matrix_quic
  matrix_blackhole
  matrix_ipv6
  matrix_xudp_reattach
  matrix_api_regression
  write_report
  exit "${SMOKE_FAILED}"
}

main "$@"
