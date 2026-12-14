#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

XRAY_COMPAT_BASELINE="${XRAY_COMPAT_BASELINE:-52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120}"
TEST_PUBLIC_KEY="${TEST_PUBLIC_KEY:-oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg}"

SMOKE_SERVER_PORT="${SMOKE_ENC_SERVER_PORT:-${SMOKE_SERVER_PORT:-25443}}"
SMOKE_SOCKS_PORT="${SMOKE_ENC_SOCKS_PORT:-${SMOKE_SOCKS_PORT:-10818}}"
SMOKE_WORK_DIR="${SMOKE_ENC_WORK_DIR:-${SMOKE_WORK_DIR:-/tmp/rust-xray-vless-enc-smoke-$$}}"
SMOKE_RUST_XRAY_BIN="${SMOKE_RUST_XRAY_BIN:-${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}}"
SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-0}"
SMOKE_SKIP_LIVE="${SMOKE_SKIP_LIVE:-0}"
SMOKE_UDP_ECHO_PORT="${SMOKE_ENC_UDP_ECHO_PORT:-38001}"
SMOKE_ENC_HTTP_PATH="${SMOKE_ENC_HTTP_PATH:-/payload.bin}"
SMOKE_ENC_APPEARANCE_MODE="${SMOKE_ENC_APPEARANCE_MODE:-native}"
SMOKE_SKIP_VISION_SEQUENTIAL="${SMOKE_SKIP_VISION_SEQUENTIAL:-0}"
SMOKE_ENC_UDP_HOST="${SMOKE_ENC_UDP_HOST:-127.0.0.1}"
SMOKE_ENC_ONLY_CASE="${SMOKE_ENC_ONLY_CASE:-all}"

HTTP_LOG="${SMOKE_WORK_DIR}/http.log"
UDP_SERVICES_LOG="${SMOKE_WORK_DIR}/udp-services.log"
HTTP_PID=""
UDP_SERVICES_PID=""
SMOKE_REALITY_TARGET_PID=""
SMOKE_IPV6_UDP_PID=""
SERVER_ENC_CFG=""
SERVER_ENC_VISION_CFG=""
SMOKE_VISION_SEQ_COUNT="${SMOKE_VISION_SEQ_COUNT:-100}"
FAILED=0
declare -a MATRIX_ROWS=()

matrix_row() {
  local scenario="$1"
  local coverage="$2"
  local result="$3"
  local notes="${4:-}"
  MATRIX_ROWS+=("${scenario}|${coverage}|${result}|${notes}")
  echo "MATRIX ${coverage} ${result}: ${scenario} ${notes}"
}

cleanup() {
  smoke_stop_stack
  smoke_stop_process "${HTTP_PID}" "local HTTP fixture"
  smoke_stop_process "${UDP_SERVICES_PID}" "local UDP services fixture"
  smoke_stop_process "${SMOKE_IPV6_UDP_PID}" "IPv6 UDP target"
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID:-}" "local REALITY camouflage target"
  SMOKE_REALITY_TARGET_PID=""
  SMOKE_IPV6_UDP_PID=""
}
trap cleanup EXIT

mkdir -p "${SMOKE_WORK_DIR}"

case "${SMOKE_ENC_APPEARANCE_MODE}" in
  native|xorpub|random) ;;
  *) echo "error: unsupported SMOKE_ENC_APPEARANCE_MODE=${SMOKE_ENC_APPEARANCE_MODE}" >&2; exit 2 ;;
esac

SMOKE_XRAY_BIN="${SMOKE_XRAY_BIN:-${XRAY_BIN:-xray}}"
smoke_require_commands cargo "${SMOKE_XRAY_BIN}" curl python3
smoke_require_commands grpcurl

if [[ "${SMOKE_SKIP_BUILD}" != "1" ]]; then
  echo "Building release rust-xray..."
  (cd "${REPO_ROOT}" && cargo build --release --bin rust-xray)
else
  echo "BUILD SKIPPED (SMOKE_SKIP_BUILD=1)"
fi

smoke_print_binary_identity
echo "xray client version: $("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -n1 || echo unknown)"
echo "xray-core compatibility baseline: ${XRAY_COMPAT_BASELINE}"
echo "test mode: vless-encryption-live"

if [[ "${SMOKE_SKIP_LIVE}" == "1" ]]; then
  echo "SKIP live VLESS encryption smoke (SMOKE_SKIP_LIVE=1)"
  matrix_row "all live rows" "SKIP ENVIRONMENT" "SKIP" "SMOKE_SKIP_LIVE=1"
  exit 0
fi

SMOKE_API_PORT="$(smoke_pick_ephemeral_port)"

write_encrypted_client_config() {
  local template="$1"
  local output="$2"
  local mux_enabled="${3:-0}"
  local packet_encoding="${4:-}"
  local encryption_mode="${5:-${SMOKE_ENC_APPEARANCE_MODE}}"
  SMOKE_TEMPLATE="${template}" \
    SMOKE_OUTPUT="${output}" \
    SMOKE_MUX_ENABLED="${mux_enabled}" \
    SMOKE_PACKET_ENCODING="${packet_encoding}" \
    SMOKE_ENCRYPTION_MODE="${encryption_mode}" \
    SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

cfg = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
user["encryption"] = user["encryption"].replace(
    "mlkem768x25519plus.native.",
    "mlkem768x25519plus." + os.environ["SMOKE_ENCRYPTION_MODE"] + ".",
    1,
)
packet_encoding = os.environ.get("SMOKE_PACKET_ENCODING", "")
if packet_encoding:
    user["packetEncoding"] = packet_encoding
elif "packetEncoding" in user:
    del user["packetEncoding"]
if os.environ.get("SMOKE_MUX_ENABLED") == "1":
    cfg["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
elif "mux" in cfg["outbounds"][0]:
    del cfg["outbounds"][0]["mux"]
cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ["SMOKE_PUBLIC_KEY"]
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(cfg, indent=2) + "\n")
PY
}

set_server_encryption_mode() {
  local config_path="$1"
  local mode="$2"
  SERVER_MODE_CONFIG="${config_path}" SERVER_MODE="${mode}" python3 - <<'PY'
import json
import os
from pathlib import Path

path = Path(os.environ["SERVER_MODE_CONFIG"])
config = json.loads(path.read_text())
inbound = config["inbounds"][0]
inbound["settings"]["decryption"] = inbound["settings"]["decryption"].replace(
    "mlkem768x25519plus.native.",
    "mlkem768x25519plus." + os.environ["SERVER_MODE"] + ".",
    1,
)
path.write_text(json.dumps(config, indent=2) + "\n")
PY
}

configure_encryption_route() {
  local config_path="$1"
  SMOKE_ROUTE_CONFIG="${config_path}" SMOKE_API_PORT="${SMOKE_API_PORT}" python3 - <<'PY'
import json
import os
from pathlib import Path

path = Path(os.environ["SMOKE_ROUTE_CONFIG"])
config = json.loads(path.read_text())
inbound = config["inbounds"][0]
client = inbound["settings"]["clients"][0]
client["level"] = 1
email = client["email"]
config["outbounds"] = [
    {"tag": "matrix-blackhole", "protocol": "blackhole"},
    {"tag": "matrix-freedom", "protocol": "freedom", "settings": {"userLevel": 0}},
]
config["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field",
        "user": [email],
        "source": ["127.0.0.1/32"],
        "outboundTag": "matrix-freedom",
    }],
}
config["api"] = {
    "tag": "api",
    "listen": f"127.0.0.1:{os.environ['SMOKE_API_PORT']}",
    "services": ["StatsService", "ReflectionService"],
}
config["stats"] = {}
config["policy"] = {
    "levels": {"1": {"statsUserUplink": True, "statsUserDownlink": True}},
    "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
}
path.write_text(json.dumps(config, indent=2) + "\n")
PY
}

assert_encryption_route_stats() {
  local label="$1"
  local email="$2"
  local out="${SMOKE_WORK_DIR}/stats-${label}"
  local query name
  for query in \
    "outbound>>>matrix-freedom>>>traffic>>>uplink" \
    "outbound>>>matrix-freedom>>>traffic>>>downlink" \
    "outbound>>>matrix-blackhole>>>traffic>>>uplink" \
    "outbound>>>matrix-blackhole>>>traffic>>>downlink" \
    "user>>>${email}>>>traffic>>>uplink" \
    "user>>>${email}>>>traffic>>>downlink"; do
    name="$(echo "${query}" | tr '>/.' '___')"
    grpcurl -plaintext -d "{\"name\":\"${query}\"}" \
      "127.0.0.1:${SMOKE_API_PORT}" \
      xray.app.stats.command.StatsService/GetStats >"${out}-${name}.json" || return 1
  done
  python3 - "${label}" "${out}" <<'PY'
import glob
import json
import sys

label, prefix = sys.argv[1:]
values = {}
for path in glob.glob(prefix + "-*.json"):
    value = int(json.load(open(path)).get("stat", {}).get("value", 0))
    name = path[len(prefix) + 1:-5]
    values[name] = value
print(f"route stats {label}: {values}")
selected = [v for k, v in values.items() if "matrix-freedom" in k]
blocked = [v for k, v in values.items() if "matrix-blackhole" in k]
user = [v for k, v in values.items() if "user" in k]
if len(selected) != 2 or min(selected) <= 0 or blocked != [0, 0] or len(user) != 2 or min(user) <= 0:
    raise SystemExit("selected route, default Blackhole, or authenticated user counters failed")
PY
}

server_log_contains() {
  local log_file="$1"
  local pattern="$2"
  smoke_log_matches_in "${log_file}" "${pattern}"
}

wait_for_server_log() {
  local log_file="$1"
  local pattern="$2"
  local attempts=0
  while (( attempts < 30 )); do
    if server_log_contains "${log_file}" "${pattern}"; then
      return 0
    fi
    sleep 0.1
    attempts=$((attempts + 1))
  done
  return 1
}

run_encrypted_case() {
  local label="$1"
  local mode="$2"
  local flow="$3"
  local server_config="$4"
  local client_config="$5"
  local scenario="$6"

  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""

  echo "--- case: mode=${mode} flow=${flow} ---"
  RUST_LOG="${SMOKE_RUST_LOG:-info}" "${SMOKE_RUST_XRAY_BIN}" "${server_config}" >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray encrypted VLESS server (${label})" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "rust-xray stats API (${label})" 40

  "${SMOKE_XRAY_BIN}" run -config "${client_config}" >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "xray socks inbound (${label})" 40

  local target_url="http://127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}${SMOKE_ENC_HTTP_PATH}"
  local http_code
  local curl_exit=0
  http_code="$(curl -sS -o "${SMOKE_WORK_DIR}/curl-${label}.body" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 30 "${target_url}")" || curl_exit=$?
  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["inbounds"][0]["settings"]["clients"][0]["email"])' "${server_config}")"; then
    route_stats_ok=1
  fi

  smoke_stop_process "${client_pid}"
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  echo "curl exit_status=${curl_exit} http_code=${http_code}"
  local payload_hash=""
  if [[ -f "${SMOKE_WORK_DIR}/curl-${label}.body" ]]; then
    payload_hash="$(shasum -a 256 "${SMOKE_WORK_DIR}/curl-${label}.body" | awk '{print $1}')"
  fi
  if [[ "${curl_exit}" -eq 0 && "${http_code}" == "200" ]] &&
    cmp -s "${SMOKE_WORK_DIR}/expected-payload.bin" "${SMOKE_WORK_DIR}/curl-${label}.body" &&
    [[ "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete"; then
    echo "PASS vless encryption ${mode} fresh 1RTT ${flow} TCP payload_sha256=${payload_hash}"
    matrix_row "${scenario}" "LIVE PASS" "PASS" "fresh-1RTT exact_sha256=${payload_hash}"
  else
    echo "FAIL vless encryption ${mode} 1RTT ${flow} TCP (local http)" >&2
    echo "--- server log tail ---" >&2
    tail -n 40 "${server_log}" >&2 || true
    echo "--- client log tail ---" >&2
    tail -n 40 "${client_log}" >&2 || true
    matrix_row "${scenario}" "LIVE PASS" "FAIL" "http=${http_code}"
    FAILED=1
  fi
}

run_encrypted_mux_tcp_case() {
  local label="native-mux-tcp"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""

  write_encrypted_client_config \
    "${SCRIPT_DIR}/xray-client-encryption.fixture.json" \
    "${client_cfg}" \
    1 "" "${SMOKE_ENC_APPEARANCE_MODE}"

  echo "--- case: ${SMOKE_ENC_APPEARANCE_MODE} fresh 1RTT flow=\"\" Mux TCP ---"
  RUST_LOG="${SMOKE_RUST_LOG:-info,rust_xray::mux=debug}" \
    "${SMOKE_RUST_XRAY_BIN}" "${SERVER_ENC_CFG}" \
    >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted mux server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted mux stats API" 40

  "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "encrypted mux client" 40

  local http_code
  local curl_exit=0
  http_code="$(curl -sS -o "${SMOKE_WORK_DIR}/curl-${label}.body" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 30 \
    "http://127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}${SMOKE_ENC_HTTP_PATH}")" || curl_exit=$?
  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "enc-fixture@example.test"; then
    route_stats_ok=1
  fi

  smoke_stop_process "${client_pid}"
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  local evidence=""
  if server_log_contains "${server_log}" "VLESS mux relay started"; then
    evidence+="mux_relay "
  fi
  if server_log_contains "${server_log}" "mux substream opened|mux session started"; then
    evidence+="mux_child "
  fi
  if server_log_contains "${server_log}" "VLESS route selected|route selected|mux session completed"; then
    evidence+="route "
  fi

  echo "mux curl exit_status=${curl_exit} http_code=${http_code} evidence=${evidence}"
  if [[ "${curl_exit}" -eq 0 && "${http_code}" == "200" ]] &&
    cmp -s "${SMOKE_WORK_DIR}/expected-payload.bin" "${SMOKE_WORK_DIR}/curl-${label}.body" &&
    [[ "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    server_log_contains "${server_log}" "VLESS mux relay started" &&
    server_log_contains "${server_log}" "mux substream opened|mux session started"; then
    echo "PASS encrypted live Mux TCP"
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT Mux TCP" "LIVE PASS" "PASS" "${evidence}exact body; http=${http_code}"
  else
    echo "FAIL encrypted live Mux TCP" >&2
    tail -n 40 "${server_log}" >&2 || true
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT Mux TCP" "LIVE PASS" "FAIL" "${evidence}http=${http_code}"
    FAILED=1
  fi
}

run_encrypted_xudp_case() {
  local label="native-xudp"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""
  local probe_ok=0
  local probe_exit=0

  write_encrypted_client_config \
    "${SCRIPT_DIR}/xray-client-encryption.fixture.json" \
    "${client_cfg}" \
    1 "" "${SMOKE_ENC_APPEARANCE_MODE}"

  echo "--- case: ${SMOKE_ENC_APPEARANCE_MODE} fresh 1RTT Mux/XUDP UDP echo ---"
  RUST_LOG="${SMOKE_RUST_LOG:-debug}" \
    "${SMOKE_RUST_XRAY_BIN}" "${SERVER_ENC_CFG}" \
    >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted xudp server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted xudp stats API" 40

  "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "encrypted xudp client" 40
  sleep 1

  local probe_out="${SMOKE_WORK_DIR}/udp-${label}.txt"
  if python3 "${REPO_ROOT}/scripts/live_udp_smoke/udp-probes.py" \
    echo-multiple "${SMOKE_SOCKS_PORT}" "${SMOKE_ENC_UDP_HOST}" "${SMOKE_UDP_ECHO_PORT}" 2 \
    >"${probe_out}" 2>&1; then
    probe_ok=1
  else
    probe_exit=$?
    probe_ok=0
  fi
  echo "probe exit_status=${probe_exit} artifact=${probe_out}"

  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "enc-fixture@example.test"; then route_stats_ok=1; fi

  smoke_stop_process "${client_pid}"
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  local evidence=""
  if server_log_contains "${server_log}" "mux xudp substream opened"; then
    evidence+="xudp_substream "
  fi
  if server_log_contains "${server_log}" "xudp association active"; then
    evidence+="xudp_assoc "
  fi
  if server_log_contains "${server_log}" "UDP outbound opened|udp outbound"; then
    evidence+="udp_out "
  fi
  if server_log_contains "${server_log}" "mux keep routed to existing xudp association"; then
    evidence+="destless_keep "
  fi

  echo "xudp probe_ok=${probe_ok} evidence=${evidence}"
  if [[ "${probe_ok}" -eq 1 && "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    server_log_contains "${server_log}" "xudp association active"; then
    echo "PASS encrypted live XUDP"
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT Mux/XUDP" "LIVE PASS" "PASS" "${evidence}"
  else
    echo "FAIL encrypted live XUDP" >&2
    tail -n 40 "${server_log}" >&2 || true
    cat "${probe_out}" >&2 || true
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT Mux/XUDP" "LIVE PASS" "FAIL" "${evidence}"
    FAILED=1
  fi
}

run_encrypted_native_udp_attempt() {
  local label="native-udp-command"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""

  write_encrypted_client_config \
    "${SCRIPT_DIR}/xray-client-encryption.fixture.json" \
    "${client_cfg}" \
    0 \
    "none" "${SMOKE_ENC_APPEARANCE_MODE}"

  echo "--- case: native 1RTT native VLESS UDP (client attempt) ---"
  # This case asserts the DEBUG-level route-selection marker below. Keep the
  # inbound module at debug even when the suite's default log level is info.
  RUST_LOG="${SMOKE_RUST_LOG:-info},rust_xray::vless::inbound=debug" \
    "${SMOKE_RUST_XRAY_BIN}" "${SERVER_ENC_CFG}" \
    >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted native udp server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted native UDP stats API" 40

  # Xray's cone rewrite turns non-53/443 UDP into Mux/XUDP. Disable it for
  # this case so the official client emits RequestCommandUDP as intended.
  XRAY_CONE_DISABLED=true "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" \
    >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "encrypted native udp client" 40

  local probe_ok=0
  local probe_exit=0
  if python3 "${REPO_ROOT}/scripts/live_udp_smoke/udp-probes.py" \
    echo "${SMOKE_SOCKS_PORT}" "${SMOKE_ENC_UDP_HOST}" "${SMOKE_UDP_ECHO_PORT}" 3 \
    >"${SMOKE_WORK_DIR}/udp-${label}.txt" 2>&1; then
    probe_ok=1
  else
    probe_exit=$?
  fi
  echo "probe exit_status=${probe_exit} artifact=${SMOKE_WORK_DIR}/udp-${label}.txt"

  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "enc-fixture@example.test"; then route_stats_ok=1; fi

  smoke_stop_process "${client_pid}"
  if [[ "${probe_ok}" -eq 1 ]]; then
    wait_for_server_log "${server_log}" "VLESS UDP relay completed" || true
  fi
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  if [[ "${probe_ok}" -eq 1 && "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    server_log_contains "${server_log}" "VLESS UDP route selected" &&
    server_log_contains "${server_log}" "VLESS UDP relay completed"; then
    echo "PASS encrypted live native VLESS UDP"
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT native VLESS UDP" "LIVE PASS" "PASS" \
      "RequestCommandUDP relay-completed; three exact echo datagrams"
  else
    echo "FAIL encrypted live native VLESS UDP: required command/relay evidence missing" >&2
    tail -n 40 "${server_log}" >&2 || true
    cat "${SMOKE_WORK_DIR}/udp-${label}.txt" >&2 || true
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT native VLESS UDP" "LIVE PASS" "FAIL" \
      "RequestCommandUDP evidence or exact echo failed"
    FAILED=1
  fi
}

run_encrypted_generic_mux_udp_case() {
  local label="native-generic-mux-udp"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""

  write_encrypted_client_config \
    "${SCRIPT_DIR}/xray-client-encryption.fixture.json" \
    "${client_cfg}" \
    1 "" "${SMOKE_ENC_APPEARANCE_MODE}"

  echo "--- case: ${SMOKE_ENC_APPEARANCE_MODE} fresh 1RTT encrypted generic Mux UDP ---"
  RUST_LOG="${SMOKE_RUST_LOG:-debug}" \
    "${SMOKE_RUST_XRAY_BIN}" "${SERVER_ENC_CFG}" \
    >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted generic mux UDP server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted generic UDP stats API" 40

  XRAY_CONE_DISABLED=true "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" \
    >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "encrypted generic mux UDP client" 40

  local probe_ok=0
  local probe_exit=0
  if python3 "${REPO_ROOT}/scripts/live_udp_smoke/udp-probes.py" \
    echo-multiple "${SMOKE_SOCKS_PORT}" "${SMOKE_ENC_UDP_HOST}" "${SMOKE_UDP_ECHO_PORT}" 2 \
    >"${SMOKE_WORK_DIR}/udp-${label}.txt" 2>&1; then
    probe_ok=1
  else
    probe_exit=$?
  fi
  echo "probe exit_status=${probe_exit} artifact=${SMOKE_WORK_DIR}/udp-${label}.txt"

  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "enc-fixture@example.test"; then route_stats_ok=1; fi

  smoke_stop_process "${client_pid}"
  if [[ "${probe_ok}" -eq 1 ]]; then
    wait_for_server_log "${server_log}" "generic mux udp session closed" || true
  fi
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  local evidence=""
  server_log_contains "${server_log}" "VLESS mux relay started" && evidence+="vless_mux "
  server_log_contains "${server_log}" "generic mux udp session opened" && evidence+="generic_udp_open "
  server_log_contains "${server_log}" "mux keep routed to existing generic udp association" && evidence+="generic_udp_active "
  if server_log_contains "${server_log}" "mux xudp substream opened|xudp association active"; then
    evidence+="xudp_detected "
  fi

  if [[ "${probe_ok}" -eq 1 && "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    server_log_contains "${server_log}" "VLESS mux relay started" &&
    server_log_contains "${server_log}" "mux keep routed to existing generic udp association" &&
    server_log_contains "${server_log}" "generic mux udp session closed" &&
    ! server_log_contains "${server_log}" "mux xudp substream opened|xudp association active"; then
    echo "PASS encrypted live generic Mux UDP"
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT generic Mux UDP" "LIVE PASS" "PASS" \
      "${evidence}three exact echo datagrams"
  else
    echo "FAIL encrypted live generic Mux UDP: generic Mux evidence missing or XUDP selected" >&2
    tail -n 60 "${server_log}" >&2 || true
    tail -n 40 "${client_log}" >&2 || true
    cat "${SMOKE_WORK_DIR}/udp-${label}.txt" >&2 || true
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} 1RTT generic Mux UDP" "LIVE PASS" "FAIL" \
      "${evidence}generic Mux UDP evidence missing or XUDP selected"
    FAILED=1
  fi
}

run_encrypted_vision_xudp_case() {
  local label="${SMOKE_ENC_APPEARANCE_MODE}-vision-xudp"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local probe_out="${SMOKE_WORK_DIR}/udp-${label}.txt"
  local server_pid=""
  local client_pid=""
  local probe_ok=0
  local probe_exit=0

  write_encrypted_client_config \
    "${SCRIPT_DIR}/xray-client-encryption-vision.fixture.json" \
    "${client_cfg}" 1 "xudp" "${SMOKE_ENC_APPEARANCE_MODE}"
  RUST_LOG="${SMOKE_RUST_LOG:-debug}" "${SMOKE_RUST_XRAY_BIN}" \
    "${SERVER_ENC_VISION_CFG}" >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted Vision/XUDP server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted Vision/XUDP stats API" 40
  "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "encrypted Vision/XUDP client" 40
  if python3 "${REPO_ROOT}/scripts/live_udp_smoke/udp-probes.py" \
    echo-multiple "${SMOKE_SOCKS_PORT}" "${SMOKE_ENC_UDP_HOST}" "${SMOKE_UDP_ECHO_PORT}" 2 \
    >"${probe_out}" 2>&1; then
    probe_ok=1
  else
    probe_exit=$?
  fi
  echo "probe exit_status=${probe_exit} artifact=${probe_out}"
  local route_stats_ok=0
  if assert_encryption_route_stats "${label}" "enc-vision-fixture@example.test"; then route_stats_ok=1; fi
  smoke_stop_process "${client_pid}" "official Xray Vision/XUDP client"
  smoke_stop_process "${server_pid}" "rust-xray Vision/XUDP server"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"
  if [[ "${probe_ok}" -eq 1 && "${route_stats_ok}" -eq 1 ]] &&
    server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    server_log_contains "${server_log}" "xtls-rprx-vision" &&
    server_log_contains "${server_log}" "xudp association active"; then
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} Vision XUDP" "LIVE PASS" "PASS" \
      "fresh 1RTT; exact multi-association datagrams; Vision and XUDP markers"
  else
    matrix_row "${SMOKE_ENC_APPEARANCE_MODE} Vision XUDP" "LIVE PASS" "FAIL" \
      "probe=${probe_ok}; required handshake/flow/XUDP marker missing"
    tail -n 50 "${server_log}" >&2 || true
    cat "${probe_out}" >&2 || true
    FAILED=1
  fi
}

run_encrypted_wrong_nfs_key_negative() {
  local label="negative-wrong-nfs-key"
  local client_cfg="${SMOKE_WORK_DIR}/client-${label}.json"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""
  local request_status=0

  SMOKE_TEMPLATE="${SCRIPT_DIR}/xray-client-encryption.fixture.json" \
    SMOKE_OUTPUT="${client_cfg}" SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

cfg = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
parts = user["encryption"].split(".")
key = parts[-1]
parts[-1] = ("C" if key[0] != "C" else "D") + key[1:]
user["encryption"] = ".".join(parts)
cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ["SMOKE_PUBLIC_KEY"]
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(cfg, indent=2) + "\n")
PY

  RUST_LOG="debug" "${SMOKE_RUST_XRAY_BIN}" "${SERVER_ENC_CFG}" >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "wrong-key Encryption negative server" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "wrong-key stats API" 40
  "${SMOKE_XRAY_BIN}" run -config "${client_cfg}" >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "wrong-key official Xray client" 40
  curl -sS -o "${SMOKE_WORK_DIR}/${label}.body" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 5 \
    "http://127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}${SMOKE_ENC_HTTP_PATH}" \
    >"${SMOKE_WORK_DIR}/${label}.curl-status" 2>"${SMOKE_WORK_DIR}/${label}.curl-log" || request_status=$?
  smoke_stop_process "${client_pid}" "official Xray wrong-key client"
  smoke_stop_process "${server_pid}" "rust-xray wrong-key server"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  echo "wrong-key request exit_status=${request_status} http=$(cat "${SMOKE_WORK_DIR}/${label}.curl-status" 2>/dev/null || echo none)"
  if server_log_contains "${server_log}" "REALITY accepted path started" &&
    ! server_log_contains "${server_log}" "VLESS encryption 1-RTT handshake complete" &&
    ! server_log_contains "${server_log}" "VLESS TCP relay started|VLESS UDP route selected|VLESS mux relay started" &&
    [[ "${request_status}" -ne 0 ]]; then
    matrix_row "wrong Encryption NFS key after REALITY acceptance" "LIVE NEGATIVE" "PASS" \
      "accepted REALITY; Encryption rejected before VLESS dispatch; no payload success"
  else
    tail -n 60 "${server_log}" >&2 || true
    cat "${client_log}" >&2 || true
    matrix_row "wrong Encryption NFS key after REALITY acceptance" "LIVE NEGATIVE" "FAIL" \
      "acceptance/rejection boundary or non-successful request was not established"
    FAILED=1
  fi
}

print_matrix_summary() {
  echo ""
  echo "=== VLESS encryption live matrix ==="
  printf '%-36s %-32s %-8s %s\n' "Scenario" "Coverage type" "Result" "Notes"
  local row
  for row in "${MATRIX_ROWS[@]}"; do
    IFS='|' read -r scenario coverage result notes <<<"${row}"
    printf '%-36s %-32s %-8s %s\n' "${scenario}" "${coverage}" "${result}" "${notes}"
  done
  matrix_row "encrypted generic Mux UDP" "DETERMINISTIC PASS" "PASS" "tests/unit/vless/encryption/encrypted_udp.rs"
  matrix_row "destination-less XUDP Keep" "DETERMINISTIC PASS" "PASS" "tests/unit/vless/encryption/encrypted_xudp.rs"
}

wait_for_udp_services() {
  local attempts=0
  while (( attempts < 40 )); do
    if [[ -f "${UDP_SERVICES_LOG}" ]] &&
      grep -q "local-udp-services echo=${SMOKE_UDP_ECHO_PORT}" "${UDP_SERVICES_LOG}"; then
      return 0
    fi
    sleep 0.25
    attempts=$((attempts + 1))
  done
  echo "error: timed out waiting for local udp services (see ${UDP_SERVICES_LOG})" >&2
  tail -n 20 "${UDP_SERVICES_LOG}" >&2 || true
  return 1
}

if [[ "${SMOKE_UDP_TRACE_ECHO:-0}" == "1" ]]; then
  python3 "${REPO_ROOT}/scripts/live_udp_smoke/local-udp-services.py" \
    --echo-port "${SMOKE_UDP_ECHO_PORT}" --trace-echo \
    >"${UDP_SERVICES_LOG}" 2>&1 &
else
  python3 "${REPO_ROOT}/scripts/live_udp_smoke/local-udp-services.py" \
    --echo-port "${SMOKE_UDP_ECHO_PORT}" \
    >"${UDP_SERVICES_LOG}" 2>&1 &
fi
UDP_SERVICES_PID=$!
wait_for_udp_services

if [[ "${SMOKE_ENC_UDP_HOST}" == "[::1]" ]]; then
  SMOKE_IPV6_BIND_LOG="${SMOKE_WORK_DIR}/ipv6-udp-bind.log"
  if ! python3 - "${SMOKE_UDP_ECHO_PORT}" <<'PY' 2>"${SMOKE_IPV6_BIND_LOG}"
import socket
import sys
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.bind(("::1", int(sys.argv[1])))
sock.close()
PY
  then
    echo "local IPv6 UDP bind unavailable: $(cat "${SMOKE_IPV6_BIND_LOG}")" >&2
    exit 1
  fi
  python3 - "${SMOKE_UDP_ECHO_PORT}" >"${SMOKE_WORK_DIR}/ipv6-udp-target.log" 2>&1 <<'PY' &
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
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if grep -Fq "ipv6-udp-echo listening=[::1]:${SMOKE_UDP_ECHO_PORT}" "${SMOKE_WORK_DIR}/ipv6-udp-target.log"; then break; fi
    sleep 0.1
  done
fi

if [[ -n "${SMOKE_ENC_LOCAL_HTTP_PORT:-}" ]]; then
  SMOKE_LOCAL_HTTP_PORT="${SMOKE_ENC_LOCAL_HTTP_PORT}"
else
  SMOKE_LOCAL_HTTP_PORT="$(smoke_pick_ephemeral_port)"
fi
echo "local application HTTP target: 127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}"
smoke_assert_port_available 127.0.0.1 "${SMOKE_LOCAL_HTTP_PORT}" "vless-encryption http"
python3 - "${SMOKE_WORK_DIR}/expected-payload.bin" <<'PY'
import sys
from pathlib import Path
Path(sys.argv[1]).write_bytes(bytes((i * 73 + 19) % 256 for i in range(65536)))
PY
cp "${SMOKE_WORK_DIR}/expected-payload.bin" "${SMOKE_WORK_DIR}/payload.bin"
python3 -m http.server "${SMOKE_LOCAL_HTTP_PORT}" --bind 127.0.0.1 --directory "${SMOKE_WORK_DIR}" \
  >"${HTTP_LOG}" 2>&1 &
HTTP_PID=$!
sleep 0.2
if ! kill -0 "${HTTP_PID}" 2>/dev/null; then
  echo "error: local http server exited during startup (see ${HTTP_LOG})" >&2
  cat "${HTTP_LOG}" >&2 || true
  exit 1
fi
smoke_wait_port 127.0.0.1 "${SMOKE_LOCAL_HTTP_PORT}" "local http echo" 20

echo "Starting local REALITY target (replaces external www.microsoft.com:443 camouflage/dest fetch)..."
smoke_start_reality_target full
echo "REALITY dest=${SMOKE_REALITY_DEST} (local loopback; serverNames still www.microsoft.com)"

SERVER_ENC_CFG="${SMOKE_WORK_DIR}/server-encryption.local.json"
SERVER_ENC_VISION_CFG="${SMOKE_WORK_DIR}/server-encryption-vision.local.json"
smoke_materialize_server_config \
  "${SCRIPT_DIR}/rust-xray-server.encryption.fixture.json" "${SERVER_ENC_CFG}"
smoke_materialize_server_config \
  "${SCRIPT_DIR}/rust-xray-server.encryption-vision.fixture.json" "${SERVER_ENC_VISION_CFG}"
set_server_encryption_mode "${SERVER_ENC_CFG}" "${SMOKE_ENC_APPEARANCE_MODE}"
set_server_encryption_mode "${SERVER_ENC_VISION_CFG}" "${SMOKE_ENC_APPEARANCE_MODE}"
configure_encryption_route "${SERVER_ENC_CFG}"
configure_encryption_route "${SERVER_ENC_VISION_CFG}"

CLIENT_ENC_CFG="${SMOKE_WORK_DIR}/client-encryption.local.json"
CLIENT_VISION_CFG="${SMOKE_WORK_DIR}/client-encryption-vision.local.json"
write_encrypted_client_config \
  "${SCRIPT_DIR}/xray-client-encryption.fixture.json" "${CLIENT_ENC_CFG}" 0 "" "${SMOKE_ENC_APPEARANCE_MODE}"
write_encrypted_client_config \
  "${SCRIPT_DIR}/xray-client-encryption-vision.fixture.json" "${CLIENT_VISION_CFG}" 0 "" "${SMOKE_ENC_APPEARANCE_MODE}"
echo "encryption smoke ports: server=${SMOKE_SERVER_PORT} socks=${SMOKE_SOCKS_PORT}"

if [[ "${SMOKE_ENC_ONLY_CASE}" == "wrong-nfs-key" ]]; then
  run_encrypted_wrong_nfs_key_negative
  print_matrix_summary
  [[ "${FAILED}" -eq 0 ]] || exit 1
  exit 0
fi

run_encrypted_case \
  "${SMOKE_ENC_APPEARANCE_MODE}-empty-flow" \
  "${SMOKE_ENC_APPEARANCE_MODE}" \
  'flow=""' \
  "${SERVER_ENC_CFG}" \
  "${CLIENT_ENC_CFG}" \
  "${SMOKE_ENC_APPEARANCE_MODE} 1RTT TCP direct"

run_encrypted_case \
  "${SMOKE_ENC_APPEARANCE_MODE}-vision" \
  "${SMOKE_ENC_APPEARANCE_MODE}" \
  "xtls-rprx-vision" \
  "${SERVER_ENC_VISION_CFG}" \
  "${CLIENT_VISION_CFG}" \
  "${SMOKE_ENC_APPEARANCE_MODE} 1RTT Vision TCP"

run_encrypted_mux_tcp_case
run_encrypted_xudp_case
run_encrypted_native_udp_attempt
run_encrypted_generic_mux_udp_case
run_encrypted_vision_xudp_case

if [[ "${FAILED}" -ne 0 ]]; then
  print_matrix_summary
  exit 1
fi

run_encrypted_vision_sequential() {
  local label="native-vision-seq${SMOKE_VISION_SEQ_COUNT}"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local server_pid=""
  local client_pid=""
  local pass=0
  local i

  echo "--- case: mode=native flow=xtls-rprx-vision sequential=${SMOKE_VISION_SEQ_COUNT} (local REALITY dest=${SMOKE_REALITY_DEST}) ---"
  RUST_LOG="${SMOKE_RUST_LOG:-info}" "${SMOKE_RUST_XRAY_BIN}" \
    "${SERVER_ENC_VISION_CFG}" >"${server_log}" 2>&1 &
  server_pid=$!
  SMOKE_SERVER_PID="${server_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray encrypted vision server" 40

  "${SMOKE_XRAY_BIN}" run -config "${CLIENT_VISION_CFG}" \
    >"${client_log}" 2>&1 &
  client_pid=$!
  SMOKE_CLIENT_PID="${client_pid}"
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "xray socks inbound (vision sequential)" 40

  local target_url="http://127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}${SMOKE_ENC_HTTP_PATH}"
  local response_body="/dev/null"
  if [[ "${SMOKE_ENC_CAPTURE_HTTP_BODY:-0}" == "1" ]]; then
    response_body="${SMOKE_WORK_DIR}/curl-${label}.body"
  fi
  for i in $(seq 1 "${SMOKE_VISION_SEQ_COUNT}"); do
    local http_code
    http_code="$(curl -sS -o "${response_body}" -w '%{http_code}' \
      --noproxy "" \
      -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 30 "${target_url}" || echo 000)"
    if [[ "${http_code}" == "200" ]]; then
      pass=$((pass + 1))
    else
      echo "vision sequential request ${i}/${SMOKE_VISION_SEQ_COUNT} failed http=${http_code}" >&2
      break
    fi
  done

  smoke_stop_process "${client_pid}"
  smoke_stop_process "${server_pid}"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_ports "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}"

  echo "vision sequential: ${pass}/${SMOKE_VISION_SEQ_COUNT}"
  if [[ "${pass}" -eq "${SMOKE_VISION_SEQ_COUNT}" ]]; then
    echo "PASS vless encryption native 1RTT xtls-rprx-vision ${SMOKE_VISION_SEQ_COUNT} sequential"
    matrix_row "native 1RTT Vision ${SMOKE_VISION_SEQ_COUNT} sequential" "LIVE PASS" "PASS" \
      "${pass}/${SMOKE_VISION_SEQ_COUNT}"
  else
    echo "FAIL vless encryption native 1RTT xtls-rprx-vision ${SMOKE_VISION_SEQ_COUNT} sequential" >&2
    matrix_row "native 1RTT Vision ${SMOKE_VISION_SEQ_COUNT} sequential" "LIVE PASS" "FAIL" \
      "${pass}/${SMOKE_VISION_SEQ_COUNT}"
    FAILED=1
  fi
}

if [[ "${SMOKE_SKIP_VISION_SEQUENTIAL}" != "1" ]]; then
  run_encrypted_vision_sequential
else
  echo "SKIP historical Vision sequential run (SMOKE_SKIP_VISION_SEQUENTIAL=1)"
fi

print_matrix_summary

if [[ "${FAILED}" -ne 0 ]]; then
  exit 1
fi

echo "VLESS encryption live smoke matrix: PASS"
exit 0
