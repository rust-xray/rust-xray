#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

XRAY_COMPAT_BASELINE="${XRAY_COMPAT_BASELINE:-52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120}"
TEST_PUBLIC_KEY="${TEST_PUBLIC_KEY:-oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg}"
SMOKE_ENC_0RTT_MODE="${SMOKE_ENC_0RTT_MODE:-native}"
SMOKE_ENC_0RTT_FLOW="${SMOKE_ENC_0RTT_FLOW:-empty}"
SMOKE_ENC_0RTT_COMMAND="${SMOKE_ENC_0RTT_COMMAND:-tcp}"
SMOKE_ENC_0RTT_UDP_PORT="${SMOKE_ENC_0RTT_UDP_PORT:-38001}"
SMOKE_ENC_0RTT_UDP_HOST="${SMOKE_ENC_0RTT_UDP_HOST:-127.0.0.1}"

SMOKE_SERVER_PORT="${SMOKE_ENC_0RTT_SERVER_PORT:-${SMOKE_SERVER_PORT:-25443}}"
SMOKE_SOCKS_PORT="${SMOKE_ENC_0RTT_SOCKS_PORT:-${SMOKE_SOCKS_PORT:-10818}}"
SMOKE_WORK_DIR="${SMOKE_ENC_0RTT_WORK_DIR:-${SMOKE_WORK_DIR:-/tmp/rust-xray-vless-enc-0rtt-smoke-$$}}"
SMOKE_ENC_0RTT_HTTP_PATH="${SMOKE_ENC_0RTT_HTTP_PATH:-/payload.bin}"
SMOKE_RUST_XRAY_BIN="${SMOKE_RUST_XRAY_BIN:-${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}}"
SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-0}"
SMOKE_XRAY_BIN="${SMOKE_XRAY_BIN:-${XRAY_BIN:-xray}}"
SMOKE_API_PORT="${SMOKE_ENC_0RTT_API_PORT:-$(smoke_pick_ephemeral_port)}"

SERVER_LOG="${SMOKE_WORK_DIR}/server.log"
CLIENT_LOG="${SMOKE_WORK_DIR}/client.log"
HTTP_LOG="${SMOKE_WORK_DIR}/http.log"
UDP_SERVICES_LOG="${SMOKE_WORK_DIR}/udp-services.log"
EXPECTED_PAYLOAD="${SMOKE_WORK_DIR}/expected-payload.bin"
PAYLOAD="${SMOKE_WORK_DIR}/payload.bin"
HTTP_PID=""
UDP_SERVICES_PID=""
SERVER_PID=""
CLIENT_PID=""
SMOKE_REALITY_TARGET_PID=""

cleanup() {
  smoke_stop_process "${CLIENT_PID}" "official Xray client"
  smoke_stop_process "${SERVER_PID}" "rust-xray server"
  smoke_stop_process "${HTTP_PID}" "local HTTP fixture"
  smoke_stop_process "${UDP_SERVICES_PID}" "local UDP services fixture"
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID}" "local REALITY camouflage target"
}
trap cleanup EXIT

if [[ -e "${SMOKE_WORK_DIR}" ]]; then
  echo "error: case artifact directory already exists; choose a fresh SMOKE_ENC_0RTT_WORK_DIR: ${SMOKE_WORK_DIR}" >&2
  exit 2
fi
mkdir -p "${SMOKE_WORK_DIR}"

case "${SMOKE_ENC_0RTT_MODE}" in
  native|xorpub|random) ;;
  *) echo "error: unsupported SMOKE_ENC_0RTT_MODE=${SMOKE_ENC_0RTT_MODE}" >&2; exit 2 ;;
esac
case "${SMOKE_ENC_0RTT_FLOW}" in
  empty|vision) ;;
  *) echo "error: unsupported SMOKE_ENC_0RTT_FLOW=${SMOKE_ENC_0RTT_FLOW}" >&2; exit 2 ;;
esac
case "${SMOKE_ENC_0RTT_COMMAND}" in
  tcp|native-udp|mux-tcp|generic-mux-udp|xudp|vision-xudp|mixed-mux) ;;
  *) echo "error: unsupported SMOKE_ENC_0RTT_COMMAND=${SMOKE_ENC_0RTT_COMMAND}" >&2; exit 2 ;;
esac
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" && "${SMOKE_ENC_0RTT_FLOW}" != "empty" ]]; then
  echo "error: native UDP requires empty VLESS flow" >&2
  exit 2
fi
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" && "${SMOKE_ENC_0RTT_FLOW}" != "empty" ]]; then
  echo "error: the empty-flow XUDP case requires SMOKE_ENC_0RTT_FLOW=empty" >&2
  exit 2
fi
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" && "${SMOKE_ENC_0RTT_FLOW}" != "vision" ]]; then
  echo "error: Vision+XUDP requires SMOKE_ENC_0RTT_FLOW=vision" >&2
  exit 2
fi

smoke_require_commands cargo "${SMOKE_XRAY_BIN}" curl python3 grpcurl

if [[ "${SMOKE_SKIP_BUILD}" != "1" ]]; then
  echo "Building release rust-xray..."
  (cd "${REPO_ROOT}" && cargo build --release --bin rust-xray)
fi

smoke_print_binary_identity
echo "official Xray client version: $("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -n1)"
echo "official Xray client sha256: $(shasum -a 256 "${SMOKE_XRAY_BIN}" | awk '{print $1}')"
echo "xray-core compatibility baseline: ${XRAY_COMPAT_BASELINE}"
echo "0-RTT appearance mode: ${SMOKE_ENC_0RTT_MODE}"
echo "0-RTT VLESS flow: ${SMOKE_ENC_0RTT_FLOW}"
echo "0-RTT VLESS command: ${SMOKE_ENC_0RTT_COMMAND}"

if [[ -n "${SMOKE_ENC_0RTT_HTTP_PORT:-}" ]]; then
  SMOKE_LOCAL_HTTP_PORT="${SMOKE_ENC_0RTT_HTTP_PORT}"
else
  SMOKE_LOCAL_HTTP_PORT="$(smoke_pick_ephemeral_port)"
fi
echo "local application HTTP target: 127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}"
smoke_assert_port_available 127.0.0.1 "${SMOKE_LOCAL_HTTP_PORT}" "vless-encryption-0rtt http"
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  python3 "${SCRIPT_DIR}/zero-rtt-mux-target.py" --port "${SMOKE_LOCAL_HTTP_PORT}" \
    >"${HTTP_LOG}" 2>&1 &
else
  python3 -m http.server "${SMOKE_LOCAL_HTTP_PORT}" --bind 127.0.0.1 \
    --directory "${SMOKE_WORK_DIR}" >"${HTTP_LOG}" 2>&1 &
fi
HTTP_PID=$!
sleep 0.2
if ! kill -0 "${HTTP_PID}" 2>/dev/null; then
  echo "error: local http server exited during startup (see ${HTTP_LOG})" >&2
  cat "${HTTP_LOG}" >&2 || true
  exit 1
fi
smoke_wait_port 127.0.0.1 "${SMOKE_LOCAL_HTTP_PORT}" "local http echo" 20

python3 - "${EXPECTED_PAYLOAD}" "${PAYLOAD}" <<'PY'
import hashlib
import sys
from pathlib import Path

expected, served = map(Path, sys.argv[1:])
payload = bytes((i * 73 + 19) % 256 for i in range(65536))
expected.write_bytes(payload)
served.write_bytes(payload)
print(f"exact payload bytes={len(payload)} sha256={hashlib.sha256(payload).hexdigest()}")
PY

CLIENT_CFG="${SMOKE_WORK_DIR}/xray-client-0rtt.json"
if [[ "${SMOKE_ENC_0RTT_FLOW}" == "vision" ]]; then
  CLIENT_FIXTURE="${SCRIPT_DIR}/xray-client-encryption-vision.fixture.json"
  SERVER_FIXTURE="${SCRIPT_DIR}/rust-xray-server.encryption-vision.fixture.json"
else
  CLIENT_FIXTURE="${SCRIPT_DIR}/xray-client-encryption.fixture.json"
  SERVER_FIXTURE="${SCRIPT_DIR}/rust-xray-server.encryption.fixture.json"
fi
SMOKE_TEMPLATE="${CLIENT_FIXTURE}" \
  SMOKE_OUTPUT="${CLIENT_CFG}" \
  SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
  SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
  SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
  SMOKE_ENC_0RTT_MODE="${SMOKE_ENC_0RTT_MODE}" \
  SMOKE_ENC_0RTT_COMMAND="${SMOKE_ENC_0RTT_COMMAND}" \
  python3 - <<'PY'
import json
import os
from pathlib import Path

cfg = json.loads(Path(os.environ["SMOKE_TEMPLATE"]).read_text())
cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ["SMOKE_PUBLIC_KEY"]
enc = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"]
mode = os.environ.get("SMOKE_ENC_0RTT_MODE", "native")
enc = enc.replace("mlkem768x25519plus.native.1rtt.", f"mlkem768x25519plus.{mode}.0rtt.", 1)
cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"] = enc
if os.environ.get("SMOKE_ENC_0RTT_COMMAND") in ("mux-tcp", "generic-mux-udp", "xudp", "vision-xudp", "mixed-mux"):
    cfg["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 2}
if os.environ.get("SMOKE_ENC_0RTT_COMMAND") == "vision-xudp":
    cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["packetEncoding"] = "xudp"
Path(os.environ["SMOKE_OUTPUT"]).write_text(json.dumps(cfg, indent=2) + "\n")
PY

echo "--- VLESS encryption live 0-RTT: connection 1 (expect 1-RTT) ---"
smoke_start_reality_target
SERVER_CFG="${SMOKE_WORK_DIR}/rust-xray-server-0rtt.json"
smoke_materialize_server_config \
  "${SERVER_FIXTURE}" "${SERVER_CFG}"
SERVER_ROUTE_CONFIG="${SERVER_CFG}" SERVER_MODE="${SMOKE_ENC_0RTT_MODE}" API_PORT="${SMOKE_API_PORT}" python3 - <<'PY'
import json
import os
from pathlib import Path

path = Path(os.environ["SERVER_ROUTE_CONFIG"])
cfg = json.loads(path.read_text())
inbound = cfg["inbounds"][0]
client = inbound["settings"]["clients"][0]
client["level"] = 1
inbound["settings"]["decryption"] = inbound["settings"]["decryption"].replace(
    "mlkem768x25519plus.native.",
    "mlkem768x25519plus." + os.environ["SERVER_MODE"] + ".",
    1,
)
cfg["outbounds"] = [
    {"tag": "matrix-blackhole", "protocol": "blackhole"},
    {"tag": "matrix-freedom", "protocol": "freedom", "settings": {"userLevel": 0}},
]
cfg["routing"] = {"domainStrategy": "AsIs", "rules": [{
    "type": "field", "user": [client["email"]], "source": ["127.0.0.1/32"],
    "outboundTag": "matrix-freedom",
}]}
cfg["api"] = {
    "tag": "api", "listen": "127.0.0.1:" + os.environ["API_PORT"],
    "services": ["StatsService", "ReflectionService"],
}
cfg["stats"] = {}
cfg["policy"] = {
    "levels": {"1": {"statsUserUplink": True, "statsUserDownlink": True}},
    "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
}
path.write_text(json.dumps(cfg, indent=2) + "\n")
PY
SMOKE_USER_EMAIL="$(python3 - "${SERVER_CFG}" <<'PY'
import json
import sys
print(json.load(open(sys.argv[1]))["inbounds"][0]["settings"]["clients"][0]["email"])
PY
)"
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  if [[ "${SMOKE_ENC_0RTT_UDP_HOST}" == "[::1]" ]]; then
    python3 - "${SMOKE_ENC_0RTT_UDP_PORT}" <<'PY' >"${UDP_SERVICES_LOG}" 2>&1 &
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.bind(("::1", port))
print(f"local-udp-services ipv6-echo=[::1]:{port}", flush=True)
while True:
    payload, peer = sock.recvfrom(65535)
    sock.sendto(payload, peer)
PY
    UDP_TARGET_MARKER="ipv6-echo=[::1]:${SMOKE_ENC_0RTT_UDP_PORT}"
  else
    python3 "${REPO_ROOT}/scripts/live_udp_smoke/local-udp-services.py" \
      --echo-port "${SMOKE_ENC_0RTT_UDP_PORT}" >"${UDP_SERVICES_LOG}" 2>&1 &
    UDP_TARGET_MARKER="echo=${SMOKE_ENC_0RTT_UDP_PORT}"
  fi
  UDP_SERVICES_PID=$!
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if grep -Fq "${UDP_TARGET_MARKER}" "${UDP_SERVICES_LOG}"; then break; fi
    sleep 0.1
  done
  grep -Fq "${UDP_TARGET_MARKER}" "${UDP_SERVICES_LOG}"
fi
SERVER_LOG_LEVEL="${SMOKE_RUST_LOG:-info}"
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  SERVER_LOG_LEVEL="${SERVER_LOG_LEVEL},rust_xray::vless::inbound=debug"
fi
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  SERVER_LOG_LEVEL="${SERVER_LOG_LEVEL},rust_xray::mux=debug,rust_xray::vless::inbound=debug"
fi
RUST_LOG="${SERVER_LOG_LEVEL}" "${SMOKE_RUST_XRAY_BIN}" \
  "${SERVER_CFG}" >"${SERVER_LOG}" 2>&1 &
SERVER_PID=$!
smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "encrypted server" 40
smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "encrypted stats API" 40
sleep 1

if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  XRAY_CONE_DISABLED=true "${SMOKE_XRAY_BIN}" run -config "${CLIENT_CFG}" >"${CLIENT_LOG}" 2>&1 &
else
  "${SMOKE_XRAY_BIN}" run -config "${CLIENT_CFG}" >"${CLIENT_LOG}" 2>&1 &
fi
CLIENT_PID=$!
smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "xray client" 40
sleep 1

TARGET="http://127.0.0.1:${SMOKE_LOCAL_HTTP_PORT}${SMOKE_ENC_0RTT_HTTP_PATH}"
CURL1_EXIT=0
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" ]]; then
    MUX_PROBE_ARGS=("${SMOKE_SOCKS_PORT}" "${SMOKE_LOCAL_HTTP_PORT}" "${SMOKE_WORK_DIR}")
  elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" ]]; then
    MUX_PROBE_ARGS=("${SMOKE_SOCKS_PORT}" "${SMOKE_LOCAL_HTTP_PORT}" "${SMOKE_WORK_DIR}" generic-udp "${SMOKE_ENC_0RTT_UDP_PORT}")
  elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" ]]; then
    MUX_PROBE_ARGS=("${SMOKE_SOCKS_PORT}" "${SMOKE_LOCAL_HTTP_PORT}" "${SMOKE_WORK_DIR}" xudp "${SMOKE_ENC_0RTT_UDP_PORT}")
  else
    MUX_PROBE_ARGS=("${SMOKE_SOCKS_PORT}" "${SMOKE_LOCAL_HTTP_PORT}" "${SMOKE_WORK_DIR}" mixed-mux "${SMOKE_ENC_0RTT_UDP_PORT}")
  fi
  if python3 "${SCRIPT_DIR}/zero-rtt-mux-probe.py" "${MUX_PROBE_ARGS[@]}" \
    >"${SMOKE_WORK_DIR}/mux-probe.log" 2>&1; then
    echo "Mux 0-RTT ${SMOKE_ENC_0RTT_COMMAND} probe exit_status=0 artifact=${SMOKE_WORK_DIR}/mux-probe.log"
  else
    CURL1_EXIT=$?
    echo "Mux 0-RTT ${SMOKE_ENC_0RTT_COMMAND} probe exit_status=${CURL1_EXIT} artifact=${SMOKE_WORK_DIR}/mux-probe.log"
    cat "${SMOKE_WORK_DIR}/mux-probe.log" >&2 || true
  fi
  HTTP1="200"
  HTTP2="200"
  CURL2_EXIT=0
else
  HTTP1="$(curl -sS -o "${SMOKE_WORK_DIR}/curl1.body" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 30 "${TARGET}")" || CURL1_EXIT=$?
  echo "curl1 exit_status=${CURL1_EXIT} http=${HTTP1}"
fi

if ! grep -q "1-RTT handshake complete" "${SERVER_LOG}"; then
  echo "FAIL: server log missing 1-RTT evidence" >&2
  tail -n 40 "${SERVER_LOG}" >&2
  exit 1
fi

echo "--- VLESS encryption live 0-RTT: connection 2 (expect 0-RTT resume, same xray process) ---"
CURL2_EXIT=0
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  echo "resumed Mux children completed in the correlated probe"
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" ]]; then
  HTTP2="UDP"
  if python3 "${REPO_ROOT}/scripts/live_udp_smoke/udp-probes.py" \
    echo "${SMOKE_SOCKS_PORT}" "${SMOKE_ENC_0RTT_UDP_HOST}" "${SMOKE_ENC_0RTT_UDP_PORT}" 4 \
    >"${SMOKE_WORK_DIR}/udp-probe.txt" 2>&1; then
    echo "native UDP probe exit_status=0 artifact=${SMOKE_WORK_DIR}/udp-probe.txt"
  else
    CURL2_EXIT=$?
    echo "native UDP probe exit_status=${CURL2_EXIT} artifact=${SMOKE_WORK_DIR}/udp-probe.txt"
  fi
  if [[ "${CURL2_EXIT}" -eq 0 ]]; then
    completed=0
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      if grep -Fq "VLESS UDP relay completed" "${SERVER_LOG}"; then completed=1; break; fi
      sleep 0.1
    done
    if [[ "${completed}" -ne 1 ]]; then
      echo "FAIL: resumed native UDP association did not report completion" >&2
      tail -n 40 "${SERVER_LOG}" >&2 || true
      exit 1
    fi
  fi
else
  HTTP2="$(curl -sS -o "${SMOKE_WORK_DIR}/curl2.body" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" -m 30 "${TARGET}")" || CURL2_EXIT=$?
  echo "curl2 exit_status=${CURL2_EXIT} http=${HTTP2}"
fi

STATS_PREFIX="${SMOKE_WORK_DIR}/stats"
for query in \
  "outbound>>>matrix-freedom>>>traffic>>>uplink" \
  "outbound>>>matrix-freedom>>>traffic>>>downlink" \
  "outbound>>>matrix-blackhole>>>traffic>>>uplink" \
  "outbound>>>matrix-blackhole>>>traffic>>>downlink" \
  "user>>>${SMOKE_USER_EMAIL}>>>traffic>>>uplink" \
  "user>>>${SMOKE_USER_EMAIL}>>>traffic>>>downlink"; do
  name="$(echo "${query}" | tr '>/.' '___')"
  grpcurl -plaintext -d "{\"name\":\"${query}\"}" \
    "127.0.0.1:${SMOKE_API_PORT}" \
    xray.app.stats.command.StatsService/GetStats >"${STATS_PREFIX}-${name}.json"
done
python3 - "${STATS_PREFIX}" <<'PY'
import glob
import json
import sys

prefix = sys.argv[1]
values = {path[len(prefix) + 1:-5]: int(json.load(open(path)).get("stat", {}).get("value", 0))
          for path in glob.glob(prefix + "-*.json")}
print(f"route stats: {values}")
selected = [v for k, v in values.items() if "matrix-freedom" in k]
blocked = [v for k, v in values.items() if "matrix-blackhole" in k]
user = [v for k, v in values.items() if "user" in k]
if len(selected) != 2 or min(selected) <= 0 or blocked != [0, 0] or len(user) != 2 or min(user) <= 0:
    raise SystemExit("selected Freedom, unchanged default Blackhole, or authenticated user counters failed")
PY

smoke_stop_process "${CLIENT_PID}"
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" || "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" || "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  mux_cleanup=0
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    completed_mux="$(grep -c 'mux session completed' "${SERVER_LOG}" || true)"
    if [[ "${completed_mux}" -ge 2 ]]; then mux_cleanup=1; break; fi
    sleep 0.1
  done
  if [[ "${mux_cleanup}" -ne 1 ]]; then
    echo "FAIL: both fresh and resumed Mux parents did not complete during cleanup" >&2
    tail -n 40 "${SERVER_LOG}" >&2 || true
    exit 1
  fi
  if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" ]]; then
    xudp_cleanup=0
    # The manager's 60s expiry is applied by a separate 60s sweep. Depending
    # on tick alignment, a detached association can take almost 120s to leave.
    for attempt in $(seq 1 1320); do
      expired_xudp="$(grep -c 'xudp association expired' "${SERVER_LOG}" || true)"
      if [[ "${expired_xudp}" -ge 4 ]]; then xudp_cleanup=1; break; fi
      sleep 0.1
    done
    if [[ "${xudp_cleanup}" -ne 1 ]]; then
      echo "FAIL: detached XUDP associations did not expire after their configured grace period (expired=${expired_xudp})" >&2
      tail -n 40 "${SERVER_LOG}" >&2 || true
      exit 1
    fi
    echo "XUDP lifecycle cleanup: expired ${expired_xudp} detached associations"
  fi
fi
smoke_stop_process "${SERVER_PID}"
CLIENT_PID=""
SERVER_PID=""

if [[ "${CURL1_EXIT}" -ne 0 || "${HTTP1}" != "200" || "${CURL2_EXIT}" -ne 0 ]]; then
  echo "FAIL: HTTP probe failed (exit1=${CURL1_EXIT} http1=${HTTP1} exit2=${CURL2_EXIT} http2=${HTTP2})" >&2
  tail -n 20 "${CLIENT_LOG}" >&2 || true
  exit 1
fi

if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" ]]; then
  if ! cmp -s "${EXPECTED_PAYLOAD}" "${SMOKE_WORK_DIR}/resumed-child-1.body" ||
    ! cmp -s "${EXPECTED_PAYLOAD}" "${SMOKE_WORK_DIR}/resumed-child-2.body"; then
    echo "FAIL: resumed Mux child payloads did not exactly match deterministic data" >&2
    exit 1
  fi
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" ]]; then
  for assoc in 1 2; do
    if [[ "$(grep -c '^echo datagram round=' "${SMOKE_WORK_DIR}/resumed-udp-${assoc}.log" || true)" -ne 4 ]]; then
      echo "FAIL: resumed Generic Mux UDP association ${assoc} did not verify four exact datagrams" >&2
      exit 1
    fi
  done
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  if ! cmp -s "${EXPECTED_PAYLOAD}" "${SMOKE_WORK_DIR}/resumed-child-tcp.body" ||
    [[ "$(grep -c '^echo datagram round=' "${SMOKE_WORK_DIR}/resumed-child-udp.log" || true)" -ne 4 ]]; then
    echo "FAIL: resumed mixed Mux TCP/Generic UDP child payloads failed exact checks" >&2
    exit 1
  fi
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" ]]; then
  for assoc in 1 2; do
    if [[ "$(grep -c '^xudp datagram round=.* boundary=exact$' "${SMOKE_WORK_DIR}/initial-xudp-${assoc}.log" || true)" -ne 1 ]]; then
      echo "FAIL: initial XUDP association ${assoc} did not verify its exact datagram" >&2
      exit 1
    fi
  done
  for assoc in 1 2; do
    if [[ "$(grep -c '^xudp datagram round=.* boundary=exact$' "${SMOKE_WORK_DIR}/resumed-xudp-${assoc}.log" || true)" -ne 4 ]]; then
      echo "FAIL: resumed XUDP association ${assoc} did not verify four exact datagrams" >&2
      exit 1
    fi
  done
elif ! cmp -s "${EXPECTED_PAYLOAD}" "${SMOKE_WORK_DIR}/curl1.body"; then
  echo "FAIL: initial TCP payload did not exactly match the deterministic body" >&2
  exit 1
fi
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "tcp" ]] &&
  { [[ "${HTTP2}" != "200" ]] || ! cmp -s "${EXPECTED_PAYLOAD}" "${SMOKE_WORK_DIR}/curl2.body"; }; then
  echo "FAIL: resumed TCP payload did not exactly match the deterministic body" >&2
  exit 1
fi
if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "native-udp" ]] &&
  ! grep -q '^echo datagram round=3 bytes=1024 .* boundary=exact$' "${SMOKE_WORK_DIR}/udp-probe.txt"; then
  echo "FAIL: resumed UDP variable datagram probe did not verify every exact echo" >&2
  exit 1
fi

python3 - "${SERVER_LOG}" "${SMOKE_ENC_0RTT_FLOW}" "${SMOKE_ENC_0RTT_COMMAND}" <<'PY'
import re
import sys
from pathlib import Path

log = Path(sys.argv[1]).read_text()
log = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", log)
flow = sys.argv[2]
command = sys.argv[3]
ids = re.findall(r"REALITY accepted path started conn_id=(\d+)", log)
if len(ids) != 2 or ids[0] == ids[1]:
    raise SystemExit(f"expected exactly two distinct accepted REALITY connection IDs, got {ids}")
if log.count("VLESS encryption 1-RTT handshake complete") != 1:
    raise SystemExit("expected exactly one initial VLESS Encryption 1-RTT handshake")
if log.count("VLESS encryption 0-RTT resume accepted") != 1:
    raise SystemExit("expected exactly one server-confirmed VLESS Encryption resume")
first = log.find(f"REALITY accepted path started conn_id={ids[0]}")
one = log.find("VLESS encryption 1-RTT handshake complete", first)
if command in ("mux-tcp", "generic-mux-udp", "xudp", "vision-xudp", "mixed-mux"):
    first_done = log.find("mux session started", one)
    second = log.find(f"REALITY accepted path started conn_id={ids[1]}", first_done)
    resume = log.find("VLESS encryption 0-RTT resume accepted", second)
    second_done = log.find("mux session started", resume)
else:
    first_done = log.find("VLESS TCP relay completed", one)
    second = log.find(f"REALITY accepted path started conn_id={ids[1]}", first_done)
    resume = log.find("VLESS encryption 0-RTT resume accepted", second)
    second_marker = "VLESS TCP relay completed" if command == "tcp" else "VLESS UDP relay completed"
    second_done = log.find(second_marker, resume)
if min(first, one, first_done, second, resume, second_done) < 0:
    raise SystemExit("fresh and resumed protocol events did not correlate in connection order")
if command == "tcp" and log.count("command=Tcp") < 2:
    raise SystemExit("expected both initial and resumed VLESS Tcp commands")
if command == "native-udp" and (
    "command=Udp" not in log
    or "VLESS UDP route selected" not in log
    or "VLESS UDP relay completed" not in log
):
    raise SystemExit("expected resumed native VLESS Udp route and relay completion")
if command == "native-udp" and "VLESS mux relay started" in log:
    raise SystemExit("native UDP case was unexpectedly routed through Mux")
if command in ("mux-tcp", "generic-mux-udp", "xudp", "vision-xudp", "mixed-mux"):
    parents = re.findall(r"mux session started mux_parent_id=(\d+)", log)
    if len(parents) != 2 or len(set(parents)) != 2:
        raise SystemExit(f"expected separate fresh and resumed Mux parents, got {parents}")
    frame_rows = re.findall(
        r"mux_parent_id=(\d+).*?mux_id=(\d+) status=New command_kind=\"(tcp|udp)\" xudp_global_id_present=(true|false)",
        log,
    )
    children = {parent: [(mux_id, kind, gid) for p, mux_id, kind, gid in frame_rows if p == parent] for parent in parents}
    if command == "mux-tcp":
        expected = {parents[0]: ["tcp", "tcp"], parents[1]: ["tcp", "tcp"]}
    elif command == "generic-mux-udp":
        expected = {parents[0]: ["tcp", "tcp"], parents[1]: ["udp", "udp"]}
    elif command in ("xudp", "vision-xudp"):
        expected = {parents[0]: ["udp", "udp"], parents[1]: ["udp", "udp"]}
    else:
        expected = {parents[0]: ["tcp", "tcp"], parents[1]: ["tcp", "udp"]}
    for parent, kinds in expected.items():
        actual = children[parent]
        if sorted(kind for _, kind, _ in actual) != sorted(kinds) or len({mux_id for mux_id, _, _ in actual}) != 2:
            raise SystemExit(f"Mux parent {parent} child kinds/identities mismatch: {actual}; expected={kinds}")
        expected_gid = "true" if command in ("xudp", "vision-xudp") else "false"
        if any(gid != expected_gid for _, kind, gid in actual if kind == "udp"):
            raise SystemExit(f"unexpected XUDP GlobalID marker on parent {parent}: {actual}; expected={expected_gid}")
    fresh_parent = log.find(f"mux session started mux_parent_id={parents[0]}")
    resumed_parent = log.find(f"mux session started mux_parent_id={parents[1]}")
    if not (first <= one <= fresh_parent == first_done < second <= resume < resumed_parent):
        raise SystemExit("fresh and resumed Mux parent events did not correlate to distinct accepted connections")
    if log.count("command=Mux") < 2:
        raise SystemExit("expected VLESS command=Mux on both fresh and resumed parents")
if flow == "vision" and "xtls-rprx-vision" not in log:
    raise SystemExit("expected the VLESS Vision flow marker")
print(f"connection evidence: initial conn_id={ids[0]} 1-RTT; resumed conn_id={ids[1]} accepted 0-RTT; flow={flow}; command={command}")
PY

if [[ "${SMOKE_ENC_0RTT_COMMAND}" == "tcp" ]]; then
  echo "exact payload sha256 expected=$(shasum -a 256 "${EXPECTED_PAYLOAD}" | awk '{print $1}') initial=$(shasum -a 256 "${SMOKE_WORK_DIR}/curl1.body" | awk '{print $1}') resumed=$(shasum -a 256 "${SMOKE_WORK_DIR}/curl2.body" | awk '{print $1}')"
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mux-tcp" ]]; then
  echo "exact resumed Mux child payload sha256 expected=$(shasum -a 256 "${EXPECTED_PAYLOAD}" | awk '{print $1}') child1=$(shasum -a 256 "${SMOKE_WORK_DIR}/resumed-child-1.body" | awk '{print $1}') child2=$(shasum -a 256 "${SMOKE_WORK_DIR}/resumed-child-2.body" | awk '{print $1}')"
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "mixed-mux" ]]; then
  echo "exact resumed mixed Mux TCP payload sha256 expected=$(shasum -a 256 "${EXPECTED_PAYLOAD}" | awk '{print $1}') tcp=$(shasum -a 256 "${SMOKE_WORK_DIR}/resumed-child-tcp.body" | awk '{print $1}'); UDP boundaries verified in ${SMOKE_WORK_DIR}/resumed-child-udp.log"
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "generic-mux-udp" ]]; then
  echo "resumed Generic Mux UDP exact datagram boundaries verified in ${SMOKE_WORK_DIR}/resumed-udp-1.log and resumed-udp-2.log"
elif [[ "${SMOKE_ENC_0RTT_COMMAND}" == "xudp" || "${SMOKE_ENC_0RTT_COMMAND}" == "vision-xudp" ]]; then
  echo "fresh and resumed XUDP exact datagram boundaries verified; detached association expiry recorded"
else
  echo "initial TCP payload sha256=$(shasum -a 256 "${SMOKE_WORK_DIR}/curl1.body" | awk '{print $1}'); resumed UDP exact datagram boundaries verified in ${SMOKE_WORK_DIR}/udp-probe.txt"
fi

if grep -q "0-RTT resume accepted" "${SERVER_LOG}"; then
  echo "PASS: server log proves 0-RTT resume branch"
else
  echo "FAIL: server log missing '0-RTT resume accepted'" >&2
  tail -n 40 "${SERVER_LOG}" >&2
  exit 1
fi

echo "VLESS encryption live 0-RTT ${SMOKE_ENC_0RTT_MODE} ${SMOKE_ENC_0RTT_COMMAND} (REALITY): PASS"
exit 0
