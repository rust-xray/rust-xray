#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

TEST_PUBLIC_KEY="${TEST_PUBLIC_KEY:-oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg}"
SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT:-}"
SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT:-}"
SMOKE_WORK_DIR="${SMOKE_WORK_DIR:-/tmp/rust-xray-live-udp-policy-$$}"
SMOKE_REPORT_PATH="${SMOKE_REPORT_PATH:-${SMOKE_WORK_DIR}/policy-report.txt}"
SMOKE_RUST_XRAY_BIN="${SMOKE_RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}"
SMOKE_XRAY_BIN="${SMOKE_XRAY_BIN:-${XRAY_BIN:-/private/tmp/xray-26.9.9-official/xray}}"
SMOKE_RUST_LOG="${SMOKE_RUST_LOG:-rust_xray=debug,tower=warn,hyper=warn,h2=warn,rustls=warn}"

SMOKE_SERVER_LOG="${SMOKE_WORK_DIR}/server.log"
SMOKE_CLIENT_LOG="${SMOKE_WORK_DIR}/client.log"
SMOKE_UDP_SERVICES_PID=""
SMOKE_REALITY_TARGET_PID=""
SMOKE_FAILED=0
declare -a RESULTS=()

SERVER_NATIVE="${SCRIPT_DIR}/rust-xray-server-udp.fixture.json"
SERVER_ENCRYPTED="${REPO_ROOT}/scripts/live_vless_encryption_smoke/rust-xray-server.encryption.fixture.json"
CLIENT_NATIVE="${REPO_ROOT}/scripts/live_reality_smoke/xray-client-smoke.fixture.json"
CLIENT_ENCRYPTED="${REPO_ROOT}/scripts/live_vless_encryption_smoke/xray-client-encryption.fixture.json"

pass() { RESULTS+=("PASS|$1|$2"); echo "PASS $1: $2"; }
fail() { RESULTS+=("FAIL|$1|$2"); SMOKE_FAILED=1; echo "FAIL $1: $2" >&2; }

pick_udp_port() {
  python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

cleanup() {
  smoke_stop_stack
  smoke_stop_process "${SMOKE_UDP_SERVICES_PID}"
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID:-}"
  SMOKE_REALITY_TARGET_PID=""
}
trap cleanup EXIT

prepare() {
  mkdir -p "${SMOKE_WORK_DIR}"
  smoke_init_standard_ports "live-udp-policy-smoke"
  smoke_start_reality_target full
  UDP_ECHO_PORT="${UDP_ECHO_PORT:-$(pick_udp_port)}"
  UDP_MULTI_PORT="${UDP_MULTI_PORT:-$(pick_udp_port)}"
  UDP_DNS_PORT="${UDP_DNS_PORT:-$(pick_udp_port)}"
  UDP_STUN_PORT="${UDP_STUN_PORT:-$(pick_udp_port)}"
  python3 "${SCRIPT_DIR}/local-udp-services.py" \
    --echo-port "${UDP_ECHO_PORT}" --multi-port "${UDP_MULTI_PORT}" \
    --dns-port "${UDP_DNS_PORT}" --stun-port "${UDP_STUN_PORT}" \
    >"${SMOKE_WORK_DIR}/local-udp-services.log" 2>&1 &
  SMOKE_UDP_SERVICES_PID=$!
  local ready=0 attempt
  for ((attempt = 0; attempt < 50; attempt++)); do
    if grep -Fq "echo=${UDP_ECHO_PORT}" "${SMOKE_WORK_DIR}/local-udp-services.log"; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [[ "${ready}" != "1" ]]; then
    echo "error: local UDP target did not start" >&2
    return 1
  fi
}

materialize_server() {
  local template="$1" output="$2" flow="${3:-}"
  smoke_materialize_server_config "${template}" "${output}"
  SERVER_CONFIG="${output}" SERVER_FLOW="${flow}" python3 - <<'PY'
import json, os
from pathlib import Path
p = Path(os.environ["SERVER_CONFIG"])
c = json.loads(p.read_text())
inbound = c["inbounds"][0]
user = inbound["settings"]["clients"][0]
user["level"] = 42
user["flow"] = os.environ.get("SERVER_FLOW", "")
for outbound in c.get("outbounds", []):
    if outbound.get("protocol") == "freedom":
        outbound["settings"] = {"userLevel": 9}
c["policy"] = {"levels": {
    "0": {"connIdle": 1, "uplinkOnly": 1, "downlinkOnly": 1},
    "9": {"connIdle": 2, "uplinkOnly": 1, "downlinkOnly": 1},
}}
p.write_text(json.dumps(c, indent=2) + "\n")
PY
}

materialize_client() {
  local template="$1" output="$2" mux="${3:-0}" flow="${4:-}" encrypted="${5:-0}"
  CLIENT_TEMPLATE="${template}" CLIENT_OUTPUT="${output}" CLIENT_MUX="${mux}" \
    CLIENT_FLOW="${flow}" CLIENT_ENCRYPTED="${encrypted}" \
    CLIENT_PUBLIC_KEY="${TEST_PUBLIC_KEY}" python3 - <<'PY'
import json, os
from pathlib import Path
c = json.loads(Path(os.environ["CLIENT_TEMPLATE"]).read_text())
c["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
out = c["outbounds"][0]
out["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
user = out["settings"]["vnext"][0]["users"][0]
user["flow"] = os.environ.get("CLIENT_FLOW", "")
if os.environ.get("CLIENT_ENCRYPTED") != "1":
    user["encryption"] = "none"
    out["streamSettings"]["realitySettings"]["publicKey"] = os.environ["CLIENT_PUBLIC_KEY"]
if os.environ.get("CLIENT_MUX") == "1":
    out["mux"] = {"enabled": True, "concurrency": 8}
else:
    out.pop("mux", None)
user.pop("packetEncoding", None)
Path(os.environ["CLIENT_OUTPUT"]).write_text(json.dumps(c, indent=2) + "\n")
PY
}

start_stack() {
  local server_cfg="$1" client_cfg="$2"
  smoke_stop_stack
  : >"${SMOKE_SERVER_LOG}"
  : >"${SMOKE_CLIENT_LOG}"
  smoke_start_server "${server_cfg}"
  XRAY_CONE_DISABLED=true smoke_start_client "${client_cfg}"
}

assert_server_udp_socket_released() {
  local case_name="$1"
  local fd_log="${SMOKE_WORK_DIR}/${case_name}-server-udp-fds-after.log"
  if ! command -v lsof >/dev/null 2>&1; then
    echo "lsof unavailable; deterministic socket-rebind test is the cleanup evidence" >"${fd_log}"
    return 0
  fi
  lsof -nP -a -p "${SMOKE_SERVER_PID}" -iUDP >"${fd_log}" 2>&1 || true
  if grep -Eq 'UDP[[:space:]]' "${fd_log}"; then
    cat "${fd_log}" >&2
    return 1
  fi
}

run_udp_case() {
  local name="$1" server_template="$2" client_template="$3" mux="$4" encrypted="$5"
  local server_cfg="${SMOKE_WORK_DIR}/${name}-server.json"
  local client_cfg="${SMOKE_WORK_DIR}/${name}-client.json"
  materialize_server "${server_template}" "${server_cfg}"
  materialize_client "${client_template}" "${client_cfg}" "${mux}" "" "${encrypted}"
  start_stack "${server_cfg}" "${client_cfg}"
  local timeout_pattern="vless udp relay completed"
  if [[ "${mux}" == "1" ]]; then
    timeout_pattern="generic mux udp session ended"
  fi
  if python3 "${SCRIPT_DIR}/udp-policy-probes.py" sustained \
      "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${UDP_ECHO_PORT}" "${SMOKE_SERVER_LOG}" "${timeout_pattern}" \
      >"${SMOKE_WORK_DIR}/${name}-probe.log" 2>&1; then
    cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/${name}-server.log"
    cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/${name}-client.log"
    if [[ "${mux}" == "0" ]] && ! smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'command=Udp'; then
      fail "${name}" "echo and timeout succeeded but command=Udp is absent"
    elif [[ "${mux}" == "1" ]] && ! smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'command=Mux'; then
      fail "${name}" "echo and timeout succeeded but command=Mux is absent"
    elif ! assert_server_udp_socket_released "${name}"; then
      fail "${name}" "server retained UDP socket after the policy timeout"
    else
      pass "${name}" "echo traffic stayed active beyond inbound level 0; Freedom level 9 timed out after traffic stopped; command path and socket cleanup verified"
    fi
  else
    cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/${name}-server.log"
    cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/${name}-client.log"
    fail "${name}" "policy probe failed; see ${SMOKE_WORK_DIR}/${name}-probe.log"
  fi
  smoke_stop_stack
}

run_tcp_case() {
  local name="$1" flow="$2"
  local server_cfg="${SMOKE_WORK_DIR}/${name}-server.json"
  local client_cfg="${SMOKE_WORK_DIR}/${name}-client.json"
  materialize_server "${SERVER_NATIVE}" "${server_cfg}" "${flow}"
  materialize_client "${CLIENT_NATIVE}" "${client_cfg}" 0 "${flow}" 0
  start_stack "${server_cfg}" "${client_cfg}"
  if python3 "${SCRIPT_DIR}/udp-policy-probes.py" tcp-idle \
      "${SMOKE_SOCKS_PORT}" "${SMOKE_SERVER_LOG}" \
      >"${SMOKE_WORK_DIR}/${name}-probe.log" 2>&1; then
    cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/${name}-server.log"
    cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/${name}-client.log"
    if ! smoke_log_contains_in "${SMOKE_SERVER_LOG}" 'command=Tcp'; then
      fail "${name}" "SOCKS TCP probe passed but command=Tcp is absent"
    elif [[ -n "${flow}" ]] && ! grep -Fq 'vision enabled for vless tcp' "${SMOKE_SERVER_LOG}"; then
      fail "${name}" "Vision probe passed but the Vision runtime marker is absent"
    else
      pass "${name}" "SOCKS TCP relay reached local target and closed on Freedom level 9 idle timeout"
    fi
  else
    cp "${SMOKE_SERVER_LOG}" "${SMOKE_WORK_DIR}/${name}-server.log"
    cp "${SMOKE_CLIENT_LOG}" "${SMOKE_WORK_DIR}/${name}-client.log"
    fail "${name}" "TCP idle probe failed; see ${SMOKE_WORK_DIR}/${name}-probe.log"
  fi
  smoke_stop_stack
}

write_report() {
  {
    echo "STATUS: $([[ "${SMOKE_FAILED}" == "0" ]] && echo PASS || echo FAIL)"
    echo "PINNED Xray: $("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -1)"
    echo "Xray SHA-256: $(smoke_binary_sha256 "${SMOKE_XRAY_BIN}")"
    echo "rust-xray binary: ${SMOKE_RUST_XRAY_BIN}"
    echo "rust-xray SHA-256: $(smoke_binary_sha256 "${SMOKE_RUST_XRAY_BIN}")"
    echo "Policy fixture: authenticated user level 42; Freedom userLevel 9; connIdle level 0 = 1s; level 9 = 2s"
    echo
    printf '%s\n' "${RESULTS[@]}"
    echo
    echo "ARTIFACTS: ${SMOKE_WORK_DIR}"
  } | tee "${SMOKE_REPORT_PATH}"
}

main() {
  smoke_require_commands python3 openssl curl
  if [[ ! -x "${SMOKE_XRAY_BIN}" ]]; then
    echo "error: pinned Xray client is unavailable: ${SMOKE_XRAY_BIN}" >&2
    return 1
  fi
  local version
  version="$("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -n1)"
  if [[ "${version}" != Xray\ 26.9.9\ * ]]; then
    echo "error: expected pinned Xray 26.9.9, got: ${version}" >&2
    return 1
  fi
  prepare
  run_udp_case native-udp-policy "${SERVER_NATIVE}" "${CLIENT_NATIVE}" 0 0
  run_udp_case generic-mux-udp-policy "${SERVER_NATIVE}" "${CLIENT_NATIVE}" 1 0
  run_udp_case encrypted-native-udp-policy "${SERVER_ENCRYPTED}" "${CLIENT_ENCRYPTED}" 0 1
  run_tcp_case tcp-idle-policy "" 
  run_tcp_case vision-tcp-idle-policy "xtls-rprx-vision"
  write_report
  exit "${SMOKE_FAILED}"
}

main "$@"
