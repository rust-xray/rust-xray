#!/usr/bin/env bash
# Shared helpers for live REALITY smoke scripts.

SMOKE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SMOKE_LOG_HELPER="${SMOKE_LIB_DIR}/../live_smoke/log_helpers.py"

smoke_plain_log() {
  python3 "${SMOKE_LOG_HELPER}" plain "$1"
}

smoke_log_contains_in() {
  python3 "${SMOKE_LOG_HELPER}" contains "$1" "$2"
}

smoke_log_matches_in() {
  python3 "${SMOKE_LOG_HELPER}" matches "$1" "$2"
}

smoke_portable_timeout() {
  local duration="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${duration}" "$@"
    return $?
  fi
  if command -v gtimeout >/dev/null 2>&1; then
    gtimeout "${duration}" "$@"
    return $?
  fi
  python3 - "${duration}" "$@" <<'PY'
import subprocess
import sys

duration = float(sys.argv[1])
cmd = sys.argv[2:]
try:
    completed = subprocess.run(cmd, timeout=duration)
    raise SystemExit(completed.returncode)
except subprocess.TimeoutExpired:
    raise SystemExit(124)
PY
}

smoke_binary_sha256() {
  local bin_path="$1"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${bin_path}" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${bin_path}" | awk '{print $1}'
  else
    echo "unavailable"
  fi
}

smoke_print_binary_identity() {
  if [[ ! -x "${SMOKE_RUST_XRAY_BIN}" ]]; then
    echo "error: rust-xray binary missing or not executable: ${SMOKE_RUST_XRAY_BIN}" >&2
    exit 1
  fi
  echo "rust-xray binary: ${SMOKE_RUST_XRAY_BIN}"
  echo "rust-xray sha256: $(smoke_binary_sha256 "${SMOKE_RUST_XRAY_BIN}")"
  if [[ "${SMOKE_SKIP_BUILD}" == "1" ]]; then
    echo "rust-xray build: skipped (SMOKE_SKIP_BUILD=1)"
  else
    echo "rust-xray build: performed during smoke startup"
  fi
  "${SMOKE_RUST_XRAY_BIN}" --version 2>/dev/null || "${SMOKE_RUST_XRAY_BIN}" --help 2>&1 | head -1 || true
}

smoke_require_commands() {
  local name
  for name in "$@"; do
    if ! command -v "${name}" >/dev/null 2>&1; then
      echo "error: required command not found in PATH: ${name}" >&2
      exit 1
    fi
  done
}

smoke_wait_port() {
  local host="$1"
  local port="$2"
  local label="$3"
  local timeout="${4:-${SMOKE_TIMEOUT:-60}}"
  local elapsed=0

  while (( elapsed < timeout )); do
    if (echo >/dev/tcp/"${host}"/"${port}") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
    elapsed=$((elapsed + 1))
  done

  echo "error: timed out waiting for ${label} on ${host}:${port}" >&2
  return 1
}

smoke_port_owner_diagnostic() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"${port}" -sTCP:LISTEN 2>/dev/null || true
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnp "sport = :${port}" 2>/dev/null || true
  else
    echo "process diagnostics unavailable (install lsof or ss)" >&2
  fi
}

# Bind to 127.0.0.1:0 and return the assigned port. The socket is closed before
# return; a tiny local race remains before the smoke harness binds the port.
smoke_pick_ephemeral_port() {
  python3 - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

smoke_fail_port_in_use() {
  local host="$1"
  local port="$2"
  local suite="$3"
  local override_var="$4"
  echo "error: ${suite} requires ${host}:${port}, but it is already in use" >&2
  echo "requested_port: ${port}" >&2
  echo "suite: ${suite}" >&2
  echo "override: set ${override_var}=<free-port>" >&2
  smoke_port_owner_diagnostic "${port}" >&2
  return 1
}

# Resolve a listen port: allocate when unset, otherwise verify availability.
smoke_resolve_listen_port() {
  local var_name="$1"
  local suite="$2"
  local current
  eval "current=\${${var_name}:-}"
  if [[ -z "${current}" ]]; then
    current="$(smoke_pick_ephemeral_port)"
    echo "${suite}: allocated ephemeral ${var_name}=${current}"
  fi
  if (echo >/dev/tcp/127.0.0.1/"${current}") >/dev/null 2>&1; then
    smoke_fail_port_in_use "127.0.0.1" "${current}" "${suite}" "${var_name}"
    return 1
  fi
  eval "export ${var_name}=${current}"
}

smoke_init_standard_ports() {
  local suite="$1"
  smoke_resolve_listen_port SMOKE_SERVER_PORT "${suite}" || return 1
  smoke_resolve_listen_port SMOKE_SOCKS_PORT "${suite}" || return 1
  echo "${suite}: using SMOKE_SERVER_PORT=${SMOKE_SERVER_PORT} SMOKE_SOCKS_PORT=${SMOKE_SOCKS_PORT}"
}

smoke_materialize_server_config() {
  local template="$1"
  local output="$2"
  SMOKE_TEMPLATE="${template}" \
    SMOKE_OUTPUT="${output}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_REALITY_DEST="${SMOKE_REALITY_DEST:-}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

template = Path(os.environ["SMOKE_TEMPLATE"])
output = Path(os.environ["SMOKE_OUTPUT"])
port = int(os.environ["SMOKE_SERVER_PORT"])
cfg = json.loads(template.read_text())
for inbound in cfg.get("inbounds", []):
    if "port" in inbound:
        inbound["port"] = port
    reality = inbound.get("streamSettings", {}).get("realitySettings")
    if reality and os.environ["SMOKE_REALITY_DEST"]:
        if "dest" in reality:
            reality["dest"] = os.environ["SMOKE_REALITY_DEST"]
        elif "target" in reality:
            reality["target"] = os.environ["SMOKE_REALITY_DEST"]
output.write_text(json.dumps(cfg, indent=2) + "\n")
PY
}

smoke_start_reality_target() {
  local mode="${1:-minimal}"
  local target_port cert_path key_path args
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID:-}" "local REALITY camouflage target"
  SMOKE_REALITY_TARGET_PID=""
  target_port="$(smoke_pick_ephemeral_port)"
  args=(--port "${target_port}" --mode "${mode}")
  if [[ "${mode}" == "full" ]]; then
    cert_path="${SMOKE_WORK_DIR}/reality-target-cert.pem"
    key_path="${SMOKE_WORK_DIR}/reality-target-key.pem"
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
      -subj "/CN=www.microsoft.com" \
      -keyout "${key_path}" -out "${cert_path}" >/dev/null 2>&1
    args+=(--cert "${cert_path}" --key "${key_path}")
  fi
  SMOKE_REALITY_DEST="127.0.0.1:${target_port}"
  export SMOKE_REALITY_DEST
  python3 "${SMOKE_LIB_DIR}/reality-target-server.py" "${args[@]}" \
    >>"${SMOKE_WORK_DIR}/reality-target.log" 2>&1 &
  SMOKE_REALITY_TARGET_PID=$!
  smoke_wait_port 127.0.0.1 "${target_port}" "REALITY target"
}

smoke_assert_port_available() {
  local host="$1"
  local port="$2"
  local suite="$3"
  if (echo >/dev/tcp/"${host}"/"${port}") >/dev/null 2>&1; then
    echo "error: ${suite} requires ${host}:${port}, but it is already in use" >&2
    smoke_port_owner_diagnostic "${port}" >&2
    return 1
  fi
}

smoke_wait_port_closed() {
  local host="$1"
  local port="$2"
  local label="$3"
  local timeout="${4:-${SMOKE_TIMEOUT:-60}}"
  local elapsed=0

  while (( elapsed < timeout )); do
    if ! (echo >/dev/tcp/"${host}"/"${port}") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
    elapsed=$((elapsed + 1))
  done

  echo "error: timed out waiting for ${label} to close on ${host}:${port}" >&2
  return 1
}

smoke_free_port() {
  local port="$1"
  # Never kill an unrelated developer process. Callers own their child PIDs and
  # stop them explicitly; a remaining listener is diagnosed at the next start.
  smoke_assert_port_available 127.0.0.1 "${port}" "live smoke" || true
}

smoke_free_ports() {
  local port
  for port in "$@"; do
    smoke_free_port "${port}"
  done
}

smoke_stop_process() {
  local pid="${1:-}"
  local label="${2:-}"
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  if [[ -z "${label}" ]]; then
    label="$(ps -p "${pid}" -o comm= 2>/dev/null | sed 's/^[[:space:]]*//')"
    label="${label:-owned process}"
  fi

  local stop_signal="none"
  if kill -0 "${pid}" >/dev/null 2>&1; then
    stop_signal="TERM"
    kill "${pid}" >/dev/null 2>&1 || true
    local waited=0
    while kill -0 "${pid}" >/dev/null 2>&1 && (( waited < 40 )); do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "${pid}" >/dev/null 2>&1; then
      stop_signal="KILL"
      kill -9 "${pid}" >/dev/null 2>&1 || true
    fi
  fi

  local wait_status=0
  wait "${pid}" 2>/dev/null || wait_status=$?
  echo "process cleanup: ${label} pid=${pid} signal=${stop_signal} wait_exit=${wait_status}"
}

smoke_stop_stack() {
  smoke_stop_process "${SMOKE_CLIENT_PID:-}" "official Xray client"
  smoke_stop_process "${SMOKE_SERVER_PID:-}" "rust-xray server"
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
  smoke_free_port "${SMOKE_SOCKS_PORT}"
  smoke_free_port "${SMOKE_SERVER_PORT}"
  smoke_wait_port_closed 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray server" 20 || true
}

smoke_verify_server_started() {
  local attempt
  for ((attempt = 0; attempt < 30; attempt++)); do
    if ! kill -0 "${SMOKE_SERVER_PID}" >/dev/null 2>&1; then
      echo "error: rust-xray server process exited during startup" >&2
      tail -20 "${SMOKE_SERVER_LOG}" >&2 || true
      return 1
    fi
    if smoke_log_contains "REALITY listener started"; then
      return 0
    fi
    sleep 0.1
  done
  echo "error: rust-xray server log missing REALITY listener started" >&2
  tail -20 "${SMOKE_SERVER_LOG}" >&2 || true
  return 1
}

smoke_start_server() {
  local server_config="$1"
  local runtime_config="${SMOKE_WORK_DIR}/runtime-server-$$.json"
  smoke_stop_process "${SMOKE_SERVER_PID:-}"
  smoke_materialize_server_config "${server_config}" "${runtime_config}"
  smoke_assert_port_available 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray server"
  : >>"${SMOKE_SERVER_LOG}"
  RUST_LOG="${SMOKE_RUST_LOG:-info}" "${SMOKE_RUST_XRAY_BIN}" "${runtime_config}" >>"${SMOKE_SERVER_LOG}" 2>&1 &
  SMOKE_SERVER_PID=$!
  smoke_verify_server_started &&
    smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray server"
}

smoke_start_client() {
  local client_config="$1"
  smoke_stop_process "${SMOKE_CLIENT_PID:-}"
  smoke_assert_port_available 127.0.0.1 "${SMOKE_SOCKS_PORT}" "Xray SOCKS client"
  : >>"${SMOKE_CLIENT_LOG}"
  "${SMOKE_XRAY_BIN:-xray}" run -config "${client_config}" >>"${SMOKE_CLIENT_LOG}" 2>&1 &
  SMOKE_CLIENT_PID=$!
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "xray client SOCKS"
}

smoke_start_stack() {
  local server_config="$1"
  local client_config="$2"
  smoke_start_server "${server_config}"
  smoke_start_client "${client_config}"
}

smoke_expect_server_reject() {
  local name="$1"
  local server_config="$2"
  local pattern="$3"
  local log="${SMOKE_WORK_DIR}/reject-${name}.log"
  local runtime_config="${SMOKE_WORK_DIR}/reject-${name}.json"
  smoke_stop_stack
  smoke_materialize_server_config "${server_config}" "${runtime_config}"
  if RUST_LOG="${SMOKE_RUST_LOG:-info}" "${SMOKE_RUST_XRAY_BIN}" "${runtime_config}" >"${log}" 2>&1; then
    echo "error: expected ${name} config to be rejected during startup" >&2
    cat "${log}" >&2
    return 1
  fi
  if ! grep -Fq "${pattern}" "${log}"; then
    echo "error: ${name} reject log missing pattern: ${pattern}" >&2
    cat "${log}" >&2
    return 1
  fi
  return 0
}

smoke_write_client_config() {
  local template_path="$1"
  local output_path="$2"
  local flow="${3:-}"
  local user_id="${4:-11111111-1111-1111-1111-111111111111}"
  local short_id="${5:-0123456789abcdef}"
  local server_name="${6:-www.microsoft.com}"
  local mldsa65_verify="${7:-}"
  local mux_enabled="${8:-0}"

  SMOKE_TEMPLATE="${template_path}" \
    SMOKE_OUTPUT="${output_path}" \
    SMOKE_FLOW="${flow}" \
    SMOKE_USER_ID="${user_id}" \
    SMOKE_SHORT_ID="${short_id}" \
    SMOKE_SERVER_NAME="${server_name}" \
    SMOKE_MLDSA65_VERIFY="${mldsa65_verify}" \
    SMOKE_MUX_ENABLED="${mux_enabled}" \
    SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

template = Path(os.environ["SMOKE_TEMPLATE"])
output = Path(os.environ["SMOKE_OUTPUT"])
cfg = json.loads(template.read_text())

user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
user["id"] = os.environ["SMOKE_USER_ID"]
flow = os.environ["SMOKE_FLOW"]
if flow:
    user["flow"] = flow
else:
    user.pop("flow", None)
    user["flow"] = ""

reality = cfg["outbounds"][0]["streamSettings"]["realitySettings"]
reality["publicKey"] = os.environ["SMOKE_PUBLIC_KEY"]
reality["shortId"] = os.environ["SMOKE_SHORT_ID"]
reality["serverName"] = os.environ["SMOKE_SERVER_NAME"]
mldsa65_verify = os.environ.get("SMOKE_MLDSA65_VERIFY", "")
if mldsa65_verify:
    reality["mldsa65Verify"] = mldsa65_verify

if os.environ.get("SMOKE_MUX_ENABLED") == "1":
    cfg["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
elif "mux" in cfg["outbounds"][0]:
    del cfg["outbounds"][0]["mux"]

cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])

output.write_text(json.dumps(cfg, indent=2) + "\n")
PY
}

smoke_write_negative_client_config() {
  local template_path="$1"
  local output_path="$2"
  local flow="${3:-}"
  local mux_enabled="${4:-0}"
  local packet_encoding="${5:-}"

  SMOKE_TEMPLATE="${template_path}" \
    SMOKE_OUTPUT="${output_path}" \
    SMOKE_FLOW="${flow}" \
    SMOKE_MUX_ENABLED="${mux_enabled}" \
    SMOKE_PACKET_ENCODING="${packet_encoding}" \
    SMOKE_PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

template = Path(os.environ["SMOKE_TEMPLATE"])
output = Path(os.environ["SMOKE_OUTPUT"])
cfg = json.loads(template.read_text())

user = cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]
flow = os.environ["SMOKE_FLOW"]
if flow:
    user["flow"] = flow
else:
    user["flow"] = ""

packet_encoding = os.environ.get("SMOKE_PACKET_ENCODING", "")
if packet_encoding:
    user["packetEncoding"] = packet_encoding
elif "packetEncoding" in user:
    del user["packetEncoding"]

if os.environ.get("SMOKE_MUX_ENABLED") == "1":
    cfg["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
elif "mux" in cfg["outbounds"][0]:
    del cfg["outbounds"][0]["mux"]

cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ[
    "SMOKE_PUBLIC_KEY"
]

cfg["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])

output.write_text(json.dumps(cfg, indent=2) + "\n")
PY
}

smoke_decrypt_failure_count() {
  grep -Ec 'AES-(128|256)-GCM decrypt failed|ChaCha20-Poly1305 decrypt failed|TLS application-stream record decrypt failed' \
    "${SMOKE_SERVER_LOG}" || true
}

smoke_expect_happ_mux_udp_dns_baseline() {
  local pattern
  local forbidden_patterns=(
    "mux udp dns using temporary direct udp path"
    "UDP mux substream is not implemented"
    "UDP mux packet is not implemented"
  )

  for pattern in "${forbidden_patterns[@]}"; do
    if smoke_log_contains "${pattern}"; then
      echo "error: Happ mux UDP DNS baseline saw forbidden regression log: ${pattern}" >&2
      return 1
    fi
  done

  if smoke_log_contains "vision mux accepts only udp child substreams" &&
    ! smoke_log_contains "mux xudp substream opened"; then
    echo "error: Happ mux UDP DNS baseline hit vision mux TCP rejection without mux-xudp recovery" >&2
    return 1
  fi

  if smoke_log_contains "mux udp dns received" &&
    smoke_log_contains "mux udp dns engine query started" &&
    smoke_log_contains "mux udp dns response frame written" &&
    smoke_log_contains "mux udp dns engine response sent"; then
    return 0
  fi

  # Xray 26.3.27 may carry SOCKS UDP inside mux XUDP for Vision+Mux clients.
  if smoke_log_contains "mux xudp substream opened" &&
    smoke_log_contains "freedom outbound UDP socket bound" &&
    smoke_log_contains "xudp association active"; then
    return 0
  fi

  echo "error: Happ mux UDP DNS baseline missing classic mux-dns or mux-xudp evidence" >&2
  return 1
}

smoke_log_matches_any() {
  local pattern
  for pattern in "$@"; do
    if smoke_log_contains "${pattern}"; then
      return 0
    fi
  done
  return 1
}

smoke_expect_unsupported_vless_probe() {
  local name="$1"
  local decrypt_before="$2"
  shift 2
  local patterns=("$@")

  if ! kill -0 "${SMOKE_SERVER_PID}" 2>/dev/null; then
    echo "error: ${name} rust-xray server is not running" >&2
    return 1
  fi

  if smoke_log_contains "panicked at"; then
    echo "error: ${name} rust-xray panicked" >&2
    return 1
  fi

  local decrypt_after
  decrypt_after="$(smoke_decrypt_failure_count)"
  if [[ "${decrypt_after}" -gt "${decrypt_before}" ]]; then
    echo "error: ${name} saw new AES-GCM decrypt failures" >&2
    return 1
  fi

  if ! smoke_log_matches_any "${patterns[@]}"; then
    echo "error: ${name} missing expected server log patterns: ${patterns[*]}" >&2
    return 1
  fi

  if [[ -n "${SMOKE_REGRESSION_SERVER_CONFIG:-}" ]]; then
    smoke_stop_stack
    smoke_start_stack \
      "${SMOKE_REGRESSION_SERVER_CONFIG}" \
      "${SMOKE_CLIENT_CONFIG_FOR_REGRESSION:-}"
  else
    smoke_stop_process "${SMOKE_CLIENT_PID:-}"
    smoke_start_client "${SMOKE_CLIENT_CONFIG_FOR_REGRESSION:-}"
  fi
  sleep 1

  smoke_record_curl "${name}-tcp-regression" -m 20 "${SMOKE_QUICK_URL}"
}

smoke_curl_socks() {
  local output_path="${SMOKE_CURL_OUTPUT_PATH:-/dev/null}"
  curl -sS -o "${output_path}" -w '%{http_code}' \
    --noproxy "" \
    -x "socks5h://127.0.0.1:${SMOKE_SOCKS_PORT}" \
    "$@"
}

smoke_record_curl() {
  local name="$1"
  shift
  local http_code exit_code
  set +e
  http_code="$(smoke_curl_socks "$@")"
  exit_code=$?
  set -e
  SMOKE_CURL_NAMES+=("${name}")
  SMOKE_CURL_EXIT_CODES+=("${exit_code}")
  SMOKE_CURL_HTTP_CODES+=("${http_code}")
  if [[ "${exit_code}" -eq 0 && "${http_code}" =~ ^2 ]]; then
    SMOKE_CURL_PASSED=$((SMOKE_CURL_PASSED + 1))
    return 0
  fi
  SMOKE_CURL_FAILED=$((SMOKE_CURL_FAILED + 1))
  return 1
}

smoke_expect_curl_fail() {
  local name="$1"
  shift
  local http_code exit_code
  set +e
  http_code="$(smoke_curl_socks "$@")"
  exit_code=$?
  set -e
  SMOKE_CURL_NAMES+=("${name}")
  SMOKE_CURL_EXIT_CODES+=("${exit_code}")
  SMOKE_CURL_HTTP_CODES+=("${http_code}")
  if [[ "${exit_code}" -ne 0 ]]; then
    SMOKE_CURL_PASSED=$((SMOKE_CURL_PASSED + 1))
    return 0
  fi
  SMOKE_CURL_FAILED=$((SMOKE_CURL_FAILED + 1))
  echo "error: expected curl failure for ${name}, got exit=${exit_code} http=${http_code}" >&2
  return 1
}

smoke_log_contains() {
  local pattern="$1"
  smoke_log_contains_in "${SMOKE_SERVER_LOG}" "${pattern}"
}

smoke_log_line_count() {
  local log_path="$1"
  if [[ ! -f "${log_path}" ]]; then
    echo 0
    return 0
  fi
  wc -l <"${log_path}" | tr -d ' '
}

smoke_log_contains_since() {
  local log_path="$1"
  local start_line="$2"
  local pattern="$3"
  if [[ ! -f "${log_path}" ]]; then
    return 1
  fi
  python3 "${SMOKE_LOG_HELPER}" contains-since "${log_path}" "${start_line}" "${pattern}"
}

smoke_extract_server_negotiated_cipher() {
  local log_path="$1"
  local line suite_name suite_id
  line="$(smoke_plain_log "${log_path}" | grep -F 'REALITY TLS 1.3 server state created' | tail -1 || true)"
  if [[ -z "${line}" ]]; then
    echo "missing"
    return 0
  fi

  suite_name="$(
    printf '%s\n' "${line}" |
      sed -n 's/.*cipher_suite="\([^"]*\)".*/\1/p' |
      tail -1
  )"
  suite_id="$(
    printf '%s\n' "${line}" |
      sed -n 's/.*cipher_suite_id="\([^"]*\)".*/\1/p' |
      tail -1
  )"

  if [[ -z "${suite_name}" ]]; then
    suite_name="$(
      printf '%s\n' "${line}" |
        grep -oE 'cipher_suite=[^[:space:]]+' |
        tail -1 |
        cut -d= -f2- |
        tr -d '"'
    )"
  fi
  if [[ -z "${suite_id}" ]]; then
    suite_id="$(
      printf '%s\n' "${line}" |
        grep -oE 'cipher_suite_id=0x[0-9a-fA-F]+' |
        tail -1 |
        cut -d= -f2-
    )"
  fi

  if [[ -n "${suite_name}" && -n "${suite_id}" ]]; then
    echo "${suite_name} (${suite_id})"
    return 0
  fi
  if [[ -n "${suite_name}" ]]; then
    echo "${suite_name} (unknown-id)"
    return 0
  fi
  echo "unparsed"
}

smoke_extract_dest_negotiated_cipher() {
  local log_path="$1"
  local start_line="$2"
  local dest_port="$3"
  local line
  if [[ ! -f "${log_path}" ]]; then
    echo "missing"
    return 0
  fi
  line="$(
    smoke_plain_log "${log_path}" | tail -n +"$((start_line + 1))" |
      grep -F "negotiated_cipher port=${dest_port} " |
      tail -1 || true
  )"
  if [[ -z "${line}" ]]; then
    echo "missing"
    return 0
  fi
  if [[ "${line}" =~ suite=([^[:space:]]+) ]]; then
    local suite_name="${BASH_REMATCH[1]}"
    if [[ "${line}" =~ suite_id=(0x[0-9a-fA-F]+) ]]; then
      echo "${suite_name} (${BASH_REMATCH[1]})"
      return 0
    fi
    echo "${suite_name} (unknown-id)"
    return 0
  fi
  echo "unparsed"
}

smoke_count_log() {
  local pattern="$1"
  smoke_plain_log "${SMOKE_SERVER_LOG}" | grep -Fc "${pattern}" || true
}

smoke_write_report() {
  local report_path="$1"
  local accepted_complete accepted_failed relay_completed vision_direct decrypt_failed

  accepted_complete="$(smoke_count_log 'REALITY accepted path complete')"
  accepted_failed="$(smoke_count_log 'REALITY accepted path failed')"
  relay_completed="$(smoke_count_log 'VLESS TCP relay completed')"
  vision_direct="$(smoke_count_log 'vision direct command received')"
  decrypt_failed="$(
    smoke_plain_log "${SMOKE_SERVER_LOG}" |
      grep -Ec 'AES-(128|256)-GCM decrypt failed|ChaCha20-Poly1305 decrypt failed|TLS application-stream record decrypt failed' || true
  )"
  local mux_query mux_completed mux_forbidden_substream mux_forbidden_packet
  mux_query="$(smoke_count_log 'mux udp dns received')"
  if [[ "${mux_query}" -eq 0 ]]; then
    mux_query="$(smoke_count_log 'mux xudp substream opened')"
  fi
  mux_completed="$(smoke_count_log 'mux udp dns response frame written')"
  if [[ "${mux_completed}" -eq 0 ]]; then
    mux_completed="$(smoke_count_log 'xudp association active')"
  fi
  mux_forbidden_substream="$(smoke_count_log 'UDP mux substream is not implemented')"
  mux_forbidden_packet="$(smoke_count_log 'UDP mux packet is not implemented')"

  {
    echo "rust-xray live smoke report"
    echo "generated_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "server_log: ${SMOKE_SERVER_LOG}"
    echo "client_log: ${SMOKE_CLIENT_LOG}"
    echo
    echo "[server metrics]"
    echo "accepted_path_complete: ${accepted_complete}"
    echo "accepted_path_failed: ${accepted_failed}"
    echo "vless_tcp_relay_completed: ${relay_completed}"
    echo "vision_direct_command_received: ${vision_direct}"
    echo "aes_gcm_decrypt_failed: ${decrypt_failed}"
    echo
    echo "[happ mux baseline]"
    echo "mux_udp_dns_query_forwarded: ${mux_query}"
    echo "mux_udp_dns_completed: ${mux_completed}"
    echo "forbidden_udp_mux_substream_not_implemented: ${mux_forbidden_substream}"
    echo "forbidden_udp_mux_packet_not_implemented: ${mux_forbidden_packet}"
    echo
    echo "[curl summary]"
    echo "curl_checks_passed: ${SMOKE_CURL_PASSED}"
    echo "curl_checks_failed: ${SMOKE_CURL_FAILED}"
    echo
    echo "[curl cases]"
    local idx
    for idx in "${!SMOKE_CURL_NAMES[@]}"; do
      echo "${SMOKE_CURL_NAMES[$idx]}: exit=${SMOKE_CURL_EXIT_CODES[$idx]} http=${SMOKE_CURL_HTTP_CODES[$idx]}"
    done
    echo
    if ((${#SMOKE_CIPHER_DETAILS[@]} > 0)); then
      echo "[cipher validation]"
      echo "cipher_tls_log: ${SMOKE_CIPHER_TLS_LOG:-n/a}"
      local cipher_idx
      for cipher_idx in "${!SMOKE_CIPHER_DETAILS[@]}"; do
        echo "${SMOKE_CIPHER_DETAILS[$cipher_idx]}"
      done
      echo
    fi
    echo "[phase results]"
    local phase
    for phase in "${SMOKE_PHASE_NAMES[@]}"; do
      echo "${phase}"
    done
    echo
    echo "[phase summary]"
    echo "phase_pass: ${SMOKE_PHASE_PASS:-0}"
    echo "phase_fail: ${SMOKE_PHASE_FAIL:-0}"
    echo "phase_skip_environment: ${SMOKE_PHASE_SKIP_ENV:-0}"
    echo "phase_skip_unsupported: ${SMOKE_PHASE_SKIP_UNSUPPORTED:-0}"
    echo "phase_conditional: ${SMOKE_PHASE_CONDITIONAL:-0}"
    echo
    echo "[mldsa65 summary]"
    echo "mldsa65_checks_passed: ${SMOKE_MLDSA65_PASSED:-0}"
    echo "mldsa65_checks_failed: ${SMOKE_MLDSA65_FAILED:-0}"
    local mldsa65_detail
    if [[ -n "${SMOKE_MLDSA65_DETAILS+x}" ]]; then
      for mldsa65_detail in "${SMOKE_MLDSA65_DETAILS[@]}"; do
        echo "${mldsa65_detail}"
      done
    fi
  } >"${report_path}"

  cat "${report_path}"
}
