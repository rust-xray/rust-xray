#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

TEST_PUBLIC_KEY="${TEST_PUBLIC_KEY:-oU1MbEgszawWQJa0S_DxLsNt9G2zyE4rF-CrqvJjTmg}"
XHTTP_SERVER_PORT="${XHTTP_SERVER_PORT:-${SMOKE_SERVER_PORT:-}}"
XHTTP_SOCKS_PORT="${XHTTP_SOCKS_PORT:-${SMOKE_SOCKS_PORT:-}}"
XHTTP_HTTP_PORT="${XHTTP_HTTP_PORT:-}"
XHTTP_TARGET_URL="${XHTTP_TARGET_URL:-https://example.com/}"
XHTTP_REQUEST_PAYLOAD_FILE="${XHTTP_REQUEST_PAYLOAD_FILE:-}"
XHTTP_EXPECT_RESPONSE_FILE="${XHTTP_EXPECT_RESPONSE_FILE:-}"
XHTTP_WORK_DIR="${XHTTP_WORK_DIR:-${SMOKE_WORK_DIR:-/tmp/rust-xray-live-xhttp-smoke-$$}}"
XHTTP_REPORT_PATH="${XHTTP_REPORT_PATH:-${XHTTP_WORK_DIR}/report.txt}"
XHTTP_PROCESS_STATUS_PATH="${XHTTP_PROCESS_STATUS_PATH:-${XHTTP_WORK_DIR}/process-status.log}"
XHTTP_SKIP_BUILD="${XHTTP_SKIP_BUILD:-${SMOKE_SKIP_BUILD:-0}}"
XHTTP_MODE_TIMEOUT="${XHTTP_MODE_TIMEOUT:-${SMOKE_TIMEOUT:-90}}"
XHTTP_ONLY_MODE="${XHTTP_ONLY_MODE:-all}"
XHTTP_SERVER_MODE="${XHTTP_SERVER_MODE:-}"
XHTTP_RUST_LOG="${XHTTP_RUST_LOG:-rust_xray::transport::xhttp=debug,rust_xray::xhttp::diagnostics=warn,rust_xray::xhttp::bridge=debug,rust_xray::app=debug,rust_xray::vless=debug,warn}"
XHTTP_RUST_XRAY_BIN="${XHTTP_RUST_XRAY_BIN:-${SMOKE_RUST_XRAY_BIN:-${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}}}"
XHTTP_XRAY_BIN="${XHTTP_XRAY_BIN:-${SMOKE_XRAY_BIN:-${XRAY_BIN:-xray}}}"

SERVER_TEMPLATE="${SCRIPT_DIR}/rust-xray-server-xhttp.json"
CLIENT_TEMPLATE="${SCRIPT_DIR}/xray-client-xhttp.json"

SERVER_PID=""
CLIENT_PID=""

# Indexed arrays keep the runner compatible with the Bash 3 shipped by macOS.
MODE_RESULT=()
MODE_CLASSIFICATION=()
MODE_HTTP_VERSION=()

CURL_CHECKS_PASSED=0
CURL_CHECKS_FAILED=0
XHTTP_REQUEST_RECEIVED=0
XHTTP_BRIDGE_STARTED=0
XHTTP_BRIDGE_COMPLETED=0
XHTTP_BRIDGE_FAILURE_LOG_LINES=0
XHTTP_PACKET_UP_REQUEST_COMPLETED=0
XHTTP_PACKET_UP_SESSION_CLOSED=0
XHTTP_UNSUPPORTED_MODE=0
HTTP_VERSIONS=()
SUPPORTED_PASS=0
PACKET_UP_SHAPE_LINES=()
DOWNLOAD_RECON_LINES=()
DOWNLOAD_RECON_SERVER_LOGS=()

extract_packet_up_shapes() {
  local server_log="$1"
  grep -F 'xhttp packet-up request shape' "${server_log}" 2>/dev/null || true
}

extract_download_recon_lines() {
  local server_log="$1"
  grep -F 'xhttp download reconnaissance' "${server_log}" 2>/dev/null || true
}

collect_download_recon_from_log() {
  local mode_key="$1"
  local server_log="$2"
  local lines
  lines="$(extract_download_recon_lines "${server_log}")"
  if [[ -n "${lines}" ]]; then
    DOWNLOAD_RECON_SERVER_LOGS+=("${mode_key}:${server_log}")
    while IFS= read -r line; do
      [[ -n "${line}" ]] && DOWNLOAD_RECON_LINES+=("${line}")
    done <<<"${lines}"
  fi
}

wait_for_packet_up_session_closure() {
  local server_log="$1"
  local attempt=0
  local closed=0
  while (( attempt < 50 )); do
    closed="$(count_log 'xhttp session closed session_id=.*reason="bridge_completed"' "${server_log}")"
    if (( closed >= 2 )); then
      return 0
    fi
    sleep 0.1
    attempt=$((attempt + 1))
  done
  echo "error: packet-up sessions closed=${closed}; expected 2 client sessions" >&2
  return 1
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found in PATH: $1" >&2
    exit 1
  fi
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    printf 'unavailable'
  fi
}

mode_slot() {
  case "$1" in
    default) printf '0' ;;
    auto) printf '1' ;;
    stream_one) printf '2' ;;
    packet_up) printf '3' ;;
    stream_up) printf '4' ;;
    auto_download) printf '5' ;;
    packet_down) printf '6' ;;
    *) echo "error: unknown XHTTP mode: $1" >&2; return 1 ;;
  esac
}

mode_result() {
  local slot
  slot="$(mode_slot "$1")"
  printf '%s' "${MODE_RESULT[slot]:-${2:-FAIL}}"
}

mode_classification() {
  local slot
  slot="$(mode_slot "$1")"
  printf '%s' "${MODE_CLASSIFICATION[slot]:-${2:-unknown}}"
}

set_mode_result() {
  local slot
  slot="$(mode_slot "$1")"
  MODE_RESULT[slot]="$2"
  MODE_CLASSIFICATION[slot]="$3"
  MODE_HTTP_VERSION[slot]="${4:-unknown}"
}

stop_process() {
  local pid="${1:-}"
  local name="${2:-child}"
  local signal="none"
  local wait_exit=0
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  if kill -0 "${pid}" >/dev/null 2>&1; then
    kill -TERM "${pid}" >/dev/null 2>&1 || true
    signal="TERM"
    local waited=0
    while kill -0 "${pid}" >/dev/null 2>&1 && (( waited < 50 )); do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "${pid}" >/dev/null 2>&1; then
      kill -KILL "${pid}" >/dev/null 2>&1 || true
      signal="KILL"
    fi
  fi
  if wait "${pid}" 2>/dev/null; then
    wait_exit=0
  else
    wait_exit=$?
  fi
  local status_line="process_cleanup: name=${name} pid=${pid} signal=${signal} wait_exit=${wait_exit}"
  echo "${status_line}"
  echo "${status_line}" >>"${XHTTP_PROCESS_STATUS_PATH}"
}

assert_tcp_port_available() {
  local port="$1"
  local label="$2"
  if (echo >/dev/tcp/127.0.0.1/"${port}") >/dev/null 2>&1; then
    echo "error: ${label} requires 127.0.0.1:${port}, but it is already in use" >&2
    if command -v lsof >/dev/null 2>&1; then
      lsof -nP -iTCP:"${port}" -sTCP:LISTEN 2>/dev/null >&2 || true
    elif command -v ss >/dev/null 2>&1; then
      ss -ltnp "sport = :${port}" 2>/dev/null >&2 || true
    fi
    return 1
  fi
}

wait_port() {
  local host="$1"
  local port="$2"
  local label="$3"
  local timeout="${4:-80}"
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

stop_stack() {
  stop_process "${CLIENT_PID}" "official Xray client"
  stop_process "${SERVER_PID}" "rust-xray server"
  CLIENT_PID=""
  SERVER_PID=""
}

cleanup() {
  stop_stack
}
trap cleanup EXIT

build_rust_xray() {
  if [[ "${XHTTP_SKIP_BUILD}" == "1" ]]; then
    echo "Skipping cargo build (XHTTP_SKIP_BUILD=1)"
    return 0
  fi
  (
    cd "${REPO_ROOT}"
    cargo build --release --bin rust-xray --all-features
  )
}

mode_config_value() {
  local mode_key="$1"
  case "${mode_key}" in
    default) printf '' ;;
    auto) printf 'auto' ;;
    auto_download) printf 'auto' ;;
    stream_one) printf 'stream-one' ;;
    packet_up) printf 'packet-up' ;;
    stream_up) printf 'stream-up' ;;
    packet_down) printf 'packet-down' ;;
    *) echo "error: unknown mode key: ${mode_key}" >&2; return 1 ;;
  esac
}

mode_log_label() {
  local mode_key="$1"
  case "${mode_key}" in
    default) printf 'default' ;;
    auto) printf 'auto' ;;
    auto_download) printf 'auto-download' ;;
    stream_one) printf 'stream-one' ;;
    packet_up) printf 'packet-up' ;;
    stream_up) printf 'stream-up' ;;
    packet_down) printf 'packet-down' ;;
    *) printf '%s' "${mode_key}" ;;
  esac
}

is_download_recon_mode() {
  case "$1" in
    packet_up|stream_up|auto_download|packet_down) return 0 ;;
    *) return 1 ;;
  esac
}

is_expected_unsupported_mode() {
  case "$1" in
    packet_down) return 0 ;;
    *) return 1 ;;
  esac
}

write_configs() {
  local mode_key="$1"
  local mode_value
  mode_value="$(mode_config_value "${mode_key}")"
  local label
  label="$(mode_log_label "${mode_key}")"
  local server_config="${XHTTP_WORK_DIR}/server-${label}.json"
  local client_config="${XHTTP_WORK_DIR}/client-${label}.json"

  MODE="${mode_value}" \
  MODE_KEY="${mode_key}" \
  SERVER_MODE="${XHTTP_SERVER_MODE}" \
  SERVER_PORT="${XHTTP_SERVER_PORT}" \
  SOCKS_PORT="${XHTTP_SOCKS_PORT}" \
  HTTP_PORT="${XHTTP_HTTP_PORT}" \
  PUBLIC_KEY="${TEST_PUBLIC_KEY}" \
  SERVER_TEMPLATE="${SERVER_TEMPLATE}" \
  CLIENT_TEMPLATE="${CLIENT_TEMPLATE}" \
  SERVER_OUT="${server_config}" \
  CLIENT_OUT="${client_config}" \
  python3 - <<'PY'
import json
import os
from pathlib import Path

mode = os.environ["MODE"]
mode_key = os.environ.get("MODE_KEY", "")
server_mode = os.environ.get("SERVER_MODE", "")
server = json.loads(Path(os.environ["SERVER_TEMPLATE"]).read_text())
client = json.loads(Path(os.environ["CLIENT_TEMPLATE"]).read_text())

server["inbounds"][0]["port"] = int(os.environ["SERVER_PORT"])
client["inbounds"][0]["port"] = int(os.environ["SOCKS_PORT"])
client["inbounds"][1]["port"] = int(os.environ["HTTP_PORT"])
client["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SERVER_PORT"])
client["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = os.environ["PUBLIC_KEY"]

server_xhttp = server["inbounds"][0]["streamSettings"]["xhttpSettings"]
client_xhttp = client["outbounds"][0]["streamSettings"]["xhttpSettings"]
if mode:
    client_xhttp["mode"] = mode
else:
    client_xhttp.pop("mode", None)
if server_mode:
    server_xhttp["mode"] = server_mode
elif mode:
    server_xhttp["mode"] = mode
else:
    server_xhttp.pop("mode", None)

if mode_key in ("packet_up", "stream_up", "auto_download"):
    packet_up_extra = {
        "scMaxEachPostBytes": 1_000_000,
        "scMaxBufferedPosts": 30,
    }
    server_xhttp["extra"] = packet_up_extra
    client_xhttp["extra"] = packet_up_extra

if mode_key in ("packet_up", "stream_up", "auto_download"):
    vnext = client["outbounds"][0]["settings"]["vnext"][0]
    client_stream = client["outbounds"][0]["streamSettings"]
    download_settings = {
        "address": vnext["address"],
        "port": vnext["port"],
        "network": client_stream["network"],
        "security": client_stream["security"],
        "realitySettings": client_stream["realitySettings"],
        "xhttpSettings": {
            "path": client_xhttp["path"],
            "mode": client_xhttp["mode"],
        },
    }
    client_xhttp["downloadSettings"] = download_settings
    # Xray's SplitHTTPConfig.Build replaces the outer settings with `extra`.
    # Keep downloadSettings inside extra so mode auto sees the actual config.
    client_xhttp.setdefault("extra", {})["downloadSettings"] = download_settings
else:
    server_xhttp.pop("downloadSettings", None)
    client_xhttp.pop("downloadSettings", None)
    client_xhttp.get("extra", {}).pop("downloadSettings", None)

Path(os.environ["SERVER_OUT"]).write_text(json.dumps(server, indent=2) + "\n")
Path(os.environ["CLIENT_OUT"]).write_text(json.dumps(client, indent=2) + "\n")
PY

  printf '%s\n%s\n' "${server_config}" "${client_config}"
}

count_log() {
  local pattern="$1"
  local file="$2"
  python3 "${SMOKE_LOG_HELPER}" count "${file}" "${pattern}" 2>/dev/null || true
}

detect_http_version() {
  local server_log="$1"
  if grep -Eq 'version=HTTP/1\.1|version="HTTP/1\.1"' "${server_log}"; then
    printf 'HTTP/1.1'
  elif grep -Eq 'HTTP/2|PRI \* HTTP/2\.0' "${server_log}"; then
    printf 'HTTP/2'
  else
    printf 'unknown'
  fi
}

classify_failure() {
  local server_log="$1"
  local client_log="$2"
  local curl_exit="$3"
  local http_code="$4"
  local timed_out="$5"

  if [[ "${timed_out}" == "1" ]]; then
    printf 'timeout'
    return
  fi
  if grep -Fq "xhttp download side not implemented" "${server_log}" \
    && grep -Fq "REALITY listener started" "${server_log}"; then
    printf 'unsupported_mode'
    return
  fi
  if grep -Fq "xhttp mode unsupported" "${server_log}" \
    && grep -Fq "REALITY listener started" "${server_log}"; then
    printf 'unsupported_mode'
    return
  fi
  if [[ "${curl_exit}" == "0" && "${http_code}" == "200" ]] \
    && grep -Fq "xhttp request received" "${server_log}" \
    && grep -Fq "VLESS client authenticated" "${server_log}"; then
    printf 'pass'
    return
  fi
  if grep -Fq "not supported in this MVP" "${server_log}" \
    || grep -Fq "xhttp mode unsupported" "${server_log}"; then
    printf 'unsupported_mode'
  elif grep -Fq "failed to load config" "${server_log}" \
    || grep -Fq "failed to load REALITY runtime" "${server_log}"; then
    if grep -Fq "not supported in this MVP" "${server_log}"; then
      printf 'unsupported_mode'
    else
      printf 'config_parse_failure'
    fi
  elif grep -Fq "failed to bind inbound" "${server_log}" \
    || ! grep -Fq "REALITY listener started" "${server_log}"; then
    printf 'server_start_failure'
  elif grep -Fq "failed to start" "${client_log}"; then
    printf 'client_start_failure'
  elif grep -Fq "xhttp path rejected" "${server_log}" \
    || grep -Fq "xhttp method rejected" "${server_log}"; then
    printf 'http_path_mismatch'
  elif grep -Fq "VLESS flow mismatch" "${server_log}" \
    || grep -Fq "unknown vless client id" "${server_log}"; then
    printf 'vless_auth_failure'
  elif grep -Fq "REALITY accepted path failed" "${server_log}" \
    || grep -Fq "REALITY inspect failed" "${server_log}"; then
    printf 'reality_failure'
  elif grep -Fq "xhttp bridge failed" "${server_log}"; then
    printf 'bridge_failure'
  elif [[ "${curl_exit}" != "0" || "${http_code}" != "200" ]]; then
    printf 'curl_failure'
  else
    printf 'curl_failure'
  fi
}

finalize_mode_result() {
  local mode_key="$1"
  local outcome="$2"
  local classification="$3"
  local http_version="${4:-unknown}"

  set_mode_result "${mode_key}" "${outcome}" "${classification}" "${http_version}"

  case "${outcome}" in
    PASS)
      SUPPORTED_PASS=1
      ;;
  esac
}

run_mode_impl() {
  local mode_key="$1"
  local label
  label="$(mode_log_label "${mode_key}")"
  local configs
  configs="$(write_configs "${mode_key}")"
  local server_config client_config
  server_config="$(printf '%s\n' "${configs}" | sed -n '1p')"
  client_config="$(printf '%s\n' "${configs}" | sed -n '2p')"
  local server_log="${XHTTP_WORK_DIR}/server-${label}.log"
  local client_log="${XHTTP_WORK_DIR}/client-${label}.log"
  local curl_socks_log="${XHTTP_WORK_DIR}/curl-socks-${label}.log"
  local curl_http_log="${XHTTP_WORK_DIR}/curl-http-${label}.log"
  local curl_socks_body="${XHTTP_WORK_DIR}/response-socks-${label}.bin"
  local curl_http_body="${XHTTP_WORK_DIR}/response-http-${label}.bin"

  stop_stack
  : >"${server_log}"
  : >"${client_log}"
  : >"${curl_socks_log}"
  : >"${curl_http_log}"

  assert_tcp_port_available "${XHTTP_SERVER_PORT}" "XHTTP server"
  assert_tcp_port_available "${XHTTP_SOCKS_PORT}" "XHTTP SOCKS client"
  assert_tcp_port_available "${XHTTP_HTTP_PORT}" "XHTTP HTTP client"
  RUST_LOG="${XHTTP_RUST_LOG}" "${XHTTP_RUST_XRAY_BIN}" "${server_config}" >"${server_log}" 2>&1 &
  SERVER_PID=$!
  sleep 0.3

  local server_start=PASS
  local timed_out=0
  if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
    server_start=FAIL
  elif ! wait_port 127.0.0.1 "${XHTTP_SERVER_PORT}" "rust-xray xhttp server" 40; then
    server_start=FAIL
    if kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
      timed_out=1
    fi
  fi

  local curl_exit=1
  local http_code="000"
  local curl_http_exit=1
  local http_http_code="000"
  local curl_socks_payload_match="not_requested"
  local curl_http_payload_match="not_requested"
  local request_payload_sha256="not_requested"
  local expected_response_sha256="not_requested"
  local response_socks_sha256="not_requested"
  local response_http_sha256="not_requested"
  local -a request_args
  request_args=(--connect-timeout 10)
  if [[ -n "${XHTTP_REQUEST_PAYLOAD_FILE}" ]]; then
    if [[ ! -f "${XHTTP_REQUEST_PAYLOAD_FILE}" ]]; then
      echo "error: request payload file does not exist: ${XHTTP_REQUEST_PAYLOAD_FILE}" >&2
      return 1
    fi
    request_args+=(--data-binary "@${XHTTP_REQUEST_PAYLOAD_FILE}")
    request_payload_sha256="$(sha256_file "${XHTTP_REQUEST_PAYLOAD_FILE}")"
  fi
  if [[ -n "${XHTTP_EXPECT_RESPONSE_FILE}" ]]; then
    if [[ ! -f "${XHTTP_EXPECT_RESPONSE_FILE}" ]]; then
      echo "error: expected response file does not exist: ${XHTTP_EXPECT_RESPONSE_FILE}" >&2
      return 1
    fi
    expected_response_sha256="$(sha256_file "${XHTTP_EXPECT_RESPONSE_FILE}")"
  fi
  local client_start=SKIP

  if [[ "${server_start}" == "PASS" ]]; then
  "${XHTTP_XRAY_BIN}" run -config "${client_config}" >"${client_log}" 2>&1 &
    CLIENT_PID=$!
    if wait_port 127.0.0.1 "${XHTTP_SOCKS_PORT}" "official xray client SOCKS" 40 \
      && wait_port 127.0.0.1 "${XHTTP_HTTP_PORT}" "official xray client HTTP" 40; then
      client_start=PASS
      set +e
      http_code="$(curl -sS -o "${curl_socks_body}" -w '%{http_code}' -m 30 \
        --noproxy "" \
        -x "socks5h://127.0.0.1:${XHTTP_SOCKS_PORT}" \
        "${request_args[@]}" \
        "${XHTTP_TARGET_URL}" 2>"${curl_socks_log}")"
      curl_exit=$?
      http_http_code="$(curl -sS -o "${curl_http_body}" -w '%{http_code}' -m 30 \
        --noproxy "" \
        -x "http://127.0.0.1:${XHTTP_HTTP_PORT}" \
        "${request_args[@]}" \
        "${XHTTP_TARGET_URL}" 2>"${curl_http_log}")"
      curl_http_exit=$?
      set -e
      if [[ -n "${XHTTP_EXPECT_RESPONSE_FILE}" ]]; then
        [[ -f "${curl_socks_body}" ]] && response_socks_sha256="$(sha256_file "${curl_socks_body}")"
        [[ -f "${curl_http_body}" ]] && response_http_sha256="$(sha256_file "${curl_http_body}")"
        if cmp -s "${XHTTP_EXPECT_RESPONSE_FILE}" "${curl_socks_body}"; then
          curl_socks_payload_match=PASS
        else
          curl_socks_payload_match=FAIL
        fi
        if cmp -s "${XHTTP_EXPECT_RESPONSE_FILE}" "${curl_http_body}"; then
          curl_http_payload_match=PASS
        else
          curl_http_payload_match=FAIL
        fi
      fi
    else
      client_start=FAIL
      if kill -0 "${CLIENT_PID}" >/dev/null 2>&1; then
        timed_out=1
      fi
    fi
  fi

  if [[ "${mode_key}" == "packet_up" ]]; then
    wait_for_packet_up_session_closure "${server_log}" || true
  else
    sleep 0.2
  fi
  stop_stack
  python3 "${SMOKE_LOG_HELPER}" normalize "${server_log}"
  python3 "${SMOKE_LOG_HELPER}" normalize "${client_log}"

  local received bridge_started bridge_completed bridge_failure_log_lines packet_up_request_completed packet_up_session_closed unsupported_mode
  received="$(count_log 'xhttp request received' "${server_log}")"
  bridge_started="$(count_log 'xhttp (bridge|packet-up bridge) started' "${server_log}")"
  bridge_completed="$(count_log 'rust_xray::transport::xhttp::bridge: .*xhttp (bridge|packet-up bridge) completed' "${server_log}")"
  bridge_failure_log_lines="$(count_log 'xhttp (packet-up )?bridge failed' "${server_log}")"
  packet_up_request_completed="$(count_log 'rust_xray::transport::xhttp::packet_up: xhttp packet-up request completed' "${server_log}")"
  packet_up_session_closed="$(count_log 'xhttp session closed session_id=.*reason="bridge_completed"' "${server_log}")"
  unsupported_mode="$(count_log 'xhttp mode unsupported' "${server_log}")"

  XHTTP_REQUEST_RECEIVED=$((XHTTP_REQUEST_RECEIVED + received))
  XHTTP_BRIDGE_STARTED=$((XHTTP_BRIDGE_STARTED + bridge_started))
  XHTTP_BRIDGE_COMPLETED=$((XHTTP_BRIDGE_COMPLETED + bridge_completed))
  XHTTP_BRIDGE_FAILURE_LOG_LINES=$((XHTTP_BRIDGE_FAILURE_LOG_LINES + bridge_failure_log_lines))
  XHTTP_PACKET_UP_REQUEST_COMPLETED=$((XHTTP_PACKET_UP_REQUEST_COMPLETED + packet_up_request_completed))
  XHTTP_PACKET_UP_SESSION_CLOSED=$((XHTTP_PACKET_UP_SESSION_CLOSED + packet_up_session_closed))
  XHTTP_UNSUPPORTED_MODE=$((XHTTP_UNSUPPORTED_MODE + unsupported_mode))

  local observed_version
  observed_version="$(detect_http_version "${server_log}")"
  if [[ "${observed_version}" != "unknown" ]]; then
    HTTP_VERSIONS+=("${observed_version}")
  fi

  local classification
  classification="$(classify_failure "${server_log}" "${client_log}" "${curl_exit}" "${http_code}" "${timed_out}")"

  local forwarding_observed=0
  local bridge_failure_outcomes="PASS"
  if grep -E 'xhttp (packet-up )?bridge failed' "${server_log}" 2>/dev/null \
    | grep -Ev 'reason="write_timeout"|error=REALITY accepted stage Vless failed: freedom connection idle timeout' \
    >/dev/null; then
    bridge_failure_outcomes="FAIL"
  fi
  if [[ "${mode_key}" == "packet_up" ]]; then
    if [[ "${received}" -ge 6 && "${bridge_started}" -ge 2 \
      && "${packet_up_request_completed}" -ge 4 && "${packet_up_session_closed}" -ge 2 \
      && "${bridge_failure_outcomes}" == "PASS" ]]; then
      forwarding_observed=1
    fi
  elif [[ "${received}" -ge 2 && "${bridge_started}" -ge 2 && "${bridge_completed}" -ge 1 ]]; then
    if [[ "${bridge_failure_outcomes}" == "PASS" ]]; then
      forwarding_observed=1
    fi
  fi
  local outcome=FAIL
  if [[ "${classification}" == "unsupported_mode" ]]; then
    outcome=UNSUPPORTED
  elif is_expected_unsupported_mode "${mode_key}" \
    && [[ "${server_start}" == "PASS" ]] \
    && [[ "${bridge_started}" == "0" ]] \
    && [[ "${timed_out}" != "1" ]]; then
    outcome=UNSUPPORTED
    classification="unsupported_mode"
  elif [[ "${curl_exit}" == "0" && "${http_code}" == "200" \
    && "${curl_http_exit}" == "0" && "${http_http_code}" == "200" \
    && "${curl_socks_payload_match}" != "FAIL" \
    && "${curl_http_payload_match}" != "FAIL" \
    && "${forwarding_observed}" == "1" \
    && "${server_start}" == "PASS" && "${client_start}" == "PASS" ]]; then
    outcome=PASS
    CURL_CHECKS_PASSED=$((CURL_CHECKS_PASSED + 2))
  elif [[ "${curl_exit}" == "0" && "${http_code}" == "200" \
    && "${curl_socks_payload_match}" != "FAIL" \
    && "${curl_http_payload_match}" != "FAIL" \
    && "${forwarding_observed}" == "1" \
    && "${server_start}" == "PASS" && "${client_start}" == "PASS" ]]; then
    outcome=PASS
    CURL_CHECKS_PASSED=$((CURL_CHECKS_PASSED + 1))
    CURL_CHECKS_FAILED=$((CURL_CHECKS_FAILED + 1))
  elif [[ "${server_start}" != "PASS" || "${client_start}" == "SKIP" ]]; then
    :
  else
    if [[ "${forwarding_observed}" != "1" ]]; then
      classification="server_bridge_not_observed"
    fi
    CURL_CHECKS_FAILED=$((CURL_CHECKS_FAILED + 2))
  fi

  finalize_mode_result "${mode_key}" "${outcome}" "${classification}" "${observed_version}"

  local packet_up_shapes=""
  if [[ "${mode_key}" == "packet_up" ]]; then
    packet_up_shapes="$(extract_packet_up_shapes "${server_log}")"
    if [[ -n "${packet_up_shapes}" ]]; then
      while IFS= read -r shape_line; do
        [[ -n "${shape_line}" ]] && PACKET_UP_SHAPE_LINES+=("${shape_line}")
      done <<<"${packet_up_shapes}"
    fi
  fi

  if is_download_recon_mode "${mode_key}"; then
    collect_download_recon_from_log "${mode_key}" "${server_log}"
  fi

  {
    echo "[mode ${label}]"
    echo "result: ${outcome}"
    echo "classification: ${classification}"
    echo "server_start: ${server_start}"
    echo "client_start: ${client_start}"
    echo "curl_socks_exit: ${curl_exit}"
    echo "curl_socks_http: ${http_code}"
    echo "curl_http_exit: ${curl_http_exit}"
    echo "curl_http_http: ${http_http_code}"
    echo "curl_socks_payload_match: ${curl_socks_payload_match}"
    echo "curl_http_payload_match: ${curl_http_payload_match}"
    echo "request_payload_sha256: ${request_payload_sha256}"
    echo "expected_response_sha256: ${expected_response_sha256}"
    echo "response_socks_sha256: ${response_socks_sha256}"
    echo "response_http_sha256: ${response_http_sha256}"
    echo "http_version: ${observed_version}"
    echo "xhttp_request_received: ${received}"
    echo "xhttp_bridge_started: ${bridge_started}"
    echo "xhttp_bridge_completed: ${bridge_completed}"
    echo "xhttp_bridge_failure_log_lines: ${bridge_failure_log_lines}"
    echo "post_payload_close_outcomes: ${bridge_failure_outcomes}"
    echo "packet_up_request_completed: ${packet_up_request_completed}"
    echo "packet_up_sessions_closed: ${packet_up_session_closed}"
    echo "xhttp_unsupported_mode: ${unsupported_mode}"
    if [[ "${mode_key}" == "packet_up" ]]; then
      echo "packet_up_observed_request_shapes:"
      if [[ -n "${packet_up_shapes}" ]]; then
        printf '%s\n' "${packet_up_shapes}"
      else
        echo "(none captured)"
      fi
    fi
    echo
    if [[ "${outcome}" != "PASS" ]]; then
      echo "[mode_${label} server.log tail]"
      tail -50 "${server_log}" || true
      echo
      echo "[mode_${label} client.log tail]"
      tail -50 "${client_log}" || true
      echo
    fi
  } >>"${XHTTP_REPORT_PATH}"

  echo "mode ${label}: ${outcome} classification=${classification} socks=${http_code} http=${http_http_code} version=${observed_version}"
}

run_mode() {
  local mode_key="$1"
  local label
  label="$(mode_log_label "${mode_key}")"
  local mode_started
  mode_started="$(date +%s)"

  run_mode_impl "${mode_key}"

  local mode_elapsed=$(( $(date +%s) - mode_started ))
  if (( mode_elapsed > XHTTP_MODE_TIMEOUT )); then
    echo "mode ${label}: FAIL classification=timeout (mode exceeded ${XHTTP_MODE_TIMEOUT}s)" >&2
    set_mode_result "${mode_key}" FAIL timeout
    CURL_CHECKS_FAILED=$((CURL_CHECKS_FAILED + 2))
    {
      echo "[mode ${label} timeout]"
      echo "result: FAIL"
      echo "classification: timeout"
      echo
    } >>"${XHTTP_REPORT_PATH}"
  fi
}

write_download_recon_summary() {
  XHTTP_WORK_DIR="${XHTTP_WORK_DIR}" python3 - <<'PY'
import glob
import os
import re
from pathlib import Path

work = Path(os.environ["XHTTP_WORK_DIR"])
lines = []
for path in sorted(glob.glob(str(work / "server-*.log"))):
    for line in Path(path).read_text(errors="replace").splitlines():
        if "xhttp download reconnaissance" in line:
            lines.append(line.strip())

def field(name: str, default: str = "(unknown)") -> str:
    if not lines:
        return default
    pattern = re.compile(rf"(?:^|\s){re.escape(name)}=(\S+)")
    for line in reversed(lines):
        match = pattern.search(line)
        if match:
            value = match.group(1)
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            return value
    return default

def field_list(name: str) -> str:
    if not lines:
        return "(none)"
    pattern = re.compile(rf"{re.escape(name)}=\[(.*?)\]")
    for line in reversed(lines):
        match = pattern.search(line)
        if match:
            return match.group(1)
    return "(none)"

observed = "yes" if lines else "no"
print("[xhttp download reconnaissance]")
print(f"download_request_observed: {observed}")
print(f"download_method: {field('method', '(none)')}")
print(f"download_path: {field('path', '(none)')}")
print(f"download_query_keys: {field_list('query_keys')}")
print(f"download_header_names: {field_list('header_names')}")
print(f"session_id_source: {field('session_id_source', '(none)')}")
print(f"http_version: {field('version', '(none)')}")
print(f"requires_h2: {field('requires_h2', '(unknown)')}")
if lines:
    print("download_recon_log_lines:")
    for line in lines:
        print(line)
else:
    print("download_recon_log_lines: (none captured)")
PY
}

H1_CHUNKED_UNIT_SMOKE=unknown

run_h1_chunked_unit_smoke() {
  local log="${XHTTP_WORK_DIR}/h1-chunked-unit-smoke.log"
  local -a tests=(
    transport::xhttp::transport::tests::packet_up_http1_chunked_upload_accepted
    transport::xhttp::transport::tests::packet_up_http1_malformed_chunked_upload_rejected
    transport::xhttp::transport::tests::packet_up_http1_chunked_early_eof_rejected_and_session_reusable
    transport::xhttp::transport::tests::packet_up_http1_oversized_chunked_upload_rejected
    transport::xhttp::transport::tests::packet_up_http1_chunked_buffered_posts_limit_enforced
  )
  echo "[h1 chunked upload unit smoke]" >>"${XHTTP_REPORT_PATH}"
  : >"${log}"
  local test_name failed=0
  for test_name in "${tests[@]}"; do
    if ! (
      cd "${REPO_ROOT}"
      cargo test --lib "${test_name}" -- --exact --quiet
    ) >>"${log}" 2>&1; then
      failed=1
      break
    fi
  done
  if [[ "${failed}" == "0" ]]; then
    H1_CHUNKED_UNIT_SMOKE=PASS
    echo "h1_chunked_upload_unit_smoke: PASS" >>"${XHTTP_REPORT_PATH}"
    echo "official_xray_h1_origin_interop: NOT_VERIFIED" >>"${XHTTP_REPORT_PATH}"
  else
    H1_CHUNKED_UNIT_SMOKE=FAIL
    echo "h1_chunked_upload_unit_smoke: FAIL" >>"${XHTTP_REPORT_PATH}"
    echo "[h1 chunked upload unit smoke log]" >>"${XHTTP_REPORT_PATH}"
    tail -40 "${log}" >>"${XHTTP_REPORT_PATH}" || true
  fi
  echo >>"${XHTTP_REPORT_PATH}"
}

write_summary() {
  local versions=""
  if ((${#HTTP_VERSIONS[@]} > 0)); then
    versions="$(printf '%s\n' "${HTTP_VERSIONS[@]}" | sort -u | paste -sd, -)"
  else
    versions="none"
  fi

  {
    echo
    echo "[xhttp summary]"
    echo "mode_default: $(mode_result default)"
    echo "mode_auto: $(mode_result auto)"
    echo "mode_stream_one: $(mode_result stream_one)"
    echo "mode_packet_up: $(mode_result packet_up)"
    echo "mode_stream_up: $(mode_result stream_up)"
    echo "mode_auto_download: $(mode_result auto_download)"
    echo "mode_packet_down: $(mode_result packet_down)"
    echo "curl_checks_passed: ${CURL_CHECKS_PASSED}"
    echo "curl_checks_failed: ${CURL_CHECKS_FAILED}"
    echo "http_version_observed: ${versions}"
    echo "xhttp_request_received: ${XHTTP_REQUEST_RECEIVED}"
    echo "xhttp_bridge_started: ${XHTTP_BRIDGE_STARTED}"
    echo "xhttp_bridge_completed: ${XHTTP_BRIDGE_COMPLETED}"
    echo "packet_up_request_completed: ${XHTTP_PACKET_UP_REQUEST_COMPLETED}"
    echo "packet_up_sessions_closed: ${XHTTP_PACKET_UP_SESSION_CLOSED}"
    echo "xhttp_bridge_failure_log_lines: ${XHTTP_BRIDGE_FAILURE_LOG_LINES}"
    echo "xhttp_unsupported_mode: ${XHTTP_UNSUPPORTED_MODE}"
    echo "h1_chunked_upload_unit_smoke: ${H1_CHUNKED_UNIT_SMOKE}"
    echo "official_xray_h1_origin_interop: NOT_VERIFIED"
    echo
    echo "[packet-up diagnostics]"
    if ((${#PACKET_UP_SHAPE_LINES[@]} > 0)); then
      printf '%s\n' "${PACKET_UP_SHAPE_LINES[@]}"
    else
      echo "packet_up_observed_request_shapes: (none captured)"
    fi
    echo
    write_download_recon_summary
    echo
    echo "[failure classifications]"
    echo "mode_default: $(mode_classification default)"
    echo "mode_auto: $(mode_classification auto)"
    echo "mode_stream_one: $(mode_classification stream_one)"
    echo "mode_packet_up: $(mode_classification packet_up)"
    echo "mode_stream_up: $(mode_classification stream_up)"
    echo "mode_auto_download: $(mode_classification auto_download)"
    echo "mode_packet_down: $(mode_classification packet_down)"
    echo
    echo "known classifications:"
    echo "- config_parse_failure"
    echo "- server_start_failure"
    echo "- client_start_failure"
    echo "- reality_failure"
    echo "- http_path_mismatch"
    echo "- unsupported_mode"
    echo "- server_bridge_not_observed"
    echo "- vless_auth_failure"
    echo "- bridge_failure"
    echo "- curl_failure"
    echo "- timeout"
    echo
    echo "server_logs: ${XHTTP_WORK_DIR}/server-*.log"
    echo "client_logs: ${XHTTP_WORK_DIR}/client-*.log"
  } >>"${XHTTP_REPORT_PATH}"
}

assert_acceptance() {
  local failures=0

  local -a required_modes
  if [[ "${XHTTP_ONLY_MODE}" == "server_auto_packet_up" ]]; then
    required_modes=(packet_up)
  elif [[ "${XHTTP_ONLY_MODE}" == "all" ]]; then
    required_modes=(default auto stream_one packet_up auto_download stream_up)
  else
    required_modes=("${XHTTP_ONLY_MODE}")
  fi
  for required_mode in "${required_modes[@]}"; do
    if [[ "$(mode_result "${required_mode}")" != "PASS" ]]; then
      echo "acceptance failed: mode_${required_mode} must PASS" >&2
      failures=1
    fi
  done

  if [[ "${XHTTP_ONLY_MODE}" == "all" || "${XHTTP_ONLY_MODE}" == "packet_down" ]]; then
    for unsupported_mode in packet_down; do
      case "$(mode_result "${unsupported_mode}")" in
        PASS|UNSUPPORTED) ;;
        *)
          echo "acceptance failed: mode_${unsupported_mode} must be PASS or UNSUPPORTED, got $(mode_result "${unsupported_mode}")" >&2
          failures=1
          ;;
      esac
      if [[ "$(mode_classification "${unsupported_mode}" '')" == "timeout" ]]; then
        echo "acceptance failed: mode_${unsupported_mode} hung (timeout)" >&2
        failures=1
      fi
    done
  fi

  if [[ ! -f "${XHTTP_REPORT_PATH}" ]]; then
    echo "acceptance failed: report.txt missing" >&2
    failures=1
  fi

  if [[ "${XHTTP_ONLY_MODE}" == "all" && "${H1_CHUNKED_UNIT_SMOKE}" != "PASS" ]]; then
    echo "acceptance failed: h1_chunked_upload_unit_smoke must PASS" >&2
    failures=1
  fi

  return "${failures}"
}

init_xhttp_ports() {
  SMOKE_SERVER_PORT="${XHTTP_SERVER_PORT}"
  SMOKE_SOCKS_PORT="${XHTTP_SOCKS_PORT}"
  smoke_init_standard_ports "live-xhttp-smoke"
  XHTTP_SERVER_PORT="${SMOKE_SERVER_PORT}"
  XHTTP_SOCKS_PORT="${SMOKE_SOCKS_PORT}"
  smoke_resolve_listen_port XHTTP_HTTP_PORT "live-xhttp-smoke"
  export XHTTP_SERVER_PORT XHTTP_SOCKS_PORT XHTTP_HTTP_PORT
}

main() {
  require_command cargo
  require_command "${XHTTP_XRAY_BIN}"
  require_command curl
  require_command python3
  mkdir -p "${XHTTP_WORK_DIR}"
  init_xhttp_ports
  : >"${XHTTP_REPORT_PATH}"
  : >"${XHTTP_PROCESS_STATUS_PATH}"

  build_rust_xray
  if [[ ! -x "${XHTTP_RUST_XRAY_BIN}" ]]; then
    echo "error: rust-xray binary missing or not executable: ${XHTTP_RUST_XRAY_BIN}" >&2
    exit 1
  fi
  XHTTP_RUST_XRAY_BIN="$(cd "$(dirname "${XHTTP_RUST_XRAY_BIN}")" && pwd)/$(basename "${XHTTP_RUST_XRAY_BIN}")"
  echo "rust-xray binary: ${XHTTP_RUST_XRAY_BIN}"
  echo "rust-xray sha256: $(sha256_file "${XHTTP_RUST_XRAY_BIN}")"

  {
    echo "rust-xray live XHTTP smoke report"
    echo "generated_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "target_url: ${XHTTP_TARGET_URL}"
    echo "request_payload_file: ${XHTTP_REQUEST_PAYLOAD_FILE:-unset}"
    echo "expected_response_file: ${XHTTP_EXPECT_RESPONSE_FILE:-unset}"
    echo "server_port: ${XHTTP_SERVER_PORT}"
    echo "socks_port: ${XHTTP_SOCKS_PORT}"
    echo "http_port: ${XHTTP_HTTP_PORT}"
    echo "mode_timeout_sec: ${XHTTP_MODE_TIMEOUT}"
    echo "process_status_log: ${XHTTP_PROCESS_STATUS_PATH}"
    echo
  } >>"${XHTTP_REPORT_PATH}"

  if [[ "${XHTTP_ONLY_MODE}" == "all" ]]; then
    run_mode default
    run_mode auto
    run_mode stream_one
    run_mode packet_up
    run_mode stream_up
    run_mode auto_download
    run_mode packet_down
    run_h1_chunked_unit_smoke
  elif [[ "${XHTTP_ONLY_MODE}" == "server_auto_packet_up" ]]; then
    XHTTP_SERVER_MODE=auto
    run_mode packet_up
  else
    case "${XHTTP_ONLY_MODE}" in
      default|auto|stream_one|packet_up|stream_up|auto_download|packet_down)
        run_mode "${XHTTP_ONLY_MODE}"
        ;;
      *) echo "error: unknown XHTTP_ONLY_MODE=${XHTTP_ONLY_MODE}" >&2; exit 2 ;;
    esac
  fi

  write_summary
  cat "${XHTTP_REPORT_PATH}"

  if ! assert_acceptance; then
    echo "live XHTTP smoke failed; report written to ${XHTTP_REPORT_PATH}" >&2
    return 1
  fi
  echo "live XHTTP smoke passed; report written to ${XHTTP_REPORT_PATH}"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
