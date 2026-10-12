#!/usr/bin/env bash
# Upstream Xray bridge (RequestCommandRvs) ↔ rust-xray REALITY portal live smoke.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

SMOKE_WORK_DIR="${SMOKE_WORK_DIR:-/tmp/rust-xray-live-vless-reverse-smoke-$$}"
SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-0}"
SMOKE_RUST_XRAY_BIN="${SMOKE_RUST_XRAY_BIN:-${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}}"
XRAY_BIN="${SMOKE_XRAY_BIN:-${XRAY_BIN:-xray}}"
ECHO_PORT="${ECHO_PORT:-}"
SMOKE_FAILED=0

PORTAL_FIXTURE="${SCRIPT_DIR}/rust-xray-portal.fixture.json"
BRIDGE_FIXTURE="${SCRIPT_DIR}/xray-bridge.fixture.json"
CLIENT_FIXTURE="${SCRIPT_DIR}/xray-forward-client.fixture.json"
PORTAL_CONFIG="${SMOKE_WORK_DIR}/portal.json"
BRIDGE_CONFIG="${SMOKE_WORK_DIR}/bridge.json"
CLIENT_CONFIG="${SMOKE_WORK_DIR}/forward-client.json"
BRIDGE_LOG="${SMOKE_WORK_DIR}/bridge.log"
ECHO_LOG="${SMOKE_WORK_DIR}/echo.log"
PROBE_PAYLOAD="reverse-smoke-payload"

cleanup() {
  smoke_stop_process "${BRIDGE_PID:-}"
  smoke_stop_process "${CLIENT_PID:-}"
  smoke_stop_process "${ECHO_PID:-}"
  smoke_stop_stack
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID:-}"
}
trap cleanup EXIT INT TERM

materialize_bridge_client() {
  python3 - "${BRIDGE_FIXTURE}" "${BRIDGE_CONFIG}" "${SMOKE_SERVER_PORT}" \
    "${CLIENT_FIXTURE}" "${CLIENT_CONFIG}" "${SMOKE_SERVER_PORT}" "${SMOKE_SOCKS_PORT}" <<'PY'
import json, sys
from pathlib import Path
bridge_src, bridge_dst, portal_port, client_src, client_dst, client_port, socks_port = sys.argv[1:]
bridge = json.loads(Path(bridge_src).read_text())
bridge["outbounds"][0]["settings"]["port"] = int(portal_port)
Path(bridge_dst).write_text(json.dumps(bridge, indent=2))
client = json.loads(Path(client_src).read_text())
client["inbounds"][0]["port"] = int(socks_port)
client["outbounds"][0]["settings"]["vnext"][0]["port"] = int(client_port)
Path(client_dst).write_text(json.dumps(client, indent=2))
PY
}

main() {
  if ! command -v "${XRAY_BIN}" >/dev/null 2>&1; then
    echo "SKIP ENVIRONMENT: Xray client unavailable (${XRAY_BIN})"
    exit 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP ENVIRONMENT: curl unavailable"
    exit 0
  fi

  if [[ "${SMOKE_SKIP_BUILD}" != "1" ]]; then
    (cd "${REPO_ROOT}" && cargo build --release --bin rust-xray --all-features)
  fi
  if [[ ! -x "${SMOKE_RUST_XRAY_BIN}" ]]; then
    echo "FAIL: rust-xray binary missing: ${SMOKE_RUST_XRAY_BIN}" >&2
    exit 1
  fi

  mkdir -p "${SMOKE_WORK_DIR}"
  SMOKE_SERVER_LOG="${SMOKE_WORK_DIR}/portal.log"
  SMOKE_CLIENT_LOG="${SMOKE_WORK_DIR}/forward-client.log"
  smoke_init_standard_ports "live-vless-reverse"
  ECHO_PORT="${ECHO_PORT:-$((SMOKE_SERVER_PORT + 700))}"

  python3 "${SCRIPT_DIR}/tcp-echo-server.py" "${ECHO_PORT}" >"${ECHO_LOG}" 2>&1 &
  ECHO_PID=$!
  smoke_wait_port 127.0.0.1 "${ECHO_PORT}" "tcp echo" 10

  echo "Starting local REALITY target..."
  smoke_start_reality_target full

  smoke_materialize_server_config "${PORTAL_FIXTURE}" "${PORTAL_CONFIG}"
  smoke_stop_process "${SMOKE_SERVER_PID:-}"
  smoke_assert_port_available 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray portal"
  : >>"${SMOKE_SERVER_LOG}"
  RUST_LOG="${SMOKE_RUST_LOG:-rust_xray=info}" \
    "${SMOKE_RUST_XRAY_BIN}" "${PORTAL_CONFIG}" >>"${SMOKE_SERVER_LOG}" 2>&1 &
  SMOKE_SERVER_PID=$!
  sleep 1
  if ! kill -0 "${SMOKE_SERVER_PID}" >/dev/null 2>&1; then
    echo "error: rust-xray portal exited during startup" >&2
    tail -30 "${SMOKE_SERVER_LOG}" >&2 || true
    exit 1
  fi
  smoke_wait_port 127.0.0.1 "${SMOKE_SERVER_PORT}" "rust-xray portal" 40

  materialize_bridge_client
  : >>"${BRIDGE_LOG}"
  "${XRAY_BIN}" run -config "${BRIDGE_CONFIG}" >>"${BRIDGE_LOG}" 2>&1 &
  BRIDGE_PID=$!
  sleep 2
  if ! kill -0 "${BRIDGE_PID}" >/dev/null 2>&1; then
    echo "error: Xray bridge exited during startup" >&2
    tail -30 "${BRIDGE_LOG}" >&2 || true
    exit 1
  fi
  sleep 8

  smoke_start_client "${CLIENT_CONFIG}"

  echo "portal=${SMOKE_SERVER_PORT} socks=${SMOKE_SOCKS_PORT} echo=${ECHO_PORT}"

  response="$(
    python3 "${SCRIPT_DIR}/reverse-socks-probe.py" \
      "127.0.0.1" "${SMOKE_SOCKS_PORT}" "127.0.0.1" "${ECHO_PORT}" \
      "${PROBE_PAYLOAD}" || true
  )"

  if [[ "${response}" == "${PROBE_PAYLOAD}" ]]; then
    echo "PASS: Xray bridge Rvs parent + rust-xray portal child roundtrip"
  else
    echo "FAIL: reverse tunnel roundtrip did not echo payload (got: ${response})" >&2
    echo "--- portal log tail ---" >&2
    tail -n 40 "${SMOKE_SERVER_LOG}" >&2 || true
    echo "--- bridge log tail ---" >&2
    tail -n 40 "${BRIDGE_LOG}" >&2 || true
    echo "--- forward client log tail ---" >&2
    tail -n 40 "${SMOKE_CLIENT_LOG}" >&2 || true
    SMOKE_FAILED=1
  fi

  if [[ "${SMOKE_FAILED}" != "0" ]]; then
    exit 1
  fi
}

main "$@"
