#!/usr/bin/env bash
# Canonical, serial live-smoke orchestrator. Compatible with macOS Bash 3.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-0}"
SMOKE_KEEP_TMP="${SMOKE_KEEP_TMP:-0}"
SMOKE_VERBOSE="${SMOKE_VERBOSE:-0}"
SMOKE_TIMEOUT="${SMOKE_TIMEOUT:-900}"
PYTHONDONTWRITEBYTECODE=1
export PYTHONDONTWRITEBYTECODE
RUST_XRAY_BIN="${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}"
XRAY_BIN="${XRAY_BIN:-xray}"
SMOKE_ROOT_DIR="${SMOKE_ROOT_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/rust-xray-live-smoke.XXXXXX")}"
SUMMARY_JSON="${SMOKE_SUMMARY_JSON:-${SMOKE_ROOT_DIR}/summary.json}"
SMOKE_STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT:-}"
SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT:-}"

SUITE_NAMES=()
SUITE_RESULTS=()
SUITE_REASONS=()
OWNED_CHILD_PID=""
CANONICAL_FIXTURE_PID=""
CANONICAL_FIXTURE_PORT=""
SMOKE_ENVIRONMENT_READY=1
SMOKE_SUITE_FAIL=0

sha256() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    printf 'unavailable'
  fi
}

stop_owned_child() {
  local pid="${OWNED_CHILD_PID:-}"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" >/dev/null 2>&1; then
    kill "${pid}" >/dev/null 2>&1 || true
    local waited=0
    while kill -0 "${pid}" >/dev/null 2>&1 && [[ "${waited}" -lt 50 ]]; do
      sleep 0.1
      waited=$((waited + 1))
    done
    if kill -0 "${pid}" >/dev/null 2>&1; then
      kill -9 "${pid}" >/dev/null 2>&1 || true
    fi
    wait "${pid}" 2>/dev/null || true
  fi
  OWNED_CHILD_PID=""
}

stop_canonical_fixture() {
  if [[ -n "${CANONICAL_FIXTURE_PID}" ]]; then
    local signal="none"
    local wait_status=0
    if kill -0 "${CANONICAL_FIXTURE_PID}" >/dev/null 2>&1; then
      kill -TERM "${CANONICAL_FIXTURE_PID}" >/dev/null 2>&1 || true
      signal="TERM"
    fi
    if wait "${CANONICAL_FIXTURE_PID}" 2>/dev/null; then
      wait_status=0
    else
      wait_status=$?
    fi
    printf 'canonical-fixture pid=%s signal=%s wait_status=%s port=%s\n' \
      "${CANONICAL_FIXTURE_PID}" "${signal}" "${wait_status}" \
      "${CANONICAL_FIXTURE_PORT}" >>"${SMOKE_ROOT_DIR}/fixture-process-status.log"
    if [[ "${signal}" != "TERM" || "${wait_status}" -ne 143 ]]; then
      echo "error: canonical fixture termination status was not intentional TERM/143" >&2
      SMOKE_SUITE_FAIL=1
    fi
    if python3 - "${CANONICAL_FIXTURE_PORT}" >>"${SMOKE_ROOT_DIR}/fixture-process-status.log" 2>&1 <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
except OSError as exc:
    print(f"fixture-port-rebind=FAIL error={exc}")
    raise SystemExit(1)
else:
    print("fixture-port-rebind=PASS")
finally:
    sock.close()
PY
    then
      :
    else
      SMOKE_SUITE_FAIL=1
    fi
    CANONICAL_FIXTURE_PID=""
  fi
}

cleanup() {
  stop_owned_child
  stop_canonical_fixture
  if [[ "${SMOKE_KEEP_TMP}" == "1" || "${SMOKE_VERBOSE}" == "1" ]]; then
    echo "live-smoke artifacts preserved: ${SMOKE_ROOT_DIR} (SMOKE_KEEP_TMP=${SMOKE_KEEP_TMP}, SMOKE_VERBOSE=${SMOKE_VERBOSE})"
  elif [[ "${SMOKE_SUITE_FAIL}" != "0" ]]; then
    echo "live-smoke artifacts preserved after suite failure: ${SMOKE_ROOT_DIR}"
  else
    rm -rf "${SMOKE_ROOT_DIR}"
  fi
}
trap cleanup EXIT INT TERM

start_canonical_fixture() {
  local payload_path="${SMOKE_ROOT_DIR}/xhttp-request-payload.bin"
  local attempt
  python3 "${SCRIPT_DIR}/local_fixture_server.py" \
    --port 0 --xhttp-payload-path "${payload_path}" \
    >"${SMOKE_ROOT_DIR}/fixture-server.log" 2>&1 &
  CANONICAL_FIXTURE_PID=$!
  for ((attempt = 0; attempt < 100; attempt++)); do
    if grep -Fq 'canonical-fixture listening host=127.0.0.1 port=' \
      "${SMOKE_ROOT_DIR}/fixture-server.log"; then
      break
    fi
    if ! kill -0 "${CANONICAL_FIXTURE_PID}" >/dev/null 2>&1; then
      echo "error: canonical local fixture server exited during startup" >&2
      cat "${SMOKE_ROOT_DIR}/fixture-server.log" >&2 || true
      return 1
    fi
    sleep 0.1
  done
  CANONICAL_FIXTURE_PORT="$(sed -n 's/.* port=\([0-9][0-9]*\)$/\1/p' \
    "${SMOKE_ROOT_DIR}/fixture-server.log" | head -n 1)"
  if [[ -z "${CANONICAL_FIXTURE_PORT}" ]]; then
    echo "error: canonical local fixture server did not publish its port" >&2
    return 1
  fi
  SMOKE_QUICK_URL="http://127.0.0.1:${CANONICAL_FIXTURE_PORT}/quick"
  SMOKE_DOWNLOAD_10MB_URL="http://127.0.0.1:${CANONICAL_FIXTURE_PORT}/download-10mb"
  SMOKE_DOWNLOAD_100MB_URL="http://127.0.0.1:${CANONICAL_FIXTURE_PORT}/download-100mb"
  XHTTP_TARGET_URL="http://127.0.0.1:${CANONICAL_FIXTURE_PORT}/echo"
  XHTTP_REQUEST_PAYLOAD_FILE="${payload_path}"
  XHTTP_EXPECT_RESPONSE_FILE="${payload_path}"
  export SMOKE_QUICK_URL SMOKE_DOWNLOAD_10MB_URL SMOKE_DOWNLOAD_100MB_URL
  export XHTTP_TARGET_URL XHTTP_REQUEST_PAYLOAD_FILE XHTTP_EXPECT_RESPONSE_FILE
  if [[ -z "${SMOKE_LOCAL_DNS_PORT:-}" ]]; then
    SMOKE_LOCAL_DNS_PORT="$(python3 - <<'PY'
import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
    )"
  fi
  export SMOKE_LOCAL_DNS_PORT
  UDP_ECHO_PORT="${UDP_ECHO_PORT:-$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
  )}"
  UDP_MULTI_PORT="${UDP_MULTI_PORT:-$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
  )}"
  UDP_DNS_PORT="${UDP_DNS_PORT:-$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
  )}"
  UDP_STUN_PORT="${UDP_STUN_PORT:-$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
  )}"
  UDP_BLOCK_PORT="${UDP_BLOCK_PORT:-$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
  )}"
  UDP_API_PORT="${UDP_API_PORT:-$(smoke_pick_ephemeral_port)}"
  export UDP_ECHO_PORT UDP_MULTI_PORT UDP_DNS_PORT UDP_STUN_PORT UDP_BLOCK_PORT UDP_API_PORT
  printf 'canonical UDP ports: echo=%s multi=%s dns=%s stun=%s block=%s api=%s\n' \
    "${UDP_ECHO_PORT}" "${UDP_MULTI_PORT}" "${UDP_DNS_PORT}" \
    "${UDP_STUN_PORT}" "${UDP_BLOCK_PORT}" "${UDP_API_PORT}"
  echo "canonical local fixture: http://127.0.0.1:${CANONICAL_FIXTURE_PORT}"
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "SKIP ENVIRONMENT: required command missing: $1" >&2
    return 1
  fi
}

build_once() {
  if [[ "${SMOKE_SKIP_BUILD}" == "1" ]]; then
    echo "BUILD SKIPPED (SMOKE_SKIP_BUILD=1)"
  else
    (cd "${REPO_ROOT}" && cargo build --release --bin rust-xray)
  fi
  if [[ ! -x "${RUST_XRAY_BIN}" ]]; then
    echo "error: rust-xray binary missing or not executable: ${RUST_XRAY_BIN}" >&2
    exit 1
  fi
  RUST_XRAY_BIN="$(cd "$(dirname "${RUST_XRAY_BIN}")" && pwd)/$(basename "${RUST_XRAY_BIN}")"
  echo "git HEAD: $(git -C "${REPO_ROOT}" rev-parse HEAD)"
  echo "rust-xray binary: ${RUST_XRAY_BIN}"
  echo "rust-xray sha256: $(sha256 "${RUST_XRAY_BIN}")"
  if command -v "${XRAY_BIN}" >/dev/null 2>&1; then
    echo "xray client: $(command -v "${XRAY_BIN}")"
    "${XRAY_BIN}" version 2>/dev/null | head -1 || true
  else
    echo "xray client: unavailable (${XRAY_BIN})"
    SMOKE_ENVIRONMENT_READY=0
  fi
}

skip_suite_environment() {
  local name="$1"
  SUITE_NAMES+=("${name}")
  SUITE_RESULTS+=("SKIP_ENVIRONMENT")
  SUITE_REASONS+=("required Xray client unavailable: ${XRAY_BIN}")
  echo "=== SKIP ENVIRONMENT: ${name}; Xray client unavailable ==="
}

sanitize_suite_artifacts() {
  local work_dir="$1"
  python3 - "${work_dir}" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
config_prefixes = ("client", "server", "rust-xray", "xray-client", "runtime-server", "reject")
config_paths = []
secrets = set()

def collect(value):
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = key.lower().replace("_", "")
            if normalized in {"id", "encryption", "privatekey", "password", "secret", "authkey"}:
                if isinstance(child, str) and len(child) >= 8:
                    secrets.add(child)
            collect(child)
    elif isinstance(value, list):
        for child in value:
            collect(child)

for path in root.rglob("*.json"):
    if path.name.lower().startswith(config_prefixes):
        try:
            collect(json.loads(path.read_text()))
            config_paths.append(path)
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise SystemExit(f"unable to sanitize generated config: {path}")

redacted = 0
for path in root.rglob("*"):
    if not path.is_file() or path.suffix not in {".log", ".txt", ".report"}:
        continue
    try:
        content = path.read_text()
    except UnicodeError:
        continue
    for secret in sorted(secrets, key=len, reverse=True):
        if secret in content:
            redacted += content.count(secret)
            content = content.replace(secret, "[REDACTED_FIXTURE_CREDENTIAL]")
    path.write_text(content)

for path in config_paths:
    path.unlink()
(root / "key-material-removal.txt").write_text("generated PEM/key files removed after suite shutdown\n")
key_material = [
    path for path in root.rglob("*")
    if path.is_file() and path.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}
]
for path in key_material:
    path.unlink()
(root / "sanitization-summary.txt").write_text(
    f"generated_configs_removed={len(config_paths)} sensitive_log_values_redacted={redacted} "
    f"generated_key_files_removed={len(key_material)}\n"
)
print(
    f"sanitized generated_configs_removed={len(config_paths)} "
    f"sensitive_log_values_redacted={redacted} generated_key_files_removed={len(key_material)}"
)
PY
}

run_suite() {
  local name="$1"
  local command_path="$2"
  local work_dir="${SMOKE_ROOT_DIR}/${name}"
  local suite_work_dir="${work_dir}"
  local log_path="${work_dir}/suite.log"
  if [[ "${name}" == "vless-encryption-0rtt" || "${name}" == "vless-encryption-0rtt-random" ]]; then
    suite_work_dir="${work_dir}/case"
  fi
  mkdir -p "${work_dir}"
  echo "=== suite: ${name} ==="
  echo "suite ${name} rust-xray: ${RUST_XRAY_BIN}"
  echo "suite ${name} rust-xray sha256: $(sha256 "${RUST_XRAY_BIN}")"
  if [[ "${name}" == "vless-encryption-0rtt-random" ]]; then
    SMOKE_ENC_0RTT_MODE=random \
    SMOKE_ENC_0RTT_COMMAND=tcp \
    SMOKE_ENC_0RTT_FLOW=empty \
    SMOKE_SKIP_BUILD=1 \
    SMOKE_TIMEOUT="${SMOKE_TIMEOUT}" \
    SMOKE_ENC_0RTT_WORK_DIR="${suite_work_dir}" \
    SMOKE_WORK_DIR="${suite_work_dir}" \
    SMOKE_RUST_XRAY_BIN="${RUST_XRAY_BIN}" \
    RUST_XRAY_BIN="${RUST_XRAY_BIN}" \
    SMOKE_XRAY_BIN="${XRAY_BIN}" \
    XRAY_BIN="${XRAY_BIN}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    XHTTP_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    XHTTP_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    bash "${command_path}" >"${log_path}" 2>&1 &
  else
    SMOKE_SKIP_BUILD=1 \
    SMOKE_TIMEOUT="${SMOKE_TIMEOUT}" \
    SMOKE_ENC_0RTT_WORK_DIR="${suite_work_dir}" \
    SMOKE_WORK_DIR="${suite_work_dir}" \
    SMOKE_RUST_XRAY_BIN="${RUST_XRAY_BIN}" \
    RUST_XRAY_BIN="${RUST_XRAY_BIN}" \
    SMOKE_XRAY_BIN="${XRAY_BIN}" \
    XRAY_BIN="${XRAY_BIN}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    XHTTP_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    XHTTP_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    bash "${command_path}" >"${log_path}" 2>&1 &
  fi
  OWNED_CHILD_PID=$!
  local suite_pid="${OWNED_CHILD_PID}"
  printf 'suite_runner_start suite=%s pid=%s\n' "${name}" "${suite_pid}" \
    >>"${SMOKE_ROOT_DIR}/process-status.log"
  local rc=0
  wait "${suite_pid}" || rc=$?
  printf 'suite_runner_wait suite=%s pid=%s wait_status=%s\n' \
    "${name}" "${suite_pid}" "${rc}" >>"${SMOKE_ROOT_DIR}/process-status.log"
  OWNED_CHILD_PID=""
  if ! sanitize_suite_artifacts "${work_dir}"; then
    rc=1
    SMOKE_SUITE_FAIL=1
  fi
  if [[ "${SMOKE_VERBOSE}" == "1" ]]; then
    cat "${log_path}"
  fi
  SUITE_NAMES+=("${name}")
  if [[ "${rc}" -eq 0 ]]; then
    SUITE_RESULTS+=("PASS")
    SUITE_REASONS+=("")
    echo "=== PASS: ${name} ==="
  elif grep -Rqs "REALITY accepted stage DestConnect failed: failed to lookup address information" "${work_dir}"; then
    SUITE_RESULTS+=("SKIP_ENVIRONMENT")
    SUITE_REASONS+=("external REALITY target DNS resolution unavailable; log=${log_path}")
    echo "=== SKIP ENVIRONMENT: ${name}; external REALITY target DNS resolution unavailable ==="
  else
    SUITE_RESULTS+=("FAIL")
    SUITE_REASONS+=("log=${log_path}")
    SMOKE_SUITE_FAIL=1
    echo "=== FAIL: ${name}; last log lines ===" >&2
    tail -n 40 "${log_path}" >&2 || true
  fi
}

write_summary() {
  local pass=0 fail=0 skip_env=0 skip_unsupported=0 index status
  echo
  printf '%-20s %5s %5s %9s %16s\n' "SUITE" "PASS" "FAIL" "SKIP_ENV" "SKIP_UNSUPPORTED"
  for ((index = 0; index < ${#SUITE_NAMES[@]}; index++)); do
    status="${SUITE_RESULTS[index]}"
    case "${status}" in
      PASS) pass=$((pass + 1)) ;;
      FAIL) fail=$((fail + 1)) ;;
      SKIP_ENVIRONMENT) skip_env=$((skip_env + 1)) ;;
      SKIP_UNSUPPORTED) skip_unsupported=$((skip_unsupported + 1)) ;;
    esac
    printf '%-20s %5s %5s %9s %16s\n' "${SUITE_NAMES[index]}" \
      "$([[ "${status}" == PASS ]] && echo 1 || echo 0)" \
      "$([[ "${status}" == FAIL ]] && echo 1 || echo 0)" \
      "$([[ "${status}" == SKIP_ENVIRONMENT ]] && echo 1 || echo 0)" \
      "$([[ "${status}" == SKIP_UNSUPPORTED ]] && echo 1 || echo 0)"
  done
  printf '%-20s %5s %5s %9s %16s\n' "TOTAL" "${pass}" "${fail}" "${skip_env}" "${skip_unsupported}"
  local aggregate_status
  aggregate_status="$(python3 - "${SCRIPT_DIR}" "${SELECTED}" "${SUITE_NAMES[*]}" "${SUITE_RESULTS[*]}" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from acceptance import aggregate

selected, names, statuses = sys.argv[2:]
required = []
for suite in selected.split():
    required.extend((
        "vless-encryption",
        "vless-encryption-0rtt",
        "vless-encryption-0rtt-random",
    ) if suite == "vless-encryption" else (suite,))
result = aggregate(required, dict(zip(names.split(), statuses.split())))
print(result.status)
PY
  )"
  if [[ "${SMOKE_SUITE_FAIL}" != "0" && "${aggregate_status}" == "READY" ]]; then
    aggregate_status="FAILED"
  fi
  python3 - "${SUMMARY_JSON}" "${SCRIPT_DIR}" "$(git -C "${REPO_ROOT}" rev-parse HEAD)" "$(sha256 "${RUST_XRAY_BIN}")" "${XRAY_BIN}" "${SMOKE_STARTED_AT}" "${SUITE_NAMES[*]}" "${SUITE_RESULTS[*]}" "${aggregate_status}" "${SMOKE_ROOT_DIR}/fixture-process-status.log" <<'PY'
import json, sys
from datetime import datetime, timezone
path, script_dir, head, binary_sha, xray_bin, started_at, names, results, status, cleanup_path = sys.argv[1:]
sys.path.insert(0, script_dir)
from acceptance import suite_items

items = suite_items(names.split(), results.split())
cleanup_report = open(cleanup_path).read() if __import__("os").path.exists(cleanup_path) else ""
fixture_cleanup = (
    "PASS"
    if "signal=TERM wait_status=143" in cleanup_report
    and "fixture-port-rebind=PASS" in cleanup_report
    else "FAIL"
)
with open(path, "w") as out:
    json.dump({
        "git_head": head,
        "binary_sha256": binary_sha,
        "xray_bin": xray_bin,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "final_status": status,
        "fixture_cleanup_status": fixture_cleanup,
        "fixture_process_status": cleanup_report or None,
        "suites": items,
    }, out, indent=2)
PY
  echo "machine-readable report: ${SUMMARY_JSON}"
  if [[ "${aggregate_status}" == "READY" ]]; then
    echo "FINAL STATUS: READY"
    return 0
  fi
  SMOKE_SUITE_FAIL=1
  if [[ "${aggregate_status}" == "FAILED" ]]; then
    echo "FINAL STATUS: FAILED" >&2
  else
    echo "FINAL STATUS: NOT_READY (mandatory suite skipped)" >&2
  fi
  return 1
}

main() {
  case "${1:-all}" in
    all) SELECTED="reality udp vless-encryption xhttp" ;;
    reality|udp|vless-encryption|xhttp) SELECTED="$1" ;;
    *) echo "usage: $0 [all|reality|udp|vless-encryption|xhttp]" >&2; exit 2 ;;
  esac
  mkdir -p "${SMOKE_ROOT_DIR}"
  require_command openssl
  require_command grpcurl
  require_command lsof
  if ! start_canonical_fixture; then
    SMOKE_SUITE_FAIL=1
    return 1
  fi
  smoke_init_standard_ports "live-smoke-canonical"
  export SMOKE_SERVER_PORT SMOKE_SOCKS_PORT
  build_once
  if [[ "${SMOKE_ENVIRONMENT_READY}" != "1" ]]; then
    local suite
    for suite in ${SELECTED}; do
      case "${suite}" in
        vless-encryption)
          skip_suite_environment vless-encryption
          skip_suite_environment vless-encryption-0rtt
          ;;
        *) skip_suite_environment "${suite}" ;;
      esac
    done
    write_summary
    return
  fi
  local suite
  for suite in ${SELECTED}; do
    case "${suite}" in
      reality) run_suite reality "${REPO_ROOT}/scripts/live_reality_smoke/run-live-smoke.sh" ;;
      udp) run_suite udp "${REPO_ROOT}/scripts/live_udp_smoke/run-live-udp-smoke.sh" ;;
      vless-encryption)
        run_suite vless-encryption "${REPO_ROOT}/scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh"
        run_suite vless-encryption-0rtt "${REPO_ROOT}/scripts/live_vless_encryption_smoke/run-live-vless-encryption-0rtt-smoke.sh"
        run_suite vless-encryption-0rtt-random "${REPO_ROOT}/scripts/live_vless_encryption_smoke/run-live-vless-encryption-0rtt-smoke.sh"
        ;;
      xhttp) run_suite xhttp "${REPO_ROOT}/scripts/live_xhttp_smoke/run-live-xhttp-smoke.sh" ;;
    esac
  done
  stop_canonical_fixture
  write_summary
}

main "$@"
