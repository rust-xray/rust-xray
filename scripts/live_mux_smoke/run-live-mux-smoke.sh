#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=scripts/live_reality_smoke/smoke-lib.sh
source "${REPO_ROOT}/scripts/live_reality_smoke/smoke-lib.sh"

SMOKE_RUST_XRAY_BIN="${RUST_XRAY_BIN:-${REPO_ROOT}/target/release/rust-xray}"
SMOKE_XRAY_BIN="${XRAY_BIN:-}"
SMOKE_WORK_DIR="${SMOKE_WORK_DIR:-/tmp/rust-xray-live-mux-smoke-$$}"
SMOKE_SKIP_BUILD="${SMOKE_SKIP_BUILD:-1}"
SMOKE_SERVER_PID=""
SMOKE_CLIENT_PID=""
SMOKE_PROBE_PID=""
SMOKE_ONLINE_PROBE_PID=""
SMOKE_REALITY_TARGET_PID=""
SMOKE_FAILED=0
SMOKE_ENC_APPEARANCE_MODE="${SMOKE_ENC_APPEARANCE_MODE:-}"
SMOKE_TRANSPORT="${SMOKE_TRANSPORT:-raw}"
SMOKE_XHTTP_MODE="${SMOKE_XHTTP_MODE:-stream-one}"
SMOKE_CAPTURE_ACTIVE_STATS="${SMOKE_CAPTURE_ACTIVE_STATS:-0}"
SMOKE_CAPTURE_SOURCE_IP="${SMOKE_CAPTURE_SOURCE_IP:-}"
SMOKE_VLESS_FLOW="${SMOKE_VLESS_FLOW:-empty}"

cleanup() {
  smoke_stop_process "${SMOKE_PROBE_PID}" "Mux probe"
  smoke_stop_process "${SMOKE_ONLINE_PROBE_PID}" "OnlineMap probe"
  smoke_stop_process "${SMOKE_CLIENT_PID}" "official Xray client"
  smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
  smoke_stop_process "${SMOKE_REALITY_TARGET_PID}" "REALITY local target"
  SMOKE_PROBE_PID=""
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
}
trap cleanup EXIT INT TERM

mkdir -p "${SMOKE_WORK_DIR}"
exec > >(tee -a "${SMOKE_WORK_DIR}/execution.log") 2>&1
smoke_require_commands python3 shasum openssl grpcurl
if [[ -z "${SMOKE_XRAY_BIN}" || ! -x "${SMOKE_XRAY_BIN}" ]]; then
  echo "error: set XRAY_BIN to the verified Xray 26.9.9 client" >&2
  exit 1
fi
if [[ ! -x "${SMOKE_RUST_XRAY_BIN}" ]]; then
  echo "error: rust-xray release binary missing: ${SMOKE_RUST_XRAY_BIN}" >&2
  exit 1
fi
if [[ -n "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
  case "${SMOKE_ENC_APPEARANCE_MODE}" in
    native|xorpub|random) ;;
    *) echo "error: unsupported SMOKE_ENC_APPEARANCE_MODE=${SMOKE_ENC_APPEARANCE_MODE}" >&2; exit 2 ;;
  esac
fi
if [[ "${SMOKE_TRANSPORT}" != "raw" && "${SMOKE_TRANSPORT}" != "xhttp" ]]; then
  echo "error: unsupported SMOKE_TRANSPORT=${SMOKE_TRANSPORT}" >&2
  exit 2
fi
case "${SMOKE_XHTTP_MODE}" in
  stream-one|stream-up|packet-up) ;;
  *) echo "error: unsupported SMOKE_XHTTP_MODE=${SMOKE_XHTTP_MODE}" >&2; exit 2 ;;
esac
case "${SMOKE_VLESS_FLOW}" in
  empty|vision) ;;
  *) echo "error: unsupported SMOKE_VLESS_FLOW=${SMOKE_VLESS_FLOW}" >&2; exit 2 ;;
esac

RUST_SHA="$(smoke_binary_sha256 "${SMOKE_RUST_XRAY_BIN}")"
XRAY_SHA="$(smoke_binary_sha256 "${SMOKE_XRAY_BIN}")"
XRAY_VERSION="$("${SMOKE_XRAY_BIN}" version 2>/dev/null | head -n1)"
echo "rust-xray release: ${SMOKE_RUST_XRAY_BIN} sha256=${RUST_SHA}"
echo "official Xray client: ${SMOKE_XRAY_BIN} sha256=${XRAY_SHA}"
echo "official Xray version: ${XRAY_VERSION}"
if [[ "${XRAY_VERSION}" != Xray\ 26.9.9\ * ]]; then
  echo "error: expected pinned Xray 26.9.9 client, got: ${XRAY_VERSION}" >&2
  exit 1
fi
smoke_start_reality_target full

write_configs() {
  local label="$1"
  local mode="$2"
  local packet_encoding="$3"
  SMOKE_CASE_LABEL="${label}" \
    SMOKE_CASE_MODE="${mode}" \
    SMOKE_PACKET_ENCODING="${packet_encoding}" \
    SMOKE_TRANSPORT="${SMOKE_TRANSPORT}" \
    SMOKE_XHTTP_MODE="${SMOKE_XHTTP_MODE}" \
    SMOKE_CAPTURE_ACTIVE_STATS="${SMOKE_CAPTURE_ACTIVE_STATS}" \
    SMOKE_VLESS_FLOW="${SMOKE_VLESS_FLOW}" \
    SMOKE_SERVER_HOST="${SMOKE_SERVER_HOST:-127.0.0.1}" \
    REPO_ROOT="${REPO_ROOT}" \
    SMOKE_REALITY_DEST="${SMOKE_REALITY_DEST:-}" \
    SMOKE_SERVER_PORT="${SMOKE_SERVER_PORT}" \
    SMOKE_SOCKS_PORT="${SMOKE_SOCKS_PORT}" \
    SMOKE_API_PORT="${SMOKE_API_PORT}" \
    SMOKE_SERVER_OUTPUT="${SMOKE_WORK_DIR}/server-${label}.json" \
    SMOKE_CLIENT_OUTPUT="${SMOKE_WORK_DIR}/client-${label}.json" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

mode = os.environ["SMOKE_CASE_MODE"]
flow = os.environ.get("SMOKE_VLESS_FLOW", "empty")
repo = Path(os.environ["REPO_ROOT"])
if mode == "plain":
    server = json.loads((repo / "scripts/live_reality_smoke/rust-xray-server.raw.fixture.json").read_text())
    client = json.loads((repo / "scripts/live_reality_smoke/xray-client-smoke.fixture.json").read_text())
    server["inbounds"][0]["settings"]["clients"][0]["flow"] = (
        "xtls-rprx-vision" if flow == "vision" else ""
    )
    server["inbounds"][0]["streamSettings"]["realitySettings"]["dest"] = os.environ["SMOKE_REALITY_DEST"]
    user = client["outbounds"][0]["settings"]["vnext"][0]["users"][0]
    user["flow"] = "xtls-rprx-vision" if flow == "vision" else ""
else:
    server = json.loads((repo / "scripts/live_vless_encryption_smoke/rust-xray-server.encryption.fixture.json").read_text())
    client = json.loads((repo / "scripts/live_vless_encryption_smoke/xray-client-encryption.fixture.json").read_text())
    server["inbounds"][0]["settings"]["clients"][0]["flow"] = ""
    server["inbounds"][0]["streamSettings"]["realitySettings"]["dest"] = os.environ["SMOKE_REALITY_DEST"]
    user = client["outbounds"][0]["settings"]["vnext"][0]["users"][0]
    user["flow"] = ""
    appearance = os.environ.get("SMOKE_ENC_APPEARANCE_MODE", "native")
    server_user = server["inbounds"][0]["settings"]["clients"][0]
    server_settings = server["inbounds"][0]["settings"]
    server_settings["decryption"] = server_settings["decryption"].replace(
        "mlkem768x25519plus.native.",
        "mlkem768x25519plus." + appearance + ".", 1
    )
    user["encryption"] = user["encryption"].replace(
        "mlkem768x25519plus.native.",
        "mlkem768x25519plus." + appearance + ".", 1
    )

server["inbounds"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
server["inbounds"][0]["listen"] = os.environ["SMOKE_SERVER_HOST"]
client["inbounds"][0]["port"] = int(os.environ["SMOKE_SOCKS_PORT"])
client["outbounds"][0]["settings"]["vnext"][0]["port"] = int(os.environ["SMOKE_SERVER_PORT"])
client["outbounds"][0]["settings"]["vnext"][0]["address"] = os.environ["SMOKE_SERVER_HOST"]
if os.environ["SMOKE_TRANSPORT"] == "xhttp":
    if mode != "plain":
        raise SystemExit("XHTTP matrix only supports VLESS Encryption none")
    for settings in (
        server["inbounds"][0]["streamSettings"],
        client["outbounds"][0]["streamSettings"],
    ):
        settings["network"] = "xhttp"
        settings["xhttpSettings"] = {
            "path": "/xhttp",
            "mode": os.environ["SMOKE_XHTTP_MODE"],
        }
# Make the Mux route observable: unmatched traffic hits blackhole. The route
# requires the authenticated user and original client source IP on each child.
server["outbounds"] = [
    {"tag": "mux-default-block", "protocol": "blackhole"},
    {"tag": "mux-alt-direct", "protocol": "freedom", "settings": {"userLevel": 0}},
]
server["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field",
        "user": [server["inbounds"][0]["settings"]["clients"][0]["email"]],
        "source": [os.environ["SMOKE_SERVER_HOST"] + "/32"],
        "outboundTag": "mux-alt-direct",
    }],
}
if os.environ.get("SMOKE_CAPTURE_ACTIVE_STATS") == "1":
    client["outbounds"][0]["sendThrough"] = os.environ["SMOKE_SERVER_HOST"]
server["api"] = {
    "tag": "api",
    "listen": f"127.0.0.1:{os.environ['SMOKE_API_PORT']}",
    "services": ["StatsService", "ReflectionService"],
}
server["stats"] = {}
server["policy"] = {
    "levels": {
        "0": {
            "statsUserUplink": True,
            "statsUserDownlink": True,
            "statsUserOnline": os.environ.get("SMOKE_CAPTURE_ACTIVE_STATS") == "1",
        }
    },
    "system": {
        "statsInboundUplink": True,
        "statsInboundDownlink": True,
        "statsOutboundUplink": True,
        "statsOutboundDownlink": True,
    },
}
if os.environ["SMOKE_PACKET_ENCODING"] == "native":
    user.pop("packetEncoding", None)
    client["outbounds"][0].pop("mux", None)
elif os.environ["SMOKE_PACKET_ENCODING"] == "single-tcp":
    user.pop("packetEncoding", None)
    client["outbounds"][0].pop("mux", None)
elif os.environ["SMOKE_PACKET_ENCODING"]:
    user["packetEncoding"] = os.environ["SMOKE_PACKET_ENCODING"]
else:
    user.pop("packetEncoding", None)
if os.environ["SMOKE_PACKET_ENCODING"] not in ("native", "single-tcp"):
    client["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
Path(os.environ["SMOKE_SERVER_OUTPUT"]).write_text(json.dumps(server, indent=2) + "\n")
Path(os.environ["SMOKE_CLIENT_OUTPUT"]).write_text(json.dumps(client, indent=2) + "\n")
PY
}

assert_routed_outbound_stats() {
  local label="$1"
  local selected_up_file="${SMOKE_WORK_DIR}/stats-${label}-selected-up.json"
  local selected_down_file="${SMOKE_WORK_DIR}/stats-${label}-selected-down.json"
  local default_up_file="${SMOKE_WORK_DIR}/stats-${label}-default-up.json"
  local default_down_file="${SMOKE_WORK_DIR}/stats-${label}-default-down.json"
  grpcurl -plaintext -d '{"name":"outbound>>>mux-alt-direct>>>traffic>>>uplink"}' \
    "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_up_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>mux-alt-direct>>>traffic>>>downlink"}' \
      "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${selected_down_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>mux-default-block>>>traffic>>>uplink"}' \
      "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_up_file}" && \
    grpcurl -plaintext -d '{"name":"outbound>>>mux-default-block>>>traffic>>>downlink"}' \
      "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${default_down_file}" || return 1
  python3 - "${label}" "${selected_up_file}" "${selected_down_file}" \
    "${default_up_file}" "${default_down_file}" <<'PY'
import json
import sys

label, selected_up_path, selected_down_path, default_up_path, default_down_path = sys.argv[1:]
def value(path):
    return int(json.load(open(path)).get("stat", {}).get("value", 0))

selected_up = value(selected_up_path)
selected_down = value(selected_down_path)
default_up = value(default_up_path)
default_down = value(default_down_path)
print(
    f"route stats {label}: selected=mux-alt-direct {selected_up}/{selected_down}; "
    f"default=mux-default-block {default_up}/{default_down}"
)
if selected_up <= 0 or selected_down <= 0 or default_up != 0 or default_down != 0:
    raise SystemExit("selected/default outbound accounting did not match routed Mux traffic")
PY
}

assert_logical_stats() {
  local label="$1"
  local base="${SMOKE_WORK_DIR}/stats-${label}-logical"
  local email="fixture@example.test"
  grpcurl -plaintext -d '{"name":"inbound>>>vless-reality-in>>>traffic>>>uplink"}' \
    "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${base}.in-up.json" && \
  grpcurl -plaintext -d '{"name":"inbound>>>vless-reality-in>>>traffic>>>downlink"}' \
    "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${base}.in-down.json" && \
  grpcurl -plaintext -d "{\"name\":\"user>>>${email}>>>traffic>>>uplink\"}" \
    "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${base}.user-up.json" && \
  grpcurl -plaintext -d "{\"name\":\"user>>>${email}>>>traffic>>>downlink\"}" \
    "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStats >"${base}.user-down.json" || return 1
  python3 - "${label}" "${base}" <<'PY'
import json
import sys
label, base = sys.argv[1:]
def value(suffix):
    with open(base + suffix + ".json") as stream:
        return int(json.load(stream).get("stat", {}).get("value", 0))
in_up, in_down = value(".in-up"), value(".in-down")
user_up, user_down = value(".user-up"), value(".user-down")
print(f"logical stats {label}: inbound={in_up}/{in_down}; user=fixture@example.test {user_up}/{user_down}")
if min(in_up, in_down, user_up, user_down) <= 0:
    raise SystemExit("inbound or authenticated-user counters did not record both directions")
PY
}

assert_online_map_active() {
  local label="$1"
  local users="${SMOKE_WORK_DIR}/online-${label}-users.json"
  local ips="${SMOKE_WORK_DIR}/online-${label}-ips.json"
  if ! grpcurl -plaintext -d '{}' "127.0.0.1:${SMOKE_API_PORT}" \
      xray.app.stats.command.StatsService/GetAllOnlineUsers >"${users}" \
      || ! grep -Fq 'fixture@example.test' "${users}"; then
    echo "authenticated user missing from active GetAllOnlineUsers (${label})" >&2
    return 1
  fi
  if ! grpcurl -plaintext -d '{"name":"user>>>fixture@example.test>>>online"}' \
      "127.0.0.1:${SMOKE_API_PORT}" xray.app.stats.command.StatsService/GetStatsOnlineIpList >"${ips}" \
      || ! grep -Fq "${SMOKE_SERVER_HOST}" "${ips}"; then
    echo "active OnlineMap did not retain the original ${SMOKE_SERVER_HOST} source (${label})" >&2
    return 1
  fi
  cat "${users}" "${ips}" >"${SMOKE_WORK_DIR}/online-${label}-active.json"
  echo "PASS active user OnlineMap source=${SMOKE_SERVER_HOST} artifact=${SMOKE_WORK_DIR}/online-${label}-active.json"
}

assert_online_map_cleared() {
  local label="$1"
  local max_attempts="${2:-50}"
  local output="${SMOKE_WORK_DIR}/online-${label}-final.json"
  local attempt=0
  while (( attempt < max_attempts )); do
    if grpcurl -plaintext -d '{}' "127.0.0.1:${SMOKE_API_PORT}" \
      xray.app.stats.command.StatsService/GetAllOnlineUsers >"${output}" 2>/dev/null \
      && ! grep -Fq 'fixture@example.test' "${output}"; then
      echo "PASS OnlineMap cleared after XHTTP/VLESS session termination"
      return 0
    fi
    sleep 0.1
    attempt=$((attempt + 1))
  done
  echo "OnlineMap retained authenticated user after session termination" >&2
  return 1
}

assert_session_correlation() {
  local log_file="$1"
  local expected_kind="$2"
  local minimum="$3"
  python3 - "${log_file}" "${expected_kind}" "${minimum}" <<'PY'
import collections
import re
import sys

path, expected_kind, minimum_text = sys.argv[1:]
minimum = int(minimum_text)
pattern = re.compile(
    r"mux_parent_id=([0-9]+).*?mux_id=([0-9]+) "
    r"status=([A-Za-z]+) command_kind=\"?([a-z]+)\"? "
    r"xudp_global_id_present=(true|false)"
)
parents = collections.defaultdict(list)
for line in open(path, errors="replace"):
    if "first/next mux frame received" not in line:
        continue
    match = pattern.search(line)
    if match and match.group(3) == "New":
        parent, session, _status, kind, is_xudp = match.groups()
        parents[parent].append((int(session), kind, is_xudp == "true"))
for parent, sessions in sorted(parents.items()):
    print(f"parent conn_id={parent} New_sessions={sessions}")
matching = [
    (parent, sessions) for parent, sessions in parents.items()
    if len({session for session, kind, is_xudp in sessions
            if (expected_kind == "tcp" and kind == "tcp")
            or (expected_kind == "udp" and kind == "udp" and not is_xudp)
            or (expected_kind == "xudp" and kind == "udp" and is_xudp)}) >= minimum
]
if expected_kind == "mixed":
    matching = [
        (parent, sessions) for parent, sessions in parents.items()
        if any(kind == "tcp" for _session, kind, is_xudp in sessions)
        and any(kind == "udp" and not is_xudp for _session, kind, is_xudp in sessions)
    ]
if not matching:
    raise SystemExit(
        f"no single Mux parent contains at least {minimum} distinct {expected_kind} New sessions"
    )
print(f"PASS parent/session correlation: {matching}")
PY
}

assert_xudp_global_ids() {
  local log_file="$1"
  local minimum="$2"
  python3 - "${log_file}" "${minimum}" <<'PY'
import re
import sys

path, minimum_text = sys.argv[1:]
minimum = int(minimum_text)
observed = set()
for line in open(path, errors="replace"):
    if "xudp association active" not in line:
        continue
    global_id = re.search(r"global_id=\[([0-9, ]+)\]", line)
    mux_id = re.search(r"mux_id=([0-9]+)", line)
    if global_id and mux_id:
        observed.add((tuple(int(x) for x in global_id.group(1).split(",")), int(mux_id.group(1))))
for global_id, mux_id in sorted(observed):
    print(f"XUDP GlobalID={global_id} mux_id={mux_id}")
if len(observed) < minimum or len({gid for gid, _ in observed}) < minimum:
    raise SystemExit(f"expected {minimum} distinct XUDP GlobalIDs, got {len(observed)}")
print(f"PASS XUDP association identities={len(observed)} distinct_global_ids={len({gid for gid, _ in observed})}")
PY
}

wait_for_log() {
  local path="$1"
  local text="$2"
  local attempts=0
  while (( attempts < 50 )); do
    if grep -Fq "${text}" "${path}"; then
      return 0
    fi
    sleep 0.1
    attempts=$((attempts + 1))
  done
  return 1
}

wait_for_log_count() {
  local path="$1"
  local text="$2"
  local expected="$3"
  local attempts=0
  local max_attempts="${4:-50}"
  while (( attempts < max_attempts )); do
    local count
    count="$(grep -Fc "${text}" "${path}" 2>/dev/null || true)"
    if (( count >= expected )); then
      return 0
    fi
    sleep 0.1
    attempts=$((attempts + 1))
  done
  return 1
}

stop_case_processes() {
  smoke_stop_process "${SMOKE_PROBE_PID}" "Mux probe"
  smoke_stop_process "${SMOKE_CLIENT_PID}" "official Xray client"
  smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
  SMOKE_PROBE_PID=""
  SMOKE_CLIENT_PID=""
  SMOKE_SERVER_PID=""
}

run_case() {
  local label="$1"
  local mode="$2"
  local probe="$3"
  local packet_encoding="${4:-}"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local probe_log="${SMOKE_WORK_DIR}/probe-${label}.log"
  local correlation_kind="${5:-}"
  local minimum_sessions="${6:-0}"

  SMOKE_SERVER_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_SOCKS_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_API_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_SERVER_HOST="127.0.0.1"
  if [[ "${SMOKE_CAPTURE_ACTIVE_STATS}" == "1" && -n "${SMOKE_CAPTURE_SOURCE_IP}" ]]; then
    SMOKE_SERVER_HOST="${SMOKE_CAPTURE_SOURCE_IP}"
  fi
  export SMOKE_SERVER_PORT SMOKE_SOCKS_PORT SMOKE_API_PORT
  export SMOKE_SERVER_HOST
  write_configs "${label}" "${mode}" "${packet_encoding}"

  echo "--- case ${label}: mode=${mode} packet_encoding=${packet_encoding:-generic/default} ---"
  RUST_LOG="rust_xray=debug,tower=warn,hyper=warn,h2=warn,rustls=warn" \
    "${SMOKE_RUST_XRAY_BIN}" "${SMOKE_WORK_DIR}/server-${label}.json" \
    >"${server_log}" 2>&1 &
  SMOKE_SERVER_PID=$!
  smoke_wait_port "${SMOKE_SERVER_HOST}" "${SMOKE_SERVER_PORT}" "rust-xray ${label}" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "rust-xray StatsService ${label}" 40

  if [[ "${probe}" == "udp" || "${probe}" == "mixed" || "${probe}" == "native-udp" || "${probe}" == "native-udp-5a" || "${probe}" == "native-udp-ipv6" || "${probe}" == "native-udp-ipv6-5a" ]]; then
    XRAY_CONE_DISABLED=true "${SMOKE_XRAY_BIN}" run -config "${SMOKE_WORK_DIR}/client-${label}.json" \
      >"${client_log}" 2>&1 &
  else
    "${SMOKE_XRAY_BIN}" run -config "${SMOKE_WORK_DIR}/client-${label}.json" \
      >"${client_log}" 2>&1 &
  fi
  SMOKE_CLIENT_PID=$!
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "Xray SOCKS ${label}" 40

  local probe_exit=0
  if [[ "${SMOKE_CAPTURE_ACTIVE_STATS}" == "1" && ( "${probe}" == "tcp" || "${probe}" == "single-tcp" ) ]]; then
    local ready_file="${SMOKE_WORK_DIR}/probe-${label}.ready"
    local release_file="${SMOKE_WORK_DIR}/probe-${label}.release"
    local ready_attempt=0
    rm -f "${ready_file}" "${release_file}"
    MUX_PROBE_READY_FILE="${ready_file}" MUX_PROBE_RELEASE_FILE="${release_file}" \
      python3 "${SCRIPT_DIR}/mux-probe.py" "${probe}" "${SMOKE_SOCKS_PORT}" \
      >"${probe_log}" 2>&1 &
    SMOKE_PROBE_PID=$!
    while [[ ! -f "${ready_file}" ]] && (( ready_attempt < 150 )); do
      if ! kill -0 "${SMOKE_PROBE_PID}" >/dev/null 2>&1; then
        break
      fi
      sleep 0.1
      ready_attempt=$((ready_attempt + 1))
    done
    local online_ok=0
    local stats_ok=0
    if [[ -f "${ready_file}" ]] && assert_online_map_active "${label}"; then
      online_ok=1
    fi
    if [[ -f "${ready_file}" ]] && assert_logical_stats "${label}"; then
      stats_ok=1
    fi
    if [[ ! -f "${ready_file}" || "${online_ok}" != "1" || "${stats_ok}" != "1" ]]; then
      touch "${release_file}"
      smoke_stop_process "${SMOKE_PROBE_PID}" "Mux probe"
      SMOKE_PROBE_PID=""
      cat "${probe_log}" >&2 || true
      stop_case_processes
      return 1
    fi
    touch "${release_file}"
    if wait "${SMOKE_PROBE_PID}"; then
      cat "${probe_log}"
    else
      probe_exit=$?
      cat "${probe_log}" >&2
      SMOKE_PROBE_PID=""
      stop_case_processes
      return 1
    fi
    SMOKE_PROBE_PID=""
  elif python3 "${SCRIPT_DIR}/mux-probe.py" "${probe}" "${SMOKE_SOCKS_PORT}" \
      >"${probe_log}" 2>&1; then
    cat "${probe_log}"
  else
    probe_exit=$?
    cat "${probe_log}" >&2
    echo "--- server log tail (${label}) ---" >&2
    tail -n 60 "${server_log}" >&2 || true
    echo "--- client log tail (${label}) ---" >&2
    tail -n 40 "${client_log}" >&2 || true
    stop_case_processes
    return 1
  fi
  echo "probe exit_status=${probe_exit} artifact=${probe_log}"

  if [[ "${SMOKE_TRANSPORT}" == "xhttp" ]]; then
    if ! grep -Fq 'xhttp request received' "${server_log}" \
      || ! grep -Fq 'HTTP/2' "${server_log}"; then
      echo "XHTTP HTTP/2 request evidence missing (${label})" >&2
      stop_case_processes
      return 1
    fi
  fi

  if [[ "${probe}" == "native-udp" || "${probe}" == "native-udp-5a" || "${probe}" == "native-udp-ipv6" || "${probe}" == "native-udp-ipv6-5a" ]]; then
    if ! grep -Fq 'command=Udp' "${server_log}" \
      || grep -Fq 'command=Mux' "${server_log}"; then
      echo "native UDP command evidence mismatch (${label})" >&2
      stop_case_processes
      return 1
    fi
  fi

  if [[ "${SMOKE_VLESS_FLOW}" == "vision" ]] &&
    ! grep -Fq 'flow="xtls-rprx-vision"' "${server_log}"; then
    echo "Vision flow marker missing (${label})" >&2
    stop_case_processes
    return 1
  fi

  if [[ -n "${correlation_kind}" ]]; then
    assert_session_correlation "${server_log}" "${correlation_kind}" "${minimum_sessions}"
  fi

  if [[ "${mode}" == "encrypted" ]]; then
    if ! grep -Fq "VLESS encryption 1-RTT handshake complete" "${server_log}" ||
      ! grep -Fq "command=Mux" "${server_log}"; then
      echo "fresh Encryption 1RTT or Mux parent marker missing (${label})" >&2
      stop_case_processes
      return 1
    fi
    echo "fresh Encryption handshake: 1RTT; VLESS command=Mux; appearance=${SMOKE_ENC_APPEARANCE_MODE}"
  fi

  if ! assert_routed_outbound_stats "${label}"; then
    echo "outbound counter check failed (${label})" >&2
    stop_case_processes
    return 1
  fi

  case "${probe}" in
    udp)
      wait_for_log_count "${server_log}" "generic mux udp session closed" 2
      grep -Fq "generic mux udp session opened" "${server_log}"
      grep -Fq "mux keep routed to existing generic udp association" "${server_log}"
      grep -Fq "generic mux udp session closed" "${server_log}"
      if grep -Eq "mux xudp substream opened|xudp association active" "${server_log}"; then
        echo "generic UDP case emitted XUDP runtime markers" >&2
        stop_case_processes
        return 1
      fi
      ;;
    xudp)
      grep -Fq "mux xudp substream opened" "${server_log}"
      grep -Fq "xudp association active" "${server_log}"
      assert_xudp_global_ids "${server_log}" 2
      ;;
  esac

  smoke_stop_process "${SMOKE_CLIENT_PID}" "official Xray client"
  SMOKE_CLIENT_PID=""
  if [[ "${probe}" == "native-udp" || "${probe}" == "native-udp-5a" || "${probe}" == "native-udp-ipv6" || "${probe}" == "native-udp-ipv6-5a" ]]; then
    local udp_bridges_completed
    local udp_cleanup_attempts=50
    local expected_udp_sessions=2
    if [[ "${probe}" == "native-udp-5a" || "${probe}" == "native-udp-ipv6" || "${probe}" == "native-udp-ipv6-5a" ]]; then
      expected_udp_sessions=1
    fi
    # packet-up keeps the download GET alive until its bounded receive timeout
    # even after the client has closed the upload body. Let that response path
    # close the logical VLESS association before judging cleanup.
    if [[ "${SMOKE_TRANSPORT}" == "xhttp" && "${SMOKE_XHTTP_MODE}" == "packet-up" ]]; then
      udp_cleanup_attempts=400
    fi
    if [[ "${SMOKE_TRANSPORT}" == "xhttp" ]]; then
      if [[ "${SMOKE_XHTTP_MODE}" == "stream-one" ]]; then
        udp_bridges_completed="$(wait_for_log_count "${server_log}" "xhttp bridge completed" "${expected_udp_sessions}" "${udp_cleanup_attempts}" && echo 1 || echo 0)"
      else
        udp_bridges_completed="$(wait_for_log_count "${server_log}" "xhttp packet-up bridge completed" "${expected_udp_sessions}" "${udp_cleanup_attempts}" && echo 1 || echo 0)"
      fi
    else
      udp_bridges_completed=1
    fi
    if ! wait_for_log_count "${server_log}" "VLESS UDP relay completed" "${expected_udp_sessions}" "${udp_cleanup_attempts}" \
      || [[ "${udp_bridges_completed}" != "1" ]]; then
      smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
      SMOKE_SERVER_PID=""
      echo "native UDP relay/bridge cleanup marker missing (${label})" >&2
      return 1
    fi
  elif [[ "${SMOKE_TRANSPORT}" == "raw" \
    && ( "${probe}" == "single-tcp" || "${probe}" == "single-tcp-5a" ) ]]; then
    if ! wait_for_log "${server_log}" "VLESS TCP relay completed" \
      || ! wait_for_log "${server_log}" "REALITY accepted path complete"; then
      smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
      SMOKE_SERVER_PID=""
      echo "ordinary TCP relay did not log accepted-path cleanup (${label})" >&2
      return 1
    fi
  elif ! wait_for_log "${server_log}" "mux session completed"; then
    # A client process close resets the HTTP/2 request body, so stream-one and
    # packet-up can end the VLESS Mux read with client_disconnect. The Mux
    # dispatcher still unwinds its owned child sessions on that error; the
    # probes above require TCP EOF or UDP association closure before reaching
    # this point. Keep the transport-close marker as the parent termination
    # evidence instead of requiring the normal-EOF-only completion log.
    local xhttp_parent_terminated=0
    if [[ "${SMOKE_TRANSPORT}" == "xhttp" ]] \
      && grep -Fq 'transport bridge completed kind="xhttp"' "${server_log}" \
      && grep -Fq 'REALITY accepted path complete' "${server_log}"; then
      xhttp_parent_terminated=1
    elif [[ "${SMOKE_TRANSPORT}" == "xhttp" ]] \
      && grep -Fq 'xhttp bridge failed' "${server_log}" \
      && grep -Fq 'reason="client_disconnect"' "${server_log}"; then
      xhttp_parent_terminated=1
    fi
    if [[ "${xhttp_parent_terminated}" != "1" ]]; then
      smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
      SMOKE_SERVER_PID=""
      echo "parent did not log cleanup after client termination (${label})" >&2
      return 1
    fi
  fi
  if [[ "${probe}" == "xudp" ]]; then
    # XUDP detaches from its Mux parent for the configured 60s grace and the
    # manager sweeps every 60s. Allow a full expiry plus sweep interval.
    if ! wait_for_log_count "${server_log}" "xudp association expired" 2 1300; then
      smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
      SMOKE_SERVER_PID=""
      echo "detached XUDP associations did not expire within grace+sweep (${label})" >&2
      return 1
    fi
  fi
  if [[ "${SMOKE_CAPTURE_ACTIVE_STATS}" == "1" ]]; then
    local online_cleanup_attempts=50
    if [[ "${SMOKE_TRANSPORT}" == "xhttp" && "${SMOKE_XHTTP_MODE}" == "packet-up" ]]; then
      online_cleanup_attempts=400
    fi
    if ! assert_online_map_cleared "${label}" "${online_cleanup_attempts}"; then
      smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
      SMOKE_SERVER_PID=""
      return 1
    fi
  fi
  smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
  SMOKE_SERVER_PID=""
  echo "PASS ${label}: runtime evidence and parent cleanup verified"
}

run_xudp_cases() {
  run_case plain-xudp plain xudp xudp xudp 2
  run_case encrypted-xudp encrypted xudp xudp xudp 2
}

run_vision_mux_tcp_negative() {
  local label="vision-mux-tcp-negative"
  local server_log="${SMOKE_WORK_DIR}/server-${label}.log"
  local client_log="${SMOKE_WORK_DIR}/client-${label}.log"
  local probe_log="${SMOKE_WORK_DIR}/probe-${label}.log"
  local probe_exit=0

  SMOKE_SERVER_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_SOCKS_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_API_PORT="$(smoke_pick_ephemeral_port)"
  SMOKE_SERVER_HOST="127.0.0.1"
  export SMOKE_SERVER_PORT SMOKE_SOCKS_PORT SMOKE_API_PORT SMOKE_SERVER_HOST
  write_configs "${label}" plain ""

  RUST_LOG="rust_xray=debug,tower=warn,hyper=warn,h2=warn,rustls=warn" \
    "${SMOKE_RUST_XRAY_BIN}" "${SMOKE_WORK_DIR}/server-${label}.json" \
    >"${server_log}" 2>&1 &
  SMOKE_SERVER_PID=$!
  smoke_wait_port "${SMOKE_SERVER_HOST}" "${SMOKE_SERVER_PORT}" "rust-xray ${label}" 40
  smoke_wait_port 127.0.0.1 "${SMOKE_API_PORT}" "rust-xray StatsService ${label}" 40
  "${SMOKE_XRAY_BIN}" run -config "${SMOKE_WORK_DIR}/client-${label}.json" \
    >"${client_log}" 2>&1 &
  SMOKE_CLIENT_PID=$!
  smoke_wait_port 127.0.0.1 "${SMOKE_SOCKS_PORT}" "Xray SOCKS ${label}" 40

  if python3 "${SCRIPT_DIR}/mux-probe.py" tcp "${SMOKE_SOCKS_PORT}" \
    >"${probe_log}" 2>&1; then
    echo "Vision Mux TCP unexpectedly completed the TCP probes" >&2
    stop_case_processes
    return 1
  else
    probe_exit=$?
  fi
  cat "${probe_log}"
  if [[ "${probe_exit}" -eq 0 ]] \
    || ! grep -Fq 'flow="xtls-rprx-vision"' "${server_log}" \
    || ! grep -Fq 'vision mux accepts only udp child substreams' "${server_log}" \
    || grep -Eq 'fallback relay started|VLESS TCP relay started' "${server_log}"; then
    echo "Vision Mux TCP rejection boundary did not match (${label})" >&2
    tail -n 60 "${server_log}" >&2 || true
    stop_case_processes
    return 1
  fi
  smoke_stop_process "${SMOKE_CLIENT_PID}" "official Xray client"
  SMOKE_CLIENT_PID=""
  smoke_stop_process "${SMOKE_SERVER_PID}" "rust-xray server"
  SMOKE_SERVER_PID=""
  echo "PASS ${label}: official-client Mux TCP child rejected after accepted REALITY; no VLESS relay or fallback"
}

case "${SMOKE_ONLY_CASE:-all}" in
  plain-tcp)
    run_case plain-tcp plain tcp "" tcp 2
    ;;
  plain-single-tcp)
    run_case plain-single-tcp plain single-tcp single-tcp "" 0
    ;;
  plain-single-tcp-5a)
    run_case plain-single-tcp-5a plain single-tcp-5a single-tcp "" 0
    ;;
  plain-generic-udp)
    run_case plain-generic-udp plain udp "" udp 2
    ;;
  plain-native-udp)
    run_case plain-native-udp plain native-udp native "" 0
    ;;
  plain-native-udp-ipv6)
    run_case plain-native-udp-ipv6 plain native-udp-ipv6 native "" 0
    ;;
  plain-native-udp-5a)
    run_case plain-native-udp-5a plain native-udp-5a native "" 0
    ;;
  plain-native-udp-ipv6-5a)
    run_case plain-native-udp-ipv6-5a plain native-udp-ipv6-5a native "" 0
    ;;
  mixed-sessions)
    run_case mixed-sessions plain mixed "" mixed 2
    ;;
  encrypted-mixed-sessions)
    if [[ -z "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
      echo "error: encrypted-mixed-sessions requires SMOKE_ENC_APPEARANCE_MODE" >&2
      exit 2
    fi
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-mixed" encrypted mixed "" mixed 2
    ;;
  encrypted-tcp)
    if [[ -z "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
      echo "error: encrypted-tcp requires SMOKE_ENC_APPEARANCE_MODE" >&2
      exit 2
    fi
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-tcp" encrypted tcp "" tcp 2
    ;;
  encrypted-generic-udp)
    if [[ -z "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
      echo "error: encrypted-generic-udp requires SMOKE_ENC_APPEARANCE_MODE" >&2
      exit 2
    fi
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-generic-udp" encrypted udp "" udp 2
    ;;
  encrypted-xudp)
    if [[ -z "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
      echo "error: encrypted-xudp requires SMOKE_ENC_APPEARANCE_MODE" >&2
      exit 2
    fi
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-xudp" encrypted xudp xudp xudp 2
    ;;
  vision-mux-tcp-negative)
    if [[ "${SMOKE_VLESS_FLOW}" != "vision" ]]; then
      echo "error: vision-mux-tcp-negative requires SMOKE_VLESS_FLOW=vision" >&2
      exit 2
    fi
    run_vision_mux_tcp_negative
    ;;
  encrypted-all)
    if [[ -z "${SMOKE_ENC_APPEARANCE_MODE}" ]]; then
      echo "error: encrypted-all requires SMOKE_ENC_APPEARANCE_MODE" >&2
      exit 2
    fi
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-tcp" encrypted tcp "" tcp 2
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-generic-udp" encrypted udp "" udp 2
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-xudp" encrypted xudp xudp xudp 2
    run_case "encrypted-${SMOKE_ENC_APPEARANCE_MODE}-mixed" encrypted mixed "" mixed 2
    ;;
  xudp)
    run_xudp_cases
    ;;
  plain-xudp)
    run_case plain-xudp plain xudp xudp xudp 2
    ;;
  encrypted-xudp)
    run_case encrypted-xudp encrypted xudp xudp xudp 2
    ;;
  all)
    run_case plain-tcp plain tcp "" tcp 2
    run_case encrypted-tcp encrypted tcp "" tcp 2
    run_case plain-generic-udp plain udp "" udp 2
    run_case encrypted-generic-udp encrypted udp "" udp 2
    run_case mixed-sessions plain mixed "" mixed 2
    run_xudp_cases
    ;;
  *)
    echo "error: unknown SMOKE_ONLY_CASE=${SMOKE_ONLY_CASE}; expected plain-single-tcp, plain-single-tcp-5a, plain-tcp, plain-generic-udp, plain-native-udp, plain-native-udp-ipv6, plain-native-udp-5a, plain-native-udp-ipv6-5a, mixed-sessions, encrypted-mixed-sessions, encrypted-tcp, encrypted-generic-udp, encrypted-xudp, encrypted-all, plain-xudp, vision-mux-tcp-negative, xudp, or all" >&2
    exit 2
    ;;
esac

echo "Mux smoke artifacts: ${SMOKE_WORK_DIR}"
