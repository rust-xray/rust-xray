# Live smoke

`make live-smoke` runs the canonical serial suite. It builds one default-feature
release `rust-xray` binary (unless `SMOKE_SKIP_BUILD=1`), prints the absolute
binary path and SHA-256, allocates dynamic listener ports, and invokes isolated
REALITY, UDP, VLESS Encryption 1RTT, native-mode resumed 0RTT, random-mode
resumed 0RTT, and XHTTP suites.
Each suite writes below a private temporary root and the runner emits a summary
plus machine-readable JSON. Scoped commands are `make live-smoke-reality`,
`make live-smoke-udp`, and `make live-smoke-vless-encryption`; the script also
accepts `xhttp` directly.

The runner starts one deterministic loopback HTTP target for application
traffic, 10 MiB and 100 MiB downloads, and XHTTP exact request/response
verification. XHTTP sends a generated 65,536-byte request body and compares the
response byte-for-byte. The fixture server PID, wait status, and listener
rebind result are retained in the smoke root. The runner owns child process
shutdown and executes suites serially, preventing one suite from sharing a
listener/process with another. `SMOKE_SERVER_PORT` and
`SMOKE_SOCKS_PORT` are optional fixed-port exceptions; otherwise the smoke
library chooses dynamic ports. `RUST_XRAY_BIN` and `XRAY_BIN` select exact
binaries. `SMOKE_KEEP_TMP=1` or `SMOKE_VERBOSE=1` retains artifacts on success;
failures retain their artifacts automatically. `SMOKE_TIMEOUT` controls suite
timeouts.

The Encryption acceptance includes a distinct random-mode resumed TCP case.
It requires one initial fresh 1RTT handshake, a second accepted REALITY
connection, a server-confirmed 0RTT resume, exact payload equality, and the
random-mode frame-level XOR behavior covered by
`zero_rtt_random_download_uses_frame_level_xor_after_prewrite`.

## Frozen canonical contract for VLESS-4F.6

The counted command is `bash scripts/live_smoke/run-live-smoke.sh all` with
`SMOKE_SKIP_BUILD=1`, `SMOKE_TIMEOUT=900`, `SMOKE_KEEP_TMP=1`,
`SMOKE_VERBOSE=1`, an explicit `SMOKE_ROOT_DIR`,
`RUST_XRAY_BIN=target/release/rust-xray`, and `XRAY_BIN` set to the pinned
Xray 26.9.9 executable. Preflight builds and hashes the default-feature release;
the counted runner and all child runners reuse that frozen executable with
`SMOKE_SKIP_BUILD=1` and those exact binary paths. The wrapper uses a clean
environment: ambient proxy variables and `SMOKE_*`, `UDP_*`, `XHTTP_*`, and
`RUST_XRAY_*` overrides are absent unless explicitly listed above.
`SMOKE_RUST_LOG` remains unset so each child uses its runner default; the UDP
suite selects debug markers needed for route and rejection assertions. Runs
are serial and do not retry failed scenarios. Explicit-proxy curl probes clear
`NO_PROXY` for that request so local fixture traffic still goes through the
pinned Xray client. The shared log helper strips ANSI color control sequences
before direct substring and regex marker checks; the XHTTP runner also stores
normalized server logs so structured fields remain machine-readable.

| Mandatory suite | Runner and scenarios | Expected results and acceptance | Outputs, timeout, cleanup, and conditional policy |
| --- | --- | --- | --- |
| `reality` | `scripts/live_reality_smoke/run-live-smoke.sh`: plain VLESS, custom UUID mapping, Vision, 10 MiB and 100 MiB local downloads, pre-auth short-ID/SNI fallback, wrong UUID and both flow-mismatch directions, fallback routing, cipher/TLS/HTTP modes, ML-DSA-65, local DNS over Vision+Mux UDP, aliases, Vision Mux TCP-child rejection, and unsupported transport rejection. | Suite exit 0 and final report guards pass; bad short-ID/SNI fall back, wrong UUID and flow mismatches close after REALITY acceptance, and the Vision TCP child rejection marker is observed before the plain TCP regression. Local positive transfers and runtime markers pass. | `${root}/reality/report.txt`, sanitized client/server/fallback/target logs, and sanitization summary. `SMOKE_TIMEOUT=900` bounds waits; curl phases use their recorded per-request limits (10–180 seconds). Local HTTP targets replace public web dependencies. Child processes are stopped and waited by `smoke-lib.sh`. Failure to start local DNS is a failure, not a skip. |
| `udp` | `scripts/live_udp_smoke/run-live-udp-smoke.sh`: native UDP, Generic Mux UDP, XUDP, routing/stats/blackhole behavior, and IPv4 plus IPv6 loopback datagrams. | All emitted mandatory rows are PASS; exact datagram boundaries and response bytes, route markers, Generic-vs-XUDP markers, and closure assertions match. | `${root}/udp/udp-report.txt`, probes, sanitized server/client/target logs, and sanitization summary. Waits and probes use script timeouts; no retries. IPv6 loopback and `grpcurl` StatsService checks are mandatory in the counted host. Stage-owned server/client/UDP target processes are stopped and waited. |
| `vless-encryption` | `scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh`: fresh native 1RTT TCP, Vision, Mux TCP, XUDP, native UDP attempt, Generic Mux UDP, Vision+XUDP, plus 100 sequential Vision requests. | All supported rows PASS with exact deterministic application bodies or exact datagrams and the fresh 1RTT server marker. Expected protocol rejection for unsupported subcases remains an asserted negative. | `${root}/vless-encryption/` deterministic payloads, matrix summary, API/stats reports, sanitized client/server/target logs, and sanitization summary. Per-operation connection and curl limits; no retries. Processes are stopped and waited after each case. |
| `vless-encryption-0rtt` | `scripts/live_vless_encryption_smoke/run-live-vless-encryption-0rtt-smoke.sh` with native appearance, empty flow, TCP. | Initial 1RTT and actual resumed 0RTT must occur on two distinct accepted REALITY connections; the server resume marker and exact initial/resumed payloads are required. | `${root}/vless-encryption-0rtt/` payloads, server/client logs, connection evidence, process statuses. Connection waits are bounded to 40 seconds and curl to 30 seconds; no retries. Client/server/local target are stopped and waited. |
| `vless-encryption-0rtt-random` | Same 0RTT runner with frozen environment `SMOKE_ENC_0RTT_MODE=random`, `SMOKE_ENC_0RTT_COMMAND=tcp`, `SMOKE_ENC_0RTT_FLOW=empty`. | Same actual-resume and exact-payload assertions, specifically exercising the random-mode per-frame XOR correction. A new accepted REALITY connection and server-confirmed resume are mandatory. | `${root}/vless-encryption-0rtt-random/` has the same output set and timeout/cleanup rules as native 0RTT. |
| `xhttp` | `scripts/live_xhttp_smoke/run-live-xhttp-smoke.sh`: default, auto, stream-one, packet-up, stream-up, auto-download, packet-down, and HTTP/1.1 chunked-upload unit smoke. | Each of the six supported modes requires HTTP 200 and byte-exact request/response comparison through both SOCKS and HTTP inbounds, plus at least two server request and bridge-start markers. Stream modes require a server bridge completion; stream-up requires both logical sessions to close. Packet-up requires four completed packet requests and two logical sessions closed with `reason="bridge_completed"`; the runner waits up to five seconds for those closes. Post-payload close log lines are accepted only for the observed `write_timeout` and packet-up `freedom connection idle timeout` outcomes, and only alongside those payload and lifecycle assertions. Packet-down is expected UNSUPPORTED at the pinned client config parser without hanging; the unit smoke passes. | `${root}/xhttp/report.txt`, per-mode client/server logs, process-status log, and exact request/response files. `XHTTP_MODE_TIMEOUT=900`; curl/connect and packet-up lifecycle waits are individually bounded; no retries. Client/server are stopped and waited per mode. |

The canonical runner starts one hashed local HTTP fixture server on an ephemeral
loopback port, and allocates new UDP target, blackhole-route, and StatsService
ports for each run. The UDP routing and API configs are materialized from their
templates with those exact selected ports.
Its fixed route semantics and deterministic XHTTP payload are defined in
`scripts/live_smoke/local_fixture_server.py`. It records the target
PID, intentional TERM wait status, and a TCP listener rebind check in
`${root}/fixture-process-status.log`. The top-level `summary.json` records the
six suite statuses and selected release digest. A missing suite, failure, or
mandatory `NOT_RUN`/environment skip prevents READY.

For VLESS-4F.6, each run also retains a before-run process/socket snapshot and
the frozen `scripts/live_smoke/audit_run.py` cleanup auditor's `process-wait-inventory.tsv`,
`port-inventory.tsv`, and `cleanup-audit.json`. The audit correlates named child
wait statuses with PID-scoped post-run inspection, checks new TCP listeners and
UDP sockets against the baseline, and attempts IPv4 TCP/UDP rebinds plus IPv6
UDP rebinds for recorded local endpoints. Any waited PID still visible after
its wait is an audit error. No stage-owned PID or listener is terminated by
the auditor.

The VLESS-4F.6 preflight exposed a false positive where `NO_PROXY` let curl
reach the loopback echo fixture directly while the mode result still read PASS.
Explicit-proxy curl requests now use `--noproxy ""`, and each supported XHTTP
mode requires server-side request and bridge-start markers from both client
inbounds. Packet-up additionally requires completed upload requests and closed
logical sessions. HTTP 200 and matching bytes alone cannot satisfy that gate.

The REALITY runner propagates a failed negative-marker assertion instead of
reporting a passing TCP regression. Its canonical live rejection is the Vision
Mux TCP-child error. Plain native UDP is supported and is asserted by the
mandatory local UDP suite. The pinned client does not emit a native UDP command
while using Vision, Vision Generic Mux UDP remains deterministic-only, and the
former direct-XUDP negative probe emitted the native UDP path instead; those
cases are recorded as coverage limitations, not negative passes. External
QUIC/UDP 443 remains `CONDITIONAL_ENVIRONMENT` and is not required by canonical
smoke. The accepted 5A and 74-row ledgers remain authoritative for their
documented additional boundaries and combinations.

After each child suite finishes, the runner redacts configured credential
values from retained text logs and removes generated JSON client/server
configurations that contain fixture UUIDs, Encryption strings, or private
keys. It also removes generated PEM/key files after their owning fixture
processes have stopped. The original fixture templates remain represented by
their frozen file hashes; runtime configurations and private key material are
not retained.

This contract does not claim that every accepted matrix row runs in each smoke.
The mixed TCP/Generic UDP Mux child combination, all appearance/path cross
products, XUDP cross-parent reassociation, and full XHTTP source-selection
matrix remain evidenced by the accepted 74-row ledger or deterministic tests.
Live accepted-path no-fallback assertions are retained in the 5A evidence and
focused deterministic tests; this canonical runner's bad UUID and flow probes
are not counted as that assertion.

The summary distinguishes `PASS`, `FAIL`, `SKIP_ENVIRONMENT`, and
`SKIP_UNSUPPORTED`. A mandatory local case that fails must remain `FAIL`; it
must not be changed into an environment skip or hidden by retry logic. The
canonical runner currently recognizes one narrow environment classification:
external REALITY target DNS resolution failure. All other nonzero suite results
remain failures until evidence demonstrates an external-only cause.

For VLESS-4F.6, `scripts/live_smoke/validate_canonical_run.py` checks the
top-level suite inventory through the existing `acceptance.aggregate` helper,
then verifies the detailed REALITY negatives, local UDP and routing markers,
Encryption rows, distinct 1RTT/resumed 0RTT connection evidence, exact payload
hashes, supported XHTTP mode results, and expected packet-down rejection. The
three-run closure uses the existing `acceptance.aggregate_sequence` helper to
require three complete ordered records with identical release, client, and
frozen-manifest identities.

VLESS Encryption and UDP live smokes start a local REALITY loopback target
(`smoke_start_reality_target`) and materialize server configs with that `dest`,
so camouflage/dest fetch does not depend on reaching `www.microsoft.com:443`.
Fixture JSON still lists `www.microsoft.com` for `serverNames` and as the
template `dest`; the harness rewrites `dest` at runtime only. Encryption smokes
also pick an ephemeral local HTTP application port (unless
`SMOKE_ENC_LOCAL_HTTP_PORT` is set) and materialize client/server listener
ports from the canonical runner's `SMOKE_SERVER_PORT` / `SMOKE_SOCKS_PORT`.

Standalone scoped REALITY runs use the configured external download URL by
default. The canonical VLESS-4F.6 invocation overrides application URLs with
the hashed loopback fixture above, so public web availability is not a counted
run dependency.

For diagnosis, use `RUST_LOG` with normal tracing filters. The source also
provides `RUST_XRAY_DEBUG_TLS13_PLAINTEXT`,
`RUST_XRAY_DEBUG_VLESS_PLAINTEXT`, and
`RUST_XRAY_DEBUG_TLS_RECORD_PREFIX`; these can expose bounded plaintext or
record previews and are for controlled debugging only. DNS timing/options use
the `RUST_XRAY_DNS_*` and `RUST_XRAY_MUX_DNS_*` names defined in
`src/dns/options.rs`.

Typical signals are: an accepted-path error after REALITY admission means close,
not fallback; a TLS truncation identifies a partial TLS record/handshake; the
VLESS message `connection closed before vless request` is a clean early close;
`vision direct relay started` marks the reader transition; a discarded stale
Mux event indicates generation filtering; XUDP logs should retain one GlobalID
across reattach; and an inflight DNS waiter failure after leader cancellation
means a subsequent query should become leader. These signals narrow the owning
state machine before changing code.
