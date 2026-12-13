# XHTTP Compatibility Notes

Status as of VLESS-4F.4D.2 (2026-12-13). This is a scoped server-side
integration record, not a claim of full Xray transport parity.

## Pinned upstream behavior

Reference: Xray-core `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9).
The comparison used:

- `transport/internet/splithttp/dialer.go`: `decideHTTPVersion` and `Dial`.
- `transport/internet/splithttp/hub.go`: `ServeHTTP`, `upsertSession`,
  request classification, and listener connection construction.
- `transport/internet/splithttp/upload_queue.go`: packet sequence reassembly.
- `infra/conf/transport_method.go`: `SplitHTTPConfig.Build` and mode parsing.
- `proxy/vless/inbound/inbound.go` and `app/dispatcher/default.go`: VLESS
  connection dispatch and downstream runtime.

The official Xray client chooses its own wire pattern. In `Dial`, `auto`
resolves to packet-up generally, but to stream-one with REALITY; when REALITY
has `downloadSettings`, it resolves to stream-up. The pinned REALITY client
does not choose packet-up from `auto`. The server's `auto` mode is independent:
the hub accepts stream-one, stream-up, and packet-up request shapes. The Rust
server now does the same request-pattern selection; a GET on a session path
waits for the corresponding upload to identify stream-up versus packet-up.

The upstream client opens a session download GET before its upload path. For
stream-up it then opens a POST body; for packet-up it posts sequence numbers
starting at zero, with concurrent posts allowed. HTTP request arrival order can
still differ from client call order. The upstream hub creates a logical
connection from the session GET, pairs upload readers through a listener-wide
session registry, and uses that GET's socket peer as the logical connection's
remote address. It only honors forwarded-address headers listed in trusted
socket settings. The Go listener reaps sessions that never receive their GET;
the active request context owns the attached logical connection. Its
`stat.Connection` boundary is the logical request-body/response-body stream,
not HTTP headers or HTTP/2 frames. The pinned listener's download response uses
`Content-Type: text/event-stream` (unless `NoSSEHeader` is configured), plus
`X-Accel-Buffering: no` and `Cache-Control: no-store`, to discourage middlebox
buffering and caching; Rust sets the corresponding streaming response headers.

Upstream's listener supports HTTP/1, HTTP/2, h2c, and HTTP/3 according to its
TLS and listener configuration. The pinned client selects HTTP/2 for REALITY,
HTTP/1.1 without TLS, and otherwise follows negotiated protocol settings.
Packet-down is rejected by the pinned client configuration parser. XHTTP XMUX
is a separate client transport-pooling feature; it is not VLESS Mux.

## Rust server behavior and capability matrix

The Rust XHTTP parser runs only after a REALITY connection is accepted. Its
tested pinned-client path is REALITY over HTTP/2. It does not expose a
standalone plaintext/TLS XHTTP listener or an HTTP/3 server. Forward request
bytes enter the existing shared VLESS handler through the XHTTP bridge.

| Mode or combination | HTTP/security | Rust path and behavior | Evidence | Classification |
| --- | --- | --- | --- | --- |
| Default / explicit `stream-one` | HTTP/2 over REALITY | One POST at the configured path; one shared VLESS dispatch; body streams both ways | Official Xray 26.9.9, exact local target responses | `EXPERIMENTAL_VERIFIED` |
| Client `auto`, no download settings | HTTP/2 over REALITY | Pinned client selects stream-one; server auto accepts the POST shape | Official client mode logs and server request logs | `EXPERIMENTAL_VERIFIED` |
| Explicit `stream-up` | HTTP/2 over REALITY | GET and POST share one validated session ID; either leg can attach first; one VLESS dispatch | Official client and deterministic upload-first/download-first tests | `EXPERIMENTAL_VERIFIED` |
| Client `auto` with separate download settings | HTTP/2 over REALITY | Pinned client selects stream-up; GET and POST both reached the same configured Rust listener in the tested setup | Official client logs show stream-up; exact local response | `EXPERIMENTAL_VERIFIED` |
| Explicit `packet-up` | HTTP/2 over REALITY | GET plus sequenced POSTs share one session and one VLESS dispatcher; ordered upload assembly | Official client; deterministic duplicate, out-of-order, bounds, and early-downlink regressions | `EXPERIMENTAL_VERIFIED` |
| Server `auto` with explicit packet-up client | HTTP/2 over REALITY | Sequence POST selects packet-up; session GET waits for that session's upload mode | Final-release official-client exact 32-byte response | `EXPERIMENTAL_VERIFIED` |
| HTTP/1.1 packet-up chunked upload | HTTP/1.1 transport fixture | Chunked upload is streamed and bounded; no full-body read | Seven local HTTP/1.1 integration tests and live harness probe | `PARTIAL` |
| HTTP/1.1 stream-one chunked upload | HTTP/1.1 transport fixture | Not implemented; the parser rejects this body form | Deterministic rejection coverage | `UNSUPPORTED_COMBINATION` |
| Native VLESS UDP over XHTTP stream-one | HTTP/2 over REALITY | Shared VLESS `Udp` command reaches the native UDP relay | Official Xray local datagram echoes and selected-outbound stats | `EXPERIMENTAL_VERIFIED` |
| VLESS Mux TCP / generic Mux UDP / XUDP over XHTTP stream-one | HTTP/2 over REALITY | Shared VLESS Mux dispatcher owns children/associations; XUDP is VLESS packet encoding | Official Xray local TCP/UDP probes, isolation and selected-outbound stats | `EXPERIMENTAL_VERIFIED` |
| XHTTP packet-down | N/A | Unsupported; Rust returns `501 Not Implemented` and the pinned client rejects the mode before dialing | Official client config failure; deterministic rejection path | `UNSUPPORTED_FEATURE` |
| XHTTP XMUX | HTTP/2 client transport pooling | No server-side XHTTP XMUX protocol or scheduler | Rust returns unsupported for the transport mode | `UNSUPPORTED_FEATURE` |
| Vision over XHTTP | REALITY / HTTP/2 | Flow is rejected during config normalization | Deterministic startup rejection | `UNSUPPORTED_COMBINATION` |
| VLESS Encryption over XHTTP | REALITY / HTTP/2 | Encryption is rejected during config normalization; no handshake wrapper is skipped or misparsed | Deterministic startup rejection | `UNSUPPORTED_COMBINATION` |
| Plaintext or TLS-only XHTTP; HTTP/3 XHTTP server | As configured | No matching Rust listener path in this build | Listener/runtime boundary inspection | `UNSUPPORTED_COMBINATION` |

VLESS Mux over XHTTP is distinct from XHTTP XMUX. The former has scoped live
evidence; the latter remains unavailable. Likewise, XUDP over XHTTP is the
VLESS Mux XUDP encoding in the tested stream-one path, not an XHTTP packet-down
mode.

## Session assembly and resource bounds

`stream-one` preserves HTTP body prebuffer bytes across the transport boundary,
then exposes one logical duplex stream. Fragmented VLESS headers and initial
payload are handled by the shared VLESS parser. Response writes remain live
while the request body is open; HTTP/2 does not wait for full upload completion.

`stream-up` correlates GET and POST by a validated path session ID. `packet-up`
uses GET `/xhttp/{session}` and POST `/xhttp/{session}/{seq}`. Per-request EOF
does not close the logical upload stream. Unique packet bodies are committed in
sequence order; duplicate sequence uploads are not forwarded a second time.
Out-of-order packet chunks remain buffered until the entire earlier packet is
committed. Post bytes, pending post count, session count, and upload channels
are bounded. Session ID state is isolated between the stream-up and packet-up
managers.

Both split modes accept download attachment before or after upload. The
VLESS handler may produce response bytes before the GET handler is attached,
so each mode retains an early response queue capped at 32 chunks and 512 KiB.
Overflow is returned to the VLESS relay as an I/O failure instead of silently
dropping payload or growing an unbounded vector. Active download queues are
bounded as well. A session is removed on bridge or request termination and by
the idle cleanup worker. Packet-up's download receive idle timeout is 30
seconds; the default session idle lifetime is 30 seconds. Limits and idle
timeouts are distinct from VLESS/Freedom relay policy.

Concurrent packet-up sessions use independent registries and input queues.
Duplicate download attachment is rejected; duplicate upload/sequence behavior
is covered by deterministic tests. Stream-up/packet-up upload attachment uses
a shared synchronous mode guard: a same-ID cross-mode collision returns HTTP
409, and cleanup shares the guard so a terminated session can be reused safely.
A stale XHTTP worker cannot mutate a replacement session or start a bridge on a
runtime created after the original session ID was reused. Upload and download
attachment both use the mode guard, so a GET-first cross-mode collision is
rejected too. The Rust bridge currently starts VLESS dispatch on the
upload leg and therefore captures source metadata from that physical request.
The Go hub constructs its logical connection from the GET peer. Same-client
source IP routing is verified; if the GET and upload arrive from different
peers, source-port/IP selection can differ. The Rust path ignores untrusted
forwarded-address headers because it has no trusted-proxy configuration.

## Shared runtime, policy, and accounting

All three implemented modes call the shared forward VLESS handler. The same
strict Addons parser, user authentication, command validation, runtime user
manager, router, selected outbound, Freedom policy, and relay implementation
are used. Each logical session enters VLESS authentication once even when it
uses multiple HTTP requests. Stream-up and packet-up preserve the socket
metadata passed from the upload request; arbitrary `X-Forwarded-For` is not
trusted.

The route regression required both `xhttp-routed@example.test` and source
`192.168.30.220/32`, selected `xhttp-alt-freedom`, and recorded
`xhttp-default-blackhole` at 0/0. The authenticated user and selected outbound
each recorded 207 uplink and 226 downlink bytes. The final routed artifact
does not include an inbound system-counter snapshot. This demonstrates
the Rust boundary: system inbound counters wrap decrypted REALITY application
bytes before HTTP/2 parsing, so they include HTTP/2 frames and headers; user
and selected-outbound counters wrap the shared VLESS dispatcher stream, so
they exclude HTTP framing but include VLESS framing. The pinned Go XHTTP
listener's `stat.Connection` instead wraps the logical HTTP body connection.
The two systems' inbound totals therefore have different boundaries.

Online tracking is registered once per authenticated logical VLESS dispatch,
uses the original socket source IP, and is reference-counted until the HTTP
session closes. The official-client test observed one active online session
and `192.168.30.220`, then an empty online map after the client shut down. The
local loopback address is intentionally excluded from OnlineMap. Freedom relay
timeouts come from the selected outbound's `settings.userLevel` in the shared
handler; authenticated user level continues to determine user-stat policy.
The route run verified the selected Freedom and independent counters; it did
not perform a dedicated timeout-expiry measurement.

## Live artifacts and limitations

The current pinned-client harness is
`scripts/live_xhttp_smoke/run-live-xhttp-smoke.sh`. Final-release artifacts are
under `/private/tmp/vless4d2-upstream/xhttp-live-final-rerun/`;
server-auto/explicit-packet-up evidence is under
`/private/tmp/vless4d2-upstream/xhttp-auto-server-packet-up-final/`; route and
StatsService evidence is under `/private/tmp/vless4d2-upstream/xhttp-routed-final/`;
the Native UDP/Mux/XUDP matrix is under
`/private/tmp/vless4d2-upstream/xhttp-combinations-final/`.

The final smoke passed default, auto, stream-one, stream-up, packet-up, and
auto with separate download settings. Each successful request used HTTP/2 and
REALITY and returned bytes matching the request payload SHA-256
`a7a73cc6f68e6044e28abcecd194cd810ba4886da1db97c47f7bf21d26477416`. The
official packet-down client config failed with `unsupported mode:
packet-down`, before a request reached the server. The local HTTP/1.1 chunked
probe passed; official HTTP/1.1 origin interoperability was not available
because the pinned REALITY client selects HTTP/2. The XHTTP smoke command
reports HTTP 200 and mode markers; exact payload integrity for packet-up,
server-auto packet-up, and the routed path is recorded in their dedicated
reports.

XHTTP remains experimental and scoped to these modes and combinations. Query
or header session placement, packet-down, XHTTP XMUX, Vision, VLESS Encryption,
plain/TLS-only XHTTP, and HTTP/3 remain outside the supported runtime path.
Packet-down is unsupported by this pinned client/server pair and returns
`501 Not Implemented` from the Rust runtime when a direct request reaches it.
