# XHTTP Compatibility Notes

Status as of VLESS-4F.5E (2026-12-14). All 18 accepted 5D HTTP/2-over-REALITY
positive rows remain applicable because the final release SHA-256 exactly
matches the accepted 5C/5D artifact. This is a scoped server-side integration
record. XHTTP modes remain experimental; this document does not claim full
Xray transport parity.

## Pinned upstream behavior

Reference: Xray-core `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9),
source at `/private/tmp/vless4d2-upstream/xray-core`.

- `transport/internet/splithttp/hub.go::ServeHTTP` parses HTTP headers and
  classifies the request before constructing `splitConn`. The GET download
  request supplies `splitConn.remoteAddr`; in split modes the connection reads
  from the session upload queue and writes to that GET's `ResponseWriter`.
  The listener then calls `h.ln.addConn(stat.Connection(&conn))`.
- `transport/internet/splithttp/hub.go::upsertSession` creates the shared
  session on whichever leg arrives first. A session without its GET is reaped
  after 30 seconds; after GET attachment, its life follows the GET request.
- `transport/internet/splithttp/connection.go::splitConn` exposes the chosen
  logical remote address. The listener accepts forwarded addresses only when
  configured trusted socket settings allow them.
- `transport/internet/splithttp/upload_queue.go` reassembles packet-up bodies
  in sequence order.
- `infra/conf/transport_method.go::SplitHTTPConfig.Build` handles mode aliases
  and client `extra` settings.
- `proxy/vless/inbound/inbound.go::Handler.Process` consumes the logical
  connection and dispatches through the shared VLESS runtime.

Because `stat.Connection` wraps the assembled body stream, it excludes HTTP
headers, HTTP/2 frames, and response framing. It includes VLESS request and
response framing and all bytes in the logical VLESS stream. The GET leg is the
source context for stream-up and packet-up, even when the upload leg arrived
first.

## Rust accounting boundary

At the published 4D.2 baseline, accepted REALITY application bytes were
accounted before HTTP parsing, so XHTTP inbound-system counters included
HTTP/2 headers and frames. That was a supported-path accounting discrepancy.
`src/reality/server.rs` now leaves inbound transport accounting disabled only
for XHTTP. `src/transport/xhttp/bridge.rs` attaches `StatsIo` to the assembled
logical body stream before the shared VLESS handler. Raw/TCP and fallback
accounting boundaries are unchanged.

The boundaries now are:

| Counter | Counted bytes |
| --- | --- |
| XHTTP inbound system | Bytes read from assembled upload bodies and bytes accepted by logical response writes; includes VLESS framing and any VLESS Mux metadata, excludes HTTP headers and HTTP/2 framing. Multiple packet-up POST bodies enter this wrapper once as the continuous logical stream. |
| Authenticated user | Shared VLESS dispatcher bytes after authentication; excludes XHTTP framing. Ordinary TCP records application stream bytes; Mux parent accounting includes its VLESS Mux wire metadata. |
| Selected outbound | Bytes attributed to the actual selected route. Mux child traffic is attributed to that child's selected outbound; the default route remains zero when another route wins. |

The stream-one counting regression asserts exact VLESS request/response
boundaries and resets the logical inbound counter through the shared registry.
`StatsIo` partial-write/read-error tests prove already-returned bytes remain
counted. An invalid-UUID bridge test proves the inbound counter is registered
before VLESS authentication; rejected input can increment inbound uplink, but
does not create user traffic, a response body, or outbound traffic. The same
ordering follows Go's listener call to `stat.Connection` before VLESS dispatch.

The paired final-release comparison used the same Xray 26.9.9 client, HTTP/2,
REALITY, stream-one, local target, and 55-byte fixed body with SHA-256
`a7a73cc6f68e6044e28abcecd194cd810ba4886da1db97c47f7bf21d26477416`.

| Server | Active inbound up/down | Active user up/down | Active selected outbound up/down | Final inbound up/down | Final user and selected outbound up/down |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust | 233 / 179 | 207 / 178 | 207 / 179 | 233 / 228 | 207 / 226 |
| Pinned Go | 233 / 180 | 207 / 178 | 207 / 179 | 233 / 228 | 207 / 226 |

Active downlink snapshots were sampled while the target response was arriving;
the 1-byte differences are observation timing, not final-total divergence.
Both implementations returned the exact same response hash and HTTP 200. The
final values show the boundary split: 233 uplink bytes are a 26-byte VLESS
request header plus 207 bytes of inner application stream; 228 downlink bytes
are a 2-byte VLESS response header plus 226 bytes of inner response stream.
User and selected-outbound totals are 207/226. The 55-byte fixed POST body is
inside the inner HTTP application request; the inner request also contains its
HTTP request line and headers. XHTTP's outer HTTP headers and frames are not
counted by the Rust logical inbound boundary.

No XHTTP first-write omission was reproduced in Go: its logical connection is
`splitConn`, not the syscall-backed raw/TCP connection implicated in the
separately documented upstream buffered-write accounting quirk. The live
XHTTP final totals agree, so Rust does not mimic that unrelated omission.

## Split-session source context

The 4D.2 path launched VLESS dispatch from the upload worker and used the
upload peer. That differed from Go's GET-owned logical connection. Rust now
stores the GET request's `RouteSocketMeta` in a watch channel and waits for it
before bridge dispatch in stream-up and packet-up. The selected GET metadata
flows into the actual shared VLESS handler, RuntimeRouter, and OnlineMap. A
session whose GET never attaches closes its waiting bridge after the bounded
peer wait; arbitrary `X-Forwarded-For` headers remain untrusted.

Deterministic tests cover GET-first and upload-first for both stream-up and
packet-up, distinct source IPs and ports, same-IP/different-port routing,
duplicate GETs, missing-GET cancellation, concurrent sessions, cross-mode
collisions, stale workers, and ID reuse. The actual packet-up dispatch test
uses a route matching GET peer `192.0.2.10:41001`; upload peer
`192.0.2.20:42002` resolves to the default route. The runtime forwards to the
local target through the GET-matched outbound, records online IP
`192.0.2.10` while active, removes it on close, and leaves the default
outbound at 0/0. Stream-up uses the same bridge entrypoint and GET-peer wait.

The official split-session run verifies stream-up and packet-up payloads with
Xray 26.9.9, HTTP/2, and REALITY. In the server-auto packet-up run, the official
client selected packet-up, the observed pattern was POST sequence 0 plus GET,
one VLESS TCP request authenticated, the 55-byte response hash matched, and
all four owned listener ports rebound. The official client uses the same
source address on both physical legs; distinct-peer selection is deterministic
runtime evidence rather than cross-host live evidence.

## Policy and lifecycle

The selected Freedom timeout is distinct from HTTP request timeout, HTTP
connection lifetime, XHTTP session idle cleanup, packet-up download receive
timeout, and VLESS handshake timeout. XHTTP session and packet-up download
defaults remain 30 seconds. VLESS handshake policy remains attached to the
authenticated user level. The Freedom relay timeout comes from the actually
selected outbound's `settings.userLevel`.

The stream-one case used authenticated level 0 with a 15-second `connIdle`, a
selected Freedom outbound at level 1 with `connIdle=5`, `uplinkOnly=4`, and
`downlinkOnly=3`, and the 30-second XHTTP session default. The stream-up
follow-up used the same policy with the official Xray 26.9.9 HTTP/2 REALITY
client. Its stream-up path carried one logical VLESS request over the split
upload/download session. The local target greeting was `READY`; six 11-byte
request chunks (66 bytes total) were echoed exactly over 2.733 seconds. After
the last activity the target observed EOF at 7.252 seconds, within the sampled
5-second policy window. The client-facing logical stream then observed clean
EOF at 8.253 seconds; the split download response did not wait for the
30-second XHTTP session timeout. The deterministic paused-time test continues
to cover sampled activity and directional timer behavior.

The pre-fix stream-up run delivered the same exact payload and target EOF at
7.289 seconds, but the client-facing stream stayed open through a 40-second
application deadline. Session closure removed the runtime entry without
dropped GET response senders, leaving the download receiver open. Session
closure now drops those senders after queued response bytes drain; the focused
regression proves receiver EOF and runtime removal. This is a bounded lifecycle
fix, not a change to the selected Freedom timer.

Session lifecycle regressions cover upload without GET, GET without upload,
cancellation before attachment, active bridge cancellation, early response
buffering, packet pending queues, duplicate and out-of-order uploads, stale
worker rejection, session reuse, and listener removal. The early response
queue remains capped at 32 chunks / 512 KiB. Session registries and active
queues stay bounded; close and idle cleanup remove only the runtime identity
they own. HTTP/1.1 chunked packet-up remains a local fixture pass; unsupported
HTTP/1.1 stream-one chunked upload remains rejected. The pinned REALITY client
uses HTTP/2, so no official HTTP/1.1 origin claim is made.

The official client completes normal stream-up/packet-up requests and the
smoke harness stops its owned client/server processes. It does not expose a
reliable control to cancel at every individual leg-attachment point; those
sequences are covered with deterministic cancellation and registry assertions.

## Transport configuration and runtime matrix

`normalize_config` is the startup JSON boundary. HandlerService decodes its
typed `InboundHandlerConfig` before registration and listener creation. A
normalization error therefore cannot create a partial listener. Plain VLESS
raw/TCP is supported by the dynamic HandlerService path; startup JSON only
creates VLESS REALITY listeners.

| Transport | Security | VLESS flow | Encryption | Normalization | Listener path / runtime result | Classification |
| --- | --- | --- | --- | --- | --- | --- |
| `raw` / `tcp` | REALITY | empty or TCP Vision where valid | VLESS none, 1RTT and supported 0RTT | both aliases normalize to RawTcp | shared raw transport; ordinary TCP, Vision, Native UDP, Mux and XUDP live paths | Supported scoped path |
| `xhttp` / `splithttp` | REALITY | empty flow | VLESS Encryption is rejected | both normalize to XHTTP | accepted REALITY app stream → HTTP parser → stream-one, stream-up, packet-up or auto → shared VLESS handler | Experimental, scoped HTTP/2 path |
| XHTTP supported mode | REALITY | empty flow | none | startup and HandlerService typed configs | default, stream-one, stream-up, packet-up, client auto, server auto packet-up, and tested separate-download auto; ordinary TCP, Native UDP, Mux TCP, generic Mux UDP, XUDP, and mixed Mux TCP/UDP were each exercised in stream-one, stream-up, and packet-up | Experimental, scoped HTTP/2 official-client evidence; 18/18 candidate rows passed on the identified 5D release |
| Plain `raw` / legacy `tcp` | none | empty flow tested | none tested | startup JSON explicitly rejected; HandlerService accepts `security_type=none` | dynamic raw listener reaches the plain VLESS handler | Supported dynamic path only |
| Raw/TCP | TLS only | any | any | startup normalization rejects | no TLS-only VLESS listener | Unsupported combination |
| XHTTP/SplitHTTP | none or TLS only | any | any | startup normalization rejects; HandlerService rejects before registration | no plaintext/TLS XHTTP listener and no downgrade to raw | Unsupported combination |
| XHTTP | REALITY | Vision | none | startup normalization rejects | no listener | Unsupported combination |
| XHTTP | REALITY | empty | VLESS Encryption | startup normalization rejects | no listener or ciphertext handoff to VLESS | Unsupported combination |
| REALITY gRPC | REALITY | n/a | n/a | explicit Unsupported error | no listener | Unsupported transport |
| REALITY WebSocket | REALITY | n/a | n/a | explicit invalid-input error | no listener | Unsupported transport |
| REALITY KCP/mKCP, HTTPUpgrade, Hysteria, unknown network | REALITY | n/a | n/a | explicit error | no transport downgrade | Unsupported transport |
| XHTTP packet-down / XHTTP XMUX | REALITY | n/a | n/a | packet-down is unsupported; a direct packet-down request returns `501 Not Implemented` | no packet-down or XMUX bridge | Unsupported feature |
| XHTTP packet-up | HTTP/1.1 local fixture | empty | none | local parser accepts bounded chunked request body; its download response uses `text/event-stream` | 7 deterministic TCP integration tests pass | Partial; no official H1 origin claim |
| XHTTP stream-one chunked upload | HTTP/1.1 | empty | none | request rejected | no chunked stream-one bridge | Unsupported combination |

VLESS Mux TCP and generic Mux UDP are VLESS features inside the XHTTP logical
stream; they are not XHTTP XMUX. VLESS XUDP is VLESS Mux packet encoding; it is
not XHTTP packet-down. VLESS Encryption 0RTT is separate from REALITY TLS
resumption.

HandlerService AddInbound runs normalization before any registration; the
current API regression confirms XHTTP listener creation, inherited policy,
listener removal, port release, and no partial listener on a rejected
Vision/XHTTP combination. Dynamic plain VLESS raw/TCP remains covered by the
HandlerService CRUD suite. Static and dynamic runtime users continue through
the shared user manager/router context; dynamic XHTTP inherits startup Freedom
policy rather than silently defaulting.

## Final-release artifacts

- 4D.3 paired final release:
  `/Users/iphizic/code/rust-xray/target/release/rust-xray`, SHA-256
  `61eaa9850e357e2da5367ec73c4873669f0ef8bd33aaa25a0d8d3ec0bb5ff2f2`.
- 4E current release for the stream-up timeout rerun:
  `/Users/iphizic/code/rust-xray/target/release/rust-xray`, SHA-256
  `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.
- Pinned official Xray client 26.9.9:
  `/private/tmp/vless4d2-upstream/official-client/xray`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Pinned Go Xray reference 26.9.9:
  `/private/tmp/vless4d2-upstream/xray-core/xray-reference`, SHA-256
  `65f7b06dcc5d6e523ef2b274b7008e1d89933f251f3557f922d7494b23e6d7e2`.
- Paired accounting: `/private/tmp/vless4d2-upstream/xhttp-accounting-4d3/report.json`.
- Final mode smoke: `/private/tmp/vless4d2-upstream/xhttp-final-release-4d3/report.txt`.
- Server-auto packet-up: `/private/tmp/vless4d2-upstream/xhttp-auto-server-packet-up-final/report.json`.
- Route/online/stats: `/private/tmp/vless4d2-upstream/xhttp-routed-final/report.json`.
- Selected Freedom timeout: `/private/tmp/vless4d2-upstream/xhttp-freedom-timeout-4d3/report.json`.
- Split-session stream-up timeout and cleanup:
  `/private/tmp/vless4d2-upstream/xhttp-split-freedom-timeout-4e/report.json`.
- Invalid-user accepted-path close: `/private/tmp/vless4d2-upstream/xhttp-invalid-user-final/report.json`.
- Native UDP, Mux, XUDP over XHTTP: `/private/tmp/vless4d2-upstream/xhttp-combinations-final/report.json`.

The VLESS-4F.6 canonical closure repeated the six supported HTTP/2 modes in
three consecutive runs with exact request/response comparisons through both
client inbounds and server-side request/bridge markers. Packet-down remained
the expected pinned-client unsupported case in every run. See the [4F closure
ledger](development/vless-4f-closure.md#vless-4f6--final-canonical-closure)
for release, harness, and artifact identities. This repeatability evidence does
not expand the supported XHTTP matrix.

The XHTTP status remains experimental and limited to the rows above. Packet-down,
XHTTP XMUX, Vision over XHTTP, VLESS Encryption over XHTTP, standalone
plaintext/TLS-only XHTTP, HTTP/3 XHTTP, REALITY over gRPC/WebSocket, and full
HTTP/1.1 official-client interoperability remain unsupported or unverified.
