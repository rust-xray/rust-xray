# Compatibility status

**Branch:** `experiment`<br>
**VLESS-4F.6 published source baseline:** `2824d2a2ef4abf0d7d3553a3933793d3c927524f`<br>
**Xray-core reference:** [XTLS/Xray-core](https://github.com/XTLS/Xray-core)
v26.9.9 at `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`<br>
**REALITY reference:** [XTLS/REALITY](https://github.com/XTLS/REALITY)
at `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`

This is the authoritative, current feature-status document. It records observed
code and test/harness behavior, not an assertion of production readiness, full
parity, or drop-in compatibility.

## Scope

`Working` means the named rust-xray inbound/runtime behavior exists. `LIVE PASS`
means a repository harness exercises it with local networking and, where stated,
an upstream client. `DETERMINISTIC PASS` means unit or deterministic integration
coverage only. `REJECTED BY PROTOCOL` is an intentional validated rejection.

## VLESS inbound

| Feature | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| TCP | Working | LIVE PASS | Shared transport/routing dispatch |
| UUID authentication | Working | unit + live | Xray-compatible request UUID lookup |
| Custom string ID | Working | unit + live | UUIDv5 mapping |
| `flow=""` | Working | LIVE PASS | Standard TCP relay |
| `xtls-rprx-vision` TCP | Working | LIVE PASS | Padding/unpadding and `COMMAND_DIRECT` relay |
| Native `command=Udp` | Working | LIVE PASS | Persistent framed UDP relay; IP/domain destinations |
| Mux TCP | Working | LIVE PASS | Mux.Cool TCP children |
| Parallel Mux TCP | Working | DETERMINISTIC PASS | Split readers and bounded downlink queue |
| Generic Mux UDP | Working | LIVE PASS | Persistent per-SessionID associations, IP/domain destinations |
| XUDP | Working | LIVE PASS | GlobalID and reattach lifecycle |
| DNS fast path | Working, scoped | LIVE PASS + unit | Explicit matching Mux UDP rules use the shared router/outbound; unmatched numeric `:53` uses `DnsEngine` |
| HandlerService dynamic users | Working | unit + API | Add/remove VLESS users without config rewrite |

VLESS-4F.3 overall, 4F.4A, 4F.4B, 4F.4C, and scoped VLESS-4F.4D are READY.
VLESS-4F.4E closes the supported integration scope, including the split-session
XHTTP Freedom timeout and response-worker cleanup correction. These are
bounded closures with pinned source comparison, deterministic regressions, and
pinned-client runs; they do not claim complete Xray parity. VLESS-4F.5A through
5E and VLESS-4F.5 overall are READY for their recorded supported scope. The 5C
actual-resumption matrix passed all 24 native, xorpub, and random
appearance/path candidates with a distinct new accepted REALITY connection
and server-confirmed Encryption 0RTT. The 5E closure reran all eight plain
VLESS rows and all 24 fresh Encryption 1RTT rows on one final release, then
retained 5C/5D evidence only after exact release digest equivalence. VLESS-4F.6
is READY after three consecutive complete canonical smoke runs on the same
final release, pinned official Xray 26.9.9 client, and frozen harness manifest.
VLESS-4F overall is READY within the documented supported forward scope;
VLESS-5A Reverse baseline and parity audit is READY, with implementation gaps
recorded in the audit. VLESS-5B closes dynamic Reverse account downgrade,
distinguishable empty Reverse outbound configuration, and transactional parent
registration. VLESS-5C closes the Control wire codec, internal control-session,
portal drain, worker-selection, and bounded bridge-pool lifecycle findings for
the tested TCP scope. VLESS-5C.1 closes occupied-parent reclamation, stale
session ownership, strict measured traffic, and directly attributable
replacement evidence for plain raw/TCP Reverse. G01/G02/G03 passed on one final
release; the official-only G04 reference remains unattributed because its logs
do not expose stable parent identity or ACTIVE/DRAIN state. VLESS-5D implements
dynamic HandlerService Reverse accounts, managed Reverse bridge outbounds,
shared-tag removal, and deterministic parent/selected-route byte accounting.
VLESS-5D is not READY: pinned live gRPC, official-Xray, full StatsService
reset/online, and complete API acceptance matrices remain open. General user
UDP/XUDP and broader transport combinations also remain open.
See the [VLESS-5B closure](development/vless-5b-closure.md) and
[VLESS-5C closure](development/vless-5c-closure.md) and
[VLESS-5C.1 closure](development/vless-5c1-closure.md).
This scoped status does not establish full Xray-core parity or production
readiness.

See [VLESS-4F.4E](development/vless-4f-closure.md#vless-4f4e--integration-final-closure)
for the final supported integration evidence, current release provenance, and
limitation ledger. The 5B section records the fresh 1RTT Encryption matrix;
the 5C section records actual resumed 0RTT on new connections across all 24
appearance/path candidates. The earlier 4D sections retain the detailed
accepted-path and XHTTP subsystem evidence.

## Traffic statistics and accounting

VLESS-4F.4B establishes independent user, inbound-system, and selected-outbound
accounting boundaries for the supported forward paths. Stats flags remain
independent: `stats: {}` creates the manager but does not enable collection;
`policy.system` controls system directions, and the authenticated user's
`policy.levels` controls user uplink/downlink/online. Online maps use active
connection reference counts and source IP text matching Xray.

Plain TCP and Raw/REALITY inbound system counters include VLESS framing.
XHTTP inbound system counters attach to the assembled logical body after HTTP
parsing: they include VLESS framing and Mux metadata, but exclude HTTP headers
and HTTP/2 frames. Authenticated-user and selected-outbound scopes remain
independent. Accepted Raw/REALITY accounting includes VLESS Encryption framing.
Native UDP user/outbound totals are datagram payload; inbound system totals
include TCP request/response and UDP framing. Mux parent counters include
parent wire metadata, while selected child outbound counters are attributed to
the actual route. Runtime route selection does not fall back to the default
outbound for statistics.

StatsService `GetStats`, `QueryStats`, `GetSysStats`, online methods, reset
behavior, canonical and legacy service names are covered by deterministic and
external-client tests. Two scoped divergences are documented: on the raw/TCP
reference path, Xray 26.9.9's first buffered VLESS response may omit initial
bytes from its inbound system counter, while Rust counts the actual accepted
write; the paired XHTTP Go/Rust comparison has matching final totals. Rust does
not expose Go runtime/GC metrics and returns zero for those GetSysStats fields. See
[VLESS-4F.4B](development/vless-4f-closure.md#vless-4f4b--statistics-and-accounting-parity).

## VLESS Encryption

| Feature | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| `mlkem768x25519plus` inbound | Working | unit + upstream vectors | Validated parser and NFS key chain |
| Modes: `native`, `xorpub`, `random` | Working | unit + 24-row fresh 1RTT LIVE PASS | All three modes passed ordinary TCP, Vision, Native UDP, Mux TCP, Generic Mux UDP, XUDP, Vision+XUDP, and mixed Mux server paths; appearance does not replace authentication |
| 1RTT | Working | LIVE PASS across all 24 mode/path candidates | Fresh Encryption handshake is separately observed after REALITY TLS; ticket issuance and CommonConn |
| 0RTT | Working | LIVE PASS across all 24 appearance/path candidates | Ticket-bearing 1RTT followed by a server-confirmed resume on a distinct accepted REALITY connection; stored server session state and CommonConn reuse |
| Ticket/session cache | Working | unit | Bounded to 1024 sessions; expiry pruning |
| Replay protection | Working | unit | Per-ticket exact NFS replay key; fresh valid NFS may reuse ticket |
| TCP / Vision / Vision+XUDP | Working | LIVE PASS 1RTT and resumed 0RTT across native, xorpub, and random | Vision TCP and Vision XUDP retain the Encryption stream boundary; Vision native UDP remains rejected |
| Mux TCP / Generic Mux UDP / XUDP / mixed Mux | Working | LIVE PASS 1RTT and resumed 0RTT across native, xorpub, and random | Resumed Mux parent verified; Generic UDP has no GlobalID, XUDP has GlobalID children, and mixed TCP/Generic UDP children were exact |
| Native UDP | Working | LIVE PASS 1RTT and resumed 0RTT across native, xorpub, and random | Resumed native command is `Udp`; Vision native UDP remains rejected |
| VLESS outbound Encryption | Partial foundation | DETERMINISTIC PASS | Simplified `encryption:"none"` and `mlkem768x25519plus.native.1rtt`; outbound `xorpub`, `random`, and `0rtt` remain rejected. Not complete or official-client live verified. |

## UDP, Mux, and XUDP

VLESS-4F.4A applies configured Freedom timeout policy to the supported forward
paths. A routed Freedom outbound selects `policy.levels[settings.userLevel]`;
the authenticated VLESS user level does not select Freedom's relay timeout.
Omitted Freedom `userLevel` is 0. With no `app/policy` section, default level 1
has a 600-second `ConnectionIdle`; level 0 and other default levels use 300
seconds. When `app/policy` is configured, explicit levels start from the
300-second/1-second `SessionDefault`, partial fields retain those defaults,
and missing levels also use `SessionDefault`. Explicit zero values are retained.

Ordinary TCP and Vision TCP use the selected Freedom level's sampled
`ConnectionIdle`, `UplinkOnly`, and `DownlinkOnly` windows. Native VLESS UDP
uses the selected level's `connIdle` and directional settings when routed
directly or through Freedom. Routed non-Freedom TCP streams do not receive a
Freedom timeout. Their outbound-specific timeout rules are separate; Rust
VLESS outbound user-level parity remains partial. Routed non-Freedom Native
UDP retains its existing relay defaults pending that outbound-specific work.
The legacy
`RUST_XRAY_VLESS_UDP_DOWNLINK_GRACE_MS` override fills `downlinkOnly` only when
the selected policy level omits that field; explicit configuration, including
zero, takes precedence. Native UDP releases its socket on timeout,
cancellation, or error.

Mux TCP children use the routed Freedom level's sampled `ConnectionIdle`; a
Mux End closes the child. Generic Mux UDP uses the routed Freedom level's
`ConnectionIdle` and refreshes the sampled window on uplink and downlink
traffic. XUDP applies that timeout to its active routed outbound, while its
detached GlobalID grace and the Mux parent idle monitor retain their separate
lifetimes. Blackhole UDP retains Xray's separate randomized 30–90 second
inactivity timeout. These paths preserve their protocol-specific lifecycle
rules; no single timer is shared across them.

The upstream comparison, red/green regressions, live cases, and validation are
recorded in [VLESS-4F.4A](development/vless-4f-closure.md#vless-4f4a--freedom-policy-and-timeout-parity).

Native UDP tracks payload bytes during the relay and releases the association
on timeout, cancellation, or error. Generic Mux UDP uses persistent
associations and routes each opening destination through the runtime router.

Native UDP framing has a two-byte length prefix and the Rust decoder is bounded
to 65,535 payload bytes. Actual datagrams remain limited by the host UDP stack.
On the verified macOS loopback host, IPv4 and IPv6 accepted 9,216-byte
datagrams and rejected 9,217 bytes. Pinned Xray 26.9.9's VLESS client writer
emits at most 8,190-byte payloads; its packet reader uses an 8,192-byte buffer,
and its length reader divides larger frames into 8,192-byte chunks. Therefore
the Rust path's larger payload support is an implementation extension, not a
claim of symmetric large-datagram interoperability with that client. The live
client matrix covers the shared tested range; larger boundaries are verified
by deterministic Rust loopback tests.

XUDP tracks associations by GlobalID, permits cross-parent reattach, accepts a
destination-less `Keep` for an attached association, rebuilds a broken outbound,
and expires detached sessions. Its workers and generic Mux UDP report payload
bytes through the active stats session.

| Area | Status | Verification | Notes |
| ---- | ------ | ------------ | ----- |
| Mux frame parser (`New`/`Keep`/`End`/`KeepAlive`) | Working | unit | TCP and UDP metadata |
| TCP children | Working | LIVE PASS | Multiple children supported |
| Generic UDP | Working | LIVE PASS | Persistent SessionID associations |
| XUDP manager | Working | LIVE PASS | GlobalID, reattach, cleanup, rebuild |
| Numeric DNS `:53` fast path | Working, scoped | LIVE PASS + unit | Explicit matching UDP rules use selected handler/policy/accounting; unmatched requests retain the project `DnsEngine` fast path |
| Domain DNS `:53` fast path | DEFERRED | unit/audit | Resolver hook not wired for this special path |
| Mux duplicate `New` SessionID | INTENTIONAL DIVERGENCE | unit | Replaces the existing child/association |

Vision rejects native UDP. Vision Mux permits the XUDP form but rejects ordinary
Mux at the VLESS flow validation layer, matching the implemented restrictions.

The Rust Vision relay propagates directional TCP EOF: after draining buffered
Vision data it shuts down the opposite write half and continues the surviving
direction. Pinned Xray 26.9.9's Freedom relay uses `buf.Copy` and does not
propagate EOF with `CloseWrite`; the SOCKS client path also did not expose a
successful application half-close in the live probe. Rust's deterministic
padded, direct, and padded-to-direct half-close regressions pass. The stronger
Rust half-close behavior is a verified extension; no claim is made that the
stock client preserves this application operation end to end.

Generic Mux UDP and XUDP retain their separate empty-payload behavior. A present
zero-length Generic Mux `OptionData` is a zero-length UDP datagram. XUDP follows
the pinned Xray packet-reader behavior: absent and present-empty payloads do
not emit a UDP datagram. The official SOCKS client did not round-trip an empty
datagram; these cases are covered by protocol-specific deterministic tests.

## Vision

`xtls-rprx-vision` supports the inbound padding/unpadding path, `COMMAND_DIRECT`,
and the classic REALITY direct relay. On encrypted VLESS traffic, direct is
explicitly blocked: VLESS Encryption always remains the traffic layer. Vision
native UDP is rejected. Vision Mux/XUDP behavior is governed by the restrictions
above. Full splice/zero-copy parity is a **PROTOCOL GAP**; DIRECT relay is not
described as splice parity.

## REALITY

| Feature | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| Pre-auth / fallback | Working | LIVE PASS | SNI, AEAD, short ID, version, time-window order |
| X25519 pre-auth | Working | unit + live | Standalone client share |
| X25519MLKEM768 pre-auth | Working | unit | Two-pass share selection for auth |
| Hybrid TLS 1.3 KEX | Working | unit | ML-KEM-768 encapsulation + X25519, 64-byte secret |
| Target KEX mirroring | Working | unit | Observed X25519 or hybrid target group must match client share |
| ML-DSA-65 | Working | LIVE PASS | Seed validation and certificate extension patch path |
| Position-6 camouflage | Working | unit | Encrypted application-data camouflage |
| Post-handshake record detection/cache | Working | unit + probe harness | `dest × serverName × ALPN` cache |
| CCS/useless-record tolerance | Working | unit + probe harness | Dynamic policy after verified Finished |
| `limitFallback*` | Working | unit | Pre-auth fallback only |
| Encrypted overflow alert | Working | unit | Fatal `unexpected_message`, best effort |
| Accepted-path no-fallback | Working | unit + live | TLS/VLESS/encryption failures close |

TLS 1.3 AES-GCM and ChaCha20-Poly1305 accepted-path suites are supported; the
two CCM suites are rejected. The post-handshake probes use rustls rather than
the exact upstream uTLS fingerprints, and complete probe timing parity remains
deferred. REALITY accepted-path session resumption is not implemented.

## Routing

| Feature | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| `RuntimeRouter` | Working | unit + API + data plane | Static and dynamic rules |
| VLESS outbound routing | Working, scoped | unit | `RoutedOutbound::Stream`; `encryption:"none"`, `flow:""`, plain TCP only |
| Default outbound | Working | unit | First registered; reassigned after removal |
| Domain/IP rules and `DomainStrategy` | Working | unit + integration | `AsIs`, `IpOnDemand`, `IpIfNonMatch` |
| DNS integration | Working | unit | In-process DNS engine for supported paths |
| GeoSite / GeoIP | Working | unit + integration | Asset loading and matchers |
| Protocol sniff matcher / webhook | Working | unit | Runtime route context |
| Balancers | Working | unit + integration | random, roundRobin, leastPing, leastLoad |
| `RoutingService` | Working | API | `TestRoute`, rule mutation, `GetBalancerInfo` |

`attributes` matching and process metadata have compiler/TestRoute support but
not complete production extraction for remote VLESS clients. That is a scoped
**PROTOCOL GAP**. Reassigning the default outbound after removal is an
**INTENTIONAL DIVERGENCE** from the upstream behavior that clears it. The
unmatched numeric Mux DNS fast path remains a project-specific route, default
Freedom-policy, and outbound-accounting bypass. Explicit matching UDP routing
rules are evaluated before that fast path and use their selected outbound.
See [VLESS-4F.4C](development/vless-4f-closure.md#vless-4f4c--routing-and-runtime-integration-parity)
for the red/green regression, upstream comparison, API/data-plane comparison,
and live counters.

## API and RemnaNode

| Surface | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| StatsService | Working | unit + API | Supported stats/runtime surface |
| HandlerService | Working | unit + API | Dynamic VLESS users and supported in/outbound CRUD |
| RoutingService | Working | unit + API | Runtime router mutations and tests |
| LoggerService | Working | unit + API | `RestartLogger` for supported sinks |
| ObservatoryService | Working | unit + API | Standard/Burst health and balancer health input |
| Reflection | Working | API | Optional v1 and v1alpha |
| Direct listen modes | Working | unit + API | TCP, filesystem Unix, Linux abstract Unix, Commander |
| RemnaNode 3.3.2 | Working, scoped | fixture + Linux E2E tests/harness | Implemented API/runtime surface only |

RemnaNode 3.3.2 integration has been verified for the currently implemented
API/runtime surface. The Linux Docker harness still requires a real Node secret
and environment, so it is not a universal live CI claim.

## Transports

| Transport | Status | Category |
| --------- | ------ | -------- |
| raw / legacy TCP with REALITY | Working | — |
| Plain raw/TCP without REALITY | HandlerService dynamic path only | Scoped support |
| XHTTP `stream-one`, `stream-up`, `packet-up`, server `auto` over REALITY HTTP/2 | Experimental, LIVE PASS | TRANSPORT GAP; stream-up selected Freedom expiry and response EOF verified in 4F.4E |
| Ordinary TCP, Native UDP, VLESS Mux TCP, generic Mux UDP, XUDP, and mixed Mux TCP/UDP over XHTTP `stream-one`, `stream-up`, and `packet-up` | Experimental, LIVE PASS (18/18 scoped HTTP/2 candidates in 5D) | TRANSPORT GAP |
| XHTTP HTTP/1.1 packet-up chunked upload | Partial, DETERMINISTIC PASS | TRANSPORT GAP |
| XHTTP packet-down, XHTTP XMUX | Gated/unavailable | TRANSPORT GAP |
| Vision or VLESS Encryption over XHTTP | Rejected at startup | TRANSPORT GAP |
| Plaintext/TLS-only XHTTP, TLS-only VLESS, HTTP/3 XHTTP server | Rejected at normalization | TRANSPORT GAP |
| REALITY over gRPC / WebSocket | Rejected at startup | TRANSPORT GAP |

An unavailable transport does not imply that the shared VLESS protocol behavior
is absent from the raw/REALITY transport.

## Live verification

| Harness | Coverage category | Current documented result |
| ------- | ----------------- | ------------------------- |
| `make live-smoke` | Canonical serial live runner | VLESS-4F.6 accepted three consecutive complete runs on release SHA-256 `e152f2f3…14722929`, pinned Xray 26.9.9, and one frozen manifest; detailed evidence is in the 4F closure ledger |
| `scripts/live_udp_smoke/run-live-udp-smoke.sh` | LIVE PASS | Native UDP, generic Mux UDP, XUDP, routing; Vision-native-UDP rejection |
| `scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh` | LIVE PASS | Encrypted 1RTT TCP, Vision, Mux, XUDP, UDP and modes |
| `scripts/live_vless_encryption_smoke/run-live-vless-encryption-0rtt-smoke.sh` | LIVE PASS | All 24 candidate rows: native, xorpub, and random resumed TCP, Vision, Native UDP, Mux TCP, Generic Mux UDP, XUDP, Vision+XUDP, and mixed Mux |
| `scripts/live_vless_reverse_smoke/run-live-vless-reverse-smoke.sh` | Historical LIVE PASS; VLESS-5A rerun failed at the half-close payload assertion | Pinned Xray 26.9.9 reached the Rust REALITY portal, registered an Rvs parent, and routed a child to the local echo target; the runner's `shutdown(SHUT_WR)` probe received an empty response. Pinned upstream Mux treats `End` as terminal. The old pass is not backed by a checked-in report and was not reproduced in 5A. |
| `scripts/vless_5c/official_reverse_interop.py` | VLESS-5C.1: G01/G02/G03 `LIVE_VERIFIED`; G04 `REFERENCE_ONLY_UNATTRIBUTED` | On release SHA-256 `c463af27…63227c` with pinned Xray 26.9.9, G01 and G02 each completed 259 exact exchanges (257 sequential before replacement evidence), zero measured retries/failures, distinct DRAIN→ACTIVE replacement, replacement-child attribution, original-child continuity, and process/resource cleanup. G03 completed 321 exact exchanges, including 32 simultaneous children, DRAIN/replacement, and zero remaining Rust workers, tasks, application sessions, or control sessions. G04 completed 259 exact exchanges and observed an ordered control-child End/open, but cannot prove parent identity, direct state, or child attribution from official logs. Full ordered evidence and counters are in the [VLESS-5C.1 artifact directory](../../rust-xray-artifacts/vless-5c.1/official-interop/final-release-c463af27/role-matrix.json). |

The scripts produce their own reports; this repository does not store a single
current aggregate report, so no new test counts are invented here. Upstream
client-harness limitations and deterministic-only rows are identified in
[VLESS Encryption 0RTT](vless-encryption-0rtt.md). Per-case actual-resumption
identity, payloads, route/accounting, and artifacts are in the VLESS-4F.5C
execution ledger.

## Missing and deferred

- **PARTIAL:** VLESS Reverse supports reverse-only startup and HandlerService
  users, accepted
  `RequestCommandRvs` parents, TCP Mux children, protobuf ACTIVE/DRAIN control,
  portal drain, two-pass worker selection, and a bounded owned bridge pool.
  The focused final-release G01/G02 official Xray role combinations and G03
  Rust↔Rust case pass exact loopback payload checks; G01/G02 also exercise 257
  sequential children, DRAIN, replacement, and post-replacement transfer.
  Internal control uses UDP `New` at `reverse:0`, but does not enable user UDP or
  XUDP Reverse forwarding. Dynamic Reverse-tagged outbounds own supervised
  bridge pools. HandlerService removal invalidates the tag route even when
  multiple users share it, matching Xray's tag scoped removal. Deterministic
  parent and selected-outbound byte counters cover their declared boundaries;
  full StatsService reset/online parity and dynamic live gRPC interoperability
  remain open. Broader transport/flow applicability and full VLESS-5
  interoperability remain open.
  See the [VLESS-5 Reverse audit](development/vless-5-reverse-audit.md),
  [VLESS-5B closure](development/vless-5b-closure.md),
  [VLESS-5C closure](development/vless-5c-closure.md), and
  [VLESS-5D closure](development/vless-5d-closure.md).
- **PARTIAL:** VLESS outbound foundation: simplified settings, `encryption:
  "none"`, `flow: ""`, plain TCP dial, per-mux-child dialing, bridge-side
  reverse, and REALITY client transport (`security: "reality"`, X25519;
  deterministic auth round-trip plus a full in-process handshake mirror in
  `tests/unit/reality/client.rs`) and native UDP outbound (`command=Udp`
  association; deterministic loopback in `tests/unit/vless/outbound.rs`) and
  outbound VLESS Encryption (`mlkem768x25519plus.native.1rtt`, X25519 and
  X25519+ML-KEM NFS chains; encrypted loopback through a live encrypted
  inbound in `tests/unit/vless/outbound.rs`) are working. Vision flow, TLS
  (non-REALITY) client transport, `xorpub`/`random` appearance modes, `0rtt`
  outbound handshakes, and the ML-KEM-first NFS chain remain explicit
  fail-fast rejections; the outbound ClientHello has no uTLS fingerprint
  parity.
- **PROTOCOL GAP:** remaining outbound protocol ecosystem, FakeDNS, DNS
  inbound/dokodemo hijack, and full Xray DNS behavior.
- **PERFORMANCE DIFFERENCE / DEFERRED:** Vision kernel splice/zero-copy parity;
  the current accepted DIRECT relay preserves payloads but does not implement
  Xray's platform-specific splice path.
- **PROTOCOL GAP:** REALITY accepted-path resumption; exact uTLS probe
  fingerprint/timing parity; complete remote process/attribute metadata
  extraction.
- **TRANSPORT GAP:** the unavailable XHTTP/gRPC/WebSocket forms listed above.
- **DEFERRED:** domain-name Mux `:53` DNS fast path; DoH/hostname DNS servers;
  general logging configuration fields such as `dnsLog` and `maskAddress`.

## Current roadmap

1. VLESS-5A Reverse baseline and audit (READY)
2. VLESS-5B authorization and portal registration ownership (closed for its
   scoped findings; Reverse remains partial)
3. VLESS-5C control-channel and bridge lifecycle parity (closed for its scoped findings)
4. VLESS-5D routing and Reverse accounting
5. VLESS-5E transport and Encryption applicability
6. VLESS-5F role interoperability and VLESS-5G final closure
