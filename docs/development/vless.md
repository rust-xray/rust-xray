# VLESS inbound

The VLESS request starts with the version and UUID, followed by optional flow
metadata, command, destination address/port, and any bytes coalesced after the
request header. `src/vless/inbound.rs` reads it incrementally with a bounded
header size; `src/vless/protocol.rs` owns byte layout. UUID authentication uses
the selected logical inbound's user manager; custom string IDs are mapped to
the Xray-compatible UUIDv5 form. Dynamic users change that manager through the
Handler API without rewriting the config file.

The authenticated flow determines the relay. Empty flow supports TCP, native
UDP, and Mux. `xtls-rprx-vision` enables Vision's framing constraints; it
rejects native UDP and ordinary Mux where the matrix says so. The command and
destination are routed through `RuntimeRouter` when configured, otherwise the
normal outbound path is used. Initial payload must be forwarded exactly once
after the response header; readers must handle headers and first payload split
across arbitrary transport reads or coalesced in one read.

Request EOF has three distinct meanings. Zero bytes followed by clean EOF is a
clean early close, useful when a peer closes before a request. A partial header
followed by EOF is a truncation error. Once a complete request is parsed,
normal relay and its command-specific close rules apply. Do not turn truncation
into a successful empty request.

Native UDP keeps a framed association until uplink EOF and permits a bounded
downlink grace period. Mux owns independent TCP children and persistent UDP
associations; [mux-xudp.md](mux-xudp.md) describes those lifecycles. Stats are
attached after user lookup and record the protocol path's payload accounting.
VLESS Encryption, if configured, wraps the VLESS stream before this parsing
layer; [vless-encryption.md](vless-encryption.md) describes why Vision cannot
escape that layer. The pinned upstream comparison policy is in
[upstream-parity.md](upstream-parity.md).

## Reverse (`RequestCommandRvs`)

Current Xray VLESS Reverse is **not** the legacy top-level `"reverse":
{ "bridges": ..., "portals": ... }` block (rejected by current upstream). The
supported model is reverse-only inbound users plus a dynamically registered
reverse outbound tag.

### Wire

| Field | Rvs value |
| --- | --- |
| Command | `0x04` (`RequestCommandRvs`) |
| Address/port on wire | omitted (same as Mux) |
| Decoded destination marker | `v1.rvs.cool` (internal; not sent as ordinary TCP destination) |

Pinned upstream reference: Xray-core @
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`
`proxy/vless/encoding/encoding.go`. Golden bytes for UUID
`00000000-0000-0000-0000-000000000001` with empty addons:
`000000000000000000000000000000010004` (see
`scripts/vless_upstream_vectors/`).

### Portal config (inbound user)

```json
{
  "id": "00000000-0000-0000-0000-000000000002",
  "reverse": { "tag": "rvs-out" }
}
```

Rules:

- Presence of `reverse` makes the account **reverse-only**; TCP/UDP/Mux forward
  commands are rejected after authentication.
- Only `RequestCommandRvs` is accepted for that account.
- `reverse.tag` must be non-empty; inbound `reverse.sniffing` is rejected.
- Legacy top-level reverse JSON is unsupported in rust-xray config.

HandlerService preserves valid Reverse intent. An absent `Account.reverse`
retains ordinary VLESS behavior. A present valid Reverse tag creates a
Reverse-only managed user; empty messages, missing/empty/whitespace tags, or
Reverse sniffing return `INVALID_ARGUMENT`. `AddInbound` validates every user
before creating its listener or publishing users. Dynamic and startup users use
the same authentication and command authorization path.

### Runtime (portal side)

After VLESS authentication and response header:

1. Revalidate the user still exists with the same reverse tag.
2. Register a mux **client** worker on the parent stream.
3. Wrap it in a portal worker. The private control session is a Mux UDP `New`
   for `reverse:0` with no initial payload; the portal sends protobuf Control
   messages as UDP `Keep` payloads. This packet-shaped session is only for
   lifecycle signaling and does not enable user UDP or XUDP Reverse forwarding.
4. Expose `reverse.tag` as a dynamic `Reverse` outbound for `RuntimeRouter`.
5. Routed TCP to that tag opens mux child streams on registered parents.

Resource limits (implementation hardening, non-wire-visible): up to 32 parent
workers per reverse tag; mux client concurrency matches existing mux limits.

Parent registration reserves bounded capacity before creating workers. A
pending-registration owner closes the Mux parent and aborts the control task on
error or cancellation. Commit verifies the endpoint generation and publishes
the worker and Reverse outbound atomically with respect to registry mutation.
Removal advances the tag generation; stale pending registrations cannot publish
into a removed or replacement endpoint. Failed initial registration leaves no
endpoint or Reverse outbound. Successfully committed endpoints/outbounds remain
available at zero workers so the portal can reconnect. Dropping an old
registration removes only its pointer-identical worker. Explicit close joins
the parent and control task. These are registration ownership guarantees, not
drain/replacement scaling.

Backpressure (rust-xray mux client): parent write queue depth 64
(`PARENT_WRITE_QUEUE`); per-child downlink queue depth 32
(`SESSION_DOWNLINK_QUEUE`). Producers await capacity rather than dropping
payload bytes; parent or child cancellation wakes blocked tasks.

Duplicate registration: additional parents for the same reverse tag are accepted
until the per-tag worker cap; `limit + 1` returns `ResourceBusy`. Stale parent
cleanup removes only the matching worker instance (pointer identity), never a
replacement registration.

Half-close: client write shutdown on a reverse mux child sends mux `End` on the
uplink. In pinned Xray 26.9.9, `common/mux/server.go::handleStatusEnd` closes
the entire child session, so Reverse does not provide a portable TCP
half-close-with-response guarantee. The deterministic Rust fixture
`reverse_child_half_close_through_mux_dispatch` exercises a more permissive
in-process peer; it is not upstream parity evidence. The existing live probe
shuts down its write side and therefore races this terminal `End` against the
echo response.

Dynamic user removal: an active Rvs parent registered before removal stays until
its connection closes; new Rvs attempts for a removed reverse-only user fail
authentication. Existing reverse children through a live parent continue until
that parent disconnects.

Stats (portal child TCP, pinned upstream @ `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`):
mux child application bytes are attributed to the inbound tag/user via the
dispatcher link; parent mux framing is not separately double-counted as
application traffic. rust-xray records the coalesced initial payload once at
reverse dispatch and `copy_bidirectional` relay bytes on the VLESS↔mux child
path only (exact counter tests in `tests/unit/vless/reverse_integration.rs`).

Control protobuf: `app/reverse/config.proto::Control` is generated from the
pinned schema. `state` is enum field 1 (`ACTIVE=0`, `DRAIN=1`) and `random` is
bytes field 99. Because field 99's length-delimited key is 794, its wire tag is
the two-byte varint `9a 06`. The Rust decoder accepts unknown fields and
preserves unknown enum numbers, bounded to 256 wire bytes. At runtime the bridge
supports ACTIVE and DRAIN; it ends the control child and closes a parent that
repeats an unsupported state so it cannot consume a worker slot indefinitely.
Go's random payload length is 1–64 bytes; Rust production messages use the
same range.

Portal lifecycle: the first heartbeat runs immediately and sends ACTIVE.
The monitor evaluates every 2 seconds and sends another ACTIVE when its
counter reaches 1 modulo 5 (every 10 seconds). The persistent control child is
included in Mux lifetime total connections. When total connections exceed 256
(the control child plus 256 application children), the portal sends exactly one
DRAIN Keep and then End for the control session. DRAIN does not close the
parent or existing application children.

If the control write queue is closed, Rust marks the control lifecycle DRAIN
and closes the control session. If the underlying parent writer fails after a
Keep was queued, the Mux parent closes and the bridge supervisor reconnects.
Pinned Go's `task.Periodic` stops the heartbeat task on `WriteMultiBuffer`
error without marking DRAIN; the portal worker's 24-hour inactivity timer then
closes its Mux parent if no later heartbeat updates it.
Rust's fail-fast parent recovery is an intentional lifecycle difference. The
portal task joins the control session's End/unregister cleanup before normal
completion.

Worker selection is two-pass. The first pass selects the least-active worker
that is ACTIVE, open, and not full. Only when that pass has no candidate does
the second pass allow a non-full DRAIN worker; closed and full workers remain
excluded. The per-tag capacity reservation, epoch validation, pointer-identity
cleanup, atomic publication, same-tag sharing, and ordinary outbound collision
checks remain in force.

### Bridge side (rust-xray)

A simplified VLESS outbound with `settings.reverse.tag` owns a bridge pool at
startup (`src/vless/reverse/bridge.rs`). Each worker dials and registers an RVS
parent, then runs the shared Mux server path. The Reverse-only internal UDP
control session is stored by Mux ID, decodes ACTIVE/DRAIN Keeps, and never
reaches DNS, XUDP association management, `RuntimeRouter`, or an ordinary
destination socket. A normal Mux session targeting the literal domain
`reverse` is routed normally outside this Reverse-specific handler.

The monitor evaluates immediately and every 2 seconds. It starts a worker when
there are no ACTIVE workers, or when integer average ACTIVE child count is
greater than 16. Each pending dial is owned and at most one dial is pending per
outbound; startup registration gets three bounded attempts. The pool owns at
most 32 connecting, ACTIVE, DRAIN, or closing parent resources combined.

A DRAIN parent remains owned while it has admitted application children or
pending child setup. Empty-parent retirement shares a synchronous admission
gate with child setup, so a stale active-load metric cannot make the owner
retire a parent after a child has been accepted. Closing parents remain in the
owned JoinSet until their task finishes. An empty DRAIN parent releases its
slot, after which a bounded replacement attempt may start. At the hard cap the
supervisor preserves occupied DRAIN parents, logs saturation once, and waits
for a parent to become empty or close naturally. It does not create overflow
workers or promise immediate replacement while all slots are occupied.

Portal registration uses a per-tag reservation cap of 32 for this Rust
runtime. A remote or independently configured portal may enforce another
limit; failed registration is rolled back and retried with bounded backoff,
without reclaiming healthy parents. Portal application dispatch first selects
an ACTIVE worker and falls back to a DRAIN worker only when no ACTIVE worker
has room. If every owned portal worker is full, a new dispatch fails with
`no mux client worker available`; it is not queued without bound. Bridge-side
Mux admission against a parent already retiring receives an explicit terminal
End. These bounded admission failures preserve existing children and recovery
continues after capacity returns.

Finite retry and worker caps, safe empty-parent retirement, owner-side
admission ordering, and held task ownership are Rust hardening differences
from upstream's unbounded worker creation. General Reverse user UDP/XUDP,
dynamic Reverse outbounds, Reverse accounting expansion, and other
transport/flow combinations remain outside this stage.

Routed dispatch to a reverse-tagged VLESS outbound is an explicit
`InvalidInput` error: a bridge outbound is not a forward proxy target.

The VLESS-5C focused loopback harness is
`scripts/vless_5c/official_reverse_interop.py`. It exercises official Xray
26.9.9 portal + Rust bridge, Rust portal + official bridge, Rust↔Rust, and the
official reference pair using local echo destinations and exact payload
checks. Rust Reverse portal and bridge roles use the supported Raw/REALITY
transport path in these cases. This focused evidence does not close the broader
VLESS-5F matrix or general Reverse UDP/XUDP support.

## VLESS outbound (increment 1: foundation)

The outbound side exists with explicit, narrow scope: simplified settings only,
`encryption: "none"`, `flow: ""`, plain TCP dial (`streamSettings` absent or
`security: "none"`). Everything else fails fast at startup with an explicit
unsupported error.

### Wire

The client request is the byte-exact inverse of the inbound parser:
`encode_vless_request` in `src/vless/protocol.rs` (round-trip and golden
vector tests in `tests/unit/vless/protocol.rs`, including the upstream Rvs
request `000000000000000000000000000000010004`). The response header is
consumed by `read_vless_response_header` (bounded; addons length is inherently
`u8`-capped). For `flow: ""` the addons field is empty — no protobuf Addons
message on the wire.

### Config

Simplified outbound JSON only:

```json
{
  "protocol": "vless",
  "tag": "portal-out",
  "settings": {
    "address": "portal.example.com",
    "port": 443,
    "id": "00000000-0000-0000-0000-000000000001",
    "encryption": "none"
  }
}
```

- `settings.vnext` (legacy full form) is rejected explicitly.
- `encryption: "mlkem768x25519plus.native.1rtt.<pub-keys>"` runs the client
  1-RTT VLESS Encryption handshake beneath the VLESS protocol layer
  (`build_native_client_hello` + `client_1rtt_handshake` in
  `src/vless/encryption/client_session.rs`): OS-random hello, self-describing
  server padding (sealed length record), and a CommonConn traffic stream.
  `xorpub`/`random` appearance modes and `0rtt` handshakes are explicit
  fail-fast rejections; any non-empty `flow` is rejected.
- `settings.reverse.tag` runs the bridge supervisor described below.
- If a `reverse` object is present in startup JSON, its tag is required and must
  be nonempty after trimming; an absent object remains ordinary VLESS. Missing,
  empty, and whitespace-only tags fail startup validation. Reverse sniffing is
  rejected. A valid startup Reverse tag remains supported.
- `streamSettings.security: "reality"` is supported: `src/reality/client.rs`
  builds the auth ClientHello (X25519 share doubles as the TLS key share;
  session_id carries the AES-256-GCM auth block) and completes the TLS 1.3
  handshake against the shared `tls13` machinery. Scope: X25519 only (an
  X25519MLKEM768-mirroring portal fails fast with `Unsupported`); ClientHello
  fingerprint parity with uTLS is not implemented (same divergence class as
  the rustls-based post-handshake probes). `"tls"` and other securities are
  explicit fail-fast rejections.

The typed API form is `xray.proxy.vless.outbound.Config`
(`proto/proxy/vless/outbound/config.proto`): exactly one receiver with one
user is supported. `OutboundProtocol::Vless` entries store the dial parameters
in the proto config and decode on demand at dial time
(`vless_outbound_dial_from_handler_config`).

Dynamic `AddOutbound` installs a runtime-owned bridge supervisor for a valid
Reverse-tagged VLESS config. Add returns after local validation and publication;
remote parent registration is asynchronous and retried while the supervisor is
alive. `RemoveOutbound` removes the outbound handler, cancels and joins its
worker pool, and releases owned resources. The typed outbound `reverse_tag` is
a proto3 scalar with no presence bit: omitted and explicitly empty values are
wire-identical and mean ordinary VLESS; whitespace-only is rejected.
VLESS-5D provides exact byte-boundary tests for Reverse parents and selected
portal outbounds; complete StatsService and pinned live gRPC parity remains
unverified. See [VLESS-5D](vless-5d-closure.md).

### Runtime

`connect_routed_outbound` (`src/routing/dispatch.rs`) dials VLESS outbounds
into `RoutedOutbound::Stream` (a boxed `AsyncReadWrite` stream); freedom TCP
remains `RoutedOutbound::Tcp`. Native VLESS UDP over an outbound opens a
`command=Udp` association into `RoutedOutbound::UdpVless`
(`src/vless/outbound.rs`): framed `[u16 length][payload]` uplink datagrams to
the fixed request destination, a decoded downlink queue, and uplink-EOF
shutdown with the server's bounded post-EOF downlink grace. The inbound native
UDP path and generic Mux UDP/XUDP associations both consume the association
through the shared relay (`src/vless/udp_relay.rs`). Per-packet destination
overrides are not representable on a native association and fail fast. Mux
children routed to a VLESS outbound dial one child request per substream.

### Vision and VLESS Encryption

Pinned upstream includes `RequestCommandRvs` in the Vision (`xtls-rprx-vision`)
path. rust-xray routes reverse parent and child relays through the same
CommonConn/Vision machinery as forward TCP; no raw DIRECT bypass around VLESS
Encryption.

### REALITY invariant

Before REALITY acceptance, ordinary fallback may still apply. After REALITY
acceptance, a failed Rvs registration or reverse relay error is terminal (no
fallback to `dest`).
