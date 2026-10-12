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

### Runtime (portal side)

After VLESS authentication and response header:

1. Revalidate the user still exists with the same reverse tag.
2. Register a mux **client** worker on the parent stream.
3. Wrap it in a portal worker (control heartbeats to internal domain `reverse`).
4. Expose `reverse.tag` as a dynamic `Reverse` outbound for `RuntimeRouter`.
5. Routed TCP to that tag opens mux child streams on registered parents.

Resource limits (implementation hardening, non-wire-visible): up to 32 parent
workers per reverse tag; mux client concurrency matches existing mux limits.

Backpressure (rust-xray mux client): parent write queue depth 64
(`PARENT_WRITE_QUEUE`); per-child downlink queue depth 32
(`SESSION_DOWNLINK_QUEUE`). Producers await capacity rather than dropping
payload bytes; parent or child cancellation wakes blocked tasks.

Duplicate registration: additional parents for the same reverse tag are accepted
until the per-tag worker cap; `limit + 1` returns `ResourceBusy`. Stale parent
cleanup removes only the matching worker instance (pointer identity), never a
replacement registration.

Half-close: client write shutdown on a reverse mux child sends mux `End` on the
uplink while the downlink may still deliver queued response bytes; the parent
session stays alive until the parent byte stream closes.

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

Worker selection: rust-xray uses least-active among non-closed, non-full workers
(same broad policy as upstream `StaticMuxPicker.PickAvailable`); this is not
externally observable on the wire.

### Bridge side (interop only)

Full bridge/outbound parity is **not** in scope for this stage. Live smoke uses
upstream Xray as the bridge (`settings.reverse.tag` on simplified VLESS
outbound). See `scripts/live_vless_reverse_smoke/`.

### Vision and VLESS Encryption

Pinned upstream includes `RequestCommandRvs` in the Vision (`xtls-rprx-vision`)
path. rust-xray routes reverse parent and child relays through the same
CommonConn/Vision machinery as forward TCP; no raw DIRECT bypass around VLESS
Encryption.

### REALITY invariant

Before REALITY acceptance, ordinary fallback may still apply. After REALITY
acceptance, a failed Rvs registration or reverse relay error is terminal (no
fallback to `dest`).
