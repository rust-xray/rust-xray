# VLESS Mux.Cool compatibility notes

This records the current Mux.Cool inbound implementation in `src/mux/`, checked
against Xray-core wire semantics. It is a scoped inbound status document, not a
claim of complete Mux.Cool or Xray-core parity.

VLESS-4F.5E reran the plain Mux TCP, Generic Mux UDP, XUDP, Vision+XUDP, and
same-parent mixed TCP/Generic UDP rows on final release
`e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`. Fresh
Encryption 1RTT reruns cover the same applicable data paths across native,
xorpub, and random; accepted resumed 0RTT rows remain retained on that exact
artifact. Vision Generic UDP and empty OptionData retain their deterministic
evidence classes.

| Wire item | rust-xray behavior |
| --------- | ------------------ |
| Frame metadata | Reads bounded metadata and optional data payload |
| Session ID | 16-bit `mux_id`; retained in child/association responses |
| Statuses | `New`, `Keep`, `End`, and `KeepAlive` |
| Network metadata | TCP and UDP, with IPv4, domain, and IPv6 destinations |
| TCP | Concurrent children with split readers and a bounded downlink queue |
| Generic UDP | Persistent per-SessionID association; routed outbound and stats |
| XUDP | GlobalID-managed association with reattach, expiry, and rebuild |
| DNS `:53` | Numeric destinations use the in-process DNS fast path |

A TCP `New` creates a child relay. Multiple TCP children can be active at once.
A duplicate TCP `New` SessionID replaces its existing child; this is an explicit
intentional divergence documented in the compatibility matrix.

A generic UDP `New` creates a persistent association. Subsequent `Keep` frames
can supply a destination override or reuse the existing association. Replies are
encoded as UDP `Keep + Data` frames. `End` or session shutdown cleans up workers
without stopping unrelated children.

A Mux parent follows Xray's sampled empty-parent shutdown policy: a 60-second
monitor closes it only after the current and prior session samples are empty
and no new session was added between them. An initially empty parent closes at
about 60 seconds; active TCP, generic UDP, or XUDP children keep it open, and
the last child's termination is observed on a later check. This is not a fixed
connection lifetime. See the [VLESS-4F.3C.3 closure
record](development/vless-4f-closure.md#empty-mux-parent-timeout) for the
pinned source comparison and deterministic regressions.

XUDP associations are keyed by GlobalID rather than only the parent Mux ID. A
detached association can reattach to a new parent, destination-less `Keep` is
valid for the attached association, broken outbounds are rebuilt, and detached
associations expire.

Numeric Mux DNS `:53` is a special in-process `DnsEngine` route and intentionally
bypasses the normal router. The special domain-name `:53` resolver hook is
deferred; generic UDP domain destinations are independently supported through
their routed UDP association.

## Vision and VLESS Encryption

Vision native UDP is rejected. A Vision Mux parent accepts UDP child
substreams, including Generic UDP and XUDP, and rejects TCP children during
child dispatch. Generic UDP under Vision is deterministic-only here; the 5B
fresh 1RTT live matrix covers Vision+XUDP. VLESS Encryption is transparent to
the Mux dispatcher: 1RTT and actual resumed 0RTT transport combinations have
official-client live coverage in their recorded matrices. Vision
`COMMAND_DIRECT` is blocked under VLESS Encryption, so encrypted traffic
cannot bypass CommonConn.

The VLESS-4F.6 canonical smoke repeated live Mux TCP, Generic Mux UDP, XUDP, and
Vision+XUDP assertions in three consecutive runs. Mixed Mux child isolation and
the broader path cross-product remain evidenced by the accepted 74-row ledger
and deterministic tests; this smoke does not claim that every matrix row ran in
each repetition. See the [4F closure ledger](development/vless-4f-closure.md#vless-4f6--final-canonical-closure).

## Evidence

- `tests/unit/mux/` covers parsing, TCP children, packet UDP, and XUDP lifecycle.
- `vision_mux_accepts_generic_udp` and
  `vision_mux_tcp_rejected_while_udp_path_unchanged` cover the Vision child
  command restriction deterministically.
- `scripts/live_udp_smoke/run-live-udp-smoke.sh` covers native UDP, generic Mux
  UDP, XUDP, persistence, and routing with local services.
- `scripts/live_vless_encryption_smoke/` covers encrypted 1RTT Mux/XUDP and
  deterministic 0RTT transport cases.
