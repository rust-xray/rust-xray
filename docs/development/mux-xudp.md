# Mux, generic UDP, and XUDP

Mux.Cool has a parent VLESS stream and per-`mux_id` children. Frames carry
`New`, `Keep`/data, `End`, and `KeepAlive`; the parent serializes responses while
TCP child reader tasks publish downlink events through a bounded channel.
`mux_id` is only meaningful within that parent. A duplicate TCP `New` replaces
the existing child as documented in the compatibility matrix.

Each TCP child owns an outbound writer and an abortable reader task. Replacing
or removing it aborts the reader, but an event may already be queued. The child
generation token accompanies every event so an event from generation N cannot
be applied to a replacement at generation N+1 with the same `mux_id`. Parent
shutdown aborts remaining tasks.

Mux parents use the pinned Xray 60-second sampled idle policy. An initially
empty parent closes at its first check. A parent with active TCP, generic UDP,
or XUDP sessions stays open; a newly added session or prior non-empty sample
defers shutdown until a later idle check. This is a sampled empty-parent policy,
not an unconditional lifetime. See the [VLESS-4F.3C.3 closure
record](vless-4f-closure.md#empty-mux-parent-timeout) for source semantics and
tests.

Generic Mux UDP creates a persistent routed association on `New`; `Keep`/data
uses it, `End` removes it, and replies retain the session association. Duplicate
`New` follows the documented replacement behavior. The opening destination is
routed; response association and idle lifecycle are kept with that session.

XUDP uses `GlobalID` as a cross-parent association identity and `mux_id` as the
current parent-local attachment. `New` creates or reattaches; `Keep` can carry
a destination or be destination-less while attached; `End` detaches/removes as
the state dictates. Detached sessions remain available for reattach until
expiry, and a sweeper removes expired state. A broken routed outbound is rebuilt
for the association rather than confusing it with a new `GlobalID`.

The global manager stores one association per nonzero eight-byte `GlobalID`.
Each parent attachment also carries a process-unique owner token. A `Keep`,
response, `End`, EOF cleanup, or cancellation cleanup is accepted only while
that token owns the association. This keeps a former parent with a reused
`mux_id` from detaching the replacement and lets the parent idle monitor count
only XUDP sessions still owned by that parent. Responses carry the same token
through the bounded parent queue and are checked again before the frame write.
Parent cancellation schedules the same detach transition as EOF; the normal
path retains its entry until detach completes so cancellation during cleanup
can retry it safely.

Reconnection setup is serialized by an association-local initialization mutex.
It does not hold the global GlobalID map while routing or opening UDP. A failed
initializer removes the cache entry only if its owner token still owns that
Initializing state, so a stale failure cannot delete a replacement owner.
Reattachment sends End to the previous parent-local mux session, matching
Xray's close of the old XUDP `Session`. A current-owner Keep write failure also
detaches only that association and queues End; other GlobalIDs remain active.

XUDP has no separate detached enum state: Rust `Expiring` represents the
upstream detached state. Reattachment changes it back through `Initializing`
to `Active`, clears the expiration deadline, and preserves the routed UDP
association when healthy. Expiration removes the GlobalID entry, aborts and
joins its worker tasks, then drops the routed socket.

Numeric Mux DNS `:53` has a deliberate in-process `DnsEngine` fast path;
domain-name special handling is deferred. Read [routing.md](routing.md) for
ordinary routing and [compatibility-status.md](../compatibility-status.md) for
intentional divergences and remaining restrictions.
