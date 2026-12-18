# API and runtime managers

`src/api` implements the meaningful Xray-compatible gRPC surface without
exposing generated protobuf internals as developer API. The service modules
adapt protobuf requests to runtime managers; `proto/` and `build.rs` own
generation. Direct listeners support the documented TCP, filesystem Unix,
Linux abstract Unix, and internal Commander modes. Plaintext gRPC is the
Xray-compatible default; direct TLS/mTLS is a rust-xray extension.

The implemented services are Stats, Handler, Routing, Logger, Observatory, and
optional reflection. Stats reads runtime counters. Handler manages supported
inbound/outbound objects and dynamic VLESS users. Routing reads/mutates runtime
rules and balancer state. Logger restarts supported sinks. Observatory provides
the health inputs consumed by eligible balancers. Generated service definitions
may contain more names than the meaningful runtime surface, so consult the
[compatibility matrix](../compatibility-status.md) before claiming support.

RemnaNode compatibility targets the implemented API/runtime behavior, currently
documented as scoped compatibility with RemnaNode 3.3.2. The integration notes
and local harness live in [remna-compat.md](../remna-compat.md); they do not
assert future panel or full Xray API compatibility.

## Dynamic VLESS Reverse

HandlerService preserves valid `Account.reverse.tag` on `AddUser` and VLESS
`AddInbound`. Reverse users authenticate through the same user manager as
ordinary users, accept only RVS, and reject TCP, UDP, and Mux. Empty Reverse
messages, missing or whitespace-only tags, and Reverse sniffing return
`INVALID_ARGUMENT`. `AddInbound` validates all users before creating the
listener or publishing runtime state.

`RemoveUser` removes the Reverse handler for its tag and advances its endpoint
epoch, matching pinned Xray's tag scoped removal behavior. Users sharing that
tag therefore share route availability: removing one account detaches the tag
route for all of them until a remaining or re-added user registers a new parent.
Pending registrations revalidate the account before commit; stale parents cannot
recreate a removed user's route. A different tag remains unaffected.

Valid Reverse-tagged VLESS `AddOutbound` installs a managed bridge supervisor
without waiting for a remote portal. The runtime owns its config, cancellation,
bounded parent pool, retries, and join. Temporary remote unavailability keeps
the supervisor retrying; `RemoveOutbound` detaches the outbound and joins the
supervisor. The proto3 `reverse_tag` scalar cannot distinguish omitted from
explicitly empty; empty means ordinary VLESS, while whitespace-only is
rejected. Full pinned live API parity remains part of VLESS-5D verification; see
the [VLESS-5D closure record](vless-5d-closure.md).
