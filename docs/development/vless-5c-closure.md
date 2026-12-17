# VLESS-5C Reverse control and bridge lifecycle closure

**Stage status:** READY for RVS-5A-03, RVS-5A-04, and RVS-5A-10 within the
documented TCP Reverse scope. **VLESS-5 overall remains NOT_READY.** This
record appends to the VLESS-5A audit and VLESS-5B closure; it does not rewrite
their historical observations or transfer their evidence to this release.

## Scope and pinned source

The implementation follows the integrated VLESS Reverse path at Xray-core
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`. It is not based on the separate
generic `app/reverse` constructor. The inspected call path is
`proxy/vless/inbound/inbound.go::GetReverse` / `NewMux`,
`proxy/vless/outbound/outbound.go::Reverse.monitor`, and the shared Mux client,
server, frame, session, and periodic task implementations. REALITY source is
`8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`.

The pinned official reference is Xray 26.9.9, SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`. The
installed Xray 26.3.27 was not used. Initial source was clean at
`3ceba0a96b20ee193c8a54ec43b8a662d747d03e` on `experiment`; final uncommitted
release SHA-256 is
`ee9cdf9b8457b6d2d89d282d7077f1e02dd100cbf3ec0512ee0753dfe0a53ff4`. Source
identity and artifact hashes are in the external VLESS-5C execution ledger
and release provenance.

## Findings and upstream semantics

### RVS-5A-03 — Control protobuf wire format

The pinned schema is `app/reverse/config.proto::Control`: `state` is enum field
1 (`ACTIVE=0`, `DRAIN=1`) and `random` is bytes field 99. The length-delimited
field-99 key is varint 794, bytes `9a 06`. Go generates a 1–64 byte random
payload. Protobuf's omitted enum value decodes as ACTIVE; unknown enum integers
remain open enum values and unknown fields are ignored.

Rust now uses the generated pinned message through `src/vless/reverse/control.rs`.
It exposes typed ACTIVE, DRAIN, and preserved unknown state values; deterministic
serialization accepts supplied random bytes and production generation uses
1–64 bytes. Parsing is bounded to 256 wire bytes. Golden vectors are:

```text
ACTIVE + random ab cd: 9a 06 02 ab cd
DRAIN  + random ab cd: 08 01 9a 06 02 ab cd
```

The old assertion for the truncated `1a` key was removed. A standalone Go
oracle uses the pinned generated Xray message and
`google.golang.org/protobuf v1.36.12`; the final run checked Go→Rust and
Rust→Go semantic fields and exact bytes for both states, plus unknown enum 7.
The codec preserves unknown enum values, while the bridge rejects an
unsupported runtime state, ends that control child, and requests parent
shutdown. This prevents a live stream of unknown states from occupying the
bounded worker pool without ever becoming selectable.

### RVS-5A-04 — internal control session

Upstream opens the control child as UDP `New` to `reverse:0`, without initial
payload. Control values are later sent as Mux `Keep` payloads. Pinned Go emits
these Keep frames data-only because the protobuf buffer has no UDP metadata;
the Rust portal's UDP Keep encoding is also accepted by the official bridge.
The Mux ID remains registered for Keep and is removed only on terminal End.

`src/mux/session.rs::handle_reverse_mux_cool_inbound_with_env` intercepts this
address only in Reverse bridge execution. It stores one control ID per parent,
accepts New with or without a data field, accepts data-only and UDP Keep packet
forms, decodes bounded Control messages, processes End, and updates that
parent's metrics. Duplicate IDs and collisions with TCP, UDP, or XUDP sessions
are rejected deliberately. A second distinct reserved New receives End while
the first remains registered. Malformed control data ends the child and marks
the parent unusable. Unknown protobuf enum values remain decodable for forward
compatibility but are rejected by the runtime and close the parent. Valid Keep
does not generate an unknown-session End.

The internal channel never performs DNS, opens a destination socket, routes
through `RuntimeRouter`, or enters XUDP global association management. An
ordinary Mux child whose literal destination is `reverse` remains ordinary
traffic because interception is scoped to the Reverse bridge handler. This
private UDP session is lifecycle signaling only; general Reverse user UDP and
XUDP remain open finding RVS-5A-06.

### RVS-5A-10 — drain, selection, and replacement

The integrated portal's periodic task executes immediately, evaluates every
2 seconds, increments a modulo-5 counter, and sends ACTIVE at counter 1. Thus
the first ACTIVE is immediate and subsequent normal ACTIVE messages are 10
seconds apart. It checks drain threshold on each evaluation. The persistent
control session contributes to Mux total lifetime connections. The condition
is strictly greater than 256, so 256 application children plus the control
session triggers DRAIN at 257 total sessions. DRAIN is sent once as a Keep,
then the portal sends End for only the control child. Existing application
children remain available.

Portal selection in `src/vless/reverse/registry.rs` has two passes: prefer the
least-active nonclosed, nonfull ACTIVE worker; only when none is available,
select the least-active nonclosed, nonfull draining worker. Capacity
reservation, endpoint epoch validation, pointer-identity cleanup, atomic
publication, same-tag sharing, and ordinary outbound collision protection
remain in force.

The Rust bridge pool in `src/vless/reverse/bridge.rs` monitors immediately and
every 2 seconds. It starts a worker when there is no ACTIVE worker or the
integer average ACTIVE connection count is greater than 16. The control child
is included in active counts. It owns connecting and registered workers in one
`JoinSet`, permits one pending dial per outbound, performs at most three
initial attempts with bounded backoff, and caps connecting, ACTIVE, and
draining parent resources together at 32. DRAIN workers stay owned while
application children remain; an empty draining parent is closed to make
replacement capacity. If all 32 slots are owned and another worker is
required, the least-loaded eligible draining worker is asked to close and
stays owned until its task exits. Its children can close under this saturated
overload policy; other draining workers remain intact. This is the bounded
escape from permanent replacement starvation. Parent EOF, registration
failure, cancellation, and runtime shutdown remove and join owned tasks.

## Resource ownership and intentional differences

- `ReverseBridgeSupervisor::wait_ready` reports success only after RVS
  registration and an initial ACTIVE control message. Startup cancellation
  races both dialing and registration.
- `ReverseBridgeSupervisor::shutdown` cancels and joins the monitor; its
  `JoinSet` owns every parent. Parent shutdown allows a bounded grace period,
  then aborts and joins. `app.rs` retains supervisor handles and shuts them
  down on runtime exit and startup failure.
- A failed parent registration cannot publish a healthy worker. Portal parent
  registration retains the VLESS-5B reservation/epoch/identity transaction.
- Each reverse-tagged outbound has a separate pool and per-parent control
  metrics. Forward routing continues through the shared router and Mux
  dispatch; ordinary non-Reverse outbounds are unchanged.
- Rust's 32-parent limit and finite initial retry count are bounded-resource
  hardening. Upstream does not impose these same Rust-side caps. Empty draining
  parents are closed on a monitor pass to free capacity; children on a
  nonempty draining parent remain usable while capacity exists. If all slots
  are occupied and replacement is required, the least-loaded draining worker
  can be closed, including its children. The parent stays owned until cleanup
  completes. This deliberate saturated-overload policy trades that worker's
  child continuity for a bounded, live replacement path; it is not a wire
  difference.
- The integrated Go VLESS handler delays starting `Reverse.monitor` for two
  seconds; its periodic task then evaluates immediately and every two seconds.
  Rust first waits for a successfully registered ACTIVE parent, then evaluates
  its monitor immediately and every two seconds. This starts replacement
  decisions as soon as the owned pool is usable.
- If the control write queue is closed, Rust marks the lifecycle DRAIN and
  closes the control session. If the underlying parent writer fails after a
  Keep was queued, the Mux parent closes and the bridge supervisor reconnects.
  Pinned Go's `task.Periodic` stops on `WriteMultiBuffer` error without marking
  DRAIN; the portal worker's 24-hour inactivity timer then closes its Mux
  parent if no later heartbeat updates it. Rust's fail-fast parent
  recovery is intentional. The Rust portal awaits control End/unregister
  cleanup before normal task completion; successful heartbeat wire behavior is
  unchanged.

The implementation does not add dynamic Reverse `AddUser` or `AddOutbound`,
general UDP/XUDP Reverse forwarding, expanded Reverse accounting, additional
Vision or Encryption combinations, generic legacy Reverse, or unrelated
outbound parity. Dynamic Reverse APIs continue to fail closed under the
VLESS-5B behavior.

## Deterministic evidence

Final focused command `cargo test --lib reverse -- --nocapture`: **108 passed,
0 failed, 0 ignored, 1,824 filtered**. This run includes the paused-time
immediate bridge monitor regression. The initial sandbox attempt failed before
test execution because loopback binds returned `PermissionDenied`; the suite
was rerun with local networking enabled. That first attempt is not a product
failure.

Coverage added across `src/vless/reverse/control.rs`,
`tests/unit/mux/client.rs`, `tests/unit/mux/session.rs`,
`tests/unit/vless/reverse_portal.rs`, `tests/unit/vless/reverse_registry.rs`,
and `tests/unit/vless/reverse_bridge.rs` includes the A01–A13 codec/oracle
matrix; UDP control New with and without initial payload; repeated ACTIVE,
DRAIN/End ordering, malformed data, unknown enum fail-closed behavior,
duplicate/colliding IDs, parent EOF and
cancellation; immediate heartbeat, 10-second cadence, 256/257 lifetime
threshold, one DRAIN, and child survival; two-pass picking and stale endpoint
cleanup; failed dial/registration cleanup, reconnect, independent supervisors,
and load scaling. A paused-time clock test verifies an immediate bridge monitor
tick and the next evaluation exactly two seconds later. A lifecycle regression
shuts down with a draining parent and live application child. The cap=2 integration seam scales to two parents,
holds 16 children on one and one on the other, drains both, verifies the
least-loaded parent closes, registers a replacement, and transfers another
exact payload over a retained child. The pure cap-policy test also verifies
that the selected DRAIN worker is requested to stop and that releasing its
owned slot permits a replacement. The focused `bridge_supervisor_` filter
passes **6/6**.

The Rust↔Rust stress test transfers **1,024 sequential exact payloads** and
holds **32 exact concurrent application children**. It observes DRAIN-driven
replacement and monitor scaling, with **3 successful parent registrations**,
**2 observed ACTIVE messages**, **1 observed DRAIN message**, and **2
replacements**. It reaches a maximum of **3 simultaneous portal workers** and
leaves **0 portal workers, supervisor tasks, or application children** after
shutdown. The detailed output is in
`../rust-xray-artifacts/vless-5c/stress-tests/`.

The final default-parallel `scripts/check-project-consistency.sh` run passed
all **42 test suites**: **2,263 passed, 0 failed, 16 ignored, 0 filtered**.
The library binary reported 1,927 passed and 5 ignored; the 11 ignored external
API cases were run separately against the pinned tools. All consistency checks
passed. The log is in `../rust-xray-artifacts/vless-5c/workspace/`.

### API test environment race

VLESS-5B's default-parallel gate exposed
`start_xray_api_server_spawned_with_api_block` racing tests that changed the
process-global API TLS transport and certificate environment. The interfering
paths were the API server transport environment tests and the app test that
starts the API server while resolving transport configuration. The correction
is test-only: `tests/unit/env_lock.rs::EnvVarGuard` serializes and restores the
API transport variables across library tests, and `tests/api_transport.rs`
retains a local guard for its separate integration-test process. Production
defaults and certificate validation are unchanged. Three repeated default-
parallel API-focused runs each passed **40/40**. Disposition:
**`REPRODUCED_AND_FIXED`**.

## Official Xray role interoperability

`scripts/vless_5c/official_reverse_interop.py` uses dynamically selected
loopback ports, local echo destinations, exact-length and exact-content
payload assertions, and no TCP write half-close before the echo response. All
four final-release cases passed:

| Case | Roles | Exact payload and control evidence | Terminal child End records | Process wait statuses |
| --- | --- | --- | ---: | --- |
| G01 | Official portal + Rust bridge | 257 sequential exact payloads; ACTIVE logs; DRAIN; replacement parent; exact 49-byte post-replacement transfer | 258 | portal 0, bridge 0, client 0 |
| G02 | Rust portal + official bridge | 257 sequential exact payloads; ACTIVE logs; DRAIN; replacement parent; exact 49-byte post-replacement transfer | 257 | portal 0, bridge 0, client 0 |
| G03 | Rust portal + Rust bridge | exact 37-byte payload; heartbeat continuity with exact 45-byte payload; ACTIVE logs | 2 | portal 0, bridge 0, client 0 |
| G04 | Official portal + official bridge | exact 32-byte payload; heartbeat continuity with exact 40-byte payload; reference control path | 2 | portal 0, bridge 0, client 0 |

The harness requires at least two terminal child-session records per case;
records come from the Rust bridge parser or pinned Go Mux session logs. For
G01/G02, final logs show two registrations, at least three ACTIVE/control
log observations, one open initial control channel plus replacement, and
`drain_observed=true` / `replacement_observed=true`. Evidence classification
is `LIVE_VERIFIED` for the tested role pairs and local TCP payloads; G04 is the
official executable reference oracle. This is focused VLESS-5C evidence, not
the comprehensive VLESS-5F transport/interoperability matrix. The final matrix
was rerun against the release digest above after the stress-test telemetry
change; every spawned portal, bridge, and client process exited with status 0
and was waited.

## Forward impact and remaining limitations

The shared Mux change is covered by ordinary Mux parser/session/client, UDP,
and XUDP tests; ordinary `reverse` destination routing is explicitly tested.
Reverse control bypasses the shared router only for the reserved address on a
Reverse bridge. Existing VLESS-5B authorization, registration rollback,
pointer-identity cleanup, accepted REALITY no-fallback, and ordinary outbound
collision behavior remain covered by the focused and full workspace tests.

RVS-5A-06 general Reverse UDP/XUDP and RVS-5A-09 Reverse accounting remain
open. RVS-5A-08 dynamic Reverse outbound management remains assigned to a
later stage and is explicitly rejected. Broader transport applicability,
Vision/Encryption combinations, and the complete role matrix remain partial.

## Final validation and provenance

The release digest, source digests including untracked files, Cargo.lock hash,
toolchain, target, enabled features, test command exit statuses, process
cleanup, and verified artifact manifest are recorded in
`../rust-xray-artifacts/vless-5c/release-provenance.json`,
`execution-ledger.md`, and `SHA256SUMS`. The final strict checks and the
default-parallel consistency gate are recorded there with separate pass, fail,
ignored, and filtered counts. Historical VLESS-4F/5B evidence directories were
not changed.
