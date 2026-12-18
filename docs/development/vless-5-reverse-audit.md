# VLESS-5A Reverse baseline, upstream parity, and roadmap

> **Historical snapshot:** The original VLESS-5A audit below records findings
> against the accepted VLESS-5A baseline. Its statements that dynamic Reverse
> users, managed dynamic bridge handlers, and Reverse accounting are missing
> describe that baseline, not the current worktree. The current implementation
> and verification status are maintained in
> [vless-5d-closure.md](vless-5d-closure.md); that closure supersedes the old
> finding status while preserving the original audit evidence.

**Status:** audit complete; VLESS-5A READY. VLESS-5 overall is not READY.

This document records the implementation at source HEAD
`2824d2a2ef4abf0d7d3553a3933793d3c927524f`. It is a Reverse audit, not a
claim of full Xray-core parity. No production Rust code or Rust test source was
changed during VLESS-5A. The accepted VLESS-4F.6 evidence remains historical
evidence for release `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`.

## Verified baseline and provenance

| Item | Observed value |
| --- | --- |
| Local branch / published branch | `experiment` / `origin/experiment` |
| Local HEAD / refreshed remote HEAD | `2824d2a2ef4abf0d7d3553a3933793d3c927524f` / same |
| Divergence | `0 0`; `HEAD...origin/experiment` |
| Worktree before audit | clean |
| Previous accepted 5E source | `9473d05b36122cabd120c81361d8d2c77a6268b7` |
| 4F.6 delta from 5E | 25 harness/documentation files only; no production Rust or Rust test source |
| Host / toolchain | macOS arm64, `aarch64-apple-darwin`, rustc/cargo 1.97.1 |
| Cargo.lock SHA-256 | `5e0894cbd1e755cf06105c7b8f986912197ec881391eb97e271c168b05185dcb` |
| Rust executable | `target/release/rust-xray`, SHA-256 `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929` |
| Pinned Xray executable | `/private/tmp/vless-5a-official-client/xray`, version 26.9.9 / commit `52a412d`; SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c` |
| Xray release archive | `/private/tmp/vless-5a-xray-macos-arm64-v26.9.9.zip`, SHA-256 `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d` |
| Pinned source checkouts | `/private/tmp/vless-5a-xray-core` at `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`; `/private/tmp/vless-5a-reality` at `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8` |
| Unpinned installed Xray | `/opt/homebrew/bin/xray`, 26.3.27, SHA-256 `04e4f982f3026b039746c309205064eb8c656cf8f74a41ea0c74ee90b33a7d04`; not used |

The original historical upstream checkout and official-client paths supplied in
the task were absent. The exact upstream commit and release asset were restored
to `/private/tmp`; both official hashes matched the supplied values. The first
live-smoke attempt could not bind loopback sockets in the restricted sandbox.
The same runner was rerun with local socket access and the pinned binaries.

The live attempt was isolated at `/private/tmp/vless5a-live-smoke-02`. The Rust
and Xray binaries were reused without rebuilding. Harness SHA-256 values before
the run:

| Harness input | SHA-256 |
| --- | --- |
| `scripts/live_vless_reverse_smoke/run-live-vless-reverse-smoke.sh` | `fdb6ffc4ae1ae83fcd8a7e3e5e79e81de6d616c9def4c6fff7e83b6f5f36163e` |
| `rust-xray-portal.fixture.json` | `8822ab4c7863a2da89043d0fd541e308ad2bcfb4254f2857e2ccfa207ec06156` |
| `xray-bridge.fixture.json` | `d3cb021605054d590a73239296a415a42935666db4044d0c4b28f43dbea55b52` |
| `xray-forward-client.fixture.json` | `a2e6a595493ad7fca5b14a957dd4bf456cad812a2e2770ab8129515d9a73bb3e` |
| `reverse-socks-probe.py` | `13ee6d11cd2a85045fbd0321c4100bb9e01cacbf399f69020971a5cc2a257950` |

## Scope and architecture distinction

Xray has two similarly named Reverse systems. They are not interchangeable.

| Architecture | Pinned Xray implementation | Rust implementation in this repository |
| --- | --- | --- |
| Generic reverse application | `app/reverse/reverse.go`, `portal.go`, `bridge.go`; config has tag/domain bridge and portal lists | Not implemented. Legacy top-level `reverse: {bridges, portals}` is rejected. |
| VLESS-integrated Reverse portal | `proxy/vless/inbound/inbound.go::GetReverse`, `Handler.Process`, `Reverse.NewMux`; an authenticated inbound user with `Account.reverse` sends RVS and registers a mux client worker | `src/vless/inbound.rs::prepare_vless_tcp_response` / `run_prepared_rvs_relay`; reverse-only VLESS user, then registry and mux client worker |
| VLESS-integrated Reverse bridge | `proxy/vless/outbound/outbound.go::Handler.New` / `Reverse.monitor`; reverse-tagged VLESS outbound creates mux server workers and synthetic RVS parents | Startup-only `app.rs` bridge supervisor in `src/vless/reverse/bridge.rs`; one reconnecting RVS parent per configured reverse-tagged VLESS outbound |
| Reverse control plane | `app/reverse.Control` protobuf, internal domain `reverse`, heartbeat and ACTIVE/DRAIN states | Rust portal emits heartbeat payloads; Rust bridge recognizes the reserved New destination but does not parse the Control message or update bridge worker state |
| Child data plane | Mux `New`, `Keep`, `End`, `KeepAlive`; TCP and packet children; shared routing dispatcher | Shared `src/mux/` and `RuntimeRouter`; portal dispatch currently opens TCP children only. Bridge-side generic Mux dispatch has packet paths but lacks Reverse control integration and Reverse-specific packet evidence. |
| Dynamic route / outbound | Inbound `GetReverse` creates one outbound Reverse handler by configured tag; it is not the legacy reverse app's config object | `ReverseRegistry` installs `OutboundProtocol::Reverse` at first accepted RVS parent and exposes it through `RuntimeOutboundManager` / `RuntimeRouter` |

The Rust implementation corresponds to Xray's VLESS-integrated
`RequestCommandRvs` path, not classic generic reverse configuration. Upstream
VLESS Integrated Reverse internally reuses some generic reverse helpers, which
does not make the two application lifecycles identical.

### Rust portal call graph

```text
accepted raw/REALITY transport
  -> run_inbound_transport / VLESS inbound handler
  -> parse request, authenticate UUID, validate reverse-only command boundary
  -> revalidate current user and reverse tag
  -> write VLESS response, start StatsConnection online boundary
  -> run_prepared_rvs_relay
  -> register_rvs_parent
       -> ensure_reverse_outbound(tag)
       -> endpoint_for_tag(tag)
       -> MuxClientWorker::spawn(parent)
       -> PortalWorker::spawn(client), open internal "reverse" child
       -> endpoint.add_worker(portal worker)
  -> registration.wait_until_closed()

ordinary authenticated TCP request selected by RuntimeRouter to Reverse tag
  -> connect_routed_outbound -> RoutedOutbound::Reverse
  -> ReverseRegistry::dispatch_tcp(tag, target, initial payload)
  -> least-active available worker -> MuxClientWorker::open_tcp
  -> copy_bidirectional(VLESS client stream, Mux child)
```

### Rust bridge call graph

```text
startup xray.outbounds loop in app.rs
  -> vless_outbound_dial_from_startup_object
  -> spawn_reverse_bridge (JoinHandle is not retained)
  -> connect_vless_server_stream (plain TCP or REALITY, then VLESS Encryption)
  -> encode RequestCommandRvs, read VLESS response header
  -> construct MuxRouteEnv (reverse tag as child inbound tag; stats=None)
  -> handle_mux_cool_inbound_with_env
  -> shared RuntimeRouter selection for each child and local outbound dispatch
  -> reconnect after parent completion/error with fixed one-second delay
```

`HandlerService.AddOutbound` stores supported outbound configs but has no call
to `spawn_reverse_bridge`; only the startup `xray.outbounds` loop launches this
supervisor. Dynamic reverse bridge creation is therefore not established.

## Pinned upstream source map and semantic comparison

All Xray links below are pinned to
[`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`](https://github.com/XTLS/Xray-core/tree/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120).
The REALITY pin was also checked at
[`8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`](https://github.com/XTLS/REALITY/tree/8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8).

| Upstream source / symbol | Pinned behavior | Rust counterpart | Parity / evidence / uncertainty |
| --- | --- | --- | --- |
| `proxy/vless/encoding/encoding.go::EncodeRequestHeader`, `DecodeRequestHeader` | RVS command is `0x04`, uses internal marker `v1.rvs.cool`, and omits address/port like Mux. | `src/vless/protocol.rs::encode_vless_request`, `parse_vless_request`; bridge request in `src/vless/reverse/bridge.rs` | Byte layout has golden-vector coverage; parent registration is covered by deterministic tests and pinned-client smoke attempt. |
| `proxy/vless/inbound/inbound.go::Handler.Process`, `GetReverse`, `Reverse.NewMux` | Authenticated account with `Reverse` cannot use any non-RVS command. `GetReverse` re-reads current UUID account/tag and requires an existing-or-creatable outbound handler of Reverse type. It wraps the parent dispatcher link for stats, then starts the Mux client. | `src/vless/inbound.rs` command guards / `revalidate_reverse_user`; `src/vless/reverse/registry.rs::ensure_reverse_outbound` | Startup auth boundary has deterministic positive/negative tests. Dynamic HandlerService currently loses the reverse field before that boundary (finding `RVS-5A-01`). |
| `infra/conf/vless.go::VLessReverseConfig.Build`, inbound VLESS `Build` | Inbound reverse tag must be nonempty; inbound reverse sniffing is forbidden. Simplified outbound reverse config also rejects an empty tag. | `src/vless/config.rs::parse_vless_reverse_client`; `src/vless/outbound.rs::VlessOutboundDialConfig::from_simplified_settings` | Inbound empty/sniffing fail-fast covered. Rust trims inbound tags. Rust outbound `reverse.tag: ""` is filtered into `None` instead of rejected (finding `RVS-5A-07`). |
| `proxy/vless/outbound/outbound.go::Handler.Process` | VLESS Encryption handshake occurs before request encoding. `v1.rvs.cool` selects RVS only when target network is Unknown. Vision's supported command set includes RVS. | `src/vless/outbound.rs::connect_vless_server_stream`; `src/vless/reverse/bridge.rs::run_reverse_bridge_parent` | Rust can layer native fresh 1RTT over plain/REALITY and sends RVS, but reverse-specific encrypted bridge interop has not been tested. Outbound Vision is rejected by current Rust dial config. |
| `proxy/vless/inbound/inbound.go::Handler.Process` RVS dispatch | RVS receives the normal VLESS response header then enters `Reverse.NewMux` over the authenticated link. `RequestCommandRvs` is permitted with Vision; native UDP is rejected by Vision. | `run_prepared_rvs_relay`; Vision wrapper in `src/vless/inbound.rs` | Rust response-before-registration and Vision path have deterministic tests. Reverse Encryption mode matrix is deterministic-only. |
| `proxy/vless/inbound/inbound.go::RemoveUser`, `GetReverse` | RemoveUser removes the reverse outbound handler associated with the account. Existing worker close behavior depends on its existing mux/client lifetime; no generation token is used. | `VlessUserManager::remove_user_by_email`; `ReverseRegistry::remove_user_outbound` | Existing Rust test proves a removed user cannot create a new RVS parent while an already registered parent persists until disconnect. HandlerService cannot currently express reverse users. |
| `proxy/vless/outbound/outbound.go::Reverse.monitor` | Every two seconds, keeps active BridgeWorkers and creates a new server-worker parent when there is no active worker or average active children exceed 16. | `spawn_reverse_bridge` | Rust keeps exactly one parent per configured outbound. This is a documented scaling divergence; worker lifetime after threshold is not stress-tested. |
| `app/reverse/portal.go::StaticMuxPicker.PickAvailable`, `PortalWorker.heartbeat` | Selects least-active non-full, non-draining worker; if none, second pass may use a non-full draining worker. Heartbeat is every two seconds; after >256 total connections sends `DRAIN` and closes control child. | `ReverseEndpoint::pick_worker`; `PortalWorker::start_control_channel` | Rust skips all draining workers and never serializes a DRAIN state. Rust bridge also does not create replacement parent workers. Test only validates basic least-active/full filtering. |
| `app/reverse/config.proto::Control`, `app/reverse/bridge.go::BridgeWorker.handleInternalConn` | Protobuf fields: `state=1` enum (`ACTIVE=0`, `DRAIN=1`), `random=99` bytes. The bridge unmarshals each control payload and updates state; activity resets worker timer. | `src/vless/reverse/control.rs`; Mux reserved-child logic in `src/mux/session.rs` | Rust field-99 tag is truncated to one byte and its Rust bridge does not decode inbound control. The local encoder unit test accepts the truncated byte (findings `RVS-5A-03`, `RVS-5A-04`). |
| `common/mux/server.go::handleStatusEnd`, `common/mux/session.go::Session.Close` | END closes the full child: interrupts reader and closes writer. It is not a TCP half-close signal. | `MuxClientStream::poll_shutdown`; `handle_mux_tcp_command` Close; bridge Mux child dispatch | Rust in-process fixture allows a response after write shutdown, while pinned Go closes the entire child. VLESS-5A live probe failed its response assertion after using write shutdown. |
| `common/mux/server.go::handleStatusNew`, `handleStatusKeep` | New dispatches a TCP/UDP child and runs a response copier. KEEP for an unknown session replies with END. | `src/mux/session.rs::handle_client_frame`, TCP/UDP child handlers | Rust intercepts control New without registering its session. Its later control KEEP falls into unknown-child handling and returns END; no Rust-bridge/upstream-portal test exists. |
| `proxy/vless/outbound/outbound.go::Reverse.Dispatch` / Mux client and `common/mux` packet handlers | Reverse carries the routed link through Mux, selecting stream or packet transfer based on network. Upstream Mux supports TCP, UDP, and XUDP paths. | Portal `ReverseRegistry::dispatch_tcp` only; shared Rust bridge dispatcher includes generic Mux UDP/XUDP | Rust portal cannot dispatch native UDP through Reverse; explicit rejection at `src/vless/inbound.rs`. Rust bridge generic packet code is not evidence that the portal can open such children. |
| `proxy/vless/inbound/inbound.go::Handler.Process` RVS `dispatcher.WrapLink` | User accounting is attached around the RVS parent link. Mux protocol/control bytes pass through that parent accounting boundary. | RVS starts `StatsConnection` then `run_prepared_rvs_relay` ignores it; forward-to-Reverse child path uses `record_data_relay` | Reverse-specific counters are not closed; detailed gaps below. Exact Xray outbound/system accounting equivalence remains a focused-oracle item. |
| `infra/conf/xray.go` legacy reverse rejection, `infra/conf/reverse.go` | Legacy top-level `reverse: {bridges, portals}` is separate generic app configuration and is removed/rejected in current Xray VLESS reverse model. | Rust raw config rejects unsupported legacy app objects; `src/vless/reverse/` is solely VLESS integrated. | No generic reverse app parity claim is made. |

## Configuration and authentication matrix

| Case | Pinned Xray 26.9.9 | Rust source behavior | Evidence class / remaining question |
| --- | --- | --- | --- |
| Inbound user `reverse.tag` missing/empty | Config build rejects empty tag. | Startup raw client conversion rejects missing/trimmed-empty tag; rejects inbound `reverse.sniffing`. | `DETERMINISTIC_ONLY`; config tests pass. |
| Two reverse users share one tag | Both refer to the same outbound Reverse handler/picker by tag. | Both resolve to one `ReverseEndpoint` keyed by tag and share workers. | `IMPLEMENTED_UNVERIFIED`; tests exercise multi-parent same tag, not two auth users sharing tag. |
| Reverse tag collides with non-Reverse static outbound | `GetReverse` finds wrong handler type and rejects after authentication. | `ensure_reverse_outbound` rejects existing non-Reverse protocol before endpoint creation. | `DETERMINISTIC_ONLY`; collision-specific registration test absent. |
| Ordinary user sends RVS | RVS account lookup fails because account has no `Reverse`. | `reject_rvs_for_forward_user` returns permission denied after UUID auth. | `REQUIRED_NEGATIVE`, deterministic unit test. |
| Reverse user sends TCP/UDP/Mux as ordinary forward request | Upstream rejects every non-RVS command for reverse account. | `reject_forward_command_for_reverse_user` rejects TCP, UDP, Mux. | `REQUIRED_NEGATIVE`, deterministic tests. |
| Reverse user sends RVS | Requires current user still exists and retains same reverse tag; then responds and creates mux parent. | Revalidates current UUID and tag after auth; responds, starts accounting session, then registers parent. | `DETERMINISTIC_ONLY`; REALITY parent registration marker seen in 5A live run. |
| UUID/email duplicates in static startup config | Upstream validator enforces email uniqueness; UUID map is keyed by processed UUID and later store replaces same UUID. | Static `VlessUserManager::new_with_sniffing` ignores `insert_user` errors; empty-email users directly replace UUID entries. | Startup duplicate semantics differ; not Reverse-tag duplication. Add focused startup parity coverage before relying on duplicate rejection. |
| Dynamic HandlerService AddUser with `Account.reverse` | Upstream AddUser retains account Reverse and it remains reverse-only. | `parse_vless_user_from_proto` decodes Account then calls `managed_user_from_vless_account` without `reverse_tag`; field is silently dropped. | `PRODUCT_DEFECT` / `CONFIGURATION_GAP`, security boundary, finding `RVS-5A-01`. |
| Dynamic HandlerService AddInbound user with `Account.reverse` | Account reverse survives typed VLESS config and enforces reverse-only semantics. | `vless_client_from_proto` sets `reverse: None`; accepted reverse account is downgraded to ordinary user. | Same `PRODUCT_DEFECT`; current API tests do not cover. |
| Dynamic AddUser/AddInbound reverse sniffing or empty tag | Upstream rejects invalid reverse config. | Since `reverse` is dropped in protobuf conversion, neither restriction is checked and the user becomes forward-only. | Covered by finding `RVS-5A-01`; smallest safe immediate behavior is fail closed until support exists. |
| Dynamic AddOutbound VLESS with `reverse_tag` | Upstream outbound handler lifecycle creates reverse workers as part of the outbound instance. | API stores the VLESS handler config; bridge spawn is only in app startup `xray.outbounds` loop. | `CONFIGURATION_GAP`; dynamic bridge supervisor is absent, finding `RVS-5A-08`. |
| Outbound `reverse.tag: ""` | Simplified config Build rejects empty tag. | `from_simplified_settings` trims and filters empty to `None`, silently creating ordinary VLESS outbound. | `CONFIGURATION_GAP`, finding `RVS-5A-07`. |
| VLESS flow | Pinned upstream permits empty flow or Vision; RVS is accepted on Vision path. | Inbound config supports empty/Vision; RVS Vision test passes. Rust VLESS outbound only permits empty flow. | Inbound `DETERMINISTIC_ONLY`; Rust bridge Vision is unsupported. |
| Inbound Encryption | Encryption is inbound-level decryption, before VLESS header; reverse dispatch follows common VLESS path. | Inbound RVS is parsed after accepted Encryption handshake; synthetic tests cover modes listed below. | `DETERMINISTIC_ONLY`; no Reverse official-client Encryption smoke. |

Startup rejection occurs for invalid inbound reverse tag/sniffing and invalid
VLESS outbound transport/encryption combinations only where the corresponding
Rust parser rejects them. User authorization is checked after UUID authentication
and before reverse parent registration. Reverse outbound tag collision is
checked at accepted RVS registration time, after response preparation, so the
peer may receive the VLESS response before registration error closes the
accepted path. No fallback is attempted after REALITY acceptance.

## Portal lifecycle, ownership, and worker selection

`ReverseRegistry` keys endpoint ownership by tag. Each parent owns a
`MuxClientWorker`; `PortalWorker` owns the heartbeat task; `ReverseRegistration`
retains endpoint and client. Multiple parents per tag are accepted up to 32.
The worker picker prunes closed workers, skips full/draining workers, and
chooses the lowest active-child count. Pointer identity in
`ReverseEndpoint::remove_worker` prevents an old registration's asynchronous
Drop cleanup from deleting a replacement worker. `generation` increments on
registration but is not read; pointer identity, not a generation check, is the
actual stale-cleanup protection.

Parent close closes registered Mux child channels and marks the worker closed.
Removal of an endpoint removes routing visibility; it does not synchronously
close the parent worker held by an in-flight registration. User removal blocks
new authentication; current parent/child sessions persist until parent loss,
matching the documented Rust lifecycle. Registry cleanup is on lookup/add, not
a periodic sweeper.

Registration is not transactional. `register_parent` installs/ensures the
outbound and endpoint before starting the Mux worker/control channel and adding
the worker. If control setup or `add_worker` fails, there is no returned RAII
registration and no explicit `client.close()`. `MuxClientWorker` background
tasks retain the parent stream and have no owner-drop cancellation. A focused
diagnostic in `/private/tmp/vless5a-lifecycle-probe` filled a one-worker pool,
attempted a second registration, observed `ResourceBusy`, then observed 18
control New/End bytes but **no EOF on the rejected peer stream within 150 ms**.
That reproduced an orphan parent on registration rollback (finding
`RVS-5A-02`).

The Rust portal marks a worker draining after more than 256 lifetime children;
its picker excludes it. The bridge has one parent and does not monitor remote
drain state or open a replacement. A long-lived Rust↔Rust pair can therefore
have no selectable portal worker after that threshold while the parent remains
open. Xray's VLESS bridge monitor creates another parent when average active
children exceed 16; Rust does not. This is an intentional partial bridge
foundation but needs explicit lifecycle/capacity semantics before broader
support claims.

No listener-removal path calls `ReverseRegistry::remove_user_outbound` in
production today; it is used by tests. Runtime shutdown cancels remaining Tokio
tasks when the runtime drops, but the bridge supervisor handle is not retained
for coordinated shutdown. Detailed cancellation during graceful application
shutdown remains unverified.

## Bridge-side implementation

The Rust bridge is reachable from startup JSON VLESS outbounds with
`settings.reverse.tag`. It dials plain raw TCP or configured REALITY, optionally
performs the supported VLESS outbound Encryption handshake, emits RVS, validates
response version, and enters the common Mux server dispatcher. Each child uses
the shared `RuntimeRouter` with the reverse tag as `inbound_tag`; local routing
rules can select outbound policy by that tag. A reverse-tagged VLESS outbound is
rejected when selected as an ordinary routed destination.

The bridge is a foundation, not upstream-complete:

- Exactly one parent per startup outbound; no upstream-style load threshold or
  replacement pool.
- Supervisor has a fixed one-second retry and no explicit cancellation token.
- Dynamic HandlerService reverse outbound does not start the supervisor.
- Reserved internal `reverse` New is recognized but not registered as a child;
  a later Keep payload becomes an unknown child and Rust Mux emits End.
- Local child routes use `MuxRouteEnv.stats: None`; bridge-side selected outbound
  and logical child counters are absent.
- Plain Rust↔Rust TCP child echo is deterministic-only. No independent Xray
  portal + Rust bridge live run exists.

## Control-channel and Mux semantics

Upstream `app/reverse/config.proto` defines `Control.state` field 1
(`ACTIVE=0`, `DRAIN=1`) and `random` bytes field 99. Upstream portal workers
send randomized control messages every two seconds, explicitly send DRAIN after
more than 256 total children, and close the control stream. Upstream bridge
workers unmarshal each control payload, update state, and refresh a 60-second
activity timer. The bridge's two-second monitor creates parents as worker load
rises.

Rust's `encode_reverse_control_active` pushes `((99 << 3) | 2)` as one `u8`.
The correct protobuf tag is varint 794 (`9a 06`), while truncation produces
`1a` (field 3, length-delimited). The current unit test only checks that
truncated first byte. Xray will parse the payload as an unknown field, leave
state at default ACTIVE, and observe no `random` bytes. Rust's encoder also
cannot emit DRAIN. Separately, Rust bridge does not parse incoming control.
These are source-confirmed control parity gaps; cross-language parsing was not
run in 5A (findings `RVS-5A-03`, `RVS-5A-04`).

Rust Mux queues are bounded (`PARENT_WRITE_QUEUE=64`, per-child queues 32) and
tests cover child isolation and cancellation. The Reverse-specific bridge does
not have a control session table. Upstream END is terminal and closes both
child directions; the Rust client emits END on `poll_shutdown`. The
`reverse_child_half_close_through_mux_dispatch` fixture uses a permissive local
peer and is not evidence for Go interoperability.

## Routing and dynamic outbound registration

The portal's normal forward TCP request makes one `RuntimeRouter` decision.
When it selects `OutboundProtocol::Reverse`, `connect_routed_outbound` returns
`RoutedOutbound::Reverse`, then `ReverseRegistry::dispatch_tcp` opens a child
through the selected worker. There is no second route selection on the portal
child. The bridge independently routes each received child through the shared
`RuntimeRouter`, preserving the configured destination and using its reverse
tag as inbound tag. The bridge route context currently has the authenticated
VLESS UUID but no email/level/source metadata, and routing policy evidence is
deterministic only.

Dynamic reverse outbound creation checks existing tag type and rejects a
collision with non-Reverse outbound. Registration creates `OutboundProtocol::Reverse`
visible to the same router; failed first registration can leave an empty
endpoint/outbound. Removing an endpoint prevents future dispatch by the tag but
does not force-close existing workers. `RuntimeOutboundManager.list_outbounds`
exposes stored entries; dynamic HandlerService outbound has no bridge startup
hook. The normal Forward guarantee of a single route decision is not changed by
the Reverse implementation.

Native UDP routed to Reverse is explicitly rejected by VLESS inbound with
`reverse outbound cannot serve native VLESS UDP`; `ReverseRegistry` exposes
only `dispatch_tcp`. Upstream VLESS outbound maps UDP target to VLESS UDP and
its Reverse mux client uses packet transfer. Generic Mux UDP and XUDP child
dispatch in the shared Rust bridge is not enough to claim UDP Reverse support.
This is a supported-upstream/Rust gap, not an upstream limitation (finding
`RVS-5A-06`).

## Statistics and accounting

The 4F independent inbound, user, selected-outbound, online, and reset semantics
remain the forward baseline; they are not Reverse evidence. Current Reverse
boundaries are:

| Boundary | Rust behavior | Pinned upstream behavior / evidence gap |
| --- | --- | --- |
| Portal inbound system counters | Accepted physical transport wrapper is the expected system boundary. The 5A Reverse run did not query counters; exact Reverse totals are unverified. | RVS parent passes through accepted VLESS/transport and dispatcher wrapper; compare exact raw/REALITY totals with a focused oracle. |
| Reverse-only portal user and online | `stats.start_dispatch()` registers user counters and online session after response, but `run_prepared_rvs_relay` ignores its stats argument and records no parent payload. | Xray wraps the RVS parent link with `dispatcher.WrapLink`, so control and Mux bytes cross its user accounting boundary. Rust Reverse user traffic likely remains zero except online status. |
| Forward user routed through `rvs-out` | Initial payload is recorded as user uplink, then `copy_bidirectional` bytes use `record_data_relay`; selected outbound tag is the Reverse tag. Initial payload is not added to outbound uplink by the prewrite branch. | Exact outbound/user scope needs reference query; don't assume child framing equals application data. Existing test asserts only user payload and zero physical counters in its direct handler fixture. |
| Reverse outbound counters | Later relay payload can reach selected outbound counters via `record_data_relay`; the initial Mux New payload is omitted. No Reverse-specific outbound counter assertion exists. | Focused oracle required for Reverse handler accounting/selected outbound names and framing. |
| Rust bridge child user/outbound | Bridge `MuxRouteEnv` sets `stats: None`; child route selection does not attach user or selected-outbound accounting. | Upstream BridgeWorker dispatches each child through dispatcher and preserves inbound context; exact per-child counters require reference experiment. |
| Control and Mux framing | Reverse parent system I/O may include transport and Mux bytes; no separate control or framing counters. | Go portal's wrapped parent includes Mux/control; no evidence here for matching named Rust counters. |
| Active sessions | Reverse parent calls `start_dispatch`; online guard should live until parent end. No Reverse StatsService test queries it. | Upstream wrapped parent creates normal VLESS dispatcher accounting lifecycle. Exact Add/Remove online behavior remains unverified. |
| Reset / persistence / dynamic removal | Uses shared StatsService registry semantics; no Reverse-specific reset or tag removal evidence. | Needs focused API/runtime test before claims are made. |

`reverse_child_relay_records_exact_application_byte_counts` verifies exact
forward-user payload totals through a synthetic reverse child but does not
assert outbound counters, parent system counters, control bytes, or bridge-side
stats. Required tests for 5D are listed in the roadmap.

## Transport and Encryption applicability

“Implemented” below identifies Rust code presence, not full parity or
interoperability. Xray upstream supports VLESS RVS as a normal VLESS command
over its configured transport/security and includes RVS in Vision's command
path. No complete Reverse matrix was run.

| Portal/bridge combination | Upstream applicability | Rust config/runtime path | Evidence and 5A classification |
| --- | --- | --- | --- |
| Plain raw TCP, Encryption disabled, empty flow | Supported | Dynamic plain VLESS inbound is available; startup JSON VLESS listener is REALITY-gated. Rust bridge plain TCP is available. | Rust↔Rust local TCP loopback exact echo: `DETERMINISTIC_ONLY`. |
| REALITY raw/TCP, Encryption disabled, empty flow | Supported | Rust portal accepted pinned Xray REALITY handshake and RVS parent. Rust bridge REALITY client config exists (X25519 scope). | Pinned Xray bridge + Rust REALITY portal smoke attempted; exact echo assertion failed after half-close. `IMPLEMENTED_UNVERIFIED` for payload; handshake/registration observed. |
| Inbound VLESS Encryption `native`, fresh 1RTT | Supported after accepted transport | Rust inbound RVS goes through Encryption CommonConn before VLESS parsing. | Synthetic deterministic RVS registration tests: `DETERMINISTIC_ONLY`. |
| Inbound Encryption `xorpub` / `random`, fresh 1RTT | Supported by shared inbound Encryption server | Same reverse parser after handshake. | Synthetic deterministic tests only. |
| Inbound Encryption resumed 0RTT | Supported by shared inbound server; transport is distinct from REALITY resumption | Same reverse parser; server accepts configured 0RTT session. | Synthetic deterministic test only; no Reverse official-client row. |
| Rust bridge outbound Encryption `native.1rtt` | Supported by generic VLESS outbound client code after plain/REALITY transport | `connect_vless_server_stream` runs native fresh 1RTT. | Generic outbound encrypted loopback passes; Reverse-specific bridge encryption is `IMPLEMENTED_UNVERIFIED`. |
| Rust bridge outbound Encryption `xorpub`, `random`, `0rtt`, ML-KEM-first NFS | No claim for this Rust outbound subset | Dial parser rejects these forms before bridge launch. | `UNSUPPORTED` in Rust, explicit fail-fast; separate from inbound Encryption support. |
| Vision on RVS parent | Supported upstream for command RVS | Rust inbound portal wraps parent in Vision relay; Rust outbound dial rejects non-empty flow. | Rust deterministic Vision RVS parent and Encryption+Vision parent pass. `DETERMINISTIC_ONLY`; no live Vision Reverse smoke. |
| Native UDP routed through Reverse | Supported upstream packet mux path | Rust portal Reverse dispatch is TCP-only; native VLESS UDP returns explicit InvalidInput. | `UNSUPPORTED` Rust / implementation gap `RVS-5A-06`. |
| Mux UDP / XUDP children | Supported by upstream Mux machinery; exact Reverse routing applicability should be confirmed by oracle | Rust bridge shares generic Mux UDP/XUDP code, but portal cannot open packet children. | `IMPLEMENTED_UNVERIFIED` bridge-side; not end-to-end Reverse support. |
| XHTTP / gRPC / WebSocket as RVS parent | Upstream general VLESS transport availability does not prove each Reverse combination | Rust RVS is behind shared inbound transport but no Reverse XHTTP row; Rust VLESS bridge is raw TCP/REALITY only. | `UNSUPPORTED` as a current compatibility claim; revisit only with scoped transport tests. |

The REALITY live attempt proves that the pinned client completed REALITY/TLS
and sent an accepted RVS parent; it does not establish a successful exact
Reverse payload. REALITY TLS resumption and VLESS Encryption 0RTT are separate
mechanisms and are not conflated here.

## Existing Reverse test inventory

Tests are attached through source-module `#[path]` declarations. The
`cargo test --lib reverse` filter found 43 identifiers; 42 cover Reverse and
one, `vless::encryption::tests::traffic::reversed_direction_fails`, is an
unrelated Encryption direction test and is not counted as Reverse evidence.

| Source path / role | Test identifiers and covered behavior | Transport / positive or negative | Assertions and evidence limits | 5A execution |
| --- | --- | --- | --- | --- |
| `tests/unit/vless/reverse.rs`, auth/config helpers | `reverse_only_user_rejects_forward_tcp`; `reverse_only_user_rejects_mux_and_udp`; `reverse_only_user_accepts_rvs_command`; `forward_user_rejects_rvs_command`; `forward_user_accepts_tcp_command`; `is_reverse_only_user_requires_non_empty_tag`; `revalidate_reverse_user_rejects_missing_user`; `revalidate_reverse_user_rejects_tag_mismatch`; `parse_vless_reverse_client_rejects_empty_tag`; `parse_vless_reverse_client_rejects_inbound_sniffing`; `max_reverse_workers_per_tag_is_bounded` | In-memory helpers; positive and negative | Checks command authorization, tag revalidation, config tag/sniffing rejection, constant. Does not exercise HandlerService protobuf reverse fields or duplicate startup users. | Yes; included in 43 result. |
| `tests/unit/vless/reverse_registry.rs`, portal ownership | `reverse_registry_rejects_over_limit_registration`; `reverse_registry_accepts_exactly_at_limit`; `reverse_registry_concurrent_same_tag_registrations`; `reverse_stale_cleanup_does_not_remove_replacement_worker`; `reverse_parent_close_during_concurrent_registration`; `reverse_disconnect_then_register_then_drop_old_registration`; `reverse_worker_picker_skips_closed_and_full_workers`; `reverse_concurrent_registration_and_dispatch`; `reverse_active_child_count_decrements_after_child_drop` | Tokio duplex Mux parents; positive/negative/concurrent | Checks limits, pointer-safe stale cleanup, selection, registration and child counts. Over-limit test drops its local duplex peer, so it does not reveal the live-peer orphan reproduced by the separate 5A probe. No control state, 257-child drain, or runtime cancellation assertion. | Yes; included in 43 result. |
| `tests/unit/vless/reverse_integration.rs`, accepted inbound and routing | `reality_accepted_forward_rvs_rejected_without_fallback_dest`; `reality_accepted_malformed_vless_request_fails_without_fallback_dest`; `reverse_child_relay_records_exact_application_byte_counts`; `reverse_vision_rvs_registers_parent_without_direct_bypass`; `dynamic_reverse_user_removal_blocks_new_parent_keeps_until_drop`; `failed_reverse_child_setup_does_not_record_traffic`; `reverse_child_half_close_through_mux_dispatch`; `reverse_endpoint_removal_blocks_new_dispatch_and_clears_workers`; `reverse_parent_shutdown_releases_registry_after_active_child` | Synthetic accepted REALITY stream, duplex/Mux, in-memory router; positive and negative | Checks no-fallback, RVS rejection, initial child bytes, Vision, user removal, setup accounting, endpoint and parent cleanup. Half-close peer is a Rust fixture, not pinned Go Mux. Stats test asserts user totals only and no outer system wrapper; no selected-outbound or Reverse-user counters. | Yes; included in 43 result. |
| `tests/unit/vless/reverse_bridge.rs`, bridge | `bridge_parent_registers_and_serves_portal_children`; `routed_dispatch_rejects_reverse_tagged_vless_outbound` | Plain Rust↔Rust local TCP; positive/negative | Exact child echo and ordinary-routing rejection. It reads echo before shutdown; no upstream portal, control heartbeat, REALITY, Encryption bridge, UDP/XUDP, reconnect assertion, selected routing rule, or stats. | Yes; included in 43 result. |
| `src/vless/reverse/control.rs`, control encoder | `control_active_random_is_non_empty_protobuf` | Pure byte test; positive shape | Checks nonempty and the truncated one-byte tag value; does not protobuf-decode or assert field 99/state/random. | Yes; included in 43 result. |
| `tests/unit/vless/encryption/reverse_encryption.rs`, inbound RVS | `encrypted_rvs_1rtt_aes_registers_mux_parent`; `encrypted_rvs_1rtt_chacha_registers_mux_parent`; `encrypted_rvs_xorpub_registers_mux_parent`; `encrypted_rvs_random_registers_mux_parent`; `encrypted_rvs_0rtt_registers_mux_parent`; `encrypted_vision_rvs_registers_mux_parent`; `encrypted_rvs_child_payload_roundtrip` | Synthetic duplex and test RNG; positive handshake/child paths | Covers inbound mode, 1RTT/0RTT registration, Vision, and a child payload. It is deterministic and does not exercise official client, REALITY, Rust bridge outbound Encryption, or actual resumption across live processes. | Yes; included in 43 result. |
| `tests/unit/runtime/handler_config.rs`, outbound parsing | `vless_outbound_startup_accepts_reverse_tag`; `vless_outbound_startup_rejects_reverse_sniffing` | Pure config parse; positive/negative | Checks tag and sniffing only; empty reverse tag is not tested and is silently filtered by current parser. | Yes; included in 43 result. |
| `tests/unit/vless/inbound.rs`, inbound command boundary | `handle_vless_tcp_inbound_reverse_only_user_rejects_tcp` | Plain synthetic request; negative | Checks reverse-only forward rejection. | Yes; included in 43 result. |
| `tests/unit/api/handler.rs`, HandlerService | No Reverse-specific test exists. | N/A | Existing tests cover generic VLESS account parsing but not `Account.reverse` on AddUser/AddInbound or dynamic reverse outbound lifecycle. | API tests run separately below; no claim of Reverse coverage. |
| `tests/unit/mux/`, Mux/control | No test asserts a Rust bridge receiving ACTIVE/DRAIN Control from a pinned upstream portal. | N/A | Generic Mux tests do not establish Reverse control semantics. | Not counted as Reverse test coverage. |

Adjacent `cargo test --lib vless::outbound::tests` ran 14 tests. They cover
general VLESS outbound config, plain TCP/UDP, and native Encryption 1RTT
loopback, but do not prove Rust bridge Reverse interop. The single test
`encrypted_outbound_1rtt_loopback_through_encrypted_inbound` is evidence for
the general outbound Encryption foundation only.

## Focused baseline validation

| Command | Result |
| --- | --- |
| `cargo test --lib reverse -- --nocapture` | exit 0; 43 passed, 0 failed, 0 ignored, 1,823 filtered; 42 are Reverse-relevant and one `reversed_direction_fails` is unrelated |
| `cargo test --lib vless::outbound::tests -- --nocapture` | exit 0; 14 passed, 0 failed, 0 ignored, 1,852 filtered |
| `cargo test --lib api::handler::tests -- --nocapture` | exit 0; 5 passed, 0 failed, 0 ignored, 1,861 filtered; none exercise Reverse fields |
| Separate lifecycle diagnostic crate at `/private/tmp/vless5a-lifecycle-probe` | exit 0; second registration rejected; remote peer did not receive EOF within 150 ms; 18 control New/End bytes were read |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo check --workspace --all-targets` | exit 0 |
| Shell syntax (`bash -n` on Reverse and REALITY smoke scripts) | exit 0 |
| Python syntax (`py_compile` on Reverse smoke Python files) | exit 0; cache isolated under `/private/tmp/vless5a-pycache` |
| `git diff --check` | exit 0 on the final documentation diff |
| `bash scripts/check-project-consistency.sh` | exit 1. Its static checks all passed (`cargo_fmt`, `cargo_check`, XHTTP/module boundary and documentation consistency checks), but it also launched `cargo test`: the library test binary reported 1,643 passed, 218 failed, 5 ignored. Failures included socket binds and UDP operations returning sandbox `PermissionDenied` / `Operation not permitted`. It was not rerun. |
| Accepted Forward workspace result | Historical only: 2,196 passed / 0 failed / 16 ignored; not a new 5A result. |

The consistency script's implicit `cargo test` was broader than the focused
Reverse checks and failed on restricted local networking. It is an environment
failure, not evidence that the focused Reverse tests fail; the historical full
workspace result is kept separate. The script output reported all unrelated
static checks passing; the test step is the only reported failure. The
consistency script unexpectedly invoked the package's full `cargo test` step,
so this broader test execution was not planned for the source-only audit.

## Existing live smoke: VLESS-5A observation

Runner: `scripts/live_vless_reverse_smoke/run-live-vless-reverse-smoke.sh`.
It launches a local echo server and local REALITY camouflage target, Rust
REALITY portal, pinned Xray 26.9.9 bridge using REALITY, pinned Xray forward
client, and a SOCKS probe. Its fixtures route the bridge child to `direct` and
the Rust portal forward user to `rvs-out`. It selects the client binary through
`SMOKE_XRAY_BIN` and Rust release through `SMOKE_RUST_XRAY_BIN`; the script
itself does not assert executable hashes.

5A ran with explicit binary paths, `SMOKE_SKIP_BUILD=1`, workdir
`/private/tmp/vless5a-live-smoke-02`, and ephemeral ports Rust portal `49856`,
SOCKS `49858`, echo `50556`, REALITY camouflage target `49863`. It returned
exit 1: the SOCKS probe received an empty response instead of exact payload
`reverse-smoke-payload`. Logs show:

- Rust REALITY accepted two pinned Xray connections; the first registered
  `RequestCommandRvs` as `rvs-out`.
- Pinned Xray bridge logged `accepted tcp:127.0.0.1:50556 [bridge-in -> direct]`,
  proving a reverse child was dispatched to the expected local target.
- Pinned Xray forward client logged `[socks-in -> portal]`.
- There is no exact echo payload assertion pass. HTTP 200 is not used.
- The probe calls `shutdown(SHUT_WR)` before reading. Pinned Go
  `common/mux/server.go::handleStatusEnd` closes the whole child. That makes
  the probe's response expectation invalid for upstream Mux and race-prone;
  this is a harness/evidence defect, not proof the Rust Reverse data plane is
  defective.

The harness's own cleanup reported the Rust server and both Xray processes with
wait exit 0, and the owned Python target/echo fixture processes with expected
SIGTERM wait exit 143. Its port-free checks completed without error. Generated
REALITY keys/configs are not part of this document or a durable evidence bundle.
The first sandbox-blocked attempt did not start an accepted Reverse exchange.

The existing compatibility table's old `LIVE PASS` label was unsupported by a
checked-in report and is now described as historical/unreproduced. VLESS-5A
does not claim a new REALITY Reverse pass. A corrected payload probe and
stronger markers belong in VLESS-5F or a narrowly scoped harness closure.

## Role interoperability matrix

| Portal | Bridge | Config / production path | Existing and 5A evidence | Classification |
| --- | --- | --- | --- | --- |
| Rust | Official Xray 26.9.9 | Rust startup REALITY VLESS inbound; official simplified VLESS outbound `reverse.tag`, REALITY transport | Existing smoke claims a historical pass without checked-in report. 5A pinned rerun proves REALITY acceptance, RVS registration, and child route to local echo target, but exact payload response failed on half-close probe. | `EVIDENCE_GAP` + `HARNESS_DEFECT`; not a live payload pass |
| Official Xray 26.9.9 | Rust | Rust startup VLESS outbound reverse tag starts bridge supervisor; Xray inbound has reverse account and dynamic Reverse route | No live or deterministic role-specific test. Generic Rust bridge code is reachable. | `IMPLEMENTED_UNVERIFIED` / `INTEROPERABILITY_GAP` |
| Rust | Rust | Plain dynamic Rust VLESS portal plus startup reverse-tagged Rust VLESS bridge | `bridge_parent_registers_and_serves_portal_children` exact payload echo before shutdown. | `DETERMINISTIC_ONLY` |
| Official Xray 26.9.9 | Official Xray 26.9.9 | Pinned upstream reference model | Upstream source describes both VLESS roles, but no reference live run collected in 5A. | Oracle available; not executed |

No Rust↔Rust result is used as evidence for either Xray interoperability role.

## Prioritized findings

| ID / severity / class | Source-backed finding and reproduction | Expected vs actual | Smallest correction, coverage, stage |
| --- | --- | --- | --- |
| **RVS-5A-01 — P1 SECURITY** `PRODUCT_DEFECT`, `CONFIGURATION_GAP` | `src/api/handler.rs::parse_vless_user_from_proto` decodes `Account` but never reads `reverse`; `src/runtime/handler_config.rs::vless_client_from_proto` hardcodes `reverse: None`. Reproduce through HandlerService AddUser and AddInbound with a VLESS `Account.reverse.tag`, then inspect resulting managed user / send TCP. | Upstream retains reverse-only account; Rust accepts it as ordinary VLESS user, so reverse intent and forward prohibition are lost. Dynamic RVS is not created and invalid reverse fields are not rejected. | Immediate safe option: reject any dynamic Account.reverse until support is implemented. Test AddUser/AddInbound with reverse tag, empty tag, and sniffing; ensure the account fails closed. VLESS-5B. |
| **RVS-5A-02 — P1** `LIFECYCLE_GAP` | `src/vless/reverse/registry.rs::register_parent` starts Mux/control before `add_worker`; errors return without closing Mux client. Diagnostic at `/private/tmp/vless5a-lifecycle-probe` filled one slot and verified rejected parent peer had no EOF within 150 ms. | Rejected parent should be closed and all worker/control tasks released; observed parent remains open after 18 Mux control bytes. | Close/cancel the client on every registration failure and bind worker/task lifetime to RAII registration. Add control-open and at-cap peer-EOF tests plus endpoint removal race test. VLESS-5B. |
| **RVS-5A-03 — P2** `PRODUCT_DEFECT`, `INTEROPERABILITY_GAP` | `src/vless/reverse/control.rs:19` casts protobuf field-99 tag 794 to `u8` (`0x1a`) instead of varint bytes `0x9a 0x06`; line 44 test asserts this bad byte. | Pinned Control schema expects `random=99`; actual wire encodes unknown field 3. Go treats state as default ACTIVE and random as absent. | Encode complete protobuf tag varint; decode with generated/prost and pinned Go fixture. Assert field 99 random and default ACTIVE. VLESS-5C. |
| **RVS-5A-04 — P2** `INTEROPERABILITY_GAP`, `LIFECYCLE_GAP` | Rust encoder cannot signal DRAIN; `PortalWorker` only emits ACTIVE helper. Rust bridge recognizes internal New in `src/mux/session.rs` but doesn't register/parse control; following Keep is unknown and receives END. | Upstream control updates ACTIVE/DRAIN and upstream bridge sizes its parent pool; Rust bridge terminates incoming control child and never updates state/scales. | Add a dedicated bounded control-child state machine and exact protobuf decode/encode; preserve bridge load/reconnect and cancellation behavior. Test pinned wire vectors, malformed controls, ACTIVE→DRAIN, and Rust bridge with cross-impl heartbeat. VLESS-5C. |
| **RVS-5A-05 — P2** `HARNESS_DEFECT`, `EVIDENCE_GAP` | Existing `reverse-socks-probe.py` half-closes before reading; upstream `ServerWorker.handleStatusEnd` closes both directions. 5A run got empty response despite Rust RVS registration and Xray bridge route marker. | A reverse payload pass requires exact response under a supported Mux lifecycle; current harness asserts a response after terminal END and produced no pass. | Correct probe in a separate smoke closure: avoid write half-close for echo oracle, read until exact length with bounded loop, capture payload and child markers, selected route, and process statuses. Then rerun pinned Rust portal + official bridge. VLESS-5F. |
| **RVS-5A-06 — P2** `CONFIGURATION_GAP`, `INTEROPERABILITY_GAP` | `src/vless/inbound.rs` rejects `RoutedOutbound::Reverse` for native UDP; `ReverseRegistry` only exposes TCP dispatch. Pinned VLESS outbound maps UDP targets to UDP and Mux supports packet transfer. | Upstream has packet Reverse path; Rust explicitly cannot route native UDP through Reverse. | If UDP is accepted scope, add packet child registration/ownership and preserve per-datagram destinations; test native UDP, Mux UDP, XUDP and negative unsupported combinations. If deferred, keep fail-fast and document exactly. VLESS-5E, depending on oracle. |
| **RVS-5A-07 — P2** `CONFIGURATION_GAP`, `DOCUMENTATION_DEFECT` | `src/vless/outbound.rs:109-119` filters trimmed-empty `reverse.tag` into `None`; upstream `VLessReverseConfig.Build` rejects empty tag. | Invalid reverse bridge request should fail config; Rust silently starts ordinary VLESS outbound without reverse supervisor. | Reject present-but-empty reverse config. Test JSON and HandlerService typed outbound, including whitespace. VLESS-5B. |
| **RVS-5A-08 — P2** `CONFIGURATION_GAP`, `LIFECYCLE_GAP` | `HandlerService.AddOutbound` inserts config; only `app.rs` startup outbound loop calls `spawn_reverse_bridge`. | Dynamic reverse-tagged VLESS outbound should either create managed bridge supervisor or reject as unsupported; current API accepts a dormant reverse config. | Fail-fast dynamic AddOutbound reverse tag or add a runtime-owned cancellable bridge supervisor. Test add/list/remove and runtime shutdown. VLESS-5D. |
| **RVS-5A-09 — P2** `ACCOUNTING_GAP` | RVS prepared path calls `stats.start_dispatch`; `run_prepared_rvs_relay` names but ignores `_stats`. Forward-to-Reverse initial payload records user uplink but not selected outbound uplink; bridge route env has `stats: None`. Existing exact stats test checks only forward user totals. | Reverse parent user/session, child outbound, and bridge child accounting should match named selected boundaries; actual counters are incomplete/unverified. | Define system vs user vs outbound and control/framing boundaries. Add counter tests for Reverse-only parent, routed initial+stream payload, each direction, two child attribution, bridge route selection, reset, online close, and removal. VLESS-5D. |
| **RVS-5A-10 — P2 conditional load** `INTENTIONAL_DIVERGENCE`, `LIFECYCLE_GAP` | Rust marks each portal worker draining after >256 total children and skips drained workers; Rust bridge opens one parent and never reacts to control. | Upstream Bridge creates workers as average active count grows; Rust pair can exhaust its only selectable parent after the threshold. | Add coordinated drain/replacement or remove unsupported lifetime threshold for the single-parent bridge, with 257+ sequential-child and sustained-load tests. VLESS-5C. |

No general VLESS outbound parity, TLS transport, deferred transports, or complete
Encryption matrix is scheduled by these findings.

## Refined VLESS-5 roadmap

| Stage | Concrete scope and dependencies | Tests and live evidence | Acceptance / docs / limits |
| --- | --- | --- | --- |
| **5A — Baseline and audit: READY** | Current source and exact pinned Xray/REALITY baseline; no production changes. | 43 filtered baseline tests (42 relevant), 14 outbound tests, pinned Reverse smoke attempt, source comparison, lifecycle diagnostic. | Audit source map, evidence classes, contradictions, findings, and roadmap are recorded. Does not claim Reverse readiness. |
| **5B — Authorization, config, and portal registration ownership: first actionable implementation stage** | Fail closed on dynamic `Account.reverse` until preserved; reject present empty outbound reverse tag; make parent/control/worker registration transactional; close parent on failure; exercise detach/re-register/removal races. Preserve pointer-identity cleanup and accepted REALITY no-fallback behavior. | Deterministic API AddUser/AddInbound negatives; startup empty-tag negatives; control-setup and worker-cap peer EOF; duplicate-tag sharing; stale cleanup; cancellation and parent close. No live suite required for rollback. | Every rejected registration closes its parent/task; invalid dynamic Reverse intent is explicit; existing valid startup Rust portal behavior and Forward router remain unchanged. Update compatibility/API docs. Dynamic Reverse user/outbound creation may remain unsupported but must fail closed. |
| **5C — Control protocol and bridge lifecycle parity** | Correct protobuf field-99 wire tag; decode state; register/control the internal child without ENDing it; represent ACTIVE/DRAIN; bridge pool scaling, reconnect cancellation, bounded parent and child ownership. Address one-parent/256-child exhaustion. | Prost-generated and Go protobuf golden bytes; malformed/unknown controls; ACTIVE/DRAIN; heartbeat lifetime; 257 sequential children; parent reconnect; shutdown; cross-role Rust bridge + official portal once prerequisites pass. | Upstream control child remains open for heartbeat lifetime, drain creates/selects replacement as specified, no unbounded task/worker leaks. Update `docs/development/vless.md`; retain documented scaling cap if intentional. |
| **5D — Runtime routing, dynamic lifecycle, and accounting** | Decide/implement dynamic reverse bridge management or reject it; dynamic tag/API visibility and cleanup; Reverse portal and bridge selected outbound accounting; online and reset semantics; route context and collision/removal behavior. | Deterministic selected-route tests, exact initial+stream counts, inbound system framing, Reverse user parent online lifecycle, two children/two tags, StatsService reset/persistence, dynamic add/remove and active session cleanup. Compare focused equivalent Xray queries where source is ambiguous. | One router decision per routed forward request; counters map to declared byte boundaries; dynamic configs cannot be accepted dormant; update compatibility and stats notes. No broad outbound ecosystem work. |
| **5E — Reverse transport / Encryption applicability** | Decide whether UDP packet children are required; if yes implement `dispatch_udp`/Mux packet ownership; exercise REALITY bridge and supported native outbound 1RTT; keep inbound vs outbound encryption matrices separate. | Deterministic native UDP/Mux UDP/XUDP and unsupported cases; portal plain/REALITY; inbound Encryption native/xorpub/random 1RTT/0RTT; outbound supported native 1RTT; Vision constraints. Official-client live cases for supported combinations. | Every row classified upstream applicability, Rust config/runtime path, and evidence class. Unsupported combinations still fail fast. No blanket “all Forward combinations work in Reverse” claim. |
| **5F — Role interoperability matrix** | Run Rust portal + official bridge, official portal + Rust bridge, Rust↔Rust, plus official↔official oracle where needed. Start only after 5B/5C prerequisites and corrected smoke. | Exact payload accumulation, RVS parent/child markers, selected route marker, control state, child EOF, process wait statuses, pinned executable digests; raw/TCP and REALITY separately; Encryption only scoped supported cases. | No HTTP status or startup marker alone counts as payload pass. Artifacts isolate stage, redact generated secrets, and bind to exact release/harness hashes. |
| **5G — Reverse final closure** | Reconcile all findings and supported scope; no new feature expansion by default. | Focused regression suite, relevant pinned client role matrix, reverse stats and cleanup checks, relevant consistency checks. | READY only for the explicit supported Reverse scope and evidence ledger; retain all unsupported/partial rows and Forward historical evidence with impact analysis. |

## VLESS-5B implementation plan recorded by the 5A audit

The first actionable stage is **VLESS-5B, authorization/config fail-closed
behavior and portal registration ownership**. It addresses the P1 dynamic
authorization downgrade and directly reproduced orphan parent before control
or optional transport expansion. Keep the existing shared `RuntimeRouter`,
pointer-identity stale cleanup, and post-REALITY no-fallback behavior. Do not
implement general outbound parity as part of 5B.

Minimum 5B acceptance:

1. HandlerService AddUser and AddInbound either preserve Reverse-only account
state end to end or reject it explicitly; no reverse account silently becomes
a forward account.
2. Empty/whitespace outbound reverse tags fail during config validation.
3. Any failed parent setup, full worker pool, cancellation, or endpoint removal
closes the newly owned parent and control child promptly.
4. Concurrent registration/removal and stale cleanup cannot leave an
undispatchable parent or remove a replacement worker.
5. Add deterministic regressions for each path and run focused Reverse/API
   tests. A full workspace gate and new release are required if 5B changes
   production or Rust test sources.

## VLESS-5B disposition

The scoped implementation and evidence are recorded in
[VLESS-5B closure](vless-5b-closure.md). RVS-5A-01, RVS-5A-02, and RVS-5A-07
are closed for the tested dynamic/API, outbound configuration, and parent
registration boundaries. The finding descriptions and baseline observations
above remain the historical 5A record. RVS-5A-08 remains open: dynamic
Reverse-tagged `AddOutbound` is now explicitly rejected until the VLESS-5D
bridge supervisor lifecycle work. Other deferred Reverse findings remain open;
the 5A smoke still does not establish exact official-client Reverse payload
interoperability.

## Documentation corrections and preserved history

- README now describes the already implemented deterministic outbound
  `native.1rtt` Encryption foundation without marking outbound Encryption
  complete.
- `docs/compatibility-status.md` no longer labels that foundation “not
  implemented”; the rest of the outbound limitations remain explicit.
- The existing Reverse smoke is described as a historical pass claim that was
  not reproduced in the checked-in runner during 5A; the current exact payload
  pass remains pending.
- `docs/development/vless.md` now documents upstream-terminal Mux END semantics
  and marks its local half-close fixture as non-parity evidence.
- VLESS-4F closure records, accepted release, Cargo.lock, and canonical artifacts
  were not changed.

## VLESS-5C disposition

The accepted VLESS-5A findings and their baseline observations above remain
historical. The VLESS-5C implementation and its final-release evidence are
recorded in [VLESS-5C closure](vless-5c-closure.md) and the external artifact
ledger. Finding dispositions for this stage:

| Finding | VLESS-5C result | Evidence and scope |
| --- | --- | --- |
| **RVS-5A-03 — Control protobuf field-99 encoding** | **CLOSED — `LIVE_VERIFIED` cross-language codec** | Generated pinned Control schema, exact ACTIVE `9a 06 02 ab cd` and DRAIN `08 01 9a 06 02 ab cd` vectors, unknown enum handling, and independent Go↔Rust marshal/unmarshal checks. |
| **RVS-5A-04 — ACTIVE/DRAIN control channel lifecycle** | **CLOSED — `LIVE_VERIFIED` in focused official roles** | UDP `New` at `reverse:0`, persistent Mux ID, Go data-only Keep compatibility, UDP Keep support, valid Keep session retention, DRAIN then End, and exact G01/G02 control/heartbeat evidence. |
| **RVS-5A-10 — portal drain and bridge worker replacement** | **CLOSED — `LIVE_VERIFIED` for the tested TCP scope** | Two-pass portal picker, bounded bridge worker pool, 1,024 exact Rust↔Rust sequential children, 32 concurrent exact children, and G01/G02 official role runs with 257 sequential exact exchanges, observed DRAIN, replacement registration, and successful post-replacement transfer. |

These dispositions do not close RVS-5A-05's historical half-close harness
finding as a general smoke claim, RVS-5A-06 general UDP/XUDP Reverse support,
RVS-5A-08 dynamic Reverse outbound management, or RVS-5A-09 Reverse
accounting. The corrected probe behavior is included in the VLESS-5C harness;
broader transport and role coverage remains for later scoped work. VLESS-5
overall remains NOT_READY.

## VLESS-5C.1 addendum — non-disruptive bridge lifecycle

VLESS-5C.1 preserves the VLESS-5A/5B findings above as historical source and
evidence. It corrects the former capacity policy that could terminate the
least-loaded DRAIN parent while its application child was still healthy. The
replacement regression keeps all children on occupied DRAIN parents usable
under repeated monitor evaluations, then releases a slot only after natural
child completion or parent closure.

The bridge's 32-worker cap counts connecting, ACTIVE, DRAIN, and closing
resources. It does not create overflow capacity or reclaim healthy children at
saturation. One pending registration attempt is owned per supervisor; pending
dial and retry backoff suppress duplicate attempts. Empty-parent retirement
uses the authoritative Mux owner and is serialized with child admission.
`active_connections` remains a load metric, not ownership authority.

`ReverseChildAdmission` reserves before async child setup and is completed from
the Mux TCP/UDP/XUDP session tables. A child racing retirement is either
admitted under the reservation or explicitly ended before successful
admission. Setup failure and cancellation drop the reservation. A deterministic
metric-publication barrier reproduces the stale-metric window while the owner
still reports the admitted child; retirement remains rejected.

The official Reverse harness now separates readiness retries from measured
traffic. Each measured exchange makes one attempt and requires exact bytes and
length. H01–H12 prove connection, negotiation, EOF, reset, timeout, and payload
failures are terminal and durable. Parent replacement evidence requires DRAIN,
a distinct later registration, ACTIVE, replacement-child attribution, and
original-child continuity. Official Xray-only logs do not expose enough stable
identity to prove those events, so the reference case remains
`REFERENCE_ONLY_UNATTRIBUTED`.

Plain startup VLESS raw/TCP normalization was added for the mandated
plain-transport Reverse role matrix. It uses the existing listener/auth/routing
path. Dynamic Reverse accounts and outbounds remain fail-closed. The complete
5C.1 finding dispositions, capacity/ownership matrices, final source and
release digests, test totals, and official-role evidence are in
[VLESS-5C.1 closure](vless-5c1-closure.md) and the external artifact ledger.
VLESS-5C.1 is READY for the tested plain raw/TCP Reverse lifecycle scope, and
RVS-5A-10 is CLOSED within that scope. Official-only G04 remains
`REFERENCE_ONLY_UNATTRIBUTED`; it is not evidence of an identified replacement
parent.
RVS-5A-03 and RVS-5A-04 remain CLOSED absent regression. RVS-5A-05 through
RVS-5A-09 remain open in their documented areas; VLESS-5 remains NOT_READY.

## VLESS-5D implementation addendum

The VLESS-5A tables above are the historical baseline. The implementation now
closes the two assigned source gaps, subject to the incomplete VLESS-5D
acceptance evidence in [the VLESS-5D closure record](vless-5d-closure.md).

| Finding | Current disposition | Implementation and evidence |
| --- | --- | --- |
| RVS-5A-08 — Dynamic Reverse handler lifecycle | Implemented; live gRPC acceptance OPEN | HandlerService preserves `Account.reverse`; `RuntimeOutboundManager` owns dynamic bridge supervisors and joins them on removal/shutdown. `RemoveUser` retires the tag handler and epoch, including shared tags, matching upstream handler removal. Focused API and supervisor tests exist; pinned live dynamic gRPC cases were not run. |
| RVS-5A-09 — Reverse traffic accounting | Implemented at declared boundaries; full StatsService parity OPEN | RVS parents count their Mux byte stream at the authenticated user boundary, including the coalesced initial frame. Forward-to-Reverse initial TCP bytes count toward the selected Reverse outbound and user uplink once. Bridge Mux children receive selected-route StatsSession accounting. Exact local parent and routed-child tests exist; Xray oracle and reset/online RPC matrix remain unverified. |

### Upstream behavior comparison

The pinned VLESS account converter retains the Reverse message as a
`MemoryAccount` property. The VLESS inbound rejects non-RVS commands for that
account and re-reads current account state for RVS authorization. HandlerService
`RemoveUser` calls the inbound user manager and removes the Reverse handler by
the account's tag. Consequently a tag is the upstream ownership unit: removing
one of several users sharing the tag removes that shared handler. Rust follows
that externally visible tag behavior while protecting a different tag or a
non-Reverse outbound from cleanup.

The pinned VLESS bridge creates and monitors Mux server workers. Dynamic
`AddOutbound` handler insertion itself is separate from successful remote RVS
parent registration. Rust likewise returns after validated local installation;
the runtime-owned supervisor keeps retrying bounded registration attempts while
the remote portal is unavailable. Removal detaches the handler first, cancels
the supervisor, and joins its task tree.

VLESS Integrated Reverse is not the legacy generic `app/reverse` application.
The latter's bridge/portal config and handlers are outside this scope.

### Accounting boundary comparison

| Boundary | Rust counter ownership | Bytes counted |
| --- | --- | --- |
| Authenticated Reverse parent | `user>>>email>>>traffic>>>uplink/downlink` from the parent's `StatsConnection` | RVS Mux byte stream after VLESS header handling. Includes coalesced initial Mux bytes, Mux framing, and control bytes. Uplink uses successful reads. Downlink follows Xray `SizeStatWriter` semantics and counts each logical write before its writer, including a failed/partial writer attempt. |
| Forward user routed to Reverse | User counters on the authenticated Forward session | Initial application payload once after Reverse child creation; streamed bytes at relay completion. Does not count VLESS headers. |
| Selected portal Reverse outbound | `outbound>>>reverse-tag>>>traffic>>>uplink/downlink` | Initial child application payload plus streamed child payload. The Reverse Mux framing is not part of this logical child boundary. A failed relay currently does not publish the aggregate `copy_bidirectional` result. |
| Reverse bridge child selected outbound | selected child `StatsSession` from `MuxRouteEnv` | Mux child payload at `StatsIo<OutboundRelay>`; initial and streamed child bytes are counted once. Outer Mux parent/control framing is not charged to the child outbound. |
| Inbound transport system counters | Existing accepted transport `StatsIo<InboundTransport>` | Physical transport reads/writes at that wrapper, including protocol/transport bytes observed there. This is separate from the user dispatcher boundary. |
| Online user map | `user>>>email>>>online` on the same connection `StatsSession` | Source IP reference-counted from dispatch start to connection cleanup; removal of a user does not impersonate a disconnect. |

The stats manager remains opt-in. Absent `stats`, empty `stats: {}`, policy
system flags, and per-level user flags retain their existing policy behavior.
The deterministic additions do not prove all `GetStats`, `QueryStats`,
`GetSysStats`, online RPC, concurrent reset, DRAIN, dynamic removal, or shutdown
cases against Xray 26.9.9. Those cases remain acceptance work; see the VLESS-5D
matrix.
