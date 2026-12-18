# VLESS-5D — Dynamic Reverse Runtime, HandlerService, and StatsService

**Status: NOT READY.** Dynamic runtime changes and deterministic regressions are implemented. The stage remains open until the dynamic HandlerService gRPC matrix and live StatsService/accounting interoperability requirements are executed against the final release. VLESS-5 overall remains NOT_READY; RVS-5A-05 (comprehensive interoperability) and RVS-5A-06 (Reverse UDP/XUDP) remain OPEN.

This closure supersedes the VLESS-5A baseline gap statements in [vless-5-reverse-audit.md](vless-5-reverse-audit.md). Historical acceptance results are not used as current VLESS-5D evidence.

## Pinned identities

| Item | Value |
| --- | --- |
| Branch | experiment |
| Accepted starting HEAD | 3af86cdae7b5f19ad66aa22306e792316f053d86 |
| origin/experiment at preflight | same; divergence 0 0 |
| Pinned Xray source | 52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120 |
| Pinned REALITY source | 8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8 |
| Official oracle | Xray 26.9.9, commit 52a412d, macOS arm64 |
| Official oracle SHA-256 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c |
| Official archive SHA-256 | b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d |
| Final release SHA-256 | 04d335152cde5eccc24f224b7b3716e7674c3d32757e1e5903e06e091ad5a906 |
| grpcurl | 1.9.4 |
| Toolchain | rustc/cargo 1.97.1; aarch64-apple-darwin |

The official executable reports Xray 26.9.9 (Xray, Penetrates Everything.) 52a412d (go1.27.1 darwin/arm64). The installed Homebrew Xray 26.3.27 was not used. Release SHA-256 and source digests belong in the sibling ../rust-xray-artifacts/vless-5d/ manifest. The worktree started clean and remains uncommitted and unpushed.

## Upstream semantics and Rust mapping

| Behavior | Pinned Xray | Rust implementation and evidence |
| --- | --- | --- |
| Dynamic Reverse AddUser | proxy/vless/inbound/inbound.go decodes the account and adds it to MemoryValidator; Reverse is retained as account state. | src/api/handler.rs::parse_vless_user_from_proto preserves Account.reverse.tag; src/runtime/handler_config.rs validates the account; src/vless/user_manager.rs stores reverse_tag. Unit and HandlerService tests cover preservation, invalid account shape, and Reverse-only authorization. |
| RemoveUser | Xray removes the Reverse outbound handler associated with the removed account’s tag, then removes that account. Removal is tag-scoped even when users share the tag. | Removal is serialized by the Reverse lifecycle lock, retires the endpoint and its epoch, then removes auth state. Existing parent sessions may finish; pending registrations revalidate the user before publication. Shared-tag and pending-registration tests pass. Live gRPC removal/re-add remains pending. |
| Dynamic AddInbound | Xray constructs an inbound with typed account objects and keeps Reverse state in its VLESS validator. | Decode and validate the complete inbound before publication; reserve all reverse tags while installing the listener; release reservations on failed/cancelled installation. Invalid mixed accounts, duplicate IDs, or duplicate emails reject the entire inbound. CRUD regression tests pass. |
| RVS authorization | proxy/vless/inbound/inbound.go::Handler.Process rejects non-RVS commands for Reverse accounts and RVS for ordinary accounts. GetReverse checks current validator state and Reverse tag. | Startup and dynamic users use the same VlessUserManager and auth path. Forward/RVS command guards are shared; pending registration rechecks user UUID and tag at reservation and commit. Deterministic TCP/UDP/Mux positive and negative checks pass. |
| Reverse bridge | Xray installs the outbound handler separately from later remote parent registration; the Reverse monitor owns workers and retries. | RuntimeOutboundManager::add_outbound_managed installs the handler and owns the existing bounded ReverseBridgeSupervisor. HandlerService success does not wait indefinitely for the remote portal. Initial attempts are bounded; supervised retry continues after temporary failure. Manager and bridge unit regressions pass; live dynamic AddOutbound and unavailable-portal gRPC cases remain pending. |
| Removal/replacement | Xray removes a handler by tag; replacement is a new registered handler instance. | Route detachment and supervisor detachment occur under the lifecycle lock. Cancellation/join happens after releasing locks. Endpoint epoch and identity-checked cleanup prevent stale work from deleting a replacement. Deterministic replacement tests pass; live API replacement remains pending. |
| Legacy Reverse | app/reverse generic Reverse application is distinct from VLESS integrated Reverse. | Out of scope and unsupported. |

Shared-tag removal intentionally matches Xray: removing one Reverse account retires the endpoint even if another local account retains that tag. The remaining account stays Reverse-only and a later RVS parent may recreate the endpoint. Rust adds endpoint epochs and identity checks so a delayed registration cannot publish a removed route; this is a safe ownership difference from Xray’s lack of an explicit generation token.

Rust’s dynamic manager rejects duplicate UUIDs and duplicate emails instead of relying on Xray validator map replacement for a repeated UUID. This fail-fast difference avoids an ambiguous live account replacement; it is covered by the existing duplicate-user tests.

Source audit links: [Xray inbound](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go), [validator](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/validator.go), [dispatcher](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/dispatcher/default.go), [StatsService](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/stats/command/command.go), [26.9.9 release](https://github.com/XTLS/Xray-core/releases/tag/v26.9.9).

## Runtime ownership and routing

RuntimeOutboundManager owns startup and dynamic Reverse bridge supervisors. Startup supervisors are transferred into the manager. The manager owns outbound config, supervisor identity, cancellation, the bounded 32-parent pool, and task join handles. RemoveOutbound detaches the handler from route selection before cancellation and join; application shutdown drains every owned supervisor. Manager and registry locks are not held across network operations or task joins.

Both directions use the existing RuntimeRouter. A Forward request selecting a Reverse portal retains its selected outbound context. A bridge child carries its configured Reverse tag as inbound context and selects its child outbound at the dispatch boundary. Dynamic Reverse-tag reservations prevent collisions with ordinary outbound handlers. Accepted REALITY traffic keeps the no-fallback-after-authentication boundary.

## Accounting boundary matrix

Counter names follow existing Xray-compatible conventions. A counter exists only when the configured StatsState and policy enable it; this work does not enable counters globally.

| Boundary / owner | Counter and direction | Included bytes | Boundary distinction |
| --- | --- | --- | --- |
| Authenticated Reverse parent / email | user>>>{email}>>>traffic>>>uplink | Initial prefixed Mux bytes, later Mux stream bytes, control payload and Mux framing observed on successful dispatcher-link reads. | VLESS request header is already parsed. TCP/TLS/REALITY transport framing is not part of this logical counter. |
| Authenticated Reverse parent / email | user>>>{email}>>>traffic>>>downlink | Logical buffers submitted by Mux toward the authenticated peer, including Mux control and framing. | Counts one logical dispatcher write before underlying write success, matching upstream SizeStatWriter; not a physical-wire total. |
| Forward user routed through Reverse | user>>>{email}>>>traffic>>>uplink/downlink | VLESS application payload at the logical relay boundary. Initial child payload is added once after accepted child dispatch. | Excludes VLESS header, parent Mux framing/control, and physical transport overhead. |
| Selected Reverse portal outbound | outbound>>>{reverse-tag}>>>traffic>>>uplink/downlink | Forward child application payload at selected dispatch, initial and streamed payload once each. | Excludes outer Reverse parent Mux/control and VLESS/REALITY framing. Exact deterministic values: 1,234 uplink and 4,321 downlink bytes. |
| Reverse bridge child selected outbound | outbound>>>{selected-tag}>>>traffic>>>uplink/downlink | Routed child application bytes when that selected outbound’s StatsSession is enabled. | MuxRouteEnv now receives StatsSession from the Reverse tag; exact live gRPC attribution remains pending. |
| Inbound system counter | inbound>>>{inbound-tag}>>>traffic>>>uplink/downlink | Bytes crossing the accepted inbound transport wrapper, including TLS/REALITY and transport bytes crossing that wrapper. | A physical transport boundary; do not add it to logical dispatcher payload as if totals were equivalent. |
| Outbound system counter | outbound>>>{selected-tag}>>>traffic>>>uplink/downlink | Bytes counted at the selected outbound relay for Forward traffic. | Does not include unrelated supervisor control or parent Mux framing. |
| Online membership / email and source IP | user>>>{email}>>>online and online IP list | One membership per source IP for an authenticated live session. Duplicate connections from one IP share the map entry. | Session guards clear membership when the connection ends. Reverse-parent test asserts one IP while connected and zero after disconnect. |

StatsIoKind::ClientRelay counts successful reads and counts a logical user write once before calling the underlying writer; partial-write continuations do not double count. StatsIoKind::OutboundRelay counts only bytes returned by successful reads and writes. The initial Forward-to-Reverse child payload is accounted after dispatch succeeds and is not counted again by streaming relay. Parent and child counters therefore intentionally have different boundaries.

GetStats(reset=true) and QueryStats(reset=true) atomically swap selected counters to zero and return the pre-reset value. Concurrent additions fall on one side of that atomic boundary. Reset does not clear online maps. GetStatsOnline and GetStatsOnlineIpList ignore reset. Counter handles remain available for later traffic after handler removal; online membership ends at session teardown. Existing API tests cover each StatsService method and reset behavior, but the live dynamic Reverse lifecycle remains pending.

## Changed implementation and current verification

Production changes: src/api/handler.rs; src/app.rs; src/runtime/handler_config.rs; src/runtime/inbound_manager.rs; src/runtime/mod.rs; src/runtime/outbound_manager.rs; src/stats/mod.rs; src/vless/inbound.rs; src/vless/reverse/bridge.rs; src/vless/reverse/mod.rs; src/vless/reverse/registry.rs; src/vless/user_manager.rs.

Regression sources: tests/api_handler_crud.rs; tests/unit/api/handler.rs; tests/unit/runtime/outbound_manager.rs; tests/unit/vless/reverse_bridge.rs; tests/unit/vless/reverse_integration.rs; tests/unit/vless/reverse_registry.rs.

| Gate | Result |
| --- | --- |
| cargo fmt --all -- --check | PASS |
| cargo check --workspace --all-targets | PASS |
| cargo clippy --workspace --all-targets -- -D warnings | PASS |
| cargo test | PASS: 1,944 unit tests passed, 5 ignored; executed integration and doc targets passed. Eleven env-gated cases were run separately. |
| cargo test --lib reverse -- --nocapture | PASS: 124 passed. C5.1 stress: 1,024 sequential exchanges, 32 concurrent children, zero remaining portal workers, supervisor tasks, or application children. |
| cargo test --test api_handler_crud | PASS: 13 passed. |
| cargo test --test api_stats | PASS in consistency run; covers resets, online maps/IP lists, and ordinary authenticated sessions. |
| bash scripts/check-project-consistency.sh | PASS, including full cargo test and project consistency checks. |
| python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py' -v | PASS: 40 passed. |
| Pinned Xray/grpcurl external API cases against target/release/rust-xray | PASS: 11 passed, 0 failed. These are independent API compatibility cases, not a real RemnaNode run. |
| cargo build --release | PASS. Final executable SHA-256 is in the artifact manifest. |
| python3 scripts/vless_5c/official_reverse_interop.py with pinned Xray and final release | PARTIAL, process exit 2. G01 official portal/Rust bridge: 259/259 exact exchanges, 257 sequential, zero measured retries/failures, process waits all 0. G02 Rust portal/official bridge: same. G03 Rust/Rust: 321/321 exact exchanges, 257 sequential, 32 concurrent children, zero retries/failures, zero remaining workers/tasks/children, process waits all 0. G04 official reference: 259/259 exact exchanges and zero retries/failures, but replacement identity is REFERENCE_ONLY_UNATTRIBUTED; source logs cannot prove stable parent identity. |
| GRPCURL_BIN=/opt/homebrew/bin/grpcurl bash scripts/remna_compat/run-local-api-smoke.sh | FAIL: fixture starts internal Commander but no TCP listener at 127.0.0.1:61000, so the script's listener readiness check expires. The config has no api.listen and uses internal Commander semantics. External grpcurl API suite separately passed 11/11. |
| git diff --check | PASS at last check; rerun after final docs/evidence update. |

The strict VLESS-5C.1 harness preserves measured rules: readiness retries are recorded separately, and every measured positive exchange had zero retries, zero payload mismatches, zero EOF, and zero connection failures. Its sanitized JSON and logs are in vless-5d/vless-5c1-lifecycle. The 5C.1 role matrix uses startup config and is not the dynamic VLESS-5D matrix. New dynamic HandlerService/StatsService live cases G01–G10 have not been executed through a dynamic grpcurl harness. Deterministic API tests are not a substitute.

The RemnaNode harness scripts/remnanode_e2e/run-remnanode-e2e.sh requires Linux, Docker, and a valid panel JWT. This host is macOS arm64 and no credential was provided. Independent grpcurl compatibility must not be reported as a real RemnaNode run.

## Finding status and limits

| Finding / gate | Status |
| --- | --- |
| RVS-5A-08 — dynamic Reverse handler lifecycle | Implementation and deterministic lifecycle regressions complete. Dynamic live gRPC removal/replacement/unavailable-portal proof is still required for VLESS-5D acceptance. |
| RVS-5A-09 — Reverse traffic accounting | Parent and Forward-to-Reverse boundaries implemented; exact deterministic payload totals and online cleanup pass. Dynamic StatsService reset/multiple-parent/multiple-user live proof remains required. |
| RVS-5A-05 — comprehensive interoperability | OPEN. Existing strict VLESS-5C.1 check does not exercise the new dynamic handler matrix. |
| RVS-5A-06 — Reverse UDP/XUDP | OPEN; excluded by scope. |
| VLESS-5D READY | NO. Dynamic G01–G10, official Xray accounting oracle experiments, and evidence completeness remain gaps. |

Out of scope and unsupported: general Reverse portal UDP/XUDP, expanded Reverse Encryption combinations, outbound Vision, general outbound parity, and legacy generic Reverse application support. No VLESS-5E work is included.
