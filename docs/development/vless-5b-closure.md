# VLESS-5B Reverse authorization and registration closure

**Status:** VLESS-5B **READY** for RVS-5A-01, RVS-5A-02, and distinguishable
RVS-5A-07 configuration forms. VLESS-5 overall remains **NOT_READY**.

This closure record implements the accepted VLESS-5A findings RVS-5A-01,
RVS-5A-02, and RVS-5A-07. It does not change or replace the historical 5A
observations in [the Reverse audit](vless-5-reverse-audit.md), and it does not
claim full Reverse interoperability.

## Baseline and pins

| Item | Observed value |
| --- | --- |
| Local branch | `experiment` |
| Source HEAD before changes | `830f5196227572a58eeff60985ee3e520f1b041e` |
| Refreshed `origin/experiment` before changes | same |
| Divergence | `0 0` |
| Worktree before changes | clean |
| Xray-core source | `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` |
| REALITY source | `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8` |
| Official Xray 26.9.9 executable | SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c` |

The two pinned temporary source checkouts and official executable were present
and matched their declared identities before use. Installed Xray 26.3.27 was
not used.

## Finding closure

### RVS-5A-01 — dynamic account authorization downgrade

**Original defect.** `parse_vless_user_from_proto` and
`vless_client_from_proto` dropped `Account.reverse`. A dynamic Reverse-only
account could become an ordinary Forward account. The local Account subset
also did not represent the upstream field: it assigned `testseed` field 7,
while pinned Xray defines `Reverse reverse = 7`, `testpre = 8`, and
`testseed = 9`.

**Correction.** `proto/proxy/vless/account_minimal.proto` now models the pinned
Account field numbers and Reverse message, including optional sniffing config.
`validate_dynamic_vless_reverse_account` rejects Reverse intent before the
HandlerService user manager or inbound manager can mutate runtime state.

| Dynamic Account form | Result |
| --- | --- |
| `reverse` absent | Existing ordinary VLESS path |
| Present Reverse with a nonempty tag and no sniffing | gRPC `UNIMPLEMENTED`; dynamic Reverse account lifecycle is not implemented |
| Empty Reverse message or empty/whitespace tag | gRPC `INVALID_ARGUMENT` |
| Any present `reverse.sniffing` | gRPC `INVALID_ARGUMENT` |

`AddInbound` converts and validates every account before binding or registering
the inbound. An ordinary account earlier in a mixed account list is not
partially registered when a later Reverse account is rejected.

### RVS-5A-07 — outbound Reverse tag normalization

**Original defect.** A present simplified JSON `reverse` object with an empty
tag was filtered to `None`, converting invalid Reverse intent into an ordinary
VLESS outbound.

**Correction.** `VlessOutboundDialConfig::from_simplified_settings` now rejects
a present Reverse object whose tag trims to empty, including an omitted tag.
Reverse sniffing remains rejected. An absent Reverse object still yields an
ordinary outbound. A valid startup Reverse tag remains in the dial config and
continues through startup bridge selection.

The typed HandlerService `reverse_tag` is a proto3 scalar string without
presence. Therefore omitted and explicitly empty values have identical wire
representation. Empty typed values remain ordinary for compatibility;
nonempty whitespace-only values are distinguishable and rejected. Valid
nonempty dynamic Reverse outbounds return gRPC `UNIMPLEMENTED` before storage,
because AddOutbound does not start the required bridge supervisor. That is a
temporary configuration boundary; RVS-5A-08 lifecycle closure remains assigned
to VLESS-5D.

### RVS-5A-02 — parent registration ownership

**Original defect.** `register_parent` spawned the Mux parent and portal
control worker before checking endpoint capacity. A failed `add_worker` left
the newly created parent open. Endpoint creation and outbound registration
could also outlive a failed initial registration.

**Correction.** Registration now follows this transaction:

1. Validate the trimmed tag and outbound collision and reserve bounded worker
   capacity under the outbound lifecycle lock.
2. Create the Mux parent and portal control child under a pending-registration
   guard. Dropping or cancelling the future closes the Mux parent, aborts the
   control task, and releases only that transaction's reservation.
3. Under the same lifecycle lock, verify the captured tag epoch, attach the
   worker, publish a new endpoint if needed, and register a new Reverse
   outbound last. The registry state lock prevents dispatch from observing a
   half-published worker.
4. On commit, transfer ownership to `ReverseRegistration`. Dropping that
   registration removes only the matching client by pointer identity and
   closes its parent. `close` and `wait_until_closed` join parent/control task
   completion.

Capacity is reserved before worker creation and counted with committed workers;
the configured per-tag maximum is not exceeded during concurrent registration.
An endpoint removed during setup advances its epoch, so an older pending
registration cannot publish into it. A later replacement has a new endpoint
identity; stale cleanup on the old endpoint cannot delete it.

Valid committed Reverse outbound and endpoint entries are intentionally
retained at zero workers so a portal can reconnect, matching the upstream
handler's retained route behavior. A failed initial registration creates no
endpoint or Reverse outbound. Removing a Reverse outbound removes its endpoint
under the same lifecycle serialization. User-removal cleanup tests and removes
the outbound type within that lock, so a same-tag ordinary replacement survives
and no type-only precheck can race into tag-only deletion. Existing parents
after user removal retain the accepted 5A behavior: they remain until
disconnect, while new RVS requests authenticate against the current user table.

## Focused regression record

Baseline failures reproduced before the production corrections:

| Regression | Baseline observation | Classification |
| --- | --- | --- |
| AddUser with a valid Reverse Account | HandlerService returned success; Reverse intent was dropped | `PRODUCT_DEFECT` |
| Present empty JSON Reverse tag | Startup outbound conversion succeeded | `PRODUCT_DEFECT` |
| One-worker capacity rejection | Rejected peer sent a control `New` frame, then did not reach EOF within 250 ms | `PRODUCT_DEFECT` |

The AddInbound downgrade was source-derived from the same dropped account
conversion; the end-to-end AddInbound regression was added and passed after the
correction, without claiming an independently executed pre-fix AddInbound run.

The focused regressions pass through actual HandlerService methods or the
runtime registry as appropriate. Test-only synchronization/failure seams are
compiled only under `cfg(test)`.

| IDs | Coverage and observed status |
| --- | --- |
| A01–A04 | `api::handler::tests::add_user_reverse_accounts_fail_closed_without_mutating_auth`: valid tag → `UNIMPLEMENTED`; empty message, whitespace tag, sniffing → `INVALID_ARGUMENT`; user inventory and auth remain unchanged. |
| A05–A07 | `add_inbound_reverse_accounts_reject_transactionally`: valid Reverse and mixed ordinary/Reverse → `UNIMPLEMENTED`; malformed Reverse variants → `INVALID_ARGUMENT`; inbound/listener/user-manager inventory remains unchanged and each port rebinds. |
| A08 | `add_user_via_wire_enables_immediate_vless_tcp_auth` and `dynamic_inbound_user_routes_through_shared_router_and_selected_outbound` pass. |
| A09 | `startup_reverse_client_stays_reverse_only_after_config_parsing`; Reverse authorization suite accepts RVS and rejects TCP, UDP, and Mux for Reverse-only users, and rejects RVS for ordinary users. |
| B01–B06 | `cargo test --lib vless_outbound`: 15 passed, covering ordinary startup, valid Reverse startup, empty/missing/whitespace tags, sniffing rejection, and typed conversions. |
| B07–B08 | Typed empty proto3 scalar remains ordinary; distinguishable whitespace-only scalar is rejected. |
| B09–B10 | `dynamic_outbound_reverse_is_rejected_and_ordinary_crud_remains`: valid dynamic Reverse → `UNIMPLEMENTED` with no handler; ordinary Add/List/Remove succeeds. |
| C01 | `rejected_parent_is_closed_without_disturbing_healthy_worker`: rejected peer receives the expected control `New`, then EOF within 250 ms; healthy registered worker remains dispatchable. |
| C02, C08 | `control_setup_failure_releases_parent_and_initial_state`: injected post-Mux setup failure closes peer and leaves zero endpoint, reservation, and outbound. |
| C03 | `cancellation_after_mux_creation_closes_parent_and_releases_reservation`: bounded EOF and reservation release. |
| C04 | `cancellation_while_waiting_for_commit_closes_control_and_parent_tasks`: observes control `New`, cancels at the commit barrier, then observes EOF and no pending/endpoint/outbound state. |
| C05 | `endpoint_removal_during_registration_prevents_stale_publication`: stale epoch cannot commit; parent closes. |
| C06 | `stale_registration_cleanup_cannot_remove_replacement_endpoint`: old cleanup preserves replacement identity and dispatch. |
| C07 | `competing_registrations_never_exceed_worker_capacity`: four simultaneous registrations, max one commit, all rejected peers reach EOF. |
| C09 | `failed_registration_does_not_remove_concurrent_success`: a successful same-tag worker remains registered and dispatchable after a competing cancellation. |
| C10 | `non_reverse_outbound_collision_rejects_and_closes_parent`: existing ordinary outbound preserved. `reverse_user_removal_preserves_ordinary_outbound_with_same_tag` verifies same-tag ordinary entries survive user-removal cleanup. |
| C11 | `same_tag_parents_share_endpoint_and_close_independently`: closing one parent does not break the other. |
| C12 | `reverse_disconnect_then_register_then_drop_old_registration` and `reverse_parent_close_during_concurrent_registration` pass. |
| C13 | `dynamic_reverse_user_removal_blocks_new_parent_keeps_until_drop`: after user removal a new RVS request returns `PermissionDenied`; an already committed parent remains until its registration closes. |
| C14 | `bridge_parent_registers_and_serves_portal_children`: exact bidirectional Rust portal/bridge payload passes without relying on write half-close. |
| C15 | `close_waits_for_parent_and_control_task_completion`: close joins parent/control completion; peer sees EOF. |

The original C01 baseline failure was observed before the fix: the rejected
parent emitted the control `New` frame and did not reach EOF within 250 ms.
The raw stdout for the three initial red runs was not retained as separate
files; their observed command/result summaries are recorded here and the
passing logs are retained in the 5B evidence directory.

## Forward impact

The production changes touch shared HandlerService conversion and runtime
outbound management, the Mux client close path, and the Reverse registry. They
do not change RuntimeRouter selection, ordinary VLESS user encoding, ordinary
outbound dial settings, child wire framing, XUDP ownership, UDP associations,
or REALITY accepted-path policy. Ordinary HandlerService authentication,
dynamic inbound selected-outbound dispatch, shared Mux tests, accepted-path
no-fallback, and the random resumed Encryption offset regression pass. The
new release is not assigned the historical 4F canonical runs.

The VLESS-4F.6 canonical series and its historical release artifacts remain
historical evidence for release SHA-256
`e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`; this
document does not attribute those runs to the VLESS-5B executable.

## Final validation and release provenance

Validation commands and observed results:

| Command | Result |
| --- | --- |
| `RUST_TEST_THREADS=1 bash scripts/check-project-consistency.sh` | PASS; 2,215 passed, 0 failed, 16 ignored across 42 suite summaries. The 16 ignored remain 11 external API cases and 5 benchmarks in this workspace run. |
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace --all-targets` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `cargo build --release` | PASS |
| `python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py' -v` | PASS; 22 tests |
| Python compilation under `scripts/` | PASS; 28 files |
| Shell syntax check under `scripts/` | PASS; 29 files |
| `git diff --check` | PASS |
| External API suite against this release, pinned Xray, and grpcurl | PASS; 11 passed, 0 failed, 0 ignored, 1 filtered |

The first parallel full-gate attempt had 1 environment-race failure in
`start_xray_api_server_spawned_with_api_block` (1,877 passed, 1 failed, 5
ignored in the lib suite). That test passed in isolation. Serializing the test
runner with `RUST_TEST_THREADS=1` produced the successful full gate above. This
is recorded as `ENVIRONMENT_FAILURE`, not a product failure.

Focused results (these filters overlap and must not be added together):

- `cargo test --lib reverse -- --nocapture`: 61 passed.
- `cargo test --lib vless_outbound -- --nocapture`: 15 passed.
- `cargo test --lib api::handler::tests -- --nocapture`: 7 passed.
- `cargo test --lib mux_client -- --nocapture`: 4 passed.
- `cargo test --test api_handler add_user_via_wire_enables_immediate_vless_tcp_auth -- --nocapture`: 1 passed.
- `cargo test --test api_handler_crud add_inbound_reverse_accounts_reject_transactionally -- --nocapture`: 1 passed, with four exact listener-port rebinds.
- `cargo test --test api_handler_crud dynamic_inbound_user_routes_through_shared_router_and_selected_outbound -- --nocapture`: 1 passed.
- `cargo test --lib zero_rtt_random_download_uses_frame_level_xor_after_prewrite -- --nocapture`: 1 passed.
- `bridge_parent_registers_and_serves_portal_children`: included in the 60-test Reverse filter; exact payload passed deterministically.

The external suite command was:

```bash
RUST_TEST_THREADS=1 \
RUST_XRAY_SERVER_BIN=/Users/iphizic/code/rust-xray/target/release/rust-xray \
XRAY_UPSTREAM_BIN=/private/tmp/vless-5a-official-client/xray \
GRPCURL_BIN=/opt/homebrew/bin/grpcurl \
cargo test --test api_external_interop -- --ignored --nocapture
```

Xray reports version 26.9.9, source commit `52a412d`; its executable SHA-256
is `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
grpcurl reports 1.9.4. The external test log records server child PIDs,
loopback API addresses, successful kill calls, and wait statuses terminated by
signal 9. `add_inbound_reverse_accounts_reject_transactionally` records each
failed inbound's listener port and immediate successful rebind.

Release provenance:

| Item | Value |
| --- | --- |
| Final source HEAD | `830f5196227572a58eeff60985ee3e520f1b041e` (worktree changes are uncommitted) |
| Branch / refreshed remote | `experiment`; `origin/experiment` at the same HEAD; divergence `0 0` |
| Rust / Cargo | rustc 1.97.1 (`8bab26f4f`), Cargo 1.97.1 (`c980f4866`) |
| Target / profile / features | `aarch64-apple-darwin`; release; default features `[]` |
| Cargo.lock SHA-256 | `5e0894cbd1e755cf06105c7b8f986912197ec881391eb97e271c168b05185dcb` |
| Release executable | `/Users/iphizic/code/rust-xray/target/release/rust-xray` |
| New release SHA-256 | `0d8a72ae7f41eb7001e230657d99debe7b048195e1795bc5ef21e778ca937bc8` |
| Combined source/proto/test diff SHA-256 | `4652d4946f00c42c30df0c6b07073d66e6cb04739a667a6b78696f7e1c51afe1` |
| Production source/proto diff SHA-256 | `9e6c785fbdf61fba1299fcff76b1d85ffc82da679c47774a68cc3ecc7c619d2c` |
| Test source diff SHA-256 | `1139fee4f5065f57eb75e6fc53d3185c30f857df83908b017a0d0f9232862e25` |

The historical Forward release remains SHA-256
`e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`. Its
canonical series and artifacts are not attributed to this release. No official
client Reverse payload smoke or full role matrix was run in 5B. Deterministic
Rust payload coverage is `DETERMINISTIC_ONLY`, not official-client
interoperability. The evidence bundle is at
`/Users/iphizic/code/rust-xray-artifacts/vless-5b/`; generated credentials,
private keys, and raw external API reports are not included.

The required external API suite uses the new release, the pinned Xray 26.9.9
arm64 executable, and grpcurl 1.9.4. The harness kills and waits for every
server child; test output records each child PID, API address, kill result, and
wait status. Dynamic AddInbound rejection logs each temporary listener port and
records a successful immediate rebind. Reverse lifecycle regressions use
bounded peer EOF and task-join assertions. Generated per-test credentials and
temporary server configs are not copied into retained evidence.

VLESS-5B is READY only for RVS-5A-01, RVS-5A-02, and the distinguishable forms
of RVS-5A-07 after the mandatory final gate. VLESS-5 overall remains
NOT_READY. RVS-5A-03 through RVS-5A-06 and RVS-5A-08 through RVS-5A-10 remain
open; the temporary dynamic outbound rejection does not close RVS-5A-08.

## Finding status matrix

| Finding | 5B disposition | Evidence class / remaining scope |
| --- | --- | --- |
| RVS-5A-01 | CLOSED at dynamic HandlerService boundary | `REQUIRED_NEGATIVE` for Reverse AddUser/AddInbound; ordinary dynamic user behavior remains `REQUIRED_SUPPORTED`. Full dynamic Reverse user lifecycle remains unsupported. |
| RVS-5A-02 | CLOSED for portal parent registration ownership | Capacity, setup failure, cancellation, stale endpoint, concurrent registration, and cleanup tests pass; payload evidence is `DETERMINISTIC_ONLY`. |
| RVS-5A-03 | OPEN | Protobuf field-99 wire correction is deferred to 5C. |
| RVS-5A-04 | OPEN | ACTIVE/DRAIN control decoding is deferred to 5C. |
| RVS-5A-05 | OPEN | No corrected official-client Reverse payload smoke in 5B. |
| RVS-5A-06 | OPEN | Portal UDP remains unsupported. |
| RVS-5A-07 | CLOSED for presence-distinguishable configuration | Present JSON object missing/empty/whitespace tag is `REQUIRED_NEGATIVE`; typed whitespace intent is `REQUIRED_NEGATIVE`; omitted versus explicitly empty typed scalar remains an unavoidable proto3 limitation. |
| RVS-5A-08 | OPEN | Dynamic Reverse `AddOutbound` now fails closed with `UNIMPLEMENTED`; managed bridge supervisor remains deferred to 5D. |
| RVS-5A-09 | OPEN | Reverse-specific accounting remains deferred. |
| RVS-5A-10 | OPEN | Drain and replacement scaling remains deferred. |

VLESS-5B is READY for its stated scope. VLESS-5C can begin with RVS-5A-03 and
RVS-5A-04; VLESS-5 overall remains NOT_READY until the remaining Reverse
findings and later closure stages are reconciled.
