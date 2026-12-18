# VLESS-5C.1 — Non-disruptive Reverse bridge lifecycle

## Scope and acceptance

This stage closes the VLESS-integrated Reverse bridge capacity and ownership
findings for plain raw/TCP. It does not implement generic top-level Reverse,
general user UDP/XUDP, dynamic Reverse management, Reverse accounting, or
complete VLESS interoperability. VLESS-5 overall remains **NOT_READY**.

The final acceptance decision and exact release digest are recorded in the
external [execution ledger](../../../rust-xray-artifacts/vless-5c.1/execution-ledger.md).
VLESS-5C.1 is **READY for its tested plain raw/TCP Reverse lifecycle scope**.
The official Xray-only reference is reported as `REFERENCE_ONLY_UNATTRIBUTED`:
Xray 26.9.9 does not log the state and stable parent identity needed to prove a
distinct replacement or attribute a child to it. Rust mixed-role cases use
stable numeric parent and Mux child identities and require direct attribution.

## Pinned upstream behavior

The reviewed source is Xray-core commit
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` and REALITY commit
`8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. The Xray commit object is verified
in the local upstream Git database; its checkout worktree is at newer commit
`61fc41d27e4ec44d742e16100791be4884024f11`, and was not changed. The detailed
source map and discrepancies are in the external
[upstream semantic map](../../../rust-xray-artifacts/vless-5c.1/upstream-semantic-map.md).

Generic Reverse under `app/reverse/` is separate from integrated VLESS Reverse
under `proxy/vless/inbound/inbound.go` and
`proxy/vless/outbound/outbound.go`. Rust implements the integrated VLESS path.
Pinned VLESS `Reverse.monitor` removes non-ACTIVE workers from scaling selection
and creates another worker when no ACTIVE worker remains or its integer average
active connection count exceeds 16. The upstream path has no hard worker cap or
JoinSet ownership equivalent. Its portal selects a non-draining, non-full
worker first, then a non-full DRAIN worker only when no ACTIVE worker is
available. Portal DRAIN is terminal for the internal control child and leaves
application children alive.

The Xray-only reference's logs show ordered Mux request and End events, but do
not identify Reverse parent registrations or ACTIVE/DRAIN states. A later
control child can therefore be observed, but its parent identity and a later
child's parent cannot be proved from those logs. The harness does not promote
this evidence to a live replacement proof.

## Capacity defect and correction

The VLESS-5C baseline regression
`bridge_pool_reclaims_least_loaded_draining_parent_and_replaces_at_capacity`
used a reduced capacity of two. It opened 16 application children on parent 1,
opened one child on parent 2, drained both, and asserted that the least-loaded
parent 2 closed to make room. The child Mux ID 2 was interrupted solely by
capacity policy. Sanitized reproduction evidence is preserved at
`baseline-failures/capacity-eviction.md` in the external artifact directory.

`src/vless/reverse/bridge.rs` now keeps the hard cap at 32 total owned worker
resources: connecting, active, draining, and closing workers count against the
same cap. It never evicts an occupied healthy DRAIN parent. It retires a DRAIN
parent only after the authoritative owner sees no admitted application child
and no pending child setup. Closing workers stay in the JoinSet and keep their
slot until their task finishes. Shutdown requests are idempotent.

At saturation, the supervisor logs once and waits for capacity. It does not
create overflow workers or promise immediate replacement. Rust portal
registration capacity is also 32 per tag; an independently configured or
official remote portal can impose a different limit, which the bridge cannot
know locally. Failed registration uses bounded retry/backoff and does not
reclaim healthy parents. The portal continues ACTIVE-first selection and uses
a non-full DRAIN worker as fallback only when no ACTIVE worker has room. If no
portal worker can accept a child, dispatch fails explicitly with
`no mux client worker available`; a parent already retiring returns terminal
Mux End before the child is successfully admitted.

The new reduced-capacity regression keeps 16 children on one parent and one on
the second, verifies exact echo while the second parent is ACTIVE, after both
parents DRAIN, during repeated monitor ticks, through two replacement cycles,
and after recovery. The empty DRAIN parent releases capacity naturally. A
separate failed replacement test keeps all 16 original children usable while
registration fails and after bounded recovery. A test-only worker completion
barrier proves a closing parent remains owned until its task completes.

## Authoritative child ownership

`ReverseBridgeMetrics.active_connections` remains an observational load metric.
It is not the ownership authority for retirement. `src/mux/session.rs` reserves
a `ReverseChildAdmission` from `src/vless/reverse/control.rs` before the first
async child setup step. Admission and empty-parent retirement serialize on one
synchronous mutex:

- If admission wins, its RAII reservation protects the parent through routing,
  outbound setup, Mux table insertion, and owner-count publication.
- If retirement wins, the later New is explicitly ended before successful
  admission.
- Cancellation, failed routing/setup, and early errors drop the reservation.
- Mux TCP, generic UDP, and XUDP live tables supply the application-child
  count. The internal control session is counted in the load metric and
  excluded from application ownership.
- Stale load may delay retirement, but cannot make the owner report empty while
  an admitted child or pending setup exists.

The deterministic admission test pauses after session-table insertion and
authoritative owner publication but before observational metric publication.
It observes active load zero and application ownership one; retirement is
rejected and exact child traffic continues. Concurrent admission and retirement
also race through a barrier for 64 iterations, with exactly one operation
winning. The stale metric race disposition is
**REPRODUCED_AND_FIXED**.

Additional regressions cover DRAIN with existing children, control End while
application children remain, failed/cancelled setup ownership release, child
ID reuse, duplicate End, generic Mux stale generation events, natural final
child close, and supervisor shutdown while children are owned.

## Strict measured exchanges

`scripts/vless_5c/official_reverse_interop.py` separates readiness from
measurement. Readiness may retry connection/startup/control probes under a
bounded outer deadline; each failed readiness attempt is recorded. Measured
traffic makes exactly one connection and protocol attempt per logical exchange.
It does not retry connection failures, negotiation errors, EOF, reset, timeout,
or a payload mismatch. A success requires complete protocol negotiation,
request transmission, exact response length, and byte equality. Socket
deadlines are capped by the remaining case deadline. The harness does not call
`shutdown(SHUT_WR)` before the expected response; Mux End remains terminal.

Counters keep attempted, successful, failed, and categorized failures separate
from readiness retries. `measured_retries` is always zero. A failure is written
to a durable case record and fails that case; it is never replaced by a later
successful exchange. H01–H12 cover first and intermediate failures, corrupt and
short payloads, EOF, timeout, reset, readiness retry, negotiation failure,
shutdown, durable failure records, and nonzero case exit. Parser tests also
reject pre-existing workers as replacements and keep official-only lifecycle
evidence unattributed.

## Lifecycle evidence

The Rust lifecycle logs add numeric parent IDs, Mux parent IDs, and child Mux
IDs. They contain no credentials, UUID values, or application payloads.
Replacement acceptance requires ordered evidence of:

1. One initial registered and ACTIVE parent.
2. A long-lived application child and an exact initial payload.
3. Sequential measured traffic reaching the upstream DRAIN threshold.
4. DRAIN on the identified original parent and its inventory at that event.
5. A distinct later parent registration and ACTIVE state.
6. Exact application traffic attributed to the replacement.
7. Exact traffic over the original long-lived child after replacement.
8. Natural child close and parent/task cleanup evidence.

The fixture keeps initial concurrency low so load-driven scaling cannot create
a second parent before DRAIN. A separate parser regression verifies a parent
already registered before DRAIN is never counted as the replacement. When
Rust is the bridge, structured resource logs report maximum owned workers,
maximum pending dials, parent session cleanup, and final supervisor task
counts. The live report derives interruption count from exact long-lived child
continuity and fails if counters are absent, above bounds, or nonzero at final
cleanup.

## Deterministic test matrix

The capacity rows are implemented by
`bridge_pool_preserves_occupied_draining_parents_and_recovers_after_natural_release`,
`failed_replacement_registration_preserves_occupied_draining_child`,
`drain_then_parent_eof_reconnects_without_leaking_old_worker`,
`closing_parent_remains_owned_until_worker_task_completion`, and the pool unit
tests in `src/vless/reverse/bridge.rs`.

| Rows | Evidence |
| --- | --- |
| A01–A03 | One and multiple children on multiple parents survive DRAIN and repeated capacity pressure; every child is echoed exactly. |
| A04, A10–A13 | Empty DRAIN parent releases a slot; replacement recovers; children survive repeated replacement; DRAIN plus parent EOF reconnects. |
| A05–A06 | Pending-dial and retry-ready gates prevent a second attempt; failed registration preserves all 16 healthy children. |
| A07–A08 | Repeated monitor ticks do not cascade; a test barrier holds a closing worker in the JoinSet while the cap prevents slot reuse. |
| A09 | Failed replacement and later recovery preserve exact traffic on every original child. |
| A14–A16 | Shutdown joins owned resources; independent supervisors stay isolated; stress and loopback tests verify cleanup. |

The ownership rows use `bridge_admission_owns_child_before_active_metric_publication`,
`concurrent_admission_and_retirement_share_one_linearization_point`,
`bridge_child_end_id_reuse_and_duplicate_end_preserve_owner_order`,
`canceled_child_setup_releases_pending_ownership_during_shutdown`, existing
generic Mux generation/stale-event tests, and portal lifecycle tests.

| Rows | Evidence |
| --- | --- |
| C01, C11 | Deterministic barrier observes owner count 1 while active-load metric is still 0; retirement cannot close the parent. |
| C02, C10 | 64 barrier-controlled admission/retirement races prove one linearization outcome each. |
| C03–C04 | Existing child remains usable across DRAIN and control End. |
| C05–C06, C12 | Failed setup and cancellation release RAII admission ownership; supervisor shutdown joins owned tasks. |
| C07–C08 | Denied retirement, child ID reuse, duplicate End, and generic stale-generation cleanup are covered. |
| C09 | Natural last-child End releases owner count and permits empty-parent retirement. |

## Strict live matrix and stress

Final release-specific results are in the external `official-interop/`,
`stress-tests/`, and `external-api/` artifacts and are summarized in the
execution ledger. The required roles are G01 official portal/Rust bridge, G02
Rust portal/official bridge, G03 Rust/Rust, and G04 official/official. G01–G03
require at least 257 exact sequential exchanges, zero measured retries or
failures, DRAIN, distinct replacement, exact replacement-child traffic,
original-child continuity, and cleanup. G03 also keeps 32 long-lived children
simultaneously. G04 is the official reference oracle; it is deliberately
classified as `REFERENCE_ONLY_UNATTRIBUTED` where official logs cannot prove
the parent identity.

Final release SHA-256 is
`c463af27ec6b6b8ae1d216584e1ad7f7a8cd8d15059cf6684771bf2fed63227c`. G01 and
G02 each recorded 259 successful exact exchanges, including 257 sequential
exchanges before replacement verification, zero measured retries, and zero
transfer failures. Both observed parent 1 enter DRAIN with inventory `[1]`,
then distinct parent 2 become ACTIVE and serve an exactly attributed child;
the original long-lived child remained exact. G03 recorded 321 successful exact
exchanges, 32 simultaneous long-lived children, 31/31 exact initial and
continuity exchanges for the additional children, and the same original-child
replacement continuity. It observed three maximum owned Rust workers and one
maximum pending dial; final premature terminations, interrupted healthy
children, owned workers, parent tasks, application sessions, and control
sessions were all zero. All G01–G04 spawned processes were waited with status
zero. G04 recorded 259 exact exchanges and an ordered control-child End then
later control open after at least 257 application requests, but did not expose
parent IDs, direct ACTIVE/DRAIN state, or child-to-parent attribution.

The deterministic VLESS-5C stress fixture runs 1,024 sequential exact
application exchanges and 32 simultaneous application children through
multiple parents, observes ACTIVE/DRAIN and replacement, and asserts zero
remaining portal workers, supervisor tasks, and application children. It
waits for monitor evaluations rather than relying on rapid exchange completion
to imply DRAIN. Live G03 additionally records worker/pending-dial high-water
marks and zero final owned workers, parent tasks, application sessions, and
control sessions. Exact final counts and command statuses are in the external
ledger; historical VLESS-5C counts remain unchanged in its closure record.

## Configuration and compatibility impact

The role matrix uses plain raw/TCP so that Reverse lifecycle is tested without
REALITY variability. Startup normalization now accepts startup VLESS raw/TCP
with `security: "none"`, using the existing listener, authentication,
routing, and shared transport paths. This supports the required plain Rust
portal/bridge roles. TLS-only startup inbounds remain rejected; dynamic Reverse
accounts and Reverse outbounds remain fail-closed under VLESS-5B.

Control protobuf field-99 encoding, ACTIVE/DRAIN serialization, internal UDP
control session boundaries, immediate ACTIVE and ten-second cadence, terminal
DRAIN ordering, two-pass portal selection, ordinary domain `reverse` routing,
Mux routing isolation, and per-outbound parent isolation remain covered by
existing VLESS-5C tests. No user UDP/XUDP forwarding, dynamic Reverse
management, Reverse accounting expansion, or broader VLESS parity is implied.

## Finding dispositions

| Finding | Disposition |
| --- | --- |
| 5C.1-A — Disruptive capacity reclamation | **REPRODUCED_AND_FIXED**; occupied healthy parents survive DRAIN and capacity pressure. |
| 5C.1-B — Insufficient replacement evidence | **LIVE_VERIFIED** for directly observable Rust roles; official-only G04 remains `REFERENCE_ONLY_UNATTRIBUTED`. |
| 5C.1-C — Potential stale session ownership race | **REPRODUCED_AND_FIXED** by owner-mediated admission/retirement ordering. |
| 5C.1-D — Live harness retry masking | **PASS** after H01–H12; measured traffic has one attempt and exact byte checks. |
| RVS-5A-03 — Control protobuf compatibility | Remains **CLOSED** absent regression. |
| RVS-5A-04 — ACTIVE/DRAIN control lifecycle | Remains **CLOSED** absent regression. |
| RVS-5A-10 — Portal drain and bridge replacement | **CLOSED — `LIVE_VERIFIED` for the tested plain raw/TCP scope** through G01/G02/G03. Official-only G04 remains reference-only for parent attribution. |
| RVS-5A-05, -06, -08, -09 | Remain **OPEN**: comprehensive interoperability, UDP/XUDP, dynamic Reverse management, and Reverse accounting. |

VLESS-5 remains **NOT_READY**. This scoped result is not complete Reverse
parity, production readiness, or a VLESS-5D implementation.
