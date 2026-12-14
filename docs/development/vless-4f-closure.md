# VLESS-4F Forward VLESS Closure Record

## Latest closure status — VLESS-4F.6 (2026-12-14)

- VLESS-4F.0 through VLESS-4F.2: **READY**.
- VLESS-4F.3A, VLESS-4F.3B, VLESS-4F.3C.1–3, VLESS-4F.3C overall, and
  VLESS-4F.3D: **READY**.
- VLESS-4F.3E and VLESS-4F.3 overall: **READY**.
- VLESS-4F.4A: **READY** after the policy comparison, focused corrections,
  deterministic regressions, representative official-client runs, and final
  validation in the record below. This is scoped closure, not absolute
  upstream parity.
- VLESS-4F.4B: **READY** after the statistics/accounting source comparison,
  focused corrections, deterministic regressions, recorded StatsService live
  checks, and current workspace consistency/clippy validation. This is scoped
  closure, not complete Xray statistics parity.
- VLESS-4F.4C: **READY** after the pinned dispatcher comparison, runtime
  routing trace, Mux DNS route correction, dynamic HandlerService integration,
  API/data-plane comparison, balancer health tests, and pinned-client live
  route selection evidence.
- VLESS-4F.4D.1: **READY** after tracing the REALITY accepted-stream boundary
  against pinned Xray/REALITY, reusing current-binary forward VLESS and
  Encryption evidence, validating the accepted-path no-fallback boundary,
  adding active-session route/statistics evidence, and passing the full
  workspace and repository consistency gates. No production runtime defect
  was demonstrated; two live harness defects were corrected.
- VLESS-4F.4D.2: **READY** for the scoped XHTTP/shared-forward-runtime
  contract. Pinned Xray source semantics, all three current request patterns,
  server auto selection, deterministic session/packet regressions, selected
  route and statistics evidence, the supported Native UDP/Mux/XUDP paths, and
  the final workspace gates are recorded below. This does not claim complete
  XHTTP parity.
- VLESS-4F.4D.3: **READY** after correcting XHTTP logical accounting and GET
  peer context, validating Freedom policy through XHTTP forwarding, closing
  the bounded session/configuration checks, and passing the final test and
  live gates recorded below.
- VLESS-4F.4D overall: **READY** for the scoped accepted REALITY/shared
  transport closure.
- VLESS-4F.4E and VLESS-4F.4 overall: **READY** for the documented supported
  integration scope.
- VLESS-4F.5A through 5E and VLESS-4F.5 overall: **READY** for the recorded
  supported scope. 5A/5B were rerun on the final release; 5C/5D evidence was
  retained after exact release-artifact equivalence was verified.
- VLESS-4F.6: **READY** after three consecutive complete canonical smoke runs
  on one final release, pinned official Xray 26.9.9 client, and frozen v11
  harness manifest.
- VLESS-4F overall: **READY within the documented supported forward scope**.
  This does not claim full Xray-core parity or production readiness.
- VLESS-5 Reverse hardening: **NEXT**; it was not started in this stage.

## Status

- VLESS-4F.0: **READY**.
- VLESS-4F.1: **READY**.
- VLESS-4F.2: **READY**.
- VLESS-4F.3A / 3B / 3C / 3D / 3E: **READY**; details and current-binary
  evidence are recorded in the corresponding stage sections below.
- VLESS-4F.4A, VLESS-4F.4B, VLESS-4F.4C, VLESS-4F.4D.1, and
  VLESS-4F.4D.2: **READY**;
- VLESS-4F.4D.3 and 4D overall: **READY**, scoped as recorded in the 4D.3
  section below.
- VLESS-4F.4E and VLESS-4F.4 overall: **READY**, scoped as recorded in 4E
  below.
- VLESS-4F.5A, 5B, 5C, 5D, 5E, VLESS-4F.5 overall, and VLESS-4F.6: **READY**
  for their recorded supported scope. VLESS-4F overall is READY within the
  documented supported forward scope. VLESS-5 Reverse hardening is next.

## Historical VLESS-4F.0/4F.1 repository state

- Initial and final HEAD: `b79f35f329bd1df48b2cd481040c30bf1c017b25`
- Branch: `experiment`, seven commits ahead of `origin/experiment`
- Existing untracked `.DS_Store` preserved.
- Upstream: Xray-core `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`
- Release binary: `target/release/rust-xray`
- SHA-256: `dbecd370417e2283087bc9a767c9c0f1a389a318a697f5b53e1199b949e2eaea`
- Validation logs and exit codes: `/tmp/vless4f1-fix/`

## Smoke acceptance

`scripts/live_smoke/acceptance.py` aggregates only selected required suites.
Empty selection, missing results, unknown statuses, environment skips, and
`NOT_RUN` return `NOT_READY`; a required failure returns `FAILED`; all required
results must be `PASS` for `READY`. Optional unsupported rows are excluded from
the required suite list and cannot substitute for a required result. The
canonical runner uses this aggregator before declaring READY.

Six deterministic Python tests cover pass-only, failure, environment skip,
missing required result, optional unsupported, and empty selection. All pass.

## Forward protocol parity matrix

Upstream source paths below refer to the pinned commit above. Main source:
[`proxy/vless/encoding/encoding.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/encoding/encoding.go),
[`proxy/vless/encoding/addons.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/encoding/addons.go),
and [`proxy/vless/inbound/inbound.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go).

| Item | Go function | Rust function(s) | Observed behavior and evidence | Class |
|---|---|---|---|---|
| Request version and UUID | `DecodeRequestHeader` | `parse_vless_request`, `VlessUserManager::authenticate` | Version 0 only; 16 UUID bytes looked up before addons. Invalid version and unknown UUID rejected. Tests in `protocol.rs`, `user_manager_lookup.rs`. | FUNCTIONAL_PARITY |
| Static and dynamic users | validator `Get`, `Handler.AddUser`, `Handler.RemoveUser` | `VlessUserManager::authenticate`, `add_user`, `remove_user_by_email` | Static and runtime-managed lookup share normalization; removed user no longer authenticates. Tests in `user_manager_lookup.rs`. | FUNCTIONAL_PARITY |
| Request addons framing | `DecodeHeaderAddons` | `decode_vless_request_addons`, `prepare_vless_relay_from_inbound` | Both decode every nonempty block as `encoding.Addons`; malformed wire is rejected as `InvalidData`. Prost accepts unknown fields, enforces known field wire types and string UTF-8, and applies last-value semantics to duplicate singular fields. Empty block decodes to defaults. Tests in Vision and inbound read modules. | FUNCTIONAL_PARITY |
| Flow negotiation | `DecodeHeaderAddons`; inbound `Process` | `decode_vless_request_addons`, `validate_vless_flow_for_command` | Flow field 1 is decoded as UTF-8 string; known Seed field 2 and valid unknown fields follow protobuf behavior. Existing flow mismatch validation remains after decode. | FUNCTIONAL_PARITY |
| TCP/UDP/Mux dispatch | `DecodeRequestHeader`, inbound `Process` | `parse_vless_request`, `prepare_vless_relay_from_inbound` | Upstream assigns special markers for Mux/Rvs, parses TCP/UDP destination, then rejects requests without an address. Rust special-cases Mux/Rvs and rejects unknown commands in dispatch; TCP, UDP, Mux paths are covered. | FUNCTIONAL_PARITY |
| Address and port | `addrParser.ReadAddressPort` / `WriteAddressPort` | `parse_vless_request`, `encoded_destination_address` | IPv4/domain/IPv6 and big-endian port behavior covered by round-trip tests. Rust additionally requires valid UTF-8 domain text. | FUNCTIONAL_PARITY |
| Response header | `EncodeResponseHeader`, `DecodeResponseHeader` | `encode_vless_response_header`, `prepare_vless_tcp_response` | Response mirrors request version, writes addon length, and is sent/flushed before relayed response body. Header encode/decode tests exist. | FUNCTIONAL_PARITY |
| Fragmentation and payload coalescing | `buf.ReadFullFrom` in `DecodeRequestHeader` | `read_vless_request_with_limit` | Rust bounded incremental read handles split headers and preserves bytes after parsed header. Clean EOF before bytes is distinguished from truncated header. Tests in `inbound_read_vless_request_tests.rs`. | FUNCTIONAL_PARITY |
| Handshake deadline | inbound `Process` (`SetReadDeadline`) | `read_vless_request_with_policy` | Both bound handshake waiting; Rust uses configured Tokio timeout. Stalled-header regression exists. | FUNCTIONAL_PARITY |
| Error/rejection timing | inbound `Process` after decode/auth | `prepare_vless_relay_from_inbound` | Rust authenticates and validates flow before sending response; accepted REALITY path errors are terminal. Unknown commands are explicit unsupported errors. | FUNCTIONAL_PARITY |

## Implemented changes

- Added reusable smoke result aggregation and six regression tests.
- Updated canonical smoke runner to require every selected mandatory result to
  be `PASS` before printing READY.
- Replaced the permissive hand-written Flow scanner with Prost decoding of the
  pinned `encoding.Addons` schema (`Flow=1`, `Seed=2`). Decode errors now flow
  through the existing VLESS protocol error path before response/dispatch.
- Updated the prior `xudp` marker test: its arbitrary addon payload is malformed
  protobuf and is now rejected as `InvalidData` before command handling,
  matching upstream decode order.

Before: malformed nonempty addon bytes could yield absent flow and be accepted
as empty-flow. After: the same bytes produce `InvalidData`; empty addons,
Flow, Seed-only, unknown-field, and duplicate-field protobufs decode. Fragmented
headers preserve coalesced application payload independently of addon decoding.

## Validation

Commands ran on macOS 27.2 arm64, Rust `1.97.1`, Cargo `1.97.1`:

| Command | Exit | Result |
|---|---:|---|
| `python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `cargo test --lib vless::protocol` | 0 | 32 passed; 0 failed |
| `cargo test --lib request_addons` | 0 | 2 passed; 0 failed |
| `cargo test --lib fragmented_addons` | 0 | 1 passed; 0 failed |
| malformed XUDP-marker inbound regression | 0 | 1 passed; 0 failed |
| `cargo test --workspace` (approved outside sandbox) | 0 | 2,055 passed; 0 failed; 16 ignored across 42 binaries |
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `cargo build --release` | 0 | Passed; SHA-256 above |
| `bash -n scripts/live_smoke/run-live-smoke.sh` | 0 | Passed |
| `git diff --check` | 0 | Passed |

Captured logs: `/tmp/vless4f1-fix/`. The prior in-sandbox workspace run had 172
failures; every failure section contained loopback socket bind/connect
`PermissionDenied: Operation not permitted`. No port collisions, timeouts,
assertion mismatches, or protocol failures were found. A direct probe confirmed
TCP and UDP loopback binds are denied in the sandbox. The suite passed under
approved execution outside the sandbox.

## Deferred findings and blockers

- **Environment:** tests requiring local socket binds need execution outside the
  restricted sandbox. The approved workspace run passed (see VLESS-4F.2 below).
- **Not covered here:** full end-to-end live Xray interoperability and the
  broader REALITY, Encryption, Vision, UDP, Mux, XUDP, routing, and transport
  parity audits remain separate stage work.
- **Out of scope:** VLESS Reverse/outbound implementation, cryptographic
  internals, Vision splice, UDP/Mux/XUDP internals, REALITY internals, and new
  transports.


## VLESS-4F.2 — server-side VLESS Encryption parity

### Status and repository state

- VLESS-4F.0: **READY** (previous stage).
- VLESS-4F.1: **READY** (previous stage).
- VLESS-4F.2: **READY** after the live-coverage closure below. The pinned
  official Xray-core client exercised native `RequestCommandUDP` and generic
  Mux UDP with encrypted sessions and exact bidirectional datagram checks.
- VLESS-4F overall: **NOT_READY**.
- Branch `experiment`; HEAD `b79f35f329bd1df48b2cd481040c30bf1c017b25`.
- Existing stage edits and `.DS_Store` preserved.
- OS/toolchain: macOS 27.2 arm64; rustc 1.97.1; Cargo 1.97.1.
- Dependencies inspected: `ml-kem 0.3.2`, `x25519-dalek 2.0.1`, `aes-gcm 0.10.3`,
  `chacha20poly1305 0.10.1`, `blake3 1.8.7`, `ctr 0.9.2`, `zeroize 1.8.1`.
- Previous release hash: `dbecd370417e2283087bc9a767c9c0f1a389a318a697f5b53e1199b949e2eaea`.
- Final release SHA-256 after VLESS-4F.2-LIVE-CLOSE:
  `c193031c1842d3692c8bc596b7e8974a665d9d86c201872c9f185f5abb1dadd3`.
- Artifacts/logs: `/tmp/vless4f2-validation/`; earlier live smoke artifacts at
  `/tmp/vless4f2-validation/live-1rtt/` and `live-0rtt/`.

### Upstream references

- General pinned Xray-core reference: `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`.
- Encryption implementation reference: Xray-core
  `5ca6f4b7d4dc20a881d4330e498892697627ec0c`.
- The 0RTT guide separately points at commit `cd4ce973e9f6ef3a7acf9a7030927b4143f9ea47`.
  That commit changes WebSocket delayed-dial address methods, not VLESS Encryption;
  it is a repository snapshot pin, not evidence of a separate 0RTT wire revision.
- Go-derived crypto fixture revision: `5e245b082e6be8c8899c34410f488e8ab001aaba`
  (ML-KEM/X25519 and CommonConn golden vectors). It is used for primitive/vector
  provenance, not to silently replace the server source pin.
- The referenced 5ca6 and 52a412 revisions both define a minimum accepted 1RTT
  client PFS bundle of ML-KEM encapsulation key + X25519 public key + AEAD tag;
  5ca6 explicitly permits additional future public-key bytes. No observed
  semantic conflict affects the correction below.

### Function-level parity matrix

| Area | Pinned Go source/function | Rust source/function | Behavior/evidence | Class |
|---|---|---|---|---|
| Server initialization and key chain | `proxy/vless/encryption/server.go`: `ServerInstance.Init`; config parsing in `infra/conf/vless.go` | `config.rs`: `parse_inbound_decryption`; `nfs.rs`: `NfsServerChain::from_config` | X25519 32-byte and ML-KEM-768 64-byte decapsulation seed material validated, public material/hash chain built, modes/lifetime/padding fail fast. `config_tests`, `mlkem_nfs`, upstream vectors. | FUNCTIONAL_PARITY |
| NFS relays | `server.go`: `Handshake` relay loop | `nfs.rs`: `derive_nfs_key`; `xor.rs`: `CtrStream` | Relay chain decrypts inter-key hash and derives last NFS secret; native/xorpub/random behavior has vectors and live TCP coverage. | FUNCTIONAL_PARITY |
| 1RTT hello and PFS | `server.go`: `Handshake`, 1RTT branch | `server.rs`: `handshake_inner`, `handshake_one_rtt`; `mlkem.rs`, `x25519.rs`, `hybrid.rs` | Authenticated NFS length/body; ML-KEM encapsulation then X25519 ECDH, PFS composition and directional contexts; fragmented/coalesced fixture tests. Longer valid client bundle was newly corrected below. | FUNCTIONAL_PARITY |
| 1RTT padding/ticket | `server.go`: 1RTT branch and `ParsePadding`/`CreatPadding` in `common.go` | `padding.rs`; `server.rs`: `sample_ticket_lifetime`, `seal_padding_block` | Ticket lifetime sampled/configured, bounded protocol lengths, padding written in configured fragmented segments, client padding authenticated before completion. Config and handshake tests. | FUNCTIONAL_PARITY |
| 0RTT lookup and replay | `server.go`: resume branch; `ServerSession.NfsKeys.LoadOrStore` | `session_cache.rs`: `lookup_for_resume`; `server.rs`: `handshake_zero_rtt` | Ticket lookup, expiry, replay insertion and PFS clone occur atomically under one mutex; same ticket/NFS replay rejects; ticket can resume with fresh NFS; bounded ticket/session indices. Deterministic cache/security tests and real live resume below. | FUNCTIONAL_PARITY |
| Invalid/expired ticket | `server.go`: unknown-session noise and failure | `server.rs`: `write_invalid_ticket_noise`; `resume_noise.rs` | Bounded noise written on unknown/expired session, then handshake fails without falling through to VLESS/REALITY. Unit tests. | FUNCTIONAL_PARITY |
| AEAD/KDF/nonces | `common.go`: `NewAEAD`, `AEAD.Seal`, `AEAD.Open`, `IncreaseNonce` | `aead.rs`: `TrafficAead`; `kdf.rs`; `nonce.rs` | BLAKE3 derive-key contexts, AES-256-GCM/ChaCha20-Poly1305 autodetection on first record, increment-before-use nonce and MaxNonce rotation. Go-derived AES/ChaCha and nonce vectors pass. | FUNCTIONAL_PARITY |
| CommonConn framing | `common.go`: `CommonConn.Read`, `Write`, `DecodeHeader`, `EncodeHeader` | `stream.rs`: `EncryptedReader`, `EncryptedWriter`, `write_frame` | TLS-shaped 5-byte record header, 17..16640 ciphertext bounds, max 8192 plaintext chunks, header as AAD, bounded body allocation, fragmented/coalesced records, pending partial writes, EOF/truncation behavior. Stream matrix and malformed traffic tests. | FUNCTIONAL_PARITY |
| xorpub/random traffic | `common.go`: `XorConn`; `server.go`: mode setup | `xor.rs`; `stream.rs`: `XorTrafficConn`; `server.rs` mode setup | CTR transformations and seed/skip offsets are mode- and 0RTT-state-specific. Deterministic duplex tests; live TCP 1RTT for all modes. | FUNCTIONAL_PARITY |
| Inbound integration | `proxy/vless/inbound/inbound.go`: `Process` wraps decryption before VLESS decode | `runtime.rs`; `transport/raw.rs`; `handle_vless_tcp_inbound_with_auth_context` | Shared accepted transport boundary wraps encrypted stream before VLESS header/auth; handshake has 60s timeout, VLESS read has configured policy. PrefixStream preserves coalesced post-handshake bytes. Integration tests/live. | FUNCTIONAL_PARITY |
| Native UDP / Vision / Mux/XUDP integration | `addons.go`: `DecodeBodyAddons`; inbound `Process` | VLESS inbound dispatch, `udp_relay.rs`, and Mux modules | Native `RequestCommandUDP`, generic Mux UDP, and XUDP each passed live with the pinned client. Exact native/generic UDP payload integrity and path-specific server evidence are captured in VLESS-4F.2-LIVE-CLOSE. | FUNCTIONAL_PARITY |

### Discovered discrepancy and correction

Pinned Xray `server.go` documents and implements a minimum 1RTT client PFS bundle
length, then reads the first ML-KEM encapsulation key and following 32-byte
X25519 public key; the AEAD download context is that fixed key bundle prefix.
Rust previously required `client_pfs_public.len() == 1216`, rejecting a longer
valid bundle despite upstream's forward-extension behavior. Rust now rejects
only shorter than the required prefix, derives current key material from the
first ML-KEM and X25519 fields, and uses the exact prefix for the matching
traffic context. No wire construction changed for current clients.

Regression: `one_rtt_accepts_appended_future_client_pfs_material` builds a
valid handshake with a 24-byte extension and verifies success plus fixed-prefix
context. First run failed because the X25519 slice accidentally included the
extension; that boundary was corrected and the final focused suite passes. This
is recorded as demonstrated red-to-green evidence.

### Cryptographic state/security review

- `SessionCache::lookup_for_resume` performs expiry pruning, session lookup,
  replay test/insert, and PFS clone under a single mutex. Concurrent copies of
  one `(ticket, NFS)` hello cannot both pass; concurrency tests cover it.
- Cache bounds both session map and ticket-order vector at 1024; replay keys are
  scoped to a ticket and removed with it. Replay-key cardinality within an active
  ticket follows upstream's `sync.Map` behavior and is not separately capped.
- Traffic nonce is incremented before AEAD operation. Rotation occurs after the
  terminal stored nonce record and derives from authenticated frame context;
  golden/nonce/MaxNonce tests pass. Authentication errors terminate the stream.
- Record lengths are validated before body allocation; body max is 16640 bytes.
  Plaintext writes split to 8192 bytes and pending encrypted frames are drained
  without re-sealing after partial writes.
- NFS/PFS/UnitedKey wrappers are zeroized and Debug-redacted where owned wrappers
  apply; no secret logging was observed in audited handshake/traffic paths.
  This is source review, not formal cryptographic verification or certification.
- No other in-scope correctness or state-machine discrepancy was found in the
  inspected modules. Full static zeroization of all transient stack copies is
  not claimed.

### Regression and interoperability evidence

- Deterministic: `cargo test --lib vless::encryption` — 198 passed, 0 failed.
  Includes upstream vectors, Go traffic goldens, 1RTT/0RTT, expiry, replay,
  concurrency, malformed ciphertext, truncation, fragmentation, records,
  cancellation/EOF, config, and encrypted integration.
- `cargo test --lib vless::protocol` — 32 passed.
- Addons regression filters — `request_addons` 2 passed;
  `fragmented_addons` 1 passed. Smoke acceptance Python suite: 6 passed.
- The earlier 4F.2 run used installed Xray 26.3.27 (go1.26.1, darwin/arm64)
  for TCP/Vision/Mux/XUDP and 0RTT. That binary was not used as proof for the two
  UDP rows below.
- VLESS-4F.2-LIVE-CLOSE built and used the unmodified official client at the
  pinned general reference: Xray 26.9.9, commit `52a412d`, go1.27.0,
  darwin/arm64; client SHA-256 is recorded in the closure addendum.
- Final pinned-client 1RTT run passed native TCP, xorpub TCP, random TCP,
  Vision TCP, Mux TCP, XUDP, native UDP, generic Mux UDP, and 100 sequential
  Vision requests. Native and generic UDP each returned three exact echo
  datagrams on a single SOCKS UDP association.
- Live 0RTT: first request returned HTTP 200 after 1RTT; second returned 200 in
  the same Xray process; server log contains `0-RTT resume accepted`. This is
  actual resumed-path evidence, not inference from connection success.
- Smoke logs and retained run artifacts are under `/tmp/vless4f2-validation/`.

### Final validation

| Command | Exit | Result |
|---|---:|---|
| `cargo fmt --all -- --check` | 0 | pass |
| `cargo check --workspace --all-targets` | 0 | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | pass |
| `cargo test --lib vless::encryption` | 0 | 198 passed |
| `cargo test --lib vless::protocol` | 0 | 32 passed |
| addons regression filters | 0 | 3 passed total |
| smoke acceptance tests | 0 | 6 passed |
| `cargo test --workspace` (approved outside sandbox) | 0 | 2,056 passed; 0 failed; 16 ignored across 42 binaries |
| `cargo build --release` | 0 | pass; superseded by final close binary SHA below |
| 1RTT live encryption harness (pre-close) | 0 | pass; native/generic UDP gaps closed in addendum |
| 0RTT live encryption harness | 0 | pass; actual resume log verified |
| `git diff --check` | 0 | pass |

### Remaining gaps and next stage

- The native UDP and generic Mux UDP live gaps are closed by the addendum below.
- Generic encrypted Mux UDP and XUDP 0RTT combinations remain deterministic
  rather than live; the exhaustive path matrix belongs to VLESS-4F.5.
- VLESS Reverse/outbound, client encryption, Vision splice, cryptographic
  certification, and unrelated subsystem parity remain out of scope.
- At the time this earlier section was written, 4F.2 was incomplete. The
  closure addendum below supersedes that handoff and records the completed UDP
  acceptance evidence.


## VLESS-4F.2-LIVE-CLOSE — native UDP and generic Mux UDP

### Status

- VLESS-4F.0: **READY** (prior stage).
- VLESS-4F.1: **READY** (prior stage).
- VLESS-4F.2: **READY**. Both missing official-client UDP paths now passed.
- VLESS-4F overall: **NOT_READY**; subsequent stages remain outstanding.
- Production code changed only for the demonstrated native UDP initial-payload
  dispatch defect. No VLESS outbound, Reverse, or unrelated protocol was added.

### Pinned client source and command selection

The unmodified client was built from XTLS/Xray-core commit
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (tag/version 26.9.9). Its binary is
`/tmp/xray-52a412d9`, SHA-256
`5426d5fd0c88d2e0bf31604b949421ec257e92883eaffc46c7fe073f1613aeb2`.
The previously installed Xray 26.3.27 binary was older and was not used for the
new UDP evidence.

- `core/xray.go:initInstanceWithConfig` reads platform flag `xray.cone.disabled`
  (environment alias `XRAY_CONE_DISABLED`). When its value is `true`, `h.cone`
  is false.
- `proxy/vless/outbound/outbound.go:Handler.Process` first selects
  `RequestCommandUDP` for UDP targets. Its cone rewrite changes that command to
  Mux on port 666 when flow is Vision or when cone is active and the target port
  is neither 53 nor 443. The same branch wraps Mux/666 traffic with XUDP.
- The native test sets `XRAY_CONE_DISABLED=true` only on the official client
  process. This is a supported upstream runtime setting and keeps the selected
  command as native `RequestCommandUDP` for the deterministic high UDP port.
- Generic Mux UDP uses the stock outbound `mux.enabled=true` configuration,
  without a `packetEncoding` override, and `XRAY_CONE_DISABLED=true`. At
  `common/mux/client.go:ClientWorker.Dispatch`, child sessions are dispatched
  through a shared Mux worker. `common/mux/frame.go:FrameMetadata.WriteTo`
  encodes the child network and destination; the UDP child is therefore generic
  Mux UDP, not XUDP. The server log confirmed a VLESS `command=Mux` parent at
  `v1.mux.cool:0`, followed by generic UDP session open/active/closed events and
  no XUDP association markers.
- XUDP remains independently exercised by the existing smoke case. Its server
  log contains `mux xudp substream opened` / `xudp association active`; neither
  appears in the generic Mux UDP case.

### Discovered native UDP defect and fix

Before the fix, `relay_vless_udp_split_inner` copied the parser's coalesced
initial payload into `VlessUdpPacketDecoder`, but only called `next_packet()`
inside the subsequent stream-read branches. The first complete UDP datagram was
therefore held until another client write or EOF. The live echo fixture proved
the target received the datagram immediately, while the client got no reply
until its timeout caused uplink EOF. This violated request/response behavior for
native UDP clients waiting on the first response.

The relay now drains complete frames already present in the initial payload
before entering the `select!` loop. It sends each packet to the selected UDP
socket (or VLESS UDP association), accounts for the bytes, and retains existing
framing and error behavior. The test
`encrypted_native_vless_udp_reaches_echo` now reads the VLESS response header
and exact echo payload before closing uplink. It would stall on the former
behavior; after the fix it passes. No encryption wire behavior changed.

### Live results

Harness: `scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh`
with local REALITY, HTTP, and UDP echo targets. The pinned Xray client used the
final release server binary. UDP echo tracing records only packet lengths and
source endpoints, not payload secrets.

| Data path | Official pinned-client result | Selection evidence | Payload/cleanup evidence |
|---|---|---|---|
| Native VLESS UDP | PASS | Rust authenticated log has `command=Udp`; native UDP route selected | Three exact `echo-0`, `echo-1`, `echo-2` responses; relay completed with `uplink=18 downlink=18` |
| Generic Mux UDP | PASS | VLESS parent `command=Mux`; generic UDP session opened/active; no XUDP markers | Three exact echo datagrams on one SOCKS association; generic session closed and Mux parent completed |
| XUDP | PASS (separate existing row) | `mux xudp substream opened`, `xudp association active` | Existing exact echo smoke passed |

The probe compares every response payload to its corresponding request, on one
SOCKS UDP association, preserving datagram boundaries. Echo fixture packet
counts and detailed server/client logs are under
`/tmp/vless4f2-live-close-final/`; canonical harness output and exit code are
`/tmp/vless4f2-live-close-live-final.log` and `.exit` (exit 0).

### Final validation for this closure

Environment: macOS 27.2 arm64, rustc 1.97.1, Cargo 1.97.1. Workspace test
execution used approved local socket access. No sandbox-denied rerun was used.

| Command | Exit | Result / evidence |
|---|---:|---|
| `cargo fmt --all -- --check` | 0 | pass |
| `bash -n scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh` | 0 | pass |
| `python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `cargo check --workspace --all-targets` | 0 | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | pass |
| `cargo test --lib vless::encryption` | 0 | 198 passed; 0 failed |
| `cargo test --lib vless::protocol` | 0 | 32 passed; 0 failed |
| `cargo test --workspace` | 0 | 2,056 passed; 0 failed; 16 ignored; 42 test binaries |
| `cargo build --release --bin rust-xray` | 0 | pass |
| pinned Xray encryption live harness | 0 | all rows passed, including both UDP paths and Vision 100/100 |
| `git diff --check` | 0 | pass |

Captured command logs and exit files are under `/tmp/vless4f2-live-close-`;
workspace logs are `/tmp/vless4f2-live-close-workspace.log` and `.exit`.
Final `target/release/rust-xray` SHA-256:
`c193031c1842d3692c8bc596b7e8974a665d9d86c201872c9f185f5abb1dadd3`.

### Remaining limitations and handoff

- The previous real 0RTT resume test remains valid evidence from the prior 4F.2
  release; this bounded task did not rerun the cryptographic audit or 0RTT
  matrix.
- Encrypted native UDP and generic Mux UDP 0RTT combinations and the exhaustive
  transport/data-path matrix belong to VLESS-4F.5.
- The 4F.2 acceptance gate is closed. VLESS-4F.3 may begin as a separate task;
  it was not started here.

## VLESS-4F.3 — Vision, native UDP, Mux.Cool and XUDP data-plane parity

### Status

- VLESS-4F.0: **READY**.
- VLESS-4F.1: **READY**.
- VLESS-4F.2: **READY**.
- VLESS-4F.3: **NOT_READY**. The scoped code paths and focused tests were
  inspected, but source-by-source upstream review, required official-client
  scenarios, complete validation, and artifact capture were not completed.
- VLESS-4F overall: **NOT_READY**.

### Preflight and preserved state

- Branch `experiment`; HEAD `b79f35f329bd1df48b2cd481040c30bf1c017b25`, seven
  commits ahead of `origin/experiment`.
- Toolchain: rustc `1.97.1 (8bab26f4f 2026-07-14)`, Cargo `1.97.1`.
- Pinned unmodified Xray client: `/tmp/xray-52a412d9`, version `26.9.9`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`, SHA-256
  `5426d5fd0c88d2e0bf31604b949421ec257e92883eaffc46c7fe073f1613aeb2`.
- Prior-stage modifications and the pre-existing untracked `.DS_Store` remain
  preserved. The report was already untracked before this stage.
- Upstream reference remains the stage-report pin above; it was not updated.
  Direct opening/comparison of all upstream subsystem functions was not
  completed, so unverified rows below are explicitly marked.

### Function-level parity inventory (provisional)

| Area | Pinned upstream target | Rust target | Evidence available | Class |
|---|---|---|---|---|
| Vision dispatch/state | `proxy/vless/inbound/inbound.go` `Process`; `proxy/vless/encoding/encoding.go` | `src/vless/vision.rs`: `xtls_filter_tls`, `xtls_padding`, `xtls_unpadding`, relay reader/writer | Deterministic suite covers fragmented frames, TLS detection, transition, pending writes, EOF and forced partial writes. No source-by-source transition comparison recorded. | UNVERIFIED |
| Native UDP framing/relay | `proxy/vless/encoding/encoding.go`; `proxy/vless/inbound/inbound.go` | `src/vless/udp_framing.rs`; `src/vless/udp_relay.rs`: `relay_vless_udp_split_inner` | Previous live closure proves initial complete frames drain and three exact echo datagrams return before uplink close; focused framing and relay suites exist. | FUNCTIONAL_PARITY (limited cases) |
| Mux frame parse/encode | `common/mux/frame.go` `FrameMetadata.WriteTo` | `src/mux/parser.rs`: `MuxFrameReader::read_frame`, `build_mux_frame`; `src/mux/encoder.rs` | Tests cover parse/encode, framing and invalid lengths. Exhaustive upstream status/metadata comparison not recorded. | UNVERIFIED |
| Mux TCP substreams | `common/mux/client.go` `ClientWorker.Dispatch`; `proxy/vless/inbound/inbound.go` | `src/mux/tcp_substreams.rs`: `handle_mux_tcp_command`; `src/mux/session.rs`: `handle_client_frame` | Tests cover parallel children, coalesced/fragmented frames, ordering and stale downlink generations. Exact upstream per-child error/half-close comparison absent. | UNVERIFIED |
| Generic Mux UDP | `common/mux/client.go` `ClientWorker.Dispatch`; `common/mux/frame.go` | `src/mux/packet_udp.rs`; `src/mux/tcp.rs`; `src/mux/session.rs` | Previous live evidence independently established generic UDP session open/active/closed, exact echo datagrams, and no XUDP markers. | FUNCTIONAL_PARITY (limited cases) |
| XUDP association | Xray Mux/XUDP implementation at pinned commit (functions not verified) | `src/mux/xudp.rs` | Tests cover global-ID reuse/collision, reattach, expiry, independent IDs, failure cleanup, routing and packet bounds; prior live smoke has XUDP markers and echo. | FUNCTIONAL_PARITY (limited cases) |
| Sweep, cancellation and parent cleanup | Xray Mux/XUDP cleanup targets (functions unverified) | `src/mux/xudp.rs`, `src/mux/packet_udp.rs`, `src/mux/session.rs` | Deterministic lifecycle tests exist; no targeted live lifecycle/concurrency run in this stage. | UNVERIFIED |

### Buffered data and implementation review

Inspected the native UDP initial-payload drain in
`relay_vless_udp_split_inner`: complete frames from the VLESS request parser's
coalesced bytes are sent before entering the `select!` read loop. This preserves
the VLESS-4F.2 deadlock fix. Inspected `MuxFrameReader::read_frame`: it uses
`read_exact` for each already length-delimited frame and bounds metadata/payload
lengths before allocation. Frames are consumed sequentially without an extra
read between complete frames. This is source inspection only, not a new
regression or live proof.

No new defect was demonstrated and no production code was changed. Vision
pending-byte behavior and XUDP lifecycle have deterministic tests, but stream
cancellation, parent shutdown, task/resource cleanup, stats parity, and upstream
semantics remain unverified for acceptance. Vision splice/zero-copy remains a
performance-only documented gap; no splice parity is claimed.

### Commands executed

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib vless::vision` | 0 | 42 passed, 0 failed, 1 ignored |
| `cargo test --lib vless::udp_framing` | 0 | Passed; detailed count not retained |
| `cargo test --lib vless::udp_relay` | 0 | Passed; detailed count not retained |
| `cargo test --lib mux::` | 0 | Passed; detailed aggregate count not retained |
| Xray version/hash inspection | 0 | Expected version, commit and SHA-256 confirmed |

The Cargo commands ran in one shell invocation; complete logs were not captured
to a persistent artifact directory. No VLESS-4F.3 live interoperability cases,
workspace validation, release build, harness checks, or `git diff --check` were
run. No new release SHA-256 is available.

### Remaining requirements and handoff

Complete upstream function-level comparisons against commit
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`; execute the required official-client
Vision, native UDP (`XRAY_CONE_DISABLED=true`), Mux TCP, generic Mux UDP, and
XUDP cases; save complete logs and exit codes; run full validation; capture test
counts and release hash; inspect lingering processes/listeners; then update this
section. VLESS-4F.4 should not begin on this evidence.

## VLESS-4F.3A — Vision source parity and live validation

### Status

- VLESS-4F.3A: **READY**. Both mandatory remaining live cases passed with the
  pinned client and release binary. The encrypted Vision evidence was reused.
- VLESS-4F.3 overall remains **NOT_READY**.
- No production code was changed; no new functional defect was demonstrated.

### Source comparison

Pinned source: Xray-core commit `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`.
nUpstream `proxy/proxy.go` defines `TrafficState`, `InboundState`,
`OutboundState`, `NewTrafficState`, `VisionReader.ReadMultiBuffer`,
`VisionWriter.WriteMultiBuffer`, `XtlsPadding`, `XtlsUnpadding`, and
`XtlsFilterTls`. Upstream's reader applies unpadding to each available buffer,
tracks remaining content/padding and command, then performs TLS filtering; on
DIRECT it merges pending parsed input and raw input into output. Its writer
retains padding state per direction. Upstream's buffer relay copies data
bidirectionally and propagates completion through its copy/close behavior.

| Behavior | Upstream source/function | Rust source/function | Observed behavior and evidence | Class |
|---|---|---|---|---|
| Flow initialization | `proxy/vless/inbound/inbound.go` `Process`; `proxy/proxy.go` `NewTrafficState` | `src/vless/inbound.rs`; `src/vless/vision.rs` `TrafficState::with_testseed`, `is_vision_flow` | Flow is negotiated on the VLESS request and per-connection state starts with eight TLS packets to filter and independent direction state. Live log shows `flow="xtls-rprx-vision"`, `command=Tcp`. | FUNCTIONAL_PARITY |
| Traffic state transitions | `proxy/proxy.go` `VisionReader.ReadMultiBuffer`, `VisionWriter.WriteMultiBuffer` | `src/vless/vision.rs` `DirectionState`, `TrafficState`, `VisionRelayReader`, `VisionRelayWriter`, `VisionRelayStream` | Direction state tracks pending content/padding/command and direct transitions; Rust focused tests include direct-after-record, pending bytes, flush/shutdown and partial writes. | FUNCTIONAL_PARITY |
| TLS detection/filtering | `proxy/proxy.go` `XtlsFilterTls` | `src/vless/vision.rs` `xtls_filter_tls`, `is_complete_tls_application_records` | Both inspect TLS handshake/application records to classify and enable XTLS. Rust tests cover ClientHello and direct transition. | FUNCTIONAL_PARITY |
| Padding/unpadding | `proxy/proxy.go` `XtlsPadding`, `XtlsUnpadding` | `src/vless/vision.rs` `xtls_padding`, `xtls_unpadding` | Both use command/content-length/padding-length framing and preserve UUID on initial padding. Rust roundtrip and malformed/fragmented tests pass. | FUNCTIONAL_PARITY |
| Fragmented TLS/Vision frames | `proxy/proxy.go` `VisionReader.ReadMultiBuffer`, `XtlsUnpadding` | `src/vless/vision.rs` `xtls_unpadding`; relay reader `poll_read` | Rust retains partial frame state across reads; `vision_unpadding_fragmented_frame` passes. | FUNCTIONAL_PARITY |
| Coalesced TLS records | `proxy/proxy.go` `XtlsFilterTls` | `src/vless/vision.rs` `is_complete_tls_application_records`, `xtls_filter_tls` | Rust checks complete application records in the current chunk before setting direct eligibility. Live 100 MiB integrity case was not run; coalesced-record equivalence lacks a dedicated live case. | PARTIAL |
| Direct-copy transition | `proxy/proxy.go` `VisionReader.ReadMultiBuffer`, `VisionWriter.WriteMultiBuffer` | `src/vless/vision.rs` `VisionRelayReader::poll_read`, `VisionRelayWriter::poll_write` | Rust switches direct relay after Vision command and retains pending read/write bytes. Unit transition tests pass; live 100/50 request logs show Vision flow. | FUNCTIONAL_PARITY |
| Initial buffered payload | `proxy/proxy.go` `VisionReader.ReadMultiBuffer` (merges `input` and `rawInput` on DIRECT) | `src/vless/vision.rs` `VisionRelayReader::pending_read`; VLESS header path in `src/vless/inbound.rs` | Rust adapter drains its pending read bytes before reading the underlying stream. Coalesced request-header application data is retained by the existing inbound parser. Live test 2 below verifies the response-before-shutdown case. | FUNCTIONAL_PARITY |
| Pending bytes across transition | same `VisionReader.ReadMultiBuffer` direct merge | `src/vless/vision.rs` pending read/write queues and `poll_shutdown` | Tests cover retaining pending backing data, draining before direct writes, flush and shutdown. | FUNCTIONAL_PARITY |
| Partial reads/writes and backpressure | `proxy/proxy.go` Vision reader/writer; `common/buf/copy.go` copy loop | `src/vless/vision.rs` `poll_read`, `poll_write`, `poll_flush`, `poll_shutdown` | Rust follows Tokio poll readiness, queues short-write remainder, and tests forced partial writes, Pending and write-zero errors. | FUNCTIONAL_PARITY |
| EOF/half-close/cancellation | `common/buf/copy.go` `Copy` / connection close behavior; `proxy/proxy.go` Vision wrappers | `src/vless/vision.rs` adapters; inbound relay task in `src/vless/inbound.rs` | Rust clean EOF after direct transition is tested. No complete source-semantic comparison or targeted live half-close/cancellation test was completed. | PARTIAL |
| Encryption boundary | pinned VLESS Encryption is a repository extension, not in this Xray commit | `src/vless/encryption/*`; Vision direct capability in `src/vless/vision.rs` | Existing test `encrypted_vision_path_has_no_tls_direct_relay` verifies encrypted stream cannot bypass encryption. | OUT_OF_SCOPE for upstream parity; Rust boundary verified |
| Statistics | `common/buf/copy.go` stats counters and VLESS inbound dispatch | `src/vless/inbound.rs` relay completion counters | Live server logs count completed VLESS TCP relays and bytes; detailed per-direction Vision counter equivalence was not compared. | UNVERIFIED |

### Buffered-data and lifecycle findings

No Vision analogue of the native UDP wait-for-another-read defect was found in
the inspected Rust reader: it processes every available underlying read through
`xtls_unpadding`, loops when a chunk is consumed as padding/control, and serves
`pending_read` before polling the underlying reader. Direct transition enables
the lower direct reader after pending decrypted bytes have been collected. The
writer keeps pending output through partial writes and drains on flush/shutdown.
Existing unit tests cover fragmented Vision framing, TLS filtering, direct
transition, pending-byte retention, write backpressure, write-zero/error, and
clean EOF. No production fix was indicated.

The Rust direct relay is functional stream copying over the accepted TLS
application stream. It is not a claim of Xray's platform-specific splice/kernel
zero-copy path. Extra copy/queue work is a performance difference; no wire
correctness difference was demonstrated. Parent cancellation and live
half-close behavior are not fully verified here.

### Live and validation evidence

Pinned client `/tmp/xray-52a412d9` (26.9.9, SHA-256 recorded above). Existing
harness `scripts/live_reality_smoke/run-live-smoke.sh`; local REALITY fixture and
`https://example.com/` deterministic target fixture. Both cases used the stock
Vision client fixture with flow `xtls-rprx-vision` and selected Vision path is
confirmed by the server's per-request `flow="xtls-rprx-vision" command=Tcp`
logs (the 50-parallel harness's summary counters are not reliable because
server metrics are sampled before teardown).

| Case | Result | Evidence |
|---|---|---|
| Unencrypted Vision, 100 sequential | PASS | 100/100 HTTP successes; server logs Vision flow and TCP command. `/tmp/vless4f3a-vision-seq/` |
| Unencrypted Vision, 50 parallel | PASS | 50/50 HTTP successes; server logs under `/tmp/vless4f3a-vision-par/` |
| Encrypted Vision TCP | PASS (reused) | See the follow-up evidence below for the VLESS-4F.2 native 1RTT run. |
| 100 MiB exact integrity | PASS | Exactly 104857600 bytes with matching SHA-256 through Vision. See live test 1 below. |
| Response before client uplink shutdown | PASS | Exact TCP response verified with the application write side still open. See live test 2 below. |

Approved loopback execution was required. The initial sandbox run failed with
`PermissionError: Operation not permitted`; approved runs succeeded. Targeted
Vision unit tests: 42 passed, 0 failed, 1 ignored. Encrypted Vision regressions:
2 passed, 0 failed after approved rerun (the first sandbox attempt failed only
because a test binds loopback). `cargo fmt --all -- --check`,
`cargo check --workspace --all-targets`, and `cargo clippy --workspace
--all-targets -- -D warnings` passed. Release build was still running when this
report was updated; its exit and SHA-256 must be appended after completion.
`git diff --check` was in the same chained command and had not yet run at report
write time. No persistent complete command log was captured. The live harness
stopped its server/client/fixture processes at teardown; its cleanup printed
SIGTERM for the local target as expected.

## VLESS-4F.3A-LIVE-CLOSE — follow-up evidence review

### Reused encrypted Vision evidence

The existing VLESS-4F.2 artifacts were inspected and qualify as reused encrypted
Vision live evidence. `server-native-vision-seq100.log` records encrypted raw
transport startup, completed VLESS Encryption handshake, Vision enabled with
`request_flow="xtls-rprx-vision"`, authenticated `command=Tcp`, and successful
relay completions. `client-native-vision-seq100.log` identifies Xray 26.9.9
(commit prefix `52a412d`) and startup; the report records the full pinned client
SHA-256. The runner's successful 100-request result is preserved in the prior
VLESS-4F.2 closure report and artifact set. The server argv identifies
`target/release/rust-xray`; its SHA-256 matches the current release artifact:
`c193031c1842d3692c8bc596b7e8974a665d9d86c201872c9f185f5abb1dadd3`.
This evidence is reused, not rerun.

### Final live runs

Both runs used the existing REALITY smoke harness helpers and Vision fixtures
with local loopback targets. The driver verified the existing release binary
SHA-256 `c193031c1842d3692c8bc596b7e8974a665d9d86c201872c9f185f5abb1dadd3`
and the hash of the unmodified `/tmp/xray-52a412d9` client (26.9.9, upstream
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`) before launching each stack.
The approved commands were `bash /tmp/vless-4f-3a-5aqrsahr/run-case.sh 1`
and `bash /tmp/vless-4f-3a-5aqrsahr/run-case.sh 2`.

#### Test 1 — 100 MiB integrity

The local TLS 1.3 origin served the deterministic byte sequence 0 through
255 repeated 409600 times. Curl downloaded it through the pinned client's SOCKS
listener and the Rust server's REALITY/Vision connection.

| Measurement | Expected (source) | Received |
|---|---|---|
| Bytes | 104857600 | 104857600 |
| SHA-256 | `4cbf988462cc3ba2e10e3aae9f5268546aa79016359fb45be7dd199c073125c0` | `4cbf988462cc3ba2e10e3aae9f5268546aa79016359fb45be7dd199c073125c0` |

The server logged `stage="reality.vless.auth.ok"` with
`flow="xtls-rprx-vision" request_flow="xtls-rprx-vision" command=Tcp destination=127.0.0.1:60575`,
then `vision direct relay started` and relay
completion for that origin. The origin logged a TLS `close_notify` exchange.
Curl, the pinned Xray process after SIGTERM, and the case driver each exited 0.

#### Test 2 — Response before uplink shutdown

The TCP probe sent `vision-open-uplink-request\n`. The expected and received
response was exactly `vision-response-before-uplink-shutdown\n`, including
the final LF. Within its 10-second deadline, the probe verified the complete
response 1.687 ms after starting the request, while the application socket's
write side was open. It logged verification before invoking `SHUT_WR`. The
origin verified the full request with no EOF pending, sent the response, and
kept its connection open until the application recorded verification and
shutdown.

The Rust server logged `stage="reality.vless.auth.ok"` with
`flow="xtls-rprx-vision" request_flow="xtls-rprx-vision" command=Tcp destination=127.0.0.1:60602`
and relay completion for that origin. The probe, TCP origin, pinned Xray
process after SIGTERM, and case driver each exited 0.

#### Artifacts and cleanup

Artifacts are under `/tmp/vless-4f-3a-5aqrsahr/`. The directory contains
`run-case.sh`, `probe.py`, and `source.bin`. The `test1/` and `test2/`
subdirectories each contain `run.log`, `server.log`, `client.log`,
`origin.log`, `reality-target.log`, `vision.log`, and the recorded exit
codes. The received payloads are `test1/received.bin` and
`test2/received-response.bin`.

| Test | Xray client PID | Rust server PID | Origin PID | REALITY target PID | Cleanup |
|---|---:|---:|---:|---:|---|
| 1 | 42353 | 42347 | 42114 | 42035 | All four verified gone |
| 2 | 42947 | 42941 | 42708 | 42629 | All four verified gone |

Preliminary logs are retained in `test1-startup-attempt/`,
`test1-first-transfer/`, and `test2-first-probe/`. The harness's 100 ms
startup check initially ran before the server was ready. The first transfer
matched the payload but the origin closed TLS without exchanging
`close_notify`; the server logged a broken pipe after delivery. The initial
TCP probe received the exact response before shutdown, but its origin timed
out waiting for a later EOF. The final runs waited for listener readiness,
captured Vision authentication directly, used orderly TLS shutdown for test 1,
and bounded test 2 to response integrity and ordering. The runs establish the
requested response ordering. General propagation of client half-close remains
outside the evidence for this gate. The preliminary runs also cleaned up all
processes they started.

No production code changed. VLESS-4F.3B has not been started.

## VLESS-4F.3B — Native UDP parity and lifecycle closure

**VLESS-4F.3B is READY.** The scoped audit, regressions, and official-client
live checks passed.

### Scope and baseline

The audit covers native VLESS `RequestCommandUDP` with a Freedom UDP
destination. Rust HEAD was `b79f35f329bd1df48b2cd481040c30bf1c017b25` on
`experiment`. The workspace baseline was 2056 passed, 0 failed, 16 ignored.
The checked-out Go comparison source was Xray-core
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`. Both new live runs used
`/tmp/xray-52a412d9`, Xray 26.9.9, with `XRAY_CONE_DISABLED=true` and client
SHA-256 `5426d5fd0c88d2e0bf31604b949421ec257e92883eaffc46c7fe073f1613aeb2`.

| Rust release artifact | SHA-256 |
|---|---|
| Baseline, verified before rebuilding | `c193031c1842d3692c8bc596b7e8974a665d9d86c201872c9f185f5abb1dadd3` |
| New build used for both live runs | `4a4afe78f026805de13d96e167a8c4232ca03589485b965bbf232362636ed9d1` |

### Function-level source parity

Classifications describe the Rust behavior after the corrections below. Size
limits and configurable policy differences remain explicit.

| Item | Pinned Go source and function | Rust source and function | Observable behavior, classification, and evidence |
|---|---|---|---|
| Length encoding and decoding | `proxy/vless/encoding/addons.go`, `EncodeBodyAddons`, `DecodeBodyAddons`, `MultiLengthPacketWriter.WriteMultiBuffer`, `LengthPacketReader.ReadMultiBuffer` | `src/vless/udp_framing.rs`, `encode_vless_udp_packet`, `VlessUdpPacketDecoder::next_packet` | **EXACT_PARITY** for the common nonempty size range. Two big-endian length bytes precede the packet payload. `encode_and_decode_one_packet` and both official-client runs. |
| Datagram boundaries | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer`; `proxy/freedom/freedom.go`, `PacketWriter.WriteMultiBuffer`, `PacketReader.ReadMultiBuffer` | `src/vless/udp_framing.rs`, `next_packet`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY** in the shared size range. One decoded frame produces one UDP send, and one received packet produces one frame. The Go reader can split a larger frame into multiple buffers, and Freedom writes each buffer as a separate datagram. Rust retains the full frame. `datagram_boundaries_preserved` and mixed-size live echoes through 8000 bytes. |
| Fragmented length prefix | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer` | `src/vless/udp_framing.rs`, `push`, `next_packet` | **FUNCTIONAL_PARITY**. Go fills its two-byte cache with `io.ReadFull`; Rust leaves one pending length byte in its decoder. `length_prefix_fragmented` and the buffered-relay regression split the prefix. |
| Fragmented payload | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer`; `common/buf/buffer.go`, `Buffer.ReadFullFrom` | `src/vless/udp_framing.rs`, `next_packet` | **FUNCTIONAL_PARITY** within the shared size range. A partial payload emits nothing. `payload_fragmented_across_reads` and `maximum_frame_stays_bounded_across_fragmented_reads`. |
| Multiple datagrams in one read | `common/buf/reader.go`, `BufferedReader.Read`; `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer` | `src/vless/udp_framing.rs`, `next_packet`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY**. Go consumes the buffered stream one length-delimited frame at a time. Rust drains the decoder in order before another read. `multiple_packets_coalesced`, `multiple_datagrams_one_association`, and the buffered-relay regression. |
| Initial buffered datagrams | `proxy/vless/inbound/inbound.go`, `Handler.Process`; `proxy/vless/encoding/encoding.go`, `DecodeRequestHeader`; `common/buf/reader.go`, `BufferedReader.Read` | `src/vless/inbound.rs`, `read_vless_request_with_limit`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY**. Go reuses the header reader's buffered bytes; Rust feeds its coalesced initial bytes into the same loop that drains subsequent reads. Two exact ordered echoes arrived before further input in the buffered-relay regression. The encrypted regression received its echo before uplink shutdown. |
| Empty datagrams | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer`, `MultiLengthPacketWriter.WriteMultiBuffer`; `common/buf/copy.go`, `copyInternal` | `src/vless/udp_framing.rs`, `encode_vless_udp_packet`, `next_packet`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **EXACT_PARITY** for delivered payloads. Go yields an empty buffer from a zero-length prefix and copy skips it; its writer skips empty packets. Rust skips the frame and suppresses empty writes. `zero_length_packet_is_skipped_on_decode`. |
| Maximum size | `common/buf/buffer.go`, `Size`; `proxy/vless/encoding/addons.go`, `MultiLengthPacketWriter.WriteMultiBuffer`, `LengthPacketReader.ReadMultiBuffer`; `proxy/freedom/freedom.go`, `PacketReader.ReadMultiBuffer`, `PacketWriter.WriteMultiBuffer` | `src/vless/udp_framing.rs`, `VLESS_UDP_MAX_PACKET_LEN`, `encode_vless_udp_packet`, `next_packet` | **PARTIAL**. The Go writer skips payloads above 8190 bytes because each framed buffer must fit 8192 bytes. Its decoder accepts a u16 length and returns chunks of at most 8192 bytes. Rust deliberately retains and frames a single payload through 65535 bytes at the codec boundary. The OS enforces the lower actual UDP maximum. `maximum_packet_size_round_trip`, `oversized_encoder_payload_is_rejected`, `initial_send_error_releases_its_socket`, and live echoes through 8000 bytes. |
| Malformed and truncated frames | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer`; `common/buf/copy.go`, `Copy` | `src/vless/udp_framing.rs`, `mark_eof`, `next_packet`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **PARTIAL**. A partial prefix or payload never becomes a forwarded packet. Go normalizes a literal `io.EOF` to clean copy completion, including an advertised payload chunk with no bytes read. Rust deliberately reports `UnexpectedEof` for any residual frame bytes and ends the association. `truncated_packet_returns_unexpected_eof` and the buffered-relay regression verify that valid prior packets stay intact and a truncated tail releases the socket without another response. |
| Decoder memory bounds | `proxy/vless/encoding/addons.go`, `LengthPacketReader.ReadMultiBuffer`; `common/buf/buffer.go`, `Buffer.ReadFullFrom` | `src/vless/udp_framing.rs`, `push`, `next_packet`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY**. The u16 limits the assembled frame on both sides. The Rust live reader drains before each 16 KiB read, so its logical buffered length peaks at at most 80 KiB for an incomplete maximum frame followed by a full read. The inbound header remainder is bounded by the 4 KiB header-read limit. `split_to().freeze()` retains the Bytes-based uplink ownership; the downlink uses one receive buffer with no detached queue. `maximum_frame_stays_bounded_across_fragmented_reads` and `first_packet_remains_valid_while_decoder_consumes_second`. |
| Association creation and bidirectional relay | `proxy/vless/inbound/inbound.go`, `Handler.Process`; `app/dispatcher/default.go`, `DefaultDispatcher.DispatchLink`; `proxy/freedom/freedom.go`, `Handler.Process` | `src/vless/inbound.rs`, `prepare_vless_relay_from_inbound`, `run_prepared_udp_relay`, `run_prepared_reality_udp_relay`; `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY**. One routed socket per native stream, concurrent uplink and downlink, and responses while the application continues to hold uplink open. Go buffers the response header until the first downstream write or writer close; Rust sends its header after route setup. Official-client runs verified simultaneous associations, distinct sockets, and traffic after the sibling closed. |
| IPv4 and IPv6 | `proxy/vless/encoding/encoding.go`, `DecodeRequestHeader`; `common/protocol/address.go`, `portFirstAddressParser.ReadAddressPort`; `transport/internet/system_dialer.go`, `DefaultSystemDialer.Dial` | `src/vless/protocol.rs`, `parse_vless_request`; `src/outbound/freedom.rs`, `resolve_udp_target`, `connect_udp_destination_with_runtime` | **FUNCTIONAL_PARITY**. Both decode the address family and bind a UDP socket for that family. Live bind and echo succeeded on both `127.0.0.1` and `::1` for plain and encrypted sessions. |
| Idle and one-direction timeouts | `features/policy/policy.go`, `SessionDefault`; `common/signal/timer.go`, `ActivityTimer.Update`, `check`, `SetTimeout`; `proxy/freedom/freedom.go`, `Handler.policy`, `Handler.Process` | `src/vless/udp_session.rs`, `VlessUdpRelayOptions::from_env` and default durations; `src/vless/udp_relay.rs`, `wait_for_inactivity`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY** for the default policy, with one activity flag consumed per periodic window. Both start at 300 seconds, restart with one second after a direction completes, and keep an active association alive. **PARTIAL** for configuration: Rust retains its downlink grace environment override. Custom Xray Freedom policy levels remain a compatibility gap. `idle_association_expires_with_open_uplink` exercises default expiry and activity using paused time. |
| EOF and disconnect | `common/buf/copy.go`, `Copy`; `proxy/freedom/freedom.go`, `Handler.Process`; `proxy/socks/server.go`, `Server.Process`, `Server.handleUDPPayload` | `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner` | **FUNCTIONAL_PARITY** for clean EOF. Uplink stops, and the downlink can finish during its activity window. `stream_eof_terminates_association`, `dns_timeout_does_not_control_udp_association_lifetime`, and live closes followed by four socket rebinds per run. |
| Cancellation and cleanup | `proxy/freedom/freedom.go`, `Handler.Process`; `common/task/task.go`, `Run`; `app/proxyman/outbound/handler.go`, `Handler.Dispatch` | `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner`; `src/vless/inbound.rs`, `finish_vless_udp_relay` | **FUNCTIONAL_PARITY**. Go cancels the I/O path and closes the socket on handler exit. Rust drops both in-flight directions and the socket on termination or parent cancellation. `cancelled_association_releases_its_socket` and `initial_send_error_releases_its_socket` prove immediate rebind; the malformed-frame regression and live disconnects also prove socket release. |
| Traffic statistics | `app/dispatcher/default.go`, `WrapLink`; `common/buf/io.go`, `TimeoutWrapperReader.ReadMultiBuffer`; `app/dispatcher/stats.go`, `SizeStatWriter.WriteMultiBuffer`; `app/proxyman/inbound/worker.go`, `tcpWorker.callback` | `src/vless/udp_relay.rs`, `relay_vless_udp_split_inner`; `src/stats/session.rs`, `StatsSession::record_uplink`, `record_downlink`; `src/vless/inbound.rs`, `finish_vless_udp_relay` | **FUNCTIONAL_PARITY** for enabled per-user payload counters. Counters update on decoded or received payload before the next write, exclude frame bytes, and survive a later relay error. **PARTIAL** for system counter equivalence; Rust's enabled ingress/egress counters use relay payload, while Go attaches ingress counters to the physical connection. The buffered-relay regression checks 11 bytes in each direction during the live association and 16 after truncated EOF. Official runs verified exact completion totals per association. |

### Demonstrated discrepancies and fixes

The pre-fix command `cargo test --lib vless::udp_relay::udp_relay_tests`
exited 101 with 10 passed and four failures. The idle test timed out because
there was no inactivity cutoff while uplink was open. Socket rebinding failed
with `AddrInUse` after both relay cancellation and an oversized initial send
error because a spawned receive task retained the socket. The stats regression
observed zero bytes after two completed exchanges because accounting was deferred
until successful relay completion.

The relay now polls both directions in the same future, so cancellation and
early returns drop pending I/O with the association. The periodic activity check
follows the pinned default timeout behavior. Stats are recorded as payloads
cross the relay boundary, and completion retains diagnostic totals without
recording them again. The relay still drains all complete initial frames before
waiting for another read and retains an incomplete tail. A fifth regression
feeds a maximum-sized frame in fragments, checks a following complete frame,
and rejects the final truncated prefix without duplication. Production edits in this stage are confined to native UDP relay and accounting.

### Reused live evidence

The VLESS-4F.2 run at `/tmp/vless4f2-live-close-final/` used the verified
baseline Rust SHA-256 and the same pinned client. The
`server-native-udp-command.log` records native 1RTT handshake completion,
authenticated `command=Udp`, and relay completion with 18 bytes in each
direction. `udp-native-udp-command.txt` and the harness source establish three
exact six-byte echo comparisons while the SOCKS control connection was open.
The relay completion follows client termination. The old evidence ends at relay completion. Socket rebinding was verified in the new runs. Its command transcript and exit 0
are in `/tmp/vless4f2-live-close-live-final.log` and the matching `.exit`
file. This evidence applies to the baseline before the relay changes.

### New official-client runs

Both runs used deterministic local echo targets and the new release. Each
exercised two simultaneous associations per address family. The probe
compared the exact SOCKS UDP response header and payload before closing the
control connection, with an eight-second socket timeout. The target confirmed
that each association's packets used one distinct socket. After one
association closed in each family, its sibling still exchanged an 8000-byte
datagram. All server associations completed as `command=Udp`, with 1988 and
9988 payload bytes in each direction per family. The encrypted run logged four
native 1RTT handshakes before the four UDP relays.

| Run | IPv4 echo endpoint | IPv6 echo endpoint | Exact echoes | Process and socket cleanup |
|---|---|---|---:|---|
| Plain | `127.0.0.1:62485` | `[::1]:52970` | 18 | All four Rust UDP sockets rebound before teardown. Xray PID 44733, Rust PID 44725, and REALITY target PID 44418 verified gone. |
| Encrypted | `127.0.0.1:65324` | `[::1]:51200` | 18 | All four Rust UDP sockets rebound before teardown. Xray PID 45699, Rust PID 45685, and REALITY target PID 45401 verified gone. |

Per case the shorter association used lengths 3, 73, 512, and 1400 bytes and
the longer association added 8000 bytes. Both probes, both socket cleanup
checks, both pinned Xray processes, and both case drivers exited 0. Echo
sockets and threads were closed inside the probe before it exited. Native
command evidence is specific to the target endpoints; Mux and XUDP were
excluded from the counts.

### Validation and artifacts

Artifacts reside under `/tmp/vless4f3b-closure/`. The `live-plain/` and
`live-encrypted/` directories contain server, client, and run logs, extracted
`native-evidence.log`, endpoint and socket records, and exit files. The root
contains the temporary drivers `run-live.sh` and `native-live.py`, the before
and after binary hashes, and command logs with corresponding exit files.

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib vless::udp_relay::udp_relay_tests` before the fix | 101 | 10 passed, 4 expected failures confirming the discrepancies above |
| `cargo test --lib vless::udp` | 0 | 30 passed, 0 failed, 0 ignored |
| `cargo test --lib encrypted_native_vless_udp_reaches_echo` | 0 | 1 passed, 0 failed, 0 ignored |
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `cargo test --workspace` | 0 | 2061 passed, 0 failed, 16 ignored across 42 result rows |
| `cargo build --release` | 0 | Produced the verified release SHA-256 above |
| `bash /tmp/vless4f3b-closure/run-live.sh plain 4a4afe78f026805de13d96e167a8c4232ca03589485b965bbf232362636ed9d1` | 0 | New live native UDP coverage |
| `bash /tmp/vless4f3b-closure/run-live.sh encrypted 4a4afe78f026805de13d96e167a8c4232ca03589485b965bbf232362636ed9d1` | 0 | New live encrypted native UDP coverage |
| `bash -n scripts/live_udp_smoke/run-live-udp-smoke.sh` | 0 | Passed |
| `bash -n scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh` | 0 | Passed |
| `bash -n /tmp/vless4f3b-closure/run-live.sh` | 0 | Passed |
| `env PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `bash scripts/check-project-consistency.sh` (approved loopback) | 0 | All consistency checks passed; 2061 tests passed, 0 failed, 16 ignored |
| `git diff --check` | 0 | Passed |

The first regression invocation hit a test-only compile error, recorded in
`test-build-first.log`, before a corrected invocation produced the four
expected failures. The first consistency script invocation ran its nested
`cargo test` in the sandbox and exited 1 on socket permission errors. Its log
is `consistency-sandbox.log`. The workspace test and live runners used approved
local networking.

### Remaining limitations

Documented differences include the large-datagram size range, stricter Rust
truncated-frame error reporting, custom Freedom policy configuration, and
system-level counter scope. The 300-second timeout was verified with Tokio's
paused clock. Both live runs covered IPv6 on loopback. VLESS-4F.3C had not
started at this earlier checkpoint.

## VLESS-4F.3C — Mux.Cool TCP and generic UDP parity

**Status: NOT_READY overall.** The earlier checkpoint below had not completed
the pinned-source matrix. VLESS-4F.3C.1 now closes the TCP source-audit scope;
generic Mux UDP and official-client live validation remain pending.

### Findings so far

- Rust frame parsing is in `src/mux/parser.rs` (`MuxFrameReader::read_frame`,
  `build_mux_frame`, `parse_mux_destination`); metadata is bounded by
  `MAX_MUX_METADATA_LEN`, data by `MAX_MUX_DATA_LEN`, and payloads are retained
  as `Bytes` slices in the buffered path. Existing tests cover fragmented reads,
  coalesced frames, large-then-small frames, and initial buffered payload
  retention (`tests/unit/mux/parser.rs`).
- Parent dispatch is `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace`
  and `handle_client_frame`. TCP child ownership is in
  `src/mux/tcp_substreams.rs::MuxTcpSubstreams`; entries own reader JoinHandles,
  replacement/removal aborts them, and Drop aborts remaining readers. Generation
  tokens discard stale events. This is preliminary Rust-side evidence, not a
  completed upstream comparison.
- Generic UDP sessions are implemented in `src/mux/packet_udp.rs` and routed
  packet I/O in `src/mux/routed_udp.rs`. Tests cover persistent association,
  multiple responses, per-session stats, duplicate New replacement, independent
  sessions, End, blackhole routing, and IPv6 when available. Parent teardown
  calls `packet_sessions.shutdown_all()` in the session handler.
- At this earlier checkpoint, the recorded `/tmp/xray-52a412d9` path was only a
  client binary and no Go source was available. The pinned source was fetched
  and verified for VLESS-4F.3C.1 below.

### Verification executed

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib mux::` | 0 | 96 passed, 0 failed, 1 ignored, 1637 filtered out |
| `cargo fmt --all -- --check` | 0 | Passed |
| `git diff --check` | 0 | Passed |
| `shasum -a 256 target/release/rust-xray` | 0 | `4a4afe78f026805de13d96e167a8c4232ca03589485b965bbf232362636ed9d1` |

The focused unit command includes Mux TCP, generic UDP, parser, and XUDP tests;
this does not replace the required separate XUDP, Native UDP, Encryption,
workspace, release-build, lint, or official-client live validation. No test-owned
processes were started. Existing unrelated worktree changes and `.DS_Store`
were preserved.

### Remaining work

The earlier outstanding TCP source comparison and TCP regressions are completed
in VLESS-4F.3C.1. Generic Mux UDP/XUDP source auditing and official-client live
cases remain deferred to VLESS-4F.3C.3.

## VLESS-4F.3C.1 — Complete Mux TCP source audit

**Status: READY for the Mux TCP source-audit scope.** VLESS-4F.3C overall
remains **NOT_READY** until the separately scoped generic UDP/XUDP and full
official-client work in VLESS-4F.3C.3.

### Pinned source and comparison

The requested local checkout was absent. The command
`git -C /Users/iphizic/code/upstream/Xray-core rev-parse HEAD` failed because
the directory was missing. I fetched the exact commit from the official
XTLS/Xray-core GitHub repository into `/private/tmp/xray-core-pinned`; its
`rev-parse HEAD` was `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`.

| Upstream function | Rust function | Behavioral difference | Classification | Regression evidence |
|---|---|---|---|---|
| `common/mux/frame.go::FrameMetadata.Unmarshal`, `UnmarshalFromBuffer`; `common/mux/reader.go::NewStreamReader` | `src/mux/parser.rs::MuxFrameReader::read_frame`, `build_mux_frame`, `parse_mux_payload_bytes` | Both cap metadata at 512 bytes and use a 16-bit data-chunk length. Rust reads exactly the current frame and retains payload bytes independently from reusable metadata; fragmented and coalesced frames stay isolated. Xray treats a zero-size `OptionData` chunk as EOF; Rust previously rejected it and closed the parent. Rust now parses it as an empty `Bytes` chunk. | `DEFECT_FIXED`; remaining framing behavior matches | `mux_zero_length_data_option_is_an_empty_chunk`; `read_mux_frame_fragmented_across_reads`; `read_mux_frame_two_frames_coalesced_in_one_read`; `malformed_mux_frame_rejected_safely` |
| `common/mux/server.go::NewServerWorker`, `run`; `DispatchLink` | `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace`; `src/mux/tcp_substreams.rs::MuxTcpSubstreams::Drop` | Go spawns `run` and `monitor`. `run` checks context only between frame handlers; while `handleFrame` is blocked reading, cancellation cannot wake it. `DispatchLink` returns on `ctx.Done()` without calling `worker.Close()`. Rust keeps the child map in the parent future; dropping that future drops writer halves and aborts each reader task. `abort()` is not joined synchronously, but the peer observes socket closure. | Rust ownership closes the upstream cancellation gap | `parent_future_cancellation_closes_active_tcp_child_socket`; `parent_eof_closes_active_tcp_child_socket` |
| `common/mux/server.go::handleStatusNew`; `common/mux/session.go::SessionManager.Add`; `common/mux/writer.go::Writer.Close` | `src/mux/session.rs::handle_client_frame`; `src/mux/tcp_substreams.rs::handle_mux_tcp_command`, `open_tcp_child` | Dial/route failure in Go returns an error to `run`; its monitor then closes registered sessions. Rust propagates dial failure before registering the new child, and parent teardown drops existing entries. An initial payload write failure is child-local in Go; Rust now drops the unregistered socket and returns `End` instead of ending the parent. | `DEFECT_FIXED` for initial-write isolation; dial-failure behavior matches | `failed_initial_payload_write_returns_end_without_registering_child`; `failed_outbound_connect_registers_no_child`; `failed_new_connection_closes_existing_children_with_parent` |
| `common/mux/server.go::handleStatusNew`; `common/mux/session.go::SessionManager.Add`, `Remove` | `src/mux/tcp_substreams.rs::handle_mux_tcp_command`, `MuxTcpSubstreams::remove`, `is_current`, `remove_if_current` | Go `Add` overwrites a reused ID without closing the previous session. The old handler can later remove the replacement by ID. Rust retires the prior entry before dialing, aborts its reader, and tags queued events with a generation so stale events cannot affect the replacement. This is a deliberate safer divergence. | `INTENTIONAL_DIVERGENCE` | `mux_tcp_replacement_rejects_stale_downlink_generation`; `mux_tcp_parallel_substreams_relay_independently` |
| `common/mux/server.go::handleStatusKeep` | `src/mux/tcp_substreams.rs::handle_mux_tcp_command` | Both ignore Keep without `OptionData`. Go returns `End` for data-bearing Keep on an unknown ID and isolates downstream write failures to that child. Rust previously returned no End for unknown IDs and propagated a child `write_all` error out of the parent loop. Rust now sends terminal End for unknown data-bearing Keep and retires only a child whose outbound write failed. | `DEFECT_FIXED` | `keep_with_data_for_unknown_session_returns_end_but_empty_keep_does_not`; `failed_child_write_closes_only_that_child_and_keeps_sibling_usable` |
| `common/mux/server.go::handleStatusEnd`; `common/mux/session.go::Session.Close`; `common/mux/server.go::handle`; `common/mux/writer.go::Writer.Close` | `src/mux/session.rs::handle_client_frame`; `src/mux/tcp_substreams.rs::handle_mux_tcp_command`; `src/mux/encoder.rs::encode_mux_end` | Go closes the session and discards any End data chunk; the child handler emits End asynchronously and ignores a terminal-frame write error. Rust previously forwarded End payload to the target and emitted no End response. It now discards the payload, shuts down the target writer, aborts the reader, and sends a best-effort End. | `DEFECT_FIXED`; emission order is serialized in Rust’s parent loop | `end_payload_is_discarded_and_active_child_gets_end_response` |
| `common/mux/server.go::handle`; `common/mux/writer.go::Writer.Close` | `src/mux/tcp_substreams.rs::spawn_tcp_downlink_reader`; `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace`; `src/mux/encoder.rs::encode_mux_end_with_error` | Go closes a child after any downlink read error and marks its End with `OptionError`. Rust previously dropped the reader task silently, leaving its map entry and writer half alive. Rust now sends an Error event, removes only the matching generation, and emits End with the error option bit. | `DEFECT_FIXED` | `outbound_read_error_emits_terminal_event_for_child_cleanup`; `outbound_read_error_end_sets_xray_error_option` |
| `common/mux/server.go::handleFrame`, `run` | `src/mux/parser.rs::build_mux_frame`; `src/mux/session.rs::handle_client_frame`, `handle_mux_cool_inbound_with_dns_and_trace` | Both dispatch New, Keep, End, and KeepAlive; unknown status or malformed metadata terminates the parent. Rust’s parent loop owns the single writer and exact-read frame parser; complete buffered frames are processed without requiring another network write. | `FUNCTIONAL_PARITY` | `mux_tcp_coalesced_frames_parsed_and_relayed`; `mux_tcp_fragmented_writes_still_relay_exact_bytes`; `malformed_mux_frame_closes_active_tcp_child_socket` |
| Per-session `go handle` from `common/mux/server.go::handleStatusNew` | `src/mux/tcp_substreams.rs::spawn_tcp_downlink_reader`; `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace` | Go has one handler goroutine per child writing to the shared output. Rust has one reader task per child and a bounded 32-event parent queue; the parent serializes all frame writes. A full queue applies backpressure to reader tasks instead of growing an unbounded queue or dropping `Bytes`. This can delay other children while the parent writer is blocked, but does not mix IDs or lose queued payloads. | `INTENTIONAL_BACKPRESSURE_DIFFERENCE` | `tcp_downlink_queue_applies_backpressure_without_losing_chunks`; `mux_tcp_parallel_substreams_relay_independently` |

### Resource ownership trace

1. **Outbound connect fails:** no entry or reader task is registered for the failed child. The parent returns the dial error; dropping `MuxTcpSubstreams` aborts active readers and drops their writer halves, matching the upstream worker’s session-manager cleanup after `run` returns.
2. **A child receives End:** its entry is removed, its outbound writer is shut down, and its downlink task is aborted. End payload is consumed by the parser and discarded. A terminal End response is best-effort, as in Go’s `Writer.Close`.
3. **Malformed parent data:** the parser returns an error; the parent future exits and owns cleanup of all active TCP children. The malformed-frame regression checks the target socket sees closure.
4. **Parent EOF:** the relay loop exits normally; dropping the child map aborts every reader and drops every outbound writer. The socket regression observes EOF at the target.
5. **Parent future cancellation:** cancellation drops the future and its child map. Each child `JoinHandle` is aborted and each writer half is dropped. Cancellation is not synchronously joined, but the target socket regression observes EOF within the test deadline.
6. **TCP session ID reuse:** replacement removes the old entry before opening the new target. Queued events carry a generation, and `handle_mux_cool_inbound_with_dns_and_trace` ignores events whose generation no longer matches. No stale TCP entry remains after replacement.

### Regressions and validation

Before production changes, `cargo test --lib mux::tcp -- --nocapture` exited 101: 4 new regressions failed (unknown Keep response, End payload forwarding, write-error parent termination, and missing downlink-error cleanup); 13 existing tests passed. The zero-length chunk regression also failed before the parser change with `InvalidData`. After the fixes, the focused Mux suite passed.

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib mux::` | 0 | 109 passed, 0 failed, 1 ignored |
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `git diff --check` | 0 | Passed |
| `bash scripts/check-project-consistency.sh` | Not run | It unconditionally runs full `cargo test`; workspace regression is deferred to VLESS-4F.3C.3 |

The audit ran on branch `experiment`, HEAD `b79f35f329bd1df48b2cd481040c30bf1c017b25`. This subsection changed `src/mux/parser.rs`, `src/mux/tcp_substreams.rs`, `src/mux/session.rs`, `src/mux/state.rs`, `src/mux/encoder.rs`, `src/mux/frame.rs`, `tests/unit/mux/parser.rs`, `tests/unit/mux/tcp.rs`, `tests/unit/mux/tcp_substreams.rs`, and `tests/unit/mux/perf_audit.rs`, plus this closure record. Existing unrelated worktree edits and `.DS_Store` were preserved. No commit or push was made.

Generic Mux UDP/XUDP behavior, official-client live validation, and full workspace regression remain explicitly deferred to VLESS-4F.3C.3.

## VLESS-4F.3C.2 — Generic Mux UDP parity and association lifecycle

**Status: READY for the Generic Mux UDP association scope.** VLESS-4F.3C as a
whole remains **NOT_READY**. Official-client live validation and full workspace
regression remain deferred to VLESS-4F.3C.3. XUDP ownership and lifecycle were
not changed in this stage.

### Pinned source

The inspected checkout was `/private/tmp/xray-core-pinned`; its
`git rev-parse HEAD` returned
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`. A separate checkout at
`/Users/iphizic/code/upstream/Xray-core` was at `61fc41d27e4ec44d742e16100791be4884024f11`
and was not used as the reference.

The audit read `common/mux/server.go`, `session.go`, `frame.go`, `reader.go`,
and `writer.go`, plus `app/dispatcher/default.go`,
`app/dispatcher/stats.go`, `proxy/freedom/freedom.go`,
`proxy/blackhole/blackhole.go`, `features/policy/default.go`,
`features/policy/policy.go`, and `proxy/vless/encoding/addons.go`.

### Function-level parity matrix

| Upstream function | Rust function | Behavioral comparison | Classification | Regression evidence |
|---|---|---|---|---|
| `common/mux/frame.go::FrameMetadata.Unmarshal`, `UnmarshalFromBuffer`; `common/mux/reader.go::PacketReader.ReadMultiBuffer` | `src/mux/parser.rs::MuxFrameReader::read_frame`, `build_mux_frame`, `parse_mux_payload_bytes`; `src/mux/packet_udp.rs::handle_new`, `handle_keep` | Both bound metadata to 512 bytes and generic UDP packet size to 8192 bytes. Go's `PacketReader` returns a `MultiBuffer` containing a zero-byte buffer when the data option is present with length zero. Rust now carries `Option<Bytes>` from `MuxOption::has_data`, so no `OptionData` means no datagram while `OptionData` plus empty bytes means an empty datagram. | `FUNCTIONAL_PARITY` | `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed`; `generic_mux_udp_accepts_upstream_packet_limit`; parser malformed/fragmented/coalesced tests |
| `common/mux/server.go::handleStatusNew`; `app/dispatcher/default.go::Dispatch`, `routedDispatch`; `common/mux/session.go::SessionManager.Add`, `Session.NewReader` | `src/mux/session.rs::handle_client_frame`; `src/mux/packet_udp.rs::MuxUdpSessionManager::handle_new`, `initialize_udp_session`, `forward_packet` | Go creates the dispatched link, registers the session, starts its response handler, and reads the initial packet only when `OptionData` is set. `Dispatch` starts `routedDispatch` asynchronously, so outbound setup errors close that association's pipes and handler. Rust registers a generation-tagged association and asynchronously resolves/routes the destination; early packets queue per association until setup completes. A failed initialization reports End for that generation and does not kill a healthy sibling. | `FUNCTIONAL_PARITY` | `generic_mux_udp_initialization_failure_is_session_scoped`; `generic_mux_udp_new_creates_one_routed_association`; `generic_mux_udp_concurrent_associations_preserve_datagram_isolation` |
| `common/mux/server.go::handleStatusKeep` | `src/mux/session.rs::handle_client_frame`; `src/mux/packet_udp.rs::handle_keep` | Both ignore Keep without `OptionData`, route destinationless Keep to the established association, and treat explicit UDP destination metadata as a per-packet override. Unknown data-bearing Keep emits End; its body is consumed and discarded. Rust keeps empty-data and absent-data cases distinct. | `FUNCTIONAL_PARITY` | `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed`; `generic_mux_udp_destinationless_keep_reuses_association_without_second_dispatch`; `generic_mux_udp_keep_with_per_packet_destination` |
| `common/mux/server.go::handleStatusEnd`; `common/mux/session.go::Session.Close`; `common/mux/reader.go::NewStreamReader` | `src/mux/session.rs::handle_client_frame`; `src/mux/packet_udp.rs::MuxUdpSessionManager::handle_end`, `shutdown_session` | Both terminate the association and discard any data-bearing End body. Rust removes the map entry first, marks it Closing, aborts and joins workers, closes the routed association, and ignores queued responses tagged with the old generation. | `FUNCTIONAL_PARITY` | `generic_mux_udp_end_releases_socket_while_parent_stays_open`; `generic_mux_udp_concurrent_associations_preserve_datagram_isolation` |
| `common/mux/server.go::handleFrame`, `run`; `common/mux/frame.go::FrameMetadata.Unmarshal` | `src/mux/parser.rs::MuxFrameReader::read_frame`, `build_mux_frame`; `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace` | Both consume fragmented frames and process coalesced frames in order without waiting for another write. Invalid/truncated frame input ends the parent and closes registered associations. Rust's `read_exact` maps a truncated read to `UnexpectedEof`; the outer loop treats that as EOF, then runs the same association cleanup. | `FUNCTIONAL_PARITY` | `generic_mux_udp_fragmented_frame_completes_without_more_input`; coalesced-session regression; `generic_mux_udp_malformed_parent_frame_releases_active_socket` |
| `common/mux/server.go::handleStatusNew`, `handleStatusKeep`; `common/mux/session.go::SessionManager.Add`, `Remove`, `Session.Close` | `src/mux/packet_udp.rs::MuxUdpSessionManager::handle_new`, `close_current`, `terminate_session`; `src/mux/session.rs` UDP event branch | Go's ID map overwrites on `Add`; an old session later removes by ID, so reuse can race stale work against the new entry. Rust retires the prior session before replacement and checks a monotonically increasing generation before writing responses or removing entries. This intentionally rejects old queued responses instead of reproducing Go's ID-only race. | `PARTIAL` | `generic_mux_udp_duplicate_new_replaces_session_safely`; `generic_mux_udp_duplicate_id_discards_queued_stale_response` |
| `common/mux/writer.go::writeMetaWithFrame`, `Writer.WriteMultiBuffer`; `proxy/freedom/freedom.go::PacketReader.ReadMultiBuffer`, `PacketWriter.WriteMultiBuffer` | `src/mux/packet_udp.rs::ensure_downlink_task`, response worker; `src/mux/encoder.rs::encode_mux_udp_datagram`; `src/mux/routed_udp.rs::recv_from`, `send_to` | Both preserve one UDP datagram per Mux data frame. Freedom responses use the datagram source as response destination metadata; multiple responses remain separate frames. The Rust generic response encoder now permits an empty datagram. The existing VLESS outbound packet writer skips zero-length packets in both implementations. | `EXACT_PARITY` | `generic_mux_udp_concurrent_associations_preserve_datagram_isolation`; `generic_mux_udp_multiple_async_downstream_responses`; `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed` |
| `proxy/freedom/freedom.go::Handler.Process`, `requestDone`, `responseDone`; `proxy/blackhole/blackhole.go::Handler.Process`; `features/policy/default.go::ForLevel`, `features/policy/policy.go::SessionDefault` | `src/mux/packet_udp.rs::initialize_udp_session`, `start_session_workers`, idle worker; `src/mux/routed_udp.rs::RoutedUdpAssociation::idle_timeout`; `src/vless/policy.rs::connection_idle_timeout_for_level`; `src/vless/inbound.rs::mux_udp_idle_timeout_from_policy` | Xray Freedom uses the authenticated policy's `ConnectionIdle`: 300 seconds by default and 600 seconds for default level 1; explicit `policy.levels.*.connIdle` overrides it. Its copy hooks refresh activity on traffic. Xray Blackhole drains requests with a randomized 30–90 second inactivity timeout. Rust uses these same sources/ranges and refreshes on accepted/sent uplink and received/queued downlink. The one-second directional timers apply after a copy direction ends; Mux End closes the association. | `FUNCTIONAL_PARITY` | `generic_mux_udp_idle_timeout_refreshes_on_activity`; `generic_mux_udp_downlink_activity_refreshes_idle_timeout`; `generic_mux_udp_blackhole_timeout_matches_xray_random_range`; `connection_idle_timeout_uses_the_authenticated_policy_level` |
| `app/dispatcher/stats.go::SizeStatWriter.WriteMultiBuffer`; `proxy/freedom/freedom.go::PacketWriter.WriteMultiBuffer`, `PacketReader.ReadMultiBuffer` | `src/mux/packet_udp.rs::forward_packet`, response worker; `src/stats/session.rs::StatsSession::record_uplink`, `record_downlink` | Both account payload bytes at the association's transfer boundary rather than adding a second count in the Mux parent writer. Rust counts accepted uplink payload once and downlink payload once when queued for the parent writer; active traffic updates counters without waiting for End. Empty datagrams add zero bytes. System-wide counter scope remains deferred to VLESS-4F.4. | `FUNCTIONAL_PARITY` | `generic_mux_udp_stats_count_payload_once_in_each_direction` |
| `common/mux/server.go::NewServerWorker`, `monitor`, `run`; `common/mux/session.go::SessionManager.Close` | `src/mux/session.rs::handle_mux_cool_inbound_with_dns_and_trace`; `src/mux/packet_udp.rs::MuxUdpSessionManager::shutdown_all`, `Drop`, `abort_session_tasks` | Parent EOF and malformed input shut down all generic UDP sessions. Parent future cancellation drops the manager; its abort registry stops initializer, uplink, downlink, response, and idle tasks, then their owned sockets drop. Unlike Go's 60-second `ServerWorker.monitor` idle-parent close after an empty session manager, Rust leaves an otherwise open parent waiting for input; this affects only an empty parent after associations have ended, not association/socket cleanup. | `PARTIAL` | `generic_mux_udp_parent_eof_releases_active_socket`; `generic_mux_udp_parent_cancel_releases_socket`; `generic_mux_udp_malformed_parent_frame_releases_active_socket` |
| `common/mux/server.go::handleStatusNew`, `handleStatusKeep`; synchronous `buf.Copy` to the dispatched link | `src/mux/packet_udp.rs::forward_packet`, per-session 64-item queues; `src/mux/state.rs::mux_response_channel`; `src/mux/session.rs` parent writer loop | Rust bounds uplink and downlink queues per association and serializes frames through one parent writer. A full association queue backpressures the parent frame reader instead of dropping datagrams; the sole parent writer can also delay all responses while blocked on the client stream. Go's synchronous copy into its pipe similarly propagates backpressure. Rust moves `Bytes` through the queues and slices received buffers without copying payload bytes. | `FUNCTIONAL_PARITY` | `generic_mux_udp_two_sessions_do_not_block_each_other`; concurrent independent-association and multiple-response regressions; existing `mux::perf_audit` Bytes tests |

### Generic UDP association lifecycle and ownership

1. `MuxFrameReader::read_frame` bounds metadata and reads only the current frame. The parsed option bit is retained separately from its `Bytes` payload.
2. `handle_client_frame` registers a fresh `mux_id` generation before starting asynchronous route/socket setup. Duplicate New removes and shuts down the old generation before installing the replacement.
3. `initialize_udp_session` resolves the route and owns the resulting Freedom socket, VLESS association, or Blackhole association. Uplink packets arriving during setup wait in the association's bounded queue.
4. An absent New `OptionData` opens the association without sending. A present option sends exactly one datagram, including a zero-length datagram. Send or setup errors close that association and notify the parent with a generation-tagged End.
5. Each Keep with data adds exactly one datagram. No-data Keep is ignored. Destination metadata overrides the Freedom target for that packet only; destinationless Keep reuses the New target.
6. The downlink worker receives one datagram at a time and sends it to the response worker. Response frames preserve the source destination and datagram boundary, including empty Freedom datagrams.
7. End removes the ID, aborts and joins all association workers, closes the routed socket, and discards queued stale responses. End payload is consumed by frame parsing and ignored.
8. Freedom/VLESS associations expire after the effective `ConnectionIdle`; traffic refreshes the deadline in both directions. Blackhole uses the pinned randomized 30–90 second timeout and refreshes on uplink traffic.
9. Outbound setup, send, receive, and response-channel errors terminate only the matching generation. Other associations on the same parent remain active.
10. Parent EOF or malformed framing runs `shutdown_all`. Parent future cancellation runs `MuxUdpSessionManager::Drop`, aborting every registered task; socket rebinding tests confirm release before test/server teardown.

All worker handles are tracked per session. A worker performing termination drops only its own JoinHandle to avoid awaiting itself, then exits after notifying the parent; sibling workers are aborted and awaited before the routed association is released. Parent drop aborts every registered task handle. A queued response or End from a replaced generation is discarded by the parent before it can affect the replacement.

### Timeout and accounting findings

The pinned Xray default policy is 300 seconds for `ConnectionIdle`, with level 1 defaulting to 600 seconds. Configured `connIdle` is applied by authenticated level. The previous Rust fallback returned 300 seconds for level 1; this was corrected. Xray's `UplinkOnly` and `DownlinkOnly` defaults are one second after one copy direction ends. Generic Mux End terminates the association and does not retain a separate half-open Mux session. Blackhole's timeout is independent of `ConnectionIdle` and is randomized from 30 through 90 seconds.

Rust accounts uplink bytes once after the association queue accepts the datagram, matching the Xray `SizeStatWriter` boundary before outbound packet writing; downlink is accounted once when accepted by the response queue. Counters update while the association is active and do not require a deferred End flush. No system-wide counter redesign was made.

### Before/after regressions

Before lifecycle fixes, `cargo test --lib generic_mux_udp_ -- --nocapture` exited 101 with 15 passed and 3 failed: queued stale response after ID reuse, parent-cancellation socket release, and send-failure association removal. The focused send-failure test also exited 101. The idle-refresh test exited 101 because no expiration event was produced, and the initialization-failure test showed one failed association ending its sibling's parent loop.

The new zero-length datagram assertion first exited 101 because no UDP datagram reached the loopback target. The no-OptionData Keep assertion exited 101 when its guard was temporarily removed, because Rust sent End where Xray ignores the frame. The policy-level test exited 101 before the level-1 fallback fix (`300s` versus `600s`). All corresponding regressions passed after correction.

The first active-malformed-frame regression also exited 101 because it expected the relay future to return an error. Rust treats `UnexpectedEof` as parent EOF, runs the same cleanup path, and returns success; the regression was corrected to assert socket release and parent termination, which then passed.

### Validation

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib mux::` | 0 | 123 passed, 0 failed, 1 ignored; 1638 filtered out |
| `cargo test --lib connection_idle_timeout_uses_the_authenticated_policy_level -- --nocapture` | 0 | 1 passed, 0 failed, 0 ignored |
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed without warnings |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `git diff --check` | 0 | Passed after the completed report section |
| Full workspace tests / official-client live suite | Not run | Deferred to VLESS-4F.3C.3 as requested |

The Mux result is 14 passes above the supplied 109/0/1 baseline; no new tests
were ignored. The sole ignored test is the pre-existing release-mode
`mux_read_frame_benchmark_1kib` performance audit.

### Changed files and remaining limitations

This stage changed the generic association and parent event handling in
`src/mux/packet_udp.rs`, `src/mux/session.rs`, `src/mux/state.rs`,
`src/mux/routed_udp.rs`, and `src/mux/encoder.rs`; authenticated timeout
plumbing in `src/mux/route_env.rs`, `src/vless/policy.rs`,
`src/vless/inbound.rs`, `src/config/xray/raw.rs`, and
`src/runtime/logical_inbound_auth.rs`; route-environment literals in
`src/vless/reverse/bridge.rs`, `tests/unit/mux/packet_udp_reality_overflow.rs`,
`tests/unit/mux/tcp.rs`, `tests/unit/mux/xudp.rs`, and
`tests/unit/mux/xudp_reality_overflow.rs`; policy-structure call sites in
`tests/unit/vless/inbound.rs` and `tests/unit/vless/inbound_read_vless_request_tests.rs`;
and tests in `tests/unit/mux/packet_udp.rs` and `tests/unit/vless/policy.rs`.
Existing worktree edits and `.DS_Store` were preserved.

Known scoped limitation: Rust does not currently mirror Xray's empty-parent
60-second idle shutdown after all Mux sessions have ended. Active generic UDP
association timeout, End, EOF, malformed-parent cleanup, cancellation, and
socket release are verified. No official-client live test or full workspace
test was run. No commit or push was made.

## VLESS-4F.3C.3 — Mux.Cool final parity and live closure

**Status: READY.** VLESS-4F.3C.1 and VLESS-4F.3C.2 remain READY for their
scopes; VLESS-4F.3C overall is READY. VLESS-4F.3D was not started.

### Published baseline and worktree

Task 0 ran against the published `experiment` branch, fetched from `origin`.
The requested baseline and final local HEAD are both
`979176742da0b1c62c703ef022247b6fa6178c6c`; `origin/experiment` is the same
commit. `git rev-list --left-right --count HEAD...origin/experiment` returned
`0 0` initially and finally. The branch is `experiment`; the remote is
`git@github.com:rust-xray/rust-xray.git`. The initial worktree was clean and
had no existing modifications. The final worktree contains only the files
listed below. No commit, reset, rebase, merge, or push was performed.

The supplied `/private/tmp/xray-core-pinned` checkout and
`/tmp/xray-52a412d9` executable were absent. The other available Xray checkout
was at `61fc41d27e4ec44d742e16100791be4884024f11` and was not used. I fetched
the source archive for the requested Xray `v26.9.9` tag and checked the exact
server functions at commit
[`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`](https://github.com/XTLS/Xray-core/tree/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120).
The archive SHA-256 is
`efb871a981690688191433a76beef7afdab6750d53cc1775cf8e9e995730ef22`.

The official macOS arm64 release executable reports
`Xray 26.9.9 ... 52a412d (go1.27.1 darwin/arm64)`. Its SHA-256 is
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
The binary came from the official [`v26.9.9` release archive](https://github.com/XTLS/Xray-core/releases/download/v26.9.9/Xray-macos-arm64-v8a.zip);
archive SHA-256 `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`
matches the [release `.dgst`](https://github.com/XTLS/Xray-core/releases/download/v26.9.9/Xray-macos-arm64-v8a.zip.dgst).
This executable hash differs from the previously
supplied `5426d5fd0c88d2e0bf31604b949421ec257e92883eaffc46c7fe073f1613aeb2`;
the supplied client path was unavailable. The live tests used the verified
official 26.9.9 release asset above and did not substitute a newer version.

### Previous-stage fix presence

The published baseline contains the previous-stage fixes and their regression
coverage. This was a targeted presence check, not a repeat of the completed
source audits:

1. Native UDP drains buffered initial datagrams before waiting for more uplink;
   `buffered_datagrams_are_sent_before_more_uplink_and_stats_survive_truncation`.
2. Native UDP idle expiry and cancellation release the association socket;
   `idle_association_expires_with_open_uplink` and
   `cancelled_association_releases_its_socket`.
3. VLESS protobuf Addons are decoded and malformed Addons rejected;
   `request_addons_match_upstream_protobuf_semantics` and
   `request_addons_reject_malformed_protobuf`.
4. VLESS Encryption accepts an extensible PFS bundle;
   `one_rtt_accepts_appended_future_client_pfs_material`.
5. Unknown data-bearing TCP Keep returns End;
   `keep_with_data_for_unknown_session_returns_end_but_empty_keep_does_not`.
6. TCP End payload is consumed, not forwarded;
   `end_payload_is_discarded_and_active_child_gets_end_response`.
7. TCP child read/write failures are isolated;
   `outbound_read_error_emits_terminal_event_for_child_cleanup`,
   `outbound_read_error_end_sets_xray_error_option`, and
   `failed_child_write_closes_only_that_child_and_keeps_sibling_usable`.
8. A zero-length Mux data chunk parses as an empty chunk;
   `mux_zero_length_data_option_is_an_empty_chunk`.
9. Generic UDP parent cancellation releases sockets;
   `generic_mux_udp_parent_cancel_releases_socket`.
10. Generation-tagged responses cannot affect a replacement session;
    `generic_mux_udp_duplicate_id_discards_queued_stale_response` and
    `mux_tcp_replacement_rejects_stale_downlink_generation`.
11. Generic UDP defaults follow authenticated idle policy;
    `generic_mux_udp_blackhole_timeout_matches_xray_random_range` and the
    authenticated `connection_idle_timeout_uses_the_authenticated_policy_level`
    regression.
12. Empty UDP datagrams are preserved when `OptionData` is present;
    `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed`.
13. Keep without `OptionData` is distinguished from a present empty datagram;
    the same regression asserts both cases.

### Empty Mux parent timeout

The baseline lacked the empty-parent monitor. I added it in
`src/mux/session.rs`, using a production 60-second Tokio interval and
test-specific short/paused-time intervals. The implementation counts live TCP
children, generic UDP sessions, and parent-owned XUDP sessions. It closes only
after two consecutive idle samples with no session-count change. Existing
manager ownership, UDP cancellation cleanup, and XUDP expiry/reattach behavior
remain in their existing managers.

Pinned source: [`common/mux/server.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/server.go)
and [`common/mux/session.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/session.go).
`NewServerWorker` creates a 60-second ticker when the parent is created. The
monitor immediately snapshots current manager `Size()` and cumulative
`Count()`, then waits for a tick. It closes the parent only when the current
manager is empty, the previous sample was empty, and cumulative count has not
changed. There is no activity-reset timer and no unconditional 60-second
connection lifetime. An initially empty parent expires at its first tick,
about 60 seconds after creation. If a child was present at a sample or a new
child was added since that sample, closure is deferred; after the last child
ends, expiration takes roughly 60 to 120 seconds depending on its position in
the sampling interval. A New session that begins and ends between checks still
changes `Count` and defers the close by one check. Active TCP, generic UDP, and
XUDP sessions are all represented in the parent session manager. On expiry,
upstream closes the worker and interrupts both sides of the parent link.

The deterministic regressions cover empty-parent expiry, active sessions,
session creation/churn, expiry after the last session, resource cleanup, XUDP
continuity, and cancellation while the timer is active:
`empty_mux_parent_expires_on_its_first_idle_check`,
`empty_mux_parent_closes_on_first_idle_check`,
`active_tcp_generic_udp_or_xudp_session_prevents_idle_close`,
`newly_added_session_defers_empty_parent_close_by_one_check`,
`session_churn_between_checks_defers_empty_parent_close`,
`parent_closes_on_check_after_last_session_is_observed_gone`,
`mixed_tcp_generic_udp_and_xudp_sessions_share_parent_and_expire_after_last_end`,
and `parent_idle_timer_is_cancelled_with_parent_future`.

Before/after evidence: with the idle-close predicate temporarily disabled,
`cargo test --lib mux::tcp::tests::empty_mux_parent_expires_on_its_first_idle_check`
failed as expected with `Elapsed(())` (exit 101), recorded in
`/private/tmp/vless4f3c3/empty-parent-before-fix.log`. With the correction
restored, the same test passed (exit 0), recorded in
`/private/tmp/vless4f3c3/empty-parent-test.log`. The final five timer snapshot
tests and complete Mux suite also pass.

### Official-client Mux TCP and Generic UDP

All live cases used `target/release/rust-xray` with SHA-256
`36928eb340082a5e9d41a5e62a0aff0f342d5b13146d3045df55a3b7fa18c180`, and the
official Xray 26.9.9 executable above. Deterministic TCP echo targets and UDP
echo targets were created on loopback. `mux_parent_id`, session ID, command
kind, and presence/absence of XUDP GlobalID are logged through the existing
Mux trace logger; payloads are not logged.

| Case | Parent/session evidence | Result |
|---|---|---|
| Plain VLESS Mux TCP over REALITY | `mux_parent_id=1`; two New TCP IDs in one parent | Two concurrent targets, exact independent payloads, one child ended while the other continued, both targets and parent cleaned up |
| Encrypted VLESS Mux TCP over REALITY | `mux_parent_id=1`; two New TCP IDs in one parent | Same integrity, independent-end, survivor, and cleanup checks passed |
| Plain Generic Mux UDP over REALITY | `mux_parent_id=1`; UDP IDs 1 and 2, both without GlobalID | Two associations, variable datagram lengths, exact payload/boundary checks, association isolation, one End while the other continued, close markers and parent cleanup passed |
| Encrypted Generic Mux UDP over REALITY | `mux_parent_id=1`; UDP IDs 1 and 2, both without GlobalID | Same Generic UDP checks passed; generic open/Keep/close runtime markers present and XUDP markers absent |

The pinned Xray client's `cone` mode rewrites non-DNS UDP into the XUDP path.
For the Generic UDP and mixed cases, the harness therefore sets the client's
documented `XRAY_CONE_DISABLED=true` environment setting. In the exact pinned
source, [`proxy/vless/outbound/outbound.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/outbound/outbound.go)
then leaves the request as UDP and
[`app/proxyman/outbound/handler.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/proxyman/outbound/handler.go)
dispatches TCP and UDP through the same `h.mux` client manager when XUDP is
not selected. This same-parent behavior was
also observed directly in the server logs.

Mixed live evidence: with Generic UDP selected, the official client opened TCP
IDs 1 and 2 and Generic UDP IDs 3 and 4 under the same `mux_parent_id=1`.
Both probes synchronized active traffic, verified exact payloads, ended one
child/association independently, continued on its sibling, and completed
parent cleanup. No XUDP GlobalID was present. A separate deterministic Rust
regression exercises TCP, Generic UDP, and XUDP together under one parent and
verifies idle expiry and worker cleanup.

The official client's SOCKS UDP path did not deliver the attempted empty
datagram to the echo target or return an empty echo. Its observed target packet
lengths contained only the requested non-empty datagrams. The client interface
limitation is recorded rather than counted as live empty-datagram coverage;
`generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed` provides
deterministic regression coverage for empty UDP payload and absent `OptionData`.

### XUDP regression boundary

The complete `cargo test --lib mux::` run includes the existing focused XUDP
unit regressions and passes. The existing official-client XUDP smoke case also
passed against the new release binary. Its report records
`global_ids=1 mux_ids=1 assoc_active=1 dispatch_hits=0`, and the UDP probe
reported `echo ok rounds=3`. This is XUDP evidence, separate from the Generic
UDP cases above. The XUDP case was run alone through the existing smoke runner
using `SMOKE_ONLY_CASE=xudp`; the broader unrelated UDP matrix was not run.

### Workspace and harness validation

| Command | Exit | Result |
|---|---:|---|
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `cargo test --lib mux::` | 0 | 131 passed, 0 failed, 1 ignored; 1638 filtered out |
| `bash scripts/check-project-consistency.sh` | 0 | All repository checks passed; its `cargo test` is the single full workspace test run |
| Full workspace test summaries from the consistency run | 0 | 2097 passed, 0 failed, 16 ignored across 42 test executables/suite summaries |
| Release `cargo build --release` | 0 | Built `target/release/rust-xray`; SHA recorded above |
| `bash -n` on changed live runners, smoke library, and consistency script | 0 | Passed |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| Python AST parse of `scripts/live_mux_smoke/mux-probe.py` | 0 | Passed |
| `git diff --check` | 0 | Passed after this report update |

The full workspace result is 36 more passing tests than the historical
2061/0/16 baseline; the ignored count is unchanged. The one ignored Mux test,
`mux_read_frame_benchmark_1kib`, is explicitly documented as the release-mode
PERF-1D local benchmark. It is performance-only and not a correctness,
environmental, or external-network test; it was not enabled. The other four
library ignores are performance/benchmark cases, while the 11 ignored
integration cases require `XRAY_UPSTREAM_BIN` and `GRPCURL_BIN`. No new ignore
or unexpected test-count reduction was found.

The inspected `scripts/check-project-consistency.sh` runs `cargo fmt --check`,
`cargo check`, the full `cargo test`, and structural/document checks. Its full
test execution was reused for the workspace result; the distinct all-target
check and strict Clippy commands were run separately.

### Commands, live artifacts, and cleanup

The official Mux live run used:

```bash
XRAY_BIN=/private/tmp/vless4f3c3/xray-52a412d9 \
RUST_XRAY_BIN=/Users/iphizic/code/rust-xray/target/release/rust-xray \
SMOKE_WORK_DIR=/private/tmp/vless4f3c3/live-mux-final-3 \
SMOKE_SKIP_BUILD=1 bash scripts/live_mux_smoke/run-live-mux-smoke.sh
```

It exited 0. The official XUDP smoke used the same executable paths, local UDP
ports `39101`, `39102`, `39153`, and `39147`,
`SMOKE_ONLY_CASE=xudp`, and `SMOKE_QUICK_URL=http://127.0.0.1:9`; it exited 0.
Its complete report is `/private/tmp/vless4f3c3/live-udp-xudp/udp-report.txt`.
Complete command logs are in `/private/tmp/vless4f3c3/`, including
`check-project-consistency.log`, `cargo-test-lib-mux-final.log`,
`cargo-check-all-targets.log`, `cargo-clippy-all-targets.log`,
`live-mux-final-3.log`, `live-udp-xudp.log`, and `resource-cleanup.log`.
The exact command/exit-code ledger is
`/private/tmp/vless4f3c3/validation-exit-codes.txt`.
Per-case live server and probe logs are under
`/private/tmp/vless4f3c3/live-mux-final-3/` and
`/private/tmp/vless4f3c3/live-udp-xudp/`.

Live runner traps stopped their tracked client, server, probe, echo service,
and REALITY target PIDs. A post-run check found no matching test-owned Xray or
probe process; all 22 recorded TCP ports refused connections and all 12 UDP
ports were rebound successfully. No unrelated process was terminated.

### Final artifact, changed files, and remaining limits

Final release artifact: `/Users/iphizic/code/rust-xray/target/release/rust-xray`,
SHA-256 `36928eb340082a5e9d41a5e62a0aff0f342d5b13146d3045df55a3b7fa18c180`.
Final local HEAD remains `979176742da0b1c62c703ef022247b6fa6178c6c`, aligned
with `origin/experiment`; the final worktree contains these task changes:

- `src/mux/session.rs`, `src/mux/tcp_substreams.rs`,
  `src/mux/packet_udp.rs`, and `src/mux/xudp.rs` for idle monitoring,
  session-count support, and parent/session-correlated non-payload logging.
- `tests/unit/mux/session.rs` and `tests/unit/mux/tcp.rs` for deterministic
  timeout, mixed-session, and cleanup regressions.
- `scripts/live_mux_smoke/mux-probe.py` and
  `scripts/live_mux_smoke/run-live-mux-smoke.sh` for official-client Mux
  TCP/Generic UDP/mixed/XUDP cases.
- `scripts/live_udp_smoke/run-live-udp-smoke.sh` and
  `scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh` for
  exact client pinning and the actual generic-UDP activity marker.
- `docs/mux-cool-compat-notes.md` and `docs/development/mux-xudp.md` for the
  Mux parent idle-closure compatibility behavior.
- `docs/development/vless-4f-closure.md` for this closure evidence.

Remaining limitations are the absent supplied client path/hash match (the
verified official release binary used here is recorded explicitly) and the
official SOCKS client's inability to round-trip an empty UDP datagram. The
deterministic empty-datagram test passes. No in-scope correctness defect or
mandatory verification remains. VLESS-4F.3D can safely begin on this evidence.
No commit or push was made.

## VLESS-4F.3E — Forward VLESS Data-Plane Final Closure

**Status: READY (2026-12-11), scoped to the pinned Xray 26.9.9 behavior and
the tested configurations below.** This does not claim absolute upstream
parity. The remaining timeout-policy and performance differences are assigned
to later work.

### Repository state and artifacts

- Published baseline: `71580426ab6e7bda9e93c331bc18eb69fe175a57`.
- Initial local HEAD, final local HEAD, and `origin/experiment`:
  `71580426ab6e7bda9e93c331bc18eb69fe175a57`.
- Initial worktree: clean on branch `experiment`; fetch and left/right count
  confirmed the published baseline (`0 0`). Final worktree: task edits listed
  below; no commit, reset, merge, rebase, or push.
- Previously completed 3A, 3B, 3C.1–3, 3C overall, and 3D corrections were
  present at the published baseline. In particular, XUDP owner tokens,
  owner-scoped detach and initializer cleanup, stale queued-response rejection,
  reattach End behavior, and their regressions were confirmed. Their full audit
  is not repeated here.
- General upstream source checkout:
  `/private/tmp/xray-52a412d9`, detached at
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (Xray 26.9.9).
- Official client:
  `/private/tmp/xray-26.9.9-official/xray`, version
  `Xray 26.9.9 ... 52a412d (go1.27.1 darwin/arm64)`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Host: macOS 27.2.1, Darwin arm64. `rustc 1.97.1`, Cargo 1.97.1. Release
  command used Cargo's default feature set; `Cargo.toml` has `default = []` and
  no feature flags were supplied.
- Current release binary: `target/release/rust-xray`, SHA-256
  `cfcab8eb52730131eee06120b065a1e432f5eb4a3c48fda1ad5baf6dfaff6271`.
  Production Rust source did not change in 3E; changes are tests, live harness
  assertions/selection, and documentation. This binary hash is also printed by
  the current-binary live runs.

### Vision half-close behavior

Pinned source was read at the commit above, not inferred from generic TCP
expectations:

- `proxy/vless/outbound/outbound.go::Handler.Process` runs `postRequest` and
  then the response task through `task.Run`. `postRequest`'s `buf.Copy` treats
  EOF as a successful end of that copy; it does not half-close the VLESS
  tunnel's write side.
- `proxy/freedom/freedom.go::Handler.Process` runs `requestDone` and
  `responseDone` concurrently. `common/buf/copy.go::Copy` returns nil on EOF,
  and neither leg calls `CloseWrite` on the peer after its read reaches EOF.
  `task.Close(output)` runs after the response copy finishes. Freedom also
  adjusts its directional activity timers after each copy finishes; this can
  eventually cancel an otherwise idle remaining leg.
- Vision's `proxy/proxy.go::VisionReader`, `VisionWriter`, `XtlsUnpadding`, and
  padding commands wrap the application byte stream. Padding End, Direct, TLS
  close-notify, tunnel EOF, TCP FIN, and full connection close are distinct
  events. The Go relay does not translate an application EOF into a TCP
  write-half shutdown at the destination.
- Rust's `src/vless/inbound.rs::relay_vless_tcp_bidirectional` wraps the
  accepted client stream in `VisionRelayStream` when selected and delegates to
  `src/outbound/freedom.rs::relay_tcp_bidirectional`. Tokio's
  `copy_bidirectional` drains each direction, calls `poll_shutdown` on the
  opposite writer after that direction reaches EOF, continues the surviving
  direction, and finishes when both directions end. In
  `src/vless/vision.rs::VisionRelayStream::poll_shutdown`, pending encoded
  Vision bytes are drained before shutdown reaches the inner stream.
- Rust passes no copy-level timeout (`None`) to this TCP relay. Unlike Xray
  Freedom, it does not currently apply the configured 300-second idle and
  one-second directional post-EOF policies here. The bounded regression closes
  both directions promptly; expanding Freedom timeout policy is deferred to
  VLESS-4F.4 and is not claimed as parity.

`vision_relay_propagates_half_close_and_preserves_response_in_padded_and_direct_states`
uses real Vision framing and the production bidirectional relay with bounded
two-second deadlines. It verifies all of these sequences:

1. A padded client request is drained before client write shutdown, the origin
   sees exact bytes and EOF, sends an exact response, then shuts down; the
   client receives all bytes and EOF.
2. The same sequence with Vision Direct framing.
3. A padded TLS ClientHello block transitions to Vision Direct in the same
   inbound stream; bytes from both portions arrive in order, and half-close
   preserves the response.
4. `cancelling_vision_relay_drops_both_stream_sides` aborts the relay and both
   peers promptly observe EOF.

The upstream client's SOCKS application-side half-close was attempted through
the actual Vision/REALITY path against a deterministic local TCP target. The
origin received the exact 24-byte request, but saw no EOF during the probe's
five-second bound; it therefore sent no response. Rust's log independently
showed REALITY TLS 1.3 acceptance, `flow="xtls-rprx-vision"`, `command=Tcp`,
and the Vision relay. The controlled upstream-server comparison was
inconclusive because that harness run did not deliver the request to its
origin; it is not counted as evidence. The pinned source above establishes the
EOF limitation. Ordinary official-client Vision requests and a separate local
TLS 1.3 origin run passed, with server evidence `vision direct relay started`
and an HTTP 200 response. Thus Rust propagates half-close when EOF reaches its
relay; this official client path did not demonstrate application EOF reaching
the server.

No production defect was found, so no production correction or production
before/after red-green claim is made. The Vision tests and live artifacts are
under `/private/tmp/vless4f3e-halfclose/` and
`/private/tmp/vless4f3e-live/plain-vision-tls/`. The incomplete upstream
comparison is retained as a harness limitation, not treated as a successful
run. During test construction, the padded-to-Direct assertion first counted
only the later request bytes; the origin correctly also received the seven-byte
ClientHello. The assertion was corrected to compare and count the complete
forwarded stream; the final bounded regression passes without production code
changes.

### Native UDP large datagrams

Pinned Xray source findings:

- `common/buf/buffer.go::Size` is 8192 bytes.
- `proxy/vless/encoding/addons.go::MultiLengthPacketWriter.WriteMultiBuffer`
  skips empty payloads and any payload for which `length + 2 > 8192`; its
  maximum emitted VLESS UDP payload is 8190 bytes.
- `LengthPacketReader.ReadMultiBuffer` accepts a two-byte unsigned length, then
  returns chunks no larger than 8192. A frame larger than that can become
  multiple buffers and therefore multiple UDP writes.
- `proxy/freedom/freedom.go::PacketReader.ReadMultiBuffer` reads into an 8192
  byte buffer. An OS UDP datagram larger than that receive buffer can be
  truncated by the socket read before it is framed.

Rust's `src/vless/udp_framing.rs` enforces the wire's u16 maximum of 65,535
payload bytes. Its incremental decoder bounds each frame to that length and
handles fragmented prefixes/payloads, multiple coalesced frames, and initial
buffered frames. `src/vless/udp_relay.rs` reads the stream in 16 KiB chunks and
uses a 65,535-byte UDP receive buffer; each received datagram becomes one
length-prefixed frame, and one frame becomes one UDP send. Rust does not split a
single packet at 8192 bytes.

The host reports `net.inet.udp.maxdgram=9216` and
`net.inet.udp.recvspace=786896`. A bounded loopback binary search verified the
actual cap for both IPv4 and IPv6: 9,216-byte packets arrived intact; 9,217-byte
sends returned the OS `EMSGSIZE` code (Darwin errno 40). The oversized tests
also verified no truncated packet reached the target and that the relay's
socket could be rebound after the error. The OS queue size is separate from
the per-datagram cap. The IP wire ceilings (65,507 bytes for IPv4 and 65,527
for IPv6) exceed this host's configured UDP cap and were not treated as
deliverable here.

On Darwin, Rust reports this errno with `ErrorKind::Uncategorized` while
preserving `raw_os_error() == libc::EMSGSIZE`. An initial test assertion
expected `InvalidInput`; it failed on both address families. Runtime inspection
confirmed that the production relay passes through the operating-system error
unchanged, so the final regressions assert the raw EMSGSIZE value rather than
normalizing the platform-specific kind. This was an incorrect test expectation,
not a production defect.

`large_ipv4_datagrams_preserve_boundaries_and_payload_in_both_directions` and
its IPv6 counterpart verify sizes 8,189, 8,190, 8,191, 8,192, and the host cap
minus one and at the cap, deduplicated where the limits overlap. They check
exact bytes, exact payload counts in both directions, one datagram per framed
packet, and continued association operation. The IPv4 and IPv6 above-cap tests
check preserved OS error code, no truncation/forwarding, and socket cleanup.
Existing framing regressions verify the protocol maximum (65,535), rejection
at 65,536, fragmented prefixes and payloads, coalesced frames, initial complete
and partial frames, bounded buffering, and clean handling of a truncated tail.

The stock Xray client interface can emit at most 8,190-byte VLESS UDP payloads
through this writer, so it cannot produce the extended Rust-only boundary
cases. Live official-client native UDP (plain and encrypted) confirms
`command=Udp` and exact datagram echoes in the shared size range. Larger
boundaries are deterministic Rust runtime tests, explicitly separate from
official-client evidence. The different behavior above Xray's 8,190/8,192
implementation limits is an upstream implementation/client compatibility
limit, not silent truncation in Rust and not a VLESS u16 protocol defect.

The first focused plain-native harness attempt used default cone mode and the
server actually selected Mux/XUDP. That attempt was excluded. The harness now
starts its native-only client with `XRAY_CONE_DISABLED=true` and requires both
`command=Udp` and `VLESS UDP route selected`; the corrected official-client run
passed and is the only plain native UDP live evidence in the matrix.

### Reconciled data-plane limitation ledger

| Finding | Current classification | Evidence / disposition |
|---|---|---|
| Vision general half-close | `UNSUPPORTED_UPSTREAM_CLIENT` | Rust padded, Direct, and padded-to-Direct half-close regressions pass. Pinned Go relays do not `CloseWrite`; the stock client's live probe did not deliver application EOF to the target. Rust's no-per-relay timeout policy is deferred to 4F.4. |
| Native UDP above 8,190/8,192 bytes | `UNSUPPORTED_UPSTREAM_CLIENT` | Rust preserves a datagram through the OS limit. Pinned Xray writer/read buffers impose smaller limits and can skip, split, or truncate large packets. Deterministic boundary tests; stock-client live test stays in the shared range. |
| Generic Mux UDP empty payload | `FUNCTIONAL_PARITY` | Present zero-length `OptionData` remains a zero-length datagram; absent data remains absent. Deterministic `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed`; client SOCKS empty-packet limitation is not substituted as evidence. |
| XUDP empty payload | `FUNCTIONAL_PARITY` | Preserve pinned Xray behavior: empty/absent payload does not emit a UDP datagram. Covered by XUDP-specific deterministic regressions; semantics intentionally differ from Generic Mux UDP. |
| Same GlobalID on different parents | `FUNCTIONAL_PARITY` | Published 3D owner-token, reassociation, and reused-mux-ID regressions cover ownership. Same-source parent migration cannot be forced with this SOCKS client; no repeated XUDP audit. |
| Association cancellation and cleanup | `FUNCTIONAL_PARITY` | Native UDP, Generic Mux UDP, and XUDP deterministic cancellation/teardown regressions pass in the full workspace; socket rebinds and 3D cleanup evidence are retained. |
| Sampled Mux parent idle expiration | `FUNCTIONAL_PARITY` | Published monitor samples active TCP, Generic UDP, and owner-attached XUDP sessions; active-session and transfer regressions pass. The previous empty-parent gap was closed in 3C.3/3D. |
| Session ID / GlobalID reuse | `FUNCTIONAL_PARITY` | Generation and attachment ownership reject stale events. Existing duplicate SessionID, same GlobalID, same-ID concurrency, and cross-parent regressions pass. |
| Stale queued responses | `FUNCTIONAL_PARITY` | Generation/owner checks reject queued events after reassociation or ID reuse; existing deterministic tests pass. |
| Stale XUDP initializer cleanup | `FUNCTIONAL_PARITY` | Owner-scoped initialization cleanup and reconnect race tests were published and independently verified at the starting baseline. |
| Vision kernel splice / zero-copy | `PERFORMANCE_ONLY` | Direct relay preserves bytes and ordering; kernel splice is a separate performance stage, not a correctness claim. |
| Custom Freedom timeout policy and system-wide counter scope | `DEFERRED_TO_4F.4` | Existing per-user payload accounting and default UDP lifecycle remain verified; custom policy mapping and global counter scope are out of this stage. |
| Exhaustive transport/encryption/0RTT combinations | `DEFERRED_TO_4F.5` | This closure covers only the requested supported baseline and one actual resumed TCP 0RTT case. |
| VLESS Reverse/outbound and remaining protocol work | `DEFERRED_TO_4F.6` | Not part of forward inbound data-plane closure. |

### Ignored-test review

The normal full run retains 16 ignored tests: five library benchmarks and 11
external API interoperability tests. No ignore was added or removed.

| Test | Source / ignore reason | Dependencies / evidence | Classification |
|---|---|---|---|
| `mux_read_frame_benchmark_1kib` | `tests/unit/mux/perf_audit.rs`; ignored release-mode PERF-1D benchmark | No external dependency. Framing correctness is exercised by Mux unit/live tests; benchmark is not correctness acceptance. | `PERFORMANCE_ONLY`; not run |
| `vision_pending_progression_benchmark` | `tests/unit/vless/vision_forced_partial.rs`; ignored release benchmark | Partial write, pending, padded/direct, and shutdown correctness tests run; official Vision live path passes. | `PERFORMANCE_ONLY`; not run |
| `reality_tls_stream_read_benchmark_1kib` | `tests/unit/reality/tls13/stream_perf_audit.rs`; ignored release PERF-1C benchmark | Outside forward VLESS relay correctness; REALITY stream unit/live tests run. | `PERFORMANCE_ONLY`; not run |
| `transcript_digest_benchmark` | `tests/unit/reality/tls13/transcript.rs`; informational throughput benchmark | Outside forward data-plane correctness. | `PERFORMANCE_ONLY`; not run |
| `routing_decision_benchmark` | `tests/unit/routing/router.rs`; informational routing benchmark | Routing functionality is outside this stage; routing tests still run in the full suite. | `PERFORMANCE_ONLY`; not run |
| 11 `api_external_interop` tests | `tests/api_external_interop.rs`; each says it requires `XRAY_UPSTREAM_BIN` and `GRPCURL_BIN` | Pinned Xray and `/opt/homebrew/bin/grpcurl` are available. Ten API/reflection/stats/routing/logger tests do not cover mandatory forward VLESS behavior and were not run here. `external_xray_cli_handler_list_and_user_lifecycle_with_data_plane` was run with both paths set and passed (1 passed, 0 failed, 11 still ignored). | One API/data-plane lifecycle regression executed; remaining tests out of scope |

The release-only `routing_pick_route_benchmark_100_rules` is behind
`cfg(not(debug_assertions))`, so it is absent from the debug workspace's 16
ignored count. It is also performance-only and was not run. No ignored test
representing unresolved mandatory forward correctness remains.

### Current-binary combined live interoperability matrix

Every row used deterministic local targets. The plain TCP, Vision, and native
UDP rows used REALITY without VLESS Encryption; encrypted rows used the
supported native 1RTT mode. Native and Generic Mux UDP used
`XRAY_CONE_DISABLED=true` where required. `XRAY_CONE_DISABLED` leaves generic
UDP as `command=Udp`/Generic Mux without an XUDP GlobalID. XUDP rows require and
record GlobalID-specific server evidence.

| Data path | Encryption | Transport | Actual runtime path | Evidence category | Result | Artifact |
|---|---|---|---|---|---|---|
| TCP | Plain | REALITY/raw | `flow=""`, `command=Tcp`, routed TCP relay | Pinned Xray 26.9.9 live; fixed local body byte-for-byte matches expected | PASS | `/private/tmp/vless4f3e-live/plain-tcp-exact.log`, `plain-tcp-exact/response.body` |
| Vision TCP | Plain | REALITY/raw + TLS 1.3 target | `xtls-rprx-vision`, `command=Tcp`, Vision Direct relay started | Pinned client live; local TLS 1.3 target; fixed body exact, HTTP 200 | PASS | `/private/tmp/vless4f3e-live/plain-vision-tls-exact.log`, `plain-vision-tls/response.body` |
| Native UDP | Plain | REALITY/raw | `command=Udp`, `VLESS UDP route selected` | Pinned client live; three exact echo datagrams | PASS | `/private/tmp/vless4f3e-live/native-udp-plain-corrected.log` |
| Mux TCP | Plain | REALITY/raw | `command=Mux`, two TCP child routes | Pinned client live; concurrent exact payloads, independent End, cleanup | PASS | `/private/tmp/vless4f3e-live/mux-rerun.log` |
| Generic Mux UDP | Plain | REALITY/raw | `command=Mux`, UDP sessions without GlobalID | Pinned client live; exact datagram boundaries and lifecycle | PASS | `/private/tmp/vless4f3e-live/mux-rerun.log` |
| XUDP | Plain | REALITY/raw | `command=Mux`, XUDP association path with two distinct GlobalIDs | Pinned client live; exact datagrams, survivor, cleanup | PASS | `/private/tmp/vless4f3e-live/mux-rerun.log` |
| TCP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, `command=Tcp`, routed TCP relay | Pinned client live; `/README.md` response matches exactly | PASS | `/private/tmp/vless4f3e-live/encryption-exact.log`, `encryption-exact/curl-native-empty-flow.body` |
| Vision TCP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, Vision flow, `command=Tcp`; encrypted direct remains blocked | Pinned client live; `/README.md` response exact; 20/20 sequential requests | PASS | `/private/tmp/vless4f3e-live/encryption-exact.log`, `encryption-exact/curl-native-vision-seq20.body` |
| Native UDP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, `command=Udp`, native VLESS UDP relay | Pinned client live with cone disabled; three exact echoes | PASS | `/private/tmp/vless4f3e-live/encryption-debug.log` |
| Mux TCP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, `command=Mux`, TCP child relay | Pinned client live; exact payload and child lifecycle | PASS | `/private/tmp/vless4f3e-live/encryption-debug.log` |
| Generic Mux UDP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, generic UDP session, no XUDP GlobalID | Pinned client live with cone disabled; three exact echoes | PASS | `/private/tmp/vless4f3e-live/encryption-debug.log` |
| XUDP | VLESS Encryption 1RTT | REALITY/raw | 1RTT handshake, XUDP association, distinct GlobalIDs | Pinned client live; exact data and association cleanup | PASS | `/private/tmp/vless4f3e-live/encryption-debug.log` |
| TCP | Actual resumed 0RTT | REALITY/raw | First 1RTT issues ticket; second connection accepted on `0-RTT resume` branch | Pinned client live; both `/README.md` bodies exact; server log says `0-RTT resume accepted` | PASS | `/private/tmp/vless4f3e-live/encryption-0rtt-exact.log`, `encryption-0rtt-exact/curl1.body`, `curl2.body` |

The separate plain Vision application SHUT_WR probe is classified above and is
not counted as a passing half-close case. The live rows above prove selected
protocol paths through runtime logs, not merely successful SOCKS echoes.
The captured plain TCP and plain Vision Direct responses match their fixed
local target bodies byte for byte (SHA-256 `f7132188c8d00955e79b5c9463a5b763f64ab48efdc6024106c8b3ef457f2bcd`
and `044e8cb17fa26fd6b90cec528ff3f8c40048d10cdcbcb7d9722a6cf44afd44e9`,
respectively). Encrypted TCP, Vision, and Mux TCP captures match the repository
`README.md` exactly (SHA-256
`ffbf06c4a00e43afe6805b7224a7651ddfe0e7629349a7dcae92eb4a34442fa6`);
both actual 0RTT responses match the same expected file. Existing Mux probes
verify exact bidirectional application payloads for all three Mux UDP/TCP
paths.

### Final validation and cleanup

The inspected `scripts/check-project-consistency.sh` runs format, workspace
check, one complete `cargo test` invocation, and structural/document checks.
This repository is a single-package Cargo workspace, so that one invocation
covers all workspace targets; it is reused below instead of duplicating the
full suite.

| Command | Exit | Result |
|---|---:|---|
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo check --workspace --all-targets` | 0 | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | PASS |
| `bash scripts/check-project-consistency.sh` | 0 | All repository checks PASS; embedded full tests: 42 executables, 2,115 passed, 0 failed, 16 ignored |
| `cargo build --release` | 0 | PASS; `target/release/rust-xray`, SHA-256 above |
| `cargo test --lib vless::` | 0 | 460 passed, 0 failed, 1 ignored |
| Focused Vision half-close + cancellation tests | 0 | 2 passed across two invocations |
| Four focused IPv4/IPv6 large-datagram boundary tests | 0 | 4 passed across four invocations |
| `cargo test --test api_external_interop external_xray_cli_handler_list_and_user_lifecycle_with_data_plane -- --ignored --nocapture` | 0 | 1 passed; the other 11 external API tests remain ignored |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `bash -n` on changed and invoked shell runners | 0 | All nine checked repository and temporary runner scripts passed |
| `python3 /private/tmp/vless4f3e-validation/resource_rebind.py` | 0 | No listeners on 84 recorded TCP ports; rebound all 22 UDP target ports |
| `git diff --check` | 0 | PASS after final documentation edit |

The complete workspace result is six passes above the historical 2,109/0/16
baseline, exactly the two Vision and four native UDP regression cases added in
3E. Ignored count is unchanged. Full test log:
`/private/tmp/vless4f3e-validation-consistency.log`; other retained command
logs are under `/private/tmp/vless4f3e-validation-*.log`.

Live harnesses use tracked child PIDs and EXIT traps; they exited successfully
and logged cleanup of their clients, servers, UDP echo services, local HTTP/TLS
targets, and REALITY target. The Mux probe reported parent/session cleanup for
all six required Mux rows, with exact GlobalID evidence for XUDP. The external
API lifecycle harness passed its listener rebind check. Deterministic native
UDP tests rebind the relay socket after oversize error/cancellation, and the
published XUDP regressions force expiration and rebind association sockets.
No unrelated processes were signaled. The incomplete upstream Vision probe is
also bounded and cleaned its owned processes.

### Changed files and handoff

- `tests/unit/vless/vision.rs`: padded, Direct, padded-to-Direct half-close and
  relay cancellation regressions.
- `tests/unit/vless/udp_relay.rs`: IPv4/IPv6 large datagram boundaries and
  above-host-limit rejection/error/socket cleanup.
- `scripts/live_udp_smoke/run-live-udp-smoke.sh`: focused native-only case,
  forced cone-disabled official client selection, and runtime `command=Udp`
  assertions.
- `scripts/live_reality_smoke/run-live-smoke.sh`: selectable Vision flow live
  case used by the local TLS 1.3 Direct-path check; smoke helper can capture an
  optional exact HTTP response body.
- `scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh` and
  `run-live-vless-encryption-0rtt-smoke.sh`: configurable local HTTP path and
  optional Vision response capture for exact-body checks.
- `docs/compatibility-status.md` and this report: scoped status and verified
  limitations.

Remaining work is VLESS-4F.4 custom Freedom timeout-policy and system counter
scope; VLESS-4F.5 exhaustive supported transport/encryption/0RTT combinations;
VLESS-4F.6 VLESS Reverse/outbound and remaining separately scoped protocol
work. Vision kernel splice/zero-copy remains a separate performance stage.
This closure does not begin 4F.4. **VLESS-4F.3E and VLESS-4F.3 are READY;
VLESS-4F overall remains NOT_READY.**

## VLESS-4F.3D — XUDP Association Lifecycle, Ownership and Concurrency Parity

**Status: READY (2026-12-10).** The pinned XUDP lifecycle was audited at
function level; the stale-initializer race was reproduced and fixed; deterministic
XUDP, parent lifecycle, and adjacent UDP regressions pass; and official-client
plain and encrypted XUDP runs pass with two concurrently active associations.

### Current repository and pinned artifacts

- Branch: `experiment`.
- HEAD remains `979176742da0b1c62c703ef022247b6fa6178c6c`; it is still aligned
  with `origin/experiment`. No reset, rebase, commit, or push was performed.
- The pre-existing VLESS-4F.3C worktree edits were preserved. This section
  records the combined worktree state and identifies the additional 3D changes
  below.
- Pinned upstream is Xray-core 26.9.9 at
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`. The locally available source is
  `/private/tmp/vless4f3c3/Xray-core-26.9.9`; its archive is
  `/private/tmp/vless4f3c3/xray-core-v26.9.9.tar.gz`, SHA-256
  `efb871a981690688191433a76beef7afdab6750d53cc1775cf8e9e995730ef22`.
- The unmodified official client is
  `/private/tmp/vless4f3c3/xray-52a412d9`, version
  `Xray 26.9.9 ... 52a412d (go1.27.1 darwin/arm64)`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Source links below are pinned to the same commit, including
  [`common/mux/server.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/server.go),
  [`common/mux/session.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/session.go),
  [`common/mux/frame.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/frame.go),
  [`common/mux/reader.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/reader.go),
  [`common/mux/writer.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/writer.go),
  and [`common/xudp/xudp.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/xudp/xudp.go).

### Function-level parity matrix

| Upstream function | Rust function(s) | Observable behavior | Classification | Regression evidence |
|---|---|---|---|---|
| `common/mux/frame.go::FrameMetadata.UnmarshalFromBuffer`; `common/mux/server.go::handleStatusNew` | `src/mux/parser.rs::parse_xudp_global_id`; `src/mux/session.rs::handle_client_frame` | A New UDP frame carries the first eight trailing metadata bytes as GlobalID only with OptionData. All-zero ID is ignored by the Xray manager; Rust treats it as ordinary Generic UDP. | FUNCTIONAL_PARITY | `mux_parser_reads_xudp_global_id_on_new_udp`, zero/truncated/trailing-ID parser tests, and live server logs show two distinct IDs. |
| `common/xudp/xudp.go::GetGlobalID` | Rust has no XUDP client ID generator; server-side parse is `parse_xudp_global_id` | Xray derives an eight-byte BLAKE3 ID from the inbound UDP source string when cone mode and an eligible inbound are active. Rust consumes the resulting ID. | PARTIAL | The pinned source establishes ID derivation; official-client runs prove IDs arrive and remain distinct. Rust does not claim Xray client-side ID generation. |
| `common/mux/server.go::handleStatusNew` | `src/mux/session.rs::handle_client_frame`; `src/mux/xudp.rs::XudpManager::handle_new_with_owner` | First New atomically inserts one association. An existing Initializing ID is ignored. A later New reattaches the existing outbound association, sends End to the old parent-local session, and rebuilds only when the old outbound is broken. | FUNCTIONAL_PARITY | `xudp_first_global_id_creates_one_association`, `xudp_initializing_collision_does_not_duplicate_association`, `xudp_same_global_id_reuse_does_not_create_second_association`, `xudp_broken_association_recreate_dispatches_twice`, `xudp_late_response_after_reattach_uses_current_parent_mux_id`, plus live XUDP. |
| `common/mux/session.go::Session.Close` and `common/mux/session.go::XUDP` | `XudpManager::detach_owned`; `XudpMuxSessions::drop`; parent cleanup in `src/mux/session.rs` | Closing a parent-local XUDP session detaches it while retaining the GlobalID association for reconnect. The association receives a one-minute expiration deadline. | FUNCTIONAL_PARITY | `xudp_parent_eof_detaches_and_expiry_releases_socket`, `xudp_parent_cancellation_detaches_and_expiry_releases_socket`, and `xudp_reattach_before_expiry_restores_active`. |
| `common/mux/server.go::handleStatusKeep`; `common/mux/reader.go::PacketReader.ReadMultiBuffer`; `common/buf/copy.go::Copy` | `handle_client_frame`; `XudpManager::handle_keep_owned`; `src/mux/parser.rs` | Keep without OptionData has no payload. Present empty payload is not sent as an empty UDP datagram. A failed current-owner write closes only that XUDP session, marks it Expiring, and queues End. | FUNCTIONAL_PARITY | `xudp_keep_absent_and_present_empty_preserve_frame_boundary_without_forwarding`, `xudp_keep_send_failure_expires_only_its_association`; red runs are in `before/option-data.log`, `before/present-empty.log`, and the keep-failure artifact below. |
| `common/mux/session.go::init` XUDP sweeper | `XudpManager::sweep_expired`; `remove_association_if_expired`; `abort_association_tasks` | Detached entries expire after 60 seconds and a 60-second periodic sweep removes them. Rust checks the deadline and map object identity before removal, then aborts and joins workers so the outbound socket drops. | FUNCTIONAL_PARITY | `xudp_detach_marks_expiring_and_sweep_removes`, `xudp_stale_expiry_candidate_cannot_remove_reactivated_association`, `xudp_stale_sweeper_candidate_cannot_remove_replacement_global_id`, and socket-rebind checks. |
| `common/mux/server.go::handle` and `common/mux/writer.go::NewResponseWriter` / `writeMetaWithFrame` | `start_association_workers`; `mux_xudp_response_actions`; response dequeue in `src/mux/session.rs` | A response carries its destination metadata and datagram boundary to the currently attached parent. Rust tags the queued response with GlobalID and owner token, then checks the token again before writing. | FUNCTIONAL_PARITY | `xudp_late_response_after_reattach_uses_current_parent_mux_id` queues a response before transfer and verifies stale delivery is rejected; live exact-echo checks pass. |
| `common/mux/server.go::monitor`; `common/mux/session.go::SessionManager::CloseIfNoSessionAndIdle` | `active_mux_session_count`; `XudpMuxSessions::active_session_count`; parent idle monitor in `src/mux/session.rs` | Parent-owned active or initializing XUDP sessions count toward the existing 60-second sampled parent idle policy. Detached or transferred associations do not keep the former parent alive. | FUNCTIONAL_PARITY | `active_tcp_generic_udp_or_xudp_session_prevents_idle_close`, `xudp_reassociation_removes_old_parent_from_idle_session_count`, and the mixed TCP/Generic UDP/XUDP parent regression. |
| `common/mux/reader.go::PacketReader.ReadMultiBuffer` | `XUDP_MAX_PACKET_LEN`; `handle_new_with_owner`; `handle_keep_owned` | The Xray server accepts packet bodies up to 8192 bytes and rejects larger bodies. Rust uses the same server bound. Xray's client writer separately skips bodies above 7526 bytes (`length + 666 > 8192`). | EXACT_PARITY for the server receive bound; client-emitter parity is not claimed | `xudp_server_accepts_packet_at_server_capacity`, `xudp_server_rejects_packet_larger_than_server_capacity`, and `xudp_packet_size_semantics_document_upstream_client_and_server_bounds`. |
| `common/xudp/xudp.go::PacketWriter.WriteMultiBuffer` and `PacketReader.ReadMultiBuffer` | Rust server parser, bounded `Bytes` queues, `RoutedUdpAssociation` | Xray's client skips zero-length source buffers; its reader yields only nonempty packets. Rust preserves OptionData presence and frame boundaries, forwards nonempty datagrams through bounded per-association queues, and retains `Bytes` payload ownership. | FUNCTIONAL_PARITY | `xudp_keep_absent_and_present_empty_preserve_frame_boundary_without_forwarding`, multiple downstream datagrams, packet-size tests, and the live exact-payload probes. |
| Xray client `ClientManager::Dispatch` / `ClientWorker::monitor`; `GetGlobalID` | No test harness operation forces one SOCKS UDP source onto a replacement client parent | The source permits reuse when a New with the same ID reaches a new parent, but the stock SOCKS probe offers no control to reissue an in-flight source through a newly selected ClientWorker. | UNVERIFIED for that exact official-client sequence | Same-ID cross-parent behavior is verified by deterministic Rust runtime tests; official-client runs cover concurrent distinct IDs and cleanup, not same-ID parent migration. |

### Association state machine and lifecycle

The upstream states are `Initializing`, `Active`, and `Expiring`. `Expiring`
is the detached-but-retained state; upstream has no fourth detached enum. Rust
uses the same states, with an explicit pending owner during initialization and
an attached owner while Active:

```text
Absent --New--> Initializing[pending owner] --success--> Active[attached owner]
                      | collision while Initializing: ignore New
                      | current-owner failure: remove GlobalID, stop workers
                      | current-owner EOF/cancel: Expiring
Active --New, same GlobalID--> End old parent; Initializing[new owner] --> Active
Active --End/parent EOF/cancel--> Expiring[deadline = now + 60s]
Active --current-owner Keep send failure--> End; Expiring[deadline = now + 60s]
Expiring --New before sweep removal--> Initializing[same association/outbound] --> Active
Expiring --deadline reached and sweep--> removed; workers joined; socket dropped
Expiring --deadline reached and sweep--> Absent --later New--> fresh association
```

On reattach before expiration, the routed UDP socket and worker set remain with
the GlobalID. A healthy association receives the New packet through its
existing outbound pipe; if that outbound is broken, Rust rebuilds it. The
new owner becomes Active and the deadline is cleared. A reattach after removal
dispatches a new route and creates a fresh socket.

The default expiration and sweep interval are both 60 seconds, matching
`Session.Close` setting `Expire = now + time.Minute` and the Xray sweeper's
`time.Sleep(time.Minute)`. Xray removes only when `now.After(Expire)`; Rust
removes when its monotonic `Instant` reaches the deadline. The periodic sweep
means removal occurs at or after the 60-second grace and can occur up to one
sweep interval after the deadline. Attached activity does not refresh an
expiration deadline because an Active association has no deadline; detaching
starts one, and successful reattach clears it. Tests force the deadline using
test-only controlled time helpers and do not wait for production timeouts.
Xray sleeps a full minute before its first sweep; Rust's Tokio interval has an
immediate first tick and then uses the configured minute cadence. Since a new
detach is not eligible until its own 60-second deadline, that first scan cannot
remove a newly detached association.

### Ownership, concurrency, and stale-event findings

The global Rust map is protected by one async mutex. New-association map
insertion and same-ID lookup are atomic; the `Initializing` check happens while
the map entry and its state are protected. Different IDs share only that brief
map operation; route selection, socket creation, send, and receive do not run
under the global map lock. Lock order is map then association state; no path
acquires the map while holding association state.

Each parent attachment gets a process-unique owner token separate from both
GlobalID and parent-local `mux_id`. Keep, detach, parent EOF/cancellation,
response events, and parent idle counting validate this owner. An old parent
can remain alive after transfer, but it no longer counts as having an active
XUDP session; its Keep and cleanup cannot affect the new owner. A response
queued before transfer carries the old token and is rejected at dequeue if the
association has since moved.

The stale-initializer race was found during this audit. Before correction, an
initializer could be detached while awaiting outbound setup, a replacement
could claim the same GlobalID, and the older failed initializer could rebuild
shared outbound state and remove the replacement's cache entry. The red
reproduction `/private/tmp/vless4f3d-before-stale-initializer.log` failed with
`association_count` equal to 0 instead of 1 (exit 101). The correction adds an
association-local initialization mutex, rechecks pending ownership before an
outbound rebuild, and removes a failed entry only when the same association is
still Initializing under that failing owner's token. The matching test now
passes in `/private/tmp/vless4f3d-after-stale-initializer.log` (exit 0).

The per-association initializer mutex can remain held while routing or opening
that association's outbound, but the global map and state locks are not held
across network I/O. `forward_packet` waits for a bounded channel permit before
checking ownership and enqueueing. The response worker holds the short-lived
state lock only while constructing a frame and using nonblocking `try_send`;
the parent performs a fresh owner check before writing. Different GlobalIDs
continue independently.

The same-ID concurrent-create regression starts two New operations at a
barrier. It verifies one GlobalID entry and one routed dispatch. The distinct-ID
test starts 12 associations together and verifies 12 entries and 12 routed
dispatches. A separate stale-sweeper regression replaces a removed map entry
with the same GlobalID and proves an old sweep candidate cannot remove the
replacement (`Arc::ptr_eq` identity validation).

### Parent lifecycle interaction

The previously completed 60-second sampled parent monitor remains in place.
`active_mux_session_count` samples TCP, Generic UDP, and only XUDP attachments
whose owner token still belongs to this parent. A pending XUDP owner counts
while setup is in progress. A detached GlobalID does not keep its old parent
alive, and transfer to a second parent removes the first parent's XUDP count.

Normal EOF and End cleanup await the token-checked detach before removing the
parent-local entry. If the parent task is cancelled, `XudpMuxSessions::drop`
schedules the same detach; its fallback list is consumed by the manager sweep
if no Tokio handle is available at drop time. In both paths the global
association remains Expiring for reconnection until final sweep. It does not
close the routed socket at parent EOF. Final expiration removes the global map
entry, aborts and joins uplink/downlink/response tasks, and drops the socket.

The existing live runner verifies parent cleanup after client termination.
Final global expiration is verified deterministically rather than by keeping a
live server open for the production minute: the EOF and cancellation tests
capture the association's local socket address, force the controlled deadline,
sweep it, and bind that same local address again successfully.

### Datagram semantics

- The first New packet's destination selects the routed association. Keep may
  omit a destination or carry a per-packet override; Rust forwards the override
  with that datagram and returns the actual response destination in UDP frame
  metadata, matching the upstream packet pipe.
- Each Mux UDP packet frame remains one datagram. The shared Mux reader handles
  partial writes/reads and multiple coalesced frames; the XUDP tests exercise
  multiple packets on one GlobalID, and shared reader regressions cover
  fragmented and coalesced Mux frames.
- Xray's server `PacketReader` accepts up to 8192 payload bytes. Its XUDP client
  writer emits only nonempty payloads up to 7526 bytes because of its framing
  overhead. Rust retains the server's 8192-byte receive limit and rejects
  larger bodies before dispatch.
- Missing OptionData and a present empty UDP body remain distinct in parsed
  frames. Upstream's pipe copy does not send an empty MultiBuffer as a UDP
  packet; Rust skips the empty payload while retaining the consumed frame
  boundary. The official SOCKS client did not round-trip an empty UDP datagram,
  so empty-packet parity is backed by the deterministic regression, not live
  client evidence.
- Per-association uplink and downlink queues are bounded at 64 packets. A single
  uplink worker preserves send order; the response worker preserves receive
  order into the single parent writer queue. Payloads remain `Bytes`; no
  unnecessary payload copy was introduced. Stats are recorded once after
  successful uplink send and once after response queueing.

### Discrepancies and corrections

1. **Stale parent ownership:** modeling the earlier ID-only detach allowed an
   old parent with a reused mux ID to expire the replacement. The approved red
   reproduction is `/private/tmp/vless4f3d/before/stale-owner-approved.log`
   (exit 101; observed `Some(Expiring)` instead of `Some(Active)`). Owner-token
   checks now reject the old detach and Keep; the final Mux suite passes the
   regression.
2. **Cancellation cleanup:** with parent Drop cleanup temporarily disabled,
   `xudp_parent_cancellation_detaches_and_expiry_releases_socket` timed out
   waiting for Expiring in `/private/tmp/vless4f3d/before/parent-cancel.log`
   (exit 101). The Drop path now schedules token-checked detaches; the
   cancellation regression passes and verifies final socket release.
3. **OptionData and empty body:** temporary unconditional Keep forwarding made
   absent OptionData and present empty-body regressions fail in
   `/private/tmp/vless4f3d/before/option-data.log` and
   `/private/tmp/vless4f3d/before/present-empty.log` (exit 101). The parent now
   forwards only when OptionData is present, and the association ignores the
   empty body as the upstream pipe does.
4. **Stale initializer cleanup:** described above; before/after logs are
   `/private/tmp/vless4f3d-before-stale-initializer.log` and
   `/private/tmp/vless4f3d-after-stale-initializer.log` (101 -> 0).
5. **Old-parent close on reattach:** pinned `handleStatusNew` calls
   `x.Mux.Close(false)`, whose response writer emits End on the old parent.
   The added assertion failed before the fix because the old parent received no
   End (`/private/tmp/vless4f3d-before-reconnect-end.log`, exit 101). Rust now
   queues a terminal End for the replaced parent attachment; the same regression
   passes in `/private/tmp/vless4f3d-after-reconnect-end.log` (exit 0), while
   stale UDP response events are still rejected.
6. **Keep send failure isolation:** pinned `handleStatusKeep` closes a session
   after a pipe write error. Before correction, the new deterministic regression
   observed the failed GlobalID remain Active instead of Expiring
   (`/private/tmp/vless4f3d-before-keep-failure.log`, exit 101). Rust now
   detaches only that owner, queues End, and leaves a second GlobalID Active;
   the after result is `/private/tmp/vless4f3d-after-keep-failure.log` (exit 0).

### Official-client live evidence

The targeted run used the pinned official client and the newly built release:

```bash
XRAY_BIN=/private/tmp/vless4f3c3/xray-52a412d9 \
RUST_XRAY_BIN=/Users/iphizic/code/rust-xray/target/release/rust-xray \
SMOKE_WORK_DIR=/private/tmp/vless4f3d/live-xudp-final \
SMOKE_SKIP_BUILD=1 SMOKE_ONLY_CASE=xudp \
bash scripts/live_mux_smoke/run-live-mux-smoke.sh
```

Exit 0. Both plain VLESS over REALITY and encrypted VLESS over REALITY used
XUDP packet encoding. For each case, the two synchronized UDP workers sent
three variable-length datagrams each over two distinct GlobalIDs under one
parent; the probe verified exact echo bytes and boundaries. It then ended one
association, verified the other still relayed a survivor datagram, and checked
parent cleanup. Runtime logs correlated mux IDs 1 and 2, distinct GlobalIDs,
and `xudp association active`. Target receive lengths were `[1, 17, 128]` and
`[3, 33, 255, 26]`; payload contents were not logged. The stock client did not
return an empty-datagram echo in either mode, which is recorded as a client
limitation rather than a passing live empty-datagram check.

The stock client probe does not expose a way to move one in-flight SOCKS UDP
source through a replacement ClientWorker/parent. The pinned source derives
GlobalID from `inbound.Source.String()` and its client manager assigns new
sessions to available workers; it does not offer a probe command to force this
same-source parent transition. Same-ID cross-parent reuse is therefore
demonstrated by deterministic Rust runtime regressions, including
`xudp_cross_parent_reattach_reuses_association`,
`xudp_stale_parent_owner_cannot_detach_or_send_on_reused_mux_id`,
`xudp_late_response_after_reattach_uses_current_parent_mux_id`, and
`xudp_stale_initializer_cannot_remove_reconnected_owner`. This runtime
evidence is not represented as official-client reconnection evidence.

### Validation and artifacts

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib mux::xudp::tests` | 0 | 39 passed, 0 failed, 0 ignored |
| `cargo test --lib mux::` | 0 | 143 passed, 0 failed, 1 ignored |
| `cargo test --lib mux::session::tests` | 0 | 5 passed, 0 failed, 0 ignored |
| `cargo test --lib mux::packet_udp::tests` | 0 | 29 passed, 0 failed, 0 ignored |
| `cargo test --lib vless::udp_relay` | 0 | 16 passed, 0 failed, 0 ignored |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `cargo fmt --all -- --check` | 0 | Passed |
| `cargo check --workspace --all-targets` | 0 | Passed without warnings |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | Passed |
| `bash scripts/check-project-consistency.sh` | 0 | All repository checks passed; its single full test run is below |
| Full workspace test summaries from consistency | 0 | 2109 passed, 0 failed, 16 ignored across 42 test executables |
| `cargo build --release` | 0 | Built the release binary below |
| Official Xray 26.9.9 plain/encrypted XUDP live run | 0 | Both concurrent XUDP cases passed |
| `bash -n scripts/live_mux_smoke/run-live-mux-smoke.sh` | 0 | Passed |
| Python AST parse of `scripts/live_mux_smoke/mux-probe.py` | 0 | Passed |
| `git diff --check` | 0 | Passed after report edit |

Compared with the supplied published baseline, the workspace has 12 additional
passing tests and the same 16 ignored tests. The Mux filter is 12 tests above
the supplied 131/0/1 result; nine were already present in the preserved 3C
worktree, and this stage adds stale-initializer, same-ID concurrency, and
current-owner Keep-failure regressions. No new test was ignored and no failure
was converted to a skip.

Primary artifacts:

- Before/after stale initializer logs:
  `/private/tmp/vless4f3d-before-stale-initializer.log`,
  `/private/tmp/vless4f3d-after-stale-initializer.log`.
- Before/after reconnect End and Keep-failure logs:
  `/private/tmp/vless4f3d-before-reconnect-end.log`,
  `/private/tmp/vless4f3d-after-reconnect-end.log`,
  `/private/tmp/vless4f3d-before-keep-failure.log`,
  `/private/tmp/vless4f3d-after-keep-failure.log`.
- Approved stale-owner red result and prior red regressions:
  `/private/tmp/vless4f3d/before/stale-owner-approved.log`,
  `/private/tmp/vless4f3d/before/parent-cancel.log`,
  `/private/tmp/vless4f3d/before/option-data.log`,
  `/private/tmp/vless4f3d/before/present-empty.log`.
- Final live runner output: `/private/tmp/vless4f3d-live-xudp-final.log`.
  Per-case client, server, probe, and loopback target logs/configs are in
  `/private/tmp/vless4f3d/live-xudp-final/`.
- Final validation logs are `/private/tmp/vless4f3d-mux-tests-final.log`,
  `/private/tmp/vless4f3d-xudp-tests-final.log`,
  `/private/tmp/vless4f3d-parent-idle-tests-final.log`,
  `/private/tmp/vless4f3d-generic-udp-tests-final.log`,
  `/private/tmp/vless4f3d-native-udp-tests-final.log`,
  `/private/tmp/vless4f3d-harness-tests-final.log`,
  `/private/tmp/vless4f3d-project-consistency-final.log`,
  `/private/tmp/vless4f3d-cargo-check-final.log`,
  `/private/tmp/vless4f3d-clippy-final.log`, and
  `/private/tmp/vless4f3d-release-build.log`.
- Release artifact:
  `/Users/iphizic/code/rust-xray/target/release/rust-xray`, SHA-256
  `cfcab8eb52730131eee06120b065a1e432f5eb4a3c48fda1ad5baf6dfaff6271`.
- Client artifact and SHA-256 are listed in the pinned artifacts section.

The live runner stopped its tracked client, server, UDP probes, echo targets,
and REALITY target on exit. Post-run inspection found no remaining client,
server, or probe child and no open UDP sockets on the four reported echo-target
ports. Deterministic EOF/cancellation tests also rebound the exact outbound
UDP address after final association expiration.

### Changed files and remaining limits

3D-specific edits are in `src/mux/xudp.rs`, `src/mux/session.rs`,
`src/mux/state.rs`, `src/mux/routed_udp.rs`, `tests/unit/mux/xudp.rs`,
`tests/unit/mux/tcp.rs`,
`scripts/live_mux_smoke/mux-probe.py`,
`scripts/live_mux_smoke/run-live-mux-smoke.sh`,
`docs/development/mux-xudp.md`, and this report. Existing uncommitted 3C work
in the parent monitor, Generic UDP, Mux TCP, earlier smoke scripts, and their
tests was preserved; the worktree remains uncommitted.

The only live interoperability gap is forcing the stock client to reconnect
one same-source GlobalID onto a new parent. The pinned source behavior and
deterministic Rust regressions cover that transition. The client also does not
round-trip an empty UDP datagram; Rust's upstream-compatible empty behavior is
covered deterministically. No in-scope correctness defect or mandatory
validation remained at the VLESS-4F.3D checkpoint; VLESS-4F.3E is closed in
the later section of this report.

## VLESS-4F.4A — Freedom Policy and Timeout Parity

**Status: READY (2026-12-11).** This stage compared policy resolution and
Freedom activity timers against the pinned Xray source, fixed the demonstrated
forward-path discrepancies, added deterministic red/green regressions, and
validated representative plain, encrypted, Native UDP, Generic Mux UDP, TCP,
and Vision flows. It does not close VLESS-4F.4 overall.

### Repository and pinned artifacts

- Branch: `experiment`.
- Initial local HEAD: `71580426ab6e7bda9e93c331bc18eb69fe175a57`.
- Published `origin/experiment` at start and finish:
  `71580426ab6e7bda9e93c331bc18eb69fe175a57`; initial divergence was `0 0`.
- Final local HEAD is unchanged. No reset, rebase, commit, or push was done.
- Initial worktree already contained uncommitted VLESS-4F.3E closure changes
  (including its documentation, harness corrections, and UDP/Vision regressions).
  Those changes were retained. This stage leaves the combined prior-stage and
  4A work uncommitted. Final `git status --short --branch` remains on
  `experiment...origin/experiment` with the files listed below.
- Pinned Xray source: `/private/tmp/xray-52a412d9`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`, version 26.9.9.
- Official client: `/private/tmp/xray-26.9.9-official/xray`, Xray 26.9.9,
  SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- The release binary was rebuilt after production changes at
  `target/release/rust-xray`, SHA-256
  `f07b49eb4b07b0c7db127b62f5c0a852d3c0a6638fe8317331dc5b01111ad1fa`.

The upstream functions compared include
[`features/policy/policy.go::SessionDefault`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/features/policy/policy.go),
[`features/policy/default.go::DefaultManager.ForLevel`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/features/policy/default.go),
[`app/policy/manager.go::New` and `ForLevel`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/policy/manager.go),
[`infra/conf/policy.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/infra/conf/policy.go),
[`infra/conf/freedom.go::FreedomConfig.Build`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/infra/conf/freedom.go),
[`proxy/vless/inbound/inbound.go::Process`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go),
[`proxy/vless/outbound/outbound.go::Handler.Process`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/outbound/outbound.go),
[`app/dispatcher/default.go::WrapLink` and `DispatchLink`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/dispatcher/default.go),
[`proxy/freedom/freedom.go::Handler.policy`, `Process`, `requestDone`, and `responseDone`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/freedom/freedom.go),
[`common/signal/timer.go::ActivityTimer.SetTimeout`, `Update`, and `check`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/signal/timer.go),
[`common/task/periodic.go::Start` and `checkedExecute`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/task/periodic.go),
[`common/task/task.go::Run`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/task/task.go),
[`common/mux/server.go::handleStatusNew`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/server.go),
[`common/mux/session.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/session.go),
and [`proxy/blackhole/blackhole.go::Handler.Process`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/blackhole/blackhole.go).

### Resolved policy semantics and flow

`SessionDefault` is Handshake 60 seconds, ConnectionIdle 300 seconds, and
UplinkOnly/DownlinkOnly one second. With no configured `app/policy`,
`DefaultManager.ForLevel(1)` changes only ConnectionIdle to 600 seconds; other
levels use `SessionDefault`. With an `app/policy` instance, every explicit
level starts from `SessionDefault`, omitted fields retain those values, and an
unconfigured level also returns `SessionDefault` (including level 1). The
pointer-based upstream config preserves omitted fields separately from
explicit zero. Rust now preserves explicit zero for all four fields.

The accepted forwarding timeout source is the **selected Freedom outbound's**
`settings.userLevel`. An omitted Freedom `userLevel` is 0. The authenticated
VLESS account's level is carried through authentication and dynamic
HandlerService updates, but upstream uses it for per-user stats policy; it does
not replace Freedom's outbound level for `Handler.policy()`. Policy level 0
still controls the VLESS pre-auth Handshake and relevant fallback paths. This
distinction applies equally to encrypted and unencrypted VLESS because both
reach the shared authenticated forwarding path after decrypt/transport setup.

Rust resolution is now:

```text
raw policy.levels
  -> PolicyLevel's handshake/connIdle/uplinkOnly/downlinkOnly values
  -> VlessInboundPolicy::from_xray_config / from_policy_config_level_zero
  -> authenticated VLESS context (or runtime StatsState fallback)
  -> route selection and selected outbound tag
  -> RuntimeOutboundManager::freedom_user_level(tag)
  -> Some(Freedom userLevel): VlessInboundPolicy::freedom_timeouts_for_level(userLevel)
  -> direct or routed Freedom relay, Native UDP options, Mux child, or routed UDP association
  -> non-Freedom route: no Freedom TCP timeout is injected; protocol-specific policy owns it
```

Timer activity follows upstream's sampled ActivityTimer model, not a sliding
deadline reset on every packet. An activity bit is consumed at each period. A
quiet sampled window expires the relevant operation; any traffic in the window
buys another full window. On ordinary TCP/Vision request EOF, the remaining
downlink timer becomes DownlinkOnly. On response EOF, the remaining uplink
timer becomes UplinkOnly. A configured zero timeout closes immediately.
Cancellation drops the relay futures and owned socket/stream; no detached
timer task owns a relay resource.

Native UDP on a direct or routed Freedom outbound uses connIdle while both
sides are live, DownlinkOnly after client uplink EOF, and UplinkOnly after the
outbound downlink ends. A routed non-Freedom UDP association retains its
existing relay defaults; its outbound-specific user-level policy is outside
this Freedom stage. The prior
`RUST_XRAY_VLESS_UDP_DOWNLINK_GRACE_MS` override remains compatible when the
selected policy omits `downlinkOnly`; an explicit config value, including
zero, wins. Invalid or zero legacy environment values retain the prior fallback
behavior. Blackhole UDP uses its independent randomized 30–90 second inactivity
window, sampled across uplink EOF. Generic Mux UDP uses the selected routed
Freedom ConnectionIdle. Mux TCP uses the routed Freedom ConnectionIdle and its
Mux End closes the child. XUDP uses ConnectionIdle for the active routed
outbound; detached GlobalID grace remains 60 seconds and independent of
connIdle. The Mux parent retains its separate sampled 60-second monitor.

### Function-level parity matrix

| Upstream file/function | Rust file/function | Policy source | Observable behavior | Classification | Regression evidence |
|---|---|---|---|---|---|
| `features/policy/policy.go::SessionDefault`; `features/policy/default.go::ForLevel` | `src/vless/policy.rs::VlessTimeoutPolicy::defaults_for_level` | Default manager | 60s handshake, 300s idle, 1s directional; default level 1 is 600s idle | EXACT_PARITY | `default_handshake_timeout_matches_xray_sixty_seconds`; `connection_idle_timeout_uses_the_resolved_level` |
| `app/policy/manager.go::New`, `ForLevel`; `infra/conf/policy.go` | `VlessInboundPolicy::from_policy_config_level_zero`, `timeouts_for_level`; raw `PolicyLevel` helpers | Explicit policy entries | Explicit/partial levels inherit SessionDefault; missing levels use SessionDefault; zero is distinct from missing | EXACT_PARITY | `policy_level_defaults_and_partial_overrides_match_xray`; `explicit_level_one_inherits_session_default_before_partial_override`; `explicit_zero_timeouts_are_preserved` |
| `proxy/vless/inbound/inbound.go::Process`; `app/dispatcher/default.go::WrapLink` | `read_vless_request_with_policy`; `VlessInboundPolicy::handshake_timeout`; auth context | Inbound level 0 before authentication; authenticated level for account stats | 60s/configured handshake; account level is not used as Freedom timeout | FUNCTIONAL_PARITY | handshake policy tests; configured user level propagation tests |
| `proxy/freedom/freedom.go::Handler.policy` | `encode_outbound_from_startup`, `RuntimeOutboundManager::freedom_user_level` | Selected outbound `settings.userLevel`, omitted => 0 | Timeout policy follows outbound config, not VLESS account level | FUNCTIONAL_PARITY | startup/dynamic manager tests; Native UDP and Mux routed-level red/green regressions |
| `proxy/freedom/freedom.go::Process`, `requestDone`, `responseDone` | `src/outbound/freedom.rs::relay_tcp_bidirectional_with_timeouts`; VLESS prepared relay | Selected Freedom level; direct or selected Freedom route only | Sampled idle timeout; direction EOF changes to the corresponding one-direction timeout; both tasks cancel on timeout | FUNCTIONAL_PARITY | sampled idle, direction timeout, initial payload, half-close, cancellation; non-Freedom route regression |
| REALITY accepted relay around `Handler.Process` | `src/reality/tls13/stream.rs::relay_split_bidirectional_with_overflow_alert_and_timeouts` | Same selected Freedom level; non-Freedom keeps untimed relay wrapper | Same sampled and directional policy for Freedom; overflow alert and Vision half-close behavior retained | FUNCTIONAL_PARITY | `split_reality_relay_applies_idle_policy_and_drops_pending_io`; Vision tests; live Vision idle case |
| `proxy/freedom/freedom.go::Handler.policy`, request/response copy | `src/vless/udp_session.rs::VlessUdpRelayOptions`; `src/vless/udp_relay.rs::relay_vless_udp_split_inner` | Direct or selected Freedom level; legacy env only when downlinkOnly omitted | Native connIdle and directional windows, with bounded datagrams and cancellation-safe ownership | FUNCTIONAL_PARITY | Native short-idle, activity, directional and socket-release tests; live Native UDP |
| `proxy/vless/outbound/outbound.go::Handler.Process` | `src/vless/outbound.rs::connect_vless_outbound_tcp`; `VlessOutboundUdpAssociation` | Upstream VLESS outbound uses its authenticated request user's level | Rust does not inject Freedom's timeout into routed VLESS streams; VLESS outbound's own policy parity remains unimplemented/out of scope | PARTIAL | `non_freedom_routed_outbound_does_not_receive_a_freedom_timeout`; `routed_non_freedom_tcp_relay_does_not_apply_freedom_idle_timeout` |
| `proxy/blackhole/blackhole.go::Handler.Process` | `random_blackhole_inactivity_timeout`; UDP relay's shared sampled future | Independent random 30–90s | Randomized inactivity survives EOF without resetting the sampled window | FUNCTIONAL_PARITY | randomized-range and EOF sampled-window red/green tests |
| `common/mux/server.go::handleStatusNew`; Freedom `Handler.Process` | `src/mux/tcp_substreams.rs::handle_mux_tcp_command`, child idle monitor | Selected routed Freedom level | Each child receives its outbound's ConnectionIdle; Mux End ends child | FUNCTIONAL_PARITY | `mux_tcp_child_uses_resolved_freedom_idle_timeout`; Mux TCP suite; live ordinary Mux path coverage |
| Freedom UDP dispatch from `common/mux/server.go::handleStatusNew` | `src/mux/routed_udp.rs::RoutedUdpAssociation::connect`; `src/mux/packet_udp.rs::initialize_udp_session` | Selected routed Freedom level | Generic association uses routed ConnectionIdle and sampled uplink/downlink activity | FUNCTIONAL_PARITY | routed-level regression; Mux idle/activity tests; live `command=Mux` |
| Mux XUDP dispatch; `proxy/freedom/freedom.go::Process`; `common/mux/session.go` | `RoutedUdpAssociation::connect`; `XudpManager::create_routed_outbound`, `start_xudp_idle_monitor`, detach/sweep | Selected Freedom level for active route; separate XUDP detached grace | Active route expires at connIdle; attachment and 60s GlobalID grace remain independent | FUNCTIONAL_PARITY | XUDP route timeout/global grace test and lifecycle suite; live XUDP lifecycle from 4F.3D remains intact |
| `common/signal/timer.go::SetTimeout`, `check`; `common/task/periodic.go::Start` | TCP, REALITY and UDP relay sampled activity loops | Current direction's timeout | One activity sample is consumed per full period; direction transition starts a fresh window | FUNCTIONAL_PARITY | paused-time activity and directional transition tests; live measured sampled expiry |
| `common/task/task.go::Run`; connection cancellation from `ActivityTimer.finish` | Relay future cancellation, session worker cleanup, socket Drop | Effective timer or parent cancellation | Timeout/error cancels sibling I/O and releases owned resources | FUNCTIONAL_PARITY | deterministic cancellation/rebind tests; Mux/XUDP lifecycle tests |

### Discrepancies, corrections, and red/green evidence

1. **Native UDP ignored configured Freedom timeout fields.** Before correction,
   the deterministic `native_udp_uses_the_resolved_freedom_connection_idle_timeout`
   test failed because custom `connIdle` did not terminate the association
   (`/private/tmp/vless4f4a-before-native-policy.log`, exit 101). It passes with
   the selected Freedom policy (`/private/tmp/vless4f4a-after-native-policy.log`,
   exit 0). Native UDP now carries connIdle/uplinkOnly/downlinkOnly into its
   relay options.
2. **Inbound level 0 incorrectly constrained Freedom outbound policy.** A
   before run of `freedom_runtime_uses_outbound_user_level_not_inbound_level_zero`
   selected 2 seconds instead of the routed outbound's 5 seconds
   (`/private/tmp/vless4f4a-before-outbound-level.log`, exit 101); after, the
   direct resolution regression passes (`/private/tmp/vless4f4a-after-outbound-level.log`,
   exit 0). A routed Generic Mux UDP test independently reproduced the same
   defect: it selected level 0's 1 second instead of Freedom level 9's 2
   seconds (`/private/tmp/vless4f4a-before-mux-outbound-level.log`, exit 101),
   then passed with the selected outbound level
   (`/private/tmp/vless4f4a-after-mux-outbound-level.log`, exit 0).
3. **Freedom `settings.userLevel` was discarded by the Rust outbound config
   bridge.** The Freedom protobuf now retains it; startup and dynamic outbound
   regressions verify the encoded and decoded value. Dynamic VLESS users keep
   their configured account level in the HandlerService proto, but that level
   remains distinct from Freedom's timeout selection. Before, the startup
   regression decoded level 0 instead of configured level 7
   (`/private/tmp/vless4f4a-before-freedom-user-level-bridge.log`, exit 101);
   after, the configured value is present (`/private/tmp/vless4f4a-after-freedom-user-level-bridge.log`,
   exit 0).
4. **Native UDP's legacy downlink environment override had no config-aware
   precedence and directional policy was incomplete.** It now applies only
   when selected `downlinkOnly` is omitted; explicit zero and nonzero config
   win. Before, the explicit-zero regression resolved the environment value
   700ms (`/private/tmp/vless4f4a-before-downlink-override-precedence.log`,
   exit 101); after, the explicit policy wins
   (`/private/tmp/vless4f4a-after-downlink-override-precedence.log`, exit 0).
   A separate test confirms invalid/zero environment values fall back as
   before.
5. **Blackhole UDP did not retain the randomized inactivity grace after
   uplink EOF.** The deterministic test failed before correction because the
   association completed immediately (`/private/tmp/vless4f4a-before-blackhole-eof.log`,
   exit 101); it passes after retaining the separate random timeout
   (`/private/tmp/vless4f4a-after-blackhole-eof.log`, exit 0).
6. **Blackhole UDP restarted its sample window at EOF.** A paused-time test
   advanced into the already-running sample, closed uplink, and failed because
   Rust granted another full window (`/private/tmp/vless4f4a-before-blackhole-sampling.log`,
   exit 101). The relay now keeps the same pinned inactivity future through EOF;
   the regression passes (`/private/tmp/vless4f4a-after-blackhole-sampling.log`,
   exit 0), matching `ActivityTimer`'s sample schedule.
7. **Mux TCP and XUDP did not consume the routed Freedom timeout.** The Mux TCP
   child regression had no timeout event when the idle monitor was removed
   (`/private/tmp/vless4f4a-before-mux-tcp-idle.log`, exit 101); it passes with
   the routed timeout monitor (`/private/tmp/vless4f4a-after-mux-tcp-idle.log`,
   exit 0). The XUDP policy regression remained Active beyond Freedom level 9
   when routed connIdle was omitted (`/private/tmp/vless4f4a-before-xudp-policy.log`,
   exit 101); it now expires the active route while preserving the GlobalID
   grace (`/private/tmp/vless4f4a-after-xudp-policy.log`, exit 0).
8. **Ordinary TCP had no sampled Freedom idle cancellation.** With the timer
   deadline moved outside the configured window, the bounded relay regression
   timed out waiting for cancellation (`/private/tmp/vless4f4a-before-tcp-idle.log`,
   exit 101); with the configured deadline it returns `TimedOut` and drops both
   directions (`/private/tmp/vless4f4a-after-tcp-idle.log`, exit 0).
9. **Freedom timeouts were also selected for routed non-Freedom streams.** The
   route fallback supplied level 0 even when the selected stream was VLESS
   outbound. Pinned upstream VLESS outbound uses its own request user's policy;
   that policy is outside this Freedom stage. The deterministic selector test
   failed before the route-aware optional policy
   (`/private/tmp/vless4f4a-before-nonfreedom-route-policy.log`, exit 101) and
   passes after it. A paused-time relay regression remains open after 301
   virtual seconds and forwards data. Routed non-Freedom VLESS UDP keeps its
   historical default relay windows; its outbound policy remains PARTIAL and
   deferred.

### Official-client and deterministic runtime evidence

The verified Xray 26.9.9 client and Rust release exercised plain Native UDP,
Generic Mux UDP, encrypted Native UDP, ordinary TCP, and Vision TCP against
deterministic local targets. The runner was invoked with
`XRAY_CONE_DISABLED=true` for Native and Generic Mux UDP. It checked the actual
`command=Udp` and `command=Mux` server log markers rather than inferring the
path from client success.

| Live case | Result | Runtime evidence |
|---|---|---|
| Plain Native UDP, explicit short Freedom policy | PASS | 11 exact echoes during 4.54s sustained activity; idle close 3.48s after traffic stopped; `command=Udp`; no remaining relay socket in `lsof` output |
| Native UDP sustained traffic | PASS | Every probe payload echoed exactly while packets continued; activity kept the association open |
| Native UDP idle expiry and cleanup | PASS | Sampled expiry matched the configured outbound level window; socket absent after close |
| Generic Mux UDP custom policy | PASS | 11 exact echoes during 4.55s activity; idle close 3.49s after stop; `command=Mux`; association socket absent after close |
| Encrypted Native UDP | PASS | 11 exact echoes during 4.55s activity; sampled idle close 3.47s after stop; encrypted handler reached `command=Udp`; socket absent after close |
| Ordinary TCP idle | PASS | Client observed close after 3.00s on the selected short Freedom policy |
| Vision TCP idle | PASS | Client observed close after 3.00s; server log contains the Vision relay marker |

The 2-second connIdle policy measured at about 3.47–3.49 seconds after the last
packet because the upstream timer samples activity once per full window; the
test distinguishes it from the erroneous 1-second level 0 policy (which closes
in the next 1-second sampled window). This delay is expected sampled-window
behavior, not a sliding deadline. XUDP's active route timeout and its distinct
GlobalID detached grace are separately covered by deterministic paused-time
tests; the full concurrent XUDP attach/detach live matrix remains the 4F.3D
evidence and was not repeated here.

The blackhole timeout interval is randomized by Xray between 30 and 90 seconds,
so this stage verifies the source range and deterministic timer lifecycle in
unit tests rather than waiting for a production random delay in the live
client suite.

### Validation and artifacts

| Command | Exit | Result |
|---|---:|---|
| `cargo test --lib policy -- --nocapture` (approved socket run) | 0 | 28 passed, 0 failed, 0 ignored |
| `cargo test --lib vless:: -- --nocapture` (approved loopback run) | 0 | 472 passed, 0 failed, 1 ignored |
| `cargo test --lib freedom_ -- --nocapture` | 0 | 16 passed, 0 failed, 0 ignored |
| `cargo test --lib mux:: -- --nocapture` (approved loopback run) | 0 | 147 passed, 0 failed, 1 ignored |
| `cargo test --lib non_freedom_routed_outbound_does_not_receive_a_freedom_timeout -- --nocapture` | 0 | 1 passed; before-correction result was 1 failed, exit 101 |
| `cargo test --lib routed_non_freedom_tcp_relay_does_not_apply_freedom_idle_timeout -- --nocapture` | 0 | 1 passed after 301 virtual seconds, relayed payload, then cancelled its task |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo check --workspace --all-targets` | 0 | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | PASS |
| `bash scripts/check-project-consistency.sh` | 0 | All checks PASS; workspace suite: 2,140 passed, 0 failed, 16 ignored; doc-tests pass |
| `cargo build --release` | 0 | PASS; release SHA-256 `f07b49eb4b07b0c7db127b62f5c0a852d3c0a6638fe8317331dc5b01111ad1fa` |
| Final official-client policy runner | 0 | Five cases PASS; pinned client and final release hashes printed in report |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke -p 'test_*.py'` | 0 | 6 passed |
| `bash -n` on changed/invoked shell runners | 0 | PASS |
| Python AST parse of `udp-policy-probes.py` | 0 | PASS |
| `git diff --check` | 0 | PASS after final documentation edit |

The first unprivileged policy-filtered test invocation was denied local socket
creation; its approved rerun passed all 28 tests. The first repeated live
runner invocation exposed its old 100ms server-log readiness check; a bounded
3-second readiness loop fixed the harness race, and the final full matrix
passed. The final live artifacts are under
`/private/tmp/vless4f4a-policy-live-final3/`; the summary is
`/private/tmp/vless4f4a-policy-live-final3/policy-report.txt`. The release
artifact is `/Users/iphizic/code/rust-xray/target/release/rust-xray`, SHA-256
`f07b49eb4b07b0c7db127b62f5c0a852d3c0a6638fe8317331dc5b01111ad1fa`. The
official client artifact is `/private/tmp/xray-26.9.9-official/xray`, SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.

The live harness owns and waits for its child processes. It recorded no Native,
Generic Mux, or encrypted UDP association sockets after expiration. The
final runner left no child process or socket on its allocated TCP/UDP loopback
ports. The deterministic Native UDP cancellation test releases and rebinds its
socket; Generic Mux UDP cleanup is covered by EOF/cancel/rebind tests; XUDP detach and
sweep socket release and the independent Mux parent monitor tests remain
passing. No unrelated process was signaled.

Combined dirty worktree paths (including the pre-existing VLESS-4F.3E edits
that were preserved): `docs/compatibility-status.md`,
`docs/development/vless-4f-closure.md`, `proto/proxy/freedom/config.proto`,
`scripts/live_reality_smoke/run-live-smoke.sh`,
`scripts/live_reality_smoke/smoke-lib.sh`,
`scripts/live_udp_smoke/run-live-udp-smoke.sh`,
`scripts/live_udp_smoke/run-live-udp-policy-smoke.sh`,
`scripts/live_udp_smoke/udp-policy-probes.py`,
`scripts/live_vless_encryption_smoke/run-live-vless-encryption-0rtt-smoke.sh`,
`scripts/live_vless_encryption_smoke/run-live-vless-encryption-smoke.sh`,
`src/config/xray/raw.rs`, `src/mux/packet_udp.rs`, `src/mux/route_env.rs`,
`src/mux/routed_udp.rs`, `src/mux/tcp_substreams.rs`, `src/mux/xudp.rs`,
`src/outbound/freedom.rs`, `src/reality/tls13/mod.rs`,
`src/reality/tls13/stream.rs`, `src/runtime/handler_config.rs`,
`src/runtime/outbound_manager.rs`, `src/vless/inbound.rs`,
`src/vless/policy.rs`, `src/vless/reverse/bridge.rs`, `src/vless/udp_relay.rs`,
`src/vless/udp_session.rs`, `tests/unit/mux/packet_udp.rs`,
`tests/unit/mux/packet_udp_reality_overflow.rs`, `tests/unit/mux/tcp.rs`,
`tests/unit/mux/tcp_substreams.rs`, `tests/unit/mux/xudp.rs`,
`tests/unit/mux/xudp_reality_overflow.rs`, `tests/unit/outbound/freedom.rs`,
`tests/unit/reality/tls13/stream.rs`, `tests/unit/runtime/handler_config.rs`,
`tests/unit/runtime/outbound_manager.rs`, `tests/unit/vless/inbound.rs`,
`tests/unit/vless/policy.rs`, `tests/unit/vless/udp_relay.rs`, and
`tests/unit/vless/vision.rs`.

Final command logs are under `/private/tmp`: the workspace log is
`vless4f4a-project-consistency-final2.log`; targeted logs are
`vless4f4a-policy-tests-final2.log`, `vless4f4a-vless-tests-final2.log`,
`vless4f4a-freedom-tests-final2.log`, `vless4f4a-mux-tests-final2.log`,
`vless4f4a-cargo-check-final2.log`, `vless4f4a-clippy-final2.log`,
`vless4f4a-fmt-check-final2.log`, `vless4f4a-release-build-final2.log`,
`vless4f4a-smoke-harness-tests-final2.log`, the final before/after
non-Freedom route regressions, and the red/green logs cited above. The final
live runner log is `/private/tmp/vless4f4a-policy-live-final3-runner.log`;
its case logs and empty post-expiry UDP `lsof` captures are in
`/private/tmp/vless4f4a-policy-live-final3/`.

### Remaining limits and handoff

- System-wide counters and StatisticsService expansion remain VLESS-4F.4B.
- RoutingService and broader route integration remain VLESS-4F.4C.
- REALITY/transport integration beyond the representative policy cases remains
  VLESS-4F.4D.
- Exhaustive integration closure remains VLESS-4F.4E. Complete transport and
  encryption matrix coverage remains a later 4F.5 stage.
- Non-Freedom outbound-specific policy semantics and VLESS outbound remain
  outside this Freedom-policy stage. Freedom TCP timers are not imposed on
  non-Freedom routed streams; VLESS outbound's own policy remains unimplemented.

No in-scope timeout-policy correctness gap remains. VLESS-4F.4A is **READY**;
VLESS-4F.4 overall and VLESS-4F overall remain **NOT_READY**. The bounded
statistics/accounting work in VLESS-4F.4B is documented below. This report does
not begin VLESS-4F.4C.
## VLESS-4F.4B — Statistics and Accounting Parity

### Status and baseline

**Status: READY.** Source comparison, focused fixes, red/green regressions,
StatsService live checks, pinned Go comparison, and final workspace/static gates
are complete. VLESS-4F.4 overall and VLESS-4F overall remain NOT_READY.

- Branch: experiment.
- Initial and final HEAD: 4d5d09a51f8ff3c9b332b4e3e1fc9bd2731cc6f7.
- Published origin/experiment: same commit; HEAD...origin/experiment is 0 0
  after git fetch origin experiment.
- Initial worktree was clean. Final worktree contains the uncommitted changes
  listed below. No reset, rebase, or commit was made.
- VLESS-4F.3 overall and VLESS-4F.4A remain READY. VLESS-4F.4C has not begun.
- Pinned Xray source: /private/tmp/vless4f4b-xray-src, commit
  52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120 (26.9.9).
- Pinned official Xray macOS arm64 client:
  /private/tmp/xray-26.9.9-official/xray, version 26.9.9, SHA-256
  7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c.
- Current Rust release artifact: target/release/rust-xray, SHA-256
  54dd0f4fd5765c356970e1150c6dce9bb0904e39d0b078cbed30364a80634051.
- grpcurl: /opt/homebrew/bin/grpcurl.

The upstream checkout and executable were restored from the pinned GitHub
commit/release after temporary validation files were cleared. The installed
system xray was 26.3.27 and was not used as a substitute.

### Upstream and Rust accounting boundaries

Pinned source was traced through app/proxyman/inbound/always.go::getStatCounter,
app/proxyman/inbound/worker.go::tcpWorker.callback,
transport/internet/tcp/hub.go::Listener.keepAccepting,
transport/internet/stat/connection.go::CounterConnection.Read/Write,
app/proxyman/outbound/handler.go::getStatCounter and getStatCouterConnection,
app/dispatcher/default.go::WrapLink,
app/dispatcher/stats.go::SizeStatWriter.WriteMultiBuffer,
common/buf/io.go::TimeoutWrapperReader.ReadMultiBuffer and NewWriter,
common/buf/writer.go::BufferToBytesWriter.WriteMultiBuffer and
BufferedWriter.flushInternal, app/stats/command/command.go, and
app/stats/online_map.go.

| Counter or behavior | Pinned Xray boundary | Rust boundary | Classification | Regression/live evidence |
|---|---|---|---|---|
| User uplink | WrapLink installs TimeoutWrapperReader; increments returned MultiBuffer length, including a buffer returned with an error. | StatsIoKind::ClientRelay::poll_read, plus explicit initial-payload accounting at dispatcher setup. | FUNCTIONAL_PARITY | Active TCP tests and StatsService queries; Native UDP and XUDP payload tests. |
| User downlink | WrapLink installs SizeStatWriter; adds logical MultiBuffer length before invoking its writer. | StatsIoKind::ClientRelay::poll_write counts each logical write once before the underlying write and tracks partial-write continuation. | FUNCTIONAL_PARITY | Partial/failing writer tests; TCP, Vision, Native UDP, Mux and XUDP tests. |
| Inbound uplink | Independent statsInboundUplink; CounterConnection.Read counts returned bytes. Listener applies it after TLS/REALITY setup and before inbound proxy processing. | StatsIoKind::InboundTransport; plain TCP wraps at accept, accepted REALITY wraps decrypted TLS application stream, and fallback accounts its pre-read prefix plus subsequent reads. | FUNCTIONAL_PARITY, with documented REALITY stream boundary | Decrypted-stream test, fallback regression, plain/encrypted live StatsService queries. |
| Inbound downlink | Independent statsInboundDownlink; CounterConnection.Write counts returned bytes, including n > 0 with an error. | InboundTransport counts successful partial writes; REALITY TLS writer counts accepted plaintext bytes at decrypted application boundary. | FUNCTIONAL_PARITY, with pinned first-write omission below | Partial-write and REALITY writer tests; plain/encrypted live queries. |
| Outbound uplink | Selected Handler registers by tag and wraps its outbound connection; Write bytes are outbound uplink. | OutboundRelay wraps the actual selected routed stream; packet paths record accepted payload at selected Freedom association. | FUNCTIONAL_PARITY for supported Freedom paths | Two-tag route regression, live alternate route, Native UDP, Mux and XUDP tests. |
| Outbound downlink | Selected handler CounterConnection.Read bytes are outbound downlink. | OutboundRelay counts selected stream reads; packet paths count received payload. | FUNCTIONAL_PARITY for supported Freedom paths | Partial-I/O tests; TCP, UDP, Mux and encrypted live evidence. |
| Counter registration | Inbound counters are registered while inbound handler is created; outbound counters at handler creation; user counters when authenticated dispatcher link is wrapped. Names remain after close. | Static counters are ensured when StatsState is built; dynamic tags register on HandlerService AddOutbound; user counters register at StatsConnection::start_dispatch; registrations persist after close. | FUNCTIONAL_PARITY | Registration tests, `dynamic_outbound_stats_register_and_follow_selected_tag`, dynamic tag path in api/handler.rs::add_outbound, live pre-traffic zero counters. |
| Disabled statistics | No stats app/manager means no counters; stats: {} creates a manager but policy flags remain false. Each system direction and user direction/online flag is independent. | StatsState::enabled follows stats; StatsPolicy resolves independent system flags and authenticated user-level flags. | EXACT_PARITY | Absent/empty stats, independent flags, missing level and empty-email regressions. |
| Empty tags and email | Inbound/outbound registration requires nonempty tag; WrapLink requires len(user.Email) > 0. | Empty tags and empty user email do not register or update counters; empty email does not create online tracking. | EXACT_PARITY | Empty-tag/email and registration tests. |
| Active-session visibility | Dispatcher buffers update counters during reads/writes; online map begins at WrapLink and ends with dispatcher context. | Cached handles update during I/O; RAII online guard begins at dispatcher setup and drops with its connection. | FUNCTIONAL_PARITY | Active TCP/Mux queries, two simultaneous online sessions, online disconnect tests. |
| Partial I/O, error, EOF, cancellation | System wrapper counts returned n; user uplink adds returned buffer size; user downlink adds before write. Updates survive later errors and cancellation. | StatsIo counts successful reads/actual writes; user downlink counts one logical buffer before write; no completion-only recount on wrapped paths. | FUNCTIONAL_PARITY | Partial/failing I/O and cancellation tests, including preservation after truncated Native UDP frame. |
| Reset and query | GetStats missing name is NotFound; Set(0) returns prior value. QueryStats uses substring matching, empty pattern matches all; reset applies per counter. | GetStats/QueryStats retain those semantics; atomic swap returns previous value; concurrent increments are assigned across each counter's swap. | FUNCTIONAL_PARITY | Canonical/legacy gRPC tests, reset live checks, concurrent registry tests. |
| Online maps | Refcount active sessions by source IP, report unique IP count, ignore 127.0.0.1 and ::1; Go IP.String() uses unbracketed IPv6. | Same refcount and loopback behavior; IpAddr::to_string() produces matching IPv4/IPv6 text. | FUNCTIONAL_PARITY | Two active clients from one non-loopback IP; count remains 1 after one closes, then 0; IPv6 formatter regression. |
| Mux parent and child | Dispatcher wraps parent Mux link; common/mux/server.go::handleStatusNew dispatches child streams/packets through normal dispatcher paths. Parent wire/frame accounting and child dispatch may both contribute user bytes; outbound belongs to selected child handler. | Parent transport and child relay boundaries are separate; child outbound uses its route; XUDP retains association owner/accounting context on reattach. | FUNCTIONAL_PARITY for checked forward paths | Mux TCP active snapshots, Generic Mux UDP parent-frame test, XUDP payload and owner/route reattachment tests. |
| StatsService | GetStats, QueryStats, GetSysStats, online RPCs and combined online-user traffic RPCs operate over persistent manager counters/maps. Counter order is unspecified. | Canonical and legacy StatsService names retained; missing vs zero, substring query, empty query, reset, online maps and response schemas retained. | FUNCTIONAL_PARITY; Go runtime metrics are an intentional language-runtime divergence | Official grpcurl and Xray CLI tests; GetSysStats limitation below. |

#### Layer ordering and counted bytes

For plain TCP, Rust inbound accounting is at the accepted TCP stream: it counts
VLESS request/response framing plus dispatcher bytes, including bytes read
before authentication. User counters begin after authenticated dispatch and
count dispatcher buffers, not VLESS framing. On the supported direct Freedom
TCP path, outbound counters count the selected direct stream's relayed payload.

For accepted REALITY, inbound system accounting attaches to
RealityTls13ApplicationStream after TLS 1.3 handshake completion. It counts
TLS-decrypted application-stream bytes, including VLESS request/response and
VLESS Encryption framing. It excludes raw REALITY ClientHello/TLS record bytes.
User counters count authenticated logical payload, excluding encryption and
transport framing. This follows the pinned TCP listener's reality.Server then
stat.Connection ordering and the corresponding Rust TLS stream wrapper. No
REALITY protocol behavior changed.

For Native UDP, user and Freedom counters count datagram payload bytes and
exclude the VLESS UDP length prefix. Inbound system counters count TCP stream
bytes and include VLESS request/response and UDP frame metadata. Empty payloads
add zero user/outbound bytes; physical frame bytes remain in inbound totals.
Rejected frames are not counted twice. Failed UDP sends do not increment
outbound payload totals.

Mux parent inbound counters count the parent wire stream, including Mux
metadata. User counters may include parent and child dispatcher buffers, as
Xray's dispatcher wrapping permits both boundaries. Outbound counters count
selected child traffic. Generic Mux UDP and XUDP use child payload accounting.
XUDP retains association owner identity and selected route across reattachment
unless the active outbound is rebuilt after failure; stale old-parent events do
not increment replacement-owner counters.

#### Pinned Go first-response behavior

The pinned plain TCP reference used Xray 26.9.9, all tested user/system flags
enabled, authenticated level 0, direct Freedom, and the official client. Both
four-byte payloads ping and more were echoed exactly. Go user and outbound
uplink/downlink were 4 after the first payload and 8 after the second. Go
inbound uplink was 30 then 34. Go inbound downlink was 0 after the first
response and 4 after the second. Rust inbound downlink was 6 after the first
response (two-byte VLESS response header plus four application bytes) and 10
after the next response. The user and outbound payload totals match.

This is a demonstrated Xray 26.9.9 source-backed quirk. VLESS inbound uses
buf.NewBufferedWriter(buf.NewWriter(connection)) and SetFlushNext() for the
response header. common/buf/io.go::NewWriter unwraps CounterConnection into
BufferToBytesWriter. On the first flush, common/buf/writer.go::
BufferedWriter.flushInternal sees the embedded io.Writer and calls
WriteAllBytes(..., nil), bypassing BufferToBytesWriter.WriteMultiBuffer and its
counter. Later writes use WriteMultiBuffer and count. Rust counts the actual
first accepted connection write. This deliberate boundary difference is
INTENTIONAL_DIVERGENCE; Rust does not suppress transferred bytes to reproduce
the upstream omission.

GetSysStats retains the RPC name and response structure. Rust reports uptime
and leaves Go-specific runtime fields (goroutine count, Go heap allocation,
malloc/free totals, GC counts and pauses) at zero because Rust has no matching
Go runtime counters. This is a documented INTENTIONAL_DIVERGENCE, not a claim
that Go process metrics were reproduced.

### Policy, registration, and API semantics

- stats absent disables the manager. stats: {} creates the manager but enables
  no collection flags. policy.system independently controls inbound/outbound
  uplink/downlink; policy.levels for the authenticated user level independently
  controls user uplink/downlink/online. Missing user levels do not inherit
  enabled system flags. Freedom settings.userLevel remains the 4A timeout
  selector and does not choose statistics policy.
- Empty inbound/outbound tags do not register system counters. Empty emails do
  not register user counters or online maps. Enabled counters are discoverable
  at zero before first traffic. Runtime-created outbound tags register on
  HandlerService AddOutbound; user counters appear at accepted dispatcher
  boundary. Counter and online-map registrations persist after empty sessions.
- GetStats returns NotFound for a missing counter and zero for an existing
  counter. QueryStats uses substring matching; pattern="" returns every
  registered counter. Reset returns the previous value. Counter order is not
  guaranteed. Multi-counter query/reset is not a global atomic snapshot; a
  concurrent increment falls on one side of that counter's atomic swap.
- GetStatsOnline and GetStatsOnlineIpList return NotFound before the map is
  registered and then report unique active IPs. GetAllOnlineUsers includes
  nonempty maps. GetUsersStats includes active users and optional traffic, with
  per-counter reset semantics. Multiple sessions from one source IP refcount to
  one map entry. IPv6 text is unbracketed, matching Go.
- Canonical xray.app.stats.command.StatsService and legacy
  v2ray.core.app.stats.command.StatsService remain served. Xray CLI and
  grpcurl compatibility were tested. No extra StatsService methods were added.

### Discovered discrepancies and fixes

1. **System counters were attached to payload relay paths rather than inbound/
   outbound stream boundaries.** Added cached-handle StatsIo wrappers, separate
   from user accounting. Plain TCP begins at listener accept. Accepted REALITY
   begins at decrypted TLS application stream. Pre-auth fallback counts the
   already-read prefix once plus subsequent transport reads/writes. The fallback
   regression failed before the fix with uplink 0 vs expected 10, then passed
   with uplink 10 and downlink 6. Before/after logs were
   /private/tmp/vless4f4b-fallback-accounting-before.log and
   /private/tmp/vless4f4b-fallback-accounting-after.log during the run.
2. **Runtime routing attributed outbound traffic to default_outbound_tag.**
   StatsConnection::select_outbound_tag binds handles to the actual route
   decision; Blackhole has no outbound stream to count. The two-inbound/
   two-user/two-outbound regression failed with route selection diagnostically
   disabled (expected alternate 12, observed default 5), then passed after
   restoring selected-tag binding. External live routing sends Rust traffic
   through alt-direct and leaves default direct at zero.
3. **Accepted REALITY and fallback system bytes were missing at the listener
   accounting layer.** Added the decrypted REALITY application stream wrapper
   and fallback prefix+stream accounting. Fallback uses a session with no user
   identity and does not create user or outbound payload totals.
4. **Online IPv6 formatting differed.** Rust previously bracketed IPv6
   addresses; pinned Go stores net.IP.String() without brackets. The regression
   failed with [2001:db8::5] vs 2001:db8::5 and passed with unbracketed output.
5. **TCP/Vision and packet traffic could be visible only at relay completion or
   after a child ended.** Cached handles now update while traffic is active.
   User logical downlink writes count once before the next writer call, even if
   the eventual write fails, like SizeStatWriter. System counters count actual
   accepted partial writes. Previously transferred bytes survive later error,
   EOF, and cancellation.
6. **XUDP reattachment could lose accounting owner/selected route or admit stale
   events into a new owner.** The association retains its originating accounting
   context across same-GlobalID reattachment; generation/owner checks reject
   stale old-parent events. Existing detach/init serialization, stale
   initializer cleanup, bounded queue, grace, and final cleanup remain.

Fixes retain RemnaNode counter names and response shapes. StatsIo retains
StatsSession handles; byte-level polling does not perform registry lookups.
Atomic counters remain lock-free for updates; no payload copy was added.

### Deterministic regressions

Representative regression names:

- stats::policy tests cover absent/empty stats, independent directions and
  categories, missing level, empty email and enabled zero counters.
- stats::session tests cover selected-route handles, active reads/writes,
  partial/failing writes, decrypted-stream accounting, online registration
  boundary, source IP formatting and RAII release. The dynamic outbound test
  verifies zero-counter registration, selected-tag traffic attribution, default
  outbound isolation, and independent user/inbound counters.
- vless::inbound::selected_outbound_stats_stay_isolated_across_inbounds_and_users
  covers two inbound tags, two users and two outbound tags.
- mux::packet_udp::generic_mux_udp_system_stats_count_parent_wire_frames checks
  exact parent Mux wire-frame count.
- mux::tcp_substreams::mux_tcp_child_accounts_selected_outbound_and_user_while_parent_is_open
  checks active child accounting while the Mux parent remains open.
- mux::xudp::xudp_child_stats_count_payload_at_child_and_outbound_boundaries
  and xudp_reattachment_keeps_global_association_accounting_owner_and_route
  check payload accounting, same-GlobalID transfer, route retention and stale
  owner isolation.
- vless::udp_relay::buffered_datagrams_are_sent_before_more_uplink_and_stats_survive_truncation
  checks buffered Native UDP drain, exact payload counting and preservation
  through a later truncated frame.
- app::tests::reality_fallback_accounts_preamble_and_active_transport_bytes
  checks pre-read prefix and active fallback traffic at inbound-only scope.

| Regression | Before | After |
|---|---|---|
| Pre-auth fallback inbound scope | Targeted test failed; observed uplink 0, expected 10; exit 101. | Same test passed; uplink 10/downlink 6; exit 0. |
| IPv6 online IP formatting | Targeted test failed; observed [2001:db8::5], expected 2001:db8::5; exit 101. | Same test passed; exit 0. |

A route-attribution temporary diagnostic mutation was restored before final
validation. No diagnostic mutation remains.

### Live StatsService and pinned reference evidence

Live configs enabled stats: {} plus the independent flags required by each
case. The authenticated user was level 0. TCP targets were deterministic local
hold/echo targets. Native UDP and Generic Mux UDP clients used
XRAY_CONE_DISABLED=true. Runtime markers confirmed the actual paths.

| Runtime | Selected inbound / route | Known payloads and active query values | Boundary and result |
|---|---|---|---|
| Pinned Go 26.9.9 plain TCP | stats-vless / direct | ping and more, 4 bytes each. User/outbound up/down 4 then 8. Inbound up 30 then 34. Inbound down 0 after first response and 4 after second. | Both echoes exact. Source-backed first-flush quirk above. Official client and all API commands exited 0. Report: /private/tmp/vless4f4b-go-reference-live.json during the run. |
| Rust plain TCP StatsService | stats-vless / routed alt-direct; default direct remains zero | ping→pong and more→next, each 4 bytes. User/alt-direct totals 4 then 8 each direction. Inbound up 30 then 34; down 6 then 10. Reset returned 8, subsequent query 0, next 4-byte payload raised to 4. | Active GetStats queries before connection close; default outbound counter existed at zero. Four external StatsService tests passed on final release. |
| Pre-auth REALITY HTTP fallback | fallback-stats-in / no Xray outbound handler | 69-byte request and 62-byte response. Before traffic 0/0; active 69/0; after response 69/62. | Raw non-TLS marker selected fallback; exact request/response verified. Inbound-only counters. Final-release report: /private/tmp/vless4f4b-fallback-stats-final/report.json; Rust SHA 54dd0f4fd5765c356970e1150c6dce9bb0904e39d0b078cbed30364a80634051. |
| Native VLESS UDP | dynamic udp-stats-in, command=Udp / direct | native-udp 10 bytes and second-dgram 12 bytes, exact echoes. User/outbound totals 10 then 22 each direction. Inbound up/down 38/14 then 52/28. | User/outbound are payload; inbound includes request/response plus UDP framing. command=Udp and selected route markers seen; XRAY_CONE_DISABLED=true. |
| Mux TCP child | dynamic mux-stats-in, command=Mux, child mux_id=1 / direct | mux-ping 8 bytes then second 6 bytes, exact echoes. Outbound 8 then 14 each direction. User totals 32/24 then 52/44; inbound system 43/18 then 57/32. | User totals reflect parent/child dispatcher boundaries and Mux frame bytes; outbound reflects child payload. Queried while parent stayed open. |
| REALITY + VLESS Encryption 1RTT TCP | vless-reality-enc-in / direct | enc-ping 8 bytes then second! 7 bytes, exact echoes. User/outbound totals 8 then 15 each direction. Decrypted inbound application stream up/down 1868/1960 then 1896/1988. Reset returned 15, after-reset 0, next 5-byte after payload yielded 5. | Markers showed REALITY accepted and Encryption 1RTT complete. Inbound values include VLESS Encryption framing, excluding raw TLS record/ClientHello bytes. |
| Online map | two concurrent official-client TCP sessions from 192.168.30.220, same user | GetStatsOnline=1 with both, remains 1 after one closes, then 0 after both close; IP appears once while active. | Verifies unique-IP refcount semantics and final RAII cleanup. |

External API command:

    env RUST_XRAY_SERVER_BIN=/Users/iphizic/code/rust-xray/target/release/rust-xray \
      XRAY_UPSTREAM_BIN=/private/tmp/xray-26.9.9-official/xray \
      GRPCURL_BIN=/opt/homebrew/bin/grpcurl \
      cargo test --test api_external_interop stats -- --ignored --nocapture --test-threads=1

Result on final release: 4 passed, 0 failed, 8 filtered, exit 0. It covers
canonical/legacy service descriptors, CLI online queries, active/reset
counters, GetSysStats schema, and StatsQuery.

### Validation and cleanup

Final validation results:

- cargo fmt --all -- --check: exit 0.
- cargo check --workspace --all-targets: exit 0 after the final test-source edit.
- cargo clippy --workspace --all-targets -- -D warnings: exit 0.
- Full workspace run from scripts/check-project-consistency.sh: 2,156 passed,
  0 failed, 16 ignored across 42 test executables/suites; all integration suites
  passed. The ignored count matches the historical baseline.
- cargo test --lib stats:: -- --nocapture: 37 passed.
- cargo test --lib reality::tls13::stream::tests -- --nocapture: 52 passed.
- cargo test --lib vless:: -- --nocapture: 473 passed, 0 failed, 1 ignored.
- cargo test --lib mux:: -- --nocapture: 149 passed, 0 failed, 1 ignored.
- Focused fallback and IPv6 red/green regressions: one passing each after fixes.
- cargo build --release: exit 0 after all production changes; final artifact hash
  above.
- External StatsService tests against the final release and pinned client:
  4 passed, exit 0.
- PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke
  -p 'test_*.py': 6 passed.
- bash -n syntax checks: 29 repository shell scripts passed.
- git diff --check: exit 0.

Resumed verification on 2026-12-12:

```bash
bash scripts/check-project-consistency.sh
```

It passed, including `cargo fmt --check`, `cargo check`, the full `cargo test`
suite (1,824 passed, 0 failed, 5 ignored in the library suite; all integration
suites passed), and compatibility checks.
`cargo clippy --all-targets -- -D warnings` and `git diff --check` also passed.
The first sandboxed consistency run could not bind local sockets; the successful
rerun had local test networking enabled. The pinned external Xray binary was
unavailable in this resumed environment, so the recorded external StatsService
and Go comparison evidence above was not rerun.

Consistency-runner detail: the first invocation found one nondeterministic test
helper that assumed a TCP read returned the entire 1,000-byte payload. The test
was corrected to use read_exact; its focused rerun and the next full workspace
run passed. That full run then reported cargo_fmt FAIL because rustfmt wanted a
line wrap in the changed helper. cargo fmt and the final fmt check passed. To
avoid repeating the already-passing full workspace suite, the formatting/check/
compatibility portion was rerun with the recorded cargo_test result reused; all
components reported PASS. The initial raw consistency invocation's exit was 1
for formatting, not a remaining source or compatibility failure.

Live harness reports showed client/server exit 0, target threads stopped and
owned processes reaped. UDP/fallback helpers were stopped. The harness ports
were released by their cleanup paths. A final global process listing was not
available in this environment: pgrep reported “sysmond service not found” and
ps was denied by the sandbox. No validation-owned process remains according to
the per-harness exit/reap records. Counter registration remains after
connection close, as in Xray.

### Remaining limitations and handoff

- Pinned Go first VLESS response flush can omit the initial response header/data
  from inbound system accounting; Rust counts actual accepted bytes.
- Go runtime/GC-specific GetSysStats metrics are zero in Rust; RPC name and
  response structure remain compatible.
- Reverse traffic accounting is not closed here. VLESS outbound accounting
  remains deferred.
- Broader route integration remains VLESS-4F.4C; REALITY/transport integration
  beyond the proven accounting boundaries remains VLESS-4F.4D; final closure
  remains VLESS-4F.4E.
- This stage does not claim complete Xray-core statistics or protocol parity.

VLESS-4F.4B is READY. VLESS-4F.4 overall and VLESS-4F overall remain NOT_READY;
at that checkpoint, VLESS-4F.4C had not started.

## VLESS-4F.4C — Routing and Runtime Integration Parity

**Status: READY.** The pinned dispatcher and routing integration were compared
against the supported forward VLESS paths. The audit found and corrected one
demonstrated data-plane defect: Generic Mux UDP DNS requests that matched an
explicit UDP routing rule bypassed the router and went directly to the project
DNS engine. Ordinary TCP, Vision TCP, Native UDP, Mux TCP, other Generic Mux
UDP associations, XUDP association routing, runtime handler lookup, dynamic
HandlerService integration, and live balancer health wiring were already
integrated through their shared runtime components. The stage does not claim
complete Xray routing or protocol parity.

### Baseline and artifacts

- Initial and final repository HEAD: `2ecaa4319635b18011b0df5ae7d58527eacd10f0`.
- Branch: `experiment`.
- Published `origin/experiment` at start and finish:
  `2ecaa4319635b18011b0df5ae7d58527eacd10f0`; initial divergence `0 0`.
- Initial worktree was clean. Final worktree contains only the eight scoped
  code/test/harness files listed below and these two closure documents. No
  reset, rebase, commit, or push was done.
- Pinned Xray source checkout:
  `/private/tmp/vless4f4c-xray-src`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9).
- Official pinned client:
  `/private/tmp/vless4f4c-official-client/xray`, Xray 26.9.9,
  SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Current release server:
  `/Users/iphizic/code/rust-xray/target/release/rust-xray`, SHA-256
  `d6de6000fcae3fff960accf0c4e319376fd0a7568b1780c767ccc9a50d7a4103`.
- Prior VLESS-4F.3, 4A, and 4B changes and guarantees were preserved. The
  selected Freedom `settings.userLevel`, authenticated user-level stats
  policy, actual outbound tag accounting, independent inbound/user/outbound
  scopes, Mux session isolation, XUDP ownership/reassociation, and persistent
  counter registration remain in place. The complete 4A timer and 4B accounting
  audits were not restarted.

### Pinned upstream dispatcher and routing behavior

The audited source is the exact pinned checkout above. Relevant upstream
functions are [`Handler.Process`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go),
[`DefaultDispatcher.DispatchLink` and `routedDispatch`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/dispatcher/default.go),
[`pickRouteInternal`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/router/router.go),
[`features/routing/session/context.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/features/routing/session/context.go),
[`ServerWorker.handleStatusNew`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/common/mux/server.go),
[`routingServer.TestRoute`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/app/router/command/command.go),
`app/proxyman/command/command.go::handlerServer.AddInbound`, `RemoveInbound`,
`AlterInbound`, `AddOutbound`, and `RemoveOutbound`,
`app/proxyman/inbound/inbound.go::Manager.AddHandler/RemoveHandler`,
`app/proxyman/outbound/outbound.go::Manager.AddHandler/RemoveHandler`,
`app/router/command/command.go::routingServer.AddRule/RemoveRule`,
`app/router/balancing.go::Balancer.PickOutbound` and
`RoundRobinStrategy.PickOutbound`, `app/router/strategy_leastping.go::LeastPingStrategy.PickOutbound`,
`app/router/strategy_leastload.go::LeastLoadStrategy.PickOutbound`,
`app/observatory/observer.go::Observer.probe/updateStatusForResult`,
`app/observatory/burst/healthping.go::HealthPing.doCheck/PutResult`,
`app/observatory/burst/burstobserver.go::Observer.GetObservation`, and
`app/dns/dns.go::DNS.LookupIP`.

- VLESS authenticates before it dispatches. The inbound tag and authenticated
  user are attached to the session; the VLESS route value is derived from
  UUID bytes 6 and 7. Vision Mux uses its allowed-network restriction.
- The dispatcher records the original destination and current target, creates
  routing content, and (when enabled) records the sniffed protocol. A sniffed
  domain can change the route target or actual target according to the
  configured sniffing mode.
- A forced outbound tag takes precedence over rule evaluation. If its handler
  is absent, the connection is closed. Otherwise ordered router rules are
  tried with the configured domain strategy. A selected explicit outbound or
  balancer target with a missing handler closes; it does not fall through to
  the default. No matching route uses the default handler. Missing default
  handler closes the connection.
- The routing context includes inbound tag, authenticated email, source and
  local IP/port, target domain/IP/port, network, sniffed protocol, and the
  relevant route attributes. The route target prefers the dispatcher's
  `RouteTarget` when set. `TestRoute` calls `PickRoute` directly; it does not
  synthesize the dispatcher's default-outbound fallback.
- `handleStatusNew` creates child context for Mux. Generic UDP dispatches at
  association `New`; later `Keep` frames may override a datagram destination
  but continue through the existing association. XUDP dispatches the first
  `New` for a GlobalID; reattachment wraps the existing association and keeps
  its route. A failed XUDP dispatch removes that upstream GlobalID entry.
- The Go Mux server's ordinary child `dispatcher.Dispatch` enters normal
  routing. No corresponding Go numeric-DNS `:53` router bypass was found in
  this path. Upstream rule mutation affects later dispatch calls; an already
  established TCP relay or UDP/XUDP association retains its current handler.

### Rust runtime flow and context

`src/routing/dispatch.rs::route_context_from_vless` constructs the shared
context from the authenticated runtime inbound and request destination. It
sets inbound tag, authenticated email, original socket source IP/port, local
IP/port, destination domain or IP/port, TCP/UDP network, enabled HTTP/TLS
protocol sniff result, and VLESS route UUID bytes 6–7. Authenticated account
level remains available to stats policy; Freedom policy is resolved later
from the actually selected outbound's `settings.userLevel`. Static and dynamic
users use the same authenticated-client and route-context path.

`RuntimeRouter::pick_route` preserves ordered rule matching; its
`pick_route_with_default` applies the configured default only for NoClue.
`RuntimeOutboundManager` resolves explicit and balancer-selected tags. A
missing selected tag fails setup without default fallback. Balancers receive
the shared live health provider; the supported strategies are `random`,
`roundRobin`, `leastPing`, and `leastLoad`. `src/api/routing.rs` uses the same
router as data-plane dispatch.

VLESS inbound forwarding (`src/vless/inbound.rs`) publishes the chosen route,
opens that route's runtime outbound, applies Freedom timeout settings from the
selected handler, and binds outbound statistics to its actual tag. Mux TCP
(`src/mux/tcp_substreams.rs`) creates a child context per destination. Generic
Mux UDP (`src/mux/packet_udp.rs`, `src/mux/routed_udp.rs`) selects once per
SessionID association. XUDP (`src/mux/xudp.rs`) selects once on first GlobalID
creation and retains that selected route/accounting context during same-ID
reattachment; a failed outbound can be recreated under that association's
existing route. Native UDP uses the shared VLESS route context and dispatcher.
Accepted encrypted/REALITY application traffic reaches the same authenticated
VLESS routing path through `src/transport/`; this stage did not re-audit TLS or
transport behavior.

Context limits are explicit. `attributes` and process metadata have matcher
and TestRoute representation but are not fully extracted from remote VLESS
clients. Rust's supported sniffing reports HTTP/TLS protocol but does not
implement upstream's full sniffed-destination override/routeOnly behavior or
UDP QUIC/uTP sniffing. The runtime has no forced-outbound context equivalent
to Xray's platform forced tag. These are partial/unsupported inputs, not
invented fields. No source or tests showed missing propagation of the inbound
tag, authenticated email, source address, target, network, or enabled protocol
sniff result on the supported paths.

### Function-level integration matrix

| Runtime path | Pinned upstream function | Rust function | Context and expected selection | Actual result | Classification / evidence |
|---|---|---|---|---|---|
| Ordinary VLESS TCP | `Handler.Process` → `DefaultDispatcher.DispatchLink` → `routedDispatch` | `route_context_from_vless` → `handle_vless_tcp_inbound` | Inbound, email, source, destination, TCP; ordered explicit rule before default | `tcp-alt`, exact local reply; default blackhole stays 0 | `FUNCTIONAL_PARITY`; pinned-client live report and `routing_dataplane` |
| Vision TCP | Same dispatch after Vision flow parsing | Vision branch in `src/vless/inbound.rs` | Same authenticated context and destination; selected Freedom policy from route | `tcp-alt`, exact local reply | `FUNCTIONAL_PARITY`; pinned-client live report and `routing_transport` |
| Native UDP | `Handler.Process` → dispatcher UDP request | VLESS UDP route in `src/vless/inbound.rs` | Initial destination, source, user, inbound, `UDP`, selected handler | `udp-alt`, three exact datagrams, only selected route counters increment | `FUNCTIONAL_PARITY`; pinned-client live report and `routing_dataplane` |
| Mux TCP | `ServerWorker.handleStatusNew` → child dispatcher | `handle_mux_tcp_command` | Per-child destination; parent authenticated user and original source inherited | Two local targets both reached through `mux-alt-direct`; its rule requires the fixture user and source `127.0.0.1/32`, while default is blackhole | `FUNCTIONAL_PARITY`; plain/encrypted live counter report and child route tests |
| Generic Mux UDP | `handleStatusNew` → dispatcher once per `New` | `handle_new_with_decision` / `RoutedUdpAssociation` | Per-association first destination; parent authenticated user and original source inherited; Keep destination overrides retain the association | Distinct child associations use `mux-alt-direct` only when user and `127.0.0.1/32` match | `FUNCTIONAL_PARITY`; plain/encrypted live counters and Mux association tests |
| XUDP | `handleStatusNew`, first GlobalID dispatch and existing-session attach | `XudpManager` routed association lifecycle | First destination/network selects; same GlobalID reattach retains route and stats owner | Plain/encrypted live exact payloads use `mux-alt-direct` under the user/source rule; stock client did not force same-ID cross-parent reattach | `FUNCTIONAL_PARITY`; reattach sequence `UNVERIFIED` live, deterministic ownership tests pass |
| Accepted encrypted forwarding | VLESS `Handler.Process` after transport decryption | `run_inbound_transport` → shared VLESS route dispatch | Authenticated user/email and inbound remain in context | Same routed explicit TCP path; encrypted route integration test and existing pinned live encryption evidence | `FUNCTIONAL_PARITY` within tested accepted path; broader transport matrix deferred |
| `RoutingService.TestRoute` | `routingServer.TestRoute` → `Router.PickRoute` | `src/api/routing.rs::test_route` → `RuntimeRouter::pick_route` | Caller-supplied equivalent inbound/user/source/network/destination; no default synthesis | API result equals actual selected outbound in TCP, Vision, Native UDP, Generic Mux DNS, and dynamic cases | `FUNCTIONAL_PARITY`; API/data-plane tests and live reports |
| Dynamic inbound | `HandlerService.AddInbound` and proxyman listener lifecycle | `runtime::inbound_manager::add_inbound` | Dynamic tag/user enters same router and authentication path | Listener accepted VLESS and routed to `dynamic-alt`; removal released port | `FUNCTIONAL_PARITY`; deterministic CRUD test and pinned-client live report |
| Dynamic outbound | `HandlerService.AddOutbound` | `runtime::outbound_manager` registry | Rule target resolves through live outbound registry | `dynamic-alt` selected and accounted; remove made it unavailable | `FUNCTIONAL_PARITY`; dynamic route integration and external API evidence |
| Dynamic user updates | `HandlerService.AlterInbound` | shared VLESS user manager/auth context | New email and level flow through the same route-context and stats policy | User email selected its route after API AddUser; exact local reply and selected counters | `FUNCTIONAL_PARITY`; API and pinned-client live report |
| Explicit Mux DNS routing | Go Mux normal child dispatcher | `matching_vless_udp_route` and `connect_with_decision` | UDP context and DNS destination pass through ordered rules | Explicit route reaches selected outbound; no second/balancer re-pick | Prior bypass was `INCORRECT`; red/green unit and live DNS route below |
| Unmatched Mux DNS | Go Mux normal child dispatcher | existing `DnsEngine` Mux path | No explicit matching UDP route | DNS engine serves the request, bypassing default outbound handler | `INTENTIONAL_DIVERGENCE`, documented feature; see boundary below |
| Balancer | `router.PickRoute` and strategy/observatory provider | `RuntimeRouter` / `routing::balancer` / live `HealthProvider` | Selector candidates, strategy, optional health snapshot/fallback/override | All supported strategy selection and health state transitions pass | `FUNCTIONAL_PARITY` for implemented strategies; deterministic health suite |
| Observatory health input | `app/observatory` and balancer provider | Standard/Burst runtime → shared router health provider | Probe results update shared health snapshot consumed by routing | Live-provider changes alter selection without router reload; dynamic outbounds are visible | `FUNCTIONAL_PARITY` for supported health pipeline; integration and API suites |

### Route selection, API, and runtime lifecycle

- Ordered rule tests cover first-match behavior, default route, explicit
  outbound, balancer target, missing selected handler, and blackhole. Missing
  handler setup closes/errors; it does not silently select the default.
- `TestRoute` and actual forwarding use the same matching function and context
  semantics, but `TestRoute` intentionally returns NoClue when no rule matches;
  the dispatcher then applies its default route. Live comparisons used
  matching inputs with explicit rules, so API tag and actual selected handler
  agreed.
- Rule Add/Remove tests make subsequent VLESS dispatches observe the updated
  shared runtime table. Pinned upstream also evaluates the router on each new
  dispatch. Existing TCP sessions and already-created Generic UDP/XUDP
  associations are not retroactively rerouted; their route is fixed at their
  dispatch/association boundary.
- Dynamic inbound validation/listener initialization completes before the
  handler is registered. The integration regression adds an inbound, user,
  selected Freedom outbound, and user-email route; sends a real VLESS request;
  verifies exact reply and selected-only 5/5 user payload counters; removes the
  inbound and outbound; and proves the listener port can be rebound. Existing
  failed-bind regression proves no partial inbound registry entry. Unrelated
  static handlers remain registered.
- The official Xray CLI live run added `dynamic-alt`, then `dynamic-live-in`,
  then an email-based rule. `TestRoute` and the real VLESS request both chose
  `dynamic-alt`; selected uplink/downlink counters were 78/100 while default
  blackhole uplink stayed 0. A later CLI AddUser produced
  `dynamic-added@example.test`; its rule selected `tcp-alt` and exact payload
  reply succeeded. RemoveInbound/RemoveOutbound succeeded, the listener refused
  a new connection, and the outbound was absent from ListOutbounds.
- `AlterInbound` user changes use the same dynamic auth map. Authenticated user
  level still controls the user stats policy; selected Freedom `userLevel`
  controls relay timers. Existing 4A policy regressions plus
  `runtime::outbound_manager` and Mux routed-level tests passed; the live
  explicit Freedom route used the selected outbound's configured policy.

### Balancers, Observatory, and DNS path

The actual supported strategies are `random`, `roundRobin`, `leastPing`, and
`leastLoad`; no strategy was added in this stage. Tests verify candidate
selector resolution, runtime add/remove visibility, missing/empty health,
fallback tag, explicit override, unknown/dead health samples, ordering, and
that Standard and Burst Observatory publish into the provider consumed by the
router. `routing_observatory_health` passed 19 tests; `api_observatory` passed
17; `api_burst_observatory` passed 21; `routing_observatory_dependencies`
passed 12; balancer/Geo integration passed 7. These use controlled test health
and local probes rather than external network timing.

The Mux DNS exception previously intercepted numeric `:53` before normal
selection. That meant an explicit DNS UDP rule was ignored and the query went
through the DNS engine, bypassing the selected outbound's behavior and
accounting. The bypass applied to Generic Mux UDP's DNS New and an unassociated
Keep path; it did not replace Native UDP or XUDP association routing. The Go
Mux child path dispatches through the normal router.

The correction checks the same VLESS UDP route context before using the DNS
fast path. A match passes its single `RouteDecision` into association
initialization, so selection, handler policy, and outbound accounting all use
the same decision (including balancer choice). If no route matches, the
existing Mux DNS engine behavior remains enabled as a project-specific
extension; it can still bypass default Freedom policy and outbound accounting.
Numeric Mux DNS routing is therefore no longer a bypass for explicit rules;
the unmatched fast path remains an intentional, documented divergence. The
separate domain-name Mux `:53` resolver hook remains deferred.

Regression evidence:

| Stage | Evidence |
|---|---|
| Before fix | Temporarily removed only the explicit-route check; `mux_dns_explicit_udp_route_uses_selected_blackhole_outbound` failed (exit 101, unexpected DNS response frame), demonstrating the selected Blackhole rule was bypassed. The diagnostic mutation was restored. |
| After fix | Same test passed (1 passed, 0 failed); it observes the routed dispatch and confirms no query reached the DNS engine socket. |
| Pinned-client live | Generic Mux UDP DNS to a deterministic local DNS target, default Blackhole plus explicit UDP `mux-dns-alt` Freedom route: exact DNS reply passed; `TestRoute=mux-dns-alt`; selected stats 29/60; default Blackhole uplink 0. Harness exit 0. |

### Deterministic and external regression results

The approved local-network focused run passed: `routing_dataplane` 13,
`routing_inbound_tag_e2e` 7, `routing_transport` 10,
`routing_geodata_balancer` 7, `routing_observatory_dependencies` 12,
`api_handler` 21, `api_handler_crud` 8, `api_routing` 8,
`routing_observatory_health` 19, `api_observatory` 17, and
`api_burst_observatory` 21. Library filters passed: Mux 150 with 1 ignored,
routing 62 with 1 ignored, stats 37, and outbound manager 13. The totals are
per suite and include the new dynamic inbound route regression.

The external ignored API suite used the pinned Xray 26.9.9 binary and
`/opt/homebrew/bin/grpcurl`: 11 passed, 0 failed, 0 ignored, exit 0. It covers
HandlerService, RoutingService, TestRoute/rule operations, reflection, and
StatsService. A later sandbox-only retry could not bind its local test port;
the approved local-network pass is the evidence used here. No ignore annotation
was removed.

### Representative pinned-client live integration

All live tests used the official pinned Xray client above, the rebuilt Rust
release above, deterministic local TCP/UDP/DNS targets, and local API calls.
The routing matrix report and configuration are in
`/private/tmp/vless4f4c-live-routing/report.json` and
`/private/tmp/vless4f4c-live-routing/server.json`.

| Case | Inbound / authenticated user | Route input | API result / actual handler | Exact payload and counters |
|---|---|---|---|---|
| Ordinary TCP | `routed-live-in` / `route-tcp@example.test` | TCP to local echo target; user rule | `tcp-alt` / `tcp-alt` | `routed-target-ok`; selected 78/100, default Blackhole 0/0 |
| Vision TCP | `routed-live-in` / `route-vision@example.test` | TCP Vision to same target; user rule | `tcp-alt` / `tcp-alt` | `routed-target-ok`; accumulated selected 156/200, default 0/0 |
| Native UDP | `routed-live-in` / `route-udp@example.test` | UDP to deterministic echo target | `udp-alt` / `udp-alt` | Three exact datagrams; selected 18/18 |
| Dynamic inbound and outbound | `dynamic-live-in` / `dynamic-api@example.test` | TCP to echo target; dynamic user rule | `dynamic-alt` / `dynamic-alt` | `routed-target-ok`; selected 78/100, default Blackhole uplink 0 |
| Dynamic user update | `dynamic-live-in` / `dynamic-added@example.test` | TCP to echo target; added user rule | `tcp-alt` / `tcp-alt` | `routed-target-ok`; selected stats increased, default stayed 0 |
| Generic Mux UDP DNS | Vision Mux / API user | UDP DNS target; explicit UDP port rule | `mux-dns-alt` / `mux-dns-alt` | Exact DNS response; selected 29/60, default 0 |
| Mux TCP children | Mux session / authenticated fixture email | Two TCP children, different local targets; source is `127.0.0.1`; default Blackhole | `mux-alt-direct` via conjunctive user + source rule | Plain and encrypted exact payloads; selected up/down 63/63 per case; default 0/0 |
| Generic Mux UDP children | Mux session / authenticated fixture email | Two UDP associations, distinct targets; source is `127.0.0.1`; default Blackhole | `mux-alt-direct` via conjunctive user + source rule | Plain and encrypted exact datagrams; selected 463/477 per case; default 0/0 |
| Mixed Mux TCP + Generic UDP | One Mux parent / authenticated fixture email | Two TCP and two UDP children; source is `127.0.0.1`; default Blackhole | `mux-alt-direct` via conjunctive user + source rule on every child | Exact payloads and isolation; selected 526/540; default 0/0 |
| XUDP | Mux GlobalID associations / authenticated fixture email | Distinct deterministic UDP targets; source is `127.0.0.1`; default Blackhole | `mux-alt-direct` via conjunctive user + source rule | Plain and encrypted exact payloads; two GlobalIDs per case; selected 463/477; default 0/0 |

Official client exit codes were 0 for each route-matrix case. The live scripts
used `XRAY_CONE_DISABLED=true` only for Native UDP and Generic Mux UDP, as
required to select those client paths. The stock client did not produce the
same-GlobalID cross-parent XUDP reattach sequence through the SOCKS harness;
that sequence remains covered by deterministic route/accounting owner tests.
The Xray client's Vision+Native-UDP request generated a Mux child instead of
native `command=Udp`; it is classified **NOT REACHABLE FROM CURRENT CLIENT**,
not claimed as live Native UDP evidence. QUIC to external UDP/443 was blocked
by the environment and local IPv6 echo was not set up; neither is an in-scope
route-selection failure.

The Mux, UDP, and route live artifacts are under
`/private/tmp/vless4f4c-live-mux-context-final2`,
`/private/tmp/vless4f4c-live-udp-dns-route`, and
`/private/tmp/vless4f4c-live-routing`. Harness exit codes were 0. Their cleanup
records confirm the official client, Rust server, REALITY target, TCP/UDP
target threads, and owned listeners were stopped/released. Dynamic listener
release and outbound removal were separately asserted in the API live report.

### Implementation and changed files

- `src/mux/udp_dns.rs`: create the VLESS UDP route context and return a
  matching explicit route decision for DNS fast-path dispatch.
- `src/mux/session.rs`: route matching Generic Mux DNS New and unassociated
  Keep through the ordinary UDP association when a rule matches; retain the
  existing DNS engine for unmatched traffic.
- `src/mux/packet_udp.rs`: accept an optional already-selected decision so a
  balancer is not evaluated twice when creating the association.
- `src/mux/routed_udp.rs`: share association setup between route selection and
  a caller-supplied decision, preserving handler policy and selected-tag stats.
- `tests/unit/mux/udp_dns.rs`: deterministic explicit Blackhole route
  regression.
- `tests/api_handler_crud.rs`: dynamic inbound + user rule + selected Freedom
  outbound + actual request/counter/cleanup regression.
- `scripts/live_udp_smoke/run-live-udp-smoke.sh`: route/API/counter-backed Mux
  DNS test; scoped cone setting; correct 26.9.9 Vision+Native UDP client
  limitation; XUDP marker timing.
- `scripts/live_mux_smoke/run-live-mux-smoke.sh`: default Blackhole with a
  conjunctive authenticated-user and original-source CIDR route, per-case
  StatsService queries, and exact selected/default counter assertions.
- `docs/compatibility-status.md`: explicit-route DNS boundary and 4C status.
- This closure report.

No previous statistics, policy, cancellation, Mux ownership, or XUDP
association behavior was rewritten. `RoutedUdpAssociation` still carries the
actual route decision into outbound setup and statistics attribution. Only the
DNS bypass defect was changed in production code.

### Validation and cleanup

- `cargo fmt --all -- --check`: exit 0.
- `cargo check --workspace --all-targets`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo build --release`: exit 0; release artifact SHA-256 is recorded above.
- `bash scripts/check-project-consistency.sh`: exit 0. Its one full workspace
  run passed **2,158 tests, 0 failed, 16 ignored**; library: 1,825 passed,
  0 failed, 5 ignored. All integration suites passed. Its formatting, cargo
  check, and project consistency checks also reported PASS. Full log:
  `/private/tmp/vless4f4c-consistency-final.log`.
- Focused routing/handler/API/health suites and Mux/routing/stats/outbound
  manager library filters passed with the counts recorded above.
- Approved external API run with pinned Xray and grpcurl:
  `cargo test --test api_external_interop -- --ignored --nocapture
  --test-threads=1`: 11 passed, 0 failed, 0 ignored, exit 0. A preceding
  no-escalation attempt exited 101 at its ephemeral listener bind; the
  approved local-socket rerun passed the same tests. Final complete log:
  `/private/tmp/vless4f4c-api-external-final.log`.
- Updated Mux live harness, including StatsService counter checks: exit 0 for
  plain/encrypted TCP, Generic UDP, mixed TCP+UDP, and XUDP. Both selected
  outbound directions were positive in every case and the default Blackhole
  counters remained 0/0. On its first instrumented attempt the harness lacked
  the gRPC reflection service, so grpcurl could not resolve the method; adding
  `ReflectionService` fixed the harness, and the complete rerun passed. The
  next source-context run caught invalid Xray source syntax (`127.0.0.1` must
  be expressed as CIDR); changing it to `127.0.0.1/32` made the conjunctive
  user/source route pass all plain and encrypted cases.
- Updated UDP live harness, including explicit Mux DNS route, TestRoute and
  selected/default counters: exit 0. Representative result was
  `mux-dns-alt` selected 29/60, default 0.
- Pinned-client routed TCP/Vision/Native UDP/dynamic API report:
  `/private/tmp/vless4f4c-live-routing/report.json`, status PASS; each client
  case exit 0.
- `bash -n scripts/live_udp_smoke/run-live-udp-smoke.sh
  scripts/live_mux_smoke/run-live-mux-smoke.sh`: exit 0.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/live_smoke
  -p 'test_*.py'`: 6 passed, exit 0.
- `git diff --check`: exit 0.

The single full workspace test run is the one performed inside
`scripts/check-project-consistency.sh`; that script also runs formatting,
cargo check, and project consistency checks. It used approved local socket
access because workspace tests bind TCP, UDP, and Unix sockets. No known
sandbox-denied full test run was repeated.

Live process cleanup was recorded by each harness. The routing matrix JSON
reports `client_exited`, `server_exited`, `reality_target_exited`, and both
TCP/UDP target threads as true. UDP/Mux harness traps reaped their owned
processes and local bind probes verified removed dynamic listeners could be
reused. Persistent outbound counter registrations remain by design after
connection/handler cleanup, consistent with VLESS-4F.4B.

### Remaining limitations and handoff

- **In-scope correctness blockers:** none found after the explicit Mux DNS
  route correction and final validation below.
- **Pinned-client limits:** the stock client did not force XUDP same-GlobalID
  cross-parent reattachment or Vision native `command=Udp`; the latter used a
  Generic Mux UDP child. Deterministic tests cover XUDP reattachment and route
  owner retention.
- **Intentional project-specific divergence:** unmatched numeric Mux DNS still
  uses the in-process DNS engine and bypasses a default outbound; explicit
  matching UDP rules now win first. Domain-name Mux DNS resolver support
  remains deferred.
- **Partial routing inputs:** process/attribute extraction, forced outbound
  tags, complete sniffed-destination override/routeOnly semantics, and UDP
  QUIC/uTP sniffing are not claimed as supported.
- **Unsupported/deferred:** complete VLESS outbound protocol parity, reverse
  traffic, full Xray DNS/FakeDNS behavior, unsupported transports, and
  exhaustive REALITY/transport integration remain outside this stage. The
  first-response inbound downlink accounting divergence and Go-runtime
  GetSysStats limitations documented under 4B remain unchanged.
- VLESS-4F.3 overall, 4A, 4B, and 4C are **READY**. VLESS-4F.4 overall and
  VLESS-4F overall remain **NOT_READY**. The scoped evidence is sufficient for
  VLESS-4F.4D to begin as a separate task; 4D was not started here.

## VLESS-4F.4D.1 — REALITY Accepted-Path Runtime Integration

**Status: READY (2026-12-12), scoped to the supported REALITY accepted path
into the completed forward VLESS runtime.** The pinned-source comparison,
deterministic regression suites, official-client runs, active route/statistics
check, full workspace validation and cleanup evidence are complete. No
production runtime defect was demonstrated. VLESS-4F.4D.2 and 4D.3 remain open.

### Baseline and provenance

- Initial and final local HEAD: 2ecaa4319635b18011b0df5ae7d58527eacd10f0.
- Published origin/experiment HEAD after git fetch origin experiment:
  2ecaa4319635b18011b0df5ae7d58527eacd10f0; divergence 0 0.
- Branch: experiment. The worktree was dirty at entry with the 4C source, test,
  harness and documentation edits listed in the 4C record. Those edits were
  preserved. This stage adds documentation and live-smoke harness edits only;
  no production Rust code changed. No commit or push was made.
- Pinned Xray-core: 52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120 (26.9.9), source
  at /private/tmp/vless4f4c-xray-src.
- Pinned REALITY module: 8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8, resolved
  from the pinned Xray Go module cache at
  /Users/iphizic/go/pkg/mod/github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0.
  Neither upstream reference was migrated.
- Release: /Users/iphizic/code/rust-xray/target/release/rust-xray, SHA-256
  d6de6000fcae3fff960accf0c4e319376fd0a7568b1780c767ccc9a50d7a4103.
  cargo build --release exited 0; the hash matches validated 4C because no
  production source changed.
- Official client: /private/tmp/vless4f4c-official-client/xray, Xray 26.9.9
  macOS arm64, SHA-256
  7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c.
  The different installed /opt/homebrew/bin/xray was not used.
- Preserved 4C corrections: explicit Mux DNS routing stays ahead of the DNS
  fast path; route decisions are reused; dynamic AddInbound routing remains
  covered; selected outbound attribution and encrypted Mux user/source context
  remain intact. No routing audit was repeated.

### Pinned upstream boundary and Rust path

Pinned Xray ordering is transport/internet/tcp/hub.go Listener.keepAccepting →
reality.Server → optional authenticator → v.addConn. The worker's
app/proxyman/inbound/worker.go tcpWorker.callback attaches stat.CounterConnection
after REALITY returns, adds source/local/tag/content context, calls the proxy,
then cancels and closes. Pinned REALITY tls.go Server chooses fallback during
pre-authentication and returns a REALITY connection only after isHandshakeComplete
is set following TLS 1.3 and verified ClientFinished in
handshake_server_tls13.go readClientFinished. An accepted handshake error
closes; it does not resume transparent fallback forwarding.

Pinned proxy/vless/inbound/inbound.go Handler.Process runs optional VLESS
Encryption Handshake before reading the VLESS request. Its initial read is
preserved in buf.BufferedReader; encoding.DecodeRequestHeader validates UUID,
strict Addons, command and destination. Once isfb is cleared, auth, dispatch,
route, outbound setup and relay errors return from the accepted handler.
common/mux/server.go ServerWorker.handleStatusNew derives child contexts,
restores source/local metadata when available and dispatches each child. Its
nonzero GlobalID path owns XUDP detach/reattach. app/dispatcher/default.go
DefaultDispatcher selects the route and actual handler before relay.

Rust app.rs sends only explicit RealityDecision::Fallback and pre-auth
inspection/read errors to fallback. An accepted decision enters
reality/server.rs handle_accepted_reality_client_traced; TLS or later protocol
errors return and close without fallback. It constructs the decrypted TLS
application stream, attaches inbound StatsIo at that boundary, and calls
run_inbound_transport.

transport/raw.rs run_raw_transport layers optional VLESS Encryption over the
REALITY application stream before calling the shared VLESS parser and
VlessInboundAuthContext. Parsing retains buffered bytes and strict Addons
decoding. Plain REALITY uses the same auth and RuntimeRouter while retaining
the REALITY-aware TCP/Vision/UDP/Mux relay path. Encryption uses the shared
forward handler; Vision direct relay remains blocked below Encryption as
documented. Route context retains inbound tag, authenticated email/level,
source IP/port, destination and network. Actual selected Freedom policy
supplies its timeout level; authenticated user level supplies user flags.

Native UDP executes command=Udp and drains the initial buffered packet.
Mux TCP and Generic UDP route independent children; explicit matching Mux UDP
DNS rules precede the DNS fast path. XUDP retains its GlobalID route and
accounting owner after parent detach, with its own grace/sweeper lifecycle.
Parent cancellation ends owned Mux children and generic associations.
REALITY inbound counters include decrypted application bytes and inner
Encryption records, not ClientHello or outer TLS handshake bytes. User,
inbound, selected outbound, UDP, Mux and XUDP accounting retain the independent
4B owners. Fallback includes prefix and later transport bytes but creates no
authenticated user or ordinary selected-outbound payload counters.

### Function-level integration parity matrix

| Runtime boundary | Pinned upstream function | Rust function(s) | Observable behavior / regression evidence | Classification |
|---|---|---|---|---|
| Accepted REALITY application stream | reality.Server; Listener.keepAccepting | app.rs accepted decision; handle_accepted_reality_client_traced; run_inbound_transport | Verified decrypted stream enters shared transport; live accepted marker and TLS stream tests. | FUNCTIONAL_PARITY |
| Pre-auth fallback | reality.Server | RealityDecision::Fallback; fallback relay | Invalid SNI/short ID and ordinary TLS reach local fallback; accepted count zero. | FUNCTIONAL_PARITY |
| Accepted handshake failure | reality.Server; readClientFinished | accepted handler error return | Accepted failure closes without camouflage fallback; overflow alert regression passed. | FUNCTIONAL_PARITY |
| Plain VLESS auth/header | Handler.Process; DecodeRequestHeader | run_raw_transport; handle_vless_tcp_inbound_with_auth_context; buffered parser | UUID, strict Addons, command and flow checks precede dispatch; malformed/fragmented/coalesced parser tests and live invalid-user/flow cases. | FUNCTIONAL_PARITY |
| VLESS Encryption | Handler.Process decryption Handshake | run_raw_transport; handshake_and_wrap | 1RTT and representative 0RTT over REALITY; handshake completes before VLESS parsing. | FUNCTIONAL_PARITY |
| TCP | Handler.Process; Dispatcher.DispatchLink | prepare_vless_relay_from_inbound; RuntimeRouter; TCP relay | Exact bidirectional payloads, selected route, EOF/cancellation. | FUNCTIONAL_PARITY |
| Vision | Handler.Process; dispatcher | accepted Vision relay; VisionRelayStream | Negotiated Vision flow, padding and buffered data; Rust half-close remains stronger. Plain/encrypted live. | FUNCTIONAL_PARITY |
| Native UDP | VLESS handler/dispatcher UDP path | run_prepared_udp_relay; Freedom UDP association | Actual command=Udp, initial frame drain, datagram boundaries, policy, stats and socket cancellation. | FUNCTIONAL_PARITY |
| Mux TCP | ServerWorker.handleStatusNew | Mux TCP child path | Independent target routes, child error isolation and parent cancellation tests; plain/encrypted live. | FUNCTIONAL_PARITY |
| Generic Mux UDP | ServerWorker.handleStatusNew | RoutedUdpAssociation; handle_new_with_decision | Independent ordinary UDP association and route; empty semantics deterministic; live variable datagrams. | FUNCTIONAL_PARITY |
| XUDP | ServerWorker.handleStatusNew GlobalID branch | mux/xudp.rs association manager | GlobalID-specific live markers; route/accounting survive detach; owner cleanup tests. | FUNCTIONAL_PARITY |
| Routing context | DefaultDispatcher.routedDispatch; handleStatusNew | route_context_from_vless; RuntimeRouter; RouteSocketMeta | Authenticated email and original source select alternative Freedom; destination/network retained. | FUNCTIONAL_PARITY |
| Selected policy | dispatcher-selected handler | RuntimeRouter; FreedomOutbound | Selected Freedom settings.userLevel sets timer; authenticated level sets user stats; non-Freedom has no Freedom timer. | FUNCTIONAL_PARITY |
| Inbound transport accounting | worker stat.CounterConnection around REALITY | StatsIoKind::InboundTransport on TLS app stream | Decrypted application boundary only; 4B tests and active counters. | FUNCTIONAL_PARITY |
| User accounting | dispatcher session policy | StatsConnection::start_dispatch; StatsSession | Authenticated email/level and active source-IP session; live StatsService online count 1. | FUNCTIONAL_PARITY |
| Outbound accounting | outbound counter / dispatcher link | selected outbound StatsIo | Actual selected tag increases; default Blackhole remains zero. | FUNCTIONAL_PARITY |
| Fallback accounting | fallback before proxy dispatch | fallback relay and fallback StatsIo | Prefix plus later bytes; no authenticated-user or ordinary outbound payload stats. | FUNCTIONAL_PARITY |
| Accepted protocol errors | Handler.Process after isfb=false | accepted errors in app.rs, parser and router | Malformed header, unknown UUID, flow mismatch, route failure and malformed Mux close without fallback. | FUNCTIONAL_PARITY |
| Cancellation / cleanup | inbound worker cancel/close; Mux session close | listener tasks, cancellation tokens, association owners/sweeper | Owned sockets and children end; detached XUDP retains separate lifecycle. | FUNCTIONAL_PARITY |

No row was classified INCORRECT. Exact byte-for-byte REALITY handshake
appearance is not claimed as EXACT_PARITY.

### Official-client accepted-path evidence

All live runs used release SHA-256
d6de6000fcae3fff960accf0c4e319376fd0a7568b1780c767ccc9a50d7a4103 and pinned
official Xray 26.9.9 arm64 SHA-256
7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c. Configs,
logs and captures are in the listed artifact directories; private server
configuration material was not copied into this report.

| Accepted case | Client/server config and runtime evidence | Result, route, payload, stats and exit |
|---|---|---|
| Plain TCP | /private/tmp/vless4f4c-live-routing/client-ordinary-tcp-explicit-route.json; server.json; report.json | REALITY accepted, command=Tcp, route-tcp@example.test, tcp-alt; exact routed-target-ok; selected 78/100, default 0/0; client exit 0. |
| Plain Vision TCP | client-vision-tcp-explicit-route.json in same root | flow=xtls-rprx-vision, command=Tcp, tcp-alt; exact routed-target-ok; selected 156/200, default 0/0; exit 0. |
| Plain Native UDP | client-native-udp.json in same root | command=Udp, udp-alt; three exact echo datagrams; selected 18/18; exit 0. Cone rewrite disabled only for this client config. |
| Plain Mux TCP | /private/tmp/vless4f4c-live-mux-routed-stats-final/client-plain-tcp.json and server-plain-tcp.json | Two concurrent child streams reached distinct targets; exact payload integrity, independent END, survivor continuation and cleanup; mux-alt-direct 63/63; default 0/0. |
| Plain Generic Mux UDP | client-plain-generic-udp.json and matching server in same root | No GlobalID; two associations, seven variable datagrams with exact boundaries; selected 463/477; default 0/0. Stock client did not return empty echo; deterministic tests cover empty semantics. Cone rewrite disabled only for this config. |
| Plain XUDP | client-plain-xudp.json and matching server in same root | GlobalID-specific markers, two associations, exact variable datagrams; selected 463/477; default 0/0; cleanup passed. No global cone override. |
| Encrypted TCP 1RTT | /private/tmp/vless4f4d1-encryption-harness-default/client-encryption.local.json and server-encryption.local.json | REALITY accepted → Encryption 1RTT → VLESS TCP; 6,912-byte response exactly matches README.md; client exit 0. |
| Encrypted Vision | client-encryption-vision.local.json and matching server | Encryption 1RTT and Vision path; exact README.md response; exit 0. Sequential 100-request Vision run passed 100/100. |
| Encrypted Mux TCP | client-native-mux-tcp.json and server-native-mux-tcp.log; routed pair in 4C Mux root | Encryption precedes command=Mux; two exact child streams, selected route increases and default stays zero; exit 0. |
| Encrypted Generic Mux UDP | client-native-generic-mux-udp.json and server log | command=Mux, xudp_global_id_present=false; exact echo datagrams. Cone rewrite disabled only for this config. Routed run had two associations/seven datagrams and selected 463/477. |
| Encrypted XUDP | client-native-xudp.json and server log; routed pair in 4C Mux root | GlobalID active markers; selected 463/477 and default 0/0; no global cone override. |
| Encrypted Native UDP | client-native-udp-command.json and server log | Actual command=Udp; three exact datagrams, echo ok rounds=3, relay bytes 18/18; XRAY_CONE_DISABLED=true only for this client. |
| VLESS Encryption TCP 0RTT | /private/tmp/vless4f4d1-encryption-0rtt logs and body captures | First request used 1RTT; second logged 0-RTT resume accepted; each REALITY connection was accepted; both HTTP 200 bodies were 978 bytes and compared equal; client exit 0. This is Encryption resumption, not REALITY TLS resumption. |
| Active route, policy, statistics | /private/tmp/vless4f4d1-active-online/client.json, server.json, server.log, grpc outputs, response.body | Official client source 192.168.30.220; email + 192.168.30.220/32 selected tcp-alt, default Blackhole zero. While held open, GetAllOnlineUsers contained the user, GetStatsOnline=1, selected uplink=82. Final selected counters 82/127; exact body active-stat-ok plus newline; curl exit 0. Client/server exit 0, target terminated, all five listeners rebound. |

Primary artifacts:
- Plain TCP/Vision/UDP report: /private/tmp/vless4f4c-live-routing/report.json.
- Plain/encrypted Mux probes and stats:
  /private/tmp/vless4f4c-live-mux-routed-stats-final/.
- Encryption matrix and captured bodies:
  /private/tmp/vless4f4d1-encryption-harness-default/.
- Encryption 0RTT:
  /private/tmp/vless4f4d1-encryption-0rtt/.
- Active route/statistics:
  /private/tmp/vless4f4d1-active-online/.

### Fallback, negative cases, deterministic regressions

- Invalid short ID: official client expected transport failure, curl exit 35;
  accepted complete/failed were both 0; local fallback target handled it.
  Report: /private/tmp/vless4d1-negative-short-id/report-bad-short-id-fallback.txt.
- Invalid SNI: fallback, curl exit 35 and no accepted path.
  Report: /private/tmp/vless4d1-negative-sni/report-bad-sni-fallback.txt.
- Ordinary non-REALITY TLS: OpenSSL exit 0 reached local fallback; accepted
  count zero. Report:
  /private/tmp/vless4d1-negative-ordinary-fallback/report-openssl-fallback.txt.
- Wrong VLESS UUID after accepted REALITY: unknown-vless-client-id failure;
  no fallback. Artifacts: /private/tmp/vless4d1-negative-user/.
- Both flow mismatch directions: expected client exit 35, accepted failure=1,
  no fallback. Reports are in /private/tmp/vless4d1-negative-flow/ and
  /private/tmp/vless4d1-negative-flow-reverse/.
- Overflow alert/no-fallback regression:
  cargo test --lib application_stream_overflow_is_accepted_path_error_not_fallback
  passed 1/1. Accepted reverse-command rejection and malformed Encryption
  0RTT fail-closed tests passed 1/1 each. Targeted parser/Encryption, Mux,
  Vision, Native UDP, routing, policy, statistics and XUDP suites cover
  buffering, strict Addons, initial UDP drain, empty packets, child failure
  isolation, GlobalID ownership/detach/sweeper cleanup, cancellation, socket
  release and independent accounting.
- Existing REALITY tests cover post-handshake tolerance, CCS probes, overflow
  alert handling and bounded reads; these protocol behaviors were unchanged.

Two demonstrated harness defects were corrected without production changes.
The Encryption smoke script expanded an empty Bash array under macOS Bash 3
set -u and failed before service startup; optional UDP trace arguments are now
conditional. Its Native UDP assertion expected a DEBUG marker while the server
ran at INFO; that case now enables the module DEBUG filter. The pre-fix failures
were reproduced; trace-enabled 100-request and default-mode reruns passed.
run-live-smoke.sh gained selectors for existing short-ID, SNI, wrong-UUID and
flow-mismatch phases; shell syntax and selected cases passed. No new Rust test
was needed because existing focused integration and lifecycle regressions were
adequate.

### Validation and cleanup

Targeted commands all exited 0:

- cargo test --lib reality: 661 passed, 0 failed, 2 ignored.
- cargo test --lib vless::inbound: 45 passed.
- cargo test --lib vless::encryption: 198 passed.
- cargo test --lib vless::vision: 44 passed, 1 ignored.
- cargo test --lib vless::udp_relay: 23 passed.
- cargo test --lib mux: 197 passed, 1 ignored.
- cargo test --lib routing: 65 passed, 1 ignored.
- cargo test --lib stats: 54 passed.
- cargo test --lib vless::policy: 9 passed.
- cargo test --test reality_fixture: 3 passed.
- cargo test --test routing_transport: 10 passed.
- cargo test --test routing_dataplane: 13 passed.
- cargo test --test routing_inbound_tag_e2e: 7 passed.
- cargo test --test api_stats: 19 passed.
- Python smoke acceptance tests: 6 passed.
- Focused overflow, accepted reverse-command and malformed Encryption
  0RTT regressions: one passed each.
- Updated shell scripts passed bash -n; Encryption live matrix passed with
  trace and default settings.

Final gates all exited 0: cargo fmt --all -- --check; cargo check --workspace
--all-targets; cargo clippy --workspace --all-targets -- -D warnings; cargo
build --release; bash scripts/check-project-consistency.sh; git diff --check.

The consistency script's single full workspace test run reported 2,158 passed,
0 failed, 16 ignored across 42 suite summaries. It also passed boundary, XHTTP
status, transport-entry and Mux source-of-truth checks. Full log:
 /private/tmp/vless4f4d1-check-project-consistency.log. Local socket execution
was approved; no previously sandbox-denied full test run was repeated.

Live harnesses tracked and reaped their clients, servers, local REALITY targets
and TCP/UDP targets. The active REALITY route case recorded client/server exit
0, target termination and successful rebinds for server, API, camouflage,
payload and SOCKS listeners. The 4C report records owned processes and target
threads exited; Mux probes report association cleanup and survivor continuation.
No validation-owned detached worker/listener remained.

### Remaining limitations and handoff

- In-scope correctness blockers: none demonstrated.
- REALITY TLS resumption: unimplemented. Successful 0RTT is VLESS Encryption
  resumption over separately accepted REALITY connections.
- TLS 1.3 CCM suites remain unsupported on the accepted path.
- Fingerprint, target and camouflage parity remain partial: rustls probes do
  not reproduce exact uTLS fingerprints/timing; target-probing behavior differs.
- The pinned stock client did not return empty UDP datagram echoes in the live
  Mux probe; deterministic Rust tests cover Generic UDP/XUDP empty semantics.
- Deferred: XHTTP/shared transport integration is VLESS-4F.4D.2; final transport
  configuration and closure are 4D.3. Unsupported transport combinations,
  exhaustive handshake/transport/Encryption appearance matrix, reverse/outbound
  parity, performance-only work and complete Xray parity remain separate.
- VLESS-4F.4D.1 is READY; VLESS-4F.4D, VLESS-4F.4 and VLESS-4F remain NOT_READY.
  This record was sufficient to begin 4D.2; its scoped closure is recorded
  below. VLESS-4F.4D.3 has not started.

## VLESS-4F.4D.2 — XHTTP and Shared Transport Integration

This section records the 4D.2 close snapshot. Its remaining accounting,
split-peer, timeout, and configuration findings were resolved or dispositioned
in VLESS-4F.4D.3 below; use the 4D.3 section for current status and final
artifacts.

**Status: READY**, scoped to the currently implemented XHTTP server contract
and the shared forward VLESS runtime. This does not claim full Xray XHTTP
parity. Packet-down, XHTTP XMUX, Vision-over-XHTTP, VLESS Encryption over
XHTTP, plain/TLS-only XHTTP, and HTTP/3 server support remain outside the
implemented contract.

### Baseline and provenance

- Initial and final local HEAD: `074f2504ac74a47e9f4035e3e82d1f930c427665`.
- Branch: `experiment`. The cached `origin/experiment` was the same commit;
  divergence was `0 0`. The initial worktree was clean. At close, only the
  scoped Rust, XHTTP smoke, and documentation files listed below were modified.
- `git fetch origin experiment` was attempted but could not refresh
  `.git/FETCH_HEAD` under the filesystem sandbox. This is a remote-refresh
  limitation, not evidence that the branch moved. The user-provided independent
  published baseline is `074f2504ac74a47e9f4035e3e82d1f930c427665`.
- Previous stages 4F.3 overall, 4F.4A, 4F.4B, 4F.4C, and 4F.4D.1 remain
  preserved as READY. No REALITY cryptography or raw VLESS runtime behavior was
  changed.
- Pinned Xray source: `/private/tmp/vless4d2-upstream/xray-core`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9).
- Official client:
  `/private/tmp/vless4d2-upstream/official-client/xray`, Xray 26.9.9,
  SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Rust toolchain: `rustc 1.97.1 (8bab26f4f 2026-07-14)` and
  `cargo 1.97.1 (c980f4866 2026-06-30)`.
- Final release: `target/release/rust-xray`, SHA-256
  `4bf38941aa893da72900889a790f925b5b6e79a0444fb1ee484771ba5e03cc6d`.
  Official-client runs below used this exact release. The source tree was dirty
  with the scoped changes, so the binary provenance is the release path/hash
  plus the described worktree, not a clean commit claim.

### Pinned source comparison and capability matrix

The upstream comparison covered:

- `transport/internet/splithttp/dialer.go::decideHTTPVersion` and `Dial`:
  client mode and HTTP-version selection; the client opens the download GET
  before the upload path.
- `transport/internet/splithttp/hub.go::ServeHTTP` and `upsertSession`:
  request classification, session creation/lookup, GET/POST attachment,
  logical connection construction, and peer metadata. The logical connection
  is created from the GET request, so its peer is the GET socket peer. Forwarded
  addresses are accepted only from configured trusted sockets.
- `transport/internet/splithttp/upload_queue.go`: packet sequence queue,
  reordering, and stale duplicate handling. Packet sequence starts at zero;
  concurrent upload POSTs can arrive out of order.
- `infra/conf/transport_method.go::SplitHTTPConfig.Build`: mode parsing and
  `extra` merge behavior. `extra` replaces other settings, which is why the
  live harness now nests `downloadSettings` there when sending it with client
  `extra` values.
- `proxy/vless/inbound/inbound.go` and `app/dispatcher/default.go`: the
  listener-to-shared VLESS dispatch boundary.

The pinned client auto mode is client-side selection: with REALITY it selects
stream-one by default; with REALITY plus `downloadSettings` it selects
stream-up. The server does not need a separate `auto` wire protocol. Pinned
server auto classifies stream-one POST, stream-up session POST/GET, and
packet-up sequence POST/GET request shapes. The Rust server now performs that
server-side shape selection; a download GET waits for the upload request to
identify stream-up versus packet-up. HTTP/2 is observed for the pinned
REALITY client. Upstream supports HTTP/1.1, HTTP/2, h2c, and HTTP/3 as configured;
this Rust listener is reached after accepted REALITY and does not provide
plaintext/TLS-only XHTTP or HTTP/3.

| Mode or combination | HTTP/security | Current server behavior | Evidence | Classification |
| --- | --- | --- | --- | --- |
| Default / stream-one | HTTP/2 / REALITY | One POST body is one logical duplex stream | Official client, exact local target responses | `EXPERIMENTAL_VERIFIED` |
| Client auto, no download settings | HTTP/2 / REALITY | Client selects stream-one; server auto accepts its POST | Client selection logs and request logs | `EXPERIMENTAL_VERIFIED` |
| stream-up | HTTP/2 / REALITY | GET and POST attach to one session; either attachment order works | Official client and deterministic order/race tests | `EXPERIMENTAL_VERIFIED` |
| Client auto with separate download settings | HTTP/2 / REALITY | Client selects stream-up; shared GET/POST session | Official client and exact response | `EXPERIMENTAL_VERIFIED` |
| packet-up | HTTP/2 / REALITY | GET plus numbered POST bodies assemble one ordered VLESS upload | Official client and packet sequence regressions | `EXPERIMENTAL_VERIFIED` |
| Server auto with packet-up client | HTTP/2 / REALITY | Sequence POST selects packet-up; GET attaches to that session | Final release, exact payload and request-shape evidence | `EXPERIMENTAL_VERIFIED` |
| HTTP/1.1 packet-up | HTTP/1.1 fixture | Chunked upload is bounded and streamed | 7 TCP integration tests | `PARTIAL` |
| HTTP/1.1 stream-one | HTTP/1.1 | Chunked path is rejected | Deterministic parser/integration tests | `UNSUPPORTED_COMBINATION` |
| Native UDP over stream-one | HTTP/2 / REALITY | Shared VLESS UDP relay | Official local datagram echo and counters | `EXPERIMENTAL_VERIFIED` |
| Mux TCP, generic Mux UDP, XUDP over stream-one | HTTP/2 / REALITY | Shared VLESS Mux path; XUDP is VLESS packet encoding | Official TCP/UDP probes, isolation and counters | `EXPERIMENTAL_VERIFIED` |
| packet-down | N/A | Client rejects config before dialing; direct Rust path returns 501 | Official parse error and deterministic 501 rejection test | `UNSUPPORTED_FEATURE` |
| XHTTP XMUX | HTTP/2 client pooling | No server implementation | Source and config boundary | `UNSUPPORTED_FEATURE` |
| Vision or VLESS Encryption over XHTTP | HTTP/2 / REALITY | Configuration rejected; no protocol wrapper is skipped | Startup validation regression | `UNSUPPORTED_COMBINATION` |
| Plaintext/TLS-only or HTTP/3 server | N/A | No matching listener implementation | Listener boundary inspection | `UNSUPPORTED_COMBINATION` |

The user-facing matrix is also in [XHTTP compatibility notes](../xhttp-compat-notes.md)
and `docs/compatibility-status.md`. VLESS Mux over XHTTP is not XHTTP XMUX.
Likewise, XUDP here means VLESS Mux packet encoding over stream-one, not an
XHTTP packet-down transport.

### Rust runtime trace and integration findings

Accepted REALITY application stream → XHTTP HTTP parser → mode/session
classification → logical duplex stream →
`handle_vless_tcp_inbound_with_socket_meta` shared forward handler → optional
features allowed by this transport contract → strict VLESS parse and
authentication → `RuntimeRouter` → actual selected outbound → relay and
independent accounting. All implemented XHTTP modes reach the same VLESS
handler; HTTP requests making up a split session do not each create a separate
VLESS authentication context. The handler retains the inbound tag, authenticated
email and level, destination/network, and `RouteSocketMeta` supplied by the
transport.

The split-mode Rust path starts VLESS dispatch on the upload leg and therefore
uses the upload request's peer metadata. Upstream constructs its logical
connection from the download GET and uses that peer. The official live case
used the same peer for both legs and verified source-IP routing. Rust does not
trust arbitrary `X-Forwarded-For`; it has no trusted-proxy configuration.
Different GET and POST peers or source ports can consequently differ from
upstream behavior and remain a documented `PARTIAL` source-context edge.

Stream-one retains buffered request-body bytes while handing the body to the
shared parser, so fragmentation and VLESS-header-plus-payload coalescing remain
intact. Its response is streamed while the request upload remains open. For
stream-up and packet-up, request EOF only closes the request leg, not the
logical upload. Both split managers support download-before-upload and
upload-before-download attachment, isolate session IDs, and route one logical
session into one VLESS invocation. Because stream-up and packet-up have
separate runtime registries, upload-mode attachment is serialized across them;
a same-ID cross-mode collision returns HTTP 409 instead of creating parallel
VLESS contexts. Session close and idle cleanup take the same guard so a mode
switch can occur after the old session is removed. Packet-up holds chunks from later packets
until the preceding packet is complete, accepts duplicate sequence bodies
without forwarding them twice, and bounds unique pending packets and bytes.

The mode bridges previously buffered an early response without a cap or could
silently fail to deliver response chunks if the download leg had not attached.
They now retain at most 32 chunks / 512 KiB, return queue-full/closed errors to
the VLESS relay, and serialize attachment registration. This is distinct from
the 30-second packet-up download receive timeout and 30-second default session
idle expiry. Upload post size, pending count, channel capacity and active
session counts remain bounded. HTTP leg lifetimes are not used as Freedom relay
timeouts.

Freedom forwarding remains in the shared handler and selects timeout policy
from the actually chosen Freedom outbound's `settings.userLevel`; authenticated
VLESS level still controls user-stat policy. Existing Freedom `connIdle` and
directional completion semantics are preserved. The live route case proves the
selected outbound and accounting, but no dedicated wall-clock XHTTP timeout
expiry probe was run. Routed non-Freedom handlers do not inherit Freedom
timeouts. This does not reopen the 4A policy audit.

Accounting has different physical boundaries from the upstream XHTTP listener.
Rust accepted-REALITY inbound system counters observe decrypted application
bytes before HTTP/2 parsing, so they include HTTP/2 request/response framing
and headers. User and selected-outbound VLESS stream counters attach after
XHTTP assembly and count VLESS framing and forwarded bytes, excluding HTTP
framing. The pinned Go XHTTP `stat.Connection` boundary is the logical body
stream. The final routed run recorded user/selected-outbound uplink 207 and
downlink 226; default Blackhole counters were zero. These are same-run
boundary observations, not cross-run byte equality claims. The final routed
artifact does not include an inbound system-counter snapshot.

The logical XHTTP session owns its online entry and reference count. The official
route case observed online=1 and source IP `192.168.30.220` during the held
response, then an empty online map after the official client shut down. Separate
simultaneous Native UDP/Mux/XUDP live cases and deterministic session tests
verify independent routing and cleanup. Dynamic/static user routing semantics
continue through the shared runtime; no XHTTP-specific authentication fork was
introduced.

VLESS Encryption over XHTTP is rejected during normalization because the
current XHTTP logical-stream wrapper does not run the Encryption handshake.
Passing ciphertext to VLESS parsing would be incorrect. The supported
XHTTP contract therefore has no Encryption 1RTT/0RTT case; this does not change
existing VLESS Encryption support over raw/REALITY. The shared runtime's Native
UDP, Mux TCP, generic Mux UDP, and XUDP paths do work over tested stream-one.
Vision remains fail-fast. No separate XHTTP+REALITY cryptographic code was
added; HTTP processing starts only after the accepted REALITY stream boundary.

### Defects, fixes, and regression evidence

Eight bounded integration defects were reproduced before correction:

1. Packet-up forwarded chunks from a later sequence before an earlier packet
   body had completed. `in_flight_out_of_order_packet_keeps_chunks_buffered_until_commit`
   failed before the fix with packet-body interleaving and passes after ordered
   packet commit.
2. Duplicate sequence handling advanced the expected sequence even though the
   duplicate body was not forwarded. `duplicate_packet_sequence_is_accepted_but_not_forwarded_twice`
   failed before the fix and passes after the sequence cursor became monotonic.
3. If the VLESS handler produced a packet-up response before GET attachment,
   the response could be lost; a live pre-fix run returned curl exit 52, and
   `upload_before_download_attachment_preserves_early_downlink` failed by
   timing out before the fix. The early response queue now retains it.
4. Stream-up's pre-attachment downlink vector grew beyond its intended channel
   capacity. `early_downlink_buffer_does_not_grow_past_channel_limit` failed
   before the fix; the bounded queue now returns an I/O error on overflow.
5. In server auto mode, stream-up and packet-up used separate registries, so
   concurrent upload shapes with one session ID could create two runtimes.
   `auto_mode_rejects_cross_mode_session_id_collision` failed before the fix
   because the second manager accepted that ID. A shared synchronous
   attachment guard now makes the second mode fail with `ModeConflict`/HTTP
   409. Close and idle cleanup take the same guard, and the regression covers
   both attachment orders.
6. A stale worker could append to or close a replacement session after reuse
   of the same session ID. Pointer-scoped checks now guard append, finish,
   detach, and close. `stale_upload_worker_cannot_mutate_reused_session_id`
   failed before the fix and passes after it.
7. A stale upload worker could launch its VLESS bridge against the replacement
   runtime because lookup by session ID returned the new session. The bridge
   now carries and verifies the original runtime identity.
   `stale_packet_bridge_does_not_bind_to_reused_session_runtime` and the
   extended stale-upload regression failed before the fix and pass after it.
8. A download GET arriving first in server-auto mode could attach across the
   stream-up/packet-up registries without checking the mode selected by the
   later upload. GET attachment now shares the same mode guard as upload
   attachment. `split_mode_download_attachments_reject_cross_mode_session_id_collision`
   failed before the fix and passes after it.

The deterministic pre-fix reproductions exited 101; the same regression cases
passed after correction. Pre-fix logs for the last three cases are preserved
at `/private/tmp/vless4d2-upstream/pre-fix-stale-packet-bridge.log`,
`/private/tmp/vless4d2-upstream/pre-fix-stale-stream-launch.log`, and
`/private/tmp/vless4d2-upstream/pre-fix-cross-mode-download-only.log`. The
Encryption startup rejection regression
`xhttp_reality_rejects_vless_encryption_at_startup` passes. No full HTTP
transport rewrite or unrelated VLESS refactor was made.

Production changes are in `src/config/normalized.rs` and
`src/transport/xhttp/{bridge,diagnostics,mode,packet_up,stream_up,transport}.rs`.
Focused tests are in the matching files under `tests/unit/config/` and
`tests/unit/transport/xhttp/`. The official smoke harness now nests
`downloadSettings` in Xray client `extra`, matching pinned `SplitHTTPConfig.Build`
merge semantics. The Mux/UDP helper scripts also received bounded Python
timeout handling so the combinations harnesses run on supported Python
versions; no production Mux or UDP code changed.

### Official-client evidence and artifacts

All live XHTTP runs used the pinned Xray 26.9.9 binary and final release SHA
above, with deterministic local targets. The main harness requested default,
auto, stream-one, packet-up, stream-up, and auto with separate download
settings. All six modes passed through HTTP/2 over REALITY; 12 curl requests
returned HTTP 200, with client mode-selection logs and server XHTTP request
logs. Exact response bytes are additionally recorded for packet-up/server-auto
and the route case; HTTP 200 alone is not used as integrity proof. The main
report is `/private/tmp/vless4d2-upstream/xhttp-live-final-rerun/report.txt`;
its execution log and response bodies are in the same directory.

| Case | Requested / actual path | Result and payload evidence | Artifact |
| --- | --- | --- | --- |
| Main modes | Default, auto, stream-one, stream-up, packet-up, auto+download settings; all HTTP/2 REALITY | Each mode PASS; 12 curls returned 200 and all six mode payloads matched the 55-byte request/response SHA-256 `a7a73cc6f68e6044e28abcecd194cd810ba4886da1db97c47f7bf21d26477416`; client/server logs show HTTP/2 | `/private/tmp/vless4d2-upstream/xhttp-live-final-rerun/` |
| Server auto | Explicit client packet-up; HTTP/2; POST `/{session}/0` plus GET `/{session}` | One authenticated TCP VLESS request; exact 55-byte target response, SHA-256 `a7a73cc6f68e6044e28abcecd194cd810ba4886da1db97c47f7bf21d26477416`; HTTP 200 | `/private/tmp/vless4d2-upstream/xhttp-auto-server-packet-up-final/report.json` |
| Required route/context | stream-one; HTTP/2 REALITY; route requires email `xhttp-routed@example.test` and source `192.168.30.220/32` | Exact 55-byte response/hash above; selected `xhttp-alt-freedom`; user and selected outbound 207/226; default Blackhole 0/0; online source observed and removed on disconnect | `/private/tmp/vless4d2-upstream/xhttp-routed-final/report.json` |
| Native UDP | stream-one; official datagram echo | Exact local echo; VLESS UDP command; selected counters 18/18 | `/private/tmp/vless4d2-upstream/xhttp-combinations-final/` |
| Mux TCP | stream-one; two child streams | Exact echoes, child isolation, survivor, cleanup; selected counters 63/63 | Same combinations directory |
| Generic Mux UDP | stream-one; two associations/seven datagrams | Exact payloads and isolation; selected counters 463/477 | Same combinations directory |
| XUDP | stream-one; two GlobalIDs/seven datagrams | Exact payloads and isolation; selected counters 463/477 | Same combinations directory |
| Invalid VLESS user | stream-one; HTTP/2 REALITY; pinned client UUID intentionally mismatched | XHTTP request reached the server; shared bridge failed with `vless_auth_failed` / `unknown vless client id`; no route or outbound connect; curl exit 52 expected; client/server exited 0 | `/private/tmp/vless4d2-upstream/xhttp-invalid-user-final/report.json` |
| packet-down | Official client config requested | Pinned client rejected `unsupported mode: packet-down` before issuing XHTTP requests; Rust deterministic direct rejection returns 501 | Main report and H1 integration log |
| HTTP/1.1 | Local chunked packet-up transport fixture | 7 integration tests PASS; official REALITY client H1 origin interop not verified because client selects H2 | `/private/tmp/vless4d2-upstream/validation-targeted-final/xhttp-h1.log` |

The official Xray client did not return empty datagram echoes in the generic
Mux UDP/XUDP probe; the deterministic transport suite already covers empty
datagram semantics. Unsupported Vision flow is startup-rejected and covered by
normalization/runtime tests; an official-client mismatched-flow attempt was
not run. Separate abandoned-leg sequences were not forced with the official
client; malformed HTTP/chunked bodies, upload/download disconnect, duplicate
attachment, early EOF, timeout cleanup, logical bridge cancellation, and
session isolation are covered by deterministic transport tests. The main
packet-up smoke's second download bridge remained open until the configured
idle timeout after curl closed; session timeout/cleanup tests and process/port
cleanup passed. This is recorded as an idle request lifetime detail, not a
payload failure.

The route live case used the same peer on both physical request legs. It
observed user and selected-outbound uplink 207 while the response was held and
downlink 226 after completion; the default remained zero. Online was 1 with
source `192.168.30.220` during the session and empty after client shutdown.
Client and server exited 0; the controlled target was stopped during teardown
(exit -2). The route, auto/packet-up, invalid-user, and combination reports
record successful port rebinding. All official clients and server processes
exited 0. No validation-owned listener remained bound.

### Validation and closure

The final targeted XHTTP unit suite passed 137/137, and the HTTP/1.1 chunked
integration suite passed 7/7. Final scoped filters passed: VLESS inbound 45,
VLESS Encryption 198, routing 65 (1 ignored), statistics 54, Freedom policy
29, REALITY 662 (2 ignored), Mux 197 (1 ignored), Native UDP named filter 1,
and Stats API named filter 6. Python smoke acceptance passed 6/6. Other
historical routing and API integration results remain recorded in earlier
closure sections; they were not relabeled as part of these filtered runs.

Source/docs/harness changes are limited to README, compatibility and XHTTP
notes, this closure report, the XHTTP live smoke harness, Python Mux/UDP smoke
helpers, `src/config/normalized.rs`, `src/transport/xhttp/`, and matching
XHTTP/config unit tests. Final gates passed: `cargo fmt --all -- --check`
(0), `cargo check --workspace --all-targets` (0),
`cargo clippy --workspace --all-targets -- -D warnings` (0),
`cargo build --release` (0), `bash scripts/check-project-consistency.sh` (0),
shell syntax and Python compilation checks (0), and `git diff --check` (0).
The final consistency run reported 2,175 passed, 0 failed, and 16 ignored
across 42 suite summaries. This is 17 additional passing tests over the
historical 2,158/16 baseline, with the same ignored count. The first
consistency attempt found only a missing
upstream `text/event-stream` note in the XHTTP documentation guard; after
adding the pinned-source-backed header behavior, the complete rerun passed all
status and boundary checks. A subsequent complete consistency run also passed
all status and boundary checks after the additional session-reuse regressions.

Remaining in-scope blockers: none demonstrated. XHTTP modes are experimental,
and source address selection can diverge from Go if the split request legs use
different peers. VLESS Encryption, Vision, packet-down, XHTTP XMUX, plain or
TLS-only listeners, and HTTP/3 remain unsupported as classified above. A
dedicated XHTTP Freedom-expiry measurement, official H1 origin test, official
bad-user/flow/abandoned-leg runs, exhaustive transport/Encryption matrix, and
Go reference counter comparison were not performed. VLESS-4F.4D.3 (transport
configuration/final integration closure), exhaustive interop, reverse/outbound
work, and all later roadmap stages remain deferred. VLESS-4F.4D.2 was READY at
that stage close. This section records its superseding 4D.3 findings.

## VLESS-4F.4D.3 — Transport Configuration, XHTTP Integration Gaps and Final Transport Closure

**Status: READY**, scoped to the currently implemented raw/REALITY and XHTTP
inbound paths. This closes the known XHTTP logical accounting, split-session
source context, selected Freedom policy, and configuration-boundary gaps. It
does not claim full Xray transport parity or close VLESS-4F.4E.

### Repository state and provenance

- Published baseline: `513bdb5a4d72b1f86e761d59dffb7d5c8c5acf1c`.
- Initial and final local HEAD: `513bdb5a4d72b1f86e761d59dffb7d5c8c5acf1c`.
- Branch: `experiment`; cached `origin/experiment` matches local HEAD and
  `git rev-list --left-right --count HEAD...origin/experiment` is `0 0`.
- Initial worktree was clean. `git fetch origin experiment` was attempted
  during this stage but could not open `.git/FETCH_HEAD` (`Operation not
  permitted`); the cached ref is not represented as a fresh fetch. The
  independently published baseline was supplied and verified before this
  stage. Final worktree changes are limited to scoped runtime, tests, fixture,
  and documentation files. No reset, merge, rebase, commit, or push occurred.
- Previous stages 4F.3 overall, 4F.4A, 4F.4B, 4F.4C, 4F.4D.1, and 4F.4D.2
  remain preserved as READY.
- Xray-core source: `/private/tmp/vless4d2-upstream/xray-core`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9).
- REALITY source reference: `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`.
- Official Xray 26.9.9 client:
  `/private/tmp/vless4d2-upstream/official-client/xray`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Pinned Go reference executable:
  `/private/tmp/vless4d2-upstream/xray-core/xray-reference`, SHA-256
  `65f7b06dcc5d6e523ef2b274b7008e1d89933f251f3557f922d7494b23e6d7e2`.
- Toolchain: `rustc 1.97.1 (8bab26f4f 2026-07-14)`,
  `cargo 1.97.1 (c980f4866 2026-06-30)`. Release used default Cargo features
  (`default = []`).
- Release: `target/release/rust-xray`, SHA-256
  `61eaa9850e357e2da5367ec73c4873669f0ef8bd33aaa25a0d8d3ec0bb5ff2f2`.
  The binary was built from the dirty scoped worktree and is identified by its
  digest plus source provenance, not by the clean Git SHA alone.

### XHTTP accounting correction

Pinned Go `transport/internet/splithttp/hub.go::ServeHTTP` parses HTTP before
constructing `splitConn` from a request-body reader and response writer, then
calls `h.ln.addConn(stat.Connection(&conn))`. In split modes the logical
reader is the upload queue and the logical peer is the GET request peer.
`transport/internet/splithttp/connection.go::splitConn` exposes that peer.
Outer HTTP headers and HTTP/2 frames are outside the stat connection; VLESS
request/response framing is inside it.

At the 4D.2 baseline Rust attached inbound-system accounting to decrypted
REALITY application bytes before HTTP parsing, so XHTTP counters included HTTP
headers and frame bytes. The focused logical-counter reproducer failed before
the fix (`expected 41, observed 0`). `src/reality/server.rs` now disables that
wrapper only for XHTTP. `src/transport/xhttp/bridge.rs` attaches
`StatsIoKind::InboundTransport` to the assembled logical body stream. Raw/TCP
REALITY and fallback accounting are unchanged.

This boundary counts logical body reads and accepted logical writes once.
Multiple packet-up POST bodies form one continuous input; each logical
downlink write is counted once. Partial failed writes and bytes returned with
read errors retain the shared `StatsIo` semantics. User and selected-outbound
counters retain their independent VLESS dispatcher and route boundaries.

- HTTP headers and HTTP/2 framing are excluded from inbound system totals.
- VLESS framing is included. The live example measured inbound uplink 233 =
  26-byte VLESS request prefix + 207 bytes of inner application stream, and
  downlink 228 = 2-byte VLESS response header + 226 inner response bytes.
- Mux metadata traversing the logical VLESS parent stream remains inside the
  inbound boundary. Mux parent user accounting includes VLESS Mux metadata;
  selected child outbound counters follow the actual selected route.
- An invalid-UUID bridge registers inbound uplink before authentication, as Go
  does, but creates no user counter, response body, or outbound traffic.
- The logical inbound counter remains resettable through the shared registry.

The paired final-release comparison used the pinned client, HTTP/2 over
REALITY, stream-one, identical local target, and a 55-byte fixed POST body with
SHA-256 `a7a73cc6f68e6044e28abcecd194cd810ba4886da1db97c47f7bf21d26477416`.

| Server | Active inbound up/down | Active user up/down | Active selected outbound up/down | Final inbound up/down | Final user and selected outbound up/down |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust | 233 / 179 | 207 / 178 | 207 / 179 | 233 / 228 | 207 / 226 |
| Pinned Go | 233 / 180 | 207 / 178 | 207 / 179 | 233 / 228 | 207 / 226 |

Active values were sampled during response delivery; the transient downlink
difference is observation timing. Both servers finished at identical inbound,
user, and selected-outbound totals and returned the exact response hash. No
XHTTP first-write omission was reproduced: Go's XHTTP listener uses `splitConn`,
not the syscall-backed raw/TCP connection implicated in the separately
documented buffered-response quirk. That unrelated omission was not copied.
Artifact: `/private/tmp/vless4d2-upstream/xhttp-accounting-4d3/report.json`.

### Split-session GET peer correction

Go `ServeHTTP` derives `remoteAddr` from the HTTP request that creates the
logical GET connection. `upsertSession` can run when either leg arrives first,
but the eventual GET owns the split connection's peer. Forwarded addresses are
used only when socket settings mark them trusted.

The 4D.2 Rust path launched the VLESS bridge from upload work and retained the
upload peer. The before-fix routing control used distinct peers: GET
`192.0.2.10:41001` matches a source IP/port rule; upload `192.0.2.20:42002`
resolves to default. Rust now publishes GET `RouteSocketMeta` through a watch
channel and waits for it before stream-up or packet-up bridge dispatch. It
does not trust arbitrary `X-Forwarded-For`.

Deterministic tests cover GET-first and upload-first for stream-up and
packet-up, distinct IPs/ports, same IP with different ports, missing GET,
duplicate GET, cancellation, concurrent sessions, cross-mode collision, stale
workers, and session-ID reuse. The actual packet-up runtime regression forwards
a VLESS request through `RuntimeRouter` to a loopback target. The GET peer
selects `get-peer`; the upload-peer control selects default. OnlineMap records
only `192.0.2.10` while active and is empty after close. Selected outbound
counters rise while default stays 0/0. Stream-up uses the same policy-aware
bridge entrypoint and GET-peer wait.

The official final-release packet-up run observed POST sequence 0 plus GET,
one VLESS TCP dispatch, exact response hash, and client/server exit 0. It used
the same local peer on both legs; distinct peers remain deterministic runtime
evidence. Artifact:
`/private/tmp/vless4d2-upstream/xhttp-auto-server-packet-up-final/report.json`.

### Freedom policy and session lifecycle

XHTTP bridge calls previously failed to propagate the inbound's
`VlessInboundPolicy` into the shared VLESS handler. The pre-fix timeout
diagnostic had selected Freedom `userLevel=1` but default relay policy. The
bridges now pass the policy for stream-one, stream-up, and packet-up.
HandlerService AddInbound now builds its auth context with the same startup
policy; a dynamic XHTTP test checks inherited timeout values.

The final-release timeout case used authenticated user level 0 with
`connIdle=15`, `uplinkOnly=12`, `downlinkOnly=11`, and an explicit route to a
Freedom outbound at `settings.userLevel=1` with `connIdle=5`, `uplinkOnly=4`,
`downlinkOnly=3`. Blackhole was the default and was not selected. XHTTP session
and packet-up receive defaults were 30 seconds; request and connection
timeouts exceeded this relay expiry. The VLESS handshake timer remained tied
to the authenticated level. Sixty-six bytes echoed exactly over 2.725 seconds;
after activity stopped the target received EOF after 8.279 seconds, consistent
with the sampled 5-second Freedom policy. The target socket closed and client
and server exited 0. Deterministic paused-time tests cover idle sampling and
directional timeout sequences. Artifact:
`/private/tmp/vless4d2-upstream/xhttp-freedom-timeout-4d3/report.json`.

Lifecycle tests cover upload without GET, GET without upload, cancellation
before attachment and during forwarding, early downlink data, pending packet
queues, duplicate/out-of-order uploads, stale worker rejection, ID reuse, and
listener shutdown. The early response queue remains bounded at 32 chunks / 512
KiB. Cross-mode collisions fail with conflict; close and idle cleanup remove
only the runtime identity they own. The official client does not expose a
reliable control for every individual abandoned-leg interleaving, so those
sequences are deterministic tests; ordinary stream-up and packet-up forwarding
pass live.

The timeout harness's immediate SOCKS-port bind probe briefly saw the port
unavailable while TCP close settled. The final follow-up found no listener on
that port and successfully rebound all four harness ports (`64198`–`64201`)
with `SO_REUSEADDR`. No owned process or outbound target socket remained.

### Transport configuration and dynamic consistency

Startup JSON goes through `normalize_config`. HandlerService AddInbound decodes
and validates its typed config before creating or registering a listener.
Normalization errors therefore do not create partial listeners. Startup JSON
VLESS listeners require REALITY; plain VLESS raw/TCP remains supported through
the dynamic HandlerService path.

| Transport / alias | Security | VLESS flow / Encryption | Normalization | Listener path / runtime result | Classification |
| --- | --- | --- | --- | --- | --- |
| `raw`, legacy `tcp` | REALITY | empty or supported TCP Vision; none, 1RTT, supported 0RTT | aliases normalize to RawTcp | shared raw transport and VLESS handler | Supported scoped path |
| `xhttp`, `splithttp` | REALITY | empty flow; VLESS Encryption rejected | both normalize to XHTTP | accepted REALITY stream → HTTP parser → shared VLESS bridge | Experimental HTTP/2 path |
| XHTTP default, stream-one, stream-up, packet-up, client/server auto, tested auto download settings | REALITY | empty flow, VLESS decryption `none` | startup and HandlerService typed configs | HTTP/2 listener; split modes use GET peer and one VLESS dispatch | Experimental verified |
| Native UDP, VLESS Mux TCP, generic Mux UDP, XUDP | REALITY + XHTTP stream-one | shared VLESS commands; not XHTTP XMUX | accepted | shared VLESS UDP/Mux handlers | Experimental verified |
| Plain `raw` / `tcp` | none | empty flow; Encryption none tested | startup JSON explicitly rejected; HandlerService accepts | dynamic raw listener only | Scoped dynamic support |
| Raw/TCP | TLS only | any | explicit Unsupported at startup; dynamic stream decoder rejects | no TLS-only VLESS listener | Unsupported combination |
| XHTTP / SplitHTTP | none or TLS | any | explicit Unsupported at startup; dynamic typed config rejects before registration | no plaintext/TLS XHTTP listener | Unsupported combination |
| XHTTP | REALITY | Vision or VLESS Encryption | rejected at normalization and dynamic AddInbound | no listener/partial handler | Unsupported combination |
| REALITY gRPC | REALITY | n/a | explicit Unsupported | no gRPC listener | Unsupported transport |
| REALITY WebSocket | REALITY | n/a | explicit InvalidInput | no WebSocket listener | Unsupported transport |
| REALITY KCP/mKCP, HTTPUpgrade, Hysteria, unknown network | REALITY | n/a | explicit transport error | no raw fallback | Unsupported transport |
| XHTTP packet-down / XMUX | REALITY | n/a | packet-down returns 501 to direct requests; official client rejects its mode; no XMUX bridge | unavailable | Unsupported feature |
| HTTP/1.1 packet-up chunked upload | HTTP/1.1 local fixture | empty flow | bounded parser accepts | local fixture only | Partial; no official H1 origin claim |
| HTTP/1.1 stream-one chunked upload | HTTP/1.1 | empty flow | rejected | no stream-one bridge | Unsupported combination |

VLESS Mux TCP and generic Mux UDP are VLESS features inside the XHTTP logical
stream, not XHTTP XMUX. VLESS XUDP is VLESS packet encoding, not XHTTP
packet-down. VLESS Encryption 0RTT is separate from REALITY TLS resumption.
The HandlerService XHTTP add/remove test verifies listener count, inherited
policy, and port release; dynamic Vision/XHTTP rejection leaves listener count
unchanged. Startup normalization explicitly rejects standalone plaintext/TLS
XHTTP, startup-only plain VLESS, and TLS-only VLESS.

### Final current-release live matrix

All rows use final Rust release SHA-256
`61eaa9850e357e2da5367ec73c4873669f0ef8bd33aaa25a0d8d3ec0bb5ff2f2` and
official client SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`, except
the explicit pinned Go reference column.

| Case | Requested / actual path | Result | Artifact |
| --- | --- | --- | --- |
| Raw/REALITY baseline | ordinary TCP, VLESS Encryption 1RTT, Vision, Native UDP, accepted-path rejection, pre-auth fallback, raw/tcp aliases | 40 phases pass, 0 failures; exact local HTTP target and negative/fallback probes | `/private/tmp/vless4d2-upstream/raw-reality-final-release-4d3/report.txt` |
| Encryption 1RTT | TCP modes, Vision, Mux TCP, XUDP, Native UDP, generic Mux UDP | All 9 scoped live rows pass with local targets | `/private/tmp/vless4d2-upstream/vless-encryption-final-release-4d3/` |
| Native UDP / Mux / XUDP | raw/REALITY with local UDP targets | Native UDP, generic Mux UDP, XUDP, DNS/STUN, blackhole routing, StatsService pass | `/private/tmp/vless4d2-upstream/udp-final-release-4d3/` |
| XHTTP mode matrix | default, stream-one, stream-up, packet-up, client auto, auto + separate download; HTTP/2 over REALITY | Six supported modes pass; 12 curl operations return 200 and exact response hash; packet-down client parse rejects before XHTTP request | `/private/tmp/vless4d2-upstream/xhttp-final-release-4d3/report.txt` |
| Server auto packet-up | packet-up client; server auto; POST sequence 0 plus GET | One VLESS TCP auth/dispatch, exact hash, client/server 0, all four ports rebound | `/private/tmp/vless4d2-upstream/xhttp-auto-server-packet-up-final/report.json` |
| Go/Rust accounting | stream-one HTTP/2 REALITY; same official client, fixed body, local target | Final totals match: inbound 233/228, user 207/226, selected Freedom 207/226; exact payload hash | `/private/tmp/vless4d2-upstream/xhttp-accounting-4d3/report.json` |
| XHTTP route / online | stream-one source route | `xhttp-alt-freedom` 207/226; Blackhole 0/0; online IP present while active and empty after close | `/private/tmp/vless4d2-upstream/xhttp-routed-final/report.json` |
| XHTTP Native UDP / Mux / XUDP | stream-one; VLESS Udp/Mux commands | All four exact local probes pass; selected outbound rises and default remains zero | `/private/tmp/vless4d2-upstream/xhttp-combinations-final/report.json` |
| XHTTP invalid UUID | accepted REALITY then XHTTP VLESS auth failure | No response body or outbound route; curl 52 expected; client/server 0; no fallback | `/private/tmp/vless4d2-upstream/xhttp-invalid-user-final/report.json` |
| Freedom expiry | XHTTP stream-one; level-0 user routed to level-1 Freedom; Blackhole default | 66 exact bytes; EOF at 8.279s under sampled 5s `connIdle`; target socket closed | `/private/tmp/vless4d2-upstream/xhttp-freedom-timeout-4d3/report.json` |
| HTTP/1.1 boundary | local chunked packet-up fixture | 7 integration tests pass; no official H1 origin claim | `tests/xhttp_h1_chunked_live_probe.rs` |

The final UDP runner reports external QUIC/UDP 443 blocked by environment and
IPv6 XUDP not tested. The pinned client does not expose distinct source peers
on split legs and does not naturally trigger XUDP cross-parent reattach; those
behaviors have deterministic coverage. HTTP/1.1 evidence is a local fixture,
not official-client origin interoperability.

### Implementation and before/after regressions

- Moved XHTTP inbound `StatsIo` to the logical body bridge only; raw/REALITY
  counters remain unchanged. Red/green logical counter, reset, invalid-auth,
  partial-I/O, Go-reference, and live-total evidence is above.
- Replaced upload-peer dispatch context with GET-selected source metadata in
  stream-up and packet-up; route, online IP, split ordering, cancellation, and
  stale-session tests pass.
- Propagated selected Freedom policy through XHTTP bridge calls and dynamic
  HandlerService auth context; live expiry and dynamic inherited-policy checks
  pass.
- Made startup plaintext/TLS XHTTP, startup-only plain VLESS, and TLS-only
  VLESS explicit normalization rejections. Dynamic plain raw/TCP remains
  supported through HandlerService.
- No REALITY crypto, raw transport, VLESS parser, shared router, Mux, or XUDP
  runtime behavior was rewritten for these fixes.

Changed files: `src/config/normalized.rs`, `src/reality/server.rs`,
`src/runtime/inbound_manager.rs`, `src/transport/xhttp/{bridge,mod,packet_up,
stream_up,transport}.rs`, `src/vless/inbound.rs`, matching files under
`tests/unit/config`, `tests/unit/stats`, and `tests/unit/transport/xhttp`,
`tests/api_handler_crud.rs`,
`tests/fixtures/remna/reality_vless_api_config.json`, `README.md`,
`docs/compatibility-status.md`, `docs/xhttp-compat-notes.md`, and this report.

### Validation and closure

Before final aggregate validation, the targeted runs passed: XHTTP module 143,
HTTP/1.1 integration 7, normalized configuration 15, HandlerService CRUD 10,
VLESS inbound 18, stats session 14, Freedom policy 9, routing 62 passed / 1
ignored. Focused accounting, invalid-auth, GET-peer runtime, sampled timeout,
partial-write, and dynamic-policy tests passed. `cargo build --release` exited
0 and produced the release digest above. The consistency script's single
`cargo test` execution exited 0: the library target reported 1,851 passed, 0
failed, and 5 ignored; all integration targets completed without failures.
`cargo fmt` and the script's default `cargo check` also passed. Its overall
exit was 1 only because the packet-up documentation assertion ran before the
notes spelled out `text/event-stream` and `501 Not Implemented`. After that
documentation correction, the exact packet-up static assertion passed;
`cargo fmt --all -- --check`, `cargo check --workspace --all-targets`,
`cargo clippy --workspace --all-targets -- -D warnings`, Python smoke
acceptance (6 passed), shell syntax checks, and `git diff --check` all exited
0. The full consistency script was not rerun because it includes the same full
workspace test suite; its test execution already passed, and the sole failed
static assertion was rerun successfully after the docs fix.

No live production changes followed the final release build. Harnesses stopped
their owned client/server processes and target listeners. Registry assertions
cover session and worker cleanup; target sockets closed on expiry. The
timeout-case SOCKS port had a transient immediate bind delay; a later listener
inspection found no listener and all four ports rebound.

### Remaining limitations and next stage

- In-scope correctness blockers demonstrated in 4D.3: none remain.
- Unsupported: plaintext or TLS-only XHTTP, TLS-only VLESS startup, REALITY
  gRPC/WebSocket, XHTTP packet-down, XHTTP XMUX, Vision over XHTTP, VLESS
  Encryption over XHTTP, and HTTP/3 XHTTP server.
- Experimental: XHTTP stream-one, stream-up, packet-up, auto, and the tested
  Native UDP/Mux/XUDP combinations remain scoped to HTTP/2 over REALITY.
- Official-client limits: distinct split-leg peers and XUDP parent reattach
  require deterministic tests; official HTTP/1.1 origin interoperability is
  not claimed.
- Environmental limits: QUIC UDP/443 could not reach its external peer and
  IPv6 XUDP was not run.
- Intentional differences: raw/TCP first-buffered-response accounting
  behavior is not imitated where XHTTP's logical stream does not exhibit it;
  forwarded peer headers are not trusted without trusted-proxy settings.
- Deferred: VLESS-4F.4E, exhaustive 4F.5 interoperability, reverse/outbound
  work, performance-only work, and canonical multi-run smoke closure.

VLESS-4F.4D.3 and scoped VLESS-4F.4D are READY. VLESS-4F.4E can safely begin
as a separate stage after this handoff. This task did not start 4F.4E.

## VLESS-4F.4E — Integration Final Closure

**Status: READY** for the documented supported forward VLESS scope. VLESS-4F.4
is READY. This does not mark VLESS-4F.5 or VLESS-4F.6 complete and does not
claim full Xray-core parity.

### Baseline and provenance

- Branch: `experiment`.
- Initial local HEAD: `2b1dcd6e36f2efa23dcc3a62dab173c9136e7051`.
- Independently verified published HEAD: `2b1dcd6e36f2efa23dcc3a62dab173c9136e7051`.
- `git fetch origin experiment` succeeded. Fresh `origin/experiment` resolved
  to the same SHA; divergence was `0 0`. The initial worktree was clean.
- Final local HEAD is unchanged at `2b1dcd6e36f2efa23dcc3a62dab173c9136e7051`.
  Final worktree changes are only the stream-up lifecycle fix and regression,
  plus the four scoped status/closure documents. No reset, merge, rebase,
  commit, or push occurred.
- Previous stages 4F.3 overall, 4F.4A, 4F.4B, 4F.4C, and 4F.4D remain
  preserved as READY within their recorded scopes.
- Xray-core source: `/private/tmp/vless4d2-upstream/xray-core`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9).
- REALITY source module: `/Users/iphizic/go/pkg/mod/github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0`, reference
  `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`.
- Official Xray 26.9.9 client: `/private/tmp/vless4d2-upstream/official-client/xray`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
- Pinned Go reference: `/private/tmp/vless4d2-upstream/xray-core/xray-reference`, SHA-256
  `65f7b06dcc5d6e523ef2b274b7008e1d89933f251f3557f922d7494b23e6d7e2`.
- Toolchain: `rustc 1.97.1 (8bab26f4f 2026-07-14)`;
  `cargo 1.97.1 (c980f4866 2026-06-30)`. Release used default Cargo
  features (`default = []`).
- Final release: `target/release/rust-xray`, SHA-256
  `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.
  This digest identifies the dirty scoped worktree binary, not a clean commit
  build. The prior 4D.3 release SHA `61eaa9850e357e2da5367ec73c4873669f0ef8bd33aaa25a0d8d3ec0bb5ff2f2` remains historical evidence.

### Consolidated integration guarantees

These are carried forward from the 4A–4D function matrices and exercised by
the targeted/current-release checks listed below. The full subsystem source
audits were not repeated.

| Area | Preserved runtime guarantee | Existing/current evidence |
| --- | --- | --- |
| Policy | Pre-auth handshake timeout uses inbound level 0. Authenticated user level controls user statistics. The actually selected Freedom's `settings.userLevel` controls Freedom relay timers. Non-Freedom paths do not receive Freedom timers. Dynamic XHTTP inherits configured policy. | 4A policy matrix; `connection_idle_timeout` tests; 4D.3 dynamic policy test; current stream-up expiry below |
| Statistics | User, inbound, and actual selected-outbound scopes are independent. Active counters are visible before relay completion; reset and registration semantics remain intact. OnlineMap uses the logical source. | 4B matrix; 4C current-route live report; 4D.3 XHTTP route/online report; current HandlerService and Stats API runs |
| Routing | Shared `RuntimeRouter` carries authenticated email, source, inbound, and destination into forwarding. The handler actually opened matches the selected decision; explicit Mux DNS rules precede the numeric DNS fast path; existing associations retain their route. | 4C dispatcher/runtime matrices and pinned-client route/counter matrix; current routing/Observatory suites |
| Transport | Raw/TCP and accepted REALITY use the shared VLESS path. XHTTP modes bridge one logical VLESS request. Split source context comes from GET. Inbound XHTTP counts logical body bytes, excluding outer HTTP framing. Unsupported transports reject without downgrade. | 4D.1–4D.3 accepted-path, source, accounting and config matrices; current XHTTP module and stream-up live rerun |
| Lifecycle | Native UDP cancellation, Mux child isolation, sampled Mux parent idle behavior, XUDP ownership/reassociation, and XHTTP stale-worker identity remain intact. | 3B/3C/3E and 4D.3 deterministic matrices; current XUDP owner regression and XHTTP close regression |

Representative runtime chain for raw/REALITY TCP, Vision, Native UDP, Mux TCP,
generic Mux UDP, XUDP, and VLESS Encryption is: accepted transport application
stream → optional Encryption layer → authenticated client → shared route
context → selected outbound/handler → selected Freedom policy where applicable
→ independent stats scopes → relay/association → cleanup. For XHTTP, HTTP
parsing precedes the logical body bridge, then the same VLESS/router/outbound
chain is used. Dynamic HandlerService inbounds enter that same runtime manager
and user/router state; no transport boundary reconstructs a default auth
context. Detailed function-level traces remain in the corresponding 4A–4D
sections.

### Combined route, policy, and statistics evidence

The 4C pinned-client configuration used a default Blackhole and explicitly
selected Freedom alternatives, authenticated-user and source rules, two
outbound tags, and actual StatsService counters. User, inbound, and selected
outbound counters increased at their own boundaries; default Blackhole stayed
zero. The 4D.3 XHTTP live route case recorded selected Freedom `207/226`,
Blackhole `0/0`, and the logical source IP while active. Its paired Go/Rust
accounting fixture still matches final XHTTP totals `233/228` inbound and
`207/226` user plus selected outbound; those values are fixture-specific.

The stream-up timeout case below additionally used a user-email route to
selected Freedom level 1 with a distinguishable Blackhole default. The target
received the exact request and returned its greeting and all echoes, proving
that the selected handler forwarded the payload. Authenticated user level 0
had `connIdle=15`; selected Freedom level 1 had `connIdle=5`, `uplinkOnly=4`,
and `downlinkOnly=3`. The selected Freedom timer, not the user timer or XHTTP
30-second session timeout, closed the target socket.

### XHTTP split-session Freedom timeout and lifecycle correction

Official Xray 26.9.9, HTTP/2 over REALITY, XHTTP `stream-up`, deterministic
local target. Xray's configured `stream-up` mode uses one upload POST and one
download GET for the shared session; the client debug log records the selected
mode and HTTP version. The server accepted one logical VLESS context for that
session, routed by authenticated email, and created one target connection.

| Observation | Before correction | Final release |
| --- | --- | --- |
| Request/response | Six exact 11-byte chunks; 66 bytes each direction, plus 5-byte `READY` greeting | Same exact bytes; sustained activity for 2.733 seconds |
| Selected Freedom policy | `connIdle=5`; user level 0 `connIdle=15`; XHTTP session timeout 30 seconds | Same distinct values |
| Target socket | EOF at 7.289 seconds after last activity, within the sampled window | EOF at 7.252 seconds after last activity, within the sampled window |
| Logical client / HTTP response | SOCKS logical stream stayed open through a 40-second application deadline | Clean logical EOF at 8.253 seconds after last activity; response did not wait for XHTTP session expiry |
| Session/workers | GET response receiver remained open after bridge completion | Closing the runtime drops the stored response senders after queued bytes drain; receiver reports EOF; session manager entry is removed |
| Process/socket cleanup | Owned processes exited; probe was rerun with session-specific artifacts | Official client/server exited 0; target received SIGINT shutdown; delayed `SO_REUSEADDR` rebind succeeded for all five ports |

The before/after live report and logs are under
`/private/tmp/vless4d2-upstream/xhttp-split-freedom-timeout-4e/`; the runner is
`/private/tmp/vless4d2-upstream/run_xhttp_split_freedom_timeout_4e.py`. The
first post-fix immediate bind probe reported two false negatives because of
short-lived TCP reuse state. `lsof` showed no listeners on any of the five
ports; after two seconds, PID-independent `SO_REUSEADDR` listener binds passed
for all five. This was transient reuse delay, not a listener leak. The
deterministic regression is
`bridge_completion_closes_download_response_after_queued_bytes`.

### Accounting, dynamic runtime, and API

Raw/REALITY inbound counters remain attached to the accepted decrypted
application stream and exclude outer TLS record framing. XHTTP inbound
counters remain attached to the assembled logical HTTP body and include VLESS
request/response framing while excluding outer HTTP headers and HTTP/2 frames.
User and outbound counters retain their established dispatcher/selected-handler
boundaries. The paired Go/Rust XHTTP comparison remains applicable because
accounting production code and its fixture were unchanged.

Current HandlerService CRUD tests passed 10/10, including dynamic inbound,
user route, selected outbound, XHTTP policy inheritance, rejected XHTTP config,
listener removal, and port release. Pinned Xray/grpcurl external API
interoperability passed 11/11 against the final release binary, covering
HandlerService, RoutingService, StatsService, ObservatoryService, reflection,
CLI schema, active counters, and reset. The final live API suite used Xray
26.9.9 and `/opt/homebrew/bin/grpcurl`. Existing RemnaNode fixture/API evidence
remains applicable; no new containerized RemnaNode deployment was run.

Startup/dynamic boundary remains deliberate: `raw`/`tcp` with REALITY is the
supported startup listener; plain raw/TCP without REALITY is supported through
the scoped dynamic HandlerService path; startup JSON plain VLESS and TLS-only
VLESS reject explicitly. XHTTP with REALITY supports only the documented
experimental HTTP/2 modes; plaintext/TLS-only XHTTP, Vision/XHTTP, and
Encryption/XHTTP reject before listener registration. Normalization and CRUD
tests establish no silent raw fallback, security downgrade, partial handler,
or orphan listener; unrelated configured listeners continue through the
existing runtime.

### Discovered discrepancy and correction

The pre-fix stream-up live case showed the selected Freedom timer worked at the
target socket, but the client-facing HTTP download response remained open.
`spawn_stream_up_bridge` removed the session and closed its upload input after
VLESS relay completion, while `XHttpStreamUpManager` retained the GET response
`mpsc::Sender`. The GET task therefore waited for more chunks forever. The fix
adds a single runtime-close helper used by explicit close, stale cleanup, and
bridge completion. It closes the bounded upload input and drops stored GET
senders; already queued response chunks remain readable before receiver EOF.
The regression passed after the red live case. No routing, timer, accounting,
encryption, Mux, or REALITY behavior was changed.

Changed files: `src/transport/xhttp/stream_up.rs`,
`tests/unit/transport/xhttp/stream_up.rs`, this report,
`docs/compatibility-status.md`, `docs/xhttp-compat-notes.md`, and `README.md`.

### Current-release evidence and validation

Previously recorded pinned-client evidence is reused only for paths whose
production source and configuration were not affected by the stream-up close
fix. Reused evidence includes the 4D.3 raw/REALITY 40-phase matrix, 1RTT
Encryption matrix, actual 0RTT TCP resumption, accepted-path rejection and
pre-auth fallback, XHTTP stream-one/packet-up/auto cases, selected XHTTP
accounting, route counters, and Native UDP/Mux/XUDP over stream-one. Its
validated release SHA is `61eaa9850e357e2da5367ec73c4873669f0ef8bd33aaa25a0d8d3ec0bb5ff2f2`.
The changed stream-up path was rebuilt and rerun with the final release SHA
`d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.

Current focused results:

- XHTTP module: 144 passed; includes logical accounting, source context,
  timeout propagation, bounded queues, stale identity, and session cleanup.
- New stream-up close regression: 1 passed.
- HandlerService CRUD: 10 passed.
- Runtime routing dataplane: 13 passed.
- Routing/Observatory health: 19 passed.
- RoutingService: 8 passed.
- ObservatoryService: 17 passed.
- Burst Observatory: 21 passed.
- HTTP/1.1 chunked fixture: 7 passed.
- Freedom timeout policy filters: 3 passed; selected outbound accounting: 1;
  XUDP accounting-owner reattachment: 1; REALITY accepted metadata: 1.
- Pinned Xray/grpcurl ignored external API tests: 11 passed, 0 failed, 0 ignored
  in that explicit run. They are separate from default workspace totals.
- Python smoke acceptance: 6 passed. `bash -n` passed for all shell scripts.
- `cargo fmt --all`, `cargo fmt --all -- --check`, and `cargo build --release`
  passed. `cargo check --workspace --all-targets` and
  `cargo clippy --workspace --all-targets -- -D warnings` passed.

The consistency script was inspected before execution. Its sole complete
`cargo test` run is the workspace aggregate for this stage; no duplicate full
workspace run was made. `bash scripts/check-project-consistency.sh` exited 0:
2,187 passed, 0 failed, 16 ignored across 42 test-suite summaries. The five
non-external ignored tests are the recorded local performance benchmarks; no
ignore annotations were changed. The 11 API tests ignored by default were
separately executed against the pinned client and grpcurl and passed 11/11.
The complete consistency log is
`/private/tmp/vless4e-check-project-consistency.log`.
After recording the computed totals and final artifact digests, the script's
XHTTP/transport boundary and documentation assertions were rechecked against
the final files and passed; `git diff --check` also passed. All five ports
from the final stream-up case (`52098`–`52102`) had no `LISTEN` process in
`lsof`; after two seconds, each rebound with `SO_REUSEADDR`. A PID-filtered
process scan found no split-runner, pinned Xray client, or release server
process. The full consistency suite and the explicitly run external API suite
completed their owned child-process cleanup.

### Consolidated limitation ledger

| Classification | Remaining limit or disposition |
| --- | --- |
| RESOLVED | XHTTP logical inbound accounting, GET-selected source context, selected Freedom policy inheritance, split-session bridge response EOF and sender cleanup. |
| FUNCTIONAL_PARITY | Supported empty-flow TCP, Vision TCP, Native UDP, Mux TCP, generic Mux UDP, XUDP, scoped VLESS Encryption, shared routing/API path, XHTTP supported mode forwarding and the listed counter boundaries. This does not imply full core parity. |
| INTENTIONAL_DIVERGENCE | Rust counts accepted raw/TCP response bytes where Go's first buffered response may omit initial bytes; Rust `GetSysStats` returns zero for Go runtime/GC-only fields; raw DNS unmatched numeric Mux `:53` uses `DnsEngine`; Rust's delivered-EOF handling is stronger than the stock Vision client half-close sequence; rustls target probes and camouflage timing do not reproduce exact Xray/uTLS behavior. |
| PERFORMANCE_ONLY | Vision kernel splice/zero-copy parity; current Rust direct relay uses buffered async I/O. |
| EXPERIMENTAL_VERIFIED | XHTTP `stream-one`, `stream-up`, `packet-up`, client/server `auto`, and the specifically tested HTTP/2 REALITY plus stream-one Native UDP/Mux/XUDP combinations. |
| UNSUPPORTED_FEATURE | REALITY accepted-path TLS resumption; TLS 1.3 CCM; complete Xray uTLS fingerprint/target-probe/camouflage parity; XHTTP packet-down and XMUX; HTTP/3 XHTTP server; complete FakeDNS/dokodemo DNS; full routed VLESS outbound ecosystem; reverse traffic hardening/accounting. VLESS outbound `encryption:"none"` plain TCP and `mlkem768x25519plus.native.1rtt` have deterministic foundation coverage; remaining outbound Vision, TLS, `xorpub`/`random`, `0rtt`, and ML-KEM-first NFS forms fail fast. |
| UNSUPPORTED_COMBINATION | Plaintext/TLS-only XHTTP; TLS-only VLESS; startup JSON plain VLESS; Vision or VLESS Encryption over XHTTP; REALITY over gRPC/WebSocket; HTTP/1.1 stream-one chunked upload; XHTTP modes/commands outside the listed tested combinations. |
| UNSUPPORTED_UPSTREAM_CLIENT_SEQUENCE | Stock Xray did not produce the same-GlobalID XUDP cross-parent reattach sequence, distinct split-leg source peers through the existing SOCKS harness, or the Vision application half-close sequence through the available client harness. Deterministic lifecycle/source tests cover the server paths; Rust preserves its stronger delivered-EOF behavior. |
| ENVIRONMENTAL_LIMITATION | External QUIC/UDP 443 was blocked in the 4D.3 environment. The 4D.3/4E representative runs did not add IPv6 live cases; 4F.3B has earlier IPv4/IPv6 loopback evidence. Immediate bind false negatives were transient TCP reuse; delayed `SO_REUSEADDR` rebinds succeeded. |
| DEFERRED_TO_4F5 | Exhaustive cross-product interoperability among supported transports, flows, commands, encryption appearance, and handshake modes; repeated current-release matrix validation. |
| DEFERRED_TO_SEPARATE_STAGE | Full VLESS outbound parity, reverse hardening/accounting, REALITY client/fingerprint and TLS resumption work, kernel splice, complete DNS/FakeDNS, and canonical three-run smoke closure. |
| CORRECTNESS_BLOCKER | None demonstrated after the stream-up sender-drop correction and final current-source checks. |

Additional scoped limits: Generic Mux UDP and XUDP retain their distinct
protocol-specific zero-length packet behavior: a present zero-length Generic
Mux UDP `OptionData` emits an empty datagram, while XUDP absent/present-empty
payloads do not emit one. Those cases have deterministic tests; the pinned
SOCKS client did not round-trip the empty-packet live sequences. VLESS Native
UDP is bounded by the 16-bit framing and the pinned client/host buffers (the
documented cross-client limit is around 8,190/8,192 bytes); Generic Mux UDP is
bounded at 8,192 bytes. Larger datagrams are not a supported cross-client
claim. Domain-name Mux `:53`, forced
outbound tags, full process/attribute extraction, complete sniffed-destination
and `routeOnly` behavior, and QUIC/uTP sniffing are not claimed. Trusted
forwarded-address configuration is not enabled by default; forwarded headers
are not trusted absent trusted-proxy settings. HTTP/1.1 evidence is a local
packet-up parser fixture, not official-client origin interoperability.

### VLESS-4F.5 authoritative input matrix

The categories below are the handoff contract. `REQUIRED_SUPPORTED` paths are
the existing documented scope and must retain an exact successful payload and
the correct selected runtime context. `REQUIRED_NEGATIVE` must fail explicitly
at the documented boundary without fallback or partial registration.
`DETERMINISTIC_ONLY` remains unit/in-process evidence unless 4F.5 adds an
official-client sequence. `UNSUPPORTED` is outside current support and must
not be promoted from component-level evidence alone. `CONDITIONAL_ENVIRONMENT`
requires a named local network capability; an unavailable environment is
reported separately from a product failure.

When VLESS Encryption is `none`, its handshake mode is `N/A`; the separate
REALITY TLS handshake is not a VLESS Encryption 1RTT/0RTT handshake. `0RTT` in
this matrix means ticket-based VLESS Encryption resumption only. REALITY TLS
session resumption remains unsupported.

| Transport / security / HTTP | Flow | VLESS Encryption / handshake | Command and data path | Class | Existing evidence → 4F.5 validation | Client / environment limit |
| --- | --- | --- | --- | --- | --- | --- |
| Raw/TCP / REALITY / n/a | empty | none / N/A | TCP → shared Freedom/routing stream | REQUIRED_SUPPORTED | Unit VLESS+route; official 26.9.9 4D.3 → repeat exact echo, route and counters | Local target |
| Raw/TCP / REALITY / n/a | Vision | none / N/A | TCP Vision → padded/direct relay | REQUIRED_SUPPORTED | Vision unit and 4D.3 exact payload → repeat payload and EOF | Stock client half-close sequence is limited |
| Raw/TCP / REALITY / n/a | empty | none / N/A | Native `command=Udp` | REQUIRED_SUPPORTED | Framing/UDP units and pinned 4D.3 local UDP → assert command marker and exact datagrams | External UDP/443 not required |
| Raw/TCP / REALITY / n/a | empty | none / N/A | Mux `New` TCP child | REQUIRED_SUPPORTED | Mux parser/child units and routed 4C client case → per-child destination and outbound | Local TCP targets |
| Raw/TCP / REALITY / n/a | empty | none / N/A | Mux generic UDP association | REQUIRED_SUPPORTED | Packet/session units and 4D.3 client case → association route, datagram boundaries and cleanup | Empty datagram client sequence limited |
| Raw/TCP / REALITY / n/a | empty | none / N/A | Mux XUDP GlobalID association | REQUIRED_SUPPORTED | XUDP ownership/reattach units and 4D.3 client case → payload, route, stats and detach | Cross-parent same-ID sequence deterministic-only |
| Raw/TCP / REALITY / n/a | Vision | none / N/A | Vision Mux XUDP; ordinary TCP/Native UDP are rejected | REQUIRED_SUPPORTED | Flow validation + 4D.3 Vision/XUDP → verify allowed XUDP and explicit rejects | Stock client cannot emit Vision Native UDP as native command |
| Raw/TCP / REALITY / n/a | empty | `native` / 1RTT | TCP; CommonConn | REQUIRED_SUPPORTED | Encryption units and 4D.3 client → exact HTTP body, ticket issue, stats | Use pinned official client |
| Raw/TCP / REALITY / n/a | empty | `xorpub` / 1RTT | TCP; CommonConn plus XOR appearance | REQUIRED_SUPPORTED | Mode units and 4D.3 client → exact payload and appearance-specific handshake | No implication for other commands |
| Raw/TCP / REALITY / n/a | empty | `random` / 1RTT | TCP; CommonConn plus random appearance | REQUIRED_SUPPORTED | Mode units and 4D.3 client → exact payload and appearance-specific handshake | No implication for other commands |
| Raw/TCP / REALITY / n/a | Vision | `native` / 1RTT | Vision TCP inside Encryption | REQUIRED_SUPPORTED | Encryption/Vision units and 4D.3 client → verify Encryption cannot be bypassed | Local HTTP target |
| Raw/TCP / REALITY / n/a | empty | `native` / 1RTT | Native UDP, Mux TCP, generic Mux UDP, XUDP | REQUIRED_SUPPORTED | Encryption 1RTT units and 4D.3 official client rows → independently verify each command, route and cleanup | Local TCP/UDP targets |
| Raw/TCP / REALITY / n/a | Vision | `xorpub` or `random` / 1RTT | Any command | UNSUPPORTED | Only empty-flow TCP appearance-mode live evidence exists; 4F.5 must not infer the cross-product | No supported claim until separately proven |
| Raw/TCP / REALITY / n/a | empty | `native` / actual resumed 0RTT | TCP; ticket issued on first 1RTT, reused by same official client | REQUIRED_SUPPORTED | 4F.2/4D.3 actual resume logs → repeat ticket issue, actual 0RTT acceptance, exact response | Distinct from REALITY TLS resumption |
| Raw/TCP / REALITY / n/a | empty or Vision | native / 0RTT | Native UDP, Mux TCP, generic UDP, XUDP | DETERMINISTIC_ONLY | 0RTT transport unit matrix → preserve deterministic command tests; do not relabel live | No pinned client row for these sequences |
| Raw/TCP / REALITY / n/a | empty | xorpub/random / 0RTT | Any command | UNSUPPORTED | No actual pinned-client resumed mode evidence; preserve rejection/absence of claim | No REALITY resumption implication |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | `stream-one`, single logical TCP stream | REQUIRED_SUPPORTED | 4D.3 official client/accounting → repeat body, outer-frame exclusion, route and stats; capability remains experimental | HTTP/2 only |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | `stream-up`, split POST upload + GET download | REQUIRED_SUPPORTED | 4E stream-up timeout + session units → repeat exact payload, selected policy, EOF and workers; capability remains experimental | Stock client legs share source IP |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | `packet-up`, sequenced POST bodies + GET download | REQUIRED_SUPPORTED | 4D.3 live and queue/source units → repeat ordering, one VLESS dispatch, response and cleanup; capability remains experimental | Stock client leg interleavings limited |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | Client `auto`; selected mode recorded by request shape | REQUIRED_SUPPORTED | 4D.3 six-mode official matrix → assert actual selected mode, not config label alone; capability remains experimental | HTTP/2 only |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | Server `auto`, official packet-up POST+GET sequence | REQUIRED_SUPPORTED | 4D.3 server-auto report → assert POST sequence 0, GET, one TCP VLESS dispatch; capability remains experimental | No broad auto-mode cross-product claim |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | Separate download settings (tested auto configuration) | REQUIRED_SUPPORTED | 4D.3 client report → assert actual separate download request/response behavior; capability remains experimental | Only recorded config is supported |
| XHTTP / REALITY / HTTP/2 | empty | none / N/A | Stream-one Native UDP, Mux TCP, generic Mux UDP, XUDP | REQUIRED_SUPPORTED | 4D.3 exact local probes → one logical VLESS request and correct association counters; capability remains experimental | Do not extend these rows to split modes |
| Raw/TCP / no security / n/a; HandlerService dynamic only | empty | none / N/A | TCP → dynamic listener and shared router | REQUIRED_SUPPORTED | HandlerService unit/API and 4C live dynamic case → create, route, deliver, remove, rebind | Startup JSON remains rejected |
| XHTTP / no security or TLS only / any | any | any | Any command | REQUIRED_NEGATIVE | Normalization/HandlerService reject tests → assert no listener or raw downgrade | Unsupported combination |
| Raw/TCP / TLS only / n/a | any | any | Any command | REQUIRED_NEGATIVE | Normalization tests → explicit error and no listener | Unsupported combination |
| Startup plain VLESS raw/TCP / no security / n/a | empty | none / N/A | TCP | REQUIRED_NEGATIVE | Config tests → explicit startup rejection; dynamic HandlerService row above stays supported | Intentional startup/dynamic asymmetry |
| XHTTP / REALITY / HTTP/2 | Vision or VLESS Encryption | any | Any command | REQUIRED_NEGATIVE | Normalization tests and accepted-boundary tests → no listener, no ciphertext/Vision downgrade | Unsupported combination |
| REALITY / gRPC or WebSocket / n/a | n/a | n/a | Any command | REQUIRED_NEGATIVE | Transport validation tests → explicit unsupported error, no raw fallback | Unsupported transport |
| XHTTP / REALITY / HTTP/2 | n/a | n/a | packet-down or XHTTP XMUX | UNSUPPORTED | Direct packet-down `501` and XMUX rejection tests → preserve explicit boundary | Not VLESS XUDP |
| XHTTP / REALITY / HTTP/3 | n/a | n/a | Any command | UNSUPPORTED | No HTTP/3 server implementation | Separate transport work |
| XHTTP / HTTP/1.1 | empty | none / N/A | packet-up chunked upload | DETERMINISTIC_ONLY | Seven local parser tests → preserve size/EOF/conflict behavior | No official H1 origin interoperability |
| Raw/REALITY / UDP IPv6 target | empty | none / N/A | Native UDP/Mux/XUDP IPv6 destination | CONDITIONAL_ENVIRONMENT | 4F.3B loopback evidence; no 4D.3/4E IPv6 rerun → run where local IPv6 is available | Report unavailable IPv6 separately |
| Raw/REALITY / external UDP network | empty | none / N/A | UDP/443 QUIC target | CONDITIONAL_ENVIRONMENT | 4D.3 environment blocked external UDP/443 → retry only where route is available | Not a local product failure |

4F.5 must retain distinct labels for raw/REALITY versus XHTTP; no Encryption
versus Encryption; 1RTT versus actual resumed 0RTT; TCP versus Vision; Native
UDP versus generic Mux UDP versus XUDP; and VLESS XUDP versus unsupported XHTTP
XMUX. A component implementation alone does not promote an unlisted
combination. Required results need exact payload/hash, client and server exit
codes, actual command/mode markers, selected-versus-default counters where
enabled, correct fallback/rejection behavior, and process/listener/session
cleanup. The exhaustive matrix execution remains VLESS-4F.5 and was not started.

## VLESS-4F.5A — Plain VLESS and REALITY Interoperability

### Frozen execution ledger

This ledger executes only the plain VLESS (`decryption: "none"`) raw/TCP and
REALITY scope from the authoritative input matrix above. VLESS Encryption is
`none` and its handshake is `N/A` in every case below; REALITY TLS is a separate
handshake. No Encryption or XHTTP rows are started here.

Initial repository state: branch `experiment`, local HEAD
`04690eed9fc8f1d40aef00bbe6ee6a5f4a538556`, clean worktree, and cached
`origin/experiment` at the same commit (`HEAD...origin/experiment` = `0 0`).
`git fetch origin experiment` was attempted but could not open `.git/FETCH_HEAD`
because the repository metadata is read-only in this environment. Therefore the
cached ref is not represented as a fresh fetch. The independently supplied
published baseline is `04690eed9fc8f1d40aef00bbe6ee6a5f4a538556`.

Pinned references remain Xray-core 26.9.9 at
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` and REALITY at
`8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. The official macOS arm64 Xray
26.9.9 release archive was restored from the pinned upstream release and
verified before use. The executable is
`/private/tmp/vless4d2-upstream/official-client/xray`, SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`; archive
SHA-256 is `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`.
No installed older Xray executable was substituted.

The table is frozen before execution. Result fields are updated only from
case-specific artifacts generated by the identified release and official
client. `PENDING` is not a pass.

| Case ID | Classification | Transport / security / REALITY group | Flow | VLESS Encryption / handshake | Actual command / data-plane path | Expected runtime result | Evidence / status | Actual result | Release SHA-256 | Client SHA-256 | Artifact location |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A01 | REQUIRED_SUPPORTED | raw and legacy tcp / REALITY / X25519 | empty | none / N/A | Tcp / shared routed stream | REALITY accepted; VLESS authenticated; exact bidirectional transfer; explicit Freedom route selected; counters and EOF cleanup correct | official-client live / PASS | Flow-empty `network: tcp` and raw-server alias plus legacy `tcp` client alias all accepted the pinned client. Actual command=Tcp; explicit authenticated-user/source rule selected `matrix-freedom`, default `matrix-blackhole`. HTTP GET request and full response completed bidirectionally; exact 65,536-byte response-body SHA-256 was `6fc179cfd193754e6109ad043f56d146c7e7d7c3623ffceae318266286f58388`. During the active TCP transfer StatsService showed selected outbound 89/12403 and user 89/12403; default Blackhole remained 0/0. Curl/client/server exits 0; client and server wait_exit=0; raw and tcp transport markers and accepted-path completion observed. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A01-routed-stats-final`, `/private/tmp/vless4f5a-A01-raw-server-final`, `/private/tmp/vless4f5a-A01-raw-alias-final2`, `/private/tmp/vless4f5a-A01-plain-tcp-routed-02`, `/private/tmp/vless4f5a-A01-raw-alias-01` |
| A02 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519 | xtls-rprx-vision | none / N/A | Tcp / Vision padded-to-direct relay | actual Vision flow and path; exact payload; supported EOF; route and cleanup correct | official-client live / PASS | REALITY accepted; command=Tcp; actual account flow `xtls-rprx-vision`; server logged `vision direct relay started` after the TLS-bearing request exercised Vision padded-to-direct handling. Selected `matrix-freedom`; exact 65,536-byte local HTTPS response hash `6fc179cfd193754e6109ad043f56d146c7e7d7c3623ffceae318266286f58388`; curl exit 0. Official client and server wait_exit=0; accepted path and relay completed cleanly. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A02-vision-final`, `/private/tmp/vless4f5a-A02-vision-routed-01` |
| A03 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | empty | none / N/A | Udp / native VLESS UDP relay | actual native command (no Mux); exact variable datagrams and boundaries; route, accounting, cancellation and socket release correct | official-client live; `XRAY_CONE_DISABLED=true` scoped to client / PASS | command=Udp; no Mux; three exact local datagrams of 1/17/255 bytes and boundaries; authenticated email + source + UDP port selected `native-alt`; selected outbound 273/273 and user 273/273, default Blackhole 0/0. Probe/harness exit 0; official client and Rust server wait_exit=0; association closed and local target PID exited 143 after tracked TERM cleanup. Local HTTP warmup only. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A03-native-udp-final2` |
| A04 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | empty | none / N/A | Mux / at least two isolated TCP children | distinct child IDs and target connections; exact payload; independent close and survivor; route attribution and parent cleanup | official-client live / PASS | One command=Mux parent; concurrent child IDs 1/2 to distinct loopback ports; exact payload and surviving-child transfer; independently closed child; selected `mux-alt-direct` counters 63/63, default Blackhole 0/0. Parent completion logged. Official client and server wait_exit=0; target wait_exit=143 after TERM. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A04-mux-tcp-final2` |
| A05 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | empty | none / N/A | Mux / generic UDP associations | ordinary association without XUDP GlobalID; at least two isolated associations; exact variable datagrams; route, counters and cleanup | official-client live; cone override only for this client / PASS | command=Mux; two distinct generic UDP child sessions; exact variable datagrams (1/17/128 and 3/33/255 bytes), isolation, independent termination and survivor passed; no XUDP GlobalID marker. Selected counters 463/477, default Blackhole 0/0. Official client and server wait_exit=0; target wait_exit=143 after TERM. Official client did not round-trip an empty datagram; D01 remains deterministic-only. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A05-generic-mux-udp-final` |
| A06 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | empty | none / N/A | Mux with XUDP / XUDP GlobalID associations | distinct GlobalIDs; exact variable datagrams; route, accounting, parent detachment and lifecycle release | official-client live; no cone-disabled override / PASS | command=Mux with XUDP=true for two child associations with distinct GlobalIDs `72247a1eaec64563` and `9186f745cb2f7655`; exact variable datagrams, concurrent isolation and survivor verified; selected counters 463/477, default Blackhole 0/0. Official client and server wait_exit=0; target wait_exit=143 after TERM; associations detached and released. Official empty datagram not returned; D02 remains deterministic-only. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A06-xudp-final` |
| A07 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | xtls-rprx-vision | none / N/A | Mux with XUDP / Vision XUDP child path | actual Vision and XUDP markers; exact datagrams; route, accounting and cleanup | official-client live / PASS | Actual Vision flow and command=Mux; XUDP GlobalID `9a0d05b0ee7ea309`; exact 1/17-byte datagrams; authenticated UDP rule selected `vision-xudp-alt`; selected outbound 18/18, default Blackhole 0/0, user 427/74. A preliminary Vision+Mux-TCP warmup child was rejected as required; subsequent XUDP child passed. Official client and server wait_exit=0; association expired and parent completed; local targets wait_exit=143 after TERM. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A07-vision-xudp-final2` |
| A08 | REQUIRED_SUPPORTED | raw/TCP / REALITY / X25519MLKEM768 | empty | none / N/A | One Mux parent / concurrent TCP and generic UDP children | actual same-parent mixed children; distinct identities; exact traffic; independent termination, route attribution and teardown | official-client live / PASS | One command=Mux parent held TCP child IDs 1/2 and generic UDP child IDs 3/4 concurrently; exact TCP and variable UDP datagrams, independent termination and survivor traffic passed; selected counters 526/540, default Blackhole 0/0; parent cleanup passed. Official client and server wait_exit=0; target wait_exit=143 after TERM. Official empty datagram not returned; D01 remains deterministic-only. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-A08-mixed-final` |
| N01 | REQUIRED_NEGATIVE | raw/TCP / REALITY pre-auth / no selected group | n/a | none / N/A | no VLESS command | invalid short ID rejected before VLESS dispatch; documented fallback observed | pinned-client live / PASS | Pinned client used invalid short ID; pre-auth REALITY fallback handled by configured local target; no accepted VLESS dispatch. Expected curl failure exit 35; official client and Rust server wait_exit=0; fallback target wait_exit=143 after TERM. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N01-short-id-final` |
| N02 | REQUIRED_NEGATIVE | raw/TCP / REALITY pre-auth / no selected group | n/a | none / N/A | no VLESS command | invalid SNI rejected before VLESS dispatch; documented fallback observed | pinned-client live / PASS | SNI `example.com` rejected before accepted path; configured local fallback target selected; no VLESS dispatch. Expected curl failure exit 35; official client and Rust server wait_exit=0; fallback target wait_exit=143 after TERM. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N02-sni-final` |
| N03 | REQUIRED_NEGATIVE | raw/TCP / ordinary TLS / no REALITY group | n/a | none / N/A | no VLESS command | configured fallback target handles ordinary non-REALITY TLS; no VLESS dispatch | local OpenSSL / PASS | OpenSSL ordinary TLS handshake exited 0 through the configured fallback target; fallback relay logged; no REALITY accepted/VLESS dispatch. OpenSSL exit=0; harness Xray client and Rust server wait_exit=0; owned targets wait_exit=143 after TERM. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | N/A (OpenSSL) | `/private/tmp/vless4f5a-N03-ordinary-tls-final` |
| N04 | REQUIRED_NEGATIVE | raw/TCP / REALITY accepted path / X25519 | empty | none / N/A | Tcp request with wrong UUID | REALITY accepted, VLESS auth rejected, selected outbound untouched, and no fallback | pinned-client live / PASS | REALITY accepted, then unknown VLESS client ID; accepted-path failure count=1; curl failed with exit 35; no fallback or selected VLESS outbound. Official client and Rust server wait_exit=0; fallback target was not contacted. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N04-wrong-uuid-final`, `/private/tmp/vless4f5a-N04-wrong-uuid-debug` |
| N05 | REQUIRED_NEGATIVE | raw/TCP / REALITY accepted path / X25519 | configured empty; client Vision | none / N/A | Tcp | flow mismatch explicitly rejected after acceptance; no fallback | pinned-client live / PASS | REALITY accepted; Vision request flow mismatched the empty-flow account; accepted-path failure count=1; expected curl failure exit 35; no fallback. Official client and Rust server wait_exit=0. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N05-flow-empty-vision-final`, `/private/tmp/vless4f5a-N05-flow-empty-vision-debug` |
| N06 | REQUIRED_NEGATIVE | raw/TCP / REALITY accepted path / X25519 | configured Vision; client empty | none / N/A | Tcp | reverse flow mismatch explicitly rejected after acceptance; no fallback | pinned-client live / PASS | REALITY accepted; empty client flow mismatched the Vision account; accepted-path failure count=1; expected curl failure exit 35; no fallback. Official client and Rust server wait_exit=0. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N06-flow-vision-empty-final`, `/private/tmp/vless4f5a-N06-flow-vision-empty-debug` |
| N07 | REQUIRED_NEGATIVE | raw/TCP / REALITY accepted path / X25519MLKEM768 | Vision | none / N/A | Mux TCP child rejected; native Udp command rejected by deterministic flow validator | Vision direct TCP remains supported; incompatible native Udp and Mux TCP paths explicitly reject | pinned-client Mux-TCP live + deterministic flow tests / PASS; native-Udp origin unavailable / IMPLEMENTED_UNVERIFIED client sequence | Pinned client reached accepted flow with Mux TCP child and server rejected it with `vision mux accepts only udp child substreams`; client/server wait_exit=0. Stock SOCKS UDP conversion produced command=Mux generic UDP with no XUDP ID, so no native command=Udp rejection was claimed. `validate_flow_rejects_vision_udp` and Vision/Mux flow tests passed. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-N07-vision-mux-tcp-final`, `/private/tmp/vless4f5a-N07-vision-native-udp-final`, `/private/tmp/vless4f5a-validation/targeted-validate_flow_.log` |
| N08 | REQUIRED_NEGATIVE | synthetic REALITY accepted application stream / group N/A | none | none / N/A | malformed VLESS version byte | accepted-path close, no successful auth, no fallback, resources released | deterministic accepted-stream fixture / PASS | Synthetic accepted REALITY application stream carried a valid UUID and malformed VLESS version; parser returned `InvalidData` (`unsupported vless request version`); fallback listener remained untouched. Test command exit=0. Existing REALITY overflow no-fallback alert regression also passed. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/accepted-malformed-vless.log`; `tests/unit/vless/reverse_integration.rs`; overflow log `/private/tmp/vless4f5a-validation/application_stream_overflow_is_accepted_path_error_not_fallback.log` |
| D01 | DETERMINISTIC_ONLY | raw/TCP / VLESS Mux | empty | none / N/A | Generic Mux UDP present-empty OptionData | preserve presence and protocol-specific empty-datagram semantics | deterministic regression / PASS | `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed` passed; official A05/A08 did not return empty datagrams. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed.log`; `tests/unit/mux/packet_udp.rs` |
| D02 | DETERMINISTIC_ONLY | raw/TCP / VLESS Mux | empty | none / N/A | XUDP absent/present-empty packet behavior | preserve XUDP OptionData behavior separately from generic UDP | deterministic regression / PASS | `xudp_keep_absent_and_present_empty_preserve_frame_boundary_without_forwarding` passed; XUDP empty framing remains distinct from D01. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/xudp_keep_absent_and_present_empty_preserve_frame_boundary_without_forwarding.log`; `tests/unit/mux/xudp.rs` |
| D03 | DETERMINISTIC_ONLY | raw/TCP / VLESS Mux | empty | none / N/A | same-GlobalID cross-parent XUDP reassociation | current owner accepts; stale owner rejected; association lifecycle preserved | deterministic regression / PASS | `xudp_cross_parent_reattach_reuses_association` passed; stale owner and expiry regressions also passed in the full workspace gate. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/xudp_cross_parent_reattach_reuses_association.log`; `tests/unit/mux/xudp.rs` |
| D04 | DETERMINISTIC_ONLY | raw/TCP / REALITY accepted path | Vision | none / N/A | application half-close and Vision framing edge cases | preserve stronger delivered-EOF and malformed-frame behavior | deterministic regression / PASS | `vision_relay_propagates_half_close_and_preserves_response_in_padded_and_direct_states` and `vision_fin_after_direct_transition_is_clean_eof` passed; stock client is not required to originate unsupported application half-close. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/vision_relay_propagates_half_close_and_preserves_response_in_padded_and_direct_states.log`; `tests/unit/vless/vision.rs` |
| D05 | DETERMINISTIC_ONLY | raw/TCP / VLESS Mux | empty | none / N/A | sampled Mux parent idle expiration | parent idle lifecycle matches established policy | deterministic regression / PASS | `empty_mux_parent_expires_on_its_first_idle_check` passed; parent cancellation and lifecycle tests passed in the full workspace gate. | debug test binary SHA-256 `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282` | N/A (unit test) | `/private/tmp/vless4f5a-validation/empty_mux_parent_expires_on_its_first_idle_check.log`; `tests/unit/mux/tcp.rs` |
| C01 | CONDITIONAL_ENVIRONMENT | raw/TCP / REALITY / IPv6 loopback | empty | none / N/A | Native UDP, Generic Mux UDP, XUDP to `[::1]` | run representative exact-payload cases only if local IPv6 TCP/UDP loopback is available | IPv6 available; all three live paths / PASS | IPv6 UDP bind and echo worked. Native command=Udp, generic Mux had no GlobalID, and XUDP carried GlobalID; each delivered exact 1/17/255-byte datagrams to `[::1]`. Actual selected REALITY group was `X25519MLKEM768` in server debug logs for each. All three official client/server pairs wait_exit=0; IPv6 target wait_exit=143 after TERM; all listeners released. | d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231 | 7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c | `/private/tmp/vless4f5a-C01-ipv6-local-final2` |
| C02 | CONDITIONAL_ENVIRONMENT | raw/TCP / REALITY / external network | empty | none / N/A | XUDP to external UDP/443 target | optional external reachability only; not a local acceptance dependency | not attempted / CONDITIONAL | Prior closure recorded external UDP/443 blocked; no repeat attempt because environment was unchanged. No impact on local 5A acceptance. | N/A | N/A | prior 4F.4D/4E environment record |

### 5A execution record

**Status: READY** for VLESS-4F.5A only. This does not mark VLESS-4F.5 or
VLESS-4F READY.

#### Baseline and artifact provenance

- Branch: `experiment`. Initial local HEAD and cached `origin/experiment` were
  both `04690eed9fc8f1d40aef00bbe6ee6a5f4a538556`; divergence was `0 0` and the
  initial worktree was clean. The independently supplied published commit
  matches that SHA. `git fetch origin experiment` was attempted but could not
  open `.git/FETCH_HEAD` because repository metadata is read-only here; the
  cached remote ref is not represented as a fresh fetch.
- No reset, merge, rebase, commit, or push occurred. Final changes are limited
  to this closure ledger, smoke harness process-status capture and case
  selectors, UDP probe coverage, and the deterministic accepted-malformed
  regression test.
- Pinned Xray-core source at
  `/private/tmp/vless4d2-upstream/xray-core` reports commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9). Its Go module resolves
  REALITY as `v0.0.0-20260908062103-8cdf7bf9c7f0`, corresponding to
  `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8` at
  `/Users/iphizic/go/pkg/mod/github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0`.
- Official client: `/private/tmp/vless4d2-upstream/official-client/xray`,
  `Xray 26.9.9`, commit `52a412d`, Go 1.27.1, Darwin arm64. Executable
  SHA-256: `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
  Official release archive:
  [Xray-macos-arm64-v8a.zip](https://github.com/XTLS/Xray-core/releases/download/v26.9.9/Xray-macos-arm64-v8a.zip),
  SHA-256 `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`.
  The pinned Go reference binary at
  `/private/tmp/vless4d2-upstream/xray-core/xray-reference` has SHA-256
  `65f7b06dcc5d6e523ef2b274b7008e1d89933f251f3557f922d7494b23e6d7e2`.
- Toolchain: `rustc 1.97.1 (8bab26f4f 2026-07-14)` and
  `cargo 1.97.1 (c980f4866 2026-06-30)`. Release used Cargo default features
  (`default = []`). `cargo build --release` completed successfully. The single
  release binary used for all 5A live cases is
  `target/release/rust-xray`, SHA-256
  `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.
  No production Rust code changed during 5A; the digest was recalculated at
  stage end. The accepted-malformed unit test binary SHA-256 is
  `981dd074a78a58211f8b8b2f8e6577311e58cca069e44e4585a91179ecd08282`.
- Server debug logs, not client fingerprint assumptions, record actual group
  selection: X25519 for A01/A02 and N04/N05/N06; X25519MLKEM768 for A03–A08,
  N07, and all three C01 paths. N01/N02 rejected pre-auth, N03 was ordinary
  TLS, and N08 used an already accepted synthetic application stream, so those
  rows have no negotiated group.

#### Results and corrections

- All required supported live rows A01–A08 passed against the one release SHA
  and one official-client SHA above. Exact payloads, the actual VLESS command,
  route/association evidence, counters, and named client/server wait statuses
  are in the case rows. Client and Rust server wait statuses were 0 for each
  positive and negative harness run. Harness-owned local target processes
  exited 143 after the recorded TERM cleanup. Mux child and parent teardown
  markers passed.
- Required negatives N01–N08 passed at their documented boundary. N01/N02
  reached pre-auth fallback; N03 used ordinary TLS fallback; N04–N06 closed
  after REALITY acceptance without fallback; N07 rejected the Vision Mux TCP
  child and the flow validator rejected Vision native UDP; N08 rejected a
  malformed VLESS version after synthetic REALITY acceptance. No fallback was
  counted as accepted VLESS success.
- N07 command combinations were checked against pinned Xray source
  `proxy/vless/inbound/inbound.go` and `proxy/vless/outbound/outbound.go`:
  inbound Vision explicitly rejects `RequestCommandUDP`; Vision Mux permits
  UDP child substreams, while `isMuxAndNotXUDP` rejects TCP children; ordinary
  Vision TCP remains supported. The pinned outbound converts Vision SOCKS UDP
  to Mux, so the stock client could not originate a native `Udp` negative.
  Deterministic Mux tests cover Generic UDP acceptance and TCP-child rejection;
  A07 covers the permitted Vision+XUDP path live.
- Local IPv6 TCP/UDP loopback was available. Native UDP, Generic Mux UDP, and
  XUDP to `[::1]` all passed exact payload and runtime-path checks. External
  UDP/443 was not retried because the previous environment record already
  established the route restriction; it remains conditional evidence only.
- D01–D05 remain deterministic-only and passed their focused regressions.
  Generic Mux UDP and XUDP empty-packet semantics remain separate. The pinned
  client did not round-trip the required empty datagram in A05/A06/A08. Its
  Vision SOCKS UDP path converted to Mux; that is recorded as a client sequence
  limitation, not unsupported server capability or native UDP evidence.
- The first fresh raw-alias attempt used the legacy Vision-only server fixture
  with an empty-flow client and was rejected after REALITY acceptance. The
  saved failure is `/private/tmp/vless4f5a-A01-raw-alias-final`. This was a
  harness configuration mismatch, not a product defect. The rerun used the
  matching empty-flow fixture and passed at
  `/private/tmp/vless4f5a-A01-raw-alias-final2`.
- The smoke helper now records the owned official-client and Rust-server wait
  statuses as part of cleanup. No production correction was required. The only
  Rust source change is the accepted-malformed deterministic regression test
  under `tests/unit/vless/reverse_integration.rs`. Compatibility claims did not
  need correction; no Encryption or XHTTP matrix row was run.

#### Validation and cleanup

- Focused results: REALITY `597 passed, 0 failed, 2 ignored`; VLESS `474 passed,
  0 failed, 1 ignored`; Mux `150 passed, 0 failed, 1 ignored`; routing dataplane
  `13 passed`; stats accounting `38 passed`; Freedom `12 passed`; flow validation
  `7 passed`; VLESS request parser `16 passed`; accepted-malformed and REALITY
  overflow alert regressions `1 passed` each; D01–D05 `1 passed` each.
- `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`, and
  `cargo clippy --workspace --all-targets -- -D warnings` passed. The Python
  smoke acceptance suite passed all 6 tests. Shell syntax, Python bytecode
  compilation, and `git diff --check` passed.
- The first sandboxed accepted-malformed test attempt could not bind its local
  fallback listener (`PermissionDenied`) before entering the test. The same
  focused test was rerun with the task-authorized local socket access and
  passed; no product failure occurred.
- `bash scripts/check-project-consistency.sh` exited 0, including the full
  workspace suite: 2,188 passed, 0 failed, 16 ignored across 42 suite
  summaries. The ignored tests remain 11 external Xray/grpcurl API cases and 5
  benchmarks. All documentation and transport predicates passed.
- Smoke reports verified exact payloads, local target completion, association
  closure, and server completion. The harness tracked/reaped all official
  clients, Rust servers, REALITY targets, TCP/UDP targets, and Mux probes. A
  final listener check found no owners on the case-owned HTTP/HTTPS, Stats API,
  and UDP probe ports. Existing socket-rebind and XUDP expiry regressions also
  passed.
- The A01/A02 manually controlled HTTP/HTTPS targets were stopped after their
  clients completed; the final listener check found no remaining listeners on
  those ports. Routing and accounting interpretation carries forward the
  authenticated-user statistics, selected Freedom `userLevel` timeout policy,
  and documented Go first-response accounting divergence established in the
  earlier 4F.4 closure; the 5A checks exercised representative selected-route
  and active-counter behavior without reopening those completed audits.
- Case artifacts are under `/private/tmp/vless4f5a-*`; validation logs are
  under `/private/tmp/vless4f5a-validation/`. Paths are listed per ledger row.
  VLESS Encryption 1RTT/0RTT, XHTTP/dynamic-runtime interoperability, external
  UDP/443 reachability, and VLESS-4F.5E closure remain deferred.

VLESS-4F.5 remains NOT_READY pending its separate 5B, 5C, 5D, and 5E stages;
VLESS-4F remains NOT_READY pending the final closure and 4F.6 smoke runs. The
plain VLESS evidence is complete enough for VLESS-4F.5B to begin as a separate
stage. No VLESS Encryption case was executed here.

## VLESS-4F.5B — VLESS Encryption Fresh 1RTT Interoperability

### Frozen candidate matrix

Initial state: branch `experiment`, local HEAD and freshly fetched
`origin/experiment` both `b9b62dffcf59a8364f00257bb47744fa508556ae`, divergence
`0 0`, clean worktree before this section and harness work. The fetch succeeded
after the sandbox denied the initial metadata write. The independently supplied
published baseline matches the fetched branch.

Pinned source: Xray-core 26.9.9 at
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`; REALITY reference remains
`8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. The Xray checkout is
`/private/tmp/vless4d2-upstream/xray-core`. Its VLESS Encryption server
`ClientInstance.XorMode` changes NFS relay appearance and the `random` XOR
connection wrapper before returning a `CommonConn`; the subsequent inbound
path parses Addons and `RequestCommand` independently. `proxy/vless/inbound/inbound.go`
allows Vision TCP, rejects Vision `RequestCommandUDP`, and allows Vision Mux UDP
children while rejecting TCP children through `isMuxAndNotXUDP`. No
appearance-mode condition is present in those flow/command checks. Rust follows
the same layer boundary: `handshake_and_wrap`
returns an encrypted stream before shared VLESS parse/dispatch, with explicit
Vision command checks. Thus the 24 listed appearance/command candidates have
implementation paths; prior lack of mode-specific live evidence is classified
`IMPLEMENTED_UNVERIFIED`, not `UNSUPPORTED`.

Pinned source files inspected: [Xray Encryption server](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/encryption/server.go), [VLESS inbound](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go), and [VLESS outbound flow validation](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/outbound/outbound.go). The pinned Xray `go.mod` and `go.sum` resolve REALITY to `v0.0.0-20260908062103-8cdf7bf9c7f0`; the source is cached at `/Users/iphizic/go/pkg/mod/github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0`. The [upstream REALITY commit](https://github.com/XTLS/REALITY/commit/8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8) was checked against that pin.

This matrix is frozen before 5B live execution. A fresh official Xray process
and fresh per-case client config are required for every row. VLESS Encryption
handshake evidence must be the server's `VLESS encryption 1-RTT handshake
complete` marker; REALITY TLS completion alone is not evidence. All listed
commands are after successful Encryption: `Tcp` for B01/B02, `Udp` for B03,
and `Mux` for B04–B08. B07's Vision Mux must carry XUDP children. No 0RTT case
is part of this matrix. Generated client configs use the pinned stock syntax
`mlkem768x25519plus.<native|xorpub|random>.1rtt`; the server's corresponding
appearance setting is generated from the same supported mode selector. The
fixture's secret NFS material is not copied into this ledger.

| Case | Data path | Flow | Appearance | Initial classification | Final classification / frozen expectation | Evidence required |
| --- | --- | --- | --- | --- | --- | --- |
| B01-N | Ordinary TCP | empty | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Tcp, encrypted common stream | Exact request/response, selected route/counters, handshake and cleanup |
| B01-X | Ordinary TCP | empty | xorpub | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Tcp, encrypted common stream | Same as B01-N; actual xorpub config |
| B01-R | Ordinary TCP | empty | random | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Tcp, encrypted common stream | Same as B01-N; actual random config |
| B02-N | Vision TCP | Vision | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Tcp, Vision relay | Exact body, Vision path, route/accounting, cleanup |
| B02-X | Vision TCP | Vision | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B02-N; no Encryption bypass |
| B02-R | Vision TCP | Vision | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B02-N; no Encryption bypass |
| B03-N | Native UDP | empty | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Udp | Exact variable datagrams/boundaries, route, cancellation, release |
| B03-X | Native UDP | empty | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B03-N; cone rewriting disabled only here |
| B03-R | Native UDP | empty | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B03-N; cone rewriting disabled only here |
| B04-N | Mux TCP | empty | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Mux | Same-parent concurrent children, exact data, routes, cleanup |
| B04-X | Mux TCP | empty | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B04-N |
| B04-R | Mux TCP | empty | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B04-N |
| B05-N | Generic Mux UDP | empty | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Mux | Two associations, no GlobalID, exact datagrams, cleanup |
| B05-X | Generic Mux UDP | empty | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B05-N |
| B05-R | Generic Mux UDP | empty | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B05-N |
| B06-N | XUDP | empty | native | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED; fresh 1RTT, Mux | Two GlobalIDs, exact datagrams, detach/release |
| B06-X | XUDP | empty | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B06-N |
| B06-R | XUDP | empty | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B06-N |
| B07-N | Vision plus XUDP | Vision | native | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Fresh 1RTT, Vision flow, Mux/XUDP GlobalIDs, exact payload |
| B07-X | Vision plus XUDP | Vision | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B07-N |
| B07-R | Vision plus XUDP | Vision | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B07-N |
| B08-N | Mixed Mux TCP and Generic UDP | empty | native | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | One parent, concurrent distinct children, exact data/routes/cleanup |
| B08-X | Mixed Mux TCP and Generic UDP | empty | xorpub | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B08-N |
| B08-R | Mixed Mux TCP and Generic UDP | empty | random | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED; official client PASS | Same as B08-N |

Source-backed restrictions outside the cross-product are retained: Vision
native UDP and Vision Mux TCP children are rejected. Vision Generic Mux UDP and
XUDP child paths are supported by the Rust dispatcher; generic UDP acceptance
is deterministic-only here, while B07 supplies live Vision+XUDP evidence in
all three appearance modes. The stock Xray client is not modified. All 24
candidate combinations completed with fresh-client 1RTT evidence; every row is
now `REQUIRED_SUPPORTED` for this forward server scope.

### 5B execution ledger

**Status: READY.** This closes only the 5B fresh 1RTT server-side matrix; it
does not close VLESS-4F.5 overall and makes no live 0RTT claim.

Release identity R1 for every row: SHA-256
`d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.
Official client identity C1 for every row: SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
All were executed against fresh Xray client processes and independent case
configs. Rust logs separately record REALITY TLS completion, selected REALITY
key share group `X25519MLKEM768`, VLESS Encryption `1-RTT handshake complete`,
auth, flow, command, and runtime markers. The TLS cipher suite was
`TLS_AES_256_GCM_SHA384`. The stock client completed the ticket-bearing 1RTT
response; ticket bytes remained opaque and were not reused between client
processes. No shared secret, ticket, or private key was recorded.

TCP payload rows use an exact 65,536-byte deterministic body, SHA-256
`0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef`.
Native UDP rows echoed exact datagrams with lengths 1, 17, and 255 and retained
each boundary and hash. Generic Mux UDP rows used two independent associations
and exact 1/17/255-byte datagrams per association, with no XUDP GlobalID
markers. XUDP rows used two distinct GlobalIDs and exact variable-sized
datagrams. Vision+XUDP rows carried the Vision flow and XUDP markers on the
same encrypted parent. The stock client did not round-trip an empty UDP packet;
existing deterministic present-empty OptionData and XUDP Keep tests remain the
evidence for those protocol-specific semantics.

The expected and observed route matched: `matrix-freedom` for the TCP/UDP
runner and `mux-alt-direct` for the Mux runner. The TCP/UDP fixture authenticated
user level 1 while Freedom used `userLevel: 0`; its route matched both the
authenticated email and original source `127.0.0.1/32`. Selected-outbound
counters and authenticated user counters increased while the connection was
live. The configured `matrix-blackhole` default outbound remained at 0/0.
Inbound raw/REALITY totals retain the established transport-accounting
boundary; randomized handshake overhead was not compared to application-byte
counters. Mixed-Mux tests used one
parent and concurrent TCP/Generic UDP children, verified distinct child
identities and target connections, independent termination, and surviving
child traffic. All required harness probes exited 0; official Xray and Rust
server processes were reaped with wait status 0. Owned local targets were
terminated with SIGTERM and wait status 143. The encrypted HTTP rows preserved
both request and exact response bytes; HTTP status by itself was not accepted.

| Case | Final classification | Transport/security/flow/appearance | Actual command and runtime path | Payload, route, counters | Lifecycle and exits | Artifact directory | Binary identity | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B01-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Tcp; encrypted raw relay then shared VLESS TCP dispatcher | 65,536 bytes exact SHA above; matrix-freedom + user positive; blackhole 0 | client/server/curl 0; target SIGTERM 143; relay complete | `/private/tmp/vless4f5b-final-native` | R1/C1 | PASS |
| B01-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Tcp; xorpub NFS appearance then same encrypted raw relay | same exact body; selected/user positive; blackhole 0 | client/server/curl 0; target 143 | `/private/tmp/vless4f5b-final-xorpub` | R1/C1 | PASS |
| B01-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Tcp; random appearance wrapper then same encrypted raw relay | same exact body; selected/user positive; blackhole 0 | client/server/curl 0; target 143 | `/private/tmp/vless4f5b-final-random` | R1/C1 | PASS |
| B02-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; native | Tcp; encrypted Vision padded relay; VLESS Encryption remains in stream path | same exact body; matrix-freedom + authenticated Vision user positive; blackhole 0 | client/server/curl 0; clean relay; target 143 | `/private/tmp/vless4f5b-final-native` | R1/C1 | PASS |
| B02-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; xorpub | Tcp; xorpub appearance then encrypted Vision relay | same exact body; selected/user positive; blackhole 0 | client/server/curl 0; target 143 | `/private/tmp/vless4f5b-final-xorpub` | R1/C1 | PASS |
| B02-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; random | Tcp; random appearance then encrypted Vision relay | same exact body; selected/user positive; blackhole 0 | client/server/curl 0; target 143 | `/private/tmp/vless4f5b-final-random` | R1/C1 | PASS |
| B03-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Udp; native VLESS UDP relay (not Mux) | 1/17/255-byte exact datagrams and boundaries; matrix-freedom/user positive; blackhole 0 | probe/client/server 0; owned targets 143; association cancelled | `/private/tmp/vless4f5b-final-native` | R1/C1 | PASS |
| B03-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Udp; native VLESS UDP relay (cone disabled for client) | same exact datagrams; selected/user positive; blackhole 0 | probe/client/server 0; targets 143; association cancelled | `/private/tmp/vless4f5b-final-xorpub` | R1/C1 | PASS |
| B03-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Udp; native VLESS UDP relay (cone disabled for client) | same exact datagrams; selected/user positive; blackhole 0 | probe/client/server 0; targets 143; association cancelled | `/private/tmp/vless4f5b-final-random` | R1/C1 | PASS |
| B04-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Mux; two concurrent TCP children under one encrypted parent | exact child payloads; mux-alt-direct/user counters positive; blackhole 0 | distinct sessions/targets; child end isolated; survivor active; parent cleanup; wait exits 0 | `/private/tmp/vless4f5b-mux-native` | R1/C1 | PASS |
| B04-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Mux; two TCP child sessions under xorpub parent | exact payloads; selected/user positive; blackhole 0 | same-parent isolation/cleanup; client/server/probe 0 | `/private/tmp/vless4f5b-mux-xorpub` | R1/C1 | PASS |
| B04-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Mux; two TCP child sessions under random parent | exact payloads; selected/user positive; blackhole 0 | same-parent isolation/cleanup; client/server/probe 0 | `/private/tmp/vless4f5b-mux-random` | R1/C1 | PASS |
| B05-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Mux; Generic UDP associations (GlobalID absent) | two isolated associations; seven varied datagrams exact; selected/user positive; blackhole 0 | independent end/survivor; parent cleanup; empty echo unsupported by stock client | `/private/tmp/vless4f5b-mux-native` | R1/C1 | PASS |
| B05-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Mux; Generic UDP associations (GlobalID absent) | same exact association evidence; selected/user positive; blackhole 0 | independent lifecycle; client/server/probe 0 | `/private/tmp/vless4f5b-mux-xorpub` | R1/C1 | PASS |
| B05-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Mux; Generic UDP associations (GlobalID absent) | same exact association evidence; selected/user positive; blackhole 0 | independent lifecycle; client/server/probe 0 | `/private/tmp/vless4f5b-mux-random` | R1/C1 | PASS |
| B06-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Mux; XUDP substreams with GlobalIDs | two distinct IDs; exact variable datagrams; selected/user positive; blackhole 0 | owner detach/grace cleanup markers; parent cleanup; exits 0 | `/private/tmp/vless4f5b-mux-native` | R1/C1 | PASS |
| B06-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Mux; XUDP substreams with GlobalIDs | two distinct IDs; exact payloads; selected/user positive; blackhole 0 | detach/release markers and parent cleanup | `/private/tmp/vless4f5b-mux-xorpub` | R1/C1 | PASS |
| B06-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Mux; XUDP substreams with GlobalIDs | two distinct IDs; exact payloads; selected/user positive; blackhole 0 | detach/release markers and parent cleanup | `/private/tmp/vless4f5b-mux-random` | R1/C1 | PASS |
| B07-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; native | Mux; Vision+XUDP, no TCP warmup child | two distinct GlobalIDs; exact datagrams; matrix-freedom/user positive; blackhole 0 | distinct XUDP associations and parent clean; probe/client/server 0 | `/private/tmp/vless4f5b-final-native` | R1/C1 | PASS |
| B07-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; xorpub | Mux; Vision+XUDP | two distinct GlobalIDs; exact datagrams; selected/user positive; blackhole 0 | clean detach and parent shutdown; exits 0 | `/private/tmp/vless4f5b-final-xorpub` | R1/C1 | PASS |
| B07-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; Vision; random | Mux; Vision+XUDP | two distinct GlobalIDs; exact datagrams; selected/user positive; blackhole 0 | clean detach and parent shutdown; exits 0 | `/private/tmp/vless4f5b-final-random` | R1/C1 | PASS |
| B08-N | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; native | Mux; one parent with concurrent TCP and Generic UDP children | exact TCP + 1/17/128 and 3/33/255/26 UDP bytes; selected/user positive; blackhole 0 | child identities isolated; independent end/survivor; parent cleanup; exits 0 | `/private/tmp/vless4f5b-mux-native` | R1/C1 | PASS |
| B08-X | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; xorpub | Mux; same-parent TCP+Generic UDP | exact mixed payloads; selected/user positive; blackhole 0 | isolated child lifecycle and parent cleanup | `/private/tmp/vless4f5b-mux-xorpub` | R1/C1 | PASS |
| B08-R | REQUIRED_SUPPORTED | raw/TCP + REALITY (X25519MLKEM768) + Encryption fresh 1RTT; empty; random | Mux; same-parent TCP+Generic UDP | exact mixed payloads; selected/user positive; blackhole 0 | isolated child lifecycle and parent cleanup | `/private/tmp/vless4f5b-mux-random` | R1/C1 | PASS |

### Negative matrix and deterministic-only evidence

| Case | Expected rejection boundary | Actual behavior | Fallback result | Evidence / result |
| --- | --- | --- | --- | --- |
| E01 | REALITY accepted; invalid Encryption NFS/key material | Official client reached TLS application stream; server rejected AEAD, did not emit Encryption completion or enter VLESS dispatch; request exit 56/HTTP 000 | No camouflage fallback and no plaintext forwarding | `/private/tmp/vless4f5b-negative-wrong-nfs-key`; PASS |
| E02 | Initial Encryption handshake malformed | Parser rejects invalid/truncated handshake fields before completion | Not a successful fallback/dispatch path | `tests/unit/vless/encryption/malformed_handshake.rs`; PASS |
| E03 | Initial Encryption handshake truncated | EOF in IV, X25519 relay, encrypted length/body is rejected | No successful VLESS dispatch | Same deterministic malformed-handshake suite; PASS |
| E04 | Encryption record authentication invalid | Tampered tag/AAD/ciphertext and mid-record EOF rejected after handshake boundary | `encrypted_traffic_decrypt_failure_does_not_fallback` confirms accepted REALITY remains closed | `tests/unit/vless/encryption/malformed_traffic.rs`, `runtime_integration.rs`; PASS |
| E05 | Successful fresh Encryption then invalid UUID | Authentication fails after the 1RTT marker; no route relay | Accepted path does not fallback | `encrypted_unknown_vless_uuid_fails_after_fresh_1rtt`; PASS |
| E06 | Successful fresh Encryption then incompatible Vision flow | Flow validation rejects after Encryption, before transport relay | No fallback | `encrypted_incompatible_vless_flow_fails_after_fresh_1rtt`; PASS |
| E07 | Successful fresh Encryption + Vision + native UDP command | Vision command validation rejects UDP; no UDP relay | No fallback | `encrypted_vision_udp_command_is_rejected_after_fresh_1rtt`; PASS |
| E08 | Missing/incompatible Encryption config | Configuration validation rejects absent/malformed settings and Encryption with fallbacks | Startup rejected | `tests/unit/vless/encryption/config_tests.rs`, `handshake.rs`; PASS |
| E09 | Vision Mux parent with TCP child | Runtime child validator rejects Vision TCP; Generic UDP is separately allowed, and encrypted Vision+XUDP is live in B07 | No target child dispatch for rejected TCP; accepted REALITY no-fallback boundary is covered by E07 and the accepted-malformed regression | `vision_mux_tcp_rejected_while_udp_path_unchanged`, `vision_mux_rejects_tcp_with_generic_udp_unchanged`; full suite PASS |

Malformed protocol negatives use deterministic client-simulation fixtures and
existing regressions; no modified upstream client was used. E01 is the live
official-client key-material negative. The separate REALITY accepted-path
malformed VLESS no-fallback test also passed. Rejected post-acceptance paths
closed without camouflage fallback or unintended VLESS dispatch.

### Provenance, corrections, IPv6, validation, and cleanup

- Initial and final repository HEAD: `b9b62dffcf59a8364f00257bb47744fa508556ae`;
  branch `experiment`; fetched `origin/experiment` matched, divergence `0 0`.
  The published baseline is independently identified as the same commit.
  Initial worktree was clean. Final changes are limited to this ledger/status,
  Encryption and Mux smoke harnesses, the UDP probe, and deterministic
  Encryption runtime regressions. No production Rust code changed; the
  release uses HEAD production code while the worktree is dirty only in docs,
  harnesses, probes, and `cfg(test)` regressions.
- Pinned Xray source: `/private/tmp/vless4d2-upstream/xray-core`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9), clean source checkout
  apart from the retained untracked reference binary. The pinned REALITY module
  is in the Go module cache at
  `/Users/iphizic/go/pkg/mod/github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0`;
  Xray `go.mod`/`go.sum` resolve exactly to commit
  `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. The official client is
  `/private/tmp/vless4d2-upstream/official-client/xray`, Xray 26.9.9,
  `darwin/arm64`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`; pinned
  official release archive SHA-256 remains
  `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`.
- Local `experiment` HEAD and fetched published HEAD remain
  `b9b62dffcf59a8364f00257bb47744fa508556ae`. Rust toolchain is
  `rustc 1.97.1 (8bab26f4f 2026-07-14)`, Cargo `1.97.1 (c980f4866
  2026-06-30)`, macOS arm64, default features. `cargo build --release`
  succeeded. The single tested release is `target/release/rust-xray`, SHA-256
  `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`.
  This reproduces the previously validated digest; no claim was based on the
  digest alone. The Xray Go reference binary at
  `/private/tmp/vless4d2-upstream/xray-core/xray-reference` retains SHA-256
  `65f7b06dcc5d6e523ef2b274b7008e1d89933f251f3557f922d7494b23e6d7e2`.
- An initial case attempt was preserved at
  `/private/tmp/vless4f5b-native-1rtt-approved`; server-side Encryption had
  completed, but the harness expected a body file it had not created and got
  HTTP 404. This was `HARNESS_FAILURE`, not a product result. The harness now
  creates and hashes a deterministic 65,536-byte payload before the probe;
  all 24 candidate rows passed on rerun. A sandbox-only socket permission
  denial was rerun with approved local socket execution. A first default PATH
  lookup reported an older Xray binary before any socket test; it was not used
  for evidence. All successful cases explicitly named the pinned executable.
- No production correctness defect was demonstrated, so no production fix or
  binary rebuild was needed. Rust changes add deterministic accepted-1RTT
  regressions for UUID, flow, and Vision command rejection; the cases passed
  after implementation and preserve the positive flow support.
- Local IPv6 loopback remained available. Native Encryption mode passed UDP to
  `[::1]` for Native UDP, Generic Mux UDP, and XUDP, with exact datagram probes,
  route markers/counters, and owned target cleanup under
  `/private/tmp/vless4f5b-native-ipv6`. External UDP/443 was not retried; its
  network restriction remains conditional.
- Focused validation: `cargo test --lib vless::encryption` passed 201 tests;
  `cargo test --lib vless::inbound` passed 45; `cargo test --lib
  config::normalized` passed 15; `cargo test --lib context_parity` passed 17;
  selected outbound active-accounting and Freedom half-close policy tests each
  passed 1; accepted-malformed REALITY no-fallback passed 1; each of the three
  new accepted-1RTT rejection tests passed 1. Existing deterministic 0RTT
  tests ran in the Encryption unit suite as adjacent regression protection
  only; no live 0RTT matrix was executed.
- `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo build --release` all passed. Release digest remained R1. Modified
  shell scripts passed `bash -n`; the UDP probe and acceptance Python files
  passed `python3 -m py_compile`; `python3 test_acceptance.py` passed 6/6; and
  `git diff --check` passed after removing a trailing blank line.
- `bash scripts/check-project-consistency.sh` exited 0. Its full workspace
  `cargo test` ran once after the test-source changes and reported no failures.
  The library target summary was 1,856 passed, 0 failed, 5 ignored; all
  integration target summaries passed. The 11 external Xray/grpcurl cases
  remained ignored and the 5 ignored library cases are performance benchmarks.
  The previous aggregate baseline was 2,188 passed, 0 failed, 16 ignored over
  42 suite summaries. The consistency predicates for the transport boundary,
  Mux source of truth, and XHTTP documentation all passed.
- All successful live case artifacts retain per-case configs, server/client
  logs, exact payload files/hashes, route stats, and probe outputs under the
  paths above. Probe/client/server named waits succeeded. Owned HTTP, REALITY,
  UDP, and TCP targets exited 143 on TERM; Mux children and parents logged
  isolated close and completion. Online tracking was not enabled in these
  fixtures, so they created no user-online entries; the existing online
  lifecycle tests passed in the full suite. Final PID checks found no
  validation-owned client/server/probe/target processes. `lsof` checked 73
  configured listener and owned target ports across the case artifacts and
  found no open socket owners.

The next matrix input for 5C is: native, xorpub, and random each reached fresh
1RTT for Tcp with empty flow and Vision, Native Udp with empty flow, Mux TCP,
Generic Mux UDP, XUDP, Vision+XUDP, and same-parent mixed TCP+Generic UDP.
No live 0RTT conclusion follows from this list. VLESS-4F.5C can safely begin as
the separately scoped 0RTT stage. VLESS-4F.5 overall remains NOT_READY pending
5C, 5D, and 5E; VLESS-4F overall remains NOT_READY.

## VLESS-4F.5C — Actual resumed VLESS Encryption 0RTT matrix

**Status: READY for the scoped resumed VLESS Encryption 0RTT matrix.** This
section records actual ticket-based Encryption 0RTT on a new accepted REALITY
connection. It does not treat REALITY TLS resumption, fresh Encryption 1RTT,
or a retry after a rejected ticket as resumed success. VLESS-4F.5 and VLESS-4F
remain NOT_READY pending their later stages.

### Pinned behavior and applicability

The reference is Xray-core 26.9.9 commit
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`, especially
[`proxy/vless/encryption/client.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/encryption/client.go),
[`server.go`](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/encryption/server.go),
and the pinned [VLESS inbound dispatcher](https://github.com/XTLS/Xray-core/blob/52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120/proxy/vless/inbound/inbound.go).
The client uses a fresh 1RTT handshake when its process-local
`ClientInstance` has no unexpired ticket. After 1RTT it retains the opaque
ticket and PFS key in that instance. A later outbound handshake on a new
transport presents the ticket with a fresh NFS exchange. The server stores PFS
state in memory for the configured lifetime; successful 0RTT does not issue a
replacement ticket. The same ticket can be resumed again with a different NFS
exchange, while an exact duplicate ticket+NFS replay is rejected. Unknown or
expired presented tickets fail the Encryption handshake; the pinned client
does not transparently retry that rejected connection as fresh 1RTT. A server
restart loses the in-memory ticket state. Native, xorpub, and random all use
the same resume branch; random additionally wraps application records.

After accepted resumption, Rust passes the decrypted CommonConn to the shared
VLESS authentication/command dispatcher. Thus Vision and the forward command
remain independently validated. Vision TCP and Vision Mux XUDP are applicable;
Vision native UDP and Vision Mux TCP children remain source-backed rejects.
REALITY TLS session resumption is not implemented and was not part of this
stage.

### Frozen candidate matrix and classifications

Before live execution, C01-N was `REQUIRED_SUPPORTED` based on the historical
native TCP resume run. Every other candidate was `IMPLEMENTED_UNVERIFIED`:
implementation and deterministic coverage existed, but its applicable
appearance/path combination had no current-stage actual-resume result yet.
All 24 cases completed using the pinned stock client and the same tested Rust
release. Final `REQUIRED_SUPPORTED` classifications below mean only the
documented forward 0RTT case, not complete Xray parity.

| Data path | native | xorpub | random |
| --- | --- | --- | --- |
| Ordinary TCP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Vision TCP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Native UDP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Mux TCP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Generic Mux UDP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| XUDP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Vision plus XUDP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |
| Mixed Mux TCP and Generic UDP | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS | REQUIRED_SUPPORTED; official-client 0RTT LIVE PASS |

| Case | Initial classification | Final classification | Evidence category |
| --- | --- | --- | --- |
| C01-N | REQUIRED_SUPPORTED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C01-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C01-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C02-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C02-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C02-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C03-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C03-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C03-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C04-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C04-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C04-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C05-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C05-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C05-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C06-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C06-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C06-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C07-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C07-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C07-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C08-N | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C08-X | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |
| C08-R | IMPLEMENTED_UNVERIFIED | REQUIRED_SUPPORTED | Official-client live 0RTT PASS |

### Detailed resumed-connection evidence

Each live case used the same unmodified Xray 26.9.9 client process for initial
ticket creation and the subsequent new connection. Rust logs show two distinct
accepted REALITY connection IDs (`2` for initial Encryption 1RTT and `3` for
the resumed connection), exactly one 1RTT marker, and exactly one server
`VLESS encryption 0-RTT resume accepted` marker. Mux cases additionally show
distinct parent IDs. The runner compares exact body bytes or exact UDP
datagrams; HTTP status alone is not accepted. The exact TCP body is 65,536
bytes, SHA-256
`0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef`.
Native UDP and XUDP payload sizes are 1, 17, 255, and 1,024 bytes.

| Case | Appearance | Initial handshake | New connection | Actual resume | Flow | Command | Payload | Route/accounting | Lifecycle | Result and artifacts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C01-N | native | Fresh 1RTT Tcp; ticket cached in same client PID | REALITY conn_id 3, distinct from conn_id 2 | Server accepted 0RTT | empty | Tcp; encrypted raw relay | Exact 65,536-byte request and response | matrix-freedom and user counters positive; matrix-blackhole 0/0 | client/server/probe 0; target and REALITY target 143; relay complete | PASS; `/private/tmp/vless4f5c-c01-native-r1` |
| C01-X | xorpub | Fresh 1RTT Tcp; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | empty | Tcp; encrypted raw relay | Exact 65,536-byte request and response | Same selected/user counters; Blackhole 0/0 | Same clean relay and exits | PASS; `/private/tmp/vless4f5c-c01-xorpub-r1` |
| C01-R | random | Fresh 1RTT Tcp; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | empty | Tcp; random wrapper and encrypted raw relay | Exact 65,536-byte request and response | Same selected/user counters; Blackhole 0/0 | Same clean relay and exits | PASS; `/private/tmp/vless4f5c-c01-random-fixed` |
| C02-N | native | Fresh 1RTT Vision Tcp; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | xtls-rprx-vision | Tcp; encrypted Vision relay | Exact 65,536-byte response | matrix-freedom/user positive; Blackhole 0/0 | client/server 0; targets 143; relay complete | PASS; `/private/tmp/vless4f5c-c02-native` |
| C02-X | xorpub | Fresh 1RTT Vision Tcp; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | xtls-rprx-vision | Tcp; encrypted Vision relay | Exact 65,536-byte response | Same selected/user counters; Blackhole 0/0 | Same clean relay and exits | PASS; `/private/tmp/vless4f5c-c02-xorpub` |
| C02-R | random | Fresh 1RTT Vision Tcp; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | xtls-rprx-vision | Tcp; random wrapper plus encrypted Vision relay | Exact 65,536-byte response | Same selected/user counters; Blackhole 0/0 | Same clean relay and exits | PASS; `/private/tmp/vless4f5c-c02-random` |
| C03-N | native | Fresh 1RTT TCP seed; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | empty | Udp; native VLESS UDP, no Mux | Four exact datagrams, 1/17/255/1,024 bytes | matrix-freedom/user positive; Blackhole 0/0 | UDP relay completed; client/server/probe 0; target exits 143 | PASS; `/private/tmp/vless4f5c-c03-native-rerun`; IPv6 `[::1]` representative `/private/tmp/vless4f5c-c03-native-ipv6` |
| C03-X | xorpub | Fresh 1RTT TCP seed; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | empty | Udp; cone rewrite disabled only for this client | Same exact datagrams and boundaries | Same selected/user counters; Blackhole 0/0 | Association completed and sockets released; exits 0/143 | PASS; `/private/tmp/vless4f5c-c03-xorpub` |
| C03-R | random | Fresh 1RTT TCP seed; ticket cached in same client PID | REALITY conn_id 3 | Server accepted 0RTT | empty | Udp; cone rewrite disabled only for this client | Same exact datagrams and boundaries | Same selected/user counters; Blackhole 0/0 | Association completed and sockets released; exits 0/143 | PASS; `/private/tmp/vless4f5c-c03-random` |
| C04-N | native | Fresh 1RTT Mux parent with two held TCP children | New REALITY conn_id 3 and distinct resumed Mux parent | Server accepted 0RTT on resumed parent | empty | Mux; two concurrent TCP children | Both 65,536-byte bodies exact; distinct child IDs | matrix-freedom/user positive; Blackhole 0/0 | Children/parents complete independently; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c04-native-final` |
| C04-X | xorpub | Same fresh Mux parent setup | Distinct REALITY connection and resumed parent | Server accepted 0RTT | empty | Mux; two concurrent TCP children | Both bodies exact; child identities distinct | Same selected/user counters; Blackhole 0/0 | Parent cleanup; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c04-xorpub` |
| C04-R | random | Same fresh Mux parent setup | Distinct REALITY connection and resumed parent | Server accepted 0RTT | empty | Mux; two concurrent TCP children | Both bodies exact; child identities distinct | Same selected/user counters; Blackhole 0/0 | Parent cleanup; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c04-random` |
| C05-N | native | Fresh Mux parent with two held TCP children | New REALITY conn_id 3 and resumed parent | Server accepted 0RTT | empty | Mux; two Generic UDP children, no GlobalID | Four exact datagrams per child, 1/17/255/1,024 bytes | matrix-freedom/user positive; Blackhole 0/0 | Independent child completion; parent cleanup; client/server 0 | PASS; `/private/tmp/vless4f5c-c05-native` |
| C05-X | xorpub | Same fresh Mux parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; two Generic UDP children, no GlobalID | Same exact datagrams/boundaries | Same selected/user counters; Blackhole 0/0 | Parent cleanup; client/server 0; target 143 | PASS; `/private/tmp/vless4f5c-c05-xorpub` |
| C05-R | random | Same fresh Mux parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; two Generic UDP children, no GlobalID | Same exact datagrams/boundaries | Same selected/user counters; Blackhole 0/0 | Parent cleanup; client/server 0; target 143 | PASS; `/private/tmp/vless4f5c-c05-random` |
| C06-N | native | Fresh XUDP Mux parent with two held XUDP associations | New REALITY conn_id 3 and distinct resumed Mux parent | Server accepted 0RTT | empty | Mux; two XUDP children with GlobalIDs | Four exact datagrams per resumed association | matrix-freedom/user positive; Blackhole 0/0 | Four detached associations expired after grace; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c06-native-rerun` |
| C06-X | xorpub | Same fresh XUDP parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; two XUDP children with GlobalIDs | Same exact variable datagrams | Same selected/user counters; Blackhole 0/0 | Four associations expired; clean exits | PASS; `/private/tmp/vless4f5c-c06-xorpub` |
| C06-R | random | Same fresh XUDP parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; two XUDP children with GlobalIDs | Same exact variable datagrams | Same selected/user counters; Blackhole 0/0 | Four associations expired; clean exits | PASS; `/private/tmp/vless4f5c-c06-random` |
| C07-N | native | Fresh Vision+XUDP 1RTT Mux parent with two held XUDP associations | New REALITY conn_id 3 and distinct resumed parent | Server accepted 0RTT | xtls-rprx-vision | Mux; Vision+XUDP children with GlobalIDs | Four exact datagrams per resumed association | matrix-freedom/user positive; Blackhole 0/0 | Four associations expired; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c07-native` |
| C07-X | xorpub | Same fresh Vision+XUDP parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | xtls-rprx-vision | Mux; Vision+XUDP children with GlobalIDs | Same exact variable datagrams | Same selected/user counters; Blackhole 0/0 | Four associations expired; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c07-xorpub-rerun` |
| C07-R | random | Same fresh Vision+XUDP parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | xtls-rprx-vision | Mux; Vision+XUDP children with GlobalIDs | Same exact variable datagrams | Same selected/user counters; Blackhole 0/0 | Four associations expired; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c07-random` |
| C08-N | native | Fresh Mux parent with two held TCP children | New REALITY conn_id 3 and distinct resumed parent | Server accepted 0RTT | empty | Mux; concurrent TCP and Generic UDP children | TCP body exact; four exact UDP datagrams | matrix-freedom/user positive; Blackhole 0/0 | Independent children/parent complete; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c08-native` |
| C08-X | xorpub | Same fresh Mux parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; concurrent TCP and Generic UDP children | TCP body exact; four exact UDP datagrams, no GlobalID | Same selected/user counters; Blackhole 0/0 | Child and parent cleanup; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c08-xorpub` |
| C08-R | random | Same fresh Mux parent setup | Distinct resumed parent on conn_id 3 | Server accepted 0RTT | empty | Mux; concurrent TCP and Generic UDP children | TCP body exact; four exact UDP datagrams, no GlobalID | Same selected/user counters; Blackhole 0/0 | Child and parent cleanup; client/server 0; targets 143 | PASS; `/private/tmp/vless4f5c-c08-random` |

All fresh and resumed cases used selected Freedom `matrix-freedom`; its
uplink/downlink counters and authenticated user counters increased. The
configured default `matrix-blackhole` remained 0/0. Stats were queried before
the server was stopped. For C03, the scoped `XRAY_CONE_DISABLED=true` setting
was applied only to the native-UDP client. Generic Mux UDP rows explicitly had
no XUDP GlobalID markers. XUDP rows used two child IDs per parent, GlobalID
markers, and exact datagram boundaries; each case observed the four detached
associations expire through the runtime grace/sweep lifecycle. The native-mode
IPv6 C03 case also passed with a new accepted resumed connection and exact
datagrams to `[::1]`.

### Session state, negative boundaries, and defect correction

| Scenario | Pinned expectation / boundary | Evidence and result |
| --- | --- | --- |
| Fresh session and ticket | 1RTT issues a ticket only when lifetime permits; the official client retains the opaque ticket/PFS state in its live process | Every live row has an initial 1RTT marker and the same official-client PID later sends a new connection accepted on the 0RTT branch; ticket bytes were neither printed nor stored in the ledger |
| Ticket lifetime | Client local expiry selects fresh 1RTT before dialing; server cache expiry rejects equality and later times | `zero_rtt_security::expiry_boundary_strict_less_than`, `minute_bucket_prunes_before_per_entry_expiry`, and `expired_sessions_do_not_leave_an_unbounded_ticket_index`; PASS in the Encryption suite |
| Missing/unknown/expired state | A missing, unknown, or expired server entry means invalid-ticket noise followed by handshake failure after REALITY acceptance; this is before Encryption resume acceptance and does not fall back | `unknown_and_expired_ticket_emit_equivalent_noise_class`, `zero_rtt_unknown_ticket_writes_noise_and_fails`, expiry tests, and accepted-path no-fallback tests; PASS |
| Ticket reuse and replay | Pinned upstream permits same ticket with a fresh NFS key; exact ticket+NFS replay is rejected | `ticket_reusable_with_fresh_nfs_exchange`, `zero_rtt_exact_wire_replay_rejected`, and concurrent fresh-NFS test; PASS |
| Duplicate/concurrent attempts | Different fresh NFS exchanges may concurrently reuse one ticket; identical replay must not | `concurrent_fresh_nfs_same_ticket_both_succeed` and exact replay regression; PASS |
| Session invalidation | Expiry or cache pruning removes the ticket and its associated replay keys; a later attempt is an unknown-ticket rejection | `replay_keys_cleared_when_session_removed`, `minute_bucket_prunes_before_per_entry_expiry`, and expired-session index tests; PASS |
| Server restart / incompatible key state | Server session state is memory-only; unknown state is rejected; no automatic server-side 1RTT retry | Pinned Xray source inspection and isolated session-cache behavior; not a live process-restart interoperability row |
| Malformed resumption input / connection termination | Truncated IV or ticket, invalid ticket AEAD, invalid NFS, and I/O termination during the hello fail the handshake | `zero_rtt_truncated_iv_rejected`, `zero_rtt_truncated_ticket_ciphertext_rejected`, `zero_rtt_corrupt_ticket_tag_rejected`, and `zero_rtt_corrupt_nfs_relay_rejected`; PASS |
| Buffered application data | Initial application records coalesced with the resume hello are delivered once through CommonConn and VLESS dispatch | `zero_rtt_immediate_vless_initial_payload_reaches_target_once`, `zero_rtt_coalesced_and_fragmented_reads_same_payload`, and `zero_rtt_commonconn_stable_after_first_record`; PASS |
| Invalid authenticated traffic after accepted resume | Invalid encrypted records fail after resume acceptance, without invalid-ticket noise or fallback | `zero_rtt_bad_traffic_immediately_after_accepted_resume_fails_read` and `zero_rtt_accepted_resume_post_traffic_failure_writes_no_noise`; PASS |
| Invalid UUID after accepted resume | Fail after Encryption acceptance, before outbound target dispatch | `zero_rtt_accepted_resume_unknown_uuid_fails_before_outbound_dispatch`; PASS, target listener remained unopened |
| Incompatible Vision flow after accepted resume | Fail after Encryption acceptance, before outbound target dispatch | `zero_rtt_accepted_resume_incompatible_vision_flow_fails_before_dispatch`; PASS, target listener remained unopened |
| Vision Native UDP after accepted resume | Unsupported command; no UDP target packet is dispatched | `zero_rtt_accepted_resume_vision_native_udp_fails_before_udp_dispatch`; PASS |
| Accepted-path fallback boundary | REALITY/Encryption/VLESS post-acceptance failures close and never relay to `dest` | `encrypted_traffic_decrypt_failure_does_not_fallback`, `reality_accepted_malformed_vless_request_fails_without_fallback_dest`, and `reality_accepted_forward_rvs_rejected_without_fallback_dest`; PASS |
| Fresh 1RTT retry distinction | A client with no unexpired local ticket starts 1RTT. A server-rejected presented ticket does not count as retry success | Pinned source inspection; all live results require the 0RTT accepted marker and no row relies on a fresh retry |

One correctness defect was demonstrated. In random mode the server prepends its
16-byte 0RTT prewrite through `pending_prewrite`; the frame-level XOR wrapper
must then transform the encrypted frame from byte zero. The Rust server also
set the XOR reader's `outbound_skip` to 16, leaving the first 16 encrypted frame
bytes untransformed. The pinned client accepted the resumed Encryption
handshake, but the response failed with an empty reply/Broken pipe in the
pre-fix C01-R artifact `/private/tmp/vless4f5c-c01-random` (release SHA
`d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`).
`src/vless/encryption/server.rs` now uses a frame skip of zero because the
prewrite is prepended separately. The former permissive random matrix test was
replaced with `zero_rtt_random_download_uses_frame_level_xor_after_prewrite`,
which decrypts the exact frame and payload. The focused test passed, and all
three random-mode paths C01/C02/C03 plus C04–C08 passed on the rebuilt release
below. No fresh 1RTT behavior changed.

Preserved failed harness attempts are not counted as passes: the first C03-N
attempt stopped the server before its relay-complete marker and was rerun at
`/private/tmp/vless4f5c-c03-native-rerun`; early C04-N log-order assertions
were corrected and rerun at `/private/tmp/vless4f5c-c04-native-final`; the
first C06-N expiry wait was shorter than the separate 60s expiry and 60s sweep
timers and was rerun at `/private/tmp/vless4f5c-c06-native-rerun`; an in-flight
script edit interrupted the first C07-X final assertion and was rerun at
`/private/tmp/vless4f5c-c07-xorpub-rerun`. Each final row above uses the
successful rerun artifact. The C01-R pre-fix failure was a product correctness
failure and is retained as before/after evidence.

### Provenance, validation, cleanup, and handoff

- Initial local HEAD and cached `origin/experiment`: `63a80477c1a89ee9a766f2d6814bf4ac7ecfbed7`; branch `experiment`; divergence `0 0`; initial worktree clean. `git fetch origin experiment` could not refresh metadata because the sandbox denied writes to `.git/FETCH_HEAD` (`Operation not permitted`). The cached tracking ref equals the supplied independently verified published baseline, so remote freshness is recorded as unavailable rather than newly verified. No reset, merge, rebase, or discard was performed.
- Pinned Xray source checkout: `/private/tmp/vless4d2-upstream/xray-core`, commit `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9); REALITY source reference: `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. The official unmodified Xray executable is `/private/tmp/vless4d2-upstream/official-client/xray`, version 26.9.9, `darwin/arm64`, SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`; its release archive SHA-256 is `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`.
- The common tested release for all successful 5C live rows was built from the dirty 5C source tree after the random-mode correction, with Rust 1.97.1/Cargo 1.97.1 and default features. Its path is `target/release/rust-xray`, SHA-256 `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`. The final release build reproduced the same digest; all live rows therefore share one identified production artifact.
- The earlier 5A/5B ledger records release SHA-256 `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`. That executable was not present at `target/release/rust-xray` after the 5C build or elsewhere under `/private/tmp` during this final check, so its historical hash is retained from the prior evidence and is not represented as a new rehash. The current 5C rows use only the separately identified `e152...` release above.
- Candidate artifacts are case-specific under `/private/tmp/vless4f5c-*`; each successful row retains generated client/server configs, client/server/REALITY logs, exact payload or datagram logs, route stats, and probe outputs. Client/server/probe waits exited 0; owned HTTP, UDP, and REALITY targets exited 143 on TERM. XUDP cases observed four expired detached associations before server shutdown. Final cleanup inspected 48 configured TCP/UDP ports across 36 stage artifact directories: no open sockets remained. PID-specific `lsof` checks found no open files for any of the 34 recorded Rust server PIDs. No validation-owned client, server, target, Mux child, or listener remained. Valid session tickets are in-memory test state and are not classified as leaked runtime resources.
- Targeted validation passed: `cargo test --lib vless::encryption` (204 passed), `cargo test --lib xudp` (53 passed), `cargo test --lib vision` (87 passed, 1 ignored), `cargo test --lib freedom` (24 passed), `cargo test --lib does_not_fallback` (4 passed), `cargo test --lib fallback_dest` (7 passed), and `cargo test --lib zero_rtt_accepted_resume` (5 passed). Smoke acceptance passed 6/6. The accepted-resume fixtures were corrected to include the Vision request addon after an initial fixture-only `UnexpectedEof`; all five focused cases then passed.
- Static and build validation passed: `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release`, Python smoke acceptance, shell syntax checks, Python compilation checks, and `git diff --check`. The required `bash scripts/check-project-consistency.sh` exited 0. Its single full workspace test run emitted 42 suite summaries: 2,194 passed, 0 failed, 16 ignored. The 16 ignored tests remain the 11 external API cases and five performance benchmarks. The separate 5B complete workspace aggregate was not recorded and is not estimated; the 5A historical baseline remains 2,188 passed, 0 failed, 16 ignored over 42 suite summaries. The 11 external API cases had passed separately during 4F.4E.
- Final repository state: branch `experiment`, local HEAD and cached `origin/experiment` both `63a80477c1a89ee9a766f2d6814bf4ac7ecfbed7`, divergence `0 0`; `git fetch origin experiment` remained unavailable because the sandbox denied writes to `.git/FETCH_HEAD`. The supplied independently verified published baseline matches local HEAD; the remote was not freshly refreshed. The worktree contains only the recorded 5C source, test, harness, and documentation changes plus the two new Mux probe/target scripts. No unrelated changes were present initially or discarded.
- VLESS-4F.5D is the next stage for XHTTP and dynamic runtime behavior. It was not started here and can safely begin using the actual 5C resumed-0RTT capability matrix above. VLESS-4F.5 overall remains **NOT_READY** pending 5D and 5E; VLESS-4F overall remains **NOT_READY** pending 5D, 5E, and 4F.6.

## VLESS-4F.5D — XHTTP and Dynamic Runtime Interoperability Matrix

**Status: READY (scoped 5D matrix).** This closes VLESS-4F.5D only; it does
not close VLESS-4F.5 or VLESS-4F.

### Baseline, artifacts, and source-backed applicability

- Branch: `experiment`. Initial local HEAD and freshly fetched
  `origin/experiment`: `89fde31a69d1da910ec45674a2ca213e658cdbec`; divergence
  `0 0`; initial worktree clean. The first fetch was blocked because the
  sandbox denied writing `.git/FETCH_HEAD`; the requested elevated fetch then
  succeeded. No reset, merge, rebase, commit, push, or discard occurred.
- Pinned Xray source: `/private/tmp/vless4d2-upstream/xray-core`, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` (26.9.9). The official client is
  `/private/tmp/vless4d2-upstream/official-client/xray`, Xray 26.9.9,
  `darwin/arm64`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
  Pinned REALITY reference remains `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`.
- Current source was built with `rustc 1.97.1`, `cargo 1.97.1`, default Cargo
  features (`default = []`). Release path:
  `target/release/rust-xray`; SHA-256
  `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`.
  This is the same digest as the independently identified 5C release; this
  stage rebuilt and rehashed it before its live cases. It is not combined with
  the historical 5A/5B executable digest.
- Source applicability was checked against pinned
  `transport/internet/splithttp/{dialer.go,hub.go,client.go}` and
  `proxy/vless/{outbound/outbound.go,inbound/inbound.go}` plus the completed
  4D.2/4D.3/4E comparisons. `run_inbound_transport` sends every accepted XHTTP
  logical stream to `run_xhttp_transport`; stream-one, stream-up, and packet-up
  differ in HTTP assembly and split-session ownership, then call the same VLESS
  handler. That handler parses and dispatches TCP, UDP, or Mux. No source-backed
  restriction makes the shared VLESS command path stream-one-only. Ordinary
  UDP is kept separate from Generic Mux UDP and XUDP. Vision and VLESS
  Encryption over XHTTP remain rejected because the XHTTP wrapper does not
  implement those flow layers; XHTTP XMUX is unrelated to VLESS Mux.
- The updated existing `scripts/live_mux_smoke/run-live-mux-smoke.sh` supports
  `SMOKE_TRANSPORT=xhttp` and `SMOKE_XHTTP_MODE=stream-one|stream-up|packet-up`.
  It keeps one artifact directory per case. On a client HTTP/2 reset, it
  accepts the recorded `client_disconnect` bridge termination only when the
  relevant child probes also verified TCP EOF or UDP association closure.
  XUDP lifecycle waits use the runtime's existing 60-second detach grace and
  60-second sweep interval. The first harness run's failed normal-EOF-only
  completion assertion is retained separately and is not counted as a product
  failure or as a passing case.

### Frozen 18-row candidate matrix

All rows are source-applicable over REALITY + HTTP/2, empty VLESS flow, VLESS
Encryption `none` (Encryption handshake N/A). Initial classification is
`REQUIRED_SUPPORTED`: the VLESS command is independent of XHTTP mode in both
the pinned client and the current shared handler. Final classification and
completion are recorded per row below; payload success by itself does not
close lifecycle evidence.

| Case | Data path | Requested mode | Expected request pattern | VLESS command | Initial class | Current evidence / final class |
| --- | --- | --- | --- | --- | --- | --- |
| D01-O | Ordinary TCP | stream-one | one POST `/xhttp/` body stream | Tcp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; exact echo, logical EOF, selected route and active/final stats |
| D01-S | Ordinary TCP | stream-up | GET and POST `/xhttp/{session}` | Tcp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; split mode, exact echo, logical EOF, selected route and active/final stats |
| D01-P | Ordinary TCP | packet-up | GET plus sequenced POST `/xhttp/{session}/{seq}` | Tcp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; exact echo, logical EOF after bounded GET wait, selected route and active/final stats |
| D02-O | Native UDP | stream-one | one logical body stream | Udp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; no Mux; exact 1/17/128 and 3/33/255-byte datagrams; selected 463/477, default 0/0; session/socket cleanup |
| D02-S | Native UDP | stream-up | GET + POST split session | Udp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; no Mux; exact datagrams, selected route and independent relay/session cleanup |
| D02-P | Native UDP | packet-up | download GET + sequenced upload POSTs | Udp | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; exact datagrams, selected route and cleanup after bounded GET receive window |
| D03-O | Mux TCP | stream-one | one POST body containing one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; one parent, 2 concurrent distinct TCP children, exact payloads, independent EOF and survivor, selected 63/63, default 0/0 |
| D03-S | Mux TCP | stream-up | GET + POST split session, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; one parent, 2 concurrent distinct children, exact payloads, independent EOF/survivor and route counters |
| D03-P | Mux TCP | packet-up | sequenced POSTs + GET, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; one parent, 2 children, exact payloads, independent EOF/survivor and cleanup |
| D04-O | Generic Mux UDP | stream-one | one POST body containing Mux frames, no GlobalID | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; 2 independent associations, exact variable datagrams/boundaries, no XUDP markers, selected route and cleanup |
| D04-S | Generic Mux UDP | stream-up | GET + POST split session, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; 2 isolated associations, exact datagrams/boundaries, no GlobalID, route and parent cleanup |
| D04-P | Generic Mux UDP | packet-up | sequenced POSTs + GET, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; 2 associations, exact datagrams/boundaries, no GlobalID, selected route and cleanup |
| D05-O | XUDP | stream-one | one POST body containing GlobalID Mux frames | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; distinct GlobalIDs, exact datagrams and route; detached associations expired after grace+sweep |
| D05-S | XUDP | stream-up | GET + POST split session, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; distinct GlobalIDs, exact datagrams, parent detach and eventual association release |
| D05-P | XUDP | packet-up | sequenced POSTs + GET, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; distinct GlobalIDs, exact datagrams, 60s grace+sweep and logical cleanup |
| D06-O | Mixed TCP + Generic UDP | stream-one | one POST body, one Mux parent with concurrent children | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; concurrent TCP/UDP children, distinct IDs, exact payloads/boundaries, route and independent child close |
| D06-S | Mixed TCP + Generic UDP | stream-up | GET + POST split session, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; concurrent children, exact TCP/UDP payloads, child route attribution and parent cleanup |
| D06-P | Mixed TCP + Generic UDP | packet-up | sequenced POSTs + GET, one Mux parent | Mux | REQUIRED_SUPPORTED | `REQUIRED_SUPPORTED; PASS`; concurrent children, exact payloads/boundaries, selected 526/540, default 0/0, cleanup |

### Current-release XHTTP mode and combination evidence

The official mode runner used a deterministic loopback HTTP target that echoed
the exact 4,096-byte binary request body. Payload and response SHA-256 were
both `e2a73ee8b9388ddf288b95a3b182de9fef3be583ff30d58c85fe41458748b396`.
The final pinned run is `/private/tmp/vless4f5d-xhttp-modes-r4/`; named
process exits are in `process-status.log`. The separate D01 routed runtime
probes used exact 40-byte payloads and their own per-case artifacts below.
The same release hash and pinned client hash above apply to every case here.

| Case | Requested mode / actual request | Command and result | Route/statistics | Lifecycle / artifact |
| --- | --- | --- | --- | --- |
| D01-O | stream-one; HTTP/2 POST `/xhttp/` | Tcp; exact 40-byte routed probe and response; clean logical EOF | Selected `mux-alt-direct` 40/40; default `mux-default-block` 0/0; active inbound 66/42, user 40/40, OnlineMap source `192.168.30.220` then cleared | official client/server/probe 0; target 143; `/private/tmp/vless4f5d-xhttp-ordinary-stream-one-r3/` |
| D01-S | stream-up; HTTP/2 GET + POST `/xhttp/{session}` | Tcp; exact 40-byte routed probe and response; clean logical EOF | Same selected/default and active stats; OnlineMap cleared | official client/server/probe 0; target 143; `/private/tmp/vless4f5d-xhttp-ordinary-stream-up-r3/` |
| D01-P | packet-up; HTTP/2 GET + sequenced POST requests | Tcp; exact 40-byte routed probe and response; logical EOF after existing 30s GET receive window | Same selected/default and active stats; OnlineMap cleared | official client/server/probe 0; target 143; `/private/tmp/vless4f5d-xhttp-ordinary-packet-up-r3/` |
| D07 | Default client/server mode | Client selected stream-one under REALITY; exact 4,096-byte payload PASS | Mode runner | `/private/tmp/vless4f5d-xhttp-modes-r4/server-default.log` |
| D08 | Explicit client auto | REALITY + no separate download settings selected stream-one; exact 4,096-byte payload PASS | Mode runner | `/private/tmp/vless4f5d-xhttp-modes-r4/server-auto.log` |
| D10 | Auto plus the previously supported separate-download config | GET attachment and POST upload used stream-up; exact 4,096-byte payload PASS | Mode runner | `/private/tmp/vless4f5d-xhttp-modes-r4/server-auto-download.log` |
| D02-O | stream-one Native UDP | Udp, no Mux; two associations and variable datagrams of 1/17/128 and 3/33/255 bytes exact | Selected Freedom 463/477; default Blackhole 0/0 | Client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-native-udp/` |
| D03-O | stream-one Mux TCP | One Mux parent; two concurrent TCP children, distinct child IDs/target ports, exact echo and independent EOF | Selected Freedom 63/63; default Blackhole 0/0 | Parent bridge reset recorded as `client_disconnect`; child EOF verified; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-tcp/` |
| D02-S | stream-up Native UDP | HTTP/2 GET + POST; command Udp, no Mux; exact variable datagrams and boundaries | Selected Freedom 463/477; default Blackhole 0/0 | Relay/session/socket cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r2/stream-up-plain-native-udp/` |
| D02-P | packet-up Native UDP | HTTP/2 sequenced POST + GET; command Udp, no Mux; exact variable datagrams and boundaries | Selected Freedom 463/477; default Blackhole 0/0 | Bounded GET window elapsed; association/session cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r3/packet-up-native-udp/` |
| D03-S | stream-up Mux TCP | HTTP/2 GET + POST; one Mux parent and 2 concurrent TCP children; exact bodies | Selected Freedom 63/63; default Blackhole 0/0 | Distinct child IDs; independent EOF and survivor; parent/session cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-tcp/` |
| D03-P | packet-up Mux TCP | HTTP/2 sequenced POST + GET; one Mux parent and 2 TCP children; exact bodies | Selected Freedom 63/63; default Blackhole 0/0 | Distinct child IDs; independent EOF and survivor; parent/session cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-tcp/` |
| D04-O | stream-one Generic Mux UDP | HTTP/2 POST; one Mux parent; 2 ordinary UDP associations; no GlobalID; exact variable datagrams | Selected Freedom 463/477; default Blackhole 0/0 | Associations isolated and independently closed; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-generic-udp/` |
| D04-S | stream-up Generic Mux UDP | HTTP/2 GET + POST; one Mux parent; 2 independent ordinary UDP associations; no GlobalID | Selected Freedom 463/477; default Blackhole 0/0 | Exact boundaries, survivor and parent cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-generic-udp/` |
| D04-P | packet-up Generic Mux UDP | HTTP/2 sequenced POST + GET; one Mux parent; 2 ordinary UDP associations; no GlobalID | Selected Freedom 463/477; default Blackhole 0/0 | Exact boundaries and independent termination; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-generic-udp/` |
| D05-O | stream-one XUDP | HTTP/2 POST; Mux command with XUDP GlobalIDs; exact datagrams | Selected Freedom 463/477; default Blackhole 0/0 | Two IDs observed; detached associations expired after grace+sweep; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-xudp/` |
| D05-S | stream-up XUDP | HTTP/2 GET + POST; Mux parent with distinct GlobalIDs; exact datagrams | Selected Freedom 463/477; default Blackhole 0/0 | Parent detached; both associations eventually expired; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-xudp/` |
| D05-P | packet-up XUDP | HTTP/2 sequenced POST + GET; Mux parent with GlobalIDs `(2,7,...)` and `(5,19,...)`; exact datagrams | Selected Freedom 463/477; default Blackhole 0/0 | 60s grace+sweep observed; session/parent cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-xudp/` |
| D06-O | stream-one mixed Mux | HTTP/2 POST; one parent with concurrent TCP and Generic UDP children; exact payloads | Selected Freedom 526/540; default Blackhole 0/0 | Distinct child IDs, independent close and survivor; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-mixed-sessions/` |
| D06-S | stream-up mixed Mux | HTTP/2 GET + POST; one parent with concurrent TCP/UDP children; exact TCP body and UDP boundaries | Selected Freedom 526/540; default Blackhole 0/0 | Per-child route attribution, independent close and parent cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-mixed-sessions/` |
| D06-P | packet-up mixed Mux | HTTP/2 sequenced POST + GET; one parent with concurrent TCP/UDP children; exact payloads | Selected Freedom 526/540; default Blackhole 0/0 | Distinct child IDs, independent close and parent cleanup; client/server/probe 0; targets SIGTERM wait-exit 143; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-mixed-sessions/` |

The first 15-row harness execution is preserved under
`/private/tmp/vless4f5d-xhttp-combinations/`. Exact child payloads and route
counters passed, but the runner required a normal Mux EOF log after the client
closed the HTTP/2 request. Those initial attempts are `HARNESS_FAILURE` and are
not counted. The corrected harness accepts the client-disconnect bridge
termination only after child probes prove EOF/association closure. All final
rows use successful reruns under the case paths in the table above. The
packet-up Native UDP rerun waits through the existing GET receive timeout; the
XUDP reruns observe the existing 60-second detach grace and sweep.

The pinned client rejects `packet-down` during config parsing
(`unsupported mode: packet-down`), before sending XHTTP traffic. The final
current-release mode report is
`/private/tmp/vless4f5d-xhttp-modes-r4/report.txt`; named client/server exits
are retained in its `process-status.log`. A separate accidental run using the
installed Xray 26.3.27 and default target is retained under
`/tmp/rust-xray-live-xhttp-smoke-86699`; it is classified
`ARTIFACT_PROVENANCE_FAILURE` and is not evidence. The first pinned run under
`/private/tmp/vless4f5d-xhttp-modes-r2` pointed at a stopped local target and
is retained as `HARNESS_FAILURE`; the exact-target current pinned rerun is the
`r4` artifact above.
### Auto and separate-download cases

| Case | Initial/final class | Requested / observed HTTP pattern | Authenticated VLESS result | Payload and route | Lifecycle, exit status, artifact |
| --- | --- | --- | --- | --- | --- |
| D07 | REQUIRED_SUPPORTED / PASS | Default client and server settings; HTTP/2 POST `/xhttp/`; actual stream-one | One TCP authentication per logical session, empty flow, Encryption none | 4,096-byte exact request/response SHA-256 `e2a73ee8b9388ddf288b95a3b182de9fef3be583ff30d58c85fe41458748b396`; actual mode and payload in mode report | Official client/server each wait-exit 0; target wait-exit 143; `/private/tmp/vless4f5d-xhttp-modes-r4/` |
| D08 | REQUIRED_SUPPORTED / PASS | Explicit client `auto`; HTTP/2 POST `/xhttp/`; actual stream-one | One TCP authentication per logical session | Same exact 4,096-byte body; explicit selected Freedom route/stats also pass in D01-O | Client/server 0; target 143; `/private/tmp/vless4f5d-xhttp-modes-r4/` |
| D09 | REQUIRED_SUPPORTED / PASS | Server mode `auto`; packet-up client emitted POST `/xhttp/{id}/0` and GET `/xhttp/{id}`, both HTTP/2; POST arrived first | Two curl operations each created one logical TCP VLESS authentication; no duplicate dispatch within either session | Both 4,096-byte responses exact; `/private/tmp/vless4f5d-xhttp-server-auto-r2/server-packet-up.log` shows POST then GET and one auth per session | Client/server 0; target 143; named exits in `/private/tmp/vless4f5d-xhttp-server-auto-r2/process-status.log` |
| D10 | REQUIRED_SUPPORTED / PASS | Client `auto` with the previously tested `downloadSettings`; observed GET attachment plus POST upload, HTTP/2 stream-up | One TCP authentication per logical session | Exact 4,096-byte request/response; source and selected route separately captured in D01-S | Client/server 0; target 143; `/private/tmp/vless4f5d-xhttp-modes-r4/` |

For default, auto, stream-one, stream-up, packet-up and separate-download mode
cases the common payload and response SHA-256 is
`e2a73ee8b9388ddf288b95a3b182de9fef3be583ff30d58c85fe41458748b396`. The
separate-download result establishes only the recorded configuration, not an
unrestricted settings cross-product. Server `auto` selected packet-up from the
actual POST/GET request pattern; it is not an independent wire protocol.

### D11 selected Freedom timeout and D12 logical accounting

| Case | Initial/final class | Runtime policy and traffic | Actual expiry/completion | Statistics/source | Artifact |
| --- | --- | --- | --- | --- | --- |
| D11-O | REQUIRED_SUPPORTED / PASS | stream-one over REALITY HTTP/2; authenticated user level 0 `connIdle=15s`, selected Freedom level 1 `connIdle=5s`, XHTTP idle 30s; 66 exact paced bytes over 2.729s | Target socket EOF 7.275s after last activity; client HTTP stream EOF 8.258s; client/server exit 0, target SIGINT exit -2 | Loopback OnlineMap is intentionally filtered; D12 provides non-loopback source coverage | `/private/tmp/vless4f5d-freedom-timeout/stream-one/` |
| D11-S | REQUIRED_SUPPORTED / PASS | stream-up split GET/POST under the same distinct policy values; 66 bytes exact over 2.727s | Target socket EOF 7.273s after last activity; client logical stream EOF 8.255s; no 30s XHTTP expiry wait; client/server 0, target -2 | Existing deterministic test proves queued response drain and GET sender drop on relay completion | `/private/tmp/vless4f5d-freedom-timeout/stream-up/` |
| D12-O | REQUIRED_SUPPORTED / PASS | stream-one logical VLESS Mux TCP sample; active probe held while API counters were read | Inbound tag `vless-reality-in`; authenticated user `fixture@example.test`; active OnlineMap showed original source `192.168.30.220` and cleared after termination | Inbound 92/59; user 114/98; selected Freedom 63/63; default Blackhole 0/0 | `/private/tmp/vless4f5d-xhttp-accounting-lan/stream-one/` |
| D12-S | REQUIRED_SUPPORTED / PASS | stream-up logical VLESS Mux TCP sample; GET source attached to the logical session | Same source visible while active and removed after close | Inbound 92/59; user 114/98; selected 63/63; default 0/0 | `/private/tmp/vless4f5d-xhttp-accounting-lan/stream-up/` |
| D12-P | REQUIRED_SUPPORTED / PASS | packet-up logical VLESS Mux TCP sample; active read allowed for the existing 30s download GET window | OnlineMap cleared after session termination | Inbound 92/59; user 114/98; selected 63/63; default 0/0 | `/private/tmp/vless4f5d-xhttp-accounting-lan/packet-up-r2/` |

The current-release logical-boundary test is
`xhttp_inbound_counters_measure_logical_vless_stream_without_http_framing`:
HTTP headers and HTTP/2 frames are excluded from inbound bytes, VLESS framing
is included, and user/outbound counters keep their own boundaries. Counter
reset and persistence behavior is exercised through StatsService. The prior
paired pinned-Go/Rust stream-one values `233/228` inbound and `207/226` user
and selected outbound remain tied to their exact prior fixture; they are not
reused as 5D payload totals because accounting production code did not change.
Deterministic GET-first/upload-first tests continue to prove distinct upload
and download peers choose the GET source. The official client uses the same
source on both legs. No forwarded-address header was trusted.

### D13-D17 dynamic runtime and API

| Case | Initial/final class | Actual behavior and route evidence | Lifecycle/status | Artifact or test |
| --- | --- | --- | --- | --- |
| D13 dynamic plain VLESS | REQUIRED_SUPPORTED / PASS | HandlerService AddInbound created a plain raw/TCP listener; pinned Xray 26.9.9 delivered a 4,096-byte exact echo through the shared router | RemoveInbound succeeded, listener port rebound; client/server 0, local echo and REALITY targets -15 (SIGTERM); same release/client hashes as above | `/private/tmp/vless4f5d-dynamic-plain-r2/` |
| D14 dynamic REALITY | REQUIRED_SUPPORTED / PASS | HandlerService-created raw/TCP REALITY listener; pinned client used matching `xtls-rprx-vision`; actual Tcp command and exact 4,096-byte response | RemoveInbound and listener reuse passed; client/server 0, local echo and REALITY targets -15 (SIGTERM) | `/private/tmp/vless4f5d-dynamic-reality-vision/` |
| D14 empty-flow attempt | REQUIRED_SUPPORTED / CLIENT_CONFIGURATION_FAILURE | First client omitted flow while the RemnaNode-shaped dynamic runtime inferred Vision; accepted REALITY log showed `request_flow=""` versus `account_flow="xtls-rprx-vision"`, then closed before dispatch | No fallback or payload success claimed; retry with matching explicit Vision is the D14 pass above | Failed attempt retained under `/private/tmp/vless4f5d-dynamic-reality/` |
| D15 dynamic XHTTP | REQUIRED_SUPPORTED / PASS | HandlerService AddInbound created dynamic XHTTP/REALITY; official client used HTTP/2 stream-one; actual Tcp command and exact 4,096-byte echo | RemoveInbound and socket rebind passed; client/server 0, local echo and REALITY targets -15 (SIGTERM) | `/private/tmp/vless4f5d-dynamic-xhttp-r3/` |
| D16 dynamic user/outbound/routing | REQUIRED_SUPPORTED / PASS | HandlerService AddOutbound, AddInbound, dynamic user and RoutingService rule selected the added Freedom outbound; TestRoute matched actual VLESS traffic and exact `route`/`reply`; counters attributed to selected outbound | User removal blocks future authentication; outbound and handler removals clean up; failed config leaves no partial objects | `cargo test --test api_handler_crud` 10/10; `cargo test --test routing_transport` 10/10; `cargo test --test routing_dataplane` 13/13 |
| D17 external API | REQUIRED_SUPPORTED / PASS | Pinned Xray CLI + grpcurl covered HandlerService, RoutingService, StatsService and ObservatoryService, dynamic user data plane, counter reset, online stats, balancer and health integration | Current release binary was explicitly supplied; 11/11 pass, one filtered harness test; grpcurl `/opt/homebrew/bin/grpcurl` | Exact command output retained in execution log; no live RemnaNode deployment claimed |
| RemnaNode fixture contract | DETERMINISTIC_ONLY / PASS | Current RemnaNode 3.3.2 configs and flow fixtures parse/validate | No deployment claim | `cargo test --test remnanode_compat` 3/3; `cargo test --test vless_flow_remna` 3/3 |

### Required negatives, deterministic-only and conditional rows

| Case/boundary | Classification | Evidence and observed rejection layer |
| --- | --- | --- |
| Startup JSON plain VLESS raw/TCP | REQUIRED_NEGATIVE / PASS | `startup_plain_vless_and_tls_only_inbounds_are_explicitly_rejected`; explicit dynamic HandlerService-only message before listener creation |
| TLS-only VLESS | REQUIRED_NEGATIVE / PASS | Same normalization test; explicit Unsupported result |
| Plaintext or TLS-only XHTTP | REQUIRED_NEGATIVE / PASS | `xhttp_rejects_non_reality_security_during_normalization`; startup/API normalization rejects before listener registration, no raw downgrade |
| Vision or VLESS Encryption over XHTTP | REQUIRED_NEGATIVE / PASS | Vision config and HandlerService tests plus `xhttp_reality_rejects_vless_encryption_at_startup`; no listener/downgrade |
| REALITY over gRPC/WebSocket | REQUIRED_NEGATIVE / PASS | `first_reality_inbound_runtime_rejects_grpc_transport`, `first_reality_inbound_runtime_rejects_websocket_transport`; explicit error before listener |
| XHTTP packet-down | UNSUPPORTED / PASS | Pinned client 26.9.9 rejects config (`unsupported mode: packet-down`) before sending; deterministic server request returns HTTP 501 and never bridges VLESS |
| XHTTP XMUX | UNSUPPORTED / PASS | `xmux_returns_unsupported_without_bridge`; not VLESS Mux |
| HTTP/3 XHTTP server | UNSUPPORTED / PASS | New `xhttp_http3_server_network_is_explicitly_rejected` test covers `h3` and `http3`; normalization returns explicit unknown transport error |
| HTTP/1.1 stream-one chunked upload | REQUIRED_NEGATIVE / PASS | New `stream_one_http1_chunked_upload_is_explicitly_unsupported`; server returns 501 before VLESS dispatch |
| HTTP/1.1 packet-up chunked upload | DETERMINISTIC_ONLY / PASS | Seven local parser/integration tests preserve bounded chunk parsing, malformed/oversize/EOF behavior; no official H1 origin claim |
| Generic Mux UDP empty OptionData | DETERMINISTIC_ONLY / PASS | `generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed`; exact present-empty datagram boundary maintained. The official SOCKS client did not round-trip its Native UDP empty-datagram attempt; nonempty variable datagrams passed all Native UDP rows |
| XUDP empty keep / GlobalID lifecycle | DETERMINISTIC_ONLY / PASS | XUDP-specific keep tests retain its own frame semantics; GlobalID rows pass live and expire after grace+sweep |
| Local IPv6 XHTTP UDP | CONDITIONAL_ENVIRONMENT / PASS | Native UDP stream-one to `::1`; exact datagrams 2/17/255 bytes, `command=Udp`, selected 274/289, Blackhole 0/0, all sockets closed; `/private/tmp/vless4f5d-xhttp-native-udp-ipv6-r2/` |
| External UDP/443 | CONDITIONAL_ENVIRONMENT / NOT_RUN | Prior documented external network restriction; no repeated retry. Local IPv4/IPv6 paths are separate evidence |
| REALITY accepted-path and XHTTP lifecycle negatives | DETERMINISTIC_ONLY / PASS | Full suite preserves malformed VLESS/no-fallback, failed VLESS auth without HTTP success, duplicate GET, abandoned leg cancellation, expiry, ID reuse, stale-worker ownership, bounded queues and listener shutdown; no validation case falls back after REALITY acceptance |

### Validation, fixes and resource cleanup

- 5D made no production Rust code changes. Rust changes add only the HTTP/1.1
  stream-one rejection regression and `h3`/`http3` normalization tests. The
  random-mode resumed 0RTT frame XOR correction from 5C remains untouched;
  `zero_rtt_random_download_uses_frame_level_xor_after_prewrite` passed and the
  focused adjacent Encryption suite passed 204/204.
- Targeted suites: `cargo test --lib transport::xhttp` 145/145;
  `cargo test --lib vless::inbound` 45/45; `cargo test --lib vless::udp` 40/40;
  `cargo test --lib mux::` 150 passed, 0 failed, 1 ignored;
  `cargo test --lib freedom` 24/24; `cargo test --lib vless::encryption` 204/204;
  `cargo test --test api_handler_crud` 10/10; RoutingService 8/8; StatsService
  19/19; ObservatoryService 17/17; HTTP/1.1 fixture 7/7; external APIs 11/11;
  RemnaNode fixtures 3/3 and VLESS flow fixtures 3/3. Smoke acceptance Python
  tests passed 6/6.
- `bash scripts/check-project-consistency.sh` exited 0 after formatting. Its
  full workspace run reported 42 suite summaries: 2,196 passed, 0 failed,
  16 ignored. The 11 external API tests are ignored by default and were run
  separately above; the other five ignored tests are performance benchmarks.
  An earlier full consistency attempt also passed its Cargo tests but returned
  failure because rustfmt requested formatting on the new HTTP/3 test. The test
  was formatted and the final full gate passed.
- Static checks passed: `cargo fmt --all -- --check`,
  `cargo check --workspace --all-targets`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo build --release`, Python smoke acceptance 6/6, shell syntax checks,
  Python compilation checks, and `git diff --check`. Release SHA-256 remains
  `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`.
- Case harness failures were retained and classified: the initial Mux completion
  assertion and packet-up cleanup window were `HARNESS_FAILURE` and passed on
  corrected, bounded reruns; initial D01 selector attempts invoked Mux and are
  not counted; a five-second packet-up EOF wait was corrected to respect the
  existing 30-second download GET timeout. A run with the stopped local echo
  target is not counted. A separate shell environment mistake selected the
  installed older Xray 26.3.27; that artifact is `ARTIFACT_PROVENANCE_FAILURE`
  and is not used. All final live rows use only Xray 26.9.9 and release SHA
  above. The initial sandbox denial for external API socket binds was followed
  by an approved run of the same suite, which passed 11/11.
- The D11 rebind helper reported several false values while TCP sockets were in
  reuse delay. `lsof -nP -iTCP -sTCP:LISTEN` showed no stage-owned listener on
  those ports; target socket EOF and client EOF were directly observed. No
  process was terminated outside stage-owned handles.
- Final current repository state is branch `experiment`, local HEAD and freshly
  fetched `origin/experiment` both
  `89fde31a69d1da910ec45674a2ca213e658cdbec`, divergence `0 0`; initial
  worktree was clean. Current changes are docs, the existing live smoke
  harnesses, and two unit regressions. No production transport/runtime source
  changed. Client/server/probe statuses and per-case artifacts are listed above;
  every required live row uses the same tested release and pinned client.

### Handoff

VLESS-4F.5D is **READY** for its scoped HTTP/2-over-REALITY and dynamic-runtime
matrix. VLESS-4F.5 overall and VLESS-4F overall remain **NOT_READY** pending
5E and 4F.6. Do not begin 5E as part of this stage.


## VLESS-4F.5E — Final release evidence reconciliation

**Status: READY (2026-12-14), for the recorded VLESS-4F.5 supported scope.**
This closes VLESS-4F.5E and VLESS-4F.5. VLESS-4F.6 is NEXT; overall VLESS-4F
remains NOT_READY. No 4F.6 canonical smoke runs were started. This status is
not a claim of absolute Xray-core parity or production readiness.

### 1. Baseline, remote, and final worktree

- Before any edits, branch `experiment` was clean at
  `ed4eeff478c21e6290cde9b3ebf48da2ab669c72`
  (`test(xhttp): close 5D interoperability matrix`). `origin/experiment` was
  refreshed from `git@github.com:rust-xray/rust-xray.git`; actual remote HEAD
  matched local HEAD, divergence `0 0`. This is the independently verified
  published 5D baseline supplied for this task. Previous HEAD was
  `89fde31a69d1da910ec45674a2ca213e658cdbec`. No reset, merge, rebase, commit,
  or push occurred.
- Actual source HEAD is `ed4eeff478c21e6290cde9b3ebf48da2ab669c72`. Starting
  source state exactly matched the published baseline. The final working tree
  contains only the 5E harness changes and reconciliation documentation listed
  at the end of this ledger; production Rust and test source are unchanged in 5E.
- Origin remains configured as the repository SSH remote. All port/process
  checks below were scoped to PIDs and ports found in 5E-owned artifacts.

### 2. Pinned upstream and final executable provenance

| Artifact | Identity and verification |
| --- | --- |
| Xray-core | Version 26.9.9, commit `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`; pinned source checkout `/private/tmp/vless4d2-upstream/xray-core` |
| REALITY | Commit `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`; pinned reference source in the accepted upstream checkout/module cache |
| Official client | Unmodified Xray 26.9.9, commit `52a412d`, `darwin/arm64`; `/private/tmp/vless4e-upstream/official-client/xray`; SHA-256 `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c` |
| Official archive | `/private/tmp/vless4e-upstream/Xray-macos-arm64-v8a-v26.9.9.zip`; SHA-256 `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d` |
| Rust release | `/Users/iphizic/code/rust-xray/target/release/rust-xray`; SHA-256 `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`; Mach-O arm64 |
| Toolchain | `rustc 1.97.1 (8bab26f4f 2026-07-14)`, Cargo `1.97.1 (c980f4866 2026-06-30)`, host `aarch64-apple-darwin`, macOS 27.2.0 arm64 |
| Build | `cargo build --release`; release/optimized profile; default features (`default = []`) |
| Lockfile | `Cargo.lock` SHA-256 `5e0894cbd1e755cf06105c7b8f986912197ec881391eb97e271c168b05185dcb` |
| Harness | Current 5E working-tree SHA-256: `run-live-mux-smoke.sh` `6bc2a19818d9cf4bfbff57ea4f18792657ccb6dec47513d7a1784b1ba807db59`; `mux-probe.py` `50e0b1c1a175955cd46e847a91c24e6db559ec943d5b62ab34d0b421bd629284`; `run-live-smoke.sh` `25cf39441e166214835bec80d28d92e8e680e185cab4784a86d7dc84ca6da129` |
| Additional runner inputs | `run-live-vless-encryption-smoke.sh` `6954c6abd02abf60186a128c1f551d5a55807478db33db515b3f1dcf9fc5368f`; shared `smoke-lib.sh` `e65a55157ef4582ea68d89614787b9ea430ad461582d5f866de3dee2c1ca2304`; `udp-probes.py` `a749496c3592e374e5a1fc6f12d5e01c777d755f63353634559931abd0920305`; `local-udp-services.py` `2090310a87dd770cc345c63f571eb9e884dcdfab33d459a949fe7a4daea5620a`; `reality-target-server.py` `d866c13b85337afb39e76ba2a1349e3512b389044cc273f6bdece601fd237e35`; `fallback-tcp-servers.py` `bec620995e9ac9a29219702673aeb9aef6bc260998bd6b660ed809e2e7757bcf` |

The rebuilt 5E release reproduced the accepted 5C/5D digest exactly. Identity
`R2` below means the full release digest in this table; identity `C1` means the
full official-client path and digest in this table. The user-provided historical
5A/5B release digest `d56a182364cd902d25b2e156e5ad9dd194aeac4b32767bfebbc8a9306018b231`
remains in those stage ledgers. That old executable was unavailable for a new
rehash and is not misrepresented as the executable used by these fresh 5E
reruns. None of the live rows below used the installed Xray 26.3.27.

### 3. Production impact and evidence applicability

The only production Rust change between 5B HEAD
`b9b62dffcf59a8364f00257bb47744fa508556ae` and the corrected 5C HEAD
`89fde31a69d1da910ec45674a2ca213e658cdbec` is the 5C fix in
`src/vless/encryption/server.rs`: the 16-byte random-mode resumed-0RTT prewrite
is emitted separately, and per-frame XOR begins at offset zero. The old
stream-level 16-byte skip is not used. The correction fixes resumed random-mode
download framing; it does not change ordinary VLESS, fresh 1RTT, native/xorpub
appearance, routing, accounting, or XHTTP. The exact-frame regression
`zero_rtt_random_download_uses_frame_level_xor_after_prewrite` remains in place.

The 5C change also updated only Encryption test sources
(`tests/unit/vless/encryption/client_sim.rs`, `runtime_integration.rs`, and
`zero_rtt_runtime.rs`). Published 5D changed no production Rust source; it
added tests and updated documentation/harness. 5E changed three live-harness
files and these reconciliation documents; there are no 5E production or test
source changes. Thus: (a) fresh 5A/5B evidence was deliberately rerun on R2;
(b) all 24 actual-resume 5C rows remain applicable because R2 equals the
accepted 5C/5D binary and the focused random-frame correction was rerun; and
(c) all 18 5D XHTTP rows remain applicable because R2 equals the 5D binary and
no relevant XHTTP/API production or test assertion changed.

### 4. Consolidated 74-row principal positive matrix

The inventory is exactly 8 plain VLESS + 24 fresh Encryption 1RTT + 24 actual
resumed Encryption 0RTT + 18 XHTTP HTTP/2 over REALITY rows. All row IDs below
are unique. `C1/R2` in each row resolves to the exact full hashes in the
provenance table. Every row is `REQUIRED_SUPPORTED / PASS`; expected result is
exact payload/data-path success, the stated selected route/accounting, and the
recorded lifecycle. `N/A` means the protocol dimension does not apply.
Evidence origin is explicitly `fresh 5E rerun` or `retained equivalent-artifact`.

| Stage / original ID | Transport, appearance, flow, actual command and runtime path | XHTTP requested / observed | Encryption handshake | Expected / observed; exact payload evidence | Route and accounting evidence | Lifecycle evidence | Client / release | Evidence origin; artifact; final classification |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 5A/A01 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Tcp`; shared routed ordinary TCP stream | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. exact 65,536-byte request/response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `mux-alt-direct` 65,536/65,536; user positive; default 0/0 | client/server 0; target 143; accepted path and logical EOF complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A01-plain-tcp-final`; REQUIRED_SUPPORTED / PASS |
| 5A/A02 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `xtls-rprx-vision`; command `Tcp`; Vision padded-to-direct relay | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. exact 65,536-byte body/response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | Vision marker observed; selected `mux-alt-direct` 65,536/65,536; user positive; default 0/0 | client/server 0; target 143; Vision relay and accepted path complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A02-vision-tcp-final`; REQUIRED_SUPPORTED / PASS |
| 5A/A03 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Udp`; native VLESS UDP relay (no Mux) | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. three exact datagrams with boundaries 1/17/255 bytes | selected `mux-alt-direct` 273/294; user positive; default 0/0 | client/server/probe 0; target 143; UDP association closed | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A03-native-udp-final`; REQUIRED_SUPPORTED / PASS |
| 5A/A04 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two independent Mux TCP children | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. two distinct child IDs/target ports; exact request/response bytes | selected `mux-alt-direct` 63/63; default 0/0 | client/server/probe 0; independent child EOF and survivor; target 143; parent complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A04-mux-tcp`; REQUIRED_SUPPORTED / PASS |
| 5A/A05 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two Generic Mux UDP associations (no GlobalID) | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. exact datagrams, sizes 1/17/128 and 3/33/255 | selected `mux-alt-direct` 463/477; default 0/0 | client/server/probe 0; independent association end/survivor; target 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A05-generic-mux-udp`; REQUIRED_SUPPORTED / PASS |
| 5A/A06 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two XUDP associations with distinct GlobalIDs | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected `mux-alt-direct` 463/477; default 0/0 | client/server/probe 0; detach/grace/sweep expiry observed; target 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A06-xudp`; REQUIRED_SUPPORTED / PASS |
| 5A/A07 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP GlobalID children | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. Vision flow marker; exact XUDP datagrams and distinct IDs | selected `mux-alt-direct` 463/477; user positive; default 0/0 | client/server/probe 0; XUDP expiry and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A07-vision-xudp`; REQUIRED_SUPPORTED / PASS |
| 5A/A08 | raw/TCP + REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; one parent with concurrent TCP and Generic UDP children | N/A | REALITY TLS 1.3 accepted; Encryption N/A | Expected exact supported data path; observed PASS. distinct child IDs; exact TCP body and UDP datagram boundaries | selected `mux-alt-direct` 526/540; default 0/0 | client/server/probe 0; independent child end/survivor and parent cleanup; target 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/A08-mixed-mux`; REQUIRED_SUPPORTED / PASS |
| 5B/B01-N | raw/TCP + REALITY; native; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte bidirectional body; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and authenticated user positive; `matrix-blackhole` 0/0 | official client/server/probe 0; target 143; clean relay EOF | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B01-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte bidirectional body; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and authenticated user positive; `matrix-blackhole` 0/0 | official client/server/probe 0; target 143; clean relay EOF | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B01-R | raw/TCP + REALITY; random; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte bidirectional body; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and authenticated user positive; `matrix-blackhole` 0/0 | official client/server/probe 0; target 143; clean relay EOF | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B02-N | raw/TCP + REALITY; native; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte body and response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected Freedom and user positive; default Blackhole 0/0; Vision flow marker | client/server/probe 0; target 143; Vision relay complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B02-X | raw/TCP + REALITY; xorpub; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte body and response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected Freedom and user positive; default Blackhole 0/0; Vision flow marker | client/server/probe 0; target 143; Vision relay complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B02-R | raw/TCP + REALITY; random; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact 65,536-byte body and response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected Freedom and user positive; default Blackhole 0/0; Vision flow marker | client/server/probe 0; target 143; Vision relay complete | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B03-N | raw/TCP + REALITY; native; flow `empty`; command `Udp`; native VLESS UDP (not Mux) | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact datagrams and boundaries 1/17/255 | selected Freedom and user positive; default Blackhole 0/0 | client/server/probe 0; target 143; association cancelled/released | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B03-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Udp`; native VLESS UDP (not Mux) | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact datagrams and boundaries 1/17/255 | selected Freedom and user positive; default Blackhole 0/0 | client/server/probe 0; target 143; association cancelled/released | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B03-R | raw/TCP + REALITY; random; flow `empty`; command `Udp`; native VLESS UDP (not Mux) | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact datagrams and boundaries 1/17/255 | selected Freedom and user positive; default Blackhole 0/0 | client/server/probe 0; target 143; association cancelled/released | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B04-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; two concurrent Mux TCP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact child bodies and distinct child identities | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent child lifecycle and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B04-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; two concurrent Mux TCP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact child bodies and distinct child identities | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent child lifecycle and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B04-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; two concurrent Mux TCP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact child bodies and distinct child identities | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent child lifecycle and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B05-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; Generic Mux UDP; no GlobalID | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two isolated associations and exact variable datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent end/survivor and parent cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B05-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; Generic Mux UDP; no GlobalID | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two isolated associations and exact variable datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent end/survivor and parent cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B05-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; Generic Mux UDP; no GlobalID | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two isolated associations and exact variable datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; independent end/survivor and parent cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B06-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; XUDP children with distinct GlobalIDs | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom/user positive; default 0/0 | client/server/probe 0; detach/grace/sweep markers and cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B06-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; XUDP children with distinct GlobalIDs | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom/user positive; default 0/0 | client/server/probe 0; detach/grace/sweep markers and cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B06-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; XUDP children with distinct GlobalIDs | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom/user positive; default 0/0 | client/server/probe 0; detach/grace/sweep markers and cleanup | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B07-N | raw/TCP + REALITY; native; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. Vision flow and GlobalIDs; exact datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; associations and parent clean | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B07-X | raw/TCP + REALITY; xorpub; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. Vision flow and GlobalIDs; exact datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; associations and parent clean | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B07-R | raw/TCP + REALITY; random; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. Vision flow and GlobalIDs; exact datagrams | selected Freedom/user positive; default 0/0 | client/server/probe 0; associations and parent clean | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B1-process-random`; REQUIRED_SUPPORTED / PASS |
| 5B/B08-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; same-parent mixed TCP and Generic UDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two TCP and two UDP children; exact TCP body and datagrams 1/17/128 and 3/33/255/26 | selected Freedom/user positive; default 0/0 | client/server/probe 0; child isolation/independent end and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B08-native`; REQUIRED_SUPPORTED / PASS |
| 5B/B08-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; same-parent mixed TCP and Generic UDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two TCP and two UDP children; exact TCP body and datagrams 1/17/128 and 3/33/255/26 | selected Freedom/user positive; default 0/0 | client/server/probe 0; child isolation/independent end and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B08-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5B/B08-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; same-parent mixed TCP and Generic UDP children | N/A | fresh Encryption 1RTT; server completion marker; not resumed 0RTT | Expected exact supported data path; observed PASS. two TCP and two UDP children; exact TCP body and datagrams 1/17/128 and 3/33/255/26 | selected Freedom/user positive; default 0/0 | client/server/probe 0; child isolation/independent end and parent cleanup; targets 143 | C1 / R2 | fresh 5E rerun; `/private/tmp/vless4f5e-live/B08-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C01-N | raw/TCP + REALITY; native; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte request/response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and user counters positive; `matrix-blackhole` 0/0 | same official-client PID performed ticket 1RTT then new REALITY connection; conn_id 3 accepted resume; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c01-native-r1`; REQUIRED_SUPPORTED / PASS |
| 5C/C01-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte request/response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and user counters positive; `matrix-blackhole` 0/0 | same official-client PID performed ticket 1RTT then new REALITY connection; conn_id 3 accepted resume; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c01-xorpub-r1`; REQUIRED_SUPPORTED / PASS |
| 5C/C01-R | raw/TCP + REALITY; random; flow `empty`; command `Tcp`; encrypted ordinary TCP relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte request/response; SHA-256 `0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef` | selected `matrix-freedom` and user counters positive; `matrix-blackhole` 0/0 | same official-client PID performed ticket 1RTT then new REALITY connection; conn_id 3 accepted resume; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c01-random-fixed`; REQUIRED_SUPPORTED / PASS |
| 5C/C02-N | raw/TCP + REALITY; native; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte response; same deterministic TCP hash | selected Freedom/user positive; default 0/0 | same-process ticket then new accepted connection; server 0RTT accepted; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c02-native`; REQUIRED_SUPPORTED / PASS |
| 5C/C02-X | raw/TCP + REALITY; xorpub; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte response; same deterministic TCP hash | selected Freedom/user positive; default 0/0 | same-process ticket then new accepted connection; server 0RTT accepted; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c02-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C02-R | raw/TCP + REALITY; random; flow `xtls-rprx-vision`; command `Tcp`; encrypted Vision relay | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact 65,536-byte response; same deterministic TCP hash | selected Freedom/user positive; default 0/0 | same-process ticket then new accepted connection; server 0RTT accepted; clean close | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c02-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C03-N | raw/TCP + REALITY; native; flow `empty`; command `Udp`; native VLESS UDP, no Mux | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams 1/17/255/1,024 bytes; representative IPv6 `[::1]` row also passed | selected Freedom/user positive; default 0/0 | same-process ticket then new connection; association released; client/server 0; target 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c03-native-rerun`; REQUIRED_SUPPORTED / PASS |
| 5C/C03-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Udp`; native VLESS UDP, no Mux | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams 1/17/255/1,024 bytes | selected Freedom/user positive; default 0/0 | same-process ticket then new connection; association released; client/server 0; target 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c03-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C03-R | raw/TCP + REALITY; random; flow `empty`; command `Udp`; native VLESS UDP, no Mux | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams 1/17/255/1,024 bytes | selected Freedom/user positive; default 0/0 | same-process ticket then new connection; association released; client/server 0; target 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c03-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C04-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; two Mux TCP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. two exact 65,536-byte child bodies; distinct child IDs | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent child completion and parent cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c04-native-final`; REQUIRED_SUPPORTED / PASS |
| 5C/C04-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; two Mux TCP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. two exact 65,536-byte child bodies; distinct child IDs | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent child completion and parent cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c04-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C04-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; two Mux TCP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. two exact 65,536-byte child bodies; distinct child IDs | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent child completion and parent cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c04-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C05-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; Generic UDP associations; no GlobalID | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per child, 1/17/255/1,024 bytes | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent association cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c05-native`; REQUIRED_SUPPORTED / PASS |
| 5C/C05-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; Generic UDP associations; no GlobalID | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per child, 1/17/255/1,024 bytes | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent association cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c05-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C05-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; Generic UDP associations; no GlobalID | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per child, 1/17/255/1,024 bytes | selected Freedom/user positive; default 0/0 | new resumed Mux parent; independent association cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c05-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C06-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; all detached associations expired after grace+sweep | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c06-native-rerun`; REQUIRED_SUPPORTED / PASS |
| 5C/C06-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; all detached associations expired after grace+sweep | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c06-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C06-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; all detached associations expired after grace+sweep | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c06-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C07-N | raw/TCP + REALITY; native; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; Vision preserved; association expiry observed | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c07-native`; REQUIRED_SUPPORTED / PASS |
| 5C/C07-X | raw/TCP + REALITY; xorpub; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; Vision preserved; association expiry observed | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c07-xorpub-rerun`; REQUIRED_SUPPORTED / PASS |
| 5C/C07-R | raw/TCP + REALITY; random; flow `xtls-rprx-vision`; command `Mux`; Vision plus XUDP GlobalID children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. four exact datagrams per resumed association | selected Freedom/user positive; default 0/0 | new resumed parent; Vision preserved; association expiry observed | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c07-random`; REQUIRED_SUPPORTED / PASS |
| 5C/C08-N | raw/TCP + REALITY; native; flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact TCP body and four exact UDP datagrams per association; no GlobalID on UDP | selected Freedom/user positive; default 0/0 | new resumed parent; independent TCP/UDP child cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c08-native`; REQUIRED_SUPPORTED / PASS |
| 5C/C08-X | raw/TCP + REALITY; xorpub; flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact TCP body and four exact UDP datagrams per association; no GlobalID on UDP | selected Freedom/user positive; default 0/0 | new resumed parent; independent TCP/UDP child cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c08-xorpub`; REQUIRED_SUPPORTED / PASS |
| 5C/C08-R | raw/TCP + REALITY; random; flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | N/A | actual resumed Encryption 0RTT accepted by server on distinct new REALITY connection | Expected exact supported data path; observed PASS. exact TCP body and four exact UDP datagrams per association; no GlobalID on UDP | selected Freedom/user positive; default 0/0 | new resumed parent; independent TCP/UDP child cleanup | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5c-c08-random`; REQUIRED_SUPPORTED / PASS |
| 5D/D01-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Tcp`; ordinary routed TCP relay | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact 40-byte request/response | selected `mux-alt-direct` 40/40; default `mux-default-block` 0/0; active inbound/user and OnlineMap lifecycle captured | client/server/probe 0; logical EOF; GET source captured; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-ordinary-stream-one-r3`; REQUIRED_SUPPORTED / PASS |
| 5D/D01-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Tcp`; ordinary routed TCP relay | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact 40-byte request/response | selected `mux-alt-direct` 40/40; default `mux-default-block` 0/0; active inbound/user and OnlineMap lifecycle captured | client/server/probe 0; logical EOF; GET source captured; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-ordinary-stream-up-r3`; REQUIRED_SUPPORTED / PASS |
| 5D/D01-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Tcp`; ordinary routed TCP relay | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact 40-byte request/response | selected `mux-alt-direct` 40/40; default `mux-default-block` 0/0; active inbound/user and OnlineMap lifecycle captured | client/server/probe 0; logical EOF; GET source captured; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-ordinary-packet-up-r3`; REQUIRED_SUPPORTED / PASS |
| 5D/D02-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Udp`; Native UDP, no Mux | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default Blackhole 0/0 | relay/session/socket cleanup; packet-up waits bounded GET close; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-native-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D02-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Udp`; Native UDP, no Mux | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default Blackhole 0/0 | relay/session/socket cleanup; packet-up waits bounded GET close; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r2/stream-up-plain-native-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D02-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Udp`; Native UDP, no Mux | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default Blackhole 0/0 | relay/session/socket cleanup; packet-up waits bounded GET close; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r3/packet-up-native-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D03-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two concurrent TCP children | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact child bodies and distinct IDs | selected Freedom 63/63; default 0/0 | child EOF/survivor; stream reset recorded as client_disconnect after child verification; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-tcp`; REQUIRED_SUPPORTED / PASS |
| 5D/D03-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two concurrent TCP children | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact child bodies and distinct IDs | selected Freedom 63/63; default 0/0 | child EOF/survivor; stream reset recorded as client_disconnect after child verification; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-tcp`; REQUIRED_SUPPORTED / PASS |
| 5D/D03-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two concurrent TCP children | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact child bodies and distinct IDs | selected Freedom 63/63; default 0/0 | child EOF/survivor; stream reset recorded as client_disconnect after child verification; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-tcp`; REQUIRED_SUPPORTED / PASS |
| 5D/D04-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two Generic Mux UDP associations, no GlobalID | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default 0/0 | independent association end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-generic-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D04-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two Generic Mux UDP associations, no GlobalID | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default 0/0 | independent association end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-generic-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D04-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; two Generic Mux UDP associations, no GlobalID | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams and boundaries | selected Freedom 463/477; default 0/0 | independent association end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-generic-udp`; REQUIRED_SUPPORTED / PASS |
| 5D/D05-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; XUDP GlobalID child associations | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams; distinct GlobalIDs | selected Freedom 463/477; default 0/0 | detach/grace/sweep observed; packet-up 60s expiry and sweep; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-plain-xudp`; REQUIRED_SUPPORTED / PASS |
| 5D/D05-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; XUDP GlobalID child associations | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams; distinct GlobalIDs | selected Freedom 463/477; default 0/0 | detach/grace/sweep observed; packet-up 60s expiry and sweep; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-plain-xudp`; REQUIRED_SUPPORTED / PASS |
| 5D/D05-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; XUDP GlobalID child associations | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact variable datagrams; distinct GlobalIDs | selected Freedom 463/477; default 0/0 | detach/grace/sweep observed; packet-up 60s expiry and sweep; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-plain-xudp`; REQUIRED_SUPPORTED / PASS |
| 5D/D06-O | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | requested `stream-one` / observed `stream-one` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact TCP and UDP payloads/boundaries | selected Freedom 526/540; default 0/0 | distinct child IDs; independent end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-one-mixed-sessions`; REQUIRED_SUPPORTED / PASS |
| 5D/D06-S | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | requested `stream-up` / observed `stream-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact TCP and UDP payloads/boundaries | selected Freedom 526/540; default 0/0 | distinct child IDs; independent end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-rerun/stream-up-mixed-sessions`; REQUIRED_SUPPORTED / PASS |
| 5D/D06-P | HTTP/2 over REALITY; N/A (no VLESS Encryption); flow `empty`; command `Mux`; same-parent TCP and Generic UDP children | requested `packet-up` / observed `packet-up` | REALITY TLS 1.3 accepted; Encryption none (N/A) | Expected exact supported data path; observed PASS. exact TCP and UDP payloads/boundaries | selected Freedom 526/540; default 0/0 | distinct child IDs; independent end/survivor and parent cleanup; official client/server/probe 0; target SIGTERM 143 | C1 / R2 | retained equivalent-artifact; `/private/tmp/vless4f5d-xhttp-combinations-r2/packet-up-mixed-sessions`; REQUIRED_SUPPORTED / PASS |

Observed principal totals: **74 rows; 74 PASS; 0 FAIL; 0 NOT_RUN**. Fresh
5E reruns: **32/32** (5A 8/8; 5B 24/24). Retained equivalent-artifact
evidence: **42/42** (5C actual resumed 0RTT 24/24; 5D XHTTP 18/18). The
retained 5C evidence requires the original accepted 1RTT ticket creation and a
server-confirmed resume on a distinct REALITY connection in the same pinned
client process. The 5C and 5D artifact directories above are historical
locations recorded by their accepted ledgers; these stages were not rerun and
their prior external temporary logs are not represented as newly inspected
5E artifacts. Their retention basis is the exact R2 binary digest plus the
consistent case-level accepted ledgers, not a claim that those temporary
directories were recreated.

### 5. Historical evidence and additional case inventories

**5A final-release rerun (fresh 5E evidence).** All eight original positive
paths above passed on R2 using C1. The probes kept exact payload, routing,
accounting, and lifecycle assertions. All eight original negatives passed
with their original evidence class: N01 invalid short ID, N02 invalid SNI,
N03 ordinary non-REALITY TLS reaches configured fallback, N04 wrong UUID after
REALITY acceptance closes without fallback, N05/N06 both flow mismatch
directions close without fallback, N07 official-client Vision Mux TCP child
rejection, and N08 deterministic malformed VLESS on an accepted REALITY stream
with no fallback. N01–N07 result artifacts are under
`/private/tmp/vless4f5e-live/A-N01-short-id` through `A-N07-vision-mux-tcp`;
named process status reruns for N01–N06 are in the matching `*-status/runner.log`
directories;
N08 is `cargo test --lib reality_accepted_malformed_vless_request_fails_without_fallback_dest`.
N03 is local OpenSSL evidence, not official-client evidence. N07 is live
official-client plus deterministic validation; Vision Native UDP rejection
remains deterministic because the stock SOCKS client maps that attempted path
to Generic Mux UDP. Result: **8/8 required negatives PASS**.

5A additional local IPv6 results all passed on R2: Native UDP exact 1/17/255
byte datagrams at `/private/tmp/vless4f5e-live/A-v6-native-udp-final`; Generic
Mux UDP at `A-v6-generic-udp`; XUDP at `A-v6-xudp`. Each used `::1`, exact
boundaries, selected-route counters, and cleanup.

Preliminary 5E attempts remain preserved and are not counted as passes: the
first A01 ordinary-TCP runs stopped at a Mux-completion assertion that did not
apply to raw TCP; early A03 native-UDP runs transferred data but the raw runner
incorrectly required an XHTTP bridge marker. Those artifacts remain under
`A01-plain-tcp`, `A01-plain-tcp-r2`, `A03-native-udp`, and
`A03-native-udp-r2`. The dedicated A01/A03 5A probes and final accepted-path
cleanup assertions passed in the `*-final` artifacts above. These were harness
assertion failures, not product failures.

**5B final-release rerun (fresh 5E evidence).** All 24 original case identities
B01-N through B08-R passed using separate official-client processes/configs
and the server's fresh `VLESS encryption 1-RTT handshake complete` marker. No
row relies on resumed 0RTT. Native-mode base cases and the optional historical
100 sequential Vision stress completed; xorpub/random runs skipped that
optional stress only. B01–B07 are in the mode-specific artifacts
`/private/tmp/vless4f5e-live/B1-process-native`, `B1-process-xorpub`, and `B1-process-random`;
B08 mixed cases are in `B08-native`, `B08-xorpub`, and `B08-random`. A second
status-captured run repeated B01–B07 (21 rows, all PASS) in these separate
work directories so named wait records are preserved; the rerun is not counted
as additional principal case identities.

All nine historical Encryption negatives retain their original class: E01
wrong NFS/key is live and passed on R2 at
`/private/tmp/vless4f5e-live/B-neg-live-native-status/runner.log`; E02–E09 are deterministic
malformed/truncated handshake, record authentication, UUID, flow, Vision UDP,
configuration, and Vision Mux TCP-child rejection evidence. The focused
Encryption suite passed 204 tests on final source. Result: **9/9 required
negatives PASS**. Native-mode encrypted local IPv6 Native UDP, Generic Mux UDP,
and XUDP all passed at `/private/tmp/vless4f5e-live/B-ipv6-native-status` (status-captured repeat).

**5C retained actual-resume evidence.** The 24 original C01-N…C08-R identities
were checked against the existing case table; all are unique and classified
`REQUIRED_SUPPORTED`. The accepted ledger records same-process ticket creation
and actual 0RTT acceptance on a new REALITY connection (`conn_id 3`, distinct
from initial `conn_id 2`), exact payload/data path, selected `matrix-freedom`,
user counters, default blackhole 0/0, and lifecycle. Exact R2 digest equality
means the old 5C rows already used the final executable. The final random-mode
exact-frame regression and complete focused Encryption suite were rerun. No
24-row live repetition was needed or performed.

**5D retained XHTTP evidence.** The 18 original D01-O…D06-P identities remain
unique and refer to successful case artifacts in the 5D ledger. Requested and
observed HTTP/2 mode, command, exact payload/data path, selected outbound,
accounting/source evidence, and lifecycle are recorded row-by-row above and in
the 5D execution tables. D07–D17 (mode auto/separate-download, Freedom timeout,
logical accounting/source, dynamic raw/TCP, dynamic REALITY, dynamic XHTTP,
dynamic routing, and Stats/Handler/Routing/Observatory API) remain accepted
without rerun because the API and transport production behavior and final
executable digest did not change. The external API result remains **11/11
PASS** using the identified executable per the existing ledger; it does not
claim a real RemnaNode deployment.

Additional accepted evidence remains outside the 74 principal positives:
D07–D10 mode behavior; D11–D12 timeout, logical accounting, source and
OnlineMap; D13–D16 dynamic runtime and HandlerService integration; D17 external
API 11/11; local IPv6 XHTTP Native UDP; deterministic packet-up/H1, empty
OptionData, split-leg source, XUDP and accepted-path cases. They are not added
to or double-counted in the principal total. The 16 ignored tests in the full
workspace run are explicitly 11 external API tests (run separately above) and
five performance benchmarks.

### 6. Deterministic, conditional, and unsupported boundaries

- `DETERMINISTIC_ONLY`: Vision Generic Mux UDP; Generic Mux UDP
  present-empty OptionData; HTTP/1.1 packet-up chunked upload; distinct
  split-leg XHTTP source selection; malformed and accepted-path no-fallback
  coverage not otherwise live; replay, cache, parser and lifecycle fixtures.
  These are not official-client live claims.
- `CONDITIONAL_ENVIRONMENT`: external UDP/443 remains NOT_RUN under the
  previously documented network restriction. It is not a product failure, and
  no environment block is claimed for any mandatory local row. IPv6 loopback
  was available and its required 5A/5B local cases passed.
- `PERFORMANCE_ONLY`: kernel splice remains a performance scope; five ignored
  benchmark tests are not compatibility coverage.
- `UNSUPPORTED` / explicit rejection remains: startup JSON plain VLESS;
  REALITY TLS resumption; Vision or VLESS Encryption over XHTTP; plaintext or
  TLS-only XHTTP; HTTP/3 XHTTP server; XHTTP packet-down and XMUX; REALITY over
  gRPC/WebSocket; Vision Native UDP and Vision Mux TCP child. XHTTP XMUX is not
  VLESS Mux. No absent official-client case is used to deny implemented code.
- API/configuration fixtures do not establish a new live RemnaNode deployment.
  XUDP reassociation is distinct from Encryption resumption.

No 5E result weakens the shared RuntimeRouter, selected outbound dispatch,
authenticated context, Mux DNS routing priority, single route decision,
Freedom policy, independent inbound/user/outbound stats, active-session and
OnlineMap lifecycle, StatsService reset/persistence, native UDP datagram
boundaries, Bytes ownership, independent Mux children, generation-safe session
ownership, XUDP GlobalID isolation/detach/reassociation/expiry, REALITY
accepted-path no-fallback, XHTTP bounded buffering, GET-selected source,
stream-up response-sender release, packet-up bounded GET lifecycle, or dynamic
runtime inherited policy. No production correction was needed in 5E.

### 7. Unified 5E resource-cleanup ledger

| Stage-owned resource | Identity/source | Observed termination or release |
| --- | --- | --- |
| Official Xray clients | C1; named client PIDs and wait records in per-case `execution.log` and captured `runner.log` files | All positive-run official clients waited with status 0; expected negative probes recorded their asserted failure then client shutdown completed |
| Rust servers | R2; named server PIDs in per-case `execution.log` and captured `runner.log` files | Every named server wait completed with status 0; accepted-path and relay cleanup markers were checked before stop |
| Probe processes | Per-case Python probe logs in `/private/tmp/vless4f5e-live/` | Successful probes exit 0; intentionally rejected N07 probe has expected nonzero result and matched server rejection marker |
| Local HTTP/REALITY/UDP targets | PID and signal records in case execution logs | Intentional SIGTERM targets waited with status 143; N03 local OpenSSL TLS handshake exited 0; no unrelated process was targeted |
| TCP/UDP listeners and target sockets | Unique loopback ports extracted from generated case configs and logs | 77 identified stage-owned port numbers; 154 TCP/UDP bind/rebind checks passed after cleanup |
| Recorded process identities | 157 named PID/signal/wait records across the preserved 5E execution logs | PID-scoped `lsof` text-image inspection found 0 remaining stage executable images |
| Mux/XUDP/session lifecycle | Per-case probe and server logs | Independent child EOF/survivor assertions passed; XUDP detach/grace/sweep expiry markers passed; no association/session remained in a running process |

The exact stage-owned port and process inventories are persisted at
`/private/tmp/vless4f5e-live/cleanup-port-inventory.tsv` (host, port, TCP/UDP
rebind result, artifact roots) and
`/private/tmp/vless4f5e-live/cleanup-process-inventory.tsv` (artifact root,
process label, PID, signal, wait status). The port inventory has 77 unique
ports; the process inventory has 157 unique PIDs: 112 TERM/wait 0 and 45
intentional TERM/wait 143. The default sandbox denied local binds with `EPERM`;
the same checks were then run with approved local socket/process access,
restricted to ports and PIDs from 5E artifacts. No host-wide process scan or
unrelated-process termination was used. Historical 5C/5D cleanup remains as
recorded in their accepted ledgers; no 5C/5D processes were started during 5E.

### 8. Final validation gates and counts

- Passed: `cargo fmt --all -- --check`; `cargo check --workspace --all-targets`;
  `cargo clippy --workspace --all-targets -- -D warnings`; `cargo build --release`;
  `cargo test --lib vless::encryption` (204 passed); and
  `cargo test --lib zero_rtt_random_download_uses_frame_level_xor_after_prewrite`
  (1 passed).
- Passed: Python smoke acceptance (`python3 -m unittest discover -s
  scripts/live_smoke -p 'test_*.py' -v`, 6/6); Python compilation for
  acceptance/test/probe files; `bash -n` for both changed shell runners; and
  `git diff --check`.
- The required `bash scripts/check-project-consistency.sh` passed with approved
  local networking; its one successful full workspace run emitted 42 suite
  summaries: **2,196 passed, 0 failed, 16 ignored**. The first sandboxed attempt
  failed 218 tests at local socket binds with EPERM; its log is retained at
  `/private/tmp/vless4f5e-consistency.log` and is not the accepted run. The
  successful output is `/private/tmp/vless4f5e-consistency-approved.log`. The
  16 ignored tests are 11 external API cases plus five performance benchmarks;
  external API cases were separately accepted 11/11 against unchanged R2.
- No test inventory total is inferred from filtered overlapping suites. The
  5B historical aggregate remains intentionally unspecified.

### 9. Final decision

5E acceptance criteria are met: repository provenance is reconciled; the
pinned client and final release are identified; the final-release 5A/5B positive
and negative reruns pass; all 74 principal rows are accounted for; 5C/5D are
retained only on exact R2 digest equivalence; random-mode resumed 0RTT framing
regression passes; focused and full repository gates pass; resource cleanup is
observed; unsupported and conditional boundaries remain explicit; and no
material evidence conflict remains. Therefore VLESS-4F.5E and VLESS-4F.5 are
READY. VLESS-4F.6 is NEXT and can begin after this closure; overall VLESS-4F
remains NOT_READY until that distinct stage.

### 10. Changed files and end state

5E changed only these repository files:

- `scripts/live_mux_smoke/mux-probe.py`
- `scripts/live_mux_smoke/run-live-mux-smoke.sh`
- `scripts/live_reality_smoke/run-live-smoke.sh`
- `README.md`
- `docs/compatibility-status.md`
- `docs/development/vless-4f-closure.md`
- `docs/xhttp-compat-notes.md`
- `docs/vless-encryption-0rtt.md`
- `docs/mux-cool-compat-notes.md`

The first three are harness/probe changes for the original 5A row semantics,
the 5A negative flow definition, and process/result evidence. No production or
test source changed. Final HEAD remains the published `ed4eeff478c21e6290cde9b3ebf48da2ab669c72`, branch `experiment`, with `origin/experiment` at the same commit and divergence `0 0`. The worktree contains the listed uncommitted 5E changes only. No commit or push was made.

## VLESS-4F.6 — Final Canonical Closure

**Decision: READY.** Three complete canonical runs passed consecutively on
published source HEAD `9473d05b36122cabd120c81361d8d2c77a6268b7`, the same
production release, the same official Xray client, and frozen harness manifest
v11. VLESS-4F.5 remains READY. VLESS-4F overall is READY within the documented
supported forward scope. VLESS-5 Reverse hardening is NEXT and was not started.
This closure does not claim complete Xray-core parity or production readiness.

### Baseline and release provenance

- Branch: `experiment`; `origin/experiment` was refreshed before the stage.
  Published HEAD and local HEAD are both
  `9473d05b36122cabd120c81361d8d2c77a6268b7`; divergence is `0 0`.
- The worktree contains uncommitted smoke-harness and documentation changes
  listed in the final acceptance report. The SHA-256 of
  `git diff --binary HEAD -- src tests` is the empty-diff value
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
  There are no production Rust or Rust test-source changes.
- Production release: `target/release/rust-xray`, SHA-256
  `e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`.
  Build profile is release, default Cargo features, target
  `aarch64-apple-darwin`, Rust/Cargo 1.97.1. `Cargo.lock` SHA-256 is
  `5e0894cbd1e755cf06105c7b8f986912197ec881391eb97e271c168b05185dcb`.
- Official client: unmodified Xray 26.9.9, commit
  `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`, Mach-O arm64 executable at
  `/private/tmp/vless4e-upstream/official-client/xray`, SHA-256
  `7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`.
  Its exact release archive SHA-256 is
  `b7cf765d60ccc703853d4218c49a1eacc5bca764543b9540bdeaf45c951afc7d`.
- REALITY reference remains pinned to
  `8cdf7bf9c7f09cb9814bf08c3eb877f68b85fba8`. No upstream pin changed and the
  installed Xray 26.3.27 was not used.

### Frozen canonical contract

The existing canonical entrypoint and invocation are
`bash scripts/live_smoke/run-live-smoke.sh all`. Each counted run used a clean
environment, `SMOKE_SKIP_BUILD=1`, `SMOKE_TIMEOUT=900`, retained artifacts,
the explicit release and official client paths, and no retry. Ambient proxy,
smoke, UDP, XHTTP, and Rust Xray overrides were removed. The same six suites
were mandatory in each run, in this order: `reality`, `udp`,
`vless-encryption`, `vless-encryption-0rtt`,
`vless-encryption-0rtt-random`, and `xhttp`.

The frozen manifest is
`/Users/iphizic/code/rust-xray-artifacts/vless-4f6/preflight/frozen-manifest-v11.json`,
SHA-256 `4aa41faf2c546757f6abfde0dec0e165f17e4090c8f5280f742a572c6aae4fad`.
Its 75-entry file list is
`/Users/iphizic/code/rust-xray-artifacts/vless-4f6/preflight/frozen-files-v11.sha256`,
SHA-256 `f6efe349295902eb70b2642978b0969612fb5be570e010c2698302c7a7ded4a2`.
The execution wrapper SHA-256 is
`87ed07fdb122c0597e96bd1a8777794fc8e5c12d29de4772363b0f352d64133c`; the
canonical runner is `8251f554e4e69547ec73c0f68dd564880ea738371870e676c0e0179931b34255`,
the per-run validator is
`bde05f7ecfae8684d80806b5d4a0e56312e3e2a4f4b9734e84a4359ecce89ac6`, and the
cleanup auditor is
`16bae4dc7e49701dc1309f34eb7ebe66440d8e9234efc3f5da8d8973d2e67c8c`.
The frozen file manifest also identifies every child runner, helper, fixture
template, acceptance module, test, and the final release/client artifacts.

The complete contract, required assertions, suite inventory, result categories,
timeouts, retry policy, conditional environment policy, and artifact paths are
recorded in `docs/development/live-smoke.md` and the machine-readable manifest.
REALITY requires 36 passing phases, zero failures or skips, and its expected
fallback/accepted-path negatives. UDP requires ten local scenarios, including
IPv4/IPv6 payload checks, route and stats evidence. Encryption requires eight
live rows and 100/100 Vision requests. Both 0RTT suites require a fresh 1RTT
connection followed by a distinct server-confirmed resumed connection and
exact 65,536-byte bodies. XHTTP requires six supported modes, both client
inbounds, request/bridge markers, exact payload comparison, logical session
closure, and the expected packet-down rejection.

Coverage boundary: this canonical smoke executes plain VLESS, accepted REALITY
forwarding, pre-auth fallback and accepted-path close checks, Vision, Native
UDP, Mux TCP, Generic Mux UDP, XUDP, Encryption 1RTT, native and random actual
resumed 0RTT, six XHTTP modes, exact payloads, selected routing/accounting, and
runtime cleanup. It does not rerun the accepted 74-row interoperability matrix
or claim live mixed-Mux child isolation, every XUDP reassociation trigger, every
XHTTP source-selection cross-product, or historical accepted-path no-fallback
rows in every run. Those remain supported by the accepted 5E ledger and
deterministic coverage as documented. Vision Generic Mux UDP and present-empty
OptionData remain deterministic-only. External UDP/443 remains conditional and
not mandatory.

### Preflight and non-counted attempts

All pre-counted diagnostics and rejected attempts are retained under the
artifact root; none is silently converted into a pass.

- `canonical-diagnostic-frozen-1` stopped before the runner because the
  wrapper read the frozen file-list digest at the wrong JSON level.
- `canonical-diagnostic-frozen-2` ran but was rejected: forcing
  `SMOKE_RUST_LOG=info` hid required debug markers.
- `canonical-diagnostic-frozen-3` ran but was rejected: ANSI sequences split
  structured log fields and hid required UDP, XHTTP, and 0RTT markers.
- `canonical-diagnostic-frozen-4` ran but was rejected: a `grep -q` early exit
  interacted with `pipefail` and caused a false marker failure.
- `canonical-diagnostic-frozen-5` passed all suites, validator, cleanup, and
  secret scan under its then-frozen diagnostic contract; it was not counted.
- A wrapper attempt collided with the already-existing empty `CANONICAL-1/`
  root. It exited before invoking the runner and is recorded as
  `HARNESS_FAILURE_PRE_START`.
- The v9 counted `CANONICAL-1/attempt-01` ran all six suites and the independent
  validator passed, but the cleanup auditor incorrectly classified an
  unrelated Firefox UDP socket at `192.168.30.220:49321` (PID 1049) as a stage
  leak. Its counted status remains **REJECTED**, and it broke that sequence.
  The preserved resource-only follow-up confirms 149/149 waited stage PIDs
  absent, 288 candidate ports audited, zero stage-owned current/new sockets,
  and passing applicable bind checks. This follow-up does not change run
  acceptance.
- Non-counted `canonical-diagnostic-frozen-6` passed under v10. Before counting,
  the pre-start transition was tightened to recognize a different ephemeral
  socket from the same previously inventoried external PID and command. V10
  was superseded before counted runs.
- Non-counted `canonical-diagnostic-frozen-7` passed under v11 in 548.042
  seconds: runner, validator, cleanup audit, pre-start check, identity check,
  frozen-manifest recheck, and secret scan all exited 0. This was the final
  pre-counted diagnostic.

### Three consecutive counted runs

The existing `acceptance.aggregate_sequence` implementation accepted three
ordered complete run records with matching release, client, and manifest
identities. Each run also has its own detailed `run-validation.json`, suite
summary, cleanup inventory, exact process wait statuses, secret scan, and
artifact checksum manifest.

| Run | Start UTC | End UTC | Duration | Suite/validator/cleanup/pre-start/provenance checks | Artifact directory | Artifact checksum SHA-256 |
| --- | --- | --- | ---: | --- | --- | --- |
| CANONICAL-1 | 2026-12-14T20:01:47.817615Z | 2026-12-14T20:10:54.234005Z | 546.438 s | READY; all seven wrapper checks exit 0 | `/Users/iphizic/code/rust-xray-artifacts/vless-4f6/CANONICAL-1/attempt-02/` | `a95e8d6218a0c2d9dd13e1da8e2d534802e541180b0df5ad566838ddb020bf19` |
| CANONICAL-2 | 2026-12-14T20:11:15.222459Z | 2026-12-14T20:20:25.205193Z | 549.993 s | READY; all seven wrapper checks exit 0 | `/Users/iphizic/code/rust-xray-artifacts/vless-4f6/CANONICAL-2/attempt-02/` | `186d68b507a80838768fb2769f5aee47a4e32f020b73a5de535fe8b74cca9028` |
| CANONICAL-3 | 2026-12-14T20:20:44.488166Z | 2026-12-14T20:29:54.035830Z | 549.545 s | READY; all seven wrapper checks exit 0 | `/Users/iphizic/code/rust-xray-artifacts/vless-4f6/CANONICAL-3/attempt-02/` | `dabe0c6eb20f04ff60c9938541b4a6906243b5ec6b0cf399939cf5f3d6aebf72` |

All three used release SHA-256
`e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`, official
client SHA-256
`7616e4d8d5b8bedaee14ebe167954e24f35ccea58cdb941600e2ff76509fc31c`, and frozen
manifest SHA-256
`4aa41faf2c546757f6abfde0dec0e165f17e4090c8f5280f742a572c6aae4fad`.
There was no failed or intervening canonical attempt between these three
accepted runs.

### Per-suite results and observed assertions

| Mandatory suite | CANONICAL-1 | CANONICAL-2 | CANONICAL-3 | Observed per-run assertions |
| --- | --- | --- | --- | --- |
| `reality` | PASS | PASS | PASS | 36 phases; 0 fail, 0 environment skips, 0 unsupported skips; 29 curl checks passed; 5 declared conditionals |
| `udp` | PASS | PASS | PASS | 10/10 mandatory local scenarios; exact IPv4 and IPv6 datagrams; selected routing and StatsService checks |
| `vless-encryption` | PASS | PASS | PASS | 8/8 live rows; 100/100 sequential Vision requests; exact payload and outbound/user counters |
| `vless-encryption-0rtt` | PASS | PASS | PASS | distinct connection IDs 2→3; server-confirmed resume; exact 65,536-byte payloads |
| `vless-encryption-0rtt-random` | PASS | PASS | PASS | distinct connection IDs 2→3; server-confirmed resume; exact 65,536-byte payloads; frame-level XOR correction retained |
| `xhttp` | PASS | PASS | PASS | 6 supported modes; 12 exact payload comparisons; 4 packet-up request completions; 2 logical session closes |

For all three runs, both 0RTT modes recorded initial and resumed payload SHA-256
`0bca3b5b2577c1341e7c61a10d9b664333ab04ed8976c8b594a75353dc2fb0ef`, with
65,536 bytes verified from saved bodies and server logs. XHTTP verified the
same deterministic 65,536-byte body in default, auto, stream-one, packet-up,
stream-up, and separate-download auto modes through SOCKS and HTTP inbounds.
The selected route, authenticated-user counters, outbound counters, session
cleanup, and exact payloads are present in each run's detailed validation
record.

Expected negatives passed in every run: bad short-ID fallback; bad SNI
fallback; wrong UUID close after REALITY acceptance; both flow-mismatch closes
after acceptance; Vision Mux TCP-child rejection; and XHTTP packet-down rejected
as unsupported by the pinned client parser. These are asserted outcomes, not
successful forwarding rows.

Conditional results were stable and recorded in all runs: external QUIC/UDP443
was `BLOCKED BY EXTERNAL NETWORK` and not mandatory; Vision plus native UDP was
`NOT REACHABLE FROM CURRENT CLIENT`; XUDP cross-parent reattach was
`NEEDS ADDITIONAL LIVE VERIFICATION`. None became a mandatory suite skip or
pass.

### Resource cleanup per counted run

| Run | Named waits | Wait-status counts | Waited PIDs absent | Candidate ports | TCP rebind | UDP rebind | IPv6 UDP rebind | Stage-owned sockets left |
| --- | ---: | --- | ---: | ---: | --- | --- | --- | ---: |
| CANONICAL-1 | 149 | 131×0, 17×143 intentional TERM, 1×23 expected packet-down rejection | 149/149 | 287 | 287 PASS | 287 PASS | 1 PASS, 286 N/A | 0 |
| CANONICAL-2 | 149 | 131×0, 17×143 intentional TERM, 1×23 expected packet-down rejection | 149/149 | 289 | 289 PASS | 289 PASS | 1 PASS, 288 N/A | 0 |
| CANONICAL-3 | 149 | 131×0, 17×143 intentional TERM, 1×23 expected packet-down rejection | 149/149 | 288 | 288 PASS | 288 PASS | 1 PASS, 287 N/A | 0 |

Each run independently recorded one unrelated UDP socket owned by the same
pre-existing Firefox PID 1049 (`*:54560`, `*:53740`, and `*:55364` respectively).
The auditor recorded these under `unrelated_socket_activity`; none was counted
as a stage-owned listener or terminated. The prior v9 false positive is thereby
preserved as a rejected attempt while later ownership inventories correctly
separate unrelated activity. Per-run `process-wait-inventory.tsv`,
`port-inventory.tsv`, `external-socket-inventory.tsv`, and
`cleanup-audit.json` contain all individual PID and port identities. XHTTP
logical session close markers and local fixture TERM/wait/rebind evidence were
checked before acceptance.

### Durable evidence and final validation

Durable evidence root:
`/Users/iphizic/code/rust-xray-artifacts/vless-4f6/`, outside the repository
and temporary storage. It contains separate preflight, rejected attempts,
CANONICAL-1/2/3 attempt directories, frozen manifests, complete run logs,
per-suite reports, machine-readable validators, sanitized server/client logs,
process and port inventories, and SHA-256 checksum lists. Generated credentials,
client/server JSON configurations, and private key files were removed. Each
counted artifact bundle contains 262 checksummed files and has a verified
`artifact-checksum.sha256` sidecar.

The unified machine-readable sequence record and human acceptance report are
stored in `final-acceptance/unified-sequence-summary.json` and
`final-acceptance/unified-sequence-report.md` below that durable root. The JSON
contains three distinct accepted run records and is accepted by the existing
`acceptance.aggregate_sequence` validator. Their SHA-256 values are
`03b8af5d28dd4a7c35bfc772648a2f9ca31de455f7d6868939046878ccd7dfc6` and
`0638a6dc57b20262d70065ec5a1c110c31d4c5c031e2d443b1073085385fe17b`.
The final-acceptance checksum manifest SHA-256 and sidecar both equal
`d7fe644200abb522407619708778424a7673d67d66a103a0330192f6848769f2`.

Final checks passed: `cargo fmt --all -- --check`;
`cargo check --workspace --all-targets`;
`cargo clippy --workspace --all-targets -- -D warnings`;
`cargo build --release`; focused test
`cargo test --lib zero_rtt_random_download_uses_frame_level_xor_after_prewrite`;
22 Python smoke-acceptance tests; Python compilation for 28 scripts; `bash -n`
for shell scripts; XHTTP documentation consistency checks; and `git diff
--check`. The final post-build executable hash was rechecked against all three
run identities. No production or Rust test source changed, so the accepted 5E
full-workspace result of **2,196 passed, 0 failed, 16 ignored** remains
applicable; the complete workspace was not rerun during 4F.6. The 16 ignored
tests remain 11 external API tests plus five performance benchmarks, with the
external API's separate accepted 11/11 evidence retained from 5E.

VLESS-4F.6 is READY. VLESS-4F.5 remains READY. VLESS-4F overall is READY only
within the documented supported forward scope. Unsupported and deferred
boundaries remain unchanged, and VLESS-5 Reverse hardening is next.
