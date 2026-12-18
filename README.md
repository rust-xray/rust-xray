# rust-xray

`rust-xray` is an experimental Rust implementation of selected Xray-core VLESS
and REALITY behavior. It is not production-ready, is not a drop-in replacement
for Xray-core, and does not claim full Xray-core parity.

The code, tests, and smoke harnesses are the source of truth. The detailed,
authoritative status matrix is [docs/compatibility-status.md](docs/compatibility-status.md).
Developers should begin with the [developer guide](docs/development/README.md).

## Current status

The forward VLESS inbound is substantially implemented: TCP, `xtls-rprx-vision`,
native UDP, Mux TCP (including parallel children), generic Mux UDP, XUDP, dynamic
users, and inbound VLESS Encryption all run through the shared transport and
routing boundary. VLESS-4F.5 is READY for the recorded interoperability scope:
plain VLESS and fresh Encryption 1RTT were rerun on the identified final
release, while resumed 0RTT and XHTTP rows were retained after exact release
digest equivalence was verified. VLESS-4F.6 is READY after three consecutive
canonical smoke runs on the same release, pinned official Xray client, and
frozen harness manifest. VLESS-4F overall is READY within the documented
supported forward scope. VLESS-5A completed the Reverse source audit; Reverse
remains partial. VLESS-5B closes dynamic Reverse account authorization
downgrade, present-empty Reverse outbound tag normalization, and transactional
portal parent registration. VLESS-5C closes the pinned Control codec, internal
control session, portal drain, worker picker, and bounded bridge-pool lifecycle
findings for the tested TCP scope. VLESS-5C.1 corrects occupied-parent capacity
reclamation and authoritative child ownership, and makes measured exchanges
strict. VLESS-5C.1 is READY for the tested plain raw/TCP Reverse lifecycle
scope: official-portal/Rust-bridge, Rust-portal/official-bridge, and Rust/Rust
roles passed exact exchange, DRAIN, distinct replacement, child continuity, and
cleanup checks. The official-only reference passed exact traffic and showed a
control-child End followed by another control open, but its logs cannot prove
parent identity or direct ACTIVE/DRAIN state. VLESS-5D now implements dynamic
Reverse accounts and managed bridge outbounds, with Reverse parent and selected
route accounting at the documented runtime boundaries. Its pinned live gRPC,
official-Xray, and full StatsService acceptance matrix has not been completed;
general UDP/XUDP forwarding also remains open. VLESS-5 overall remains
NOT_READY.
See the [VLESS-5C.1 closure record](docs/development/vless-5c1-closure.md) for
the new finding dispositions and evidence.
This does not establish full Xray-core parity or production readiness.

Supported core behavior includes:

- VLESS Reverse portal: `RequestCommandRvs` (`0x04`), reverse-only inbound
  startup users, protobuf ACTIVE/DRAIN control over its private UDP Mux child,
  drained-worker selection, and bounded TCP bridge pools. Startup plain
  VLESS raw/TCP now uses the same listener/auth path already used by the
  HandlerService path. Occupied DRAIN parents remain owned until their
  application children finish; permanent saturation rejects new dispatches
  explicitly while preserving existing children. The control child is internal
  lifecycle signaling and does not imply user UDP/XUDP support. HandlerService
  preserves valid `Account.reverse` users and owns dynamic Reverse-tagged
  bridge supervisors; removal retires the route by tag and invalidates pending
  registrations. VLESS-5D live gRPC and official interoperability evidence is
  still incomplete; see [VLESS-5D](docs/development/vless-5d-closure.md).
- REALITY raw/TCP pre-auth and accepted TLS 1.3 paths, with X25519 and
  X25519MLKEM768 hybrid key exchange, target-group mirroring, ML-DSA-65,
  position-6 camouflage, post-handshake record detection, CCS tolerance,
  fallback limits, and accepted-path no-fallback semantics.
- VLESS UUID authentication, custom string IDs mapped as UUIDv5, empty flow and
  `xtls-rprx-vision`, native UDP, Mux.Cool, XUDP, DNS fast path, and routing.
- Inbound VLESS Encryption `mlkem768x25519plus`: `native`, `xorpub`, and
  `random` modes; 1RTT and 0RTT; CommonConn traffic; TCP, Vision, Mux, generic
  Mux UDP, XUDP, and native UDP. VLESS outbound Encryption has a deterministic
  `native.1rtt` foundation; `xorpub`, `random`, and 0RTT outbound forms remain
  unsupported and the outbound mode is not marked complete.
- `RuntimeRouter`, domain/IP rules, `DomainStrategy`, GeoIP/GeoSite, protocol
  sniffing, webhooks, and random/roundRobin/leastPing/leastLoad balancers.
- Xray-compatible gRPC APIs: Stats, Handler, Routing, Logger, Observatory, and
  optional reflection. HandlerService manages ordinary and Reverse-only VLESS
  users, plus supported bridge outbounds. VLESS-5D StatsService and live API
  parity remains under verification.
- RemnaNode 3.3.2 integration verified for the currently implemented API/runtime
  surface; this is not a claim of future RemnaNode compatibility.

## API status

Direct API listeners support TCP, filesystem Unix sockets, and Linux abstract
Unix sockets. An empty `api.listen` selects the internal Commander path.
Plaintext gRPC is the Xray-core-compatible default; optional TLS/mTLS direct
listening is a rust-xray extension. See [docs/remna-compat.md](docs/remna-compat.md).

## Verification

`make live-smoke` is the canonical serial live regression runner. It builds one
fresh release binary, prints its absolute path and SHA-256, then runs REALITY,
UDP, VLESS Encryption (1RTT and 0RTT), and XHTTP in isolated work directories.
It requires `cargo`, `python3`, `curl`, and an Xray-core client binary (`xray`
by default; override with `XRAY_BIN`). Use scoped runners while debugging:

```bash
make live-smoke
make live-smoke-reality
make live-smoke-udp
make live-smoke-vless-encryption
make live-smoke-vless-reverse
```

`SMOKE_SKIP_BUILD=1` reuses an explicitly available release binary;
`SMOKE_VERBOSE=1` or `SMOKE_KEEP_TMP=1` preserves logs and generated fixtures;
`RUST_XRAY_BIN` and `XRAY_BIN` select exact binaries. The final table separates
`PASS`, `FAIL`, `SKIP ENVIRONMENT`, and `SKIP UNSUPPORTED`; only mandatory
failures produce a nonzero exit code.

The detailed matrix labels evidence as `LIVE PASS`, `DETERMINISTIC PASS`,
`UPSTREAM CLIENT HARNESS LIMITATION`, or `REJECTED BY PROTOCOL`; deterministic
coverage is never presented as a live smoke result.

Inbound VLESS Encryption fresh 1RTT and actual resumed 0RTT each have 24
pinned-client server-side live passes: native, xorpub, and random appearance
modes across eight supported forward data paths, including Vision+XUDP and
mixed Mux children. The 0RTT cases require a distinct new accepted REALITY
connection and server-confirmed Encryption resumption. These scoped matrices
do not claim full Xray-core parity. See the [5B fresh 1RTT
ledger](docs/development/vless-4f-closure.md#vless-4f5b--vless-encryption-fresh-1rtt-interoperability)
and [5C resumed 0RTT
ledger](docs/development/vless-4f-closure.md#vless-4f5c--actual-resumed-vless-encryption-0rtt-matrix).

## Known gaps

Protocol gaps include the remaining VLESS outbound surface (the plain-TCP
`encryption:"none"` foundation with `flow:""`, bridge-side reverse, and the
REALITY client transport, native UDP outbound, and outbound VLESS Encryption
(`mlkem768x25519plus.native.1rtt`) are implemented with deterministic
coverage; Vision flow, TLS client transport, and `xorpub`/`random`/`0rtt`
outbound forms still fail fast), the full
outbound ecosystem, FakeDNS/dokodemo DNS behavior, and full Xray-core parity.
The Vision direct relay is functional but does not provide full splice/zero-copy
parity. REALITY accepted-path session resumption and TLS 1.3 CCM suites remain
unimplemented.

Transport gaps are separate: REALITY over gRPC/WebSocket is rejected. XHTTP
`stream-one`, `stream-up`, `packet-up`, and server `auto` are experimental and
verified with HTTP/2 over REALITY. Packet-down and XHTTP transport XMUX remain
unavailable; Vision and VLESS Encryption over XHTTP are rejected at startup.
Ordinary TCP, Native UDP, VLESS Mux TCP, generic Mux UDP, XUDP, and mixed Mux
TCP/UDP have scoped official-client evidence over each tested XHTTP
`stream-one`, `stream-up`, and `packet-up` mode (18/18 combinations on the
identified 5D release). These combinations remain experimental and HTTP/2 over
REALITY only. Startup JSON VLESS listeners require
REALITY or plain VLESS raw/TCP. The startup plain listener uses the same shared
VLESS handler path as a supported HandlerService listener. TLS-only VLESS and
plaintext/TLS-only XHTTP are rejected during configuration normalization
instead of falling through to raw VLESS.

## Build and test

```bash
cargo fmt
cargo build --release
cargo test
cargo clippy --all-targets
```

For the repository consistency check:

```bash
bash scripts/check-project-consistency.sh
```

## Configuration

Plain VLESS inbounds must explicitly set `"decryption": "none"`; an omitted or
empty value is rejected at startup. This reduced REALITY example uses placeholders
only:

```json
{
  "inbounds": [{
    "tag": "reality-in",
    "listen": "0.0.0.0",
    "port": 443,
    "protocol": "vless",
    "settings": {
      "clients": [{ "id": "00000000-0000-0000-0000-000000000001" }],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "raw",
      "security": "reality",
      "realitySettings": {
        "dest": "www.example.com:443",
        "serverNames": ["www.example.com"],
        "privateKey": "REPLACE_WITH_BASE64URL_REALITY_PRIVATE_KEY",
        "shortIds": ["", "0123456789abcdef"]
      }
    }
  }],
  "outbounds": [{ "protocol": "freedom" }]
}
```

For `mlkem768x25519plus` grammar and valid test-only examples, use
[tests/fixtures/vless/encryption/README.md](tests/fixtures/vless/encryption/README.md)
and the encryption smoke fixtures; do not copy fixture keys into deployments.

`minClientVer` omitted or set to `""` uses the Xray-core-compatible server
default `26.3.27`; an explicit non-empty value overrides it.

## Security notes

VLESS Encryption derives its traffic layer from NFS and PFS material, issues a
ticket after successful 1RTT, and uses bounded server-side session/replay storage
for 0RTT. Replay detection is exact-NFS-wire based; a still-valid ticket may be
reused with fresh valid NFS material. Unknown or expired resumption attempts fail
the encrypted handshake and do not fall back. Secrets used by the crypto paths
are zeroized and are not logged.

VLESS Encryption provides authentication and confidentiality through its protocol
design. `xorpub` and `random` are traffic-appearance modes, not substitutes for
authentication. Vision `COMMAND_DIRECT` cannot bypass the VLESS Encryption layer.
After REALITY pre-auth acceptance, TLS, encryption, and VLESS failures close the
connection rather than falling back to `dest`.

## Roadmap

1. VLESS-5A Reverse baseline and roadmap audit (READY)
2. VLESS-5B Reverse authorization and portal registration ownership (READY for
   its scoped findings; Reverse remains partial)
3. VLESS-5C control-channel and bridge lifecycle parity (historical scoped closure)
4. VLESS-5C.1 non-disruptive Reverse lifecycle and strict evidence (READY for
   the tested plain raw/TCP scope)
5. VLESS-5D routing and Reverse accounting closure
6. VLESS-5E Reverse transport and Encryption applicability
7. VLESS-5F role interoperability matrix and VLESS-5G final closure

The audit in [docs/development/vless-5-reverse-audit.md](docs/development/vless-5-reverse-audit.md)
records current gaps and may merge or narrow these provisional stages.
