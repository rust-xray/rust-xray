# VLESS Encryption 0RTT

This document describes the implemented **inbound** `mlkem768x25519plus` 0RTT
behavior against pinned Xray-core 26.9.9 at
`52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120`. It does not document or claim
VLESS outbound encryption.

## VLESS-4F.5E artifact reconciliation

The final 5E release SHA-256 is
`e152f2f3ef23850d562e5435fd5fecc43d840a496f554ecdf067941414722929`, exactly
matching the accepted 5C/5D executable. The 24 actual-resume rows remain
retained evidence on that artifact. The random-mode frame-level XOR regression
`zero_rtt_random_download_uses_frame_level_xor_after_prewrite` and the focused
204-test Encryption suite passed again during 5E. This does not convert a fresh
1RTT retry into resumed evidence or change the supported scope.

## VLESS-4F.6 canonical repeatability

The final canonical closure ran both native-mode and random-mode actual
resumed 0RTT smoke cases in each of three consecutive accepted runs. Every
case required a distinct initial 1RTT and resumed connection, the server's
resume marker, and identical 65,536-byte initial/resumed payloads. The random
case preserved the frame-level XOR behavior described above. These repeated
smoke cases complement, and do not replace or expand, the accepted 24-row
resumed-interoperability matrix in the [4F closure ledger](development/vless-4f-closure.md#vless-4f6--final-canonical-closure).

## Handshake and traffic semantics

A successful 1RTT inbound handshake derives NFS/PFS/UnitedKey material, creates
the CommonConn encrypted traffic layer, and issues a 16-byte session ticket when
the configured ticket lifetime is non-zero. The server stores the associated PFS
state in its bounded session cache.

A 0RTT client presents that ticket through the current NFS-protected hello and
uses the cached state to derive CommonConn keys immediately. The server sends a
16-byte random prewrite value separately before its first encrypted traffic
record. In `random` mode, the application frame's direction-specific CTR starts
at frame byte zero; the separate prewrite is not counted as a frame skip.

| Item | Current behavior |
| ---- | ---------------- |
| 1RTT | Issues a ticket and stores resumable server state when lifetime permits |
| 0RTT | Resumes with stored PFS state; does not issue a replacement ticket |
| Ticket reuse | A ticket may be reused while valid with fresh valid NFS material |
| Replay key | Exact NFS shared secret from the current hello, scoped to its ticket |
| Replay | Same ticket + same NFS key is rejected |
| Expiry | Resume allowed only while `now < expires_at`; expired entries are pruned |
| Unknown/expired ticket | Writes invalid-ticket noise then fails the encrypted handshake |
| Replay failure | Fails the encrypted handshake without fallback |
| Disabled lifetime | 0RTT rejected as `ResumeNotAllowed` |
| Cache bound | At most 1024 stored sessions; overflow clears the bounded store |
| Cleanup | Expiry and minute-bucket pruning remove sessions and replay keys |

The pinned client keeps its ticket and PFS key in the VLESS Encryption
`ClientInstance`, in process memory. A new outbound connection can resume while
that client-side ticket lifetime remains valid. If the client has no valid
local ticket, it performs a fresh 1RTT handshake. A successful resume does not
issue a replacement ticket. The server's ticket-to-PFS map is also in memory;
restarting the server removes resumable state. A server rejection of a
presented-but-unknown ticket fails that handshake after writing invalid-ticket
noise; the pinned client does not transparently retry that rejected connection
as fresh 1RTT. REALITY TLS resumption is a separate, unsupported mechanism.

After the Encryption resume succeeds, Rust returns the decrypted
`CommonConn` to the same VLESS authentication and command dispatcher used for
fresh 1RTT. Vision, native UDP, Mux, Generic Mux UDP, and XUDP therefore remain
separate VLESS/runtime decisions after the resumed Encryption boundary.

Unknown, expired, malformed, AEAD-failed, or replayed encrypted handshakes never
fall back to the REALITY destination. After REALITY acceptance, they close.

## Wire outline

The initial 0RTT hello is:

| Field | Wire role |
| ----- | --------- |
| 16-byte IV | Seeds the NFS exchange |
| NFS relay material | Same chain used by 1RTT |
| NFS-AEAD length | Plaintext sentinel selects 0RTT |
| NFS-AEAD ticket | Encrypts the 16-byte cached session key |
| Optional coalesced encrypted traffic | May follow the hello immediately |

The 16-byte plaintext ticket includes an encoded lifetime prefix and random
session bytes; the complete ticket is the cache key. The lifetime prefix is not
a standalone authorization check: the server cache expiry is authoritative.

## Forward inbound matrix

| Feature | Status | Verification | Notes |
| ------- | ------ | ------------ | ----- |
| TCP | Working | LIVE PASS, 3/3 appearances | Native, xorpub, and random actual 0RTT after ticket-bearing 1RTT |
| Vision TCP | Working | LIVE PASS, 3/3 appearances | Actual Vision flow remains inside the resumed Encryption stream; direct remains blocked |
| Native UDP | Working | LIVE PASS, 3/3 appearances | Actual `command=Udp`, cone rewrite disabled for these clients; Vision native UDP is REJECTED BY PROTOCOL |
| Mux TCP | Working | LIVE PASS, 3/3 appearances | New resumed Mux parent; two concurrent TCP children |
| Generic Mux UDP | Working | LIVE PASS, 3/3 appearances | New resumed parent; no XUDP GlobalID markers |
| XUDP | Working | LIVE PASS, 3/3 appearances | New resumed parent; exact datagrams and detached association expiry |
| Vision plus XUDP | Working | LIVE PASS, 3/3 appearances | Vision flow, Mux command, and XUDP children on the resumed parent |
| Mixed Mux TCP and Generic UDP | Working | LIVE PASS, 3/3 appearances | New resumed parent with concurrent TCP and Generic UDP children |
| DNS fast path | Working | UPSTREAM CLIENT HARNESS LIMITATION | No corresponding upstream 0RTT client harness row |
| `native` / `xorpub` / `random` | Working | 0RTT LIVE PASS across all 24 candidates | Appearance does not replace authentication |

The 0RTT runner uses the unmodified pinned Xray 26.9.9 client, keeps the client
process alive between initial 1RTT and resumption, and requires a distinct new
accepted REALITY connection plus the server's 0RTT acceptance marker. All 24
candidate combinations passed with exact payload checks. Generic Mux UDP and
XUDP remain separate: the former has no GlobalID marker, while the latter
verifies GlobalID children and detached-session expiry. See the 5C ledger in
[`docs/development/vless-4f-closure.md`](development/vless-4f-closure.md#vless-4f5c--actual-resumed-vless-encryption-0rtt-matrix)
for per-case release identity, artifacts, process statuses, session-state
regressions, and the random-mode correction. REALITY TLS resumption remains
unsupported and is not implied by these Encryption resumes.

## Security notes

NFS supplies the non-forward-secret component and the one-time PFS exchange
supplies the forward-secret component used by the traffic layer. The bounded
session/replay store prevents unbounded retention. `xorpub` and `random` affect
traffic appearance only; they are not authentication mechanisms. Secret-bearing
types are zeroized and secret values are not logged.
