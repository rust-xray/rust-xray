# VLESS upstream wire vectors

Deterministic request bytes derived from pinned Xray-core encoding semantics.

| Vector | Upstream pin | Generator |
| --- | --- | --- |
| Rvs request (empty addons) | `52a412d9e2f5c2a5142b1b4e2ab3771dacb8b120` | `go run scripts/vless_upstream_vectors/gen_rvs_request.go` |

Expected hex (UUID `00000000-0000-0000-0000-000000000001`):

```text
000000000000000000000000000000010004
```

Rust tests in `tests/upstream_compat_vectors.rs` and `tests/unit/vless/protocol.rs`
lock the same bytes.
