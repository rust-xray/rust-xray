//! VLESS inbound parsing, authentication, relay modes, and optional encryption.
//!
//! Protocol and lifecycle notes live in `docs/development/vless.md` and
//! `docs/development/vless-encryption.md`.

pub mod config;
pub mod encryption;
pub mod fallback;
pub mod inbound;
pub mod mux;
pub mod outbound;
pub mod policy;
pub mod protocol;
pub(crate) mod relay_debug;
pub mod reverse;
pub mod udp_framing;
pub mod udp_relay;
pub mod udp_session;
pub mod user_manager;
pub mod uuid_lookup;
pub(crate) mod vision;

pub use config::{
    apply_inbound_vless_client_flows, build_vless_clients, build_vless_clients_with_default,
    format_vless_flow_distribution, merge_vless_client_objects, normalize_vless_flow,
    parse_vless_user_id, resolve_inbound_default_vless_flow, resolve_vless_testseed,
    validate_vless_client_flow, validate_vless_client_flows, validate_vless_testseed,
    vless_flow_distribution, VlessClient, UPSTREAM_DEFAULT_TESTSEED,
};
pub use encryption::{
    parse_inbound_decryption, parse_outbound_encryption,
    validate_inbound_decryption_with_fallbacks, ClientHandshakeMode, Mlkem768X25519PlusConfig,
    TicketLifetimeRange, VlessDecryption, VlessEncryption, XorMode,
};
pub use fallback::{
    build_fallback_context, build_proxy_protocol_v1, build_proxy_protocol_v2, extract_client_alpn,
    extract_client_alpn_offers, fallback_match_kind_label, looks_like_http_request,
    parse_fallback_dest, resolve_fallback_selection, resolve_fallback_target,
    select_vless_fallback, validate_fallback_configs, validate_fallback_xver, FallbackConfig,
    FallbackContext, FallbackDest, FallbackMatchKind, FallbackSelection,
};
pub use inbound::{
    handle_reality_vless_tcp_inbound, handle_reality_vless_tcp_inbound_traced,
    handle_vless_tcp_inbound, handle_vless_tcp_inbound_with_auth_context,
    handle_vless_tcp_inbound_with_response_hook, handle_vless_tcp_inbound_with_socket_meta,
    handle_vless_tcp_inbound_with_socket_meta_and_response_hook, is_supported_vless_flow,
    is_vless_closed_before_request, is_vless_truncated_request_header, prepare_vless_tcp_response,
    read_vless_request, write_vless_response_header, VlessInboundRequest, VlessRequestRead,
};
pub use policy::VlessInboundPolicy;
pub use protocol::encode_vless_response_header;
pub use user_manager::{
    managed_user_from_vless_account, user_id_hint, ManagedUser, UserManagerError,
    VlessAuthenticatedClient, VlessUserManager,
};
pub use uuid_lookup::{vless_lookup_uuid, LookupUuid, WireUuid};
