use prost::Message;

use crate::runtime::{
    encode_inbound_handler_config, encode_outbound_handler_config, OutboundProtocol,
    VLESS_INBOUND_CONFIG_TYPE,
};
use crate::vless::encryption::VlessDecryption;
use crate::vless::user_manager::ManagedUser;

#[test]
fn encode_vless_inbound_uses_canonical_typed_message_types() {
    let inbound = crate::config::VlessRealityInbound {
        tag: Some("test-in".to_string()),
        listen_addr: "127.0.0.1:8443".to_string(),
        users: vec![],
        transport: crate::config::InboundTransportConfig::RawTcp,
        reality: crate::config::RealityServerConfig {
            dest_addr: "www.example.com:443".to_string(),
            private_key: "MKVGVTTvyEyI7hpl7vP7WKtRXLhH0JieCMHgFdn6A3s".to_string(),
            server_names: vec!["www.example.com".to_string()],
            short_ids: vec![vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]],
            max_time_diff: 0,
            min_client_ver: None,
            max_client_ver: None,
            show: false,
            mldsa65_seed: None,
            decryption: VlessDecryption::None,
            dest_xver: 0,
            dest_transport: crate::reality::RealityDestTransport::Tcp,
            limit_fallback_upload: Default::default(),
            limit_fallback_download: Default::default(),
        },
        fallbacks: vec![],
        sniffing_enabled: false,
    };
    let config = encode_inbound_handler_config(&inbound, &[]).expect("encode inbound");
    assert_eq!(config.tag, "test-in");
    assert_eq!(
        config
            .proxy_settings
            .as_ref()
            .map(|msg| msg.r#type.as_str()),
        Some(VLESS_INBOUND_CONFIG_TYPE)
    );
}

#[test]
fn encode_freedom_outbound_round_trip_tag() {
    let config = encode_outbound_handler_config("dynamic-direct", OutboundProtocol::Freedom);
    assert_eq!(config.tag, "dynamic-direct");
    assert!(config.proxy_settings.is_some());
}

#[test]
fn freedom_startup_preserves_configured_user_level() {
    let outbound = crate::config::xray::raw::OutboundObject {
        tag: Some("direct-high".to_string()),
        protocol: Some("freedom".to_string()),
        extra: std::collections::BTreeMap::from([(
            "settings".to_string(),
            serde_json::json!({"userLevel": 7}),
        )]),
    };
    let handler = crate::runtime::encode_outbound_from_startup(&outbound).expect("encode");
    let typed = handler.proxy_settings.expect("freedom settings");
    let config = crate::api::proto::proxy::freedom::Config::decode(typed.value.as_slice())
        .expect("decode freedom");
    assert_eq!(config.user_level, 7);
}

#[test]
fn managed_user_proto_preserves_email_and_flow() {
    let user = ManagedUser {
        id: uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        account_wire_id: uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        email: "user@example.test".to_string(),
        flow: Some("xtls-rprx-vision".to_string()),
        level: Some(1),
        testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
        expiry_secs: None,
        reverse_tag: None,
    };
    let inbound = crate::config::VlessRealityInbound {
        tag: Some("in".to_string()),
        listen_addr: "127.0.0.1:8443".to_string(),
        users: vec![],
        transport: crate::config::InboundTransportConfig::RawTcp,
        reality: crate::config::RealityServerConfig {
            dest_addr: "www.example.com:443".to_string(),
            private_key: "MKVGVTTvyEyI7hpl7vP7WKtRXLhH0JieCMHgFdn6A3s".to_string(),
            server_names: vec!["www.example.com".to_string()],
            short_ids: vec![vec![0x01]],
            max_time_diff: 0,
            min_client_ver: None,
            max_client_ver: None,
            show: false,
            mldsa65_seed: None,
            decryption: VlessDecryption::None,
            dest_xver: 0,
            dest_transport: crate::reality::RealityDestTransport::Tcp,
            limit_fallback_upload: Default::default(),
            limit_fallback_download: Default::default(),
        },
        fallbacks: vec![],
        sniffing_enabled: false,
    };
    let config =
        encode_inbound_handler_config(&inbound, std::slice::from_ref(&user)).expect("encode");
    let proxy = config.proxy_settings.expect("proxy");
    let vless = crate::api::proto::proxy::vless::inbound::Config::decode(proxy.value.as_slice())
        .expect("decode vless inbound");
    assert_eq!(vless.users.len(), 1);
    assert_eq!(vless.users[0].email, "user@example.test");
    assert_eq!(vless.users[0].level, 1);
}

#[test]
fn handler_user_proto_preserves_configured_policy_level() {
    let account = crate::api::proto::proxy::vless::Account {
        id: "11111111-1111-1111-1111-111111111111".to_string(),
        encryption: "none".to_string(),
        ..Default::default()
    };
    let user = crate::api::proto::common::protocol::User {
        level: 42,
        email: "dynamic@example.test".to_string(),
        account: Some(crate::api::proto::common::serial::TypedMessage {
            r#type: "xray.proxy.vless.Account".to_string(),
            value: account.encode_to_vec(),
        }),
    };
    let client = super::vless_client_from_proto(&user).expect("decode HandlerService user");
    assert_eq!(client.email.as_deref(), Some("dynamic@example.test"));
    assert_eq!(client.level, Some(42));
}

#[test]
fn vless_outbound_startup_settings_encode_and_decode_round_trip() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}"#,
    );
    let config = crate::runtime::encode_outbound_from_startup(&outbound).expect("encode startup");
    assert_eq!(config.tag, "vless-out");
    let (protocol, _) = crate::runtime::decode_outbound_handler_config(&config).expect("decode");
    assert_eq!(protocol, OutboundProtocol::Vless);

    let dial = crate::runtime::vless_outbound_dial_from_handler_config(&config).expect("dial");
    assert_eq!(dial.address, "portal.example.com");
    assert_eq!(dial.port, 443);
    assert_eq!(
        dial.user_id,
        uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap()
    );
    assert!(matches!(
        dial.encryption,
        crate::vless::encryption::VlessEncryption::None
    ));
    assert_eq!(dial.flow, "");
}

#[test]
fn vless_outbound_startup_requires_settings() {
    let outbound = crate::config::xray::raw::OutboundObject {
        tag: Some("vless-out".to_string()),
        protocol: Some("vless".to_string()),
        extra: Default::default(),
    };
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("settings are required"));
}

#[test]
fn vless_outbound_startup_rejects_unknown_encryption_scheme() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"tls-aes128-gcm"}"#,
    );
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("invalid settings.encryption"));
}

#[test]
fn vless_outbound_startup_rejects_xorpub_encryption() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"mlkem768x25519plus.random.1rtt.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"}"#,
    );
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("native only"));
}

#[test]
fn vless_outbound_startup_rejects_vision_flow() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","flow":"xtls-rprx-vision"}"#,
    );
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("not implemented"));
}

#[test]
fn vless_outbound_startup_rejects_legacy_vnext_form() {
    let outbound = outbound_object_with_settings(
        r#"{"vnext":[{"address":"portal.example.com","port":443,"users":[{"id":"00000000-0000-0000-0000-000000000001"}]}]}"#,
    );
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("vnext"));
}

#[test]
fn vless_outbound_startup_accepts_reverse_tag() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","encryption":"none","reverse":{"tag":"bridge-in"}}"#,
    );
    let config = crate::runtime::encode_outbound_from_startup(&outbound).expect("encode startup");
    let dial = crate::runtime::vless_outbound_dial_from_handler_config(&config).expect("dial");
    assert_eq!(dial.reverse_tag.as_deref(), Some("bridge-in"));
}

#[test]
fn vless_outbound_startup_rejects_reverse_sniffing() {
    let outbound = outbound_object_with_settings(
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","reverse":{"tag":"bridge-in","sniffing":{"enabled":true}}}"#,
    );
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("reverse.sniffing"));
}

#[test]
fn vless_outbound_startup_rejects_present_empty_or_missing_reverse_tag() {
    for settings in [
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","reverse":{"tag":""}}"#,
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","reverse":{"tag":" \t "}}"#,
        r#"{"address":"portal.example.com","port":443,"id":"00000000-0000-0000-0000-000000000001","reverse":{}}"#,
    ] {
        let outbound = outbound_object_with_settings(settings);
        assert!(
            crate::runtime::encode_outbound_from_startup(&outbound).is_err(),
            "present invalid reverse object must be rejected: {settings}"
        );
    }
}

#[test]
fn vless_outbound_proto_encode_decode_round_trip() {
    let dial = crate::vless::outbound::VlessOutboundDialConfig {
        address: "portal.example.com".to_string(),
        port: 8443,
        user_id: uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: None,
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    };
    let config = crate::runtime::encode_vless_outbound_handler_config("encoded-out", &dial);
    let decoded = crate::runtime::vless_outbound_dial_from_handler_config(&config).expect("dial");
    assert_eq!(decoded, dial);
}

#[test]
fn typed_vless_outbound_empty_reverse_scalar_remains_ordinary() {
    let dial = crate::vless::outbound::VlessOutboundDialConfig {
        address: "portal.example.com".to_string(),
        port: 8443,
        user_id: uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: None,
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    };
    let config = crate::runtime::encode_vless_outbound_handler_config("ordinary", &dial);
    let decoded = crate::runtime::vless_outbound_dial_from_handler_config(&config).unwrap();
    assert_eq!(decoded.reverse_tag, None);
}

#[test]
fn typed_vless_outbound_whitespace_reverse_intent_is_rejected() {
    let dial = crate::vless::outbound::VlessOutboundDialConfig {
        address: "portal.example.com".to_string(),
        port: 8443,
        user_id: uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap(),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: None,
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    };
    let mut handler = crate::runtime::encode_vless_outbound_handler_config("bad", &dial);
    let typed = handler.proxy_settings.as_mut().unwrap();
    let mut proto =
        crate::api::proto::proxy::vless::outbound::Config::decode(typed.value.as_slice()).unwrap();
    proto.reverse_tag = " \t ".to_string();
    typed.value = proto.encode_to_vec();
    let err = crate::runtime::vless_outbound_dial_from_handler_config(&handler).unwrap_err();
    assert!(err.to_string().contains("reverse.tag"));
}

fn outbound_object_with_settings(settings_json: &str) -> crate::config::xray::raw::OutboundObject {
    crate::config::xray::raw::OutboundObject {
        tag: Some("vless-out".to_string()),
        protocol: Some("vless".to_string()),
        extra: [(
            "settings".to_string(),
            serde_json::from_str(settings_json).expect("settings json"),
        )]
        .into_iter()
        .collect(),
    }
}

use base64::Engine as _;

#[test]
fn vless_outbound_startup_reality_security_round_trip() {
    let server_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random());
    let public_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.as_bytes());
    let outbound = crate::config::xray::raw::OutboundObject {
        tag: Some("portal-out".to_string()),
        protocol: Some("vless".to_string()),
        extra: [
            (
                "settings".to_string(),
                serde_json::json!({
                    "address": "portal.example.com",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "encryption": "none"
                }),
            ),
            (
                "streamSettings".to_string(),
                serde_json::json!({
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.com",
                        "publicKey": public_b64,
                        "shortId": "0123456789abcdef",
                        "fingerprint": "chrome"
                    }
                }),
            ),
        ]
        .into_iter()
        .collect(),
    };
    let config = crate::runtime::encode_outbound_from_startup(&outbound).expect("encode startup");
    let dial = crate::runtime::vless_outbound_dial_from_handler_config(&config).expect("dial");
    match dial.security {
        crate::vless::outbound::VlessOutboundSecurity::Reality(reality) => {
            assert_eq!(reality.server_name, "www.example.com");
            assert_eq!(reality.server_public_key, *server_public.as_bytes());
            assert_eq!(
                reality.short_id,
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
            );
        }
        other => panic!("expected reality security, got {other:?}"),
    }
}

#[test]
fn vless_outbound_startup_rejects_unsupported_security() {
    let outbound = crate::config::xray::raw::OutboundObject {
        tag: Some("portal-out".to_string()),
        protocol: Some("vless".to_string()),
        extra: [
            (
                "settings".to_string(),
                serde_json::json!({
                    "address": "portal.example.com",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "encryption": "none"
                }),
            ),
            (
                "streamSettings".to_string(),
                serde_json::json!({"security": "tls"}),
            ),
        ]
        .into_iter()
        .collect(),
    };
    let err = crate::runtime::encode_outbound_from_startup(&outbound).unwrap_err();
    assert!(err.to_string().contains("not implemented"));
}
