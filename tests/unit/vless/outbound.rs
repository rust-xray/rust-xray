use crate::config::xray::raw::VlessOutboundSettingsObject;
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::vless::config::VlessClient;
use crate::vless::outbound::{connect_vless_outbound_tcp, read_vless_response_header};
use crate::vless::protocol::{encode_vless_response_header, VlessDestination};
use crate::vless::user_manager::VlessUserManager;
use std::io::ErrorKind;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const USER_ID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn settings(
    address: Option<&str>,
    port: Option<u16>,
    id: Option<&str>,
    encryption: Option<&str>,
    flow: Option<&str>,
) -> VlessOutboundSettingsObject {
    VlessOutboundSettingsObject {
        address: address.map(str::to_string),
        port,
        id: id.map(str::to_string),
        email: None,
        encryption: encryption.map(str::to_string),
        flow: flow.map(str::to_string),
        reverse: None,
        extra: Default::default(),
    }
}

fn valid_settings() -> VlessOutboundSettingsObject {
    settings(
        Some("127.0.0.1"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some("none"),
        None,
    )
}

#[test]
fn dial_config_accepts_minimal_simplified_settings() {
    let dial = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        None,
        None,
    ))
    .unwrap();

    assert_eq!(dial.address, "example.com");
    assert_eq!(dial.port, 443);
    assert_eq!(dial.user_id, uuid::Uuid::from_bytes(USER_ID));
    assert!(matches!(
        dial.encryption,
        crate::vless::encryption::VlessEncryption::None
    ));
    assert_eq!(dial.flow, "");
    assert_eq!(dial.reverse_tag, None);
    assert_eq!(
        dial.server_destination(),
        VlessDestination::Domain("example.com".to_string(), 443)
    );
}

#[test]
fn dial_config_parses_ip_server_address() {
    let dial = super::VlessOutboundDialConfig::from_simplified_settings(&valid_settings()).unwrap();
    assert_eq!(
        dial.server_destination(),
        VlessDestination::Ip("127.0.0.1".parse().unwrap(), 443)
    );
}

#[test]
fn dial_config_requires_address_port_and_id() {
    for settings in [
        settings(
            None,
            Some(443),
            Some("00000000-0000-0000-0000-000000000001"),
            None,
            None,
        ),
        settings(
            Some("example.com"),
            None,
            Some("00000000-0000-0000-0000-000000000001"),
            None,
            None,
        ),
        settings(
            Some("example.com"),
            Some(0),
            Some("00000000-0000-0000-0000-000000000001"),
            None,
            None,
        ),
        settings(Some("example.com"), Some(443), None, None, None),
    ] {
        let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn dial_config_rejects_unknown_encryption_scheme() {
    let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some("tls-aes128-gcm-sha256"),
        None,
    ))
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(err.to_string().contains("invalid settings.encryption"));
}

#[test]
fn dial_config_accepts_mlkem_encryption_native_1rtt() {
    use base64::Engine as _;
    let server_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random());
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.as_bytes());
    let dial = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some(&format!("mlkem768x25519plus.native.1rtt.{pub_b64}")),
        None,
    ))
    .unwrap();
    assert!(matches!(
        dial.encryption,
        crate::vless::encryption::VlessEncryption::Mlkem768X25519Plus(_)
    ));
    assert_eq!(
        dial.encryption_raw,
        format!("mlkem768x25519plus.native.1rtt.{pub_b64}")
    );
}

#[test]
fn dial_config_rejects_xorpub_and_zero_rtt_outbound() {
    use base64::Engine as _;
    let server_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random());
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.as_bytes());
    for mode in ["xorpub", "random"] {
        let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
            Some("example.com"),
            Some(443),
            Some("00000000-0000-0000-0000-000000000001"),
            Some(&format!("mlkem768x25519plus.{mode}.1rtt.{pub_b64}")),
            None,
        ))
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported, "{mode}");
        assert!(err.to_string().contains("native only"), "{mode}");
    }
    let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some(&format!("mlkem768x25519plus.native.0rtt.{pub_b64}")),
        None,
    ))
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(err.to_string().contains("1rtt only"));
}

#[test]
fn dial_config_rejects_flow_unsupported() {
    let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some("none"),
        Some("xtls-rprx-vision"),
    ))
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(err.to_string().contains("not implemented"));
}

#[test]
fn dial_config_accepts_custom_string_id() {
    let dial = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("custom-user"),
        Some("none"),
        None,
    ))
    .unwrap();

    // Custom string ids are mapped like inbound users (UUIDv5 domain mapping
    // happens inside parse_vless_user_id); the wire carries the parsed UUID.
    assert_ne!(dial.user_id, uuid::Uuid::from_bytes(USER_ID));
}

#[test]
fn read_response_header_consumes_exactly_header_bytes() {
    block_on(async {
        let (mut client, mut server_end) = tokio::io::duplex(64);
        let mut header = encode_vless_response_header(0, None);
        header.extend_from_slice(b"payload-after-header");
        server_end.write_all(&header).await.unwrap();
        drop(server_end);

        let (version, addons) = read_vless_response_header(&mut client).await.unwrap();
        assert_eq!(version, 0);
        assert!(addons.is_empty());

        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"payload-after-header");
    });
}

#[test]
fn connect_writes_request_and_relay_works_against_vless_inbound() {
    block_on(async {
        // Echo target the inbound will dial (freedom direct).
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                socket.write_all(&buf[..n]).await.unwrap();
            }
        });

        // VLESS inbound listener.
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let users = std::sync::Arc::new(VlessUserManager::new(
            "test-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(USER_ID),
                email: Some("user@example.com".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: None,
            }],
        ));
        let inbound_task = tokio::spawn(async move {
            loop {
                let (socket, _) = inbound.accept().await.unwrap();
                let users = users.clone();
                tokio::spawn(async move {
                    let _ = crate::vless::handle_vless_tcp_inbound(
                        socket,
                        users.as_ref(),
                        None,
                        None,
                        None,
                    )
                    .await;
                });
            }
        });

        let dial = super::VlessOutboundDialConfig {
            address: "127.0.0.1".to_string(),
            port: inbound_addr.port(),
            user_id: uuid::Uuid::from_bytes(USER_ID),
            flow: String::new(),
            encryption: crate::vless::encryption::VlessEncryption::None,
            encryption_raw: "none".to_string(),
            reverse_tag: None,
            security: crate::vless::outbound::VlessOutboundSecurity::Plain,
        };
        let target = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
        let mut stream = connect_vless_outbound_tcp(
            &dial,
            &target,
            b"hello-through-vless",
            &OutboundConnectRuntime::shared(),
        )
        .await
        .unwrap();

        let mut response = vec![0u8; "hello-through-vless".len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"hello-through-vless");

        stream.shutdown().await.unwrap();
        drop(stream);
        inbound_task.abort();
        tokio::time::timeout(Duration::from_secs(5), echo_task)
            .await
            .expect("echo server terminated after half-close propagation")
            .unwrap();
    });
}

#[test]
fn connect_rejects_nonzero_response_version() {
    block_on(async {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.unwrap();
            // Drain the request header, then respond with a bad version byte.
            let mut sink = [0u8; 64];
            let _ = socket.read(&mut sink).await;
            socket.write_all(&[9, 0]).await.unwrap();
        });

        let dial = super::VlessOutboundDialConfig {
            address: "127.0.0.1".to_string(),
            port: addr.port(),
            user_id: uuid::Uuid::from_bytes(USER_ID),
            flow: String::new(),
            encryption: crate::vless::encryption::VlessEncryption::None,
            encryption_raw: "none".to_string(),
            reverse_tag: None,
            security: crate::vless::outbound::VlessOutboundSecurity::Plain,
        };
        let err = match connect_vless_outbound_tcp(
            &dial,
            &VlessDestination::Ip("127.0.0.1".parse().unwrap(), 1),
            &[],
            &OutboundConnectRuntime::shared(),
        )
        .await
        {
            Ok(_) => panic!("expected non-zero vless response version to fail"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("response version"));
    });
}

#[test]
fn udp_association_loopback_through_vless_inbound() {
    block_on(async {
        std::env::set_var("RUST_XRAY_VLESS_UDP_DOWNLINK_GRACE_MS", "300");
        // UDP echo target the inbound will dial via freedom.
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..len], peer).await.unwrap();
            }
        });

        // VLESS inbound listener.
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let users = std::sync::Arc::new(VlessUserManager::new(
            "test-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(USER_ID),
                email: Some("user@example.com".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: None,
            }],
        ));
        let inbound_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = inbound.accept().await else {
                    break;
                };
                let users = users.clone();
                tokio::spawn(async move {
                    let _ = crate::vless::handle_vless_tcp_inbound(
                        socket,
                        users.as_ref(),
                        None,
                        None,
                        None,
                    )
                    .await;
                });
            }
        });

        let dial = super::VlessOutboundDialConfig {
            address: "127.0.0.1".to_string(),
            port: inbound_addr.port(),
            user_id: uuid::Uuid::from_bytes(USER_ID),
            flow: String::new(),
            encryption: crate::vless::encryption::VlessEncryption::None,
            encryption_raw: "none".to_string(),
            reverse_tag: None,
            security: crate::vless::outbound::VlessOutboundSecurity::Plain,
        };
        let association = super::VlessOutboundUdpAssociation::connect(
            &dial,
            &VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port()),
            &OutboundConnectRuntime::shared(),
        )
        .await
        .unwrap();

        association.send(b"udp-over-vless-outbound").await.unwrap();
        let payload = tokio::time::timeout(Duration::from_secs(5), association.recv())
            .await
            .expect("echo timeout")
            .expect("recv")
            .expect("payload");
        assert_eq!(payload, b"udp-over-vless-outbound");

        // Uplink EOF: server keeps downlink open only for the grace window.
        association.shutdown_uplink().await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), association.recv()).await;
        assert!(
            matches!(closed, Ok(Err(_) | Ok(None))),
            "association should drain then close"
        );

        inbound_task.abort();
        echo_task.abort();
    });
}

#[test]
fn routed_dispatch_udp_returns_vless_association() {
    block_on(async {
        // Full loop: routed dispatch resolves the association against a live
        // VLESS inbound without sending data.
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let users = std::sync::Arc::new(VlessUserManager::new(
            "test-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(USER_ID),
                email: Some("user@example.com".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: None,
            }],
        ));
        let inbound_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = inbound.accept().await else {
                    break;
                };
                let users = users.clone();
                tokio::spawn(async move {
                    let _ = crate::vless::handle_vless_tcp_inbound(
                        socket,
                        users.as_ref(),
                        None,
                        None,
                        None,
                    )
                    .await;
                });
            }
        });

        let outbound = serde_json::from_str::<crate::config::xray::raw::OutboundObject>(
            &format!(
                r#"{{"tag": "vless-udp", "protocol": "vless", "settings": {{"address": "127.0.0.1", "port": {}, "id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}}}}"#,
                inbound_addr.port()
            ),
        )
        .unwrap();
        let manager = crate::runtime::RuntimeOutboundManager::new();
        manager.register_startup_outbound(&outbound).unwrap();

        let association = tokio::time::timeout(
            Duration::from_secs(5),
            crate::routing::connect_routed_outbound(
                "vless-udp",
                &VlessDestination::Ip("127.0.0.1".parse().unwrap(), 5300),
                &manager,
                OutboundConnectRuntime::shared(),
                crate::routing::NetworkKind::Udp,
            ),
        )
        .await
        .expect("dispatch timeout")
        .expect("dispatch");

        match association {
            crate::routing::RoutedOutbound::UdpVless(assoc) => {
                assert_eq!(
                    assoc.destination(),
                    &VlessDestination::Ip("127.0.0.1".parse().unwrap(), 5300)
                );
            }
            _ => panic!("expected UdpVless association"),
        }

        inbound_task.abort();
    });
}

#[test]
fn encrypted_outbound_1rtt_loopback_through_encrypted_inbound() {
    use crate::vless::encryption::{
        build_encryption_server, parse_inbound_decryption, parse_outbound_encryption,
        VlessDecryption,
    };
    use base64::Engine as _;

    block_on(async {
        // TCP echo target for the inbound's freedom relay.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Encryption key pair: X25519 static secret on the inbound, public
        // form on the outbound config string.
        let server_secret =
            crate::vless::encryption::X25519SecretKey::from_bytes(core::array::from_fn(|i| {
                (i + 7) as u8
            }));
        let server_public = crate::vless::encryption::x25519_public_key(&server_secret);
        let pub_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_public.as_bytes());
        let secret_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_secret.as_bytes());

        let decryption_str = format!("mlkem768x25519plus.native.600s.{secret_b64}");
        let decryption = match parse_inbound_decryption(&decryption_str).unwrap() {
            VlessDecryption::Mlkem768X25519Plus { config, .. } => config,
            _ => panic!("expected mlkem decryption"),
        };
        let encryption =
            match parse_outbound_encryption(&format!("mlkem768x25519plus.native.1rtt.{pub_b64}"))
                .unwrap()
            {
                crate::vless::encryption::VlessEncryption::Mlkem768X25519Plus(config) => config,
                _ => panic!("expected mlkem encryption"),
            };

        // Encrypted VLESS inbound listener.
        let server = build_encryption_server(&decryption).unwrap();
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_addr = inbound.local_addr().unwrap();
        let users = std::sync::Arc::new(VlessUserManager::new(
            "enc-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(USER_ID),
                email: Some("user@example.com".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: None,
            }],
        ));
        let inbound_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = inbound.accept().await else {
                    break;
                };
                let server = server.clone();
                let users = users.clone();
                tokio::spawn(async move {
                    let encrypted =
                        crate::vless::encryption::handshake_and_wrap(server.as_ref(), socket).await;
                    let Ok(encrypted) = encrypted else {
                        return;
                    };
                    let _ = crate::vless::handle_vless_tcp_inbound(
                        encrypted,
                        users.as_ref(),
                        None,
                        None,
                        None,
                    )
                    .await;
                });
            }
        });

        // Encrypted outbound dial: handshake, then VLESS TCP relay.
        let dial = super::VlessOutboundDialConfig {
            address: "127.0.0.1".to_string(),
            port: inbound_addr.port(),
            user_id: uuid::Uuid::from_bytes(USER_ID),
            flow: String::new(),
            encryption: crate::vless::encryption::VlessEncryption::Mlkem768X25519Plus(encryption),
            encryption_raw: "encrypted".to_string(),
            reverse_tag: None,
            security: crate::vless::outbound::VlessOutboundSecurity::Plain,
        };
        let target = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
        let mut stream = super::connect_vless_outbound_tcp(
            &dial,
            &target,
            b"hello-encrypted",
            &OutboundConnectRuntime::shared(),
        )
        .await
        .expect("encrypted outbound connect");

        let mut response = vec![0u8; b"hello-encrypted".len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(response, b"hello-encrypted");

        drop(stream);
        inbound_task.abort();
        echo_task.abort();
    });
}
