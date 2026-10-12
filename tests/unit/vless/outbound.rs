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
    assert_eq!(dial.encryption, "none");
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
fn dial_config_rejects_encryption_unsupported() {
    let err = super::VlessOutboundDialConfig::from_simplified_settings(&settings(
        Some("example.com"),
        Some(443),
        Some("00000000-0000-0000-0000-000000000001"),
        Some("mlkem768x25519plus.native.60s.padding:keys"),
        None,
    ))
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert!(err.to_string().contains("not implemented"));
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
            encryption: "none".to_string(),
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
            encryption: "none".to_string(),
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
            encryption: "none".to_string(),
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
