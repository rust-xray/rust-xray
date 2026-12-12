use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::env_lock::EnvVarGuard;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::config::xray::raw::{OutboundObject, RoutingConfig, RoutingRuleObject};
use crate::dns::options::MuxDnsUpstreamMode;
use crate::dns::{DnsEngine, DnsEngineOptions};
use crate::mux::encoder::encode_mux_new_udp;
use crate::mux::frame::{
    MuxCommand, MuxDestination, MuxFrame, MuxNetwork, MuxOption, MuxStatus,
    ENV_MUX_UDP_SEND_CLOSE_AFTER_RESPONSE,
};
use crate::mux::parser::read_mux_frame;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::session::handle_mux_cool_inbound_with_dns;
use crate::mux::session::handle_mux_cool_inbound_with_env;
use crate::mux::xudp::{XudpManager, XudpManagerConfig};
use crate::routing::RuntimeRouter;
use crate::runtime::RuntimeOutboundManager;
use crate::vless::policy::VlessInboundPolicy;
use crate::vless::user_manager::VlessAuthenticatedClient;
use uuid::Uuid;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

async fn assert_no_mux_frame_within<R>(reader: &mut R, duration: Duration)
where
    R: AsyncRead + Unpin,
{
    assert!(
        tokio::time::timeout(duration, read_mux_frame(reader))
            .await
            .is_err(),
        "unexpected mux frame received"
    );
}

fn example_mux_dns_query() -> Vec<u8> {
    let mut packet = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    packet.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ]);
    packet
}

fn example_mux_dns_response() -> Vec<u8> {
    vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
}

fn mux_dns_blackhole_route_env(
    port: u16,
    dispatch_counter: Arc<std::sync::atomic::AtomicUsize>,
) -> MuxRouteEnv {
    let outbound = RuntimeOutboundManager::new();
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some("direct".to_string()),
            protocol: Some("freedom".to_string()),
            extra: Default::default(),
        })
        .expect("direct outbound");
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some("dns-block".to_string()),
            protocol: Some("blackhole".to_string()),
            extra: Default::default(),
        })
        .expect("blackhole outbound");
    let routing = RoutingConfig {
        rules: vec![RoutingRuleObject {
            rule_type: Some("field".to_string()),
            outbound_tag: Some("dns-block".to_string()),
            extra: std::collections::BTreeMap::from([
                ("network".to_string(), serde_json::json!(["udp"])),
                ("port".to_string(), serde_json::json!(port)),
            ]),
            ..Default::default()
        }],
        ..Default::default()
    };
    let router = RuntimeRouter::new(
        Some(&routing),
        outbound,
        Arc::new(DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("router");
    MuxRouteEnv {
        router,
        inbound_tag: "vless-in".to_string(),
        auth: VlessAuthenticatedClient {
            id: Uuid::nil(),
            email: Some("dns@example.test".to_string()),
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: "vless-in".to_string(),
            reverse_tag: None,
        },
        socket_meta: Default::default(),
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: Duration::from_secs(30),
        policy: VlessInboundPolicy::default(),
        stats: None,
        xudp: XudpManager::new_for_test(XudpManagerConfig {
            expiry: Duration::from_secs(60),
            sweep_interval: Duration::from_secs(3600),
        }),
        test_dispatch_counter: Some(dispatch_counter),
    }
}

#[test]
fn mux_dns_legacy_direct_disabled_by_default() {
    assert!(!mux_dns_legacy_direct_enabled());
}

#[test]
fn mux_dns_explicit_udp_route_uses_selected_blackhole_outbound() {
    block_on(async {
        let dns_socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind route target");
        let target = dns_socket.local_addr().expect("target addr");
        let destination = VlessDestination::Ip(target.ip(), target.port());
        let dispatch_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let route_env = mux_dns_blackhole_route_env(target.port(), Arc::clone(&dispatch_counter));
        let (mut client, mut server) = tokio::io::duplex(8192);
        let dns = Arc::new(DnsEngine::with_mux_defaults());
        let server_task = tokio::spawn(async move {
            handle_mux_cool_inbound_with_env(&mut server, dns, None, Some(route_env)).await
        });

        client
            .write_all(&encode_mux_new_udp(
                23,
                &destination,
                &example_mux_dns_query(),
            ))
            .await
            .expect("write mux dns query");

        assert_no_mux_frame_within(&mut client, Duration::from_millis(100)).await;
        assert_eq!(
            dispatch_counter.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut query = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), dns_socket.recv_from(&mut query))
                .await
                .is_err(),
            "explicit blackhole route must bypass the DNS engine target"
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("mux cleanup timeout")
            .expect("mux task")
            .expect("mux relay");
    });
}

#[test]
fn udp_dns_relay_with_fake_udp_server_returns_mux_response() {
    block_on(async {
        let _close_guard = EnvVarGuard::set(ENV_MUX_UDP_SEND_CLOSE_AFTER_RESPONSE, "0").await;
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake udp dns");
        let udp_port = udp.local_addr().expect("udp local addr").port();
        let expected_query = example_mux_dns_query();
        let expected_response = example_mux_dns_response();
        let query_for_task = expected_query.clone();
        let response_for_task = expected_response.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (read, peer) = udp.recv_from(&mut buf).await.expect("fake dns recv");
            assert_eq!(&buf[..read], query_for_task.as_slice());
            udp.send_to(&response_for_task, peer)
                .await
                .expect("fake dns send");
        });

        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
        let open = encode_mux_new_udp(15, &destination, &expected_query);
        let (mut client_io, mut server_io) = tokio::io::duplex(8192);
        client_io
            .write_all(&open)
            .await
            .expect("write mux udp open");

        let dns = Arc::new(DnsEngine::with_mux_defaults());
        let handle =
            tokio::spawn(
                async move { handle_mux_cool_inbound_with_dns(&mut server_io, dns).await },
            );

        let frame = read_mux_frame(&mut client_io)
            .await
            .expect("read mux udp response");
        assert_eq!(
            frame,
            MuxFrame {
                mux_id: 15,
                status: MuxStatus::Keep,
                option: MuxOption { has_data: true },
                command: MuxCommand::Udp {
                    destination: MuxDestination {
                        network: MuxNetwork::Udp,
                        destination,
                    },
                    packet: Bytes::from(expected_response),
                    global_id: None,
                }
            }
        );

        assert_no_mux_frame_within(&mut client_io, Duration::from_millis(50)).await;

        drop(client_io);
        handle.await.expect("join mux handler").unwrap();
    });
}

#[test]
fn udp_dns_success_close_frame_enabled_by_env() {
    block_on(async {
        let _close_guard = EnvVarGuard::set(ENV_MUX_UDP_SEND_CLOSE_AFTER_RESPONSE, "1").await;
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake udp dns");
        let udp_port = udp.local_addr().expect("udp local addr").port();
        let expected_query = example_mux_dns_query();
        let expected_response = example_mux_dns_response();
        let query_for_task = expected_query.clone();
        let response_for_task = expected_response.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (read, peer) = udp.recv_from(&mut buf).await.expect("fake dns recv");
            assert_eq!(&buf[..read], query_for_task.as_slice());
            udp.send_to(&response_for_task, peer)
                .await
                .expect("fake dns send");
        });

        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
        let open = encode_mux_new_udp(19, &destination, &expected_query);
        let (mut client_io, mut server_io) = tokio::io::duplex(8192);
        client_io
            .write_all(&open)
            .await
            .expect("write mux udp open");

        let dns = Arc::new(DnsEngine::with_mux_defaults());
        let handle =
            tokio::spawn(
                async move { handle_mux_cool_inbound_with_dns(&mut server_io, dns).await },
            );

        let frame = read_mux_frame(&mut client_io)
            .await
            .expect("read mux udp response");
        assert!(matches!(frame.command, MuxCommand::Udp { .. }));
        assert_eq!(
            read_mux_frame(&mut client_io).await.expect("read mux end"),
            MuxFrame {
                mux_id: 19,
                status: MuxStatus::End,
                option: MuxOption { has_data: false },
                command: MuxCommand::Close {
                    payload: Bytes::new()
                }
            }
        );

        drop(client_io);
        handle.await.expect("join mux handler").unwrap();
    });
}

#[test]
fn udp_dns_multiple_packets_same_mux_id_zero_without_close() {
    block_on(async {
        use crate::dns::config::{DnsConfig, QueryStrategy};
        use crate::dns::MuxDnsUpstreamMode;

        let _close_guard = EnvVarGuard::set(ENV_MUX_UDP_SEND_CLOSE_AFTER_RESPONSE, "0").await;
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake udp dns");
        let udp_port = udp.local_addr().expect("udp local addr").port();
        let expected_query = example_mux_dns_query();
        let expected_response = example_mux_dns_response();
        let query_for_task = expected_query.clone();
        let response_for_task = expected_response.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (read, peer) = udp.recv_from(&mut buf).await.expect("fake dns recv");
                assert_eq!(&buf[..read], query_for_task.as_slice());
                udp.send_to(&response_for_task, peer)
                    .await
                    .expect("fake dns send");
            }
        });

        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
        let first = encode_mux_new_udp(0, &destination, &expected_query);
        let second = crate::mux::encoder::encode_mux_keep_udp(0, &destination, &expected_query);
        let (mut client_io, mut server_io) = tokio::io::duplex(8192);
        client_io.write_all(&first).await.expect("write first dns");

        let dns = Arc::new(DnsEngine::new(
            DnsConfig {
                servers: vec![crate::dns::config::parse_dns_server("127.0.0.1").unwrap()],
                query_strategy: QueryStrategy::UseIP,
                disable_cache: true,
                extra: Default::default(),
            },
            DnsEngineOptions {
                mux_udp_dns_timeout: Duration::from_secs(1),
                mux_udp_dns_total_timeout: Duration::from_secs(1),
                mux_dns_upstream_mode: MuxDnsUpstreamMode::DestinationOnly,
                max_retries: 0,
                mux_udp_dns_max_retries: 0,
                ..DnsEngineOptions::for_test()
            },
        ));
        let handle =
            tokio::spawn(
                async move { handle_mux_cool_inbound_with_dns(&mut server_io, dns).await },
            );

        assert_eq!(
            read_mux_frame(&mut client_io)
                .await
                .expect("read first response"),
            MuxFrame {
                mux_id: 0,
                status: MuxStatus::Keep,
                option: MuxOption { has_data: true },
                command: MuxCommand::Udp {
                    destination: MuxDestination {
                        network: MuxNetwork::Udp,
                        destination: destination.clone(),
                    },
                    packet: Bytes::from(expected_response.clone()),
                    global_id: None,
                }
            }
        );
        assert_no_mux_frame_within(&mut client_io, Duration::from_millis(50)).await;

        client_io
            .write_all(&second)
            .await
            .expect("write second dns");
        assert_eq!(
            read_mux_frame(&mut client_io)
                .await
                .expect("read second response"),
            MuxFrame {
                mux_id: 0,
                status: MuxStatus::Keep,
                option: MuxOption { has_data: true },
                command: MuxCommand::Udp {
                    destination: MuxDestination {
                        network: MuxNetwork::Udp,
                        destination,
                    },
                    packet: Bytes::from(expected_response),
                    global_id: None,
                }
            }
        );
        assert_no_mux_frame_within(&mut client_io, Duration::from_millis(50)).await;

        drop(client_io);
        handle.await.expect("join mux handler").unwrap();
    });
}

#[test]
fn udp_dns_timeout_closes_substream_without_killing_session() {
    block_on(async {
        use crate::dns::config::{DnsConfig, QueryStrategy};
        use crate::dns::MuxDnsUpstreamMode;

        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent udp dns");
        let udp_port = udp.local_addr().expect("udp local addr").port();
        let expected_query = example_mux_dns_query();
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let received_task = std::sync::Arc::clone(&received);

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (read, _peer) = udp.recv_from(&mut buf).await.expect("silent dns recv");
            received_task
                .lock()
                .expect("lock received")
                .extend_from_slice(&buf[..read]);
        });

        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
        let open = encode_mux_new_udp(17, &destination, &expected_query);
        let (mut client_io, mut server_io) = tokio::io::duplex(8192);
        client_io
            .write_all(&open)
            .await
            .expect("write mux udp open");

        let dns = Arc::new(DnsEngine::new(
            DnsConfig {
                servers: vec![crate::dns::config::parse_dns_server("127.0.0.1").unwrap()],
                query_strategy: QueryStrategy::UseIP,
                disable_cache: false,
                extra: Default::default(),
            },
            DnsEngineOptions {
                mux_udp_dns_timeout: Duration::from_millis(100),
                mux_udp_dns_total_timeout: Duration::from_millis(100),
                mux_dns_upstream_mode: MuxDnsUpstreamMode::DestinationOnly,
                max_retries: 0,
                mux_udp_dns_max_retries: 0,
                ..DnsEngineOptions::for_test()
            },
        ));
        let handle =
            tokio::spawn(
                async move { handle_mux_cool_inbound_with_dns(&mut server_io, dns).await },
            );
        assert_eq!(
            read_mux_frame(&mut client_io)
                .await
                .expect("read timeout mux end"),
            MuxFrame {
                mux_id: 17,
                status: MuxStatus::End,
                option: MuxOption { has_data: false },
                command: MuxCommand::Close {
                    payload: Bytes::new()
                }
            }
        );
        assert_eq!(*received.lock().expect("lock received"), expected_query);

        drop(client_io);
        handle.await.expect("join mux handler").unwrap();
    });
}

#[test]
fn mux_udp_dns_repeat_query_hits_engine_cache() {
    block_on(async {
        use crate::dns::config::{DnsConfig, QueryStrategy};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _close_guard = EnvVarGuard::set(ENV_MUX_UDP_SEND_CLOSE_AFTER_RESPONSE, "0").await;
        let upstream_count = Arc::new(AtomicUsize::new(0));
        let upstream_task = Arc::clone(&upstream_count);
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake udp dns");
        let udp_port = udp.local_addr().expect("udp local addr").port();
        let expected_query = example_mux_dns_query();
        let expected_response = example_mux_dns_response();
        let query_task = expected_query.clone();
        let response_task = expected_response.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (read, peer) = match udp.recv_from(&mut buf).await {
                    Ok(value) => value,
                    Err(_) => break,
                };
                upstream_task.fetch_add(1, Ordering::SeqCst);
                assert_eq!(&buf[..read], query_task.as_slice());
                udp.send_to(&response_task, peer)
                    .await
                    .expect("fake dns send");
            }
        });

        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
        let dns = Arc::new(DnsEngine::new(
            DnsConfig {
                servers: vec![crate::dns::config::parse_dns_server("127.0.0.1").unwrap()],
                query_strategy: QueryStrategy::UseIP,
                disable_cache: false,
                extra: Default::default(),
            },
            DnsEngineOptions {
                mux_udp_dns_timeout: Duration::from_secs(2),
                mux_dns_upstream_mode: MuxDnsUpstreamMode::DestinationOnly,
                max_retries: 0,
                mux_udp_dns_max_retries: 0,
                ..DnsEngineOptions::for_test()
            },
        ));

        for mux_id in [21u16, 22u16] {
            let open = encode_mux_new_udp(mux_id, &destination, &expected_query);
            let (mut client_io, mut server_io) = tokio::io::duplex(8192);
            client_io
                .write_all(&open)
                .await
                .expect("write mux udp open");
            let dns_task = Arc::clone(&dns);
            let handle = tokio::spawn(async move {
                handle_mux_cool_inbound_with_dns(&mut server_io, dns_task).await
            });
            let frame = read_mux_frame(&mut client_io)
                .await
                .expect("read mux udp response");
            assert_eq!(
                frame,
                MuxFrame {
                    mux_id,
                    status: MuxStatus::Keep,
                    option: MuxOption { has_data: true },
                    command: MuxCommand::Udp {
                        destination: MuxDestination {
                            network: MuxNetwork::Udp,
                            destination: destination.clone(),
                        },
                        packet: Bytes::from(expected_response.clone()),
                        global_id: None,
                    }
                }
            );
            assert_no_mux_frame_within(&mut client_io, Duration::from_millis(50)).await;
            drop(client_io);
            handle.await.expect("join mux handler").unwrap();
        }

        assert_eq!(upstream_count.load(Ordering::SeqCst), 1);
    });
}
