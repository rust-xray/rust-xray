use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{duplex, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::config::xray::raw::{OutboundObject, PolicyConfig, PolicyLevel};
use crate::dns::DnsEngine;
use crate::mux::encoder::{
    encode_mux_end, encode_mux_keep_data, encode_mux_keep_udp, encode_mux_new_tcp,
    encode_mux_new_udp, encode_mux_udp_datagram,
};
use crate::mux::parser::read_mux_frame;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::session::{handle_mux_cool_inbound, handle_mux_cool_inbound_with_env};
use crate::mux::xudp::{XudpManager, XudpManagerConfig};
use crate::routing::{route_context_from_vless, NetworkKind, RouteSocketMeta, RuntimeRouter};
use crate::runtime::RuntimeOutboundManager;
use crate::stats::{StatsIo, StatsIoKind, StatsPolicy, StatsRegistry, StatsSession};
use crate::vless::protocol::VlessDestination;
use crate::vless::user_manager::VlessAuthenticatedClient;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn test_auth() -> VlessAuthenticatedClient {
    VlessAuthenticatedClient {
        id: Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("uuid"),
        email: Some("packet@example.test".to_string()),
        flow: None,
        level: None,
        testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
        inbound_tag: "vless-in".to_string(),
        reverse_tag: None,
    }
}

fn freedom_router() -> Arc<RuntimeRouter> {
    let outbound = RuntimeOutboundManager::new();
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some("direct".to_string()),
            protocol: Some("freedom".to_string()),
            extra: Default::default(),
        })
        .expect("freedom outbound");
    RuntimeRouter::new(
        None,
        outbound,
        Arc::new(DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("router")
}

fn freedom_router_with_user_level(user_level: u32) -> Arc<RuntimeRouter> {
    let outbound = RuntimeOutboundManager::new();
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some("direct".to_string()),
            protocol: Some("freedom".to_string()),
            extra: std::collections::BTreeMap::from([(
                "settings".to_string(),
                serde_json::json!({"userLevel": user_level}),
            )]),
        })
        .expect("freedom outbound");
    RuntimeRouter::new(
        None,
        outbound,
        Arc::new(DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("router")
}

fn blackhole_router() -> Arc<RuntimeRouter> {
    let outbound = RuntimeOutboundManager::new();
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some("block".to_string()),
            protocol: Some("blackhole".to_string()),
            extra: Default::default(),
        })
        .expect("blackhole outbound");
    RuntimeRouter::new(
        None,
        outbound,
        Arc::new(DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("router")
}

fn test_route_env(
    router: Arc<RuntimeRouter>,
    dispatch_counter: Option<Arc<AtomicUsize>>,
) -> MuxRouteEnv {
    MuxRouteEnv {
        router,
        inbound_tag: "vless-in".to_string(),
        auth: test_auth(),
        socket_meta: RouteSocketMeta::default(),
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: Duration::from_secs(300),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: None,
        xudp: XudpManager::new_for_test(XudpManagerConfig {
            expiry: Duration::from_secs(60),
            sweep_interval: Duration::from_secs(3600),
        }),
        test_dispatch_counter: dispatch_counter,
    }
}

async fn bind_echo_udp() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    addr
}

async fn bind_push_udp(responses: Vec<&'static [u8]>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind push");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut idx = 0usize;
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = len;
            if idx < responses.len() {
                let _ = socket.send_to(responses[idx], peer).await;
                idx += 1;
            }
        }
    });
    addr
}

#[tokio::test]
async fn generic_mux_udp_new_creates_one_routed_association() {
    let dispatch = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env(freedom_router(), Some(Arc::clone(&dispatch)));
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Ip(echo.ip(), echo.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(1, &destination, b"one"))
        .await
        .expect("write new");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
            .await
            .expect("timeout")
            .is_ok()
    );
    assert_eq!(dispatch.load(Ordering::SeqCst), 1);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_destinationless_keep_reuses_association_without_second_dispatch() {
    let dispatch = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env(freedom_router(), Some(Arc::clone(&dispatch)));
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Ip(echo.ip(), echo.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(2, &destination, b"a"))
        .await
        .expect("new");
    let _ = read_mux_frame(&mut client).await.expect("first response");
    let keep = encode_mux_keep_data(2, b"b").expect("destination-less keep");
    assert_eq!(&keep[2..6], &[0x00, 0x02, 0x02, 0x01]);
    client.write_all(&keep).await.expect("keep");
    let _ = read_mux_frame(&mut client).await.expect("second response");
    assert_eq!(dispatch.load(Ordering::SeqCst), 1);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_multiple_async_downstream_responses() {
    let route_env = test_route_env(freedom_router(), None);
    let push = bind_push_udp(vec![b"r1", b"r2"]).await;
    let destination = VlessDestination::Ip(push.ip(), push.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(3, &destination, b"trigger"))
        .await
        .expect("new");
    let first = read_mux_frame(&mut client).await.expect("first");
    client
        .write_all(&encode_mux_keep_udp(3, &destination, b"trigger2"))
        .await
        .expect("keep");
    let second = read_mux_frame(&mut client).await.expect("second");
    assert_eq!(first.id(), 3);
    assert_eq!(second.id(), 3);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_system_stats_count_parent_wire_frames() {
    let registry = Arc::new(StatsRegistry::new());
    let stats = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: false,
            user_downlink: false,
            user_online: false,
            inbound_uplink: true,
            inbound_downlink: true,
            outbound_uplink: false,
            outbound_downlink: false,
        },
        None,
        "vless-in".to_string(),
        "direct".to_string(),
        None,
        None,
        None,
    );
    let mut route_env = test_route_env(freedom_router(), None);
    route_env.stats = Some(stats.clone());
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Ip(echo.ip(), echo.port());
    let payload = b"payload-only";
    let (mut client, server) = duplex(8192);
    let mut server = StatsIo::new(server, Some(stats), StatsIoKind::InboundTransport);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    let initial_frame = encode_mux_new_udp(32, &destination, payload);
    client.write_all(&initial_frame).await.expect("new");
    let response = read_mux_frame(&mut client).await.expect("response");
    let expected_response =
        encode_mux_udp_datagram(32, &destination, payload).expect("encoded expected response");

    assert_eq!(
        registry
            .get("inbound>>>vless-in>>>traffic>>>uplink", false)
            .expect("uplink stat"),
        initial_frame.len() as i64
    );
    assert_eq!(
        registry
            .get("inbound>>>vless-in>>>traffic>>>downlink", false)
            .expect("downlink stat"),
        expected_response.len() as i64
    );
    assert_eq!(response.id(), 32);

    drop(client);
    server_task.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn generic_mux_udp_domain_destination_works() {
    let route_env = test_route_env(freedom_router(), None);
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Domain("127.0.0.1".to_string(), echo.port());
    let route_ctx = route_context_from_vless(
        &route_env.inbound_tag,
        &route_env.auth,
        &destination,
        b"x",
        &route_env.socket_meta,
        false,
        NetworkKind::Udp,
    );
    assert_eq!(route_ctx.network, NetworkKind::Udp);
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(4, &destination, b"domain"))
        .await
        .expect("new");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
            .await
            .expect("timeout")
            .is_ok()
    );
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_keep_with_per_packet_destination() {
    let route_env = test_route_env(freedom_router(), None);
    let echo_a = bind_echo_udp().await;
    let echo_b = bind_echo_udp().await;
    let dest_a = VlessDestination::Ip(echo_a.ip(), echo_a.port());
    let dest_b = VlessDestination::Ip(echo_b.ip(), echo_b.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(5, &dest_a, b"aa"))
        .await
        .expect("new");
    let _ = read_mux_frame(&mut client).await.expect("resp a");
    client
        .write_all(&encode_mux_keep_udp(5, &dest_b, b"bb"))
        .await
        .expect("keep b");
    let _ = read_mux_frame(&mut client).await.expect("resp b");
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_end_stops_responses() {
    let route_env = test_route_env(freedom_router(), None);
    let push = bind_push_udp(vec![b"r1"]).await;
    let destination = VlessDestination::Ip(push.ip(), push.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(6, &destination, b"x"))
        .await
        .expect("new");
    let _ = read_mux_frame(&mut client).await.expect("response");
    client.write_all(&encode_mux_end(6)).await.expect("end");
    client
        .write_all(&encode_mux_keep_udp(6, &destination, b"late"))
        .await
        .expect("keep after end");
    let close = read_mux_frame(&mut client)
        .await
        .expect("orphan keep close");
    assert!(matches!(
        close.command,
        crate::mux::frame::MuxCommand::Close { .. }
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), read_mux_frame(&mut client))
            .await
            .is_err(),
        "closed session must not emit mux UDP responses"
    );
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_duplicate_new_replaces_session_safely() {
    let dispatch = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env(freedom_router(), Some(Arc::clone(&dispatch)));
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Ip(echo.ip(), echo.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(7, &destination, b"first"))
        .await
        .expect("new1");
    let _ = read_mux_frame(&mut client).await.expect("resp1");
    client
        .write_all(&encode_mux_new_udp(7, &destination, b"second"))
        .await
        .expect("new2");
    let _ = read_mux_frame(&mut client).await.expect("resp2");
    assert_eq!(dispatch.load(Ordering::SeqCst), 2);
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn generic_mux_udp_blackhole_does_not_hang() {
    let route_env = test_route_env(blackhole_router(), None);
    let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 9999);
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(8, &destination, b"drop"))
        .await
        .expect("new");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), read_mux_frame(&mut client))
            .await
            .is_err()
    );
    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn vision_mux_accepts_generic_udp() {
    let route_env = test_route_env(freedom_router(), None);
    let mut route_env = route_env;
    route_env.vision_mux_udp_only = true;
    let echo = bind_echo_udp().await;
    let destination = VlessDestination::Ip(echo.ip(), echo.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(9, &destination, b"vision"))
        .await
        .expect("new");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
            .await
            .expect("timeout")
            .is_ok()
    );
    drop(client);
    assert!(server_task.await.expect("join").is_ok());
}

#[test]
fn vision_mux_rejects_tcp_with_generic_udp_unchanged() {
    block_on(async {
        let route_env = test_route_env(freedom_router(), None);
        let mut route_env = route_env;
        route_env.vision_mux_udp_only = true;
        let destination = VlessDestination::Domain("example.com".to_string(), 443);
        let frame = encode_mux_new_tcp(10, &destination, b"GET");
        let (mut client, mut server) = duplex(8192);
        let server = tokio::spawn(async move {
            handle_mux_cool_inbound_with_env(
                &mut server,
                DnsEngine::shared(),
                None,
                Some(route_env),
            )
            .await
        });
        client.write_all(&frame).await.expect("write tcp");
        drop(client);
        let err = server.await.expect("join").unwrap_err();
        assert!(err.to_string().contains("vision mux accepts only udp"));
    });
}

#[test]
fn generic_mux_udp_without_router_uses_direct_freedom() {
    block_on(async {
        let echo = bind_echo_udp().await;
        let destination = VlessDestination::Ip(echo.ip(), echo.port());
        let (mut client, mut server) = duplex(8192);
        let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
        client
            .write_all(&encode_mux_new_udp(11, &destination, b"direct"))
            .await
            .expect("new");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
                .await
                .expect("timeout")
                .is_ok()
        );
        drop(client);
        server.await.expect("join").unwrap();
    });
}

#[test]
fn generic_mux_udp_domain_without_router_resolves() {
    block_on(async {
        let echo = bind_echo_udp().await;
        let destination = VlessDestination::Domain("127.0.0.1".to_string(), echo.port());
        let (mut client, mut server) = duplex(8192);
        let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
        client
            .write_all(&encode_mux_new_udp(12, &destination, b"domain-direct"))
            .await
            .expect("new");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
                .await
                .expect("timeout")
                .is_ok()
        );
        drop(client);
        server.await.expect("join").unwrap();
    });
}

#[tokio::test]
async fn generic_mux_udp_ipv6_when_available() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        return;
    }
    let socket = UdpSocket::bind("[::1]:0").await.expect("bind v6");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    let route_env = test_route_env(freedom_router(), None);
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp(13, &destination, b"v6"))
        .await
        .expect("new");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
            .await
            .expect("timeout")
            .is_ok()
    );
    drop(client);
    let _ = server_task.await;
}

#[test]
fn generic_mux_udp_two_sessions_do_not_block_each_other() {
    block_on(async {
        let silent = UdpSocket::bind("127.0.0.1:0").await.expect("silent");
        let silent_port = silent.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = silent.recv_from(&mut buf).await;
        });

        let fast = bind_echo_udp().await;
        let slow_dest = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), silent_port);
        let fast_dest = VlessDestination::Ip(fast.ip(), fast.port());
        let (mut client, mut server) = duplex(8192);
        let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
        client
            .write_all(&encode_mux_new_udp(30, &slow_dest, b"slow"))
            .await
            .expect("slow new");
        client
            .write_all(&encode_mux_new_udp(31, &fast_dest, b"fast"))
            .await
            .expect("fast new");
        let frame = read_mux_frame(&mut client).await.expect("fast response");
        assert_eq!(frame.id(), 31);
        drop(client);
        server.await.expect("join").unwrap();
    });
}

#[tokio::test]
async fn generic_mux_udp_send_failure_removes_association() {
    let manager = crate::mux::packet_udp::MuxUdpSessionManager::new();
    let (udp_tx, mut udp_rx) = crate::mux::state::mux_response_channel();
    let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    manager
        .handle_new(40, destination, None, None, udp_tx)
        .await
        .expect("open association");

    let incompatible_destination =
        VlessDestination::Ip(IpAddr::V6("::1".parse().expect("IPv6 loopback")), 9);
    manager
        .handle_keep(
            40,
            Some(&incompatible_destination),
            Some(bytes::Bytes::from_static(b"send-error")),
        )
        .await
        .expect("queue packet");

    let end = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("failure notification timeout")
        .expect("failure notification");
    let Some(crate::mux::state::MuxUdpEvent::End {
        mux_id: 40,
        generation,
        error: true,
    }) = end.mux_udp_event
    else {
        panic!("failed association must report a terminal error");
    };
    assert!(manager.close_current(40, generation).await);
    assert!(!manager.contains_session(40).await);
}

#[tokio::test]
async fn generic_mux_udp_duplicate_id_discards_queued_stale_response() {
    let manager = crate::mux::packet_udp::MuxUdpSessionManager::new();
    let (udp_tx, mut udp_rx) = crate::mux::state::mux_response_channel();
    let old_target = UdpSocket::bind("127.0.0.1:0").await.expect("old target");
    let old_addr = old_target.local_addr().expect("old target addr");
    let old_destination = VlessDestination::Ip(old_addr.ip(), old_addr.port());
    manager
        .handle_new(
            41,
            old_destination,
            Some(bytes::Bytes::from_static(b"old-request")),
            None,
            udp_tx.clone(),
        )
        .await
        .expect("open old association");
    let mut buffer = [0u8; 64];
    let (_, old_peer) = old_target
        .recv_from(&mut buffer)
        .await
        .expect("old request");
    old_target
        .send_to(b"stale-response", old_peer)
        .await
        .expect("send stale response");
    tokio::time::timeout(Duration::from_secs(1), async {
        while udp_rx.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old response queued");

    let new_target = UdpSocket::bind("127.0.0.1:0").await.expect("new target");
    let new_addr = new_target.local_addr().expect("new target addr");
    let new_destination = VlessDestination::Ip(new_addr.ip(), new_addr.port());
    manager
        .handle_new(
            41,
            new_destination,
            Some(bytes::Bytes::from_static(b"new-request")),
            None,
            udp_tx,
        )
        .await
        .expect("replace association");
    let (_, new_peer) = new_target
        .recv_from(&mut buffer)
        .await
        .expect("new request");
    new_target
        .send_to(b"fresh-response", new_peer)
        .await
        .expect("send fresh response");

    let stale = udp_rx.recv().await.expect("queued response");
    let Some(crate::mux::state::MuxUdpEvent::Response {
        mux_id: 41,
        generation,
    }) = stale.mux_udp_event
    else {
        panic!("generic UDP responses must carry their association generation");
    };
    let is_current = manager.is_current(41, generation).await;
    manager.shutdown_all().await;
    assert!(
        !is_current,
        "a queued response from the replaced session must be discarded"
    );
}

#[tokio::test]
async fn generic_mux_udp_parent_cancel_releases_socket() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let (peer_tx, peer_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        if let Ok((_, peer)) = target.recv_from(&mut buffer).await {
            let _ = peer_tx.send(peer);
        }
    });
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    client
        .write_all(&encode_mux_new_udp(42, &destination, b"active"))
        .await
        .expect("new");
    let peer = tokio::time::timeout(Duration::from_secs(1), peer_rx)
        .await
        .expect("datagram timeout")
        .expect("target receives datagram");

    server.abort();
    let _ = server.await;
    let released = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match UdpSocket::bind(peer).await {
                Ok(socket) => break socket,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "parent cancellation must release UDP socket"
    );
}

#[tokio::test]
async fn generic_mux_udp_idle_timeout_refreshes_on_activity() {
    let manager =
        crate::mux::packet_udp::MuxUdpSessionManager::with_idle_timeout(Duration::from_millis(500));
    let (udp_tx, mut udp_rx) = crate::mux::state::mux_response_channel();
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    manager
        .handle_new(43, destination, None, None, udp_tx)
        .await
        .expect("open association");
    tokio::time::sleep(Duration::from_millis(300)).await;
    manager
        .handle_keep(43, None, Some(bytes::Bytes::from_static(b"refresh")))
        .await
        .expect("queue activity");
    let mut buffer = [0u8; 64];
    let _ = target
        .recv_from(&mut buffer)
        .await
        .expect("refresh datagram");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(manager.contains_session(43).await);
    let end = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("idle timeout must close association")
        .expect("timeout event");
    let Some(crate::mux::state::MuxUdpEvent::End {
        mux_id: 43,
        generation,
        error: false,
    }) = end.mux_udp_event
    else {
        panic!("idle association must report a clean end");
    };
    assert!(manager.close_current(43, generation).await);
    assert!(!manager.contains_session(43).await);
}

#[tokio::test]
async fn generic_mux_udp_downlink_activity_refreshes_idle_timeout() {
    let manager =
        crate::mux::packet_udp::MuxUdpSessionManager::with_idle_timeout(Duration::from_millis(500));
    let (udp_tx, mut udp_rx) = crate::mux::state::mux_response_channel();
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let Ok((_, peer)) = target.recv_from(&mut buffer).await else {
            return;
        };
        let _ = target.send_to(b"down-one", peer).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = target.send_to(b"down-two", peer).await;
    });
    manager
        .handle_new(
            44,
            VlessDestination::Ip(addr.ip(), addr.port()),
            Some(bytes::Bytes::from_static(b"request")),
            None,
            udp_tx,
        )
        .await
        .expect("open association");

    for expected in [b"down-one".as_slice(), b"down-two".as_slice()] {
        let response = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
            .await
            .expect("downlink response timeout")
            .expect("response event");
        assert!(matches!(
            response.mux_udp_event,
            Some(crate::mux::state::MuxUdpEvent::Response { mux_id: 44, .. })
        ));
        let frame = response.frames.first().expect("response frame");
        let parsed = crate::mux::parser::parse_mux_frame(
            &frame[2..2 + u16::from_be_bytes([frame[0], frame[1]]) as usize],
            &frame[2 + u16::from_be_bytes([frame[0], frame[1]]) as usize..],
        )
        .expect("parse response");
        assert!(matches!(
            parsed.command,
            crate::mux::frame::MuxCommand::Udp { packet, .. }
                if packet.as_ref() == expected
        ));
    }

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(manager.contains_session(44).await);
    let end = tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("idle timeout after last downlink")
        .expect("timeout event");
    let Some(crate::mux::state::MuxUdpEvent::End {
        mux_id: 44,
        generation,
        error: false,
    }) = end.mux_udp_event
    else {
        panic!("idle association must report a clean end");
    };
    assert!(manager.close_current(44, generation).await);
}

#[tokio::test]
async fn generic_mux_udp_uses_routed_freedom_user_level_not_authenticated_user_level() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target.local_addr().expect("target addr");
    let mut route_env = test_route_env(freedom_router_with_user_level(9), None);
    route_env.auth.level = Some(42);
    route_env.policy =
        crate::vless::VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
            levels: std::collections::BTreeMap::from([
                (
                    "0".to_string(),
                    PolicyLevel {
                        extra: std::collections::BTreeMap::from([(
                            "connIdle".to_string(),
                            serde_json::Value::from(1),
                        )]),
                        ..Default::default()
                    },
                ),
                (
                    "9".to_string(),
                    PolicyLevel {
                        extra: std::collections::BTreeMap::from([(
                            "connIdle".to_string(),
                            serde_json::Value::from(2),
                        )]),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        });
    let destination = VlessDestination::Ip(target_addr.ip(), target_addr.port());
    let association =
        crate::mux::routed_udp::RoutedUdpAssociation::connect(&destination, Some(&route_env))
            .await
            .expect("open routed association");
    assert_eq!(
        association.idle_timeout(Duration::from_secs(300)),
        Duration::from_secs(2)
    );
    let local_addr = association
        .local_addr_for_test()
        .expect("Freedom association local socket");
    drop(association);
    UdpSocket::bind(local_addr)
        .await
        .expect("association socket released");
}

#[test]
fn generic_mux_udp_consumes_activity_once_per_timeout_window() {
    let activity = std::sync::atomic::AtomicBool::new(true);
    assert!(
        !crate::mux::packet_udp::activity_window_expired(&activity),
        "observed traffic keeps this sampled window alive"
    );
    assert!(
        crate::mux::packet_udp::activity_window_expired(&activity),
        "without traffic in the next window, the association expires"
    );
}

#[test]
fn generic_mux_udp_blackhole_timeout_matches_xray_random_range() {
    let association = crate::mux::routed_udp::RoutedUdpAssociation::Blackhole(None);
    for _ in 0..32 {
        let timeout = association.idle_timeout(Duration::from_secs(300));
        assert!((30..=90).contains(&timeout.as_secs()));
    }
}

#[tokio::test]
async fn generic_mux_udp_initialization_failure_is_session_scoped() {
    let echo = bind_echo_udp().await;
    let good_destination = VlessDestination::Ip(echo.ip(), echo.port());
    let bad_destination = VlessDestination::Domain(String::new(), 9);
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    let mut frames = encode_mux_new_udp(70, &bad_destination, b"bad");
    frames.extend_from_slice(&encode_mux_new_udp(71, &good_destination, b"survives"));
    client
        .write_all(&frames)
        .await
        .expect("write both sessions");

    let mut saw_failed_session_end = false;
    let mut saw_survivor_response = false;
    for index in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(2), read_mux_frame(&mut client))
            .await
            .unwrap_or_else(|_| panic!("session-scoped frame {index} result timeout"))
            .expect("mux frame");
        if frame.id() == 70 {
            saw_failed_session_end =
                matches!(frame.command, crate::mux::frame::MuxCommand::Close { .. });
        }
        if frame.id() == 71 {
            saw_survivor_response = matches!(
                frame.command,
                crate::mux::frame::MuxCommand::Udp { packet, .. }
                    if packet.as_ref() == b"survives"
            );
        }
    }
    assert!(
        saw_failed_session_end,
        "failed association should receive End"
    );
    assert!(
        saw_survivor_response,
        "the parent should continue the other association"
    );
    drop(client);
    server.await.expect("join").expect("mux remains healthy");
}

#[tokio::test]
async fn generic_mux_udp_concurrent_associations_preserve_datagram_isolation() {
    let target_a = bind_echo_udp().await;
    let target_b = bind_echo_udp().await;
    let destination_a = VlessDestination::Ip(target_a.ip(), target_a.port());
    let destination_b = VlessDestination::Ip(target_b.ip(), target_b.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });

    let mut coalesced = encode_mux_new_udp(80, &destination_a, b"a-one");
    coalesced.extend_from_slice(&encode_mux_new_udp(81, &destination_b, b"b-one"));
    client
        .write_all(&coalesced)
        .await
        .expect("coalesced new frames");
    let mut initial = Vec::new();
    for _ in 0..2 {
        let frame = read_mux_frame(&mut client).await.expect("initial response");
        let id = frame.id();
        let (id, payload, response_destination) = match frame.command {
            crate::mux::frame::MuxCommand::Udp {
                destination,
                packet,
                ..
            } => (id, packet, destination.destination),
            other => panic!("expected UDP response, got {other:?}"),
        };
        initial.push((id, payload, response_destination));
    }
    assert!(initial.iter().any(|(id, data, destination)| {
        *id == 80 && data.as_ref() == b"a-one" && destination == &destination_a
    }));
    assert!(initial.iter().any(|(id, data, destination)| {
        *id == 81 && data.as_ref() == b"b-one" && destination == &destination_b
    }));

    let mut coalesced = encode_mux_keep_udp(80, &destination_a, b"a-two");
    coalesced.extend_from_slice(&encode_mux_keep_udp(81, &destination_b, b"b-two"));
    client
        .write_all(&coalesced)
        .await
        .expect("coalesced keep frames");
    let mut followups = Vec::new();
    for _ in 0..2 {
        let frame = read_mux_frame(&mut client)
            .await
            .expect("follow-up response");
        let id = frame.id();
        let (id, payload, response_destination) = match frame.command {
            crate::mux::frame::MuxCommand::Udp {
                destination,
                packet,
                ..
            } => (id, packet, destination.destination),
            other => panic!("expected UDP response, got {other:?}"),
        };
        followups.push((id, payload, response_destination));
    }
    assert!(followups.iter().any(|(id, data, destination)| {
        *id == 80 && data.as_ref() == b"a-two" && destination == &destination_a
    }));
    assert!(followups.iter().any(|(id, data, destination)| {
        *id == 81 && data.as_ref() == b"b-two" && destination == &destination_b
    }));

    let mut ending = encode_mux_end_with_payload(80, b"end-payload-is-discarded");
    ending.extend_from_slice(&encode_mux_keep_udp(80, &destination_a, b"after-end"));
    ending.extend_from_slice(&encode_mux_keep_udp(81, &destination_b, b"b-survives"));
    client
        .write_all(&ending)
        .await
        .expect("end and surviving traffic");
    let mut terminal_and_survivor = Vec::new();
    for _ in 0..2 {
        terminal_and_survivor.push(read_mux_frame(&mut client).await.expect("end/survivor"));
    }
    assert!(terminal_and_survivor.iter().any(|frame| {
        frame.id() == 80 && matches!(frame.command, crate::mux::frame::MuxCommand::Close { .. })
    }));
    assert!(terminal_and_survivor.iter().any(|frame| {
        frame.id() == 81
            && matches!(
                &frame.command,
                crate::mux::frame::MuxCommand::Udp { packet, .. }
                    if packet.as_ref() == b"b-survives"
            )
    }));

    drop(client);
    server.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn generic_mux_udp_fragmented_frame_completes_without_more_input() {
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    let frame = encode_mux_new_udp(88, &destination, b"fragmented-udp");
    for byte in frame.chunks(1) {
        client.write_all(byte).await.expect("fragment");
    }
    let response = tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
        .await
        .expect("complete buffered frame was not processed")
        .expect("UDP response");
    assert!(matches!(
        response.command,
        crate::mux::frame::MuxCommand::Udp { packet, .. }
            if packet.as_ref() == b"fragmented-udp"
    ));
    drop(client);
    server.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn generic_mux_udp_accepts_upstream_packet_limit() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 8192];
        loop {
            let Ok((len, peer)) = target.recv_from(&mut buffer).await else {
                break;
            };
            let _ = target.send_to(&buffer[..len], peer).await;
        }
    });
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let payload = vec![0xa7; 8192];
    let (mut client, mut server) = duplex(16 * 1024);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    client
        .write_all(&encode_mux_new_udp(85, &destination, &payload))
        .await
        .expect("max-size datagram");
    let response = read_mux_frame(&mut client)
        .await
        .expect("max-size response");
    assert!(matches!(
        response.command,
        crate::mux::frame::MuxCommand::Udp { packet, .. }
            if packet.as_ref() == payload.as_slice()
    ));
    drop(client);
    server.await.expect("join").expect("mux relay");

    let manager = crate::mux::packet_udp::MuxUdpSessionManager::new();
    let (udp_tx, _udp_rx) = crate::mux::state::mux_response_channel();
    let result = manager
        .handle_new(
            86,
            destination,
            Some(bytes::Bytes::from(vec![0u8; 8193])),
            None,
            udp_tx,
        )
        .await;
    let Err(error) = result else {
        panic!("oversize datagram rejected");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!manager.contains_session(86).await);
}

#[tokio::test]
async fn generic_mux_udp_zero_length_datagram_and_unknown_keep_are_consumed() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });

    let mut zero = encode_mux_new_udp(82, &destination, b"");
    zero[5] |= 0x01;
    zero.extend_from_slice(&0u16.to_be_bytes());
    client
        .write_all(&zero)
        .await
        .expect("zero-length option data");
    let mut buf = [0u8; 8];
    let (len, peer) = tokio::time::timeout(Duration::from_millis(100), target.recv_from(&mut buf))
        .await
        .expect("a zero-length OptionData chunk is an empty UDP datagram")
        .expect("receive zero-length datagram");
    assert_eq!(len, 0);
    target
        .send_to(&[], peer)
        .await
        .expect("send zero-length response");
    let response = tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client))
        .await
        .expect("zero-length response timeout")
        .expect("zero-length response frame");
    assert!(response.option.has_data);
    assert!(matches!(
        response.command,
        crate::mux::frame::MuxCommand::Udp { packet, .. } if packet.is_empty()
    ));

    let mut empty_keep = encode_mux_keep_udp(82, &destination, b"x");
    let metadata_len = u16::from_be_bytes([empty_keep[0], empty_keep[1]]) as usize;
    let data_len_offset = 2 + metadata_len;
    empty_keep.truncate(data_len_offset + 2);
    empty_keep[data_len_offset..data_len_offset + 2].copy_from_slice(&0u16.to_be_bytes());
    client
        .write_all(&empty_keep)
        .await
        .expect("send empty keep datagram");
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut buf))
        .await
        .expect("empty keep datagram timeout")
        .expect("receive empty keep datagram");
    assert_eq!(len, 0);

    client
        .write_all(&encode_mux_end(82))
        .await
        .expect("end zero session");
    let mut unknown_keeps = encode_mux_keep_udp(83, &destination, b"unknown-udp-keep");
    unknown_keeps.extend_from_slice(
        &encode_mux_keep_data(84, b"unknown-data-keep").expect("unknown keep frame"),
    );
    client
        .write_all(&unknown_keeps)
        .await
        .expect("unknown data-bearing keeps");
    for id in [83, 84] {
        let unknown = read_mux_frame(&mut client)
            .await
            .expect("unknown keep response");
        assert_eq!(unknown.id(), id);
        assert!(matches!(
            unknown.command,
            crate::mux::frame::MuxCommand::Close { .. }
        ));
    }

    let mut empty_keep = encode_mux_keep_udp(83, &destination, b"ignored");
    let metadata_len = u16::from_be_bytes([empty_keep[0], empty_keep[1]]) as usize;
    empty_keep[5] = 0;
    empty_keep.truncate(2 + metadata_len);
    client
        .write_all(&empty_keep)
        .await
        .expect("unknown keep without OptionData");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), read_mux_frame(&mut client))
            .await
            .is_err(),
        "Xray ignores Keep without OptionData"
    );

    drop(client);
    server.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn generic_mux_udp_parent_eof_releases_active_socket() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let (peer_tx, peer_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        if let Ok((_, peer)) = target.recv_from(&mut buffer).await {
            let _ = peer_tx.send(peer);
        }
    });
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    client
        .write_all(&encode_mux_new_udp(84, &destination, b"active"))
        .await
        .expect("new");
    let peer = tokio::time::timeout(Duration::from_secs(1), peer_rx)
        .await
        .expect("datagram timeout")
        .expect("target receives datagram");
    drop(client);
    server.await.expect("join").expect("parent EOF");
    UdpSocket::bind(peer)
        .await
        .expect("parent EOF releases association socket");
}

#[tokio::test]
async fn generic_mux_udp_malformed_parent_frame_releases_active_socket() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let (peer_tx, peer_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        if let Ok((_, peer)) = target.recv_from(&mut buffer).await {
            let _ = peer_tx.send(peer);
        }
    });
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    client
        .write_all(&encode_mux_new_udp(87, &destination, b"active"))
        .await
        .expect("new");
    let peer = tokio::time::timeout(Duration::from_secs(1), peer_rx)
        .await
        .expect("datagram timeout")
        .expect("target receives datagram");
    client
        .write_all(&[0, 1, 0])
        .await
        .expect("malformed metadata frame");
    let _ = server.await.expect("join");
    UdpSocket::bind(peer)
        .await
        .expect("malformed parent frame releases association socket");
}

#[tokio::test]
async fn generic_mux_udp_end_releases_socket_while_parent_stays_open() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("target");
    let addr = target.local_addr().expect("target addr");
    let (peer_tx, peer_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        if let Ok((_, peer)) = target.recv_from(&mut buffer).await {
            let _ = peer_tx.send(peer);
        }
    });
    let destination = VlessDestination::Ip(addr.ip(), addr.port());
    let (mut client, mut server) = duplex(8192);
    let server = tokio::spawn(async move { handle_mux_cool_inbound(&mut server).await });
    client
        .write_all(&encode_mux_new_udp(87, &destination, b"active"))
        .await
        .expect("new");
    let peer = tokio::time::timeout(Duration::from_secs(1), peer_rx)
        .await
        .expect("datagram timeout")
        .expect("target receives datagram");
    client.write_all(&encode_mux_end(87)).await.expect("end");
    let released = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match UdpSocket::bind(peer).await {
                Ok(socket) => break socket,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await;
    assert!(released.is_ok(), "End must release the association socket");
    drop(client);
    server.await.expect("join").expect("mux relay");
}

fn encode_mux_end_with_payload(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&[0x03, 0x01]);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}
