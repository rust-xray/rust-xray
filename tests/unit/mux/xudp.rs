use bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{duplex, AsyncRead, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::config::xray::raw::{OutboundObject, PolicyConfig, PolicyLevel};
use crate::dns::DnsEngine;
use crate::mux::encoder::{
    encode_mux_end, encode_mux_keep_data, encode_mux_keep_udp, encode_mux_new_tcp,
    encode_mux_new_udp_xudp,
};
use crate::mux::frame::{MuxCommand, XUDP_MAX_PACKET_LEN, XUDP_UPSTREAM_CLIENT_MAX_PAYLOAD};
use crate::mux::parser::read_mux_frame;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::session::handle_mux_cool_inbound_with_env;
use crate::mux::tcp;
use crate::mux::xudp::{
    XudpManager, XudpManagerConfig, XudpMuxSessions, XudpParentAttachment, XudpStatus,
};
use crate::routing::{route_context_from_vless, NetworkKind, RouteSocketMeta, RuntimeRouter};
use crate::runtime::RuntimeOutboundManager;
use crate::stats::{StatsPolicy, StatsRegistry, StatsSession};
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
        email: Some("xudp@example.test".to_string()),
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

fn freedom_router_named(tag: &str) -> Arc<RuntimeRouter> {
    let outbound = RuntimeOutboundManager::new();
    outbound
        .register_startup_outbound(&OutboundObject {
            tag: Some(tag.to_string()),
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

fn router_without_outbound() -> Arc<RuntimeRouter> {
    RuntimeRouter::new(
        None,
        RuntimeOutboundManager::new(),
        Arc::new(DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("router")
}

fn test_route_env(
    router: Arc<RuntimeRouter>,
    xudp: Arc<XudpManager>,
    vision_mux_udp_only: bool,
) -> MuxRouteEnv {
    MuxRouteEnv {
        router,
        inbound_tag: "vless-in".to_string(),
        auth: test_auth(),
        socket_meta: RouteSocketMeta::default(),
        sniffing_enabled: false,
        vision_mux_udp_only,
        udp_idle_timeout: std::time::Duration::from_secs(300),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: None,
        xudp,
        test_dispatch_counter: None,
    }
}

fn test_route_env_with_dispatch_counter(
    router: Arc<RuntimeRouter>,
    xudp: Arc<XudpManager>,
    dispatch_counter: Arc<AtomicUsize>,
) -> MuxRouteEnv {
    MuxRouteEnv {
        router,
        inbound_tag: "vless-in".to_string(),
        auth: test_auth(),
        socket_meta: RouteSocketMeta::default(),
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: std::time::Duration::from_secs(300),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: None,
        xudp,
        test_dispatch_counter: Some(dispatch_counter),
    }
}

fn short_expiry_manager() -> Arc<XudpManager> {
    XudpManager::new_for_test(XudpManagerConfig {
        expiry: Duration::from_millis(20),
        sweep_interval: Duration::from_secs(3600),
    })
}

async fn bind_echo_udp() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo udp");
    let addr = socket.local_addr().expect("echo addr");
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

async fn bind_tagged_echo_udp(tag: u8) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind tagged echo udp");
    let addr = socket.local_addr().expect("tagged echo addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let mut response = Vec::with_capacity(len + 1);
            response.push(tag);
            response.extend_from_slice(&buf[..len]);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    addr
}

async fn read_udp_response<R>(reader: &mut R) -> Bytes
where
    R: AsyncRead + Unpin,
{
    let frame = tokio::time::timeout(Duration::from_secs(1), read_mux_frame(reader))
        .await
        .expect("mux response timeout")
        .expect("mux response");
    match frame.command {
        MuxCommand::Udp { packet, .. } => packet,
        other => panic!("expected mux UDP response, got {other:?}"),
    }
}

#[tokio::test]
async fn xudp_first_global_id_creates_one_association() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [9, 8, 7, 6, 5, 4, 3, 2];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            1,
            destination,
            Bytes::from_static(b"one"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("handle new");
    assert_eq!(manager.association_count().await, 1);
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
}

#[tokio::test]
async fn xudp_same_global_id_reuse_does_not_create_second_association() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [1, 1, 2, 2, 3, 3, 4, 4];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"a"),
            &route_env,
            udp_tx.clone(),
        )
        .await
        .expect("first new");
    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"b"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("reattach new");
    assert_eq!(manager.association_count().await, 1);
}

#[tokio::test]
async fn xudp_different_global_ids_create_independent_associations() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            [1, 0, 0, 0, 0, 0, 0, 1],
            1,
            destination.clone(),
            Bytes::from_static(b"a"),
            &route_env,
            udp_tx.clone(),
        )
        .await
        .expect("first");
    manager
        .handle_new(
            [2, 0, 0, 0, 0, 0, 0, 2],
            2,
            destination,
            Bytes::from_static(b"b"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("second");
    assert_eq!(manager.association_count().await, 2);
}

#[tokio::test]
async fn xudp_concurrent_distinct_global_ids_create_independent_associations() {
    let manager = short_expiry_manager();
    let dispatches = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env_with_dispatch_counter(
        freedom_router(),
        Arc::clone(&manager),
        Arc::clone(&dispatches),
    );
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let mut receivers = Vec::new();
    let mut tasks = JoinSet::new();

    for index in 0..12u8 {
        let global_id = [index + 1; 8];
        let (udp_tx, udp_rx) = mpsc::channel(64);
        receivers.push(udp_rx);
        let manager = Arc::clone(&manager);
        let route_env = route_env.clone();
        let destination = destination.clone();
        tasks.spawn(async move {
            manager
                .handle_new(
                    global_id,
                    u16::from(index),
                    destination,
                    Bytes::from(vec![index; usize::from(index) + 1]),
                    &route_env,
                    udp_tx,
                )
                .await
        });
    }

    while let Some(result) = tasks.join_next().await {
        result
            .expect("association task")
            .expect("create association");
    }
    assert_eq!(manager.association_count().await, 12);
    assert_eq!(receivers.len(), 12);
    assert_eq!(dispatches.load(Ordering::SeqCst), 12);
}

#[tokio::test]
async fn xudp_concurrent_same_global_id_creates_one_association() {
    let manager = short_expiry_manager();
    let dispatches = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env_with_dispatch_counter(
        freedom_router(),
        Arc::clone(&manager),
        Arc::clone(&dispatches),
    );
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xD5; 8];
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = JoinSet::new();

    for (mux_id, owner_id, payload) in [(1, 201, b"one"), (2, 202, b"two")] {
        let manager = Arc::clone(&manager);
        let route_env = route_env.clone();
        let destination = destination.clone();
        let barrier = Arc::clone(&barrier);
        let (udp_tx, _udp_rx) = mpsc::channel(16);
        tasks.spawn(async move {
            barrier.wait().await;
            manager
                .handle_new_with_owner(
                    global_id,
                    mux_id,
                    owner_id,
                    destination,
                    Bytes::copy_from_slice(payload),
                    &route_env,
                    udp_tx,
                )
                .await
        });
    }

    while let Some(result) = tasks.join_next().await {
        result
            .expect("association task")
            .expect("concurrent same-ID New");
    }
    assert_eq!(manager.association_count().await, 1);
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn xudp_detach_marks_expiring_and_sweep_removes() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [4, 4, 4, 4, 4, 4, 4, 4];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            7,
            destination,
            Bytes::from_static(b"x"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("new");
    manager.detach(global_id, 7).await;
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring)
    );
    manager.force_expired_for_test(global_id).await;
    manager.sweep_expired_now().await;
    assert_eq!(manager.association_count().await, 0);
}

#[tokio::test(start_paused = true)]
async fn xudp_freedom_idle_policy_expires_route_but_preserves_global_grace() {
    let manager = short_expiry_manager();
    let router = freedom_router_with_user_level(9);
    let mut route_env = test_route_env(router, Arc::clone(&manager), false);
    route_env.policy =
        crate::vless::VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
            levels: std::collections::BTreeMap::from([
                (
                    "0".to_string(),
                    PolicyLevel {
                        extra: std::collections::BTreeMap::from([(
                            "connIdle".to_string(),
                            serde_json::Value::from(5),
                        )]),
                        ..Default::default()
                    },
                ),
                (
                    "9".to_string(),
                    PolicyLevel {
                        extra: std::collections::BTreeMap::from([(
                            "connIdle".to_string(),
                            serde_json::Value::from(1),
                        )]),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        });
    route_env.auth.level = Some(42);
    route_env.udp_idle_timeout = Duration::from_secs(5);
    let global_id = [8, 8, 8, 8, 8, 8, 8, 8];
    let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 9);
    let (udp_tx, mut udp_rx) = mpsc::channel(64);
    manager
        .handle_new(global_id, 4, destination, Bytes::new(), &route_env, udp_tx)
        .await
        .expect("new association");
    assert!(manager
        .outbound_local_addr_for_test(global_id)
        .await
        .is_some());

    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(900)).await;
    manager
        .handle_keep(
            4,
            global_id,
            None,
            Bytes::from_static(b"activity before idle window"),
        )
        .await
        .expect("keep before idle window");
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));

    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring)
    );
    assert_eq!(manager.association_count().await, 1);
    assert!(manager
        .outbound_local_addr_for_test(global_id)
        .await
        .is_none());
    let end = udp_rx.recv().await.expect("idle timeout sends parent End");
    assert!(!end.frames.is_empty());
}

#[tokio::test]
async fn xudp_reattach_before_expiry_restores_active() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [5, 5, 5, 5, 5, 5, 5, 5];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"a"),
            &route_env,
            udp_tx.clone(),
        )
        .await
        .expect("new");
    manager.detach(global_id, 1).await;
    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"b"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("reattach");
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
}

#[tokio::test]
async fn xudp_stale_initializer_cannot_remove_reconnected_owner() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xD4; 8];
    let (initial_tx, _initial_rx) = mpsc::channel(16);
    manager
        .handle_new_with_owner(
            global_id,
            1,
            100,
            destination.clone(),
            Bytes::from_static(b"initial"),
            &route_env,
            initial_tx,
        )
        .await
        .expect("initial association");

    let association = manager
        .inner
        .lock()
        .await
        .get(&global_id)
        .cloned()
        .expect("association");
    let outbound_guard = association.outbound.lock().await;

    let first_manager = Arc::clone(&manager);
    let first_route_env = route_env.clone();
    let first_destination = destination.clone();
    let (first_tx, _first_rx) = mpsc::channel(16);
    let stale_initializer = tokio::spawn(async move {
        first_manager
            .handle_new_with_owner(
                global_id,
                2,
                101,
                first_destination,
                Bytes::from_static(b"stale-initializer"),
                &first_route_env,
                first_tx,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if association.state.lock().await.pending_owner == Some(101) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first owner initialization timeout");

    manager.detach_owned(global_id, 101).await;
    let second_manager = Arc::clone(&manager);
    let second_route_env = route_env.clone();
    let (second_tx, _second_rx) = mpsc::channel(16);
    let current_initializer = tokio::spawn(async move {
        second_manager
            .handle_new_with_owner(
                global_id,
                3,
                102,
                destination,
                Bytes::from_static(b"current-initializer"),
                &second_route_env,
                second_tx,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if association.state.lock().await.pending_owner == Some(102) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("replacement owner initialization timeout");

    drop(outbound_guard);
    let stale_result = stale_initializer.await.expect("stale initializer task");
    let current_result = current_initializer.await.expect("current initializer task");
    assert!(stale_result.is_err());
    assert!(current_result.is_ok());
    assert_eq!(manager.association_count().await, 1);
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
    assert!(manager.owns_attachment(global_id, 102).await);
}

#[tokio::test]
async fn xudp_stale_expiry_candidate_cannot_remove_reactivated_association() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [15, 15, 15, 15, 15, 15, 15, 15];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);

    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"first"),
            &route_env,
            udp_tx.clone(),
        )
        .await
        .expect("new");
    manager.detach(global_id, 1).await;

    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"reattach"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("reattach");
    manager.remove_expired_candidate_for_test(global_id).await;

    assert_eq!(manager.association_count().await, 1);
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
}

#[tokio::test]
async fn xudp_stale_sweeper_candidate_cannot_remove_replacement_global_id() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xC9; 8];
    let (old_tx, _old_rx) = mpsc::channel(16);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"old"),
            &route_env,
            old_tx,
        )
        .await
        .expect("old association");
    let old_association = manager
        .inner
        .lock()
        .await
        .get(&global_id)
        .cloned()
        .expect("old global entry");
    manager.force_expired_for_test(global_id).await;
    let stale_scan_time = std::time::Instant::now() + Duration::from_secs(1);
    manager
        .remove_association_if_expired(global_id, &old_association, stale_scan_time)
        .await;
    assert_eq!(manager.association_count().await, 0);

    let (new_tx, _new_rx) = mpsc::channel(16);
    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"new"),
            &route_env,
            new_tx,
        )
        .await
        .expect("replacement association");
    manager
        .remove_association_if_expired(global_id, &old_association, stale_scan_time)
        .await;

    assert_eq!(manager.association_count().await, 1);
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
}

#[tokio::test]
async fn xudp_reconnect_after_expiration_creates_fresh_association() {
    let manager = short_expiry_manager();
    let dispatches = Arc::new(AtomicUsize::new(0));
    let route_env = test_route_env_with_dispatch_counter(
        freedom_router(),
        Arc::clone(&manager),
        Arc::clone(&dispatches),
    );
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xCB; 8];
    let (first_tx, _first_rx) = mpsc::channel(16);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"before-expiry"),
            &route_env,
            first_tx,
        )
        .await
        .expect("initial association");
    assert_eq!(dispatches.load(Ordering::SeqCst), 1);

    manager.detach(global_id, 1).await;
    manager.force_expired_for_test(global_id).await;
    manager.sweep_expired_now().await;
    assert_eq!(manager.association_count().await, 0);

    let (second_tx, _second_rx) = mpsc::channel(16);
    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"after-expiry"),
            &route_env,
            second_tx,
        )
        .await
        .expect("fresh association after expiry");
    assert_eq!(dispatches.load(Ordering::SeqCst), 2);
    assert_eq!(manager.association_count().await, 1);
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
}

#[tokio::test]
async fn xudp_failed_initial_route_does_not_leave_initializing_association() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(router_without_outbound(), Arc::clone(&manager), false);
    let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    let (udp_tx, _udp_rx) = mpsc::channel(64);

    let result = manager
        .handle_new(
            [16, 16, 16, 16, 16, 16, 16, 16],
            1,
            destination,
            Bytes::from_static(b"fail"),
            &route_env,
            udp_tx,
        )
        .await;

    assert!(result.is_err());
    assert_eq!(manager.association_count().await, 0);
}

#[tokio::test]
async fn xudp_blackhole_does_not_require_external_udp_peer() {
    let manager = short_expiry_manager();
    let router = blackhole_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let global_id = [6, 6, 6, 6, 6, 6, 6, 6];
    let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 53);
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            3,
            destination,
            Bytes::from_static(b"drop"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("blackhole new");
    assert_eq!(manager.association_count().await, 1);
}

#[tokio::test]
async fn vision_mux_rejects_tcp_child_substream() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, manager, true);
    let destination = VlessDestination::Domain("example.com".to_string(), 443);
    let frame = encode_mux_new_tcp(1, &destination, b"GET");
    let (mut client_io, mut server_io) = duplex(8192);
    let server = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server_io, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client_io.write_all(&frame).await.expect("write tcp new");
    drop(client_io);
    let err = server.await.expect("server join").unwrap_err();
    assert!(err.to_string().contains("vision mux accepts only udp"));
}

#[tokio::test]
async fn vision_mux_accepts_xudp_udp_child() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), true);
    let target = bind_echo_udp().await;
    let global_id = [7, 7, 7, 7, 7, 7, 7, 7];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let frame = encode_mux_new_udp_xudp(8, &destination, &global_id, b"vision");
    let (mut client_io, mut server_io) = duplex(8192);
    let server = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server_io, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client_io.write_all(&frame).await.expect("write xudp new");
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(client_io);
    assert!(server.await.expect("server join").is_ok());
}

#[test]
fn normal_mux_tcp_allowed_without_vision_restriction() {
    block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let destination = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
        let raw = encode_mux_new_tcp(2, &destination, b"GET");
        let metadata_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        let frame = crate::mux::parser::parse_mux_frame(
            &raw[2..2 + metadata_len],
            &raw[2 + metadata_len..],
        )
        .expect("parse tcp frame");
        let (downlink_tx, _downlink_rx) = tcp::MuxTcpSubstreams::downlink_channel();
        let mut active = tcp::MuxTcpSubstreams::new(downlink_tx);
        let route_env = test_route_env(freedom_router(), short_expiry_manager(), false);
        match tcp::handle_mux_tcp_command(&mut active, frame, Some(&route_env)).await {
            Err(err) => panic!("normal mux tcp rejected unexpectedly: {err}"),
            Ok(_) => assert!(active.contains(2)),
        }
    });
}

#[tokio::test]
async fn xudp_multiple_downstream_datagrams_emit_multiple_keep_frames() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let target = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (_, peer) = socket.recv_from(&mut buf).await.expect("recv1");
        socket.send_to(b"one", peer).await.expect("send1");
        socket.send_to(b"two", peer).await.expect("send2");
    });
    let global_id = [8, 8, 8, 8, 8, 8, 8, 8];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, mut udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            9,
            destination,
            Bytes::from_static(b"probe"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("new");
    let mut responses = 0;
    for _ in 0..2 {
        if tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
            .await
            .ok()
            .flatten()
            .is_some()
        {
            responses += 1;
        }
    }
    assert_eq!(responses, 2);
}

#[tokio::test]
async fn xudp_child_stats_count_payload_at_child_and_outbound_boundaries() {
    let registry = Arc::new(StatsRegistry::new());
    let stats = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            user_online: false,
            inbound_uplink: false,
            inbound_downlink: false,
            outbound_uplink: true,
            outbound_downlink: true,
        },
        None,
        "vless-in".to_string(),
        "direct".to_string(),
        Some("xudp@example.test".to_string()),
        Some(0),
        None,
    );
    let manager = short_expiry_manager();
    let mut route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    route_env.stats = Some(stats);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let payload = b"xudp-payload";
    let (udp_tx, mut udp_rx) = mpsc::channel(64);

    manager
        .handle_new(
            [19, 19, 19, 19, 19, 19, 19, 19],
            19,
            destination,
            Bytes::copy_from_slice(payload),
            &route_env,
            udp_tx,
        )
        .await
        .expect("new");
    tokio::time::timeout(Duration::from_secs(1), udp_rx.recv())
        .await
        .expect("response timeout")
        .expect("response");

    for name in [
        "user>>>xudp@example.test>>>traffic>>>uplink",
        "user>>>xudp@example.test>>>traffic>>>downlink",
        "outbound>>>direct>>>traffic>>>uplink",
        "outbound>>>direct>>>traffic>>>downlink",
    ] {
        assert_eq!(
            registry.get(name, false).expect("traffic stat"),
            payload.len() as i64,
            "{name}"
        );
    }
    assert!(registry.query("inbound>>>", false).is_empty());
}

#[tokio::test]
async fn xudp_reattachment_keeps_global_association_accounting_owner_and_route() {
    let registry = Arc::new(StatsRegistry::new());
    let policy = StatsPolicy {
        user_uplink: true,
        user_downlink: true,
        user_online: false,
        inbound_uplink: false,
        inbound_downlink: false,
        outbound_uplink: true,
        outbound_downlink: true,
    };
    let owner_a = StatsSession::new(
        Arc::clone(&registry),
        policy,
        None,
        "vless-a".to_string(),
        "direct".to_string(),
        Some("owner-a@example.test".to_string()),
        Some(0),
        None,
    );
    let owner_b = StatsSession::new(
        Arc::clone(&registry),
        policy,
        None,
        "vless-b".to_string(),
        "unused-default".to_string(),
        Some("owner-b@example.test".to_string()),
        Some(0),
        None,
    );
    let manager = short_expiry_manager();
    let mut route_a = test_route_env(freedom_router(), Arc::clone(&manager), false);
    route_a.stats = Some(owner_a);
    let mut route_b = test_route_env(
        freedom_router_named("alternate"),
        Arc::clone(&manager),
        false,
    );
    route_b.stats = Some(owner_b);
    let destination = bind_echo_udp().await;
    let target = VlessDestination::Ip(destination.ip(), destination.port());
    let global_id = [77, 77, 77, 77, 77, 77, 77, 77];
    let before = Bytes::from_static(b"before-reattach");
    let after = Bytes::from_static(b"after-reattach");
    let current = Bytes::from_static(b"current-owner-only");

    let (tx_a, mut rx_a) = mpsc::channel(16);
    manager
        .handle_new_with_owner(
            global_id,
            1,
            101,
            target.clone(),
            before.clone(),
            &route_a,
            tx_a,
        )
        .await
        .expect("initial association");
    tokio::time::timeout(Duration::from_secs(1), rx_a.recv())
        .await
        .expect("initial response timeout")
        .expect("initial response");

    manager.detach_owned(global_id, 101).await;
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring)
    );

    let (tx_b, mut rx_b) = mpsc::channel(16);
    manager
        .handle_new_with_owner(global_id, 2, 202, target, after.clone(), &route_b, tx_b)
        .await
        .expect("reattach existing association");
    tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("reattach response timeout")
        .expect("reattach response");

    // The old parent no longer owns this GlobalID. Its queued Keep cannot send
    // traffic or move accounting to a replacement parent.
    manager
        .handle_keep_owned(
            1,
            global_id,
            101,
            None,
            Bytes::from_static(b"stale-old-parent"),
        )
        .await
        .expect("stale old-parent event is isolated");
    manager
        .handle_keep_owned(2, global_id, 202, None, current.clone())
        .await
        .expect("current parent packet");
    tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
        .await
        .expect("current response timeout")
        .expect("current response");

    let total = (before.len() + after.len() + current.len()) as i64;
    for (name, value) in [
        ("user>>>owner-a@example.test>>>traffic>>>uplink", total),
        ("user>>>owner-a@example.test>>>traffic>>>downlink", total),
        ("outbound>>>direct>>>traffic>>>uplink", total),
        ("outbound>>>direct>>>traffic>>>downlink", total),
    ] {
        assert_eq!(registry.get(name, false), Ok(value), "{name}");
    }
    assert!(registry
        .query("user>>>owner-b@example.test", false)
        .is_empty());
    assert!(registry.query("outbound>>>alternate", false).is_empty());

    manager.detach_owned(global_id, 202).await;
    manager.force_expired_for_test(global_id).await;
    manager.remove_expired_candidate_for_test(global_id).await;
    assert_eq!(manager.association_count().await, 0);
}

#[tokio::test]
async fn xudp_keep_carries_per_packet_destination_metadata() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [9, 9, 9, 9, 9, 9, 9, 9];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            10,
            destination.clone(),
            Bytes::from_static(b"first"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("new");
    let alt = VlessDestination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), target.port());
    manager
        .handle_keep(10, global_id, Some(&alt), Bytes::from_static(b"second"))
        .await
        .expect("keep");
}

#[tokio::test]
async fn xudp_live_destinationless_keep_frames_reuse_association() {
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let manager = short_expiry_manager();
    let route_env = test_route_env_with_dispatch_counter(
        freedom_router(),
        Arc::clone(&manager),
        Arc::clone(&dispatch_count),
    );
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [21, 22, 23, 24, 25, 26, 27, 28];
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client
        .write_all(&encode_mux_new_udp_xudp(
            0,
            &destination,
            &global_id,
            b"first",
        ))
        .await
        .expect("xudp new");
    assert_eq!(read_udp_response(&mut client).await.as_ref(), b"first");
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

    for payload_len in [8, 28, 60] {
        let payload = vec![payload_len as u8; payload_len];
        let raw = encode_mux_keep_data(0, &payload).expect("destination-less keep");
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), 4);
        assert_eq!(&raw[2..6], &[0x00, 0x00, 0x02, 0x01]);
        client.write_all(&raw).await.expect("write live keep");
        assert_eq!(
            read_udp_response(&mut client).await.as_ref(),
            payload.as_slice()
        );
        assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    }

    assert_eq!(manager.association_count().await, 1);
    drop(client);
    server_task.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn xudp_keep_absent_and_present_empty_preserve_frame_boundary_without_forwarding() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = socket.local_addr().expect("target addr");
    let (observed_tx, mut observed_rx) = mpsc::channel(16);
    let target_task = tokio::spawn(async move {
        let mut packet = [0u8; 128];
        while let Ok((len, peer)) = socket.recv_from(&mut packet).await {
            let _ = observed_tx
                .send(Bytes::copy_from_slice(&packet[..len]))
                .await;
            let _ = socket.send_to(&packet[..len], peer).await;
        }
    });
    let global_id = [0xE1; 8];
    let destination = VlessDestination::Ip(target_addr.ip(), target_addr.port());
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client
        .write_all(&encode_mux_new_udp_xudp(
            29,
            &destination,
            &global_id,
            b"seed",
        ))
        .await
        .expect("XUDP New");
    assert_eq!(read_udp_response(&mut client).await.as_ref(), b"seed");
    assert_eq!(
        observed_rx.recv().await.expect("initial datagram"),
        Bytes::from_static(b"seed")
    );

    // Keep without OptionData has no datagram body.
    client
        .write_all(&[0, 4, 0, 29, 2, 0])
        .await
        .expect("destination-less Keep without data");
    assert!(
        tokio::time::timeout(Duration::from_millis(40), observed_rx.recv())
            .await
            .is_err()
    );

    // A present zero-length packet is consumed as an empty MultiBuffer, as in Xray's
    // mux PacketReader -> pipe -> buf.Copy path; it is not sent as an empty UDP datagram.
    client
        .write_all(&[0, 4, 0, 29, 2, 1, 0, 0])
        .await
        .expect("present empty datagram");
    assert!(
        tokio::time::timeout(Duration::from_millis(40), observed_rx.recv())
            .await
            .is_err()
    );

    client
        .write_all(&encode_mux_keep_data(29, b"after-empty").expect("nonempty Keep"))
        .await
        .expect("Keep after empty frame");
    assert_eq!(
        read_udp_response(&mut client).await.as_ref(),
        b"after-empty"
    );
    assert_eq!(
        observed_rx
            .recv()
            .await
            .expect("datagram after empty frames"),
        Bytes::from_static(b"after-empty")
    );

    drop(client);
    server_task.await.expect("parent join").expect("mux relay");
    target_task.abort();
}

#[tokio::test]
async fn xudp_destinationless_keep_uses_initial_target_after_explicit_override() {
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let manager = short_expiry_manager();
    let route_env = test_route_env_with_dispatch_counter(
        freedom_router(),
        Arc::clone(&manager),
        Arc::clone(&dispatch_count),
    );
    let target_a = bind_tagged_echo_udp(b'A').await;
    let target_b = bind_tagged_echo_udp(b'B').await;
    let destination_a = VlessDestination::Ip(target_a.ip(), target_a.port());
    let destination_b = VlessDestination::Ip(target_b.ip(), target_b.port());
    let global_id = [31, 32, 33, 34, 35, 36, 37, 38];
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client
        .write_all(&encode_mux_new_udp_xudp(
            40,
            &destination_a,
            &global_id,
            b"new-a",
        ))
        .await
        .expect("xudp new");
    assert_eq!(read_udp_response(&mut client).await.as_ref(), b"Anew-a");

    client
        .write_all(&encode_mux_keep_udp(40, &destination_b, b"override-b"))
        .await
        .expect("explicit destination keep");
    assert_eq!(
        read_udp_response(&mut client).await.as_ref(),
        b"Boverride-b"
    );

    client
        .write_all(&encode_mux_keep_data(40, b"default-a").expect("destination-less keep"))
        .await
        .expect("destination-less keep");
    assert_eq!(read_udp_response(&mut client).await.as_ref(), b"Adefault-a");
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    assert_eq!(manager.association_count().await, 1);

    drop(client);
    server_task.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn xudp_cross_parent_reattach_reuses_association() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env_a = test_route_env(Arc::clone(&router), Arc::clone(&manager), false);
    let route_env_b = test_route_env(router, Arc::clone(&manager), false);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let target = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    let global_id = [10, 10, 10, 10, 10, 10, 10, 10];
    let destination = VlessDestination::Ip(target.ip(), target.port());

    let (mut client_a, mut server_a) = duplex(8192);
    let server_a_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(
            &mut server_a,
            DnsEngine::shared(),
            None,
            Some(route_env_a),
        )
        .await
    });
    client_a
        .write_all(&encode_mux_new_udp_xudp(1, &destination, &global_id, b"a"))
        .await
        .expect("write a");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client_a))
            .await
            .expect("response timeout")
            .is_ok()
    );
    client_a.write_all(&encode_mux_end(1)).await.expect("end a");
    drop(client_a);
    let _ = server_a_task.await;

    assert_eq!(manager.association_count().await, 1);
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring)
    );

    let (mut client_b, mut server_b) = duplex(8192);
    let server_b_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(
            &mut server_b,
            DnsEngine::shared(),
            None,
            Some(route_env_b),
        )
        .await
    });
    client_b
        .write_all(&encode_mux_new_udp_xudp(2, &destination, &global_id, b"b"))
        .await
        .expect("write b");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client_b))
            .await
            .expect("response timeout b")
            .is_ok()
    );
    client_b
        .write_all(&encode_mux_keep_data(2, b"destination-less after reattach").unwrap())
        .await
        .expect("destination-less keep after reattach");
    assert_eq!(
        read_udp_response(&mut client_b).await.as_ref(),
        b"destination-less after reattach"
    );
    drop(client_b);
    let _ = server_b_task.await;
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring),
        "implicit parent shutdown detaches the reattached association"
    );
}

#[tokio::test]
async fn xudp_stale_parent_owner_cannot_detach_or_send_on_reused_mux_id() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind target");
    let destination = VlessDestination::Ip(
        socket.local_addr().expect("target addr").ip(),
        socket.local_addr().expect("target addr").port(),
    );
    let (observed_tx, mut observed_rx) = mpsc::channel(16);
    let target_task = tokio::spawn(async move {
        let mut packet = [0u8; 128];
        while let Ok((len, peer)) = socket.recv_from(&mut packet).await {
            let _ = observed_tx
                .send(Bytes::copy_from_slice(&packet[..len]))
                .await;
            let _ = socket.send_to(&packet[..len], peer).await;
        }
    });
    let global_id = [0xA7; 8];
    let (old_tx, _old_rx) = mpsc::channel(16);
    let (new_tx, _new_rx) = mpsc::channel(16);

    let (actions, accepted) = manager
        .handle_new_with_owner(
            global_id,
            7,
            700,
            destination.clone(),
            Bytes::from_static(b"old-parent-first"),
            &route_env,
            old_tx,
        )
        .await
        .expect("old parent New");
    assert!(accepted);
    assert!(actions.frames.is_empty());
    assert_eq!(
        observed_rx.recv().await.expect("first target packet"),
        Bytes::from_static(b"old-parent-first")
    );

    manager
        .handle_new_with_owner(
            global_id,
            7,
            701,
            destination,
            Bytes::from_static(b"new-parent-first"),
            &route_env,
            new_tx,
        )
        .await
        .expect("new parent New");
    assert_eq!(
        observed_rx.recv().await.expect("second target packet"),
        Bytes::from_static(b"new-parent-first")
    );

    manager.detach_owned(global_id, 700).await;
    assert_eq!(manager.status_of(global_id).await, Some(XudpStatus::Active));
    manager
        .handle_keep_owned(
            7,
            global_id,
            700,
            None,
            Bytes::from_static(b"stale-parent-keep"),
        )
        .await
        .expect("stale Keep is ignored");
    assert!(
        tokio::time::timeout(Duration::from_millis(40), observed_rx.recv())
            .await
            .is_err()
    );

    manager
        .handle_keep_owned(
            7,
            global_id,
            701,
            None,
            Bytes::from_static(b"new-parent-keep"),
        )
        .await
        .expect("current parent Keep");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), observed_rx.recv())
            .await
            .expect("new owner packet timeout")
            .expect("new owner packet"),
        Bytes::from_static(b"new-parent-keep")
    );

    target_task.abort();
}

#[tokio::test]
async fn xudp_reassociation_removes_old_parent_from_idle_session_count() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xF2; 8];
    let parent_a = XudpMuxSessions::with_manager(Arc::clone(&manager));
    let parent_b = XudpMuxSessions::with_manager(Arc::clone(&manager));
    let owner_a = XudpManager::new_attachment_id();
    let owner_b = XudpManager::new_attachment_id();
    let (parent_a_tx, _parent_a_rx) = mpsc::channel(16);
    let (parent_b_tx, _parent_b_rx) = mpsc::channel(16);

    parent_a
        .register(
            4,
            XudpParentAttachment {
                global_id,
                owner_id: owner_a,
            },
        )
        .await;
    manager
        .handle_new_with_owner(
            global_id,
            4,
            owner_a,
            destination.clone(),
            Bytes::from_static(b"parent-a"),
            &route_env,
            parent_a_tx,
        )
        .await
        .expect("parent A attachment");
    assert_eq!(parent_a.active_session_count().await, 1);

    parent_b
        .register(
            4,
            XudpParentAttachment {
                global_id,
                owner_id: owner_b,
            },
        )
        .await;
    manager
        .handle_new_with_owner(
            global_id,
            4,
            owner_b,
            destination,
            Bytes::from_static(b"parent-b"),
            &route_env,
            parent_b_tx,
        )
        .await
        .expect("parent B reassociation");

    assert_eq!(parent_a.active_session_count().await, 0);
    assert_eq!(parent_b.active_session_count().await, 1);
}

#[tokio::test]
async fn xudp_late_response_after_reattach_uses_current_parent_mux_id() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target.local_addr().expect("target addr");
    let destination = VlessDestination::Ip(target_addr.ip(), target_addr.port());
    let global_id = [0xF3; 8];
    let (old_tx, mut old_rx) = mpsc::channel(16);
    let (new_tx, mut new_rx) = mpsc::channel(16);

    manager
        .handle_new_with_owner(
            global_id,
            4,
            800,
            destination.clone(),
            Bytes::from_static(b"old-request"),
            &route_env,
            old_tx,
        )
        .await
        .expect("old parent New");
    let mut buffer = [0u8; 128];
    let (_, peer) = tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut buffer))
        .await
        .expect("old request timeout")
        .expect("old request");
    assert_eq!(&buffer[..11], b"old-request");
    target
        .send_to(b"queued-before-transfer", peer)
        .await
        .expect("queue old-parent response");
    let queued_old_response = tokio::time::timeout(Duration::from_secs(1), old_rx.recv())
        .await
        .expect("old-parent response queue timeout")
        .expect("old-parent response queued");
    let queued_event = queued_old_response
        .xudp_event
        .expect("response carries XUDP owner identity");
    assert_eq!(queued_event.owner_id, 800);

    manager
        .handle_new_with_owner(
            global_id,
            9,
            801,
            destination,
            Bytes::from_static(b"new-request"),
            &route_env,
            new_tx,
        )
        .await
        .expect("new parent reassociation");
    assert!(
        !manager
            .owns_attachment(queued_event.global_id, queued_event.owner_id)
            .await,
        "queued old-parent response fails the dequeue-time owner check"
    );
    let (_, new_peer) = tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut buffer))
        .await
        .expect("new request timeout")
        .expect("new request");
    assert_eq!(
        peer, new_peer,
        "reassociation retains the routed UDP socket"
    );
    assert_eq!(&buffer[..11], b"new-request");

    target
        .send_to(b"late-response", peer)
        .await
        .expect("late response");
    let actions = tokio::time::timeout(Duration::from_secs(1), new_rx.recv())
        .await
        .expect("new parent response timeout")
        .expect("new parent response");
    let raw = &actions.frames[0];
    let metadata_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let response =
        crate::mux::parser::parse_mux_frame(&raw[2..2 + metadata_len], &raw[2 + metadata_len..])
            .expect("decode response frame");
    assert_eq!(response.mux_id, 9);
    assert!(
        matches!(response.command, MuxCommand::Udp { packet, .. } if packet == b"late-response"[..])
    );
    let old_parent_end = tokio::time::timeout(Duration::from_secs(1), old_rx.recv())
        .await
        .expect("old parent End timeout")
        .expect("old parent End event");
    let raw = &old_parent_end.frames[0];
    let metadata_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let end = crate::mux::parser::parse_mux_frame(&raw[2..2 + metadata_len], &[])
        .expect("decode old parent End");
    assert_eq!(end.mux_id, 4);
    assert!(matches!(end.command, MuxCommand::Close { .. }));
    assert!(
        old_rx.try_recv().is_err(),
        "old parent gets no stale UDP response"
    );

    manager.detach_owned(global_id, 801).await;
    manager.force_expired_for_test(global_id).await;
    manager.sweep_expired_now().await;
}

#[tokio::test]
async fn xudp_parent_cancellation_detaches_and_expiry_releases_socket() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xB8; 8];
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp_xudp(
            12,
            &destination,
            &global_id,
            b"cancel-lifecycle",
        ))
        .await
        .expect("write XUDP New");
    assert_eq!(
        read_udp_response(&mut client).await.as_ref(),
        b"cancel-lifecycle"
    );
    let local_addr = manager
        .outbound_local_addr_for_test(global_id)
        .await
        .expect("association socket address");

    server_task.abort();
    assert!(server_task
        .await
        .expect_err("parent task cancelled")
        .is_cancelled());
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if manager.status_of(global_id).await == Some(XudpStatus::Expiring) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancellation detach timeout");

    manager.force_expired_for_test(global_id).await;
    manager.sweep_expired_now().await;
    assert_eq!(manager.association_count().await, 0);
    UdpSocket::bind(local_addr)
        .await
        .expect("final XUDP cleanup releases its outbound socket");
}

#[tokio::test]
async fn xudp_parent_eof_detaches_and_expiry_releases_socket() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_id = [0xDA; 8];
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });
    client
        .write_all(&encode_mux_new_udp_xudp(
            13,
            &destination,
            &global_id,
            b"eof-lifecycle",
        ))
        .await
        .expect("write XUDP New");
    assert_eq!(
        read_udp_response(&mut client).await.as_ref(),
        b"eof-lifecycle"
    );
    let local_addr = manager
        .outbound_local_addr_for_test(global_id)
        .await
        .expect("association socket address");

    drop(client);
    server_task
        .await
        .expect("parent task join")
        .expect("parent EOF");
    assert_eq!(
        manager.status_of(global_id).await,
        Some(XudpStatus::Expiring)
    );
    manager.force_expired_for_test(global_id).await;
    manager.sweep_expired_now().await;
    assert_eq!(manager.association_count().await, 0);
    UdpSocket::bind(local_addr)
        .await
        .expect("final XUDP cleanup releases its outbound socket");
}

#[tokio::test]
async fn xudp_reused_mux_id_detaches_previous_global_id() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let global_a = [17, 17, 17, 17, 17, 17, 17, 17];
    let global_b = [18, 18, 18, 18, 18, 18, 18, 18];
    let (mut client, mut server) = duplex(8192);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client
        .write_all(&encode_mux_new_udp_xudp(17, &destination, &global_a, b"a"))
        .await
        .expect("first new");
    read_mux_frame(&mut client).await.expect("first response");
    client
        .write_all(&encode_mux_new_udp_xudp(17, &destination, &global_b, b"b"))
        .await
        .expect("replacement new");
    read_mux_frame(&mut client)
        .await
        .expect("replacement response");

    assert_eq!(
        manager.status_of(global_a).await,
        Some(XudpStatus::Expiring)
    );
    assert_eq!(manager.status_of(global_b).await, Some(XudpStatus::Active));

    drop(client);
    server_task.await.expect("join").expect("mux relay");
}

#[tokio::test]
async fn xudp_initializing_collision_does_not_duplicate_association() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [3, 3, 3, 3, 3, 3, 3, 3];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"a"),
            &route_env,
            udp_tx.clone(),
        )
        .await
        .expect("first new");
    manager
        .force_status_for_test(global_id, XudpStatus::Initializing)
        .await;
    manager
        .handle_new(
            global_id,
            2,
            destination,
            Bytes::from_static(b"b"),
            &route_env,
            udp_tx,
        )
        .await
        .expect("collision new");
    assert_eq!(manager.association_count().await, 1);
}

#[test]
fn vision_mux_tcp_rejection_via_handle_mux_tcp_command() {
    block_on(async {
        let (downlink_tx, _downlink_rx) = tcp::MuxTcpSubstreams::downlink_channel();
        let mut active = tcp::MuxTcpSubstreams::new(downlink_tx);
        let frame = parse_test_tcp_frame();
        let route_env = test_route_env(freedom_router(), short_expiry_manager(), true);
        match tcp::handle_mux_tcp_command(&mut active, frame, Some(&route_env)).await {
            Err(err) => assert!(err.to_string().contains("vision mux accepts only udp")),
            Ok(_) => panic!("vision mux tcp child should be rejected"),
        }
    });
}

fn parse_test_tcp_frame() -> crate::mux::frame::MuxFrame {
    let destination = VlessDestination::Domain("example.com".to_string(), 443);
    let raw = encode_mux_new_tcp(1, &destination, b"hi");
    let metadata_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    crate::mux::parser::parse_mux_frame(&raw[2..2 + metadata_len], &raw[2 + metadata_len..])
        .expect("parse tcp frame")
}

#[tokio::test]
async fn xudp_broken_association_recreate_dispatches_twice() {
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env_with_dispatch_counter(
        router,
        Arc::clone(&manager),
        Arc::clone(&dispatch_count),
    );
    let target = bind_echo_udp().await;
    let global_id = [11, 11, 11, 11, 11, 11, 11, 11];
    let destination = VlessDestination::Ip(target.ip(), target.port());

    let (udp_tx_a, _udp_rx_a) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            1,
            destination.clone(),
            Bytes::from_static(b"first"),
            &route_env,
            udp_tx_a,
        )
        .await
        .expect("initial new");
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

    let (udp_tx_b, _udp_rx_b) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            2,
            destination.clone(),
            Bytes::from_static(b"reattach"),
            &route_env,
            udp_tx_b,
        )
        .await
        .expect("healthy reattach");
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

    manager.break_uplink_for_test(global_id).await;

    let (udp_tx_c, mut udp_rx_c) = mpsc::channel(64);
    manager
        .handle_new(
            global_id,
            3,
            destination,
            Bytes::from_static(b"after-break"),
            &route_env,
            udp_tx_c,
        )
        .await
        .expect("broken reattach");
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);
    assert_eq!(manager.association_count().await, 1);

    assert!(
        tokio::time::timeout(Duration::from_secs(1), udp_rx_c.recv())
            .await
            .ok()
            .flatten()
            .is_some(),
        "replacement association emits downstream response on new attachment"
    );
}

#[tokio::test]
async fn xudp_keep_send_failure_expires_only_its_association() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let failed_id = [0xD6; 8];
    let healthy_id = [0xD7; 8];
    let (failed_tx, _failed_rx) = mpsc::channel(16);
    let (healthy_tx, _healthy_rx) = mpsc::channel(16);
    manager
        .handle_new_with_owner(
            failed_id,
            1,
            601,
            destination.clone(),
            Bytes::from_static(b"failed-seed"),
            &route_env,
            failed_tx,
        )
        .await
        .expect("failed association seed");
    manager
        .handle_new_with_owner(
            healthy_id,
            2,
            602,
            destination,
            Bytes::from_static(b"healthy-seed"),
            &route_env,
            healthy_tx,
        )
        .await
        .expect("healthy association seed");

    manager.break_uplink_for_test(failed_id).await;
    manager
        .handle_keep_owned(
            1,
            failed_id,
            601,
            None,
            Bytes::from_static(b"fails-on-keep"),
        )
        .await
        .expect("failed association Keep is session-local");

    assert_eq!(
        manager.status_of(failed_id).await,
        Some(XudpStatus::Expiring)
    );
    assert_eq!(
        manager.status_of(healthy_id).await,
        Some(XudpStatus::Active)
    );
    assert!(!manager.owns_attachment(failed_id, 601).await);
    assert!(manager.owns_attachment(healthy_id, 602).await);
}

#[tokio::test]
async fn xudp_domain_initial_destination_routes_and_reuses_association() {
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env_with_dispatch_counter(
        router,
        Arc::clone(&manager),
        Arc::clone(&dispatch_count),
    );
    let target = bind_echo_udp().await;
    let global_id = [12, 12, 12, 12, 12, 12, 12, 12];
    let destination = VlessDestination::Domain("127.0.0.1".to_string(), target.port());

    let route_ctx = route_context_from_vless(
        &route_env.inbound_tag,
        &route_env.auth,
        &destination,
        b"probe",
        &route_env.socket_meta,
        false,
        NetworkKind::Udp,
    );
    assert_eq!(route_ctx.network, NetworkKind::Udp);
    assert_eq!(route_ctx.target_domain, "127.0.0.1");

    let (mut client_io, mut server_io) = duplex(8192);
    let server = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server_io, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client_io
        .write_all(&encode_mux_new_udp_xudp(
            20,
            &destination,
            &global_id,
            b"domain-probe",
        ))
        .await
        .expect("write domain xudp new");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client_io))
            .await
            .expect("response timeout")
            .is_ok()
    );
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);
    assert_eq!(manager.association_count().await, 1);

    client_io
        .write_all(&encode_mux_keep_udp(20, &destination, b"second"))
        .await
        .expect("write keep");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), read_mux_frame(&mut client_io))
            .await
            .expect("keep response timeout")
            .is_ok()
    );
    assert_eq!(
        dispatch_count.load(Ordering::SeqCst),
        1,
        "keep reuse must not re-dispatch"
    );

    drop(client_io);
    let _ = server.await;
}

#[test]
fn xudp_packet_size_semantics_document_upstream_client_and_server_bounds() {
    assert_eq!(XUDP_MAX_PACKET_LEN, 8192);
    assert_eq!(XUDP_UPSTREAM_CLIENT_MAX_PAYLOAD, 7526);
}

#[tokio::test]
async fn xudp_server_accepts_packet_at_server_capacity() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [13, 13, 13, 13, 13, 13, 13, 13];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let payload = Bytes::from(vec![0xAB; XUDP_MAX_PACKET_LEN]);
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    manager
        .handle_new(global_id, 21, destination, payload, &route_env, udp_tx)
        .await
        .expect("max-size packet accepted");
}

#[tokio::test]
async fn xudp_server_rejects_packet_larger_than_server_capacity() {
    let manager = short_expiry_manager();
    let router = freedom_router();
    let route_env = test_route_env(router, Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [14, 14, 14, 14, 14, 14, 14, 14];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let payload = Bytes::from(vec![0u8; XUDP_MAX_PACKET_LEN + 1]);
    let (udp_tx, _udp_rx) = mpsc::channel(64);
    let result = manager
        .handle_new(global_id, 22, destination, payload, &route_env, udp_tx)
        .await;
    match result {
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput),
        Ok(_) => panic!("oversize packet rejected"),
    }
}

#[test]
fn xudp_recv_buffer_capacity_stabilizes_after_mixed_packet_sizes() {
    use bytes::BytesMut;

    let sizes = [47usize, 102, 8192, 47, 8192, 60];
    let mut recv_buf = BytesMut::with_capacity(512);
    let mut capacities = Vec::new();
    for &size in &sizes {
        recv_buf.clear();
        recv_buf.resize(XUDP_MAX_PACKET_LEN, 0);
        for (idx, byte) in recv_buf[..size].iter_mut().enumerate() {
            *byte = (idx & 0xFF) as u8;
        }
        let payload = recv_buf.split_to(size).freeze();
        capacities.push(recv_buf.capacity());
        assert_eq!(payload.len(), size);
        drop(payload);
    }
    assert!(capacities
        .iter()
        .all(|capacity| *capacity <= XUDP_MAX_PACKET_LEN));
    assert!(*capacities.last().expect("last capacity") <= XUDP_MAX_PACKET_LEN);
    assert!(
        capacities
            .windows(2)
            .all(|pair| pair[1] <= XUDP_MAX_PACKET_LEN),
        "recv buffer capacity grew without bound: {capacities:?}"
    );
}

#[tokio::test]
async fn xudp_loopback_stress_completes_without_hang() {
    let manager = short_expiry_manager();
    let route_env = test_route_env(freedom_router(), Arc::clone(&manager), false);
    let target = bind_echo_udp().await;
    let global_id = [55, 55, 55, 55, 55, 55, 55, 55];
    let destination = VlessDestination::Ip(target.ip(), target.port());
    let (mut client, mut server) = duplex(65536);
    let server_task = tokio::spawn(async move {
        handle_mux_cool_inbound_with_env(&mut server, DnsEngine::shared(), None, Some(route_env))
            .await
    });

    client
        .write_all(&encode_mux_new_udp_xudp(
            70,
            &destination,
            &global_id,
            b"seed",
        ))
        .await
        .expect("xudp new");
    let _ = tokio::time::timeout(Duration::from_secs(2), read_udp_response(&mut client))
        .await
        .expect("seed response timeout");

    const PACKETS: usize = 100;
    for i in 0..PACKETS {
        let payload = vec![(i & 0xFF) as u8; 47 + (i % 20)];
        client
            .write_all(&encode_mux_keep_data(70, &payload).expect("keep"))
            .await
            .expect("write keep");
        let echoed = tokio::time::timeout(Duration::from_secs(2), read_udp_response(&mut client))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for xudp echo packet {i}"));
        assert_eq!(echoed.len(), payload.len());
    }

    drop(client);
    server_task.await.expect("join").expect("mux relay");
}
