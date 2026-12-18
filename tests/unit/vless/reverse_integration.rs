use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::mux::{encode_mux_end, encode_mux_keep_data, read_mux_frame, MuxCommand, MuxStatus};
use crate::reality::tls13::{
    tls13_cipher_suite, RealityTls13ApplicationStream, Tls13RecordDecryptor, Tls13RecordEncryptor,
    Tls13TrafficKeys, TLS_AES_128_GCM_SHA256,
};
use crate::routing::{RouteSocketMeta, RuntimeRouter};
use crate::runtime::{RuntimeOutboundManager, VlessInboundAuthContext};
use crate::stats::{
    inbound_traffic_downlink, inbound_traffic_uplink, outbound_traffic_downlink,
    outbound_traffic_uplink, user_online, GetStatError, StatsRegistry, StatsState,
};
use crate::transport::{run_inbound_transport, AcceptedTransport, VlessHandler};
use crate::vless::config::VlessClient;
use crate::vless::handle_vless_tcp_inbound;
use crate::vless::handle_vless_tcp_inbound_with_auth_context;
use crate::vless::reverse::{register_rvs_parent, ReverseRegistry, ReverseRegistryConfig};
use crate::vless::user_manager::VlessUserManager;
use crate::vless::vision::encode_vision_flow_addons_protobuf;

const FORWARD_USER: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

const REVERSE_USER: [u8; 16] = [
    0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
];

fn tls_keys(seed: u8) -> (Tls13RecordEncryptor, Tls13RecordDecryptor) {
    let suite = tls13_cipher_suite(TLS_AES_128_GCM_SHA256).expect("suite");
    let keys = Tls13TrafficKeys {
        key: (seed..seed + 16).collect(),
        iv: (0x01..0x0d).collect(),
    };
    (
        Tls13RecordEncryptor::new(suite, keys.clone()).expect("enc"),
        Tls13RecordDecryptor::new(suite, keys).expect("dec"),
    )
}

fn build_vless_rvs_request(user_id: &[u8; 16], addons: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    buf.extend_from_slice(user_id);
    buf.push(addons.len() as u8);
    buf.extend_from_slice(addons);
    buf.push(0x04);
    buf.extend_from_slice(tail);
    buf
}

fn build_vless_tcp_request(user_id: &[u8; 16], port: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    buf.extend_from_slice(user_id);
    buf.push(0);
    buf.push(0x01);
    buf.extend_from_slice(&port.to_be_bytes());
    buf.extend_from_slice(&[0x01, 127, 0, 0, 1]);
    buf.extend_from_slice(payload);
    buf
}

async fn spawn_echo_mux_bridge(response: Vec<u8>) -> tokio::io::DuplexStream {
    let (client_side, mut server_side) = duplex(65536);
    tokio::spawn(async move {
        while let Ok(frame) = read_mux_frame(&mut server_side).await {
            if frame.status == MuxStatus::New {
                let session_id = frame.id();
                if let MuxCommand::Tcp {
                    initial_payload, ..
                } = frame.command
                {
                    if initial_payload.is_empty() {
                        continue;
                    }
                    let keep = encode_mux_keep_data(session_id, &response).expect("keep");
                    server_side.write_all(&keep).await.ok();
                    let end = encode_mux_end(session_id);
                    server_side.write_all(&end).await.ok();
                }
            }
            if frame.status == MuxStatus::End {
                break;
            }
        }
    });
    client_side
}

async fn wait_for_reverse_worker(registry: &ReverseRegistry, tag: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while registry.worker_count_for_tag(tag).await == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "reverse worker never registered for tag {tag}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn test_stats_state(inbound_tag: &str) -> StatsState {
    let xray: crate::config::XrayConfig = serde_json::from_str(
        r#"{
            "stats": {},
            "policy": {
                "levels": {
                    "0": {
                        "statsUserUplink": true,
                        "statsUserDownlink": true,
                        "statsUserOnline": true
                    }
                },
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            }
        }"#,
    )
    .expect("parse config");
    StatsState::from_xray_config_with_registry(
        &xray,
        Arc::new(StatsRegistry::new()),
        inbound_tag.to_string(),
    )
}

fn forward_users() -> VlessUserManager {
    VlessUserManager::new(
        "inbound",
        vec![VlessClient {
            id: uuid::Uuid::from_bytes(FORWARD_USER),
            email: Some("forward@test".to_string()),
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: None,
        }],
    )
}

fn forward_auth() -> VlessInboundAuthContext {
    VlessInboundAuthContext::from_single_manager(Arc::new(forward_users()), None)
}

fn reverse_vision_auth() -> VlessInboundAuthContext {
    VlessInboundAuthContext::from_single_manager(
        Arc::new(VlessUserManager::new(
            "inbound",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(REVERSE_USER),
                email: Some("reverse@test".to_string()),
                flow: Some("xtls-rprx-vision".to_string()),
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: Some("rvs-out".to_string()),
            }],
        )),
        None,
    )
}

async fn run_reality_accepted_vless(
    auth: VlessInboundAuthContext,
    router: Option<Arc<RuntimeRouter>>,
    vless_request: Vec<u8>,
) -> std::io::Result<()> {
    let handler =
        VlessHandler::new_with_auth_context(auth, None, RouteSocketMeta::default(), router, None);
    let (client_io, server_io) = duplex(64 * 1024);
    let (mut client_encryptor, _) = tls_keys(0x10);
    let encrypted = client_encryptor
        .encrypt_application_data(&vless_request)
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    tokio::spawn(async move {
        let mut client_io = client_io;
        let _ = client_io.write_all(&encrypted).await;
        let mut buf = [0u8; 4096];
        let _ = client_io.read(&mut buf).await;
    });
    let (_, server_decryptor) = tls_keys(0x10);
    let (server_encryptor, _) = tls_keys(0x20);
    let app_stream =
        RealityTls13ApplicationStream::new(server_io, server_decryptor, server_encryptor);
    run_inbound_transport(AcceptedTransport::RawTcp, app_stream, &handler).await
}

#[tokio::test]
async fn reality_accepted_forward_rvs_rejected_without_fallback_dest() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fallback");
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            let _ = hit_tx.send(());
        }
    });
    let request = build_vless_rvs_request(&FORWARD_USER, &[], &[]);
    let err = run_reality_accepted_vless(forward_auth(), None, request)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    assert!(
        tokio::time::timeout(Duration::from_millis(200), hit_rx)
            .await
            .is_err(),
        "fallback dest must not be contacted after REALITY accept"
    );
}

#[tokio::test]
async fn reality_accepted_malformed_vless_request_fails_without_fallback_dest() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fallback");
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if listener.accept().await.is_ok() {
            let _ = hit_tx.send(());
        }
    });

    let mut request = build_vless_tcp_request(&FORWARD_USER, 443, &[]);
    request[0] = 1;
    let err = run_reality_accepted_vless(forward_auth(), None, request)
        .await
        .expect_err("malformed VLESS request must fail after REALITY acceptance");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err
        .to_string()
        .contains("unsupported vless request version"));

    assert!(
        tokio::time::timeout(Duration::from_millis(200), hit_rx)
            .await
            .is_err(),
        "fallback dest must not be contacted after REALITY accept"
    );
}

#[tokio::test]
async fn reverse_child_relay_records_exact_application_byte_counts() {
    let request_len = 1234usize;
    let response_len = 4321usize;
    let request = vec![0x11u8; request_len];
    let response = vec![0x22u8; response_len];

    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let bridge = spawn_echo_mux_bridge(response).await;
    let _registration = register_rvs_parent(&registry, &outbound, "rvs-out", bridge)
        .await
        .expect("register");

    let router = RuntimeRouter::new(None, outbound, crate::dns::DnsEngine::shared(), false, None)
        .expect("router");
    let stats_state = test_stats_state("inbound");
    let users = forward_users();

    let (client_io, server_io) = duplex(65536);
    let vless_body = build_vless_tcp_request(&FORWARD_USER, 443, &request);
    let client = tokio::spawn(async move {
        let mut client_io = client_io;
        client_io.write_all(&vless_body).await.expect("write");
        client_io.shutdown().await.expect("half-close write");
        let mut buf = vec![0u8; response_len + 8];
        let mut total = 0usize;
        while total < response_len {
            let n = client_io.read(&mut buf[total..]).await.expect("read");
            if n == 0 {
                break;
            }
            total += n;
        }
        drop(client_io);
    });

    handle_vless_tcp_inbound(server_io, &users, Some(&stats_state), None, Some(&router))
        .await
        .expect("relay");

    client.await.expect("client");

    // The test calls the post-transport handler directly, so the accepted
    // physical connection wrapper is intentionally absent. Reverse user
    // accounting remains at its dispatcher boundary.
    assert_eq!(
        stats_state
            .registry
            .get("user>>>forward@test>>>traffic>>>uplink", false)
            .expect("user uplink"),
        request_len as i64
    );
    assert_eq!(
        stats_state
            .registry
            .get("user>>>forward@test>>>traffic>>>downlink", false)
            .expect("user downlink"),
        response_len as i64
    );
    assert_eq!(
        stats_state
            .registry
            .get(&inbound_traffic_uplink("inbound"), false)
            .expect("inbound uplink"),
        0
    );
    assert_eq!(
        stats_state
            .registry
            .get(&inbound_traffic_downlink("inbound"), false)
            .expect("inbound downlink"),
        0
    );
    assert_eq!(
        stats_state
            .registry
            .get(&outbound_traffic_uplink("rvs-out"), false)
            .expect("Reverse outbound uplink"),
        request_len as i64,
        "Reverse outbound accounting includes the NEW frame initial payload"
    );
    assert_eq!(
        stats_state
            .registry
            .get(&outbound_traffic_downlink("rvs-out"), false)
            .expect("Reverse outbound downlink"),
        response_len as i64,
        "Reverse outbound downlink counts application payload once"
    );
}

#[tokio::test]
async fn reverse_parent_counts_initial_mux_bytes_and_tracks_online_lifecycle() {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    let router = RuntimeRouter::new(
        None,
        Arc::clone(&outbound),
        crate::dns::DnsEngine::shared(),
        false,
        None,
    )
    .expect("router");
    let stats_state = test_stats_state("reverse-in");
    let user_email = "reverse-parent@test";
    let users = Arc::new(VlessUserManager::new(
        "reverse-in",
        vec![VlessClient {
            id: uuid::Uuid::from_bytes(REVERSE_USER),
            email: Some(user_email.to_string()),
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: Some("reverse-parent-out".to_string()),
        }],
    ));
    let auth = VlessInboundAuthContext::from_single_manager(
        Arc::clone(&users),
        Some(Arc::new(stats_state.clone())),
    );
    let source_ip = "192.0.2.10".parse().unwrap();
    let socket_meta = RouteSocketMeta {
        source_ip: Some(source_ip),
        ..Default::default()
    };

    let initial_mux = encode_mux_keep_data(1, &[0x10, 0x01]).expect("control keep frame");
    let request = build_vless_rvs_request(&REVERSE_USER, &[], &initial_mux);
    let (client_io, server_io) = duplex(65536);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let client = tokio::spawn(async move {
        let mut client_io = client_io;
        client_io
            .write_all(&request)
            .await
            .expect("write RVS request");
        let mut response = [0u8; 2];
        client_io
            .read_exact(&mut response)
            .await
            .expect("read VLESS response");
        assert_eq!(response, [0, 0]);
        let _ = release_rx.await;
        client_io.shutdown().await.expect("close parent uplink");
    });
    let inbound = tokio::spawn(async move {
        handle_vless_tcp_inbound_with_auth_context(server_io, &auth, &socket_meta, Some(&router))
            .await
    });

    wait_for_reverse_worker(&registry, "reverse-parent-out").await;
    let uplink_name = "user>>>reverse-parent@test>>>traffic>>>uplink";
    tokio::time::timeout(Duration::from_secs(2), async {
        while stats_state.registry.get(uplink_name, false).unwrap_or(0) != initial_mux.len() as i64
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the coalesced initial Mux frame is counted once");
    assert_eq!(
        stats_state.registry.get(uplink_name, false).unwrap(),
        initial_mux.len() as i64,
        "Reverse parent user accounting includes Mux framing"
    );
    assert_eq!(
        stats_state
            .registry
            .get_online_map(&user_online(user_email))
            .expect("online map")
            .count(),
        1,
        "parent registration retains the authenticated source IP"
    );

    release_tx.send(()).expect("release client");
    client.await.expect("client task");
    tokio::time::timeout(Duration::from_secs(5), inbound)
        .await
        .expect("Reverse parent cleanup is bounded")
        .expect("inbound task")
        .expect("inbound relay");
    assert_eq!(
        stats_state
            .registry
            .get_online_map(&user_online(user_email))
            .expect("online map remains queryable")
            .count(),
        0,
        "parent disconnect releases online membership"
    );
}

#[tokio::test]
async fn reverse_vision_rvs_registers_parent_without_direct_bypass() {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let addons = encode_vision_flow_addons_protobuf();
    let request = build_vless_rvs_request(&REVERSE_USER, &addons, &[]);

    let (client_io, server_io) = duplex(65536);
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut client_io = client_io;
        client_io.write_all(&request).await.ok();
        let mut hdr = [0u8; 2];
        let _ = client_io.read_exact(&mut hdr).await;
        let _ = hold_rx.await;
    });

    let router = RuntimeRouter::new(None, outbound, crate::dns::DnsEngine::shared(), false, None)
        .expect("router");
    let handle = tokio::spawn(async move {
        handle_vless_tcp_inbound_with_auth_context(
            server_io,
            &reverse_vision_auth(),
            &RouteSocketMeta::default(),
            Some(&router),
        )
        .await
    });
    wait_for_reverse_worker(&registry, "rvs-out").await;
    drop(hold_tx);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("vision rvs relay timed out")
        .expect("vision rvs task")
        .expect("vision rvs relay");
}

#[tokio::test]
async fn dynamic_reverse_user_removal_blocks_new_parent_keeps_until_drop() {
    let users = Arc::new(VlessUserManager::new(
        "inbound",
        vec![VlessClient {
            id: uuid::Uuid::from_bytes(REVERSE_USER),
            email: Some("reverse@test".to_string()),
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: Some("rvs-out".to_string()),
        }],
    ));
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let (parent_client, _parent_server) = duplex(8192);
    let registration = registry
        .register_parent(registry.config(), &outbound, "rvs-out", parent_client)
        .await
        .expect("register parent");
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 1);

    users
        .remove_user_by_email("reverse@test")
        .expect("remove user");

    let (vless_client, vless_server) = duplex(8192);
    let request = build_vless_rvs_request(&REVERSE_USER, &[], &[]);
    tokio::spawn(async move {
        let mut vless_client = vless_client;
        vless_client.write_all(&request).await.ok();
    });

    let err = handle_vless_tcp_inbound_with_auth_context(
        vless_server,
        &VlessInboundAuthContext::from_single_manager(Arc::clone(&users), None),
        &RouteSocketMeta::default(),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 1);

    drop(registration);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 0);
}

#[tokio::test]
async fn failed_reverse_child_setup_does_not_record_traffic() {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let stats_state = test_stats_state("inbound");
    let router = RuntimeRouter::new(None, outbound, crate::dns::DnsEngine::shared(), false, None)
        .expect("router");
    let users = forward_users();

    let request = vec![0x33u8; 500];
    let (client_io, server_io) = duplex(8192);
    tokio::spawn(async move {
        let mut client_io = client_io;
        client_io
            .write_all(&build_vless_tcp_request(&FORWARD_USER, 443, &request))
            .await
            .ok();
    });

    let _ =
        handle_vless_tcp_inbound(server_io, &users, Some(&stats_state), None, Some(&router)).await;

    match stats_state
        .registry
        .get(&inbound_traffic_uplink("inbound"), false)
    {
        Err(GetStatError::NotFound) | Ok(0) => {}
        Ok(bytes) => panic!("failed child setup must not record uplink bytes, got {bytes}"),
    }
}

#[tokio::test]
async fn reverse_child_half_close_through_mux_dispatch() {
    let request = b"HALF-CLOSE-REQ";
    let response = b"HALF-CLOSE-RESP";

    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let bridge = spawn_echo_mux_bridge(response.to_vec()).await;
    let _registration = register_rvs_parent(&registry, &outbound, "rvs-out", bridge)
        .await
        .expect("register");

    let destination = crate::vless::protocol::VlessDestination::Ip(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        443,
    );
    let mut child = registry
        .dispatch_tcp("rvs-out", &destination, request)
        .await
        .expect("open reverse child");

    child.shutdown().await.expect("half-close write");

    let mut buf = vec![0u8; response.len()];
    child.read_exact(&mut buf).await.expect("read response");
    assert_eq!(buf, response);
    drop(child);
}

#[tokio::test]
async fn reverse_endpoint_removal_blocks_new_dispatch_and_clears_workers() {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let bridge = spawn_echo_mux_bridge(b"removed".to_vec()).await;
    let registration = register_rvs_parent(&registry, &outbound, "rvs-out", bridge)
        .await
        .expect("register");
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 1);

    registry.remove_user_outbound(&outbound, "rvs-out").await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 0);

    let destination = crate::vless::protocol::VlessDestination::Ip(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        443,
    );
    let err = match registry
        .dispatch_tcp("rvs-out", &destination, b"late")
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("dispatch after endpoint removal must fail"),
    };
    assert_eq!(err.kind(), ErrorKind::NotFound);

    drop(registration);
}

#[tokio::test]
async fn reverse_parent_shutdown_releases_registry_after_active_child() {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");

    let response = b"shutdown-resp".to_vec();
    let bridge = spawn_echo_mux_bridge(response.clone()).await;
    let registration = register_rvs_parent(&registry, &outbound, "rvs-out", bridge)
        .await
        .expect("register");

    let destination = crate::vless::protocol::VlessDestination::Ip(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        443,
    );
    let child = registry
        .dispatch_tcp("rvs-out", &destination, b"shutdown-req")
        .await
        .expect("open child");

    drop(registration);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(registry.worker_count_for_tag("rvs-out").await, 0);

    let err = match registry
        .dispatch_tcp("rvs-out", &destination, b"after-shutdown")
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("new dispatch after parent shutdown must fail"),
    };
    assert_eq!(err.kind(), ErrorKind::NotFound);
    drop(child);
}
