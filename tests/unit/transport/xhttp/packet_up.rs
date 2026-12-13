use super::*;
use std::thread;
use std::time::Duration as StdDuration;
use tokio::io::AsyncReadExt;

fn test_limits() -> PacketUpLimits {
    PacketUpLimits {
        max_each_post_bytes: 1_000_000,
        max_buffered_posts: 30,
    }
}

async fn take_reader_from_launch(launch: PacketUpBridgeLaunch) -> PacketUpSessionInputReader {
    launch.reader
}

#[tokio::test]
async fn packet_up_bridge_uses_get_peer_for_get_first_and_upload_first() {
    let get_peer: RouteSocketMeta = RouteSocketMeta {
        source_ip: Some("192.0.2.10".parse().unwrap()),
        source_port: 41001,
        ..Default::default()
    };
    let upload_peer = RouteSocketMeta {
        source_ip: Some("192.0.2.20".parse().unwrap()),
        source_port: 42002,
        ..Default::default()
    };

    let get_first = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _download = get_first
        .bind_download_attachment_with_socket_meta("peer-get-first", get_peer.clone())
        .expect("GET attachment");
    assert!(get_first
        .bind_download_attachment_with_socket_meta("peer-get-first", upload_peer.clone())
        .is_err());
    let mut upload = get_first
        .begin_upload_packet("peer-get-first", Some(0), test_limits())
        .expect("upload attachment");
    let launch = get_first
        .append_upload_chunk(&mut upload, Bytes::from_static(b"x"))
        .expect("upload chunk")
        .expect("bridge launch");
    let selected = wait_for_download_peer(launch.download_peer, std::time::Duration::from_secs(1))
        .await
        .expect("GET peer available before dispatch");
    assert_eq!(selected.source_ip, get_peer.source_ip);
    assert_eq!(selected.source_port, get_peer.source_port);
    get_first.close_session("peer-get-first", "test_complete");

    let upload_first = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let mut upload = upload_first
        .begin_upload_packet("peer-upload-first", Some(0), test_limits())
        .expect("upload attachment");
    let launch = upload_first
        .append_upload_chunk(&mut upload, Bytes::from_static(b"x"))
        .expect("upload chunk")
        .expect("bridge launch");
    let waiter = tokio::spawn(wait_for_download_peer(
        launch.download_peer,
        std::time::Duration::from_secs(1),
    ));
    tokio::task::yield_now().await;
    let _download = upload_first
        .bind_download_attachment_with_socket_meta("peer-upload-first", get_peer.clone())
        .expect("GET attachment after upload");
    let selected = waiter.await.unwrap().expect("GET peer wakes bridge");
    assert_eq!(selected.source_ip, get_peer.source_ip);
    assert_eq!(selected.source_port, get_peer.source_port);
    let route_config = crate::config::xray::raw::RoutingConfig {
        rules: vec![crate::config::xray::raw::RoutingRuleObject {
            rule_type: Some("field".to_string()),
            outbound_tag: Some("get-peer".to_string()),
            extra: std::collections::BTreeMap::from([
                ("sourceIP".to_string(), serde_json::json!(["192.0.2.10/32"])),
                ("sourcePort".to_string(), serde_json::json!("41001")),
            ]),
            ..Default::default()
        }],
        ..Default::default()
    };
    let outbounds = crate::runtime::RuntimeOutboundManager::new();
    for tag in ["default", "get-peer"] {
        outbounds
            .register_startup_outbound(&crate::config::xray::raw::OutboundObject {
                tag: Some(tag.to_string()),
                protocol: Some("freedom".to_string()),
                extra: Default::default(),
            })
            .expect("outbound registration");
    }
    let router = crate::routing::RuntimeRouter::new(
        Some(&route_config),
        outbounds,
        std::sync::Arc::new(crate::dns::DnsEngine::with_mux_defaults()),
        false,
        None,
    )
    .expect("runtime router");
    let auth = crate::vless::user_manager::VlessAuthenticatedClient {
        id: uuid::Uuid::nil(),
        email: Some("split-peer@example.test".to_string()),
        flow: None,
        level: Some(0),
        testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
        inbound_tag: "peer-test".to_string(),
        reverse_tag: None,
    };
    let route_context = crate::routing::route_context_from_vless(
        "peer-test",
        &auth,
        &crate::vless::protocol::VlessDestination::Ip("198.51.100.20".parse().unwrap(), 443),
        &[],
        &selected,
        false,
        crate::routing::NetworkKind::Tcp,
    );
    let decision = router
        .pick_route_with_default(route_context)
        .await
        .expect("GET source-address route");
    assert_eq!(decision.outbound_tag, "get-peer");
    let upload_route_context = crate::routing::route_context_from_vless(
        "peer-test",
        &auth,
        &crate::vless::protocol::VlessDestination::Ip("198.51.100.20".parse().unwrap(), 443),
        &[],
        &upload_peer,
        false,
        crate::routing::NetworkKind::Tcp,
    );
    let old_upload_context_decision = router
        .pick_route_with_default(upload_route_context)
        .await
        .expect("upload-leg source-address route");
    assert_eq!(old_upload_context_decision.outbound_tag, "default");
    let same_ip_different_port = RouteSocketMeta {
        source_ip: get_peer.source_ip,
        source_port: upload_peer.source_port,
        ..Default::default()
    };
    let same_ip_context = crate::routing::route_context_from_vless(
        "peer-test",
        &auth,
        &crate::vless::protocol::VlessDestination::Ip("198.51.100.20".parse().unwrap(), 443),
        &[],
        &same_ip_different_port,
        false,
        crate::routing::NetworkKind::Tcp,
    );
    assert_eq!(
        router
            .pick_route_with_default(same_ip_context)
            .await
            .expect("source-port-only route check")
            .outbound_tag,
        "default"
    );

    let registry = std::sync::Arc::new(crate::stats::StatsRegistry::new());
    let online_stats = crate::stats::StatsSession::new(
        std::sync::Arc::clone(&registry),
        crate::stats::StatsPolicy {
            user_online: true,
            ..crate::stats::StatsPolicy::disabled()
        },
        None,
        "peer-test".to_string(),
        "get-peer".to_string(),
        auth.email.clone(),
        auth.level,
        selected.source_ip,
    );
    let online_guard = online_stats
        .begin_session()
        .expect("online source tracking");
    let online_map = registry
        .get_online_map(&crate::stats::user_online("split-peer@example.test"))
        .expect("user online map");
    assert_eq!(online_map.count(), 1);
    let mut online_ips = Vec::new();
    online_map.for_each(|ip, _| {
        online_ips.push(ip.to_string());
        true
    });
    assert_eq!(online_ips, vec!["192.0.2.10"]);
    drop(online_guard);
    assert_eq!(online_map.count(), 0);
    upload_first.close_session("peer-upload-first", "test_complete");
}

#[tokio::test(start_paused = true)]
async fn packet_up_bridge_peer_wait_expires_without_get_attachment() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let mut upload = manager
        .begin_upload_packet("abandoned-upload", Some(0), test_limits())
        .expect("upload attachment");
    let launch = manager
        .append_upload_chunk(&mut upload, Bytes::from_static(b"x"))
        .expect("upload chunk")
        .expect("bridge launch");
    let waiter = tokio::spawn(wait_for_download_peer(
        launch.download_peer,
        std::time::Duration::from_secs(5),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    assert!(waiter.await.unwrap().is_none());
    manager.close_session_if_current(&launch.session_id, &launch.runtime, "test_abandoned_upload");
    assert_eq!(manager.meta_session_count(), 0);
}

#[tokio::test]
async fn packet_up_dispatch_uses_get_peer_for_route_and_online_tracking() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const USER_ID: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let payload = b"get-peer-route";
    let get_peer = RouteSocketMeta {
        source_ip: Some("192.0.2.10".parse().unwrap()),
        source_port: 41001,
        ..Default::default()
    };
    let upload_peer = RouteSocketMeta {
        source_ip: Some("192.0.2.20".parse().unwrap()),
        source_port: 42002,
        ..Default::default()
    };

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let (target_received_tx, target_received_rx) = tokio::sync::oneshot::channel();
    let (release_target_tx, release_target_rx) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        target_received_tx.send(received).unwrap();
        release_target_rx.await.unwrap();
        socket.write_all(b"route-response").await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let request = {
        let mut request = vec![0];
        request.extend_from_slice(&USER_ID);
        request.extend_from_slice(&[0, 1]);
        request.extend_from_slice(&target_port.to_be_bytes());
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(payload);
        request
    };
    let manager = XHttpPacketUpManager::for_test(Duration::from_secs(30), 8);
    let _get_attachment = manager
        .bind_download_attachment_with_socket_meta("runtime-get-peer", get_peer.clone())
        .expect("GET attachment");
    let mut upload = manager
        .begin_upload_packet("runtime-get-peer", Some(0), test_limits())
        .expect("upload attachment");
    let launch = manager
        .append_upload_chunk(&mut upload, Bytes::from(request.clone()))
        .expect("upload request")
        .expect("bridge launch");
    manager
        .commit_upload_packet(&upload)
        .expect("commit upload");
    manager.finish_upload_packet("runtime-get-peer");
    let selected_peer = wait_for_download_peer(launch.download_peer, Duration::from_secs(1))
        .await
        .expect("GET peer selected for logical session");
    manager.close_session("runtime-get-peer", "test_upload_complete");

    let xray_config: crate::config::XrayConfig = serde_json::from_str(
        r#"{
            "stats": {},
            "policy": {
                "levels": {"0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true,
                    "statsUserOnline": true
                }},
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            },
            "outbounds": [
                {"tag": "default", "protocol": "freedom"},
                {"tag": "get-peer", "protocol": "freedom"}
            ]
        }"#,
    )
    .expect("stats config");
    let registry = std::sync::Arc::new(crate::stats::StatsRegistry::new());
    let stats_state = crate::stats::StatsState::from_xray_config_with_registry(
        &xray_config,
        std::sync::Arc::clone(&registry),
        "peer-test".to_string(),
    );
    let route_config = crate::config::xray::raw::RoutingConfig {
        rules: vec![crate::config::xray::raw::RoutingRuleObject {
            rule_type: Some("field".to_string()),
            outbound_tag: Some("get-peer".to_string()),
            extra: std::collections::BTreeMap::from([
                ("sourceIP".to_string(), serde_json::json!(["192.0.2.10/32"])),
                ("sourcePort".to_string(), serde_json::json!("41001")),
            ]),
            ..Default::default()
        }],
        ..Default::default()
    };
    let outbounds = crate::runtime::RuntimeOutboundManager::new();
    for tag in ["default", "get-peer"] {
        outbounds
            .register_startup_outbound(&crate::config::xray::raw::OutboundObject {
                tag: Some(tag.to_string()),
                protocol: Some("freedom".to_string()),
                extra: Default::default(),
            })
            .expect("register outbound");
    }
    let router = std::sync::Arc::new(
        crate::routing::RuntimeRouter::new(
            Some(&route_config),
            outbounds,
            std::sync::Arc::new(crate::dns::DnsEngine::with_mux_defaults()),
            false,
            None,
        )
        .expect("router"),
    );
    let get_peer_context = crate::routing::route_context_from_vless(
        "peer-test",
        &crate::vless::user_manager::VlessAuthenticatedClient {
            id: uuid::Uuid::from_bytes(USER_ID),
            email: Some("split-peer@example.test".to_string()),
            flow: None,
            level: Some(0),
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: "peer-test".to_string(),
            reverse_tag: None,
        },
        &crate::vless::protocol::VlessDestination::Ip("198.51.100.20".parse().unwrap(), 443),
        &[],
        &selected_peer,
        false,
        crate::routing::NetworkKind::Tcp,
    );
    assert_eq!(
        router
            .pick_route_with_default(get_peer_context)
            .await
            .expect("GET peer route")
            .outbound_tag,
        "get-peer"
    );
    let upload_context = crate::routing::route_context_from_vless(
        "peer-test",
        &crate::vless::user_manager::VlessAuthenticatedClient {
            id: uuid::Uuid::from_bytes(USER_ID),
            email: Some("split-peer@example.test".to_string()),
            flow: None,
            level: Some(0),
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: "peer-test".to_string(),
            reverse_tag: None,
        },
        &crate::vless::protocol::VlessDestination::Ip("198.51.100.20".parse().unwrap(), 443),
        &[],
        &upload_peer,
        false,
        crate::routing::NetworkKind::Tcp,
    );
    assert_eq!(
        router
            .pick_route_with_default(upload_context)
            .await
            .expect("upload peer route")
            .outbound_tag,
        "default"
    );

    let users = std::sync::Arc::new(crate::vless::VlessUserManager::new(
        "peer-test",
        vec![crate::vless::VlessClient {
            id: uuid::Uuid::from_bytes(USER_ID),
            email: Some("split-peer@example.test".to_string()),
            flow: None,
            level: Some(0),
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: None,
        }],
    ));
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Bytes>::new()));
    let captured_by_bridge = std::sync::Arc::clone(&captured);
    let policy = crate::vless::VlessInboundPolicy::default();
    let bridge = tokio::spawn(async move {
        crate::transport::xhttp::bridge::run_packet_up_bridge_with_socket_meta_and_policy(
            launch.reader,
            move |chunk| {
                captured_by_bridge.lock().unwrap().push(chunk);
                Ok(())
            },
            "peer-test",
            1,
            "runtime-get-peer",
            &users,
            Some(&stats_state),
            &selected_peer,
            Some(&router),
            &policy,
        )
        .await
    });

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), target_received_rx)
            .await
            .expect("target did not receive the VLESS payload")
            .unwrap(),
        payload
    );
    let online_map = registry
        .get_online_map(&crate::stats::user_online("split-peer@example.test"))
        .expect("online map registered");
    assert_eq!(online_map.count(), 1);
    let mut active_ips = Vec::new();
    online_map.for_each(|ip, _| {
        active_ips.push(ip.to_string());
        true
    });
    assert_eq!(active_ips, vec!["192.0.2.10"]);
    release_target_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), bridge)
        .await
        .expect("VLESS bridge did not complete")
        .unwrap()
        .expect("VLESS bridge completed");
    tokio::time::timeout(Duration::from_secs(3), target_task)
        .await
        .expect("target worker did not complete")
        .unwrap();
    assert_eq!(online_map.count(), 0);

    let uplink = registry
        .get(&crate::stats::outbound_traffic_uplink("get-peer"), false)
        .unwrap();
    let downlink = registry
        .get(&crate::stats::outbound_traffic_downlink("get-peer"), false)
        .unwrap();
    assert!(uplink > 0);
    assert!(downlink > 0);
    assert_eq!(
        registry.get(&crate::stats::outbound_traffic_uplink("default"), false),
        Ok(0)
    );
    let response: Vec<u8> = captured
        .lock()
        .unwrap()
        .iter()
        .flat_map(|chunk| chunk.iter().copied())
        .collect();
    assert!(response.ends_with(b"route-response"));
    assert_eq!(
        request.len() as i64,
        registry
            .get(&crate::stats::inbound_traffic_uplink("peer-test"), false)
            .unwrap()
    );
}

#[test]
fn first_packet_creates_session_second_reuses() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let first = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("first");
    assert_eq!(first.session_outcome, XHttpSessionEnsureOutcome::Created);
    assert_eq!(manager.meta_session_count(), 1);

    let second = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("second");
    assert_eq!(second.session_outcome, XHttpSessionEnsureOutcome::Reused);
    assert_eq!(manager.meta_session_count(), 1);
}

#[tokio::test]
async fn multiple_packet_bodies_form_continuous_input_stream() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut p0 = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("p0");
    let launch = manager
        .append_upload_chunk(&mut p0, Bytes::from_static(b"hel"))
        .expect("c0")
        .expect("bridge");
    manager.commit_upload_packet(&p0).expect("commit0");
    manager.finish_upload_packet("session-a");

    let mut p1 = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("p1");
    manager
        .append_upload_chunk(&mut p1, Bytes::from_static(b"lo"))
        .expect("c1");
    manager.commit_upload_packet(&p1).expect("commit1");
    manager.finish_upload_packet("session-a");
    assert!(!manager.session_input_closed("session-a"));

    let mut reader = take_reader_from_launch(launch).await;
    manager.close_session("session-a", "test_done");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.expect("read");
    assert_eq!(out, b"hello");
}

#[tokio::test]
async fn per_request_eof_does_not_close_session() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut p0 = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("p0");
    let bridge_on_append = manager
        .append_upload_chunk(&mut p0, Bytes::from_static(b"aa"))
        .expect("append");
    manager.commit_upload_packet(&p0).expect("commit");
    manager.finish_upload_packet("session-a");
    assert!(!manager.session_input_closed("session-a"));

    let mut p1 = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("p1");
    manager
        .append_upload_chunk(&mut p1, Bytes::from_static(b"bb"))
        .expect("append2");
    manager.commit_upload_packet(&p1).expect("commit2");
    manager.finish_upload_packet("session-a");
    assert!(!manager.session_input_closed("session-a"));
    assert!(bridge_on_append.is_some());
}

#[test]
fn idle_timeout_closes_session() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_millis(20),
        8,
        64 * 1024,
        8,
    );
    manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin");
    thread::sleep(StdDuration::from_millis(30));
    let removed = manager.cleanup_idle_sessions();
    assert_eq!(removed, 1);
    assert!(manager.meta.get("session-a").is_err());
}

#[tokio::test]
async fn backpressure_is_bounded() {
    let manager =
        XHttpPacketUpManager::for_test_with_input(std::time::Duration::from_secs(30), 8, 64, 2);
    let mut handle = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin");
    let _launch = manager
        .append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 32]))
        .expect("chunk1")
        .expect("bridge");
    manager
        .append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 32]))
        .expect("chunk2");
    assert!(matches!(
        manager.append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 16])),
        Err(PacketUpUploadError::Backpressure)
    ));
}

#[tokio::test]
async fn vless_bridge_starts_once_per_session() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut first = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin");
    let bridge_on_first_append = manager
        .append_upload_chunk(&mut first, Bytes::from_static(b"a"))
        .expect("append");
    let outcome = manager.commit_upload_packet(&first).expect("commit");
    assert!(bridge_on_first_append.is_some());
    assert!(outcome.bridge_launch.is_none());
    assert!(manager.bridge_started_for("session-a"));

    let mut second = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("begin2");
    manager
        .append_upload_chunk(&mut second, Bytes::from_static(b"b"))
        .expect("append2");
    let outcome = manager.commit_upload_packet(&second).expect("commit2");
    assert!(outcome.bridge_launch.is_none());
}

#[tokio::test]
async fn body_chunks_appended_in_seq_order() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut seq1 = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("begin1");
    manager
        .append_upload_chunk(&mut seq1, Bytes::from_static(b"b"))
        .expect("append1");
    manager.commit_upload_packet(&seq1).expect("commit1");

    let mut seq0 = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin0");
    let launch = manager
        .append_upload_chunk(&mut seq0, Bytes::from_static(b"a"))
        .expect("append0")
        .expect("bridge");
    manager.commit_upload_packet(&seq0).expect("commit0");
    let mut reader = take_reader_from_launch(launch).await;
    manager.close_session("session-a", "test_done");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.expect("read");
    assert_eq!(out, b"ab");
}

#[tokio::test]
async fn in_flight_out_of_order_packet_keeps_chunks_buffered_until_commit() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );

    let mut seq1 = manager
        .begin_upload_packet("session-a", Some(1), test_limits())
        .expect("begin seq1");
    manager
        .append_upload_chunk(&mut seq1, Bytes::from_static(b"one-a"))
        .expect("first seq1 chunk");

    let mut seq0 = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin seq0");
    let launch = manager
        .append_upload_chunk(&mut seq0, Bytes::from_static(b"zero-"))
        .expect("append seq0")
        .expect("bridge launch");
    manager.commit_upload_packet(&seq0).expect("commit seq0");
    manager.finish_upload_packet("session-a");

    manager
        .append_upload_chunk(&mut seq1, Bytes::from_static(b"one-b"))
        .expect("second seq1 chunk");
    manager.commit_upload_packet(&seq1).expect("commit seq1");
    manager.finish_upload_packet("session-a");

    let mut reader = launch.reader;
    manager.close_session("session-a", "test_done");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.expect("read");
    assert_eq!(out, b"zero-one-aone-b");
}

#[tokio::test]
async fn duplicate_packet_sequence_is_accepted_but_not_forwarded_twice() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );

    let mut original = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin original");
    let launch = manager
        .append_upload_chunk(&mut original, Bytes::from_static(b"original"))
        .expect("append original")
        .expect("bridge launch");

    let mut duplicate = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin duplicate");
    manager
        .append_upload_chunk(&mut duplicate, Bytes::from_static(b"duplicate"))
        .expect("discard duplicate body");
    manager
        .commit_upload_packet(&duplicate)
        .expect("duplicate post is accepted");
    manager
        .commit_upload_packet(&original)
        .expect("commit original");
    manager.finish_upload_packet("session-a");
    manager.finish_upload_packet("session-a");

    let mut reader = launch.reader;
    manager.close_session("session-a", "test_done");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.expect("read");
    assert_eq!(out, b"original");
}

#[tokio::test]
async fn vless_handler_close_cleans_session() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut handle = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin");
    let launch = manager
        .append_upload_chunk(&mut handle, Bytes::from_static(b"x"))
        .expect("append")
        .expect("launch");
    manager.commit_upload_packet(&handle).expect("commit");
    drop(launch.reader);
    manager.close_session("session-a", "test_reader_drop");
    assert!(manager.meta.get("session-a").is_err());
}

#[test]
fn stale_packet_worker_cannot_mutate_reused_session_id() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let session_id = "session-reuse-stale-packet";
    let mut old_upload = manager
        .begin_upload_packet(session_id, Some(0), test_limits())
        .expect("old upload");
    let old_runtime = std::sync::Arc::clone(&old_upload.runtime);
    manager.close_session(session_id, "old_session_closed");
    let replacement_upload = manager
        .begin_upload_packet(session_id, Some(0), test_limits())
        .expect("replacement upload");
    let replacement_runtime = std::sync::Arc::clone(&replacement_upload.runtime);

    let stale_append =
        manager.append_upload_chunk(&mut old_upload, Bytes::from_static(b"stale packet bytes"));
    manager.finish_upload_packet_handle(&old_upload);
    let replacement_upload_count = replacement_runtime.active_uploads.load(Ordering::SeqCst);
    let stale_close_removed_replacement =
        manager.close_session_if_current(session_id, &old_runtime, "stale_worker_cleanup");
    let replacement_still_current = manager.has_runtime_session(session_id);
    manager.close_session_if_current(session_id, &replacement_runtime, "test_cleanup");

    assert!(
        stale_append.is_err(),
        "old packet must not enter replacement stream"
    );
    assert_eq!(
        replacement_upload_count, 1,
        "old upload completion must not decrement replacement state"
    );
    assert!(!stale_close_removed_replacement);
    assert!(replacement_still_current);
}

#[test]
fn stale_packet_bridge_does_not_bind_to_reused_session_runtime() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let session_id = "session-reuse-stale-packet-bridge";
    let old_upload = manager
        .begin_upload_packet(session_id, Some(0), test_limits())
        .expect("old upload");
    let old_runtime = std::sync::Arc::clone(&old_upload.runtime);
    manager.close_session(session_id, "old_session_closed");
    let replacement_upload = manager
        .begin_upload_packet(session_id, Some(0), test_limits())
        .expect("replacement upload");
    let replacement_runtime = std::sync::Arc::clone(&replacement_upload.runtime);

    // A close can race a completion path after the old stream had buffered
    // bytes. Keep the fixture deterministic by representing that state here.
    old_runtime.bytes_streamed.store(1, Ordering::SeqCst);
    let stale_launch = manager.try_launch_bridge(&old_runtime);
    let replacement_still_open = !replacement_runtime.input.is_closed();
    manager.close_session_if_current(session_id, &replacement_runtime, "test_cleanup");

    assert!(
        matches!(stale_launch, Err(PacketUpUploadError::UploadClosed)),
        "a stale packet session must not launch a bridge against a reused ID"
    );
    assert!(replacement_still_open);
}

#[tokio::test]
async fn buffered_posts_limit_is_enforced() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let limits = PacketUpLimits {
        max_each_post_bytes: 1_000_000,
        max_buffered_posts: 1,
    };
    let _ = manager
        .begin_upload_packet("session-a", Some(0), limits)
        .expect("seq0");
    let _ = manager
        .begin_upload_packet("session-a", Some(2), limits)
        .expect("seq2");
    let err = manager
        .begin_upload_packet("session-a", Some(3), limits)
        .unwrap_err();
    assert_eq!(err, XHttpSessionError::MaxSessionsReached);
}

#[tokio::test]
async fn download_bind_and_broadcast_delivers_bytes() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let runtime = manager.get_or_create_runtime("session-a");
    let mut rx = manager.bind_download_session("session-a").expect("bind");
    broadcast_download(&runtime, Bytes::from_static(b"down")).expect("broadcast");
    let chunk = rx.recv().await.expect("chunk");
    assert_eq!(&chunk[..], b"down");
}

#[tokio::test]
async fn upload_before_download_attachment_preserves_early_downlink() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let runtime = manager.get_or_create_runtime("session-early-downlink");
    broadcast_download(&runtime, Bytes::from_static(b"early response"))
        .expect("buffer before download attachment");

    let mut rx = manager
        .bind_download_session("session-early-downlink")
        .expect("late download bind");
    let chunk = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
        .await
        .expect("early response remains queued")
        .expect("download channel stays open");
    assert_eq!(&chunk[..], b"early response");
}

#[test]
fn early_downlink_buffer_is_bounded() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let runtime = manager.get_or_create_runtime("session-early-limit");
    for _ in 0..PACKET_UP_DOWNLOAD_CHANNEL {
        broadcast_download(&runtime, Bytes::from_static(b"chunk")).expect("bounded enqueue");
    }
    let err = broadcast_download(&runtime, Bytes::from_static(b"overflow"))
        .expect_err("early download buffer is bounded");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn disconnect_cleans_download_listener() {
    let manager = XHttpPacketUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _ = manager.bind_download_session("session-a").expect("bind");
    manager.detach_download_session("session-a");
    let _ = manager
        .bind_download_session("session-a")
        .expect("rebind after detach");
}
#[tokio::test]
async fn large_packet_stream_does_not_full_buffer() {
    let manager = XHttpPacketUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        8 * 1024,
        4,
    );
    let mut handle = manager
        .begin_upload_packet("session-a", Some(0), test_limits())
        .expect("begin");
    let launch = manager
        .append_upload_chunk(&mut handle, Bytes::from(vec![0xCDu8; 512]))
        .expect("first chunk")
        .expect("bridge");
    let mut reader = take_reader_from_launch(launch).await;

    let read_task = tokio::spawn(async move {
        let mut total = 0usize;
        let mut buf = [0u8; 1024];
        loop {
            let n = reader.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });

    for _ in 1..64 {
        loop {
            match manager.append_upload_chunk(&mut handle, Bytes::from(vec![0xCDu8; 512])) {
                Ok(_) => break,
                Err(PacketUpUploadError::Backpressure) => {
                    tokio::task::yield_now().await;
                }
                Err(err) => panic!("chunk: {err}"),
            }
        }
    }
    manager.commit_upload_packet(&handle).expect("commit");
    manager.finish_upload_packet("session-a");
    manager.close_session("session-a", "test_done");

    let total = read_task.await.expect("read task");
    assert_eq!(total, 64 * 512);
}
