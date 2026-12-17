use super::{
    handle_reverse_control_frame, handle_reverse_mux_cool_inbound_with_env, MuxParentIdleSnapshot,
    ReverseMetricsCleanup,
};
use crate::mux::packet_udp::MuxUdpSessionManager;
use crate::mux::tcp::MuxTcpSubstreams;
use crate::mux::xudp::XudpMuxSessions;
use crate::mux::{MuxCommand, MuxDestination, MuxFrame, MuxNetwork, MuxOption, MuxStatus};
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::{ControlState, ReverseBridgeMetrics};
use bytes::Bytes;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn empty_mux_parent_closes_on_first_idle_check() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(snapshot.should_close(0, 0));
}

#[test]
fn active_tcp_generic_udp_or_xudp_session_prevents_idle_close() {
    for active_session_count in [1, 2, 3] {
        let mut snapshot = MuxParentIdleSnapshot::default();
        assert!(!snapshot.should_close(active_session_count, 0));
        assert!(!snapshot.should_close(active_session_count, 0));
    }
}

#[test]
fn newly_added_session_defers_empty_parent_close_by_one_check() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}

#[test]
fn parent_closes_on_check_after_last_session_is_observed_gone() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(1, 1));
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}

#[test]
fn session_churn_between_checks_defers_empty_parent_close() {
    let mut snapshot = MuxParentIdleSnapshot::default();
    assert!(!snapshot.should_close(0, 1));
    assert!(snapshot.should_close(0, 1));
}

fn control_frame(id: u16, status: MuxStatus, payload: Option<&[u8]>) -> MuxFrame {
    let destination = MuxDestination {
        network: MuxNetwork::Udp,
        destination: VlessDestination::Domain("reverse".to_string(), 0),
    };
    let command = match status {
        MuxStatus::New | MuxStatus::Keep => MuxCommand::Udp {
            destination,
            packet: Bytes::copy_from_slice(payload.unwrap_or_default()),
            global_id: None,
        },
        MuxStatus::End => MuxCommand::Close {
            payload: Bytes::new(),
        },
        MuxStatus::KeepAlive => MuxCommand::KeepAlive,
    };
    MuxFrame {
        mux_id: id,
        status,
        option: MuxOption {
            has_data: payload.is_some(),
        },
        command,
    }
}

fn control_data_keep_frame(id: u16, payload: &[u8]) -> MuxFrame {
    MuxFrame {
        mux_id: id,
        status: MuxStatus::Keep,
        option: MuxOption { has_data: true },
        command: MuxCommand::Data {
            payload: Bytes::copy_from_slice(payload),
        },
    }
}

async fn process_control_frame(
    frame: &MuxFrame,
    sessions: &mut HashSet<u16>,
    metrics: &ReverseBridgeMetrics,
    active_tcp_collision: bool,
) -> std::io::Result<Option<crate::mux::state::MuxFrameActions>> {
    let (tx, _rx) = MuxTcpSubstreams::downlink_channel();
    let active_tcp = MuxTcpSubstreams::new(tx);
    let packet_sessions = MuxUdpSessionManager::new();
    let xudp_sessions = XudpMuxSessions::new();
    handle_reverse_control_frame(
        frame,
        sessions,
        metrics,
        active_tcp_collision || active_tcp.contains(frame.mux_id),
        &packet_sessions,
        &xudp_sessions,
    )
    .await
}

fn reverse_test_route_env(
    dispatches: Arc<std::sync::atomic::AtomicUsize>,
) -> crate::mux::MuxRouteEnv {
    use crate::routing::{RouteSocketMeta, RuntimeRouter};
    use crate::runtime::RuntimeOutboundManager;
    use crate::vless::user_manager::VlessAuthenticatedClient;
    use std::time::Duration;

    let router = RuntimeRouter::new(
        None,
        RuntimeOutboundManager::new(),
        crate::dns::DnsEngine::shared(),
        false,
        None,
    )
    .expect("test router");
    crate::mux::MuxRouteEnv {
        router,
        inbound_tag: "reverse-test".to_string(),
        auth: VlessAuthenticatedClient {
            id: uuid::Uuid::nil(),
            email: None,
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: "reverse-test".to_string(),
            reverse_tag: Some("reverse-test".to_string()),
        },
        socket_meta: RouteSocketMeta::default(),
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: Duration::from_secs(30),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: None,
        xudp: crate::mux::XudpManager::new_for_test(crate::mux::XudpManagerConfig {
            expiry: Duration::from_secs(30),
            sweep_interval: Duration::from_secs(30),
        }),
        test_dispatch_counter: Some(dispatches),
    }
}

#[tokio::test]
async fn reverse_control_channel_does_not_dispatch_or_enter_xudp_and_closes_on_end() {
    let (mut client, mut server) = tokio::io::duplex(8192);
    let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let env = reverse_test_route_env(Arc::clone(&dispatches));
    let metrics = Arc::new(ReverseBridgeMetrics::new());
    let handler_metrics = Arc::clone(&metrics);
    let task = tokio::spawn(async move {
        handle_reverse_mux_cool_inbound_with_env(
            &mut server,
            crate::dns::DnsEngine::shared(),
            env,
            handler_metrics,
        )
        .await
    });

    let destination = VlessDestination::Domain("reverse".to_string(), 0);
    let active = [0x9a, 0x06, 0x01, 0xab];
    client
        .write_all(&crate::mux::encode_mux_new_udp(23, &destination, &active))
        .await
        .unwrap();
    metrics.wait_control_open().await;
    client
        // Pinned Xray emits control protobufs in data-only Keep frames after
        // opening the UDP Mux session.
        .write_all(&crate::mux::encode_mux_keep_data(23, &active).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(metrics.active_connections(), 1);
    assert_eq!(dispatches.load(std::sync::atomic::Ordering::Acquire), 0);

    client
        .write_all(&crate::mux::encode_mux_end(23))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    metrics.request_shutdown();
    task.await.unwrap().unwrap();
    assert_eq!(metrics.active_connections(), 0);
    assert_eq!(dispatches.load(std::sync::atomic::Ordering::Acquire), 0);
}

#[tokio::test]
async fn reverse_control_parent_eof_and_cancellation_release_owned_session_state() {
    let (mut client, mut server) = tokio::io::duplex(8192);
    let metrics = Arc::new(ReverseBridgeMetrics::new());
    let task_metrics = Arc::clone(&metrics);
    let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = tokio::spawn(async move {
        handle_reverse_mux_cool_inbound_with_env(
            &mut server,
            crate::dns::DnsEngine::shared(),
            reverse_test_route_env(dispatches),
            task_metrics,
        )
        .await
    });
    let destination = VlessDestination::Domain("reverse".to_string(), 0);
    client
        .write_all(&crate::mux::encode_mux_new_udp(
            24,
            &destination,
            &[0x9a, 0x06, 0x01, 0xab],
        ))
        .await
        .unwrap();
    metrics.wait_control_open().await;
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .expect("parent EOF left the Reverse Mux task running")
        .unwrap()
        .unwrap();
    assert_eq!(metrics.active_connections(), 0);

    let (mut client, mut server) = tokio::io::duplex(8192);
    let metrics = Arc::new(ReverseBridgeMetrics::new());
    let task_metrics = Arc::clone(&metrics);
    let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = tokio::spawn(async move {
        handle_reverse_mux_cool_inbound_with_env(
            &mut server,
            crate::dns::DnsEngine::shared(),
            reverse_test_route_env(dispatches),
            task_metrics,
        )
        .await
    });
    client
        .write_all(&crate::mux::encode_mux_new_udp(
            25,
            &destination,
            &[0x9a, 0x06, 0x01, 0xab],
        ))
        .await
        .unwrap();
    metrics.wait_control_open().await;
    metrics.request_shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .expect("cancellation left the Reverse Mux task running")
        .unwrap()
        .unwrap();
    assert_eq!(metrics.active_connections(), 0);
    assert_eq!(
        client.read_u8().await.unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn reverse_control_udp_new_registers_with_and_without_initial_packet() {
    for (payload, expected) in [
        (Some(vec![0x9a, 0x06, 0x02, 0xab, 0xcd]), true),
        (None, false),
    ] {
        let metrics = ReverseBridgeMetrics::new();
        let mut sessions = HashSet::new();
        let frame = control_frame(11, MuxStatus::New, payload.as_deref());
        let actions = process_control_frame(&frame, &mut sessions, &metrics, false)
            .await
            .unwrap()
            .expect("Reverse UDP New must be intercepted");
        assert!(actions.frames.is_empty());
        assert!(sessions.contains(&11));
        assert_eq!(metrics.state(), ControlState::Active);
        assert_eq!(expected, payload.is_some());
    }
}

#[tokio::test]
async fn reverse_control_keep_accepts_multiple_active_messages_without_end() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    process_control_frame(
        &control_frame(12, MuxStatus::New, Some(&[0x9a, 0x06, 0x01, 0xab])),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap();
    for _ in 0..3 {
        let actions = process_control_frame(
            &control_data_keep_frame(12, &[0x9a, 0x06, 0x01, 0xcd]),
            &mut sessions,
            &metrics,
            false,
        )
        .await
        .unwrap()
        .expect("Keep on registered control session");
        assert!(actions.frames.is_empty());
        assert!(sessions.contains(&12));
        assert_eq!(metrics.state(), ControlState::Active);
    }
    let udp_keep = process_control_frame(
        &control_frame(12, MuxStatus::Keep, Some(&[0x9a, 0x06, 0x01, 0xef])),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap()
    .expect("UDP packet Keep remains accepted");
    assert!(udp_keep.frames.is_empty());
}

#[tokio::test]
async fn reverse_control_drain_keep_then_end_preserves_drain_state() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    process_control_frame(
        &control_frame(13, MuxStatus::New, None),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap();
    process_control_frame(
        &control_frame(
            13,
            MuxStatus::Keep,
            Some(&[0x08, 0x01, 0x9a, 0x06, 0x01, 0xab]),
        ),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap();
    assert_eq!(metrics.state(), ControlState::Drain);
    let end = process_control_frame(
        &control_frame(13, MuxStatus::End, None),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap()
    .expect("End on control session");
    assert!(end.frames.is_empty());
    assert!(sessions.is_empty());
    assert_eq!(metrics.state(), ControlState::Drain);
}

#[tokio::test]
async fn malformed_reverse_control_returns_terminal_end() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    let malformed = control_frame(14, MuxStatus::New, Some(&[0x9a]));
    let actions = process_control_frame(&malformed, &mut sessions, &metrics, false)
        .await
        .unwrap()
        .expect("malformed reserved New is consumed");
    assert_eq!(actions.frames.len(), 1);
    assert!(sessions.is_empty());
    assert!(matches!(metrics.state(), ControlState::Unknown(_)));
}

#[tokio::test]
async fn unsupported_reverse_control_enum_fails_closed_without_retaining_parent() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    let unknown_state = control_frame(
        18,
        MuxStatus::New,
        Some(&[0x08, 0x07, 0x9a, 0x06, 0x01, 0xab]),
    );

    let actions = process_control_frame(&unknown_state, &mut sessions, &metrics, false)
        .await
        .unwrap()
        .expect("reserved Reverse control New is consumed");

    assert_eq!(actions.frames, vec![crate::mux::encode_mux_end(18)]);
    assert!(sessions.is_empty());
    assert!(metrics.is_shutdown_requested());
    assert!(matches!(metrics.state(), ControlState::Unknown(_)));
}

#[tokio::test]
async fn duplicate_and_colliding_reverse_control_ids_are_rejected() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    process_control_frame(
        &control_frame(15, MuxStatus::New, None),
        &mut sessions,
        &metrics,
        false,
    )
    .await
    .unwrap();
    let duplicate = process_control_frame(
        &control_frame(15, MuxStatus::New, None),
        &mut sessions,
        &metrics,
        false,
    )
    .await;
    assert_eq!(
        duplicate.err().expect("duplicate ID error").kind(),
        std::io::ErrorKind::InvalidData
    );
    let collision = process_control_frame(
        &control_frame(16, MuxStatus::New, None),
        &mut HashSet::new(),
        &metrics,
        true,
    )
    .await;
    assert_eq!(
        collision
            .err()
            .expect("ordinary-child collision error")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[tokio::test]
async fn ordinary_tcp_reverse_destination_is_not_a_control_child() {
    let metrics = ReverseBridgeMetrics::new();
    let mut sessions = HashSet::new();
    let frame = MuxFrame {
        mux_id: 17,
        status: MuxStatus::New,
        option: MuxOption { has_data: false },
        command: MuxCommand::Tcp {
            destination: MuxDestination {
                network: MuxNetwork::Tcp,
                destination: VlessDestination::Domain("reverse".into(), 0),
            },
            initial_payload: Bytes::new(),
        },
    };
    assert!(
        process_control_frame(&frame, &mut sessions, &metrics, false)
            .await
            .unwrap()
            .is_none()
    );
    assert!(sessions.is_empty());
}

#[test]
fn bridge_parent_metrics_are_independent_and_cancellation_guard_releases_count() {
    let first = Arc::new(ReverseBridgeMetrics::new());
    let second = Arc::new(ReverseBridgeMetrics::new());
    first.set_active_connections(3);
    second.set_active_connections(1);
    first
        .accept_payload(&[0x08, 0x01, 0x9a, 0x06, 0x01, 0xab])
        .unwrap();
    assert_eq!(first.state(), ControlState::Drain);
    assert_eq!(second.state(), ControlState::Active);
    drop(ReverseMetricsCleanup(Arc::clone(&first)));
    assert_eq!(first.active_connections(), 0);
    assert_eq!(second.active_connections(), 1);
}
