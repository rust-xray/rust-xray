//! rust-xray bridge ↔ rust-xray portal reverse loopback (deterministic).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::dns::DnsEngine;
use crate::routing::RuntimeRouter;
use crate::runtime::{RuntimeOutboundManager, VlessInboundAuthContext};
use crate::vless::config::VlessClient;
use crate::vless::outbound::VlessOutboundDialConfig;
use crate::vless::protocol::{
    encode_vless_request, VlessCommand, VlessDestination, VlessRequest, RVS_MARKER_DOMAIN,
};
use crate::vless::reverse::{spawn_reverse_bridge, ReverseRegistry};
use crate::vless::user_manager::VlessUserManager;

const REVERSE_USER: [u8; 16] = [
    0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
];

fn reverse_user() -> VlessClient {
    VlessClient {
        id: uuid::Uuid::from_bytes(REVERSE_USER),
        email: Some("reverse@test".to_string()),
        flow: None,
        level: None,
        testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
        reverse_tag: Some("rvs-out".to_string()),
    }
}

async fn spawn_echo_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
    (addr, task)
}

fn bridge_dial(port: u16, reverse_tag: &str) -> VlessOutboundDialConfig {
    VlessOutboundDialConfig {
        address: "127.0.0.1".to_string(),
        port,
        user_id: uuid::Uuid::from_bytes(REVERSE_USER),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: Some(reverse_tag.to_string()),
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    }
}

async fn accept_rvs_parent(
    stream: &mut tokio::net::TcpStream,
    active_payload: &[u8],
) -> std::io::Result<()> {
    let mut request = [0u8; 19];
    stream.read_exact(&mut request).await?;
    let expected = encode_vless_request(&VlessRequest {
        version: 0,
        user_id: uuid::Uuid::from_bytes(REVERSE_USER),
        command: VlessCommand::Rvs,
        destination: VlessDestination::Domain(RVS_MARKER_DOMAIN.to_string(), 0),
        additional_info: Vec::new(),
    })?;
    assert_eq!(request.as_slice(), expected.as_slice());
    stream.write_all(&[0, 0]).await?;
    let control = crate::mux::encode_mux_new_udp(
        1,
        &VlessDestination::Domain("reverse".to_string(), 0),
        active_payload,
    );
    stream.write_all(&control).await
}

async fn reject_rvs_parent(stream: &mut tokio::net::TcpStream) -> std::io::Result<()> {
    let mut request = [0u8; 19];
    stream.read_exact(&mut request).await?;
    let expected = encode_vless_request(&VlessRequest {
        version: 0,
        user_id: uuid::Uuid::from_bytes(REVERSE_USER),
        command: VlessCommand::Rvs,
        destination: VlessDestination::Domain(RVS_MARKER_DOMAIN.to_string(), 0),
        additional_info: Vec::new(),
    })?;
    assert_eq!(request.as_slice(), expected.as_slice());
    stream.write_all(&[1, 0]).await
}

fn outbound_manager_with_freedom() -> Arc<RuntimeOutboundManager> {
    let manager = RuntimeOutboundManager::new();
    manager.attach_reverse_registry(ReverseRegistry::new(
        crate::vless::reverse::ReverseRegistryConfig::default(),
    ));
    let freedom = serde_json::from_str::<crate::config::xray::raw::OutboundObject>(
        r#"{"tag": "direct", "protocol": "freedom"}"#,
    )
    .expect("freedom outbound json");
    manager
        .register_startup_outbound(&freedom)
        .expect("register freedom");
    manager
}

#[tokio::test]
async fn bridge_parent_registers_and_serves_portal_children() {
    let (echo_addr, echo_task) = spawn_echo_server().await;

    // Portal: plain VLESS inbound with a reverse-only user and a router that
    // exposes the dynamic reverse outbound.
    let portal_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind portal");
    let portal_addr = portal_listener.local_addr().unwrap();
    let portal_outbounds = outbound_manager_with_freedom();
    let portal_registry = portal_outbounds
        .reverse_registry()
        .expect("portal reverse registry attached");
    let portal_router = RuntimeRouter::new(
        None,
        Arc::clone(&portal_outbounds),
        DnsEngine::shared(),
        false,
        None,
    )
    .expect("portal router");
    let portal_auth = VlessInboundAuthContext::from_single_manager(
        Arc::new(VlessUserManager::new("portal-in", vec![reverse_user()])),
        None,
    );
    let portal_task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = portal_listener.accept().await else {
                break;
            };
            let auth = portal_auth.clone();
            let router = Arc::clone(&portal_router);
            tokio::spawn(async move {
                let socket_meta = crate::routing::RouteSocketMeta::from_tcp_stream(&socket);
                let _ = crate::vless::handle_vless_tcp_inbound_with_auth_context(
                    socket,
                    &auth,
                    &socket_meta,
                    Some(&router),
                )
                .await;
            });
        }
    });

    // Bridge: reverse-tagged VLESS outbound connecting to the portal.
    let bridge_outbounds = outbound_manager_with_freedom();
    let bridge_router = RuntimeRouter::new(
        None,
        Arc::clone(&bridge_outbounds),
        DnsEngine::shared(),
        false,
        None,
    )
    .expect("bridge router");
    let dial = VlessOutboundDialConfig {
        address: "127.0.0.1".to_string(),
        port: portal_addr.port(),
        user_id: uuid::Uuid::from_bytes(REVERSE_USER),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: Some("bridge-in".to_string()),
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    };
    let mut supervisor = spawn_reverse_bridge(
        "bridge-integration".to_string(),
        dial,
        bridge_router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    supervisor
        .wait_ready()
        .await
        .expect("bridge supervisor establishes its first registered parent");

    wait_for_reverse_worker(&portal_registry, "rvs-out").await;

    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());

    // Exercise enough exact exchanges to observe the real portal DRAIN and a
    // new bridge registration before continuing through 1,024 children.
    let mut exact_exchanges = 0usize;
    let mut maximum_simultaneous_portal_workers =
        portal_registry.worker_count_for_tag("rvs-out").await;
    for index in 0..1024usize {
        let payload = format!("vless-5c-sequential-{index:04}");
        let mut child = tokio::time::timeout(
            Duration::from_secs(5),
            portal_registry.dispatch_tcp("rvs-out", &destination, payload.as_bytes()),
        )
        .await
        .expect("sequential dispatch timeout")
        .expect("sequential reverse child opened");
        let mut response = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), child.read_exact(&mut response))
            .await
            .expect("sequential echo timeout")
            .expect("sequential echo read");
        assert_eq!(response, payload.as_bytes(), "sequential exchange {index}");
        exact_exchanges += 1;
        child.shutdown().await.expect("close completed TCP child");
        drop(child);
        maximum_simultaneous_portal_workers = maximum_simultaneous_portal_workers
            .max(portal_registry.worker_count_for_tag("rvs-out").await);

        if index == 255 {
            tokio::time::timeout(Duration::from_secs(10), async {
                while portal_registry.successful_registrations() < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("DRAIN did not cause a replacement registration");
        }
    }
    assert_eq!(exact_exchanges, 1024);
    assert!(portal_registry.successful_registrations() >= 2);

    // Hold 32 simultaneous application children open. The bridge monitor must
    // see them in its active average and register an additional parent.
    let registration_count = portal_registry.successful_registrations();
    let mut concurrent_children = Vec::new();
    for index in 0..32usize {
        let payload = format!("vless-5c-concurrent-{index:02}");
        let mut child = tokio::time::timeout(
            Duration::from_secs(5),
            portal_registry.dispatch_tcp("rvs-out", &destination, payload.as_bytes()),
        )
        .await
        .expect("concurrent dispatch timeout")
        .expect("concurrent reverse child opened");
        let mut response = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), child.read_exact(&mut response))
            .await
            .expect("concurrent echo timeout")
            .expect("concurrent echo read");
        assert_eq!(response, payload.as_bytes(), "concurrent exchange {index}");
        concurrent_children.push(child);
        maximum_simultaneous_portal_workers = maximum_simultaneous_portal_workers
            .max(portal_registry.worker_count_for_tag("rvs-out").await);
    }
    tokio::time::timeout(Duration::from_secs(6), async {
        while portal_registry.successful_registrations() <= registration_count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bridge monitor did not scale for concurrent application load");
    maximum_simultaneous_portal_workers = maximum_simultaneous_portal_workers
        .max(portal_registry.worker_count_for_tag("rvs-out").await);
    for mut child in concurrent_children {
        child.shutdown().await.expect("close concurrent TCP child");
    }

    let (observed_active_messages, observed_drain_messages) =
        supervisor.test_control_message_counts();
    assert!(
        observed_active_messages > 0,
        "bridge received no ACTIVE control messages"
    );
    assert!(
        observed_drain_messages > 0,
        "bridge received no DRAIN control message"
    );

    supervisor.shutdown().await;
    let registrations = portal_registry.successful_registrations();
    let replacement_count = registrations.saturating_sub(1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while portal_registry.worker_count_for_tag("rvs-out").await != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Reverse parent registrations remained after supervisor shutdown");
    println!(
        "VLESS-5C stress: exact_sequential_payloads={exact_exchanges} concurrent_children=32 successful_parent_registrations={registrations} observed_active_messages={observed_active_messages} observed_drain_messages={observed_drain_messages} replacements={replacement_count} maximum_simultaneous_portal_workers={maximum_simultaneous_portal_workers} remaining_portal_workers=0 remaining_supervisor_tasks=0 remaining_application_children=0"
    );
    portal_task.abort();
    echo_task.abort();
    let _ = portal_task.await;
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_supervisor_cancellation_owns_pending_rvs_registration() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent portal");
    let address = listener.local_addr().expect("silent portal address");
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let portal_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept pending parent");
        let _ = accepted_tx.send(());
        let mut bytes = vec![0u8; 128];
        let first = stream.read(&mut bytes).await.expect("read RVS request");
        assert!(first > 0);
        let mut trailing = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut trailing))
            .await
            .expect("parent stream did not close after supervisor cancellation")
            .expect("read cancellation EOF");
        assert_eq!(read, 0);
    });

    let manager = outbound_manager_with_freedom();
    let router =
        RuntimeRouter::new(None, manager, DnsEngine::shared(), false, None).expect("router");
    let dial = VlessOutboundDialConfig {
        address: "127.0.0.1".to_string(),
        port: address.port(),
        user_id: uuid::Uuid::from_bytes(REVERSE_USER),
        flow: String::new(),
        encryption: crate::vless::encryption::VlessEncryption::None,
        encryption_raw: "none".to_string(),
        reverse_tag: Some("cancel-pending".to_string()),
        security: crate::vless::outbound::VlessOutboundSecurity::Plain,
    };
    let supervisor = spawn_reverse_bridge(
        "pending-dial-cancellation".to_string(),
        dial,
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .expect("supervisor did not dial the parent")
        .expect("silent portal dropped the accept signal");
    supervisor.shutdown().await;
    tokio::time::timeout(Duration::from_secs(3), portal_task)
        .await
        .expect("pending RVS parent task leaked")
        .expect("pending RVS parent task panicked");
}

#[tokio::test]
async fn bridge_pool_preserves_occupied_draining_parents_and_recovers_after_natural_release() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "bridge-capacity-replacement".to_string(),
        bridge_dial(port, "bridge-capacity-replacement"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        2,
    );

    let (mut first_parent, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("initial parent dial timeout")
        .expect("accept first parent");
    accept_rvs_parent(&mut first_parent, &[0x9a, 0x06, 0x01, 0xb1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();

    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    // The control session plus 16 application children yields 17 active
    // connections and makes the integrated monitor open its second parent.
    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("cap-load-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_new_tcp(
                id,
                &destination,
                payload.as_bytes(),
            ))
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }

    let before_scale_evaluation = supervisor.test_monitor_tick_count();
    supervisor
        .wait_for_monitor_tick_after(before_scale_evaluation)
        .await;
    let (mut second_parent, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
        .await
        .expect("17 active connections did not cause a second parent")
        .expect("accept second parent");
    accept_rvs_parent(&mut second_parent, &[0x9a, 0x06, 0x01, 0xb2])
        .await
        .unwrap();
    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("first-child-after-scale-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }
    second_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"least-loaded-drain-child",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut second_parent, 2, b"least-loaded-drain-child").await;

    let before_drain_evaluation = supervisor.test_monitor_tick_count();
    for (parent, random) in [(&mut first_parent, 0xb3), (&mut second_parent, 0xb4)] {
        let drain = [0x08, 0x01, 0x9a, 0x06, 0x01, random];
        parent
            .write_all(&crate::mux::encode_mux_keep_data(1, &drain).unwrap())
            .await
            .unwrap();
        parent
            .write_all(&crate::mux::encode_mux_end(1))
            .await
            .unwrap();
    }

    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("first-child-after-drain-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }
    second_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"second-child-after-drain").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut second_parent, 2, b"second-child-after-drain").await;

    // Force a real monitor evaluation under saturation. Both occupied DRAIN
    // parents and their children must remain alive; no overflow worker is
    // created and neither parent is reclaimed.
    let worker_metrics = supervisor.test_metrics.lock().unwrap().clone();
    tokio::time::timeout(Duration::from_secs(3), async {
        while worker_metrics.len() < 2
            || worker_metrics
                .iter()
                .any(|metrics| metrics.state() != crate::vless::reverse::ControlState::Drain)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both registered parents must process DRAIN");
    supervisor
        .wait_for_monitor_tick_after(before_drain_evaluation)
        .await;
    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("first-child-under-saturation-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }
    second_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"second-child-under-saturation").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut second_parent, 2, b"second-child-under-saturation").await;

    // Repeated evaluations at a fully occupied pool cannot cascade through
    // the still-healthy draining parents.
    for index in 0..3 {
        let before_monitor = supervisor.test_monitor_tick_count();
        supervisor.wait_for_monitor_tick_after(before_monitor).await;
        for child_index in 0..16u16 {
            let id = child_index + 2;
            let payload = format!("both-draining-monitor-{index}-{child_index:02}");
            first_parent
                .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
                .await
                .unwrap();
            assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
        }
        let payload = format!("both-draining-monitor-{index}");
        second_parent
            .write_all(&crate::mux::encode_mux_keep_data(2, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut second_parent, 2, payload.as_bytes()).await;
    }

    // Natural child End makes the empty draining parent safe to retire. The
    // slot is not reused until its owned parent task completes.
    second_parent
        .write_all(&crate::mux::encode_mux_end(2))
        .await
        .unwrap();
    let child_end = tokio::time::timeout(
        Duration::from_secs(3),
        crate::mux::read_mux_frame(&mut second_parent),
    )
    .await
    .expect("natural child close response timed out")
    .expect("read child End response");
    assert_eq!(child_end.mux_id, 2);
    assert_eq!(child_end.status, crate::mux::MuxStatus::End);
    tokio::time::timeout(Duration::from_secs(3), async {
        while worker_metrics[1].application_child_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("natural child End must release its parent ownership");
    let before_empty_retirement = supervisor.test_monitor_tick_count();
    supervisor
        .wait_for_monitor_tick_after(before_empty_retirement)
        .await;
    assert_parent_closed(&mut second_parent).await;
    let before_replacement_evaluation = supervisor.test_monitor_tick_count();
    supervisor
        .wait_for_monitor_tick_after(before_replacement_evaluation)
        .await;

    let (mut replacement_parent, _) =
        tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("capacity did not recover after the drained parent became empty")
            .expect("accept replacement parent");
    accept_rvs_parent(&mut replacement_parent, &[0x9a, 0x06, 0x01, 0xb5])
        .await
        .unwrap();
    let replacement_metrics = supervisor
        .test_metrics
        .lock()
        .unwrap()
        .get(2)
        .cloned()
        .expect("first replacement metrics");
    replacement_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"replacement-child-exact",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut replacement_parent, 2, b"replacement-child-exact").await;

    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("first-child-after-replacement-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }

    // The same long-lived child spans a second DRAIN/replacement cycle.
    replacement_parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xb6]).unwrap(),
        )
        .await
        .unwrap();
    replacement_parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();
    let before_second_cycle = supervisor.test_monitor_tick_count();
    tokio::time::timeout(Duration::from_secs(3), async {
        while replacement_metrics.state() != crate::vless::reverse::ControlState::Drain {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("replacement parent must enter DRAIN");
    supervisor
        .wait_for_monitor_tick_after(before_second_cycle)
        .await;
    replacement_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"second-cycle-still-live").unwrap())
        .await
        .unwrap();
    first_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"original-child-second-cycle").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut replacement_parent, 2, b"second-cycle-still-live").await;
    assert_mux_payload(&mut first_parent, 2, b"original-child-second-cycle").await;
    replacement_parent
        .write_all(&crate::mux::encode_mux_end(2))
        .await
        .unwrap();
    let replacement_child_end = tokio::time::timeout(
        Duration::from_secs(3),
        crate::mux::read_mux_frame(&mut replacement_parent),
    )
    .await
    .expect("second replacement child close timed out")
    .expect("read second replacement child End");
    assert_eq!(replacement_child_end.status, crate::mux::MuxStatus::End);
    tokio::time::timeout(Duration::from_secs(3), async {
        while replacement_metrics.application_child_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second replacement child End must release owner count");
    let before_second_empty_retirement = supervisor.test_monitor_tick_count();
    supervisor
        .wait_for_monitor_tick_after(before_second_empty_retirement)
        .await;
    assert_parent_closed(&mut replacement_parent).await;

    let (mut second_replacement_parent, _) =
        tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("capacity did not recover after the second natural release")
            .expect("accept second replacement parent");
    accept_rvs_parent(&mut second_replacement_parent, &[0x9a, 0x06, 0x01, 0xb7])
        .await
        .unwrap();
    second_replacement_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"second-replacement-child-exact",
        ))
        .await
        .unwrap();
    assert_mux_payload(
        &mut second_replacement_parent,
        2,
        b"second-replacement-child-exact",
    )
    .await;
    for index in 0..16u16 {
        let id = index + 2;
        let payload = format!("original-child-after-two-replacements-{index:02}");
        first_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut first_parent, id, payload.as_bytes()).await;
    }

    supervisor.shutdown().await;
    assert_parent_closed(&mut first_parent).await;
    assert_parent_closed(&mut second_replacement_parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_child_end_id_reuse_and_duplicate_end_preserve_owner_order() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = RuntimeRouter::new(
        None,
        outbound_manager_with_freedom(),
        DnsEngine::shared(),
        false,
        None,
    )
    .unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "bridge-child-id-reuse".to_string(),
        bridge_dial(port, "bridge-child-id-reuse"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        1,
    );
    let (mut parent, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("initial parent dial timeout")
        .expect("accept parent");
    accept_rvs_parent(&mut parent, &[0x9a, 0x06, 0x01, 0xe1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();

    let metrics = supervisor
        .test_metrics
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("parent metrics");
    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"first-child-generation",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut parent, 2, b"first-child-generation").await;
    assert_eq!(metrics.application_child_count(), 1);

    // A concurrent monitor's empty-parent decision cannot retire an admitted
    // child. Once the first generation ends, a duplicate End is harmless and
    // the same parent-local ID may be admitted as a new generation.
    assert!(!metrics.request_empty_parent_retirement());
    parent
        .write_all(&crate::mux::encode_mux_end(2))
        .await
        .unwrap();
    let first_end = tokio::time::timeout(
        Duration::from_secs(3),
        crate::mux::read_mux_frame(&mut parent),
    )
    .await
    .expect("first child End response timed out")
    .expect("read first child End");
    assert_eq!(first_end.mux_id, 2);
    assert_eq!(first_end.status, crate::mux::MuxStatus::End);
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.application_child_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first child generation releases owner count");

    parent
        .write_all(&crate::mux::encode_mux_end(2))
        .await
        .unwrap();
    parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"reused-child-generation",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut parent, 2, b"reused-child-generation").await;
    assert_eq!(metrics.application_child_count(), 1);
    parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"reused-child-still-live").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut parent, 2, b"reused-child-still-live").await;

    supervisor.shutdown().await;
    assert_parent_closed(&mut parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn closing_parent_remains_owned_until_worker_task_completion() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = RuntimeRouter::new(
        None,
        outbound_manager_with_freedom(),
        DnsEngine::shared(),
        false,
        None,
    )
    .unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "bridge-closing-owned-slot".to_string(),
        bridge_dial(port, "bridge-closing-owned-slot"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        1,
    );
    let (mut parent, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("initial parent dial timeout")
        .expect("accept parent");
    accept_rvs_parent(&mut parent, &[0x9a, 0x06, 0x01, 0xe2])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();

    let metrics = supervisor
        .test_metrics
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("parent metrics");
    let worker_entered = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let release_worker = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    metrics.install_worker_completion_barrier(
        std::sync::Arc::clone(&worker_entered),
        std::sync::Arc::clone(&release_worker),
    );

    parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xe3]).unwrap(),
        )
        .await
        .unwrap();
    parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), worker_entered.wait())
        .await
        .expect("parent worker did not reach the deterministic closing barrier");
    assert_parent_closed(&mut parent).await;

    // The parent Mux task has closed, but the worker's owned task has not
    // completed. At the one-worker cap, a monitor pass cannot reuse that slot.
    let before_closing_tick = supervisor.test_monitor_tick_count();
    supervisor
        .wait_for_monitor_tick_after(before_closing_tick)
        .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err(),
        "closing worker slot must remain owned until its task completes"
    );

    release_worker.wait().await;
    let (mut replacement, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
        .await
        .expect("released worker slot did not recover")
        .expect("accept replacement parent");
    accept_rvs_parent(&mut replacement, &[0x9a, 0x06, 0x01, 0xe4])
        .await
        .unwrap();
    supervisor.shutdown().await;
    assert_parent_closed(&mut replacement).await;
}

#[tokio::test]
async fn failed_replacement_registration_preserves_occupied_draining_child() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = RuntimeRouter::new(
        None,
        outbound_manager_with_freedom(),
        DnsEngine::shared(),
        false,
        None,
    )
    .unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "bridge-failed-replacement-preserves-child".to_string(),
        bridge_dial(port, "bridge-failed-replacement-preserves-child"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        2,
    );

    let (mut original_parent, _) = listener.accept().await.unwrap();
    accept_rvs_parent(&mut original_parent, &[0x9a, 0x06, 0x01, 0xd1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();
    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    for id in 2..18u16 {
        let payload = format!("kept-child-{id}");
        original_parent
            .write_all(&crate::mux::encode_mux_new_tcp(
                id,
                &destination,
                payload.as_bytes(),
            ))
            .await
            .unwrap();
        assert_mux_payload(&mut original_parent, id, payload.as_bytes()).await;
    }
    let before_scale = supervisor.test_monitor_tick_count();
    supervisor.wait_for_monitor_tick_after(before_scale).await;

    let (mut empty_parent, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
        .await
        .expect("load must register a second parent")
        .unwrap();
    accept_rvs_parent(&mut empty_parent, &[0x9a, 0x06, 0x01, 0xd2])
        .await
        .unwrap();
    for (parent, random) in [(&mut original_parent, 0xd3), (&mut empty_parent, 0xd4)] {
        parent
            .write_all(
                &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, random])
                    .unwrap(),
            )
            .await
            .unwrap();
        parent
            .write_all(&crate::mux::encode_mux_end(1))
            .await
            .unwrap();
    }
    assert_parent_closed(&mut empty_parent).await;

    let (mut failed_replacement, _) =
        tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("replacement registration attempt did not start")
            .unwrap();
    reject_rvs_parent(&mut failed_replacement).await.unwrap();
    assert_parent_closed(&mut failed_replacement).await;
    for id in 2..18u16 {
        let payload = format!("healthy-during-failed-replacement-{id}");
        original_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut original_parent, id, payload.as_bytes()).await;
    }

    let (mut recovered_parent, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
        .await
        .expect("bounded retry did not recover after failed registration")
        .unwrap();
    accept_rvs_parent(&mut recovered_parent, &[0x9a, 0x06, 0x01, 0xd5])
        .await
        .unwrap();
    recovered_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"recovered-replacement-payload",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut recovered_parent, 2, b"recovered-replacement-payload").await;
    for id in 2..18u16 {
        let payload = format!("healthy-after-recovery-{id}");
        original_parent
            .write_all(&crate::mux::encode_mux_keep_data(id, payload.as_bytes()).unwrap())
            .await
            .unwrap();
        assert_mux_payload(&mut original_parent, id, payload.as_bytes()).await;
    }

    supervisor.shutdown().await;
    assert_parent_closed(&mut original_parent).await;
    assert_parent_closed(&mut recovered_parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn drain_then_parent_eof_reconnects_without_leaking_old_worker() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = RuntimeRouter::new(
        None,
        outbound_manager_with_freedom(),
        DnsEngine::shared(),
        false,
        None,
    )
    .unwrap();
    let mut supervisor = spawn_reverse_bridge(
        "bridge-drain-and-eof".to_string(),
        bridge_dial(port, "bridge-drain-and-eof"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    let (mut original_parent, _) = listener.accept().await.unwrap();
    accept_rvs_parent(&mut original_parent, &[0x9a, 0x06, 0x01, 0xd6])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();

    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    original_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"before-parent-eof",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut original_parent, 2, b"before-parent-eof").await;
    original_parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xd7]).unwrap(),
        )
        .await
        .unwrap();
    original_parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();
    original_parent.shutdown().await.unwrap();

    let (mut replacement_parent, _) =
        tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("DRAIN followed by parent EOF must trigger reconnect")
            .unwrap();
    accept_rvs_parent(&mut replacement_parent, &[0x9a, 0x06, 0x01, 0xd8])
        .await
        .unwrap();
    replacement_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"replacement-after-parent-eof",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut replacement_parent, 2, b"replacement-after-parent-eof").await;
    assert_parent_closed(&mut original_parent).await;

    supervisor.shutdown().await;
    assert_parent_closed(&mut replacement_parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_admission_owns_child_before_active_metric_publication() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "bridge-admission-retirement-order".to_string(),
        bridge_dial(port, "bridge-admission-retirement-order"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        1,
    );

    let (mut parent, _) = listener.accept().await.expect("initial bridge dial");
    accept_rvs_parent(&mut parent, &[0x9a, 0x06, 0x01, 0xc1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();
    let metrics = supervisor
        .test_metrics
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("owned parent metrics");

    // End the control child so the observational active metric is exactly zero.
    parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xc2]).unwrap(),
        )
        .await
        .unwrap();
    parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.active_connections() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("control End should publish zero observational connections");

    let admitted = Arc::new(tokio::sync::Barrier::new(2));
    let resume_metrics = Arc::new(tokio::sync::Barrier::new(2));
    metrics.install_admission_metric_barrier(Arc::clone(&admitted), Arc::clone(&resume_metrics));
    let payload = b"admitted-before-metric-publication";
    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    parent
        .write_all(&crate::mux::encode_mux_new_tcp(2, &destination, payload))
        .await
        .unwrap();

    // The Mux owner has inserted the child but is paused before publishing the
    // observational metric. Retirement must consult the admission owner state.
    admitted.wait().await;
    assert_eq!(metrics.active_connections(), 0);
    assert_eq!(metrics.application_child_count(), 1);
    assert!(!metrics.request_empty_parent_retirement());
    resume_metrics.wait().await;

    assert_mux_payload(&mut parent, 2, payload).await;
    parent
        .write_all(
            &crate::mux::encode_mux_keep_data(2, b"still-usable-after-retirement-check").unwrap(),
        )
        .await
        .unwrap();
    assert_mux_payload(&mut parent, 2, b"still-usable-after-retirement-check").await;

    supervisor.shutdown().await;
    assert_parent_closed(&mut parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_supervisor_recovers_after_temporary_initial_dial_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = spawn_reverse_bridge(
        "failed-dial".to_string(),
        bridge_dial(port, "bridge-in"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    let error = tokio::time::timeout(Duration::from_secs(12), supervisor.wait_ready())
        .await
        .expect("startup readiness reports the bounded initial retry result")
        .expect_err("a closed local port cannot become a registered parent");
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);

    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("supervisor continues retrying after initial failures")
            .unwrap();
        accept_rvs_parent(&mut stream, &[0x9a, 0x06, 0x01, 0xab])
            .await
            .unwrap();
        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(8), async {
        while !server.is_finished() {
            tokio::task::yield_now().await;
            if supervisor.test_control_message_counts().0 > 0 {
                break;
            }
        }
    })
    .await
    .expect("bridge registered after portal became available");
    supervisor.shutdown().await;
    server.await.unwrap();
}

#[tokio::test]
async fn bridge_supervisor_failed_rvs_registration_releases_each_parent() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 19];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&[1, 0]).await.unwrap();
            let mut remainder = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut remainder))
                .await
                .expect("failed RVS registration closes its parent")
                .unwrap();
            assert!(remainder.is_empty());
        }
        3usize
    });

    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = spawn_reverse_bridge(
        "failed-registration".to_string(),
        bridge_dial(port, "bridge-in"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    let error = tokio::time::timeout(Duration::from_secs(12), supervisor.wait_ready())
        .await
        .expect("failed registration retry budget is bounded")
        .expect_err("invalid portal response cannot publish a healthy worker");
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
    supervisor.shutdown().await;
    assert_eq!(server.await.unwrap(), 3);
}

#[tokio::test]
async fn bridge_supervisor_reconnects_after_unexpected_parent_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (second_parent_tx, second_parent_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        accept_rvs_parent(&mut first, &[0x9a, 0x06, 0x01, 0xab])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(first);

        let (mut second, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("bridge reconnect deadline")
            .unwrap();
        accept_rvs_parent(&mut second, &[0x9a, 0x06, 0x01, 0xcd])
            .await
            .unwrap();
        let _ = second_parent_tx.send(());
        let mut tail = Vec::new();
        let close = tokio::time::timeout(Duration::from_secs(3), second.read_to_end(&mut tail))
            .await
            .expect("supervisor shutdown closes replacement parent");
        if let Err(error) = close {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        assert!(tail.is_empty(), "replacement parent sent unexpected bytes");
        2usize
    });

    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = spawn_reverse_bridge(
        "parent-eof-reconnect".to_string(),
        bridge_dial(port, "bridge-in"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    supervisor
        .wait_ready()
        .await
        .expect("first active parent ready");
    tokio::time::timeout(Duration::from_secs(8), second_parent_rx)
        .await
        .expect("replacement parent registered after EOF")
        .unwrap();
    supervisor.shutdown().await;
    assert_eq!(server.await.unwrap(), 2);
}

#[tokio::test]
async fn saturated_pool_shutdown_joins_all_occupied_draining_parents() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = super::spawn_reverse_bridge_with_test_cap(
        "saturated-pool-shutdown".to_string(),
        bridge_dial(port, "saturated-pool-shutdown"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
        2,
    );

    let (mut first_parent, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("initial parent dial timeout")
        .expect("accept initial parent");
    accept_rvs_parent(&mut first_parent, &[0x9a, 0x06, 0x01, 0xd1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();
    let metrics = Arc::clone(&supervisor.test_metrics);
    let first_metrics = metrics.lock().unwrap()[0].clone();
    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());

    first_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"first-child-before-full-pool-drain",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut first_parent, 2, b"first-child-before-full-pool-drain").await;
    first_parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xd2]).unwrap(),
        )
        .await
        .unwrap();
    first_parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();

    let before_replacement = supervisor.test_monitor_tick_count();
    tokio::time::timeout(Duration::from_secs(3), async {
        while first_metrics.state() != crate::vless::reverse::ControlState::Drain {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first parent must enter DRAIN");
    supervisor
        .wait_for_monitor_tick_after(before_replacement)
        .await;

    let (mut second_parent, _) = tokio::time::timeout(Duration::from_secs(8), listener.accept())
        .await
        .expect("DRAIN did not schedule the second owned parent")
        .expect("accept second parent");
    accept_rvs_parent(&mut second_parent, &[0x9a, 0x06, 0x01, 0xd3])
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let workers = metrics.lock().unwrap().clone();
            if workers.len() >= 2
                && workers[1].control_opened()
                && workers[1].state() == crate::vless::reverse::ControlState::Active
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second parent must be an owned ACTIVE worker");

    second_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"second-child-before-saturated-drain",
        ))
        .await
        .unwrap();
    assert_mux_payload(
        &mut second_parent,
        2,
        b"second-child-before-saturated-drain",
    )
    .await;
    second_parent
        .write_all(
            &crate::mux::encode_mux_keep_data(1, &[0x08, 0x01, 0x9a, 0x06, 0x01, 0xd4]).unwrap(),
        )
        .await
        .unwrap();
    second_parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let workers = metrics.lock().unwrap().clone();
            if workers.len() >= 2
                && workers[1].state() == crate::vless::reverse::ControlState::Drain
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second parent must enter DRAIN");

    for _ in 0..2 {
        let before_monitor = supervisor.test_monitor_tick_count();
        supervisor.wait_for_monitor_tick_after(before_monitor).await;
    }
    first_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"first-child-before-shutdown").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut first_parent, 2, b"first-child-before-shutdown").await;
    second_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"second-child-before-shutdown").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut second_parent, 2, b"second-child-before-shutdown").await;

    // Both worker slots are occupied by draining parents with healthy children.
    // Explicit supervisor shutdown must still join and close every owner.
    supervisor.shutdown().await;
    assert_parent_closed(&mut first_parent).await;
    assert_parent_closed(&mut second_parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_supervisor_keeps_drained_child_alive_and_joins_it_on_shutdown() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outbounds = outbound_manager_with_freedom();
    let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor = spawn_reverse_bridge(
        "draining-child-shutdown".to_string(),
        bridge_dial(port, "draining-child-shutdown"),
        router,
        crate::outbound::OutboundConnectRuntime::shared(),
    );

    let (mut first_parent, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("initial parent dial timeout")
        .expect("accept initial parent");
    accept_rvs_parent(&mut first_parent, &[0x9a, 0x06, 0x01, 0xa1])
        .await
        .unwrap();
    supervisor.wait_ready().await.unwrap();

    let destination = VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port());
    first_parent
        .write_all(&crate::mux::encode_mux_new_tcp(
            2,
            &destination,
            b"before-drain",
        ))
        .await
        .unwrap();
    assert_mux_payload(&mut first_parent, 2, b"before-drain").await;

    let drain_control = [0x08, 0x01, 0x9a, 0x06, 0x01, 0xa2];
    first_parent
        .write_all(&crate::mux::encode_mux_keep_data(1, &drain_control).unwrap())
        .await
        .unwrap();
    first_parent
        .write_all(&crate::mux::encode_mux_end(1))
        .await
        .unwrap();

    let (mut replacement_parent, _) =
        tokio::time::timeout(Duration::from_secs(8), listener.accept())
            .await
            .expect("DRAIN did not schedule a replacement parent")
            .expect("accept replacement parent");
    accept_rvs_parent(&mut replacement_parent, &[0x9a, 0x06, 0x01, 0xa3])
        .await
        .unwrap();

    // The DRAIN and control End affect only the worker's selection state.
    // Its existing application child continues to transfer exact payloads.
    first_parent
        .write_all(&crate::mux::encode_mux_keep_data(2, b"after-drain").unwrap())
        .await
        .unwrap();
    assert_mux_payload(&mut first_parent, 2, b"after-drain").await;

    // Shutdown while both the draining parent and its application child are
    // still owned. Joining the supervisor must close both parents promptly.
    supervisor.shutdown().await;
    assert_parent_closed(&mut first_parent).await;
    assert_parent_closed(&mut replacement_parent).await;
    echo_task.abort();
    let _ = echo_task.await;
}

async fn assert_mux_payload(stream: &mut tokio::net::TcpStream, id: u16, expected: &[u8]) {
    let frame = tokio::time::timeout(Duration::from_secs(3), crate::mux::read_mux_frame(stream))
        .await
        .expect("Mux payload response timeout")
        .expect("read Mux payload response");
    assert_eq!(frame.mux_id, id);
    assert_eq!(frame.status, crate::mux::MuxStatus::Keep);
    match frame.command {
        crate::mux::MuxCommand::Data { payload } => assert_eq!(payload.as_ref(), expected),
        other => panic!("expected data response, got {other:?}"),
    }
}

async fn assert_parent_closed(stream: &mut tokio::net::TcpStream) {
    let mut byte = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
        .await
        .expect("bridge parent shutdown timeout");
    match result {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Ok(n) => panic!("unexpected {n} bytes after parent shutdown"),
        Err(error) => panic!("parent shutdown returned unexpected error: {error}"),
    }
}

#[tokio::test]
async fn bridge_supervisor_instances_and_repeated_lifecycles_are_independent() {
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let port_b = listener_b.local_addr().unwrap().port();
    let (ready_a_tx, ready_a_rx) = tokio::sync::oneshot::channel();
    let (ready_b_tx, ready_b_rx) = tokio::sync::oneshot::channel();
    let server_a = tokio::spawn(async move {
        let (mut stream, _) = listener_a.accept().await.unwrap();
        accept_rvs_parent(&mut stream, &[0x9a, 0x06, 0x01, 0xaa])
            .await
            .unwrap();
        let _ = ready_a_tx.send(());
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
    });
    let server_b = tokio::spawn(async move {
        let (mut stream, _) = listener_b.accept().await.unwrap();
        accept_rvs_parent(&mut stream, &[0x9a, 0x06, 0x01, 0xbb])
            .await
            .unwrap();
        let _ = ready_b_tx.send(());
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
    });

    let outbounds_a = outbound_manager_with_freedom();
    let router_a = RuntimeRouter::new(None, outbounds_a, DnsEngine::shared(), false, None).unwrap();
    let outbounds_b = outbound_manager_with_freedom();
    let router_b = RuntimeRouter::new(None, outbounds_b, DnsEngine::shared(), false, None).unwrap();
    let mut supervisor_a = spawn_reverse_bridge(
        "independent-a".to_string(),
        bridge_dial(port_a, "bridge-a"),
        router_a,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    let mut supervisor_b = spawn_reverse_bridge(
        "independent-b".to_string(),
        bridge_dial(port_b, "bridge-b"),
        router_b,
        crate::outbound::OutboundConnectRuntime::shared(),
    );
    supervisor_a.wait_ready().await.unwrap();
    supervisor_b.wait_ready().await.unwrap();
    ready_a_rx.await.unwrap();
    ready_b_rx.await.unwrap();

    supervisor_a.shutdown().await;
    server_a.await.unwrap();
    assert!(
        !server_b.is_finished(),
        "closing one supervisor cannot stop its independent peer"
    );
    supervisor_b.shutdown().await;
    server_b.await.unwrap();

    // Reuse a completed startup owner on the same tag/configuration boundary.
    for cycle in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            accept_rvs_parent(&mut stream, &[0x9a, 0x06, 0x01, cycle as u8])
                .await
                .unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
        });
        let outbounds = outbound_manager_with_freedom();
        let router = RuntimeRouter::new(None, outbounds, DnsEngine::shared(), false, None).unwrap();
        let mut supervisor = spawn_reverse_bridge(
            "reused-supervisor".to_string(),
            bridge_dial(port, "bridge-in"),
            router,
            crate::outbound::OutboundConnectRuntime::shared(),
        );
        supervisor.wait_ready().await.unwrap();
        supervisor.shutdown().await;
        server.await.unwrap();
    }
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

#[tokio::test]
async fn routed_dispatch_rejects_reverse_tagged_vless_outbound() {
    let outbound = serde_json::from_str::<crate::config::xray::raw::OutboundObject>(
        r#"{"tag": "bridge-out", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 1, "id": "00000000-0000-0000-0000-000000000001", "encryption": "none", "reverse": {"tag": "bridge-in"}}}"#,
    )
    .expect("bridge outbound json");
    let manager = RuntimeOutboundManager::new();
    manager
        .register_startup_outbound(&outbound)
        .expect("register bridge outbound");

    let result = crate::routing::connect_routed_outbound(
        "bridge-out",
        &VlessDestination::Ip("127.0.0.1".parse().unwrap(), 2),
        &manager,
        crate::outbound::OutboundConnectRuntime::shared(),
        crate::routing::NetworkKind::Tcp,
    )
    .await;
    let err = match result {
        Ok(_) => panic!("routed dispatch must reject a reverse bridge outbound"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("reverse bridge"));
}
