use std::sync::Arc;

use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;

use super::ReverseEndpoint;
use crate::mux::MuxClientWorker;
use crate::runtime::RuntimeOutboundManager;
use crate::vless::config::VlessClient;
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::{
    dispatch_reverse_tcp, PortalWorker, ReverseRegistry, ReverseRegistryConfig,
    MAX_REVERSE_WORKERS_PER_TAG,
};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn test_registry(max_workers: usize) -> (Arc<ReverseRegistry>, Arc<RuntimeOutboundManager>) {
    let registry = ReverseRegistry::new(ReverseRegistryConfig {
        max_workers_per_tag: max_workers,
    });
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("freedom")
        .expect("seed outbound");
    (registry, outbound)
}

async fn register_live_parent(
    registry: &Arc<ReverseRegistry>,
    outbound: &Arc<RuntimeOutboundManager>,
    tag: &str,
) -> std::io::Result<(
    crate::vless::reverse::ReverseRegistration,
    tokio::io::DuplexStream,
)> {
    let (client, server) = duplex(8192);
    let reg = registry
        .register_parent(registry.config(), outbound, tag, client)
        .await?;
    Ok((reg, server))
}

async fn peer_bytes_until_eof(mut peer: tokio::io::DuplexStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        peer.read_to_end(&mut bytes),
    )
    .await
    .expect("parent peer EOF deadline")
    .expect("read parent peer to EOF");
    bytes
}

async fn make_portal_worker(
    max_concurrency: u32,
    max_connections: u32,
) -> (
    Arc<PortalWorker>,
    Arc<MuxClientWorker>,
    tokio::io::DuplexStream,
) {
    let (parent, peer) = duplex(128 * 1024);
    let client = MuxClientWorker::spawn(parent, max_concurrency, max_connections).unwrap();
    let worker = PortalWorker::spawn(Arc::clone(&client)).await.unwrap();
    (worker, client, peer)
}

async fn close_portal_worker(worker: &PortalWorker, client: &MuxClientWorker) {
    client.close();
    client.wait_closed().await;
    worker.wait_control_closed().await;
}

async fn hold_tcp_children(
    client: &Arc<MuxClientWorker>,
    count: usize,
) -> Vec<crate::mux::MuxClientStream> {
    let mut children = Vec::new();
    for _ in 0..count {
        children.push(
            client
                .open_tcp(&VlessDestination::Ip("127.0.0.1".parse().unwrap(), 80), &[])
                .await
                .unwrap(),
        );
    }
    children
}

#[test]
fn reverse_registry_rejects_over_limit_registration() {
    block_on(async {
        let limit = 4;
        let (registry, outbound) = test_registry(limit);
        let mut keepalive = Vec::new();
        for _ in 0..limit {
            keepalive.push(
                register_live_parent(&registry, &outbound, "rvs-out")
                    .await
                    .expect("register"),
            );
        }
        let err = match register_live_parent(&registry, &outbound, "rvs-out").await {
            Err(err) => err,
            Ok(_) => panic!("expected over-limit registration to fail"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::ResourceBusy);
        assert_eq!(registry.worker_count_for_tag("rvs-out").await, limit);
    });
}

#[test]
fn rejected_parent_is_closed_without_disturbing_healthy_worker() {
    block_on(async {
        let (registry, outbound) = test_registry(1);
        let (_healthy, healthy_peer) = register_live_parent(&registry, &outbound, "capacity")
            .await
            .unwrap();
        let (client, mut rejected_peer) = duplex(8192);
        let err = match registry
            .register_parent(registry.config(), &outbound, "capacity", client)
            .await
        {
            Err(err) => err,
            Ok(_) => panic!("second worker exceeds capacity"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::ResourceBusy);

        let first = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::mux::read_mux_frame(&mut rejected_peer),
        )
        .await
        .expect("rejected parent must close promptly");
        let close = match first {
            Err(err) => err,
            Ok(frame) => {
                assert_eq!(frame.status, crate::mux::MuxStatus::New);
                tokio::time::timeout(
                    std::time::Duration::from_millis(250),
                    crate::mux::read_mux_frame(&mut rejected_peer),
                )
                .await
                .expect("rejected parent must close after control setup")
                .expect_err("rejected parent must reach EOF")
            }
        };
        assert_eq!(close.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(registry.worker_count_for_tag("capacity").await, 1);

        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 443);
        let child = registry
            .dispatch_tcp("capacity", &destination, b"healthy")
            .await
            .expect("healthy first worker remains dispatchable");
        drop(healthy_peer);
        drop(child);
    });
}

#[test]
fn control_setup_failure_releases_parent_and_initial_state() {
    block_on(async {
        let (registry, outbound) = test_registry(1);
        registry.fail_next_control_setup();
        let (client, peer) = duplex(8192);
        let err = match registry
            .register_parent(registry.config(), &outbound, "failed-first", client)
            .await
        {
            Err(err) => err,
            Ok(_) => panic!("injected control setup failure must reject"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
        let bytes = peer_bytes_until_eof(peer).await;
        assert!(
            bytes.is_empty(),
            "failure happened before control publication"
        );
        assert_eq!(registry.endpoint_count(), 0);
        assert_eq!(registry.pending_count_for_tag("failed-first"), 0);
        assert_eq!(outbound.get_protocol("failed-first"), None);
    });
}

#[test]
fn cancellation_after_mux_creation_closes_parent_and_releases_reservation() {
    block_on(async {
        let (registry, outbound) = test_registry(1);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.set_after_mux_pause(Arc::clone(&entered), release);
        let (client, peer) = duplex(8192);
        let registry_task = Arc::clone(&registry);
        let outbound_task = Arc::clone(&outbound);
        let task = tokio::spawn(async move {
            registry_task
                .register_parent(registry_task.config(), &outbound_task, "cancel-mux", client)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
            .await
            .expect("registration paused after Mux parent creation");
        task.abort();
        let cancelled = match task.await {
            Err(error) => error,
            Ok(_) => panic!("registration task should be cancelled"),
        };
        assert!(cancelled.is_cancelled());
        assert!(peer_bytes_until_eof(peer).await.is_empty());
        assert_eq!(registry.pending_count_for_tag("cancel-mux"), 0);
        assert_eq!(registry.endpoint_count(), 0);
        assert_eq!(outbound.get_protocol("cancel-mux"), None);
    });
}

#[test]
fn cancellation_while_waiting_for_commit_closes_control_and_parent_tasks() {
    block_on(async {
        let (registry, outbound) = test_registry(1);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.set_before_commit_pause(Arc::clone(&entered), release);
        let (client, peer) = duplex(8192);
        let registry_task = Arc::clone(&registry);
        let outbound_task = Arc::clone(&outbound);
        let task = tokio::spawn(async move {
            registry_task
                .register_parent(
                    registry_task.config(),
                    &outbound_task,
                    "cancel-commit",
                    client,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
            .await
            .expect("registration paused at commit boundary");
        let mut peer = peer;
        let control = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::mux::read_mux_frame(&mut peer),
        )
        .await
        .expect("control setup frame deadline")
        .expect("control setup frame");
        assert_eq!(control.status, crate::mux::MuxStatus::New);
        task.abort();
        let cancelled = match task.await {
            Err(error) => error,
            Ok(_) => panic!("registration task should be cancelled"),
        };
        assert!(cancelled.is_cancelled());
        let mut rest = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer.read_to_end(&mut rest),
        )
        .await
        .expect("parent closes after commit cancellation")
        .expect("read parent closure");
        assert_eq!(registry.pending_count_for_tag("cancel-commit"), 0);
        assert_eq!(registry.endpoint_count(), 0);
        assert_eq!(outbound.get_protocol("cancel-commit"), None);
    });
}

#[test]
fn endpoint_removal_during_registration_prevents_stale_publication() {
    block_on(async {
        let (registry, outbound) = test_registry(2);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.set_before_commit_pause(Arc::clone(&entered), Arc::clone(&release));
        let (client, peer) = duplex(8192);
        let registry_task = Arc::clone(&registry);
        let outbound_task = Arc::clone(&outbound);
        let task = tokio::spawn(async move {
            registry_task
                .register_parent(
                    registry_task.config(),
                    &outbound_task,
                    "remove-race",
                    client,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
            .await
            .expect("registration reached commit boundary");
        registry.remove_endpoint("remove-race").await;
        release.notify_one();
        let result = task.await.expect("registration task joined");
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("stale registration must not publish"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        let _ = peer_bytes_until_eof(peer).await;
        assert_eq!(registry.endpoint_count(), 0);
        assert_eq!(registry.pending_count_for_tag("remove-race"), 0);
        assert_eq!(outbound.get_protocol("remove-race"), None);
    });
}

#[test]
fn removing_reverse_user_during_registration_prevents_stale_publication() {
    block_on(async {
        let (registry, outbound) = test_registry(2);
        let user_id = uuid::Uuid::parse_str("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap();
        let users = Arc::new(crate::vless::user_manager::VlessUserManager::new(
            "dynamic-in",
            vec![VlessClient {
                id: user_id,
                email: Some("reverse-user@test".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: Some("remove-user-race".to_string()),
            }],
        ));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.set_before_commit_pause(Arc::clone(&entered), Arc::clone(&release));
        let (client, peer) = duplex(8192);
        let registry_task = Arc::clone(&registry);
        let outbound_task = Arc::clone(&outbound);
        let users_task = Arc::clone(&users);
        let task = tokio::spawn(async move {
            registry_task
                .register_parent_for_user(
                    registry_task.config(),
                    &outbound_task,
                    &users_task,
                    &user_id,
                    "remove-user-race",
                    client,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
            .await
            .expect("registration reached commit boundary");

        {
            let _lifecycle = outbound.reverse_lifecycle_guard();
            users
                .remove_user_by_email("reverse-user@test")
                .expect("remove authenticated user");
            outbound
                .remove_user_reverse_tag_locked("remove-user-race")
                .expect("retire the removed user's route epoch");
        }
        release.notify_one();
        let err = match task.await.expect("registration task joined") {
            Err(err) => err,
            Ok(_) => panic!("removed user must not publish a parent"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let _ = peer_bytes_until_eof(peer).await;
        assert_eq!(registry.endpoint_count(), 0);
        assert_eq!(registry.pending_count_for_tag("remove-user-race"), 0);
        assert_eq!(outbound.get_protocol("remove-user-race"), None);
    });
}

#[test]
fn stale_registration_cleanup_cannot_remove_replacement_endpoint() {
    block_on(async {
        let (registry, outbound) = test_registry(4);
        let (old_registration, old_peer) =
            register_live_parent(&registry, &outbound, "replace-endpoint")
                .await
                .expect("old endpoint parent");
        registry.remove_endpoint("replace-endpoint").await;
        let (replacement, mut replacement_peer) =
            register_live_parent(&registry, &outbound, "replace-endpoint")
                .await
                .expect("replacement endpoint parent");
        drop(old_registration);
        let _ = peer_bytes_until_eof(old_peer).await;
        assert_eq!(registry.worker_count_for_tag("replace-endpoint").await, 1);

        let destination = VlessDestination::Domain("target.example".to_string(), 443);
        let child = registry
            .dispatch_tcp("replace-endpoint", &destination, b"replacement")
            .await
            .expect("replacement endpoint remains dispatchable");
        let first = crate::mux::read_mux_frame(&mut replacement_peer)
            .await
            .expect("replacement control child");
        assert_eq!(first.status, crate::mux::MuxStatus::New);
        let second = crate::mux::read_mux_frame(&mut replacement_peer)
            .await
            .expect("replacement data child");
        assert_eq!(second.status, crate::mux::MuxStatus::New);
        drop(child);
        replacement.close().await;
        let _ = peer_bytes_until_eof(replacement_peer).await;
    });
}

#[test]
fn competing_registrations_never_exceed_worker_capacity() {
    block_on(async {
        let limit = 1;
        let (registry, outbound) = test_registry(limit);
        let barrier = Arc::new(Barrier::new(5));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let registry = Arc::clone(&registry);
            let outbound = Arc::clone(&outbound);
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let (parent, peer) = duplex(8192);
                barrier.wait().await;
                let result = registry
                    .register_parent(registry.config(), &outbound, "capacity-race", parent)
                    .await;
                (result, peer)
            }));
        }
        barrier.wait().await;
        let mut registrations = Vec::new();
        let mut successful_peers = Vec::new();
        let mut rejected_peers = Vec::new();
        for task in tasks {
            let (result, peer) = task.await.expect("registration task");
            match result {
                Ok(registration) => {
                    registrations.push(registration);
                    successful_peers.push(peer);
                }
                Err(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::ResourceBusy);
                    rejected_peers.push(peer);
                }
            }
        }
        assert_eq!(registrations.len(), 1);
        assert_eq!(registry.worker_count_for_tag("capacity-race").await, 1);
        for peer in rejected_peers {
            let _ = peer_bytes_until_eof(peer).await;
        }
        drop(successful_peers);
    });
}

#[test]
fn failed_registration_does_not_remove_concurrent_success() {
    block_on(async {
        let (registry, outbound) = test_registry(2);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.set_after_mux_pause(Arc::clone(&entered), Arc::clone(&release));
        let (failed_parent, failed_peer) = duplex(8192);
        let registry_task = Arc::clone(&registry);
        let outbound_task = Arc::clone(&outbound);
        let failed_task = tokio::spawn(async move {
            registry_task
                .register_parent(
                    registry_task.config(),
                    &outbound_task,
                    "shared-rollback",
                    failed_parent,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), entered.notified())
            .await
            .expect("first registration paused after parent creation");

        let (successful, successful_peer) =
            register_live_parent(&registry, &outbound, "shared-rollback")
                .await
                .expect("concurrent registration commits");
        failed_task.abort();
        let cancelled = match failed_task.await {
            Err(error) => error,
            Ok(_) => panic!("failed registration task should be cancelled"),
        };
        assert!(cancelled.is_cancelled());
        let _ = peer_bytes_until_eof(failed_peer).await;
        assert_eq!(registry.worker_count_for_tag("shared-rollback").await, 1);
        assert_eq!(
            outbound.get_protocol("shared-rollback"),
            Some(crate::runtime::OutboundProtocol::Reverse)
        );
        let destination = VlessDestination::Domain("target.example".to_string(), 443);
        assert!(registry
            .dispatch_tcp("shared-rollback", &destination, b"ok")
            .await
            .is_ok());
        drop(successful);
        drop(successful_peer);
    });
}

#[test]
fn non_reverse_outbound_collision_rejects_and_closes_parent() {
    block_on(async {
        let (registry, outbound) = test_registry(2);
        outbound
            .add_outbound(crate::runtime::encode_freedom_outbound("collision"))
            .expect("install ordinary outbound");
        let (parent, peer) = duplex(8192);
        let err = match registry
            .register_parent(registry.config(), &outbound, "collision", parent)
            .await
        {
            Err(err) => err,
            Ok(_) => panic!("non-Reverse outbound collision must reject"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(peer_bytes_until_eof(peer).await.is_empty());
        assert_eq!(
            outbound.get_protocol("collision"),
            Some(crate::runtime::OutboundProtocol::Freedom)
        );
        assert_eq!(registry.endpoint_count(), 0);
    });
}

#[test]
fn reverse_user_removal_preserves_ordinary_outbound_with_same_tag() {
    block_on(async {
        let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
        let outbound = RuntimeOutboundManager::new();
        outbound.attach_reverse_registry(Arc::clone(&registry));
        outbound
            .add_outbound(crate::runtime::encode_freedom_outbound("shared-tag"))
            .expect("add ordinary outbound");

        registry.remove_user_outbound(&outbound, "shared-tag").await;

        assert_eq!(
            outbound.get_protocol("shared-tag"),
            Some(crate::runtime::OutboundProtocol::Freedom)
        );
        assert_eq!(registry.endpoint_count(), 0);
    });
}

#[test]
fn same_tag_parents_share_endpoint_and_close_independently() {
    block_on(async {
        let (registry, outbound) = test_registry(4);
        let (first, first_peer) = register_live_parent(&registry, &outbound, "shared-tag")
            .await
            .expect("first parent");
        let (second, mut second_peer) = register_live_parent(&registry, &outbound, "shared-tag")
            .await
            .expect("second parent");
        assert_eq!(registry.worker_count_for_tag("shared-tag").await, 2);
        first.close().await;
        let _ = peer_bytes_until_eof(first_peer).await;
        assert_eq!(registry.worker_count_for_tag("shared-tag").await, 1);

        let destination = VlessDestination::Domain("target.example".to_string(), 443);
        let child = registry
            .dispatch_tcp("shared-tag", &destination, b"remaining")
            .await
            .expect("remaining parent is dispatchable");
        let _control = crate::mux::read_mux_frame(&mut second_peer)
            .await
            .expect("control child");
        let child_frame = crate::mux::read_mux_frame(&mut second_peer)
            .await
            .expect("routed child");
        assert_eq!(child_frame.status, crate::mux::MuxStatus::New);
        drop(child);
        second.close().await;
        let _ = peer_bytes_until_eof(second_peer).await;
    });
}

#[test]
fn close_waits_for_parent_and_control_task_completion() {
    block_on(async {
        let (registry, outbound) = test_registry(1);
        let (registration, peer) = register_live_parent(&registry, &outbound, "task-close")
            .await
            .expect("parent registration");
        registration.close().await;
        let _ = peer_bytes_until_eof(peer).await;
        assert_eq!(registry.worker_count_for_tag("task-close").await, 0);
        assert_eq!(registry.pending_count_for_tag("task-close"), 0);
    });
}

#[test]
fn reverse_registry_accepts_exactly_at_limit() {
    block_on(async {
        let limit = MAX_REVERSE_WORKERS_PER_TAG;
        let (registry, outbound) = test_registry(limit);
        let mut keepalive = Vec::new();
        for _ in 0..limit {
            let (reg, server) = register_live_parent(&registry, &outbound, "tag-limit")
                .await
                .expect("at-limit register");
            keepalive.push((reg, server));
        }
        assert_eq!(registry.worker_count_for_tag("tag-limit").await, limit);
        drop(keepalive);
    });
}

#[test]
fn reverse_registry_concurrent_same_tag_registrations() {
    block_on(async {
        let limit = 8;
        let (registry, outbound) = test_registry(limit);
        let barrier = Arc::new(Barrier::new(limit + 1));
        let mut tasks = Vec::new();
        for _ in 0..limit {
            let registry = Arc::clone(&registry);
            let outbound = Arc::clone(&outbound);
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                register_live_parent(&registry, &outbound, "concurrent").await
            }));
        }
        barrier.wait().await;
        let mut keepalive = Vec::new();
        for task in tasks {
            let (reg, server) = task
                .await
                .expect("join concurrent registration task")
                .expect("concurrent registration");
            keepalive.push((reg, server));
        }
        assert_eq!(keepalive.len(), limit);
        assert_eq!(registry.worker_count_for_tag("concurrent").await, limit);
        drop(keepalive);
    });
}

#[test]
fn reverse_stale_cleanup_does_not_remove_replacement_worker() {
    block_on(async {
        let (registry, outbound) = test_registry(8);
        let (reg_a, _server_a) = register_live_parent(&registry, &outbound, "stale-tag")
            .await
            .expect("register A");
        let (_reg_b, _server_b) = register_live_parent(&registry, &outbound, "stale-tag")
            .await
            .expect("register B");
        assert_eq!(registry.worker_count_for_tag("stale-tag").await, 2);

        drop(reg_a);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        while registry.worker_count_for_tag("stale-tag").await > 1
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        assert_eq!(registry.worker_count_for_tag("stale-tag").await, 1);
    });
}

#[test]
fn reverse_parent_close_during_concurrent_registration() {
    block_on(async {
        let (registry, outbound) = test_registry(8);
        let (reg_a, server_a) = register_live_parent(&registry, &outbound, "race-tag")
            .await
            .expect("register A");
        let barrier = Arc::new(Barrier::new(2));
        let registry_b = Arc::clone(&registry);
        let outbound_b = Arc::clone(&outbound);
        let barrier_b = Arc::clone(&barrier);
        let register_b = tokio::spawn(async move {
            barrier_b.wait().await;
            register_live_parent(&registry_b, &outbound_b, "race-tag").await
        });
        barrier.wait().await;
        drop(server_a);
        reg_a.wait_until_closed().await;
        drop(reg_a);
        let (_reg_b, _server_b) = register_b
            .await
            .expect("join register B")
            .expect("register B");
        assert_eq!(registry.worker_count_for_tag("race-tag").await, 1);
    });
}

#[test]
fn reverse_disconnect_then_register_then_drop_old_registration() {
    block_on(async {
        let (registry, outbound) = test_registry(8);
        let (reg_a, server_a) = register_live_parent(&registry, &outbound, "order-tag")
            .await
            .expect("register A");
        drop(server_a);
        reg_a.wait_until_closed().await;

        let (_reg_b, _server_b) = register_live_parent(&registry, &outbound, "order-tag")
            .await
            .expect("register B");

        drop(reg_a);
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        assert_eq!(registry.worker_count_for_tag("order-tag").await, 1);
    });
}

#[test]
fn reverse_worker_picker_skips_closed_and_full_workers() {
    block_on(async {
        let (registry, outbound) = test_registry(4);
        let (reg_closed, server_closed) = register_live_parent(&registry, &outbound, "pick-tag")
            .await
            .expect("closed worker");
        drop(server_closed);
        reg_closed.wait_until_closed().await;
        drop(reg_closed);

        let (reg_live, server_live) = register_live_parent(&registry, &outbound, "pick-tag")
            .await
            .expect("live worker");
        let bridge_task = tokio::spawn(async move {
            let mut server = server_live;
            while let Ok(frame) = crate::mux::read_mux_frame(&mut server).await {
                if frame.status == crate::mux::MuxStatus::New {
                    let session_id = frame.id();
                    if let crate::mux::MuxCommand::Tcp {
                        initial_payload, ..
                    } = frame.command
                    {
                        if initial_payload.is_empty() {
                            continue;
                        }
                        let keep = crate::mux::encode_mux_keep_data(session_id, &initial_payload)
                            .expect("keep");
                        server.write_all(&keep).await.ok();
                    }
                }
            }
        });

        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 9);
        let payload = b"picker-live";
        let mut child = dispatch_reverse_tcp(&registry, "pick-tag", &destination, payload)
            .await
            .expect("live worker should be selected");
        let mut buf = [0u8; 16];
        let n = child.read(&mut buf).await.expect("read echo");
        assert_eq!(&buf[..n], payload);

        let err = match dispatch_reverse_tcp(&registry, "missing-tag", &destination, &[]).await {
            Err(err) => err,
            Ok(_) => panic!("missing tag must fail"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        drop(child);
        drop(reg_live);
        bridge_task.abort();
    });
}

#[test]
fn reverse_picker_two_pass_selection_prefers_available_active_and_least_active() {
    block_on(async {
        let endpoint = ReverseEndpoint::new("pick", 1);
        let (more_active, more_active_client, _peer_a) = make_portal_worker(8, 32).await;
        let (less_active, less_active_client, _peer_b) = make_portal_worker(8, 32).await;
        let _held = hold_tcp_children(&more_active_client, 1).await;
        endpoint.add_worker(Arc::clone(&more_active), 8).unwrap();
        endpoint.add_worker(Arc::clone(&less_active), 8).unwrap();
        assert!(Arc::ptr_eq(
            &endpoint.pick_worker().await.unwrap(),
            &less_active
        ));

        less_active.mark_draining_for_test();
        assert!(Arc::ptr_eq(
            &endpoint.pick_worker().await.unwrap(),
            &more_active
        ));
        more_active.mark_draining_for_test();
        assert!(Arc::ptr_eq(
            &endpoint.pick_worker().await.unwrap(),
            &less_active
        ));
        close_portal_worker(&more_active, &more_active_client).await;
        close_portal_worker(&less_active, &less_active_client).await;
    });
}

#[test]
fn reverse_picker_uses_nonfull_draining_worker_when_active_workers_are_full() {
    block_on(async {
        let endpoint = ReverseEndpoint::new("pick-full", 1);
        let (active, active_client, _active_peer) = make_portal_worker(2, 8).await;
        let (draining, draining_client, _draining_peer) = make_portal_worker(4, 8).await;
        let _held = hold_tcp_children(&active_client, 1).await;
        assert!(active.is_full());
        draining.mark_draining_for_test();
        endpoint.add_worker(Arc::clone(&active), 8).unwrap();
        endpoint.add_worker(Arc::clone(&draining), 8).unwrap();
        assert!(Arc::ptr_eq(
            &endpoint.pick_worker().await.unwrap(),
            &draining
        ));
        close_portal_worker(&active, &active_client).await;
        close_portal_worker(&draining, &draining_client).await;
    });
}

#[test]
fn reverse_picker_excludes_closed_and_all_full_workers() {
    block_on(async {
        let endpoint = ReverseEndpoint::new("pick-closed", 1);
        let (closed, closed_client, closed_peer) = make_portal_worker(2, 8).await;
        let (full, full_client, _full_peer) = make_portal_worker(2, 8).await;
        let _held_full = hold_tcp_children(&full_client, 1).await;
        endpoint.add_worker(Arc::clone(&closed), 8).unwrap();
        endpoint.add_worker(Arc::clone(&full), 8).unwrap();
        drop(closed_peer);
        closed_client.wait_closed().await;
        assert!(endpoint.pick_worker().await.is_none());
        close_portal_worker(&closed, &closed_client).await;
        close_portal_worker(&full, &full_client).await;
    });
}

#[test]
fn reverse_picker_lifetime_capacity_makes_worker_unavailable() {
    block_on(async {
        let endpoint = ReverseEndpoint::new("pick-capacity", 1);
        let (worker, client, _peer) = make_portal_worker(8, 2).await;
        let _one_lifetime_child = hold_tcp_children(&client, 1).await;
        assert!(
            worker.is_full(),
            "control plus one app child reaches lifetime cap"
        );
        endpoint.add_worker(Arc::clone(&worker), 8).unwrap();
        assert!(endpoint.pick_worker().await.is_none());
        close_portal_worker(&worker, &client).await;
    });
}

#[test]
fn reverse_picker_concurrent_selection_and_parent_close_is_bounded() {
    block_on(async {
        let endpoint = Arc::new(ReverseEndpoint::new("pick-race", 1));
        let (worker, client, peer) = make_portal_worker(8, 64).await;
        endpoint.add_worker(Arc::clone(&worker), 8).unwrap();
        let barrier = Arc::new(Barrier::new(17));
        let mut selections = Vec::new();
        for _ in 0..16 {
            let endpoint = Arc::clone(&endpoint);
            let barrier = Arc::clone(&barrier);
            selections.push(tokio::spawn(async move {
                barrier.wait().await;
                endpoint.pick_worker().await
            }));
        }
        barrier.wait().await;
        drop(peer);
        client.close();
        for selection in selections {
            if let Some(selected) = selection.await.unwrap() {
                assert!(selected.closed() || selected.is_full() || !selected.is_draining());
            }
        }
        client.wait_closed().await;
        worker.wait_control_closed().await;
        assert!(endpoint.pick_worker().await.is_none());
    });
}

#[test]
fn reverse_concurrent_registration_and_dispatch() {
    block_on(async {
        let (registry, outbound) = test_registry(4);
        let (reg, server) = register_live_parent(&registry, &outbound, "dispatch-tag")
            .await
            .expect("register");
        let bridge_task = tokio::spawn(async move {
            let mut server = server;
            while let Ok(frame) = crate::mux::read_mux_frame(&mut server).await {
                if frame.status == crate::mux::MuxStatus::New {
                    let session_id = frame.id();
                    if let crate::mux::MuxCommand::Tcp {
                        initial_payload, ..
                    } = frame.command
                    {
                        if initial_payload.is_empty() {
                            continue;
                        }
                        let keep = crate::mux::encode_mux_keep_data(session_id, &initial_payload)
                            .expect("keep");
                        server.write_all(&keep).await.ok();
                    }
                }
            }
        });

        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 443);
        let payload = b"concurrent-dispatch";
        let mut child = dispatch_reverse_tcp(&registry, "dispatch-tag", &destination, payload)
            .await
            .expect("dispatch");
        let mut buf = [0u8; 32];
        let n = child.read(&mut buf).await.expect("read echo");
        assert_eq!(&buf[..n], payload);
        drop(child);
        drop(reg);
        bridge_task.abort();
    });
}

#[test]
fn reverse_active_child_count_decrements_after_child_drop() {
    block_on(async {
        let (client_side, server_side) = duplex(8192);
        let worker = crate::mux::MuxClientWorker::spawn(server_side, 4, 32).expect("worker");
        let baseline = worker.active_connections();
        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
        let stream = worker.open_tcp(&destination, &[]).await.expect("open");
        assert_eq!(worker.active_connections(), baseline + 1);
        drop(stream);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        while worker.active_connections() > baseline && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(worker.active_connections(), baseline);
        drop(client_side);
        worker.wait_closed().await;
    });
}
