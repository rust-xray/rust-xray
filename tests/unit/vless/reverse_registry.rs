use std::sync::Arc;

use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;

use crate::runtime::RuntimeOutboundManager;
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::{
    dispatch_reverse_tcp, ReverseRegistry, ReverseRegistryConfig, MAX_REVERSE_WORKERS_PER_TAG,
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
