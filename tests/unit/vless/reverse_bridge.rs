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
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::{run_reverse_bridge_parent, ReverseRegistry};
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
    let bridge_task = tokio::spawn(async move {
        run_reverse_bridge_parent(
            &dial,
            &bridge_router,
            &crate::outbound::OutboundConnectRuntime::shared(),
        )
        .await
    });

    wait_for_reverse_worker(&portal_registry, "rvs-out").await;

    // Open a reverse child through the portal and echo through the bridge.
    let mut child = tokio::time::timeout(
        Duration::from_secs(5),
        portal_registry.dispatch_tcp(
            "rvs-out",
            &VlessDestination::Ip("127.0.0.1".parse().unwrap(), echo_addr.port()),
            b"ping-through-reverse-bridge",
        ),
    )
    .await
    .expect("dispatch timeout")
    .expect("reverse child opened");

    let expected = b"ping-through-reverse-bridge";
    let mut response = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), child.read_exact(&mut response))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(response, expected);

    child.shutdown().await.expect("child shutdown");
    drop(child);
    bridge_task.abort();
    portal_task.abort();
    echo_task.abort();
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
