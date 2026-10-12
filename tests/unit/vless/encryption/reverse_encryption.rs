//! Deterministic VLESS Encryption + RequestCommandRvs coverage.

use std::sync::Arc;

use std::time::Duration;

use tokio::io::{duplex, AsyncWriteExt};

use crate::mux::{encode_mux_keep_data, read_mux_frame, MuxCommand, MuxStatus};
use crate::routing::{RouteSocketMeta, RuntimeRouter};
use crate::runtime::{RuntimeOutboundManager, VlessInboundAuthContext};
use crate::vless::encryption::aead::TrafficAeadKind;
use crate::vless::encryption::stream::EncryptedWriter;
use crate::vless::encryption::{
    build_encryption_server, handshake_and_wrap_with_rng, VlessEncryptionServer, XorMode,
};
use crate::vless::handle_vless_tcp_inbound_with_auth_context;
use crate::vless::reverse::{ReverseRegistry, ReverseRegistryConfig};
use crate::vless::user_manager::VlessUserManager;
use crate::vless::vision::encode_vision_flow_addons_protobuf;
use crate::vless::VlessClient;

use super::client_sim::{
    build_native_x25519_client_hello, build_zero_rtt_coalesced_wire,
    client_1rtt_handshake_and_write, client_traffic_keys_for_test, perform_1rtt_and_capture_resume,
    read_server_handshake_response, server_config_from_single_x25519,
    server_config_with_ticket_lifetime, server_secret_for_tests,
};
use super::test_rng::TestHandshakeRng;
use crate::vless::encryption::stream::VlessEncryptedStream;

const REVERSE_USER: [u8; 16] = [0xcc; 16];
const FORWARD_USER: [u8; 16] = [0x01; 16];

fn build_vless_rvs_request(addons: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    buf.extend_from_slice(&REVERSE_USER);
    buf.push(addons.len() as u8);
    buf.extend_from_slice(addons);
    buf.push(0x04);
    buf.extend_from_slice(tail);
    buf
}

fn reverse_auth(flow: Option<&str>) -> VlessInboundAuthContext {
    VlessInboundAuthContext::from_single_manager(
        Arc::new(VlessUserManager::new(
            "enc-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(REVERSE_USER),
                email: Some("enc-reverse@test".to_string()),
                flow: flow.map(str::to_string),
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: Some("rvs-out".to_string()),
            }],
        )),
        None,
    )
}

fn test_router(outbound: Arc<RuntimeOutboundManager>) -> Arc<RuntimeRouter> {
    RuntimeRouter::new(None, outbound, crate::dns::DnsEngine::shared(), false, None)
        .expect("router")
}

async fn setup_reverse_router() -> (Arc<ReverseRegistry>, Arc<RuntimeRouter>) {
    let registry = ReverseRegistry::new(ReverseRegistryConfig::default());
    let outbound = RuntimeOutboundManager::new();
    outbound.attach_reverse_registry(Arc::clone(&registry));
    outbound
        .register_reverse_outbound("rvs-out")
        .expect("reverse outbound");
    (registry, test_router(Arc::clone(&outbound)))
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

async fn run_encrypted_rvs_simple(
    registry: &Arc<ReverseRegistry>,
    config: &crate::vless::encryption::Mlkem768X25519PlusConfig,
    secret: &crate::vless::encryption::X25519SecretKey,
    xor_mode: XorMode,
    addons: &[u8],
    auth: VlessInboundAuthContext,
    router: Arc<RuntimeRouter>,
) -> std::io::Result<()> {
    let server = build_encryption_server(config).expect("server");
    let (hello, parts) =
        build_native_x25519_client_hello(config, secret, &mut TestHandshakeRng::new(42));
    let vless_body = build_vless_rvs_request(addons, &[]);
    let (client_io, server_io) = duplex(65536);
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let config = config.clone();
    let client = tokio::spawn(async move {
        client_1rtt_handshake_and_write(
            client_io,
            &hello,
            &parts,
            &config,
            99,
            xor_mode,
            &vless_body,
        )
        .await?;
        hold_rx.await.ok();
        Ok::<(), std::io::Error>(())
    });
    let encrypted =
        handshake_and_wrap_with_rng(server.as_ref(), server_io, &mut TestHandshakeRng::new(99))
            .await?;
    let handle = tokio::spawn(async move {
        handle_vless_tcp_inbound_with_auth_context(
            encrypted,
            &auth,
            &RouteSocketMeta::default(),
            Some(&router),
        )
        .await
    });
    wait_for_reverse_worker(registry, "rvs-out").await;
    drop(hold_tx);
    let _ = tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "rvs relay timed out"))??;
    client.await.expect("client").expect("client io");
    Ok(())
}

#[tokio::test]
async fn encrypted_rvs_1rtt_aes_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let config = server_config_from_single_x25519(&secret);
    run_encrypted_rvs_simple(
        &registry,
        &config,
        &secret,
        XorMode::Native,
        &[],
        reverse_auth(None),
        router,
    )
    .await
    .expect("1rtt aes rvs");
}

#[tokio::test]
async fn encrypted_rvs_1rtt_chacha_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let config = server_config_from_single_x25519(&secret);
    let server = build_encryption_server(&config).expect("server");
    let (hello, parts) =
        build_native_x25519_client_hello(&config, &secret, &mut TestHandshakeRng::new(42));
    let vless_body = build_vless_rvs_request(&[], &[]);
    let (mut client_io, server_io) = duplex(65536);
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let config_for_client = config.clone();
    let client = tokio::spawn(async move {
        client_io.write_all(&hello).await?;
        let response =
            read_server_handshake_response(&mut client_io, &config_for_client, 99).await?;
        let (mut upload, _, _, _) = client_traffic_keys_for_test(&parts, &response)?;
        upload.aead.set_kind(TrafficAeadKind::ChaCha20Poly1305);
        let frame = EncryptedWriter::new(upload).build_record(&vless_body)?;
        client_io.write_all(&frame).await?;
        client_io.flush().await?;
        hold_rx.await.ok();
        Ok::<(), std::io::Error>(())
    });
    let encrypted =
        handshake_and_wrap_with_rng(server.as_ref(), server_io, &mut TestHandshakeRng::new(99))
            .await
            .expect("server handshake");
    let handle = tokio::spawn(async move {
        handle_vless_tcp_inbound_with_auth_context(
            encrypted,
            &reverse_auth(None),
            &RouteSocketMeta::default(),
            Some(&router),
        )
        .await
    });
    wait_for_reverse_worker(&registry, "rvs-out").await;
    drop(hold_tx);
    handle.await.expect("handle").expect("chacha rvs");
    client.await.expect("client").expect("client io");
}

#[tokio::test]
async fn encrypted_rvs_xorpub_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let mut config = server_config_from_single_x25519(&secret);
    config.xor_mode = XorMode::XorPub;
    run_encrypted_rvs_simple(
        &registry,
        &config,
        &secret,
        XorMode::XorPub,
        &[],
        reverse_auth(None),
        router,
    )
    .await
    .expect("xorpub rvs");
}

#[tokio::test]
async fn encrypted_rvs_random_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let mut config = server_config_from_single_x25519(&secret);
    config.xor_mode = XorMode::Random;
    run_encrypted_rvs_simple(
        &registry,
        &config,
        &secret,
        XorMode::Random,
        &[],
        reverse_auth(None),
        router,
    )
    .await
    .expect("random rvs");
}

#[tokio::test]
async fn encrypted_rvs_0rtt_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let config = server_config_with_ticket_lifetime(&secret, 600, 600);
    let server = Arc::new(VlessEncryptionServer::from_config(config.clone()).expect("server"));
    let (resume, _) = perform_1rtt_and_capture_resume(server.as_ref(), &config, 99).await;
    let vless_body = build_vless_rvs_request(&[], &[]);
    let (wire, _, _) = build_zero_rtt_coalesced_wire(
        &config,
        &resume,
        &secret,
        &mut TestHandshakeRng::new(42),
        &[&vless_body],
    );
    let (client_io, server_io) = duplex(65536);
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut client_io = client_io;
        client_io.write_all(&wire).await.ok();
        hold_rx.await.ok();
    });
    let (result, prefix) = server
        .handshake(server_io, &mut TestHandshakeRng::new(7))
        .await
        .expect("0rtt handshake");
    assert!(result.is_zero_rtt);
    let encrypted = VlessEncryptedStream::from_handshake(prefix, result);
    let handle = tokio::spawn(async move {
        handle_vless_tcp_inbound_with_auth_context(
            encrypted,
            &reverse_auth(None),
            &RouteSocketMeta::default(),
            Some(&router),
        )
        .await
    });
    wait_for_reverse_worker(&registry, "rvs-out").await;
    drop(hold_tx);
    handle.await.expect("handle").expect("0rtt rvs relay");
}

#[tokio::test]
async fn encrypted_vision_rvs_registers_mux_parent() {
    let (registry, router) = setup_reverse_router().await;
    let secret = server_secret_for_tests();
    let config = server_config_from_single_x25519(&secret);
    let addons = encode_vision_flow_addons_protobuf();
    run_encrypted_rvs_simple(
        &registry,
        &config,
        &secret,
        config.xor_mode,
        &addons,
        reverse_auth(Some("xtls-rprx-vision")),
        router,
    )
    .await
    .expect("vision encrypted rvs");
}

#[tokio::test]
async fn encrypted_rvs_child_payload_roundtrip() {
    let (_registry, router) = setup_reverse_router().await;
    let (bridge_client, mut bridge_server) = duplex(65536);
    tokio::spawn(async move {
        while let Ok(frame) = read_mux_frame(&mut bridge_server).await {
            if frame.status == MuxStatus::New {
                let session_id = frame.id();
                if let MuxCommand::Tcp {
                    initial_payload, ..
                } = frame.command
                {
                    if initial_payload.is_empty() {
                        continue;
                    }
                    let echo = encode_mux_keep_data(session_id, &initial_payload).expect("echo");
                    bridge_server.write_all(&echo).await.ok();
                    let end = crate::mux::encode_mux_end(session_id);
                    bridge_server.write_all(&end).await.ok();
                }
            }
            if frame.status == MuxStatus::End {
                break;
            }
        }
    });
    let outbound = router.outbound_manager();
    let registry = outbound.reverse_registry().expect("registry");
    let _registration = registry
        .register_parent(registry.config(), outbound, "rvs-out", bridge_client)
        .await
        .expect("bridge");

    let payload = b"rvs-child-payload";
    let mut tcp_req = Vec::new();
    tcp_req.push(0);
    tcp_req.extend_from_slice(&FORWARD_USER);
    tcp_req.push(0);
    tcp_req.push(0x01);
    tcp_req.extend_from_slice(&443u16.to_be_bytes());
    tcp_req.extend_from_slice(&[0x01, 127, 0, 0, 1]);
    tcp_req.extend_from_slice(payload);

    let secret = server_secret_for_tests();
    let config = server_config_from_single_x25519(&secret);
    let server = build_encryption_server(&config).expect("server");
    let (hello, parts) =
        build_native_x25519_client_hello(&config, &secret, &mut TestHandshakeRng::new(42));
    let forward = VlessInboundAuthContext::from_single_manager(
        Arc::new(VlessUserManager::new(
            "enc-in",
            vec![VlessClient {
                id: uuid::Uuid::from_bytes(FORWARD_USER),
                email: Some("forward@enc".to_string()),
                flow: None,
                level: None,
                testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
                reverse_tag: None,
            }],
        )),
        None,
    );

    let (client_io, server_io) = duplex(65536);
    let client = tokio::spawn(async move {
        client_1rtt_handshake_and_write(
            client_io,
            &hello,
            &parts,
            &config,
            99,
            config.xor_mode,
            &tcp_req,
        )
        .await
    });
    let encrypted =
        handshake_and_wrap_with_rng(server.as_ref(), server_io, &mut TestHandshakeRng::new(99))
            .await
            .expect("server");
    handle_vless_tcp_inbound_with_auth_context(
        encrypted,
        &forward,
        &RouteSocketMeta::default(),
        Some(&router),
    )
    .await
    .expect("relay");
    client.await.expect("client").expect("client ok");
}
