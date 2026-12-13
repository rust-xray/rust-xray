use super::*;
use crate::transport::xhttp::session::{XHttpSessionEnsureOutcome, XHttpSessionError};
use std::thread;
use std::time::Duration as StdDuration;
use tokio::io::AsyncReadExt;

fn test_limits() -> StreamUpLimits {
    StreamUpLimits {
        max_upload_bytes: 1_000_000,
    }
}

async fn take_reader_from_launch(launch: StreamUpBridgeLaunch) -> PacketUpSessionInputReader {
    launch.reader
}

#[tokio::test]
async fn stream_up_bridge_uses_get_peer_for_get_first_and_upload_first() {
    let get_peer = RouteSocketMeta {
        source_ip: Some("192.0.2.11".parse().unwrap()),
        source_port: 41002,
        ..Default::default()
    };

    let get_first = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _download = get_first
        .bind_download_attachment_with_socket_meta("peer-get-first", get_peer.clone())
        .expect("GET attachment");
    assert!(get_first
        .bind_download_attachment_with_socket_meta(
            "peer-get-first",
            RouteSocketMeta {
                source_ip: Some("192.0.2.99".parse().unwrap()),
                source_port: 49999,
                ..Default::default()
            }
        )
        .is_err());
    let upload = get_first
        .attach_upload("peer-get-first", test_limits())
        .expect("upload attachment");
    let launch = get_first
        .launch_upload_bridge_for_handle(&upload)
        .expect("launch result")
        .expect("bridge launch");
    let selected = wait_for_download_peer(launch.download_peer, std::time::Duration::from_secs(1))
        .await
        .expect("GET peer available before dispatch");
    assert_eq!(selected.source_ip, get_peer.source_ip);
    assert_eq!(selected.source_port, get_peer.source_port);
    get_first.close_session("peer-get-first", "test_complete");

    let upload_first = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let upload = upload_first
        .attach_upload("peer-upload-first", test_limits())
        .expect("upload attachment");
    let launch = upload_first
        .launch_upload_bridge_for_handle(&upload)
        .expect("launch result")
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
    upload_first.close_session("peer-upload-first", "test_complete");
}

#[tokio::test(start_paused = true)]
async fn stream_up_bridge_peer_wait_expires_without_get_attachment() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let upload = manager
        .attach_upload("abandoned-upload", test_limits())
        .expect("upload attachment");
    let launch = manager
        .launch_upload_bridge_for_handle(&upload)
        .expect("launch result")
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

#[test]
fn first_upload_creates_session_second_reuses() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let first = manager
        .attach_upload("session-a", test_limits())
        .expect("first");
    assert_eq!(first.session_outcome, XHttpSessionEnsureOutcome::Created);
    manager.finish_upload("session-a");

    let second = manager
        .attach_upload("session-a", test_limits())
        .expect("second");
    assert_eq!(second.session_outcome, XHttpSessionEnsureOutcome::Reused);
}

#[tokio::test]
async fn valid_get_download_attaches_to_session() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let mut rx = manager.bind_download_session("session-a").expect("bind");
    let runtime = manager.get_or_create_runtime("session-a");
    broadcast_download(&runtime, Bytes::from_static(b"down")).expect("broadcast");
    let chunk = rx.recv().await.expect("chunk");
    assert_eq!(&chunk[..], b"down");
}

#[tokio::test]
async fn valid_post_upload_attaches_to_same_session() {
    let manager = XHttpStreamUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut upload = manager
        .attach_upload("session-a", test_limits())
        .expect("attach");
    let launch = manager
        .launch_upload_bridge("session-a")
        .expect("launch result")
        .expect("bridge");
    manager
        .append_upload_chunk(&mut upload, Bytes::from_static(b"up"))
        .expect("append");
    manager.finish_upload("session-a");
    let mut reader = take_reader_from_launch(launch).await;
    manager.close_session("session-a", "test_done");
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.expect("read");
    assert_eq!(out, b"up");
}

#[test]
fn stale_upload_worker_cannot_mutate_reused_session_id() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let session_id = "session-reuse-stale-stream";
    let mut old_upload = manager
        .attach_upload(session_id, test_limits())
        .expect("old upload");
    let old_runtime = manager.get_or_create_runtime(session_id);
    manager.close_session(session_id, "old_session_closed");
    let replacement = manager
        .attach_upload(session_id, test_limits())
        .expect("replacement upload");
    let replacement_runtime = std::sync::Arc::clone(&replacement.runtime);

    let stale_launch = manager.launch_upload_bridge_for_handle(&old_upload);

    let stale_write =
        manager.append_upload_chunk(&mut old_upload, Bytes::from_static(b"stale upload bytes"));
    manager.finish_upload_handle(&old_upload);
    let replacement_input_closed = replacement_runtime.input.is_closed();
    let stale_close_removed_replacement =
        manager.close_session_if_current(session_id, &old_runtime, "stale_worker_cleanup");
    let replacement_still_current = manager.has_runtime_session(session_id);
    manager.close_session_if_current(session_id, &replacement_runtime, "test_cleanup");

    assert!(
        stale_write.is_err(),
        "old upload must not write into replacement"
    );
    assert!(
        matches!(stale_launch, Err(StreamUpUploadError::UploadClosed)),
        "old upload must not launch a VLESS bridge after its session was replaced"
    );
    assert!(
        !replacement_input_closed,
        "old upload completion must not close replacement input"
    );
    assert!(!stale_close_removed_replacement);
    assert!(replacement_still_current);
}

#[tokio::test]
async fn get_before_post_does_not_hang_forever() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let mut rx = manager.bind_download_session("session-a").expect("bind");
    let recv = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
    assert!(
        recv.is_err(),
        "GET should not block forever without downstream data"
    );
}

#[tokio::test]
async fn post_before_get_does_not_lose_downstream() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let runtime = manager.get_or_create_runtime("session-a");
    broadcast_download(&runtime, Bytes::from_static(b"early"))
        .expect("buffer before download bind");
    let mut rx = manager.bind_download_session("session-a").expect("bind");
    let chunk = rx.recv().await.expect("chunk");
    assert_eq!(&chunk[..], b"early");
}

#[test]
fn early_downlink_buffer_does_not_grow_past_channel_limit() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let runtime = manager.get_or_create_runtime("session-early-limit");
    for index in 0..=STREAM_UP_DOWNLOAD_CHANNEL {
        let result = broadcast_download(&runtime, Bytes::from_static(b"early"));
        if index < STREAM_UP_DOWNLOAD_CHANNEL {
            result.expect("enqueue within bound");
        } else {
            assert_eq!(
                result.expect_err("overflow is explicit").kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
    let pending = runtime
        .pending_download
        .lock()
        .expect("pending download lock poisoned");
    assert_eq!(pending.chunks.len(), STREAM_UP_DOWNLOAD_CHANNEL);
}

#[tokio::test]
async fn duplicate_get_is_rejected_deterministically() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _first = manager.bind_download_session("session-dup").expect("first");
    let err = manager.bind_download_session("session-dup").unwrap_err();
    assert_eq!(err, XHttpSessionError::DownloadAlreadyAttached);
}

#[tokio::test]
async fn duplicate_post_is_rejected_deterministically() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _first = manager
        .attach_upload("session-dup", test_limits())
        .expect("first");
    let err = manager
        .attach_upload("session-dup", test_limits())
        .unwrap_err();
    assert_eq!(err, XHttpSessionError::UploadAlreadyAttached);
}

#[tokio::test]
async fn disconnect_get_cleans_session() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let _rx = manager.bind_download_session("session-a").expect("bind");
    manager.detach_download_session("session-a");
    manager.close_session("session-a", "download_disconnected");
    assert!(manager.meta.get("session-a").is_err());
}

#[tokio::test]
async fn disconnect_post_cleans_session() {
    let manager = XHttpStreamUpManager::for_test_with_input(
        std::time::Duration::from_secs(30),
        8,
        64 * 1024,
        8,
    );
    let mut upload = manager
        .attach_upload("session-a", test_limits())
        .expect("attach");
    let _launch = manager
        .launch_upload_bridge("session-a")
        .expect("launch result")
        .expect("launch");
    manager
        .append_upload_chunk(&mut upload, Bytes::from_static(b"x"))
        .expect("append");
    manager.finish_upload("session-a");
    manager.close_session("session-a", "upload_disconnected");
    assert!(manager.meta.get("session-a").is_err());
}

#[tokio::test]
async fn bridge_completion_closes_download_response_after_queued_bytes() {
    let manager = XHttpStreamUpManager::for_test(std::time::Duration::from_secs(30), 8);
    let mut download = manager
        .bind_download_attachment("session-a")
        .expect("bind download");
    let mut upload = manager
        .attach_upload("session-a", test_limits())
        .expect("attach upload");
    let launch = manager
        .launch_upload_bridge_for_handle(&upload)
        .expect("launch result")
        .expect("bridge launch");
    let runtime = Arc::clone(&launch.runtime);
    let mut upload_reader = launch.reader;
    manager
        .append_upload_chunk(&mut upload, Bytes::from_static(b"upload"))
        .expect("append upload bytes");
    broadcast_download(&runtime, Bytes::from_static(b"reply")).expect("queue response bytes");

    assert!(manager.close_session_if_current("session-a", &runtime, "bridge_completed"));

    let mut uplink = [0; 6];
    upload_reader
        .read_exact(&mut uplink)
        .await
        .expect("read queued upload bytes");
    assert_eq!(&uplink, b"upload");
    let mut extra = [0; 1];
    assert_eq!(upload_reader.read(&mut extra).await.unwrap(), 0);
    assert_eq!(
        download.receiver.recv().await,
        Some(Bytes::from_static(b"reply"))
    );
    assert_eq!(download.receiver.recv().await, None);
    assert!(!manager.has_runtime_session("session-a"));
    assert_eq!(manager.meta_session_count(), 0);
}

#[test]
fn idle_timeout_closes_session() {
    let manager = XHttpStreamUpManager::for_test_with_input(
        std::time::Duration::from_millis(20),
        8,
        64 * 1024,
        8,
    );
    manager
        .attach_upload("session-a", test_limits())
        .expect("attach");
    manager.finish_upload("session-a");
    thread::sleep(StdDuration::from_millis(30));
    let removed = manager.cleanup_idle_sessions();
    assert_eq!(removed, 1);
    assert!(manager.meta.get("session-a").is_err());
}

#[tokio::test]
async fn backpressure_is_bounded() {
    let manager =
        XHttpStreamUpManager::for_test_with_input(std::time::Duration::from_secs(30), 8, 64, 2);
    let mut handle = manager
        .attach_upload("session-a", test_limits())
        .expect("attach");
    let _launch = manager
        .launch_upload_bridge("session-a")
        .expect("launch result")
        .expect("bridge");
    manager
        .append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 32]))
        .expect("chunk1");
    manager
        .append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 32]))
        .expect("chunk2");
    assert!(matches!(
        manager.append_upload_chunk(&mut handle, Bytes::from(vec![0u8; 16])),
        Err(StreamUpUploadError::Backpressure)
    ));
}
