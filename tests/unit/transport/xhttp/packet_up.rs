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
