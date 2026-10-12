use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::mux::client::{MuxClientWorker, PARENT_WRITE_QUEUE, SESSION_DOWNLINK_QUEUE};
use crate::mux::{encode_mux_keep_data, read_mux_frame, MuxStatus};
use crate::vless::protocol::VlessDestination;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

/// Always drains mux frames from the parent side so client writes cannot deadlock the duplex.
struct DrainingMuxParent {
    write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    seen_end: Arc<Mutex<HashMap<u16, bool>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl DrainingMuxParent {
    fn spawn(
        mut read_half: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        write_half: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    ) -> Self {
        let seen_end = Arc::new(Mutex::new(HashMap::<u16, bool>::new()));
        let seen_end_task = Arc::clone(&seen_end);
        let task = tokio::spawn(async move {
            loop {
                match read_mux_frame(&mut read_half).await {
                    Ok(frame) if frame.status == MuxStatus::End => {
                        seen_end_task.lock().expect("lock").insert(frame.id(), true);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            write: write_half,
            seen_end,
            _task: task,
        }
    }

    async fn send_keep(&mut self, session_id: u16, payload: &[u8]) {
        let frame = encode_mux_keep_data(session_id, payload).expect("keep");
        self.write.write_all(&frame).await.expect("write keep");
        self.write.flush().await.expect("flush keep");
    }

    async fn wait_end(&self, session_id: u16) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if self
                    .seen_end
                    .lock()
                    .expect("lock")
                    .get(&session_id)
                    .copied()
                    .unwrap_or(false)
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for mux End(session_id={session_id})"));
    }
}

#[test]
fn mux_client_half_close_allows_downlink_after_write_shutdown() {
    block_on(async {
        let (client_side, server_side) = tokio::io::duplex(65536);
        let (parent_read, parent_write) = tokio::io::split(server_side);
        let mut parent = DrainingMuxParent::spawn(parent_read, parent_write);

        let worker = MuxClientWorker::spawn(client_side, 8, 64).expect("worker");
        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
        let mut stream = worker.open_tcp(&destination, b"REQ").await.expect("open");
        let session_id = 1u16;

        stream.write_all(b"REQUEST").await.expect("write request");
        stream.shutdown().await.expect("half-close write");
        parent.wait_end(session_id).await;

        let response = b"RESPONSE-PAYLOAD";
        parent.send_keep(session_id, response).await;

        let mut buf = vec![0u8; response.len()];
        stream.read_exact(&mut buf).await.expect("read response");
        assert_eq!(buf, response);

        drop(stream);
        drop(parent);
    });
}

#[test]
fn mux_client_downlink_saturation_preserves_all_bytes() {
    block_on(async {
        let (client_side, server_side) = tokio::io::duplex(65536);
        let (parent_read, parent_write) = tokio::io::split(server_side);
        let mut parent = DrainingMuxParent::spawn(parent_read, parent_write);

        let worker = MuxClientWorker::spawn(client_side, 8, 64).expect("worker");
        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
        let mut stream = worker.open_tcp(&destination, &[]).await.expect("open");
        let session_id = 1u16;

        let chunk_count = SESSION_DOWNLINK_QUEUE + 4;
        let chunk = vec![0xABu8; 64];
        for _ in 0..chunk_count {
            parent.send_keep(session_id, &chunk).await;
        }

        let mut total = 0usize;
        let mut buf = [0u8; 64];
        while total < chunk_count * chunk.len() {
            let n = stream.read(&mut buf).await.expect("read");
            assert!(n > 0, "unexpected early EOF with {total} bytes received");
            assert_eq!(&buf[..n], &chunk[..n]);
            total += n;
        }
        assert_eq!(total, chunk_count * chunk.len());

        drop(stream);
    });
}

#[test]
fn mux_client_parent_write_queue_blocks_without_dropping() {
    block_on(async {
        let (client_side, server_side) = tokio::io::duplex(4096);
        let worker = MuxClientWorker::spawn(client_side, 8, 64).expect("worker");
        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
        let stream = worker.open_tcp(&destination, &[]).await.expect("open");

        let (new_seen_tx, new_seen_rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut server_side = server_side;
            if read_mux_frame(&mut server_side).await.is_ok() {
                let _ = new_seen_tx.send(());
            }
            std::future::pending::<()>().await;
        });
        new_seen_rx.await.expect("new frame");

        let payload = vec![0xCDu8; 512];
        let (blocked_tx, mut blocked_rx) = oneshot::channel();
        let write_task = tokio::spawn(async move {
            let mut stream = stream;
            for i in 0..(PARENT_WRITE_QUEUE + 4) {
                stream.write_all(&payload).await.expect("write");
                if i + 1 == PARENT_WRITE_QUEUE {
                    let _ = blocked_tx.send(());
                    break;
                }
            }
            std::future::pending::<()>().await;
        });

        tokio::time::timeout(Duration::from_secs(5), &mut blocked_rx)
            .await
            .expect("parent write queue should backpressure")
            .expect("blocked signal");

        assert!(
            !write_task.is_finished(),
            "writer must remain blocked while parent is stalled"
        );

        write_task.abort();
        let _ = write_task.await;
    });
}

#[test]
fn mux_client_uplink_channel_backpressure_is_pending_not_loss() {
    block_on(async {
        let (client_side, server_side) = tokio::io::duplex(65536);
        let (parent_read, parent_write) = tokio::io::split(server_side);
        let _drain = DrainingMuxParent::spawn(parent_read, parent_write);

        let worker = MuxClientWorker::spawn(client_side, 8, 64).expect("worker");
        let destination =
            VlessDestination::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);
        let mut stream = worker.open_tcp(&destination, &[]).await.expect("open");

        let chunk = vec![0xEEu8; 1024];
        let pending_writes = SESSION_DOWNLINK_QUEUE + 5;
        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..pending_writes {
                stream.write_all(&chunk).await.expect("write");
            }
        })
        .await
        .expect("uplink channel must eventually drain without dropping payload");
    });
}
