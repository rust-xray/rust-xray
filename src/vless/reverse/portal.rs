//! Portal worker lifecycle over one mux client parent.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tracing::debug;

use crate::mux::{
    MuxClientWorker, DEFAULT_MUX_CLIENT_MAX_CONCURRENCY, DEFAULT_MUX_CLIENT_MAX_CONNECTIONS,
};
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::control::{encode_reverse_control_active, REVERSE_INTERNAL_DOMAIN};

pub const REVERSE_MARKER_DOMAIN: &str = "v1.rvs.cool";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const DRAIN_TOTAL_CONNECTIONS: u32 = 256;

#[derive(Debug)]
pub struct PortalWorker {
    client: Arc<MuxClientWorker>,
    draining: Arc<AtomicBool>,
    heartbeat_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PortalWorker {
    pub async fn spawn(client: Arc<MuxClientWorker>) -> std::io::Result<Arc<Self>> {
        let worker = Arc::new(Self {
            client: Arc::clone(&client),
            draining: Arc::new(AtomicBool::new(false)),
            heartbeat_task: std::sync::Mutex::new(None),
        });
        worker.start_control_channel().await?;
        Ok(worker)
    }

    async fn start_control_channel(self: &Arc<Self>) -> std::io::Result<()> {
        let destination = VlessDestination::Domain(REVERSE_INTERNAL_DOMAIN.to_string(), 0);
        let mut control_stream = self.client.open_tcp(&destination, &[]).await?;
        let client = Arc::clone(&self.client);
        let draining = Arc::clone(&self.draining);
        let task = tokio::spawn(async move {
            let mut counter = 0u32;
            let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
            heartbeat.tick().await;
            loop {
                tokio::select! {
                    _ = client.wait_closed() => break,
                    _ = heartbeat.tick() => {
                        if client.closed() {
                            break;
                        }
                        if client.total_connections() > DRAIN_TOTAL_CONNECTIONS {
                            draining.store(true, Ordering::Release);
                        }
                        counter = counter.wrapping_add(1);
                        if draining.load(Ordering::Acquire) || counter % 5 == 1 {
                            let payload = encode_reverse_control_active();
                            if tokio::io::AsyncWriteExt::write_all(&mut control_stream, &payload)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        });
        *self
            .heartbeat_task
            .lock()
            .expect("portal heartbeat task lock") = Some(task);
        Ok(())
    }

    pub async fn wait_control_closed(&self) {
        let task = self
            .heartbeat_task
            .lock()
            .expect("portal heartbeat task lock")
            .take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    pub fn abort_control_task(&self) {
        if let Some(task) = self
            .heartbeat_task
            .lock()
            .expect("portal heartbeat task lock")
            .take()
        {
            task.abort();
        }
    }

    pub fn client(&self) -> &Arc<MuxClientWorker> {
        &self.client
    }

    pub fn closed(&self) -> bool {
        self.client.closed()
    }

    pub fn is_full(&self) -> bool {
        self.client.is_full() || self.draining.load(Ordering::Acquire)
    }

    pub fn active_connections(&self) -> u32 {
        self.client.active_connections()
    }
}

impl Drop for PortalWorker {
    fn drop(&mut self) {
        if let Ok(task) = self.heartbeat_task.get_mut() {
            if let Some(task) = task.take() {
                task.abort();
            }
        }
        debug!("portal worker dropped");
    }
}

pub fn mux_client_limits() -> (u32, u32) {
    (
        DEFAULT_MUX_CLIENT_MAX_CONCURRENCY,
        DEFAULT_MUX_CLIENT_MAX_CONNECTIONS,
    )
}
