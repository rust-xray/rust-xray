//! Portal worker lifecycle over one mux client parent.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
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
    draining: AtomicBool,
    heartbeat_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PortalWorker {
    pub async fn spawn(client: Arc<MuxClientWorker>) -> std::io::Result<Arc<Self>> {
        let worker = Arc::new(Self {
            client: Arc::clone(&client),
            draining: AtomicBool::new(false),
            heartbeat_task: Mutex::new(None),
        });
        worker.start_control_channel().await?;
        Ok(worker)
    }

    async fn start_control_channel(self: &Arc<Self>) -> std::io::Result<()> {
        let destination = VlessDestination::Domain(REVERSE_INTERNAL_DOMAIN.to_string(), 0);
        let mut control_stream = self.client.open_tcp(&destination, &[]).await?;
        let worker = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut counter = 0u32;
            loop {
                tokio::time::sleep(HEARTBEAT_INTERVAL).await;
                if worker.client.closed() {
                    break;
                }
                if worker.client.total_connections() > DRAIN_TOTAL_CONNECTIONS {
                    worker.draining.store(true, Ordering::Release);
                }
                counter = counter.wrapping_add(1);
                if worker.draining.load(Ordering::Acquire) || counter % 5 == 1 {
                    let payload = encode_reverse_control_active();
                    if tokio::io::AsyncWriteExt::write_all(&mut control_stream, &payload)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        *self.heartbeat_task.lock().await = Some(task);
        Ok(())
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
        if let Ok(mut guard) = self.heartbeat_task.try_lock() {
            if let Some(task) = guard.take() {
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
