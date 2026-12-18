//! Portal worker lifecycle over one mux client parent.

use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tracing::debug;

use crate::mux::{
    MuxClientWorker, DEFAULT_MUX_CLIENT_MAX_CONCURRENCY, DEFAULT_MUX_CLIENT_MAX_CONNECTIONS,
};
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::control::{
    encode_reverse_control_active, encode_reverse_control_drain, ControlState,
    CONTROL_ACTIVE_VALUE, CONTROL_DRAIN_VALUE, REVERSE_INTERNAL_DOMAIN,
};

pub const REVERSE_MARKER_DOMAIN: &str = "v1.rvs.cool";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const DRAIN_TOTAL_CONNECTIONS: u32 = 256;

#[derive(Debug)]
pub struct PortalWorker {
    client: Arc<MuxClientWorker>,
    parent_id: Arc<AtomicU64>,
    control_state: Arc<AtomicI32>,
    heartbeat_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PortalWorker {
    pub async fn spawn(client: Arc<MuxClientWorker>) -> std::io::Result<Arc<Self>> {
        let worker = Arc::new(Self {
            client: Arc::clone(&client),
            parent_id: Arc::new(AtomicU64::new(0)),
            control_state: Arc::new(AtomicI32::new(CONTROL_ACTIVE_VALUE)),
            heartbeat_task: std::sync::Mutex::new(None),
        });
        worker.start_control_channel().await?;
        Ok(worker)
    }

    async fn start_control_channel(self: &Arc<Self>) -> std::io::Result<()> {
        let destination = VlessDestination::Domain(REVERSE_INTERNAL_DOMAIN.to_string(), 0);
        // Xray opens this reserved child as UDP. The first ACTIVE control
        // message is the immediate Keep after the empty New frame.
        let control_session = self.client.open_udp_session(&destination, None).await?;
        debug!("Reverse portal opened internal UDP control session");
        let client = Arc::clone(&self.client);
        let parent_id = Arc::clone(&self.parent_id);
        let control_state = Arc::clone(&self.control_state);
        let task = tokio::spawn(async move {
            let mut control_session = Some(control_session);
            let mut counter = 0u32;
            let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
            loop {
                tokio::select! {
                    _ = client.wait_closed() => break,
                    _ = heartbeat.tick() => {
                        if client.closed() {
                            break;
                        }
                        if client.total_connections() > DRAIN_TOTAL_CONNECTIONS {
                            if control_state.compare_exchange(
                                CONTROL_ACTIVE_VALUE,
                                CONTROL_DRAIN_VALUE,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ).is_ok() {
                                debug!(
                                    parent_id = parent_id.load(Ordering::Acquire),
                                    "Reverse portal sent terminal DRAIN control message"
                                );
                                if control_session
                                    .as_ref()
                                    .expect("Reverse control session is owned until close")
                                    .send_packet(&encode_reverse_control_drain())
                                    .await
                                    .is_err()
                                {
                                    debug!("reverse DRAIN control write failed");
                                }
                                if let Some(session) = control_session.take() {
                                    session.close().await;
                                }
                            }
                            break;
                        }
                        counter = (counter + 1) % 5;
                        if counter == 1 && control_state.load(Ordering::Acquire) == CONTROL_ACTIVE_VALUE {
                            let payload = encode_reverse_control_active();
                            if control_session
                                .as_ref()
                                .expect("Reverse control session is owned until close")
                                .send_packet(&payload)
                                .await
                                .is_err()
                            {
                                control_state.store(CONTROL_DRAIN_VALUE, Ordering::Release);
                                if let Some(session) = control_session.take() {
                                    session.close().await;
                                }
                                break;
                            }
                            debug!(
                                parent_id = parent_id.load(Ordering::Acquire),
                                control_state = "ACTIVE",
                                "Reverse portal sent ACTIVE control heartbeat"
                            );
                        }
                    }
                }
            }
            if let Some(session) = control_session.take() {
                session.close().await;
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

    pub(crate) fn set_parent_id(&self, parent_id: u64) {
        self.parent_id.store(parent_id, Ordering::Release);
    }

    pub(crate) fn parent_id(&self) -> u64 {
        self.parent_id.load(Ordering::Acquire)
    }

    pub fn closed(&self) -> bool {
        self.client.closed()
    }

    pub fn is_full(&self) -> bool {
        self.client.is_full()
    }

    pub fn is_draining(&self) -> bool {
        self.control_state.load(Ordering::Acquire) == CONTROL_DRAIN_VALUE
    }

    pub fn control_state(&self) -> ControlState {
        match self.control_state.load(Ordering::Acquire) {
            CONTROL_ACTIVE_VALUE => ControlState::Active,
            CONTROL_DRAIN_VALUE => ControlState::Drain,
            value => ControlState::Unknown(value),
        }
    }

    pub fn active_connections(&self) -> u32 {
        self.client.active_connections()
    }

    #[cfg(test)]
    pub(crate) fn mark_draining_for_test(&self) {
        self.control_state
            .store(CONTROL_DRAIN_VALUE, Ordering::Release);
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

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse_portal.rs"]
mod tests;
