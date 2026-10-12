//! Reverse endpoint registry and worker selection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::mux::MuxClientStream;
use crate::runtime::{OutboundManagerError, OutboundProtocol, RuntimeOutboundManager};
use crate::vless::protocol::VlessDestination;
use crate::vless::reverse::portal::{mux_client_limits, PortalWorker};

/// Max parent registrations per reverse tag (implementation hardening).
pub const MAX_REVERSE_WORKERS_PER_TAG: usize = 32;

#[derive(Debug, Clone)]
pub struct ReverseRegistryConfig {
    pub max_workers_per_tag: usize,
}

impl Default for ReverseRegistryConfig {
    fn default() -> Self {
        Self {
            max_workers_per_tag: MAX_REVERSE_WORKERS_PER_TAG,
        }
    }
}

#[derive(Debug)]
struct ReverseEndpointInner {
    tag: String,
    workers: RwLock<Vec<Arc<PortalWorker>>>,
    generation: AtomicU64,
}

/// One dynamically exposed reverse route target (outbound tag).
#[derive(Debug)]
pub struct ReverseEndpoint {
    inner: Arc<ReverseEndpointInner>,
}

impl ReverseEndpoint {
    fn new(tag: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(ReverseEndpointInner {
                tag: tag.into(),
                workers: RwLock::new(Vec::new()),
                generation: AtomicU64::new(1),
            }),
        }
    }

    pub fn tag(&self) -> &str {
        &self.inner.tag
    }

    async fn add_worker(
        &self,
        worker: Arc<PortalWorker>,
        max_workers: usize,
    ) -> Result<(), std::io::Error> {
        let mut workers = self.inner.workers.write().await;
        workers.retain(|existing| !existing.closed());
        if workers.len() >= max_workers {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!("reverse worker pool full for tag {}", self.inner.tag),
            ));
        }
        workers.push(worker);
        Ok(())
    }

    async fn remove_worker(&self, client: &Arc<crate::mux::MuxClientWorker>) {
        let mut workers = self.inner.workers.write().await;
        workers.retain(|worker| !Arc::ptr_eq(worker.client(), client));
    }

    async fn pick_worker(&self) -> Option<Arc<PortalWorker>> {
        let mut workers = self.inner.workers.write().await;
        workers.retain(|worker| !worker.closed());
        if workers.is_empty() {
            return None;
        }
        let mut best_idx = None;
        let mut best_active = u32::MAX;
        for (idx, worker) in workers.iter().enumerate() {
            if worker.is_full() {
                continue;
            }
            let active = worker.active_connections();
            if active < best_active {
                best_active = active;
                best_idx = Some(idx);
            }
        }
        best_idx.map(|idx| Arc::clone(&workers[idx]))
    }

    pub async fn worker_count(&self) -> usize {
        let mut workers = self.inner.workers.write().await;
        workers.retain(|worker| !worker.closed());
        workers.len()
    }
}

/// RAII cleanup for one parent Rvs registration.
pub struct ReverseRegistration {
    endpoint: Arc<ReverseEndpoint>,
    client: Arc<crate::mux::MuxClientWorker>,
}

impl ReverseRegistration {
    pub fn tag(&self) -> &str {
        self.endpoint.tag()
    }

    pub async fn wait_until_closed(&self) {
        self.client.wait_closed().await;
    }
}

impl Drop for ReverseRegistration {
    fn drop(&mut self) {
        let endpoint = Arc::clone(&self.endpoint);
        let client = Arc::clone(&self.client);
        tokio::spawn(async move {
            endpoint.remove_worker(&client).await;
        });
    }
}

#[derive(Debug, Default)]
pub struct ReverseRegistry {
    config: ReverseRegistryConfig,
    endpoints: RwLock<HashMap<String, Arc<ReverseEndpoint>>>,
}

impl ReverseRegistry {
    pub fn new(config: ReverseRegistryConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            endpoints: RwLock::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &ReverseRegistryConfig {
        &self.config
    }

    async fn endpoint_for_tag(&self, tag: &str) -> Arc<ReverseEndpoint> {
        {
            let endpoints = self.endpoints.read().await;
            if let Some(endpoint) = endpoints.get(tag) {
                return Arc::clone(endpoint);
            }
        }
        let mut endpoints = self.endpoints.write().await;
        endpoints
            .entry(tag.to_string())
            .or_insert_with(|| Arc::new(ReverseEndpoint::new(tag)))
            .clone()
    }

    pub async fn ensure_reverse_outbound(
        &self,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        tag: &str,
    ) -> Result<(), OutboundManagerError> {
        if outbound_manager.get_protocol(tag).is_some() {
            let protocol = outbound_manager.get_protocol(tag).expect("protocol");
            if protocol != OutboundProtocol::Reverse {
                return Err(OutboundManagerError::InvalidConfig {
                    message: format!("reverse: outbound {tag} is not type Reverse"),
                });
            }
            return Ok(());
        }
        // Wait until at least one static outbound exists so reverse is not default.
        if outbound_manager.registered_outbound_count() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        outbound_manager.register_reverse_outbound(tag)
    }

    pub async fn register_parent<S>(
        &self,
        config: &ReverseRegistryConfig,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        reverse_tag: &str,
        parent: S,
    ) -> std::io::Result<ReverseRegistration>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _ = config;
        self.ensure_reverse_outbound(outbound_manager, reverse_tag)
            .await
            .map_err(|err| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string())
            })?;

        let endpoint = self.endpoint_for_tag(reverse_tag).await;
        let (max_concurrency, max_connections) = mux_client_limits();
        let client = crate::mux::MuxClientWorker::spawn(parent, max_concurrency, max_connections)?;
        let portal = PortalWorker::spawn(Arc::clone(&client)).await?;
        let max_workers = config.max_workers_per_tag.max(1);
        endpoint.add_worker(portal, max_workers).await?;
        endpoint.inner.generation.fetch_add(1, Ordering::AcqRel);
        debug!(reverse_tag, "reverse parent registered");
        Ok(ReverseRegistration { endpoint, client })
    }

    pub async fn dispatch_tcp(
        &self,
        outbound_tag: &str,
        destination: &VlessDestination,
        initial_payload: &[u8],
    ) -> std::io::Result<MuxClientStream> {
        let endpoint = {
            let endpoints = self.endpoints.read().await;
            endpoints.get(outbound_tag).cloned()
        };
        let endpoint = endpoint.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("empty reverse worker list for tag {outbound_tag}"),
            )
        })?;
        for _ in 0..16 {
            let Some(worker) = endpoint.pick_worker().await else {
                break;
            };
            match worker.client().open_tcp(destination, initial_payload).await {
                Ok(stream) => return Ok(stream),
                Err(err) if err.kind() == std::io::ErrorKind::ResourceBusy => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no mux client worker available",
        ))
    }

    pub async fn remove_endpoint(&self, tag: &str) {
        let mut endpoints = self.endpoints.write().await;
        endpoints.remove(tag);
    }

    pub async fn remove_user_outbound(
        &self,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        tag: &str,
    ) {
        self.remove_endpoint(tag).await;
        if outbound_manager.get_protocol(tag) == Some(OutboundProtocol::Reverse) {
            if let Err(err) = outbound_manager.remove_outbound(tag) {
                warn!(tag, error = %err, "failed to remove reverse outbound");
            }
        }
    }

    #[cfg(test)]
    pub async fn worker_count_for_tag(&self, tag: &str) -> usize {
        let endpoints = self.endpoints.read().await;
        if let Some(endpoint) = endpoints.get(tag) {
            endpoint.worker_count().await
        } else {
            0
        }
    }
}
