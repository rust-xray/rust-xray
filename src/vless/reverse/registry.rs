//! Reverse endpoint registry and worker selection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::mux::MuxClientStream;
use crate::runtime::{OutboundProtocol, RuntimeOutboundManager};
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
    generation: u64,
    workers: Mutex<Vec<Arc<PortalWorker>>>,
    next_parent_id: AtomicU64,
}

/// One dynamically exposed reverse route target (outbound tag).
#[derive(Debug)]
pub struct ReverseEndpoint {
    inner: Arc<ReverseEndpointInner>,
}

impl ReverseEndpoint {
    pub(crate) fn new(tag: impl Into<String>, generation: u64) -> Self {
        Self {
            inner: Arc::new(ReverseEndpointInner {
                tag: tag.into(),
                generation,
                workers: Mutex::new(Vec::new()),
                next_parent_id: AtomicU64::new(1),
            }),
        }
    }

    pub fn tag(&self) -> &str {
        &self.inner.tag
    }

    pub(crate) fn add_worker(
        &self,
        worker: Arc<PortalWorker>,
        max_workers: usize,
    ) -> Result<(), std::io::Error> {
        let mut workers = self
            .inner
            .workers
            .lock()
            .expect("reverse endpoint workers lock");
        workers.retain(|existing| !existing.closed());
        if worker.closed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "reverse parent closed before registration commit",
            ));
        }
        if workers.len() >= max_workers {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!("reverse worker pool full for tag {}", self.inner.tag),
            ));
        }
        let parent_id = self.inner.next_parent_id.fetch_add(1, Ordering::Relaxed);
        worker.set_parent_id(parent_id);
        info!(
            parent_id,
            reverse_tag = %self.inner.tag,
            control_state = "ACTIVE",
            "Reverse portal parent registration committed"
        );
        workers.push(worker);
        Ok(())
    }

    fn remove_worker(&self, client: &Arc<crate::mux::MuxClientWorker>) {
        let mut workers = self
            .inner
            .workers
            .lock()
            .expect("reverse endpoint workers lock");
        workers.retain(|worker| !Arc::ptr_eq(worker.client(), client));
    }

    fn worker_count_live(&self) -> usize {
        let mut workers = self
            .inner
            .workers
            .lock()
            .expect("reverse endpoint workers lock");
        workers.retain(|worker| !worker.closed());
        workers.len()
    }

    pub(crate) async fn pick_worker(&self) -> Option<Arc<PortalWorker>> {
        let mut workers = self
            .inner
            .workers
            .lock()
            .expect("reverse endpoint workers lock");
        workers.retain(|worker| !worker.closed());
        if workers.is_empty() {
            return None;
        }
        let mut best_idx = least_active_worker_index(&workers, false);
        if best_idx.is_none() {
            best_idx = least_active_worker_index(&workers, true);
        }
        best_idx.map(|idx| Arc::clone(&workers[idx]))
    }
}

fn least_active_worker_index(
    workers: &[Arc<PortalWorker>],
    include_draining: bool,
) -> Option<usize> {
    let mut best_idx = None;
    let mut best_active = u32::MAX;
    for (idx, worker) in workers.iter().enumerate() {
        if worker.closed() || worker.is_full() || (!include_draining && worker.is_draining()) {
            continue;
        }
        let active = worker.active_connections();
        if active < best_active {
            best_active = active;
            best_idx = Some(idx);
        }
    }
    best_idx
}

#[derive(Debug, Default)]
struct ReverseRegistryState {
    endpoints: HashMap<String, Arc<ReverseEndpoint>>,
    /// Removal advances the tag epoch. Pending registrations from older epochs
    /// cannot publish into a removed or replaced endpoint.
    epochs: HashMap<String, u64>,
    reservations: HashMap<(String, u64), usize>,
}

/// RAII ownership for one successfully committed parent registration.
pub struct ReverseRegistration {
    endpoint: Arc<ReverseEndpoint>,
    client: Arc<crate::mux::MuxClientWorker>,
    portal: Arc<PortalWorker>,
}

impl ReverseRegistration {
    pub fn tag(&self) -> &str {
        self.endpoint.tag()
    }

    pub async fn wait_until_closed(&self) {
        self.client.wait_closed().await;
        self.portal.wait_control_closed().await;
    }

    pub async fn close(self) {
        self.client.close();
        self.client.wait_closed().await;
        self.portal.wait_control_closed().await;
    }
}

impl Drop for ReverseRegistration {
    fn drop(&mut self) {
        info!(
            parent_id = self.portal.parent_id(),
            reverse_tag = %self.endpoint.tag(),
            "Reverse portal parent registration closed"
        );
        // Pointer identity keeps an old registration from deleting a later
        // worker or a worker installed into a replacement endpoint.
        self.endpoint.remove_worker(&self.client);
        self.client.close();
        self.portal.abort_control_task();
    }
}

#[derive(Debug)]
pub struct ReverseRegistry {
    config: ReverseRegistryConfig,
    state: Mutex<ReverseRegistryState>,
    #[cfg(test)]
    successful_registrations: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    after_mux_pause: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    #[cfg(test)]
    before_commit_pause: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    #[cfg(test)]
    fail_control_setup: std::sync::atomic::AtomicBool,
}

impl ReverseRegistry {
    pub fn new(config: ReverseRegistryConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            state: Mutex::new(ReverseRegistryState::default()),
            #[cfg(test)]
            successful_registrations: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            after_mux_pause: Mutex::new(None),
            #[cfg(test)]
            before_commit_pause: Mutex::new(None),
            #[cfg(test)]
            fail_control_setup: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> &ReverseRegistryConfig {
        &self.config
    }

    #[cfg(test)]
    pub(crate) fn successful_registrations(&self) -> usize {
        self.successful_registrations
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn reserve_registration(
        self: &Arc<Self>,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        reverse_tag: &str,
        max_workers: usize,
        user_auth: Option<(
            &Arc<crate::vless::user_manager::VlessUserManager>,
            &uuid::Uuid,
        )>,
    ) -> std::io::Result<PendingReverseRegistration> {
        let tag = reverse_tag.trim();
        if tag.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reverse parent tag is required",
            ));
        }

        let _lifecycle = outbound_manager.reverse_lifecycle_guard();
        if let Some((users, user_id)) = user_auth {
            crate::vless::reverse::revalidate_reverse_user(users, user_id, tag)?;
        }
        if let Some(protocol) = outbound_manager.get_protocol(tag) {
            if protocol != OutboundProtocol::Reverse {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("reverse: outbound {tag} is not type Reverse"),
                ));
            }
        }

        let mut state = self.state.lock().expect("reverse registry state lock");
        let epoch = *state.epochs.entry(tag.to_string()).or_default();
        let active = state
            .endpoints
            .get(tag)
            .map_or(0, |endpoint| endpoint.worker_count_live());
        let pending = state
            .reservations
            .get(&(tag.to_string(), epoch))
            .copied()
            .unwrap_or_default();
        let max_workers = max_workers.max(1);
        if active + pending >= max_workers {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                format!("reverse worker pool full for tag {tag}"),
            ));
        }
        *state
            .reservations
            .entry((tag.to_string(), epoch))
            .or_default() += 1;

        Ok(PendingReverseRegistration {
            registry: Arc::clone(self),
            tag: tag.to_string(),
            epoch,
            max_workers,
            client: None,
            portal: None,
            reservation_active: true,
            committed: false,
            user_auth: user_auth.map(|(users, user_id)| (Arc::clone(users), *user_id)),
        })
    }

    pub async fn register_parent<S>(
        self: &Arc<Self>,
        config: &ReverseRegistryConfig,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        reverse_tag: &str,
        parent: S,
    ) -> std::io::Result<ReverseRegistration>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.register_parent_inner(config, outbound_manager, reverse_tag, parent, None)
            .await
    }

    pub async fn register_parent_for_user<S>(
        self: &Arc<Self>,
        config: &ReverseRegistryConfig,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        users: &Arc<crate::vless::user_manager::VlessUserManager>,
        user_id: &uuid::Uuid,
        reverse_tag: &str,
        parent: S,
    ) -> std::io::Result<ReverseRegistration>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.register_parent_inner(
            config,
            outbound_manager,
            reverse_tag,
            parent,
            Some((users, user_id)),
        )
        .await
    }

    async fn register_parent_inner<S>(
        self: &Arc<Self>,
        config: &ReverseRegistryConfig,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        reverse_tag: &str,
        parent: S,
        user_auth: Option<(
            &Arc<crate::vless::user_manager::VlessUserManager>,
            &uuid::Uuid,
        )>,
    ) -> std::io::Result<ReverseRegistration>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (max_concurrency, max_connections) = mux_client_limits();
        let mut pending = self.reserve_registration(
            outbound_manager,
            reverse_tag,
            config.max_workers_per_tag,
            user_auth,
        )?;
        let client = crate::mux::MuxClientWorker::spawn(parent, max_concurrency, max_connections)?;
        pending.client = Some(Arc::clone(&client));

        #[cfg(test)]
        {
            let pause = self
                .after_mux_pause
                .lock()
                .expect("after-mux pause lock")
                .take();
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
        }

        #[cfg(test)]
        if self
            .fail_control_setup
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "injected portal control setup failure",
            ));
        }

        let portal = PortalWorker::spawn(Arc::clone(&client)).await?;
        pending.portal = Some(Arc::clone(&portal));

        #[cfg(test)]
        {
            let pause = self
                .before_commit_pause
                .lock()
                .expect("registration pause lock")
                .take();
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
        }

        pending.commit(outbound_manager, &self.config)
    }

    pub async fn dispatch_tcp(
        &self,
        outbound_tag: &str,
        destination: &VlessDestination,
        initial_payload: &[u8],
    ) -> std::io::Result<MuxClientStream> {
        let endpoint = {
            let state = self.state.lock().expect("reverse registry state lock");
            state.endpoints.get(outbound_tag).cloned()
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
                Ok(stream) => {
                    info!(
                        parent_id = worker.parent_id(),
                        mux_id = stream.session_id(),
                        "Reverse portal selected parent for application child"
                    );
                    return Ok(stream);
                }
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
        self.remove_endpoint_sync(tag);
    }

    pub(crate) fn remove_endpoint_sync(&self, tag: &str) {
        let mut state = self.state.lock().expect("reverse registry state lock");
        let epoch = state.epochs.entry(tag.to_string()).or_default();
        *epoch = epoch.wrapping_add(1);
        state.endpoints.remove(tag);
    }

    pub async fn remove_user_outbound(
        &self,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        tag: &str,
    ) {
        let _lifecycle = outbound_manager.reverse_lifecycle_guard();
        let attached = outbound_manager
            .reverse_registry()
            .is_some_and(|registry| std::ptr::eq(Arc::as_ptr(&registry), self));
        match outbound_manager.remove_reverse_outbound_locked(tag) {
            Ok(true) if !attached => self.remove_endpoint_sync(tag),
            Ok(_) => {}
            Err(err) => warn!(tag, error = %err, "failed to remove reverse outbound"),
        }
    }

    #[cfg(test)]
    pub fn set_before_commit_pause(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self
            .before_commit_pause
            .lock()
            .expect("registration pause lock") = Some((entered, release));
    }

    #[cfg(test)]
    pub fn set_after_mux_pause(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self.after_mux_pause.lock().expect("after-mux pause lock") = Some((entered, release));
    }

    #[cfg(test)]
    pub fn fail_next_control_setup(&self) {
        self.fail_control_setup
            .store(true, std::sync::atomic::Ordering::Release);
    }

    #[cfg(test)]
    pub async fn worker_count_for_tag(&self, tag: &str) -> usize {
        self.state
            .lock()
            .expect("reverse registry state lock")
            .endpoints
            .get(tag)
            .map_or(0, |endpoint| endpoint.worker_count_live())
    }

    #[cfg(test)]
    pub fn endpoint_count(&self) -> usize {
        self.state
            .lock()
            .expect("reverse registry state lock")
            .endpoints
            .len()
    }

    #[cfg(test)]
    pub fn pending_count_for_tag(&self, tag: &str) -> usize {
        self.state
            .lock()
            .expect("reverse registry state lock")
            .reservations
            .iter()
            .filter(|((reserved_tag, _), _)| reserved_tag == tag)
            .map(|(_, count)| *count)
            .sum()
    }
}

struct PendingReverseRegistration {
    registry: Arc<ReverseRegistry>,
    tag: String,
    epoch: u64,
    max_workers: usize,
    client: Option<Arc<crate::mux::MuxClientWorker>>,
    portal: Option<Arc<PortalWorker>>,
    reservation_active: bool,
    committed: bool,
    user_auth: Option<(
        Arc<crate::vless::user_manager::VlessUserManager>,
        uuid::Uuid,
    )>,
}

impl PendingReverseRegistration {
    fn commit(
        &mut self,
        outbound_manager: &Arc<RuntimeOutboundManager>,
        _config: &ReverseRegistryConfig,
    ) -> std::io::Result<ReverseRegistration> {
        let _lifecycle = outbound_manager.reverse_lifecycle_guard();
        if let Some((users, user_id)) = &self.user_auth {
            crate::vless::reverse::revalidate_reverse_user(users, user_id, &self.tag)?;
        }
        let mut state = self
            .registry
            .state
            .lock()
            .expect("reverse registry state lock");
        let current_epoch = state.epochs.get(&self.tag).copied().unwrap_or_default();
        if current_epoch != self.epoch {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                format!("reverse endpoint {} changed during registration", self.tag),
            ));
        }
        if outbound_manager
            .get_protocol(&self.tag)
            .is_some_and(|protocol| protocol != OutboundProtocol::Reverse)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("reverse: outbound {} is not type Reverse", self.tag),
            ));
        }

        let client = self.client.as_ref().expect("pending mux client");
        let portal = self.portal.as_ref().expect("pending portal worker");
        if client.closed() || portal.closed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "reverse parent closed before registration commit",
            ));
        }

        let had_endpoint = state.endpoints.contains_key(&self.tag);
        let endpoint = state
            .endpoints
            .get(&self.tag)
            .cloned()
            .unwrap_or_else(|| Arc::new(ReverseEndpoint::new(&self.tag, self.epoch)));
        endpoint.add_worker(Arc::clone(portal), self.max_workers)?;

        if !had_endpoint {
            state
                .endpoints
                .insert(self.tag.clone(), Arc::clone(&endpoint));
        }
        if outbound_manager.get_protocol(&self.tag).is_none() {
            if let Err(err) = outbound_manager.register_reverse_outbound_locked(&self.tag) {
                endpoint.remove_worker(client);
                if !had_endpoint
                    && state
                        .endpoints
                        .get(&self.tag)
                        .is_some_and(|current| Arc::ptr_eq(current, &endpoint))
                {
                    state.endpoints.remove(&self.tag);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    err.to_string(),
                ));
            }
        }

        release_reservation(&mut state, &self.tag, self.epoch);
        self.reservation_active = false;
        self.committed = true;
        #[cfg(test)]
        self.registry
            .successful_registrations
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        debug!(reverse_tag = %self.tag, generation = endpoint.inner.generation, "reverse parent registered");
        Ok(ReverseRegistration {
            endpoint,
            client: self.client.take().expect("pending mux client"),
            portal: self.portal.take().expect("pending portal worker"),
        })
    }
}

impl Drop for PendingReverseRegistration {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            client.close();
        }
        if let Some(portal) = self.portal.take() {
            portal.abort_control_task();
        }
        if self.reservation_active {
            let mut state = self
                .registry
                .state
                .lock()
                .expect("reverse registry state lock");
            release_reservation(&mut state, &self.tag, self.epoch);
            self.reservation_active = false;
        }
    }
}

fn release_reservation(state: &mut ReverseRegistryState, tag: &str, epoch: u64) {
    let key = (tag.to_string(), epoch);
    if let Some(count) = state.reservations.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            state.reservations.remove(&key);
        }
    }
}
