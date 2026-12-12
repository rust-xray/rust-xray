use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mux::encoder::{encode_mux_end, encode_mux_udp_packet};
use crate::mux::frame::{MuxGlobalId, XUDP_MAX_PACKET_LEN};
use crate::mux::payload::UdpPacket;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::routed_udp::{RoutedUdpAssociation, MUX_UDP_ASSOCIATION_QUEUE_CAPACITY};
use crate::mux::state::{
    mux_actions, mux_terminal_actions, mux_xudp_response_actions, MuxFrameActions, MuxOutTx,
};
use crate::stats::StatsSession;
use crate::vless::protocol::VlessDestination;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XudpStatus {
    Initializing,
    Active,
    Expiring,
}

#[derive(Clone)]
struct AttachedMux {
    mux_id: u16,
    owner_id: u64,
    tx: MuxOutTx,
}

struct XudpAssociationState {
    status: XudpStatus,
    attached: Option<AttachedMux>,
    pending_owner: Option<u64>,
    expire_at: Option<Instant>,
}

struct XudpAssociation {
    global_id: MuxGlobalId,
    manager: std::sync::Weak<XudpManager>,
    state: Mutex<XudpAssociationState>,
    initialization: Mutex<()>,
    outbound: Mutex<Option<RoutedUdpAssociation>>,
    uplink_tx: Mutex<mpsc::Sender<UdpPacket>>,
    downlink_tx: Mutex<mpsc::Sender<(VlessDestination, Bytes)>>,
    tasks: StdMutex<XudpTaskHandles>,
    stats: StdMutex<Option<StatsSession>>,
    healthy: AtomicBool,
    activity_window: AtomicBool,
    idle_timeout: StdMutex<Duration>,
}

struct XudpTaskHandles {
    uplink: Option<JoinHandle<()>>,
    downlink: Option<JoinHandle<()>>,
    response: Option<JoinHandle<()>>,
    idle: Option<JoinHandle<()>>,
}

#[derive(Clone)]
pub struct XudpManagerConfig {
    pub expiry: Duration,
    pub sweep_interval: Duration,
}

impl Default for XudpManagerConfig {
    fn default() -> Self {
        Self {
            expiry: Duration::from_secs(60),
            sweep_interval: Duration::from_secs(60),
        }
    }
}

/// Cross-parent XUDP association manager, keyed by `GlobalID` rather than a
/// parent-local `mux_id`. Its sweeper owns detached-session expiry; attachment
/// changes must preserve workers until expiry or explicit removal.
pub struct XudpManager {
    inner: Mutex<HashMap<MuxGlobalId, Arc<XudpAssociation>>>,
    config: XudpManagerConfig,
    sweeper: StdMutex<Option<JoinHandle<()>>>,
    pending_detaches: StdMutex<Vec<(MuxGlobalId, u64)>>,
}

static NEXT_XUDP_ATTACHMENT_ID: AtomicU64 = AtomicU64::new(1);

impl XudpManager {
    pub fn new(config: XudpManagerConfig) -> Arc<Self> {
        let manager = Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            config,
            sweeper: StdMutex::new(None),
            pending_detaches: StdMutex::new(Vec::new()),
        });
        let weak = Arc::downgrade(&manager);
        let sweep_interval = manager.config.sweep_interval;
        let sweeper = tokio::spawn(async move {
            let mut tick = tokio::time::interval(sweep_interval);
            loop {
                tick.tick().await;
                let Some(manager) = weak.upgrade() else {
                    break;
                };
                manager.sweep_expired().await;
            }
        });
        *manager.sweeper.lock().expect("xudp sweeper lock") = Some(sweeper);
        manager
    }

    pub fn shared() -> Arc<Self> {
        static MANAGER: OnceLock<Arc<XudpManager>> = OnceLock::new();
        Arc::clone(MANAGER.get_or_init(|| XudpManager::new(XudpManagerConfig::default())))
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(config: XudpManagerConfig) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
            config,
            sweeper: StdMutex::new(None),
            pending_detaches: StdMutex::new(Vec::new()),
        })
    }

    #[cfg(test)]
    pub(crate) async fn sweep_expired_now(self: &Arc<Self>) {
        self.sweep_expired().await;
    }

    pub(crate) fn new_attachment_id() -> u64 {
        NEXT_XUDP_ATTACHMENT_ID.fetch_add(1, Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) async fn handle_new(
        self: &Arc<Self>,
        global_id: MuxGlobalId,
        mux_id: u16,
        destination: VlessDestination,
        packet: Bytes,
        route_env: &MuxRouteEnv,
        udp_tx: MuxOutTx,
    ) -> std::io::Result<MuxFrameActions> {
        self.handle_new_with_owner(
            global_id,
            mux_id,
            Self::new_attachment_id(),
            destination,
            packet,
            route_env,
            udp_tx,
        )
        .await
        .map(|(actions, _accepted)| actions)
    }

    pub(crate) async fn handle_new_with_owner(
        self: &Arc<Self>,
        global_id: MuxGlobalId,
        mux_id: u16,
        owner_id: u64,
        destination: VlessDestination,
        packet: Bytes,
        route_env: &MuxRouteEnv,
        udp_tx: MuxOutTx,
    ) -> std::io::Result<(MuxFrameActions, bool)> {
        if packet.len() > XUDP_MAX_PACKET_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("xudp packet too large: {}", packet.len()),
            ));
        }

        let (association, worker_receivers, previous_attachment) = {
            let mut map = self.inner.lock().await;
            if let Some(existing) = map.get(&global_id) {
                let mut state = existing.state.lock().await;
                if state.status == XudpStatus::Initializing {
                    return Ok((mux_actions(Vec::new()), false));
                }
                state.status = XudpStatus::Initializing;
                let previous_attachment = state.attached.take();
                state.pending_owner = Some(owner_id);
                state.expire_at = None;
                // A New with the same GlobalID reattaches the association to a replacement
                // parent. Keep the association object so its workers and UDP socket survive;
                // later cleanup uses pointer identity and cannot remove a newer replacement.
                (Arc::clone(existing), None, previous_attachment)
            } else {
                let (uplink_tx, uplink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
                let (downlink_tx, downlink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
                let association = Arc::new(XudpAssociation {
                    global_id,
                    manager: Arc::downgrade(self),
                    state: Mutex::new(XudpAssociationState {
                        status: XudpStatus::Initializing,
                        attached: None,
                        pending_owner: Some(owner_id),
                        expire_at: None,
                    }),
                    initialization: Mutex::new(()),
                    outbound: Mutex::new(None),
                    uplink_tx: Mutex::new(uplink_tx),
                    downlink_tx: Mutex::new(downlink_tx),
                    tasks: StdMutex::new(XudpTaskHandles {
                        uplink: None,
                        downlink: None,
                        response: None,
                        idle: None,
                    }),
                    stats: StdMutex::new(route_env.stats.clone()),
                    healthy: AtomicBool::new(true),
                    activity_window: AtomicBool::new(false),
                    idle_timeout: StdMutex::new(route_env.udp_idle_timeout),
                });
                map.insert(global_id, Arc::clone(&association));
                (association, Some((uplink_rx, downlink_rx)), None)
            }
        };

        if let Some(previous) = previous_attachment.filter(|previous| previous.owner_id != owner_id)
        {
            let actions = mux_terminal_actions(vec![encode_mux_end(previous.mux_id)]);
            if let Err(err) = previous.tx.try_send(actions) {
                debug!(
                    global_id = ?global_id,
                    old_mux_id = previous.mux_id,
                    error = %err,
                    "xudp old-parent End queue unavailable during reattachment"
                );
            }
        }

        if let Some((uplink_rx, downlink_rx)) = worker_receivers {
            start_association_workers(&association, uplink_rx, downlink_rx);
        }

        // A parent can detach while routed outbound setup is awaiting I/O. A
        // replacement may then claim the GlobalID, so serialize setup and keep
        // cleanup scoped to the owner that actually failed.
        let _initialization = association.initialization.lock().await;
        let first_open = association.outbound.lock().await.is_none();
        let rebuild = !association.healthy.load(Ordering::Acquire);

        let initialize = async {
            if rebuild {
                self.rebuild_outbound(&association, &destination, route_env)
                    .await?;
            } else if first_open {
                self.create_routed_outbound(&association, &destination, route_env)
                    .await?;
            }
            if !packet.is_empty()
                && !Self::forward_packet(&association, owner_id, Some(&destination), packet.clone())
                    .await
            {
                if first_open {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "new xudp association rejected first packet",
                    ));
                }
                if association.state.lock().await.pending_owner != Some(owner_id) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stale xudp initializer lost association ownership",
                    ));
                }
                self.rebuild_outbound(&association, &destination, route_env)
                    .await?;
                if !Self::forward_packet(&association, owner_id, Some(&destination), packet).await {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "rebuilt xudp association rejected first packet",
                    ));
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = initialize {
            self.remove_association_if_initializing_owner(global_id, &association, owner_id)
                .await;
            return Err(err);
        }

        {
            let mut state = association.state.lock().await;
            if state.pending_owner != Some(owner_id) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "xudp parent detached during association initialization",
                ));
            }
            state.attached = Some(AttachedMux {
                mux_id,
                owner_id,
                tx: udp_tx,
            });
            state.pending_owner = None;
            state.expire_at = None;
            state.status = XudpStatus::Active;
        }

        debug!(mux_id, global_id = ?global_id, first_open, "xudp association active");
        Ok((mux_actions(Vec::new()), true))
    }

    pub async fn handle_keep(
        &self,
        mux_id: u16,
        global_id: MuxGlobalId,
        destination: Option<&VlessDestination>,
        packet: Bytes,
    ) -> std::io::Result<()> {
        let owner_id = {
            let map = self.inner.lock().await;
            let Some(association) = map.get(&global_id) else {
                return Ok(());
            };
            let state = association.state.lock().await;
            state
                .attached
                .as_ref()
                .filter(|attached| attached.mux_id == mux_id)
                .map(|attached| attached.owner_id)
        };
        let Some(owner_id) = owner_id else {
            return Ok(());
        };
        self.handle_keep_owned(mux_id, global_id, owner_id, destination, packet)
            .await
    }

    pub(crate) async fn handle_keep_owned(
        &self,
        mux_id: u16,
        global_id: MuxGlobalId,
        owner_id: u64,
        destination: Option<&VlessDestination>,
        packet: Bytes,
    ) -> std::io::Result<()> {
        if packet.len() > XUDP_MAX_PACKET_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("xudp packet too large: {}", packet.len()),
            ));
        }
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        let Some(association) = association else {
            return Ok(());
        };
        let attached_here = {
            let state = association.state.lock().await;
            state
                .attached
                .as_ref()
                .is_some_and(|attached| attached.mux_id == mux_id && attached.owner_id == owner_id)
        };
        if attached_here && !packet.is_empty() {
            // Keep may omit the destination once New established the association. The routed
            // UDP socket remains owned by GlobalID, while an explicit destination still acts as
            // the protocol's per-packet override.
            debug!(
                path = "xudp",
                mux_id,
                global_id = ?global_id,
                destination_override = destination.is_some(),
                packet_len = packet.len(),
                "mux keep routed to existing xudp association"
            );
            if !Self::forward_packet(&association, owner_id, destination, packet).await {
                self.detach_owned(global_id, owner_id).await;
            }
        }
        Ok(())
    }

    pub async fn detach(&self, global_id: MuxGlobalId, mux_id: u16) {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        let Some(association) = association else {
            return;
        };
        let owner_id = {
            let state = association.state.lock().await;
            state
                .attached
                .as_ref()
                .filter(|attached| attached.mux_id == mux_id)
                .map(|attached| attached.owner_id)
                .or_else(|| state.pending_owner)
        };
        if let Some(owner_id) = owner_id {
            self.detach_owned(global_id, owner_id).await;
        }
    }

    pub(crate) async fn detach_owned(&self, global_id: MuxGlobalId, owner_id: u64) {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        let Some(association) = association else {
            return;
        };
        let mut state = association.state.lock().await;
        let owns_attachment = state
            .attached
            .as_ref()
            .is_some_and(|attached| attached.owner_id == owner_id);
        let owns_initialization = state.pending_owner == Some(owner_id);
        if !owns_attachment && !owns_initialization {
            return;
        }
        let attached = state.attached.take();
        state.pending_owner = None;
        if let Some(attached) = attached {
            let actions = mux_terminal_actions(vec![encode_mux_end(attached.mux_id)]);
            if let Err(err) = attached.tx.try_send(actions) {
                debug!(
                    global_id = ?global_id,
                    mux_id = attached.mux_id,
                    error = %err,
                    "xudp End queue unavailable during detach"
                );
            }
        }
        if state.status != XudpStatus::Expiring {
            state.status = XudpStatus::Expiring;
            state.expire_at = Some(Instant::now() + self.config.expiry);
            debug!(global_id = ?global_id, "xudp association expiring");
        }
    }

    pub(crate) async fn owns_attachment(&self, global_id: MuxGlobalId, owner_id: u64) -> bool {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        let Some(association) = association else {
            return false;
        };
        let state = association.state.lock().await;
        state.pending_owner == Some(owner_id)
            || state
                .attached
                .as_ref()
                .is_some_and(|attached| attached.owner_id == owner_id)
    }

    async fn sweep_expired(&self) {
        let pending_detaches = std::mem::take(
            &mut *self
                .pending_detaches
                .lock()
                .expect("xudp pending detach lock"),
        );
        for (global_id, owner_id) in pending_detaches {
            self.detach_owned(global_id, owner_id).await;
        }
        let now = Instant::now();
        let expired: Vec<(MuxGlobalId, Arc<XudpAssociation>)> = {
            let map = self.inner.lock().await;
            let mut ids = Vec::new();
            for (id, association) in map.iter() {
                let state = association.state.lock().await;
                if state.status != XudpStatus::Expiring {
                    continue;
                }
                if state.expire_at.is_some_and(|deadline| now >= deadline) {
                    ids.push((*id, Arc::clone(association)));
                }
            }
            ids
        };
        for (global_id, expected) in expired {
            // Revalidate status and deadline when removing: an association can be reattached
            // after this scan, and an old sweep must not tear down that live attachment.
            self.remove_association_if_expired(global_id, &expected, now)
                .await;
        }
    }

    async fn remove_association_if_expired(
        &self,
        global_id: MuxGlobalId,
        expected: &Arc<XudpAssociation>,
        now: Instant,
    ) {
        let association = {
            let mut map = self.inner.lock().await;
            let Some(association) = map.get(&global_id).cloned() else {
                return;
            };
            if !Arc::ptr_eq(&association, expected) {
                return;
            }
            let state = association.state.lock().await;
            if state.status != XudpStatus::Expiring
                || !state.expire_at.is_some_and(|deadline| now >= deadline)
            {
                return;
            }
            map.remove(&global_id)
        };
        if let Some(association) = association {
            abort_association_tasks(&association).await;
            debug!(global_id = ?global_id, "xudp association expired");
        }
    }

    async fn remove_association_if_initializing_owner(
        &self,
        global_id: MuxGlobalId,
        expected: &Arc<XudpAssociation>,
        owner_id: u64,
    ) {
        let association = {
            let mut map = self.inner.lock().await;
            let Some(current) = map.get(&global_id).cloned() else {
                return;
            };
            if !Arc::ptr_eq(&current, expected) {
                return;
            }
            let state = current.state.lock().await;
            if state.status != XudpStatus::Initializing || state.pending_owner != Some(owner_id) {
                return;
            }
            drop(state);
            map.remove(&global_id)
        };
        if let Some(association) = association {
            abort_association_tasks(&association).await;
        }
    }

    async fn rebuild_outbound(
        &self,
        association: &Arc<XudpAssociation>,
        destination: &VlessDestination,
        route_env: &MuxRouteEnv,
    ) -> std::io::Result<()> {
        abort_association_tasks(association).await;
        *association.outbound.lock().await = None;
        let (uplink_tx, uplink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
        let (downlink_tx, downlink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
        *association.uplink_tx.lock().await = uplink_tx;
        *association.downlink_tx.lock().await = downlink_tx;
        association.healthy.store(true, Ordering::Release);
        start_association_workers(association, uplink_rx, downlink_rx);
        self.create_routed_outbound(association, destination, route_env)
            .await
    }

    async fn create_routed_outbound(
        &self,
        association: &Arc<XudpAssociation>,
        destination: &VlessDestination,
        route_env: &MuxRouteEnv,
    ) -> std::io::Result<()> {
        let outbound = RoutedUdpAssociation::connect(destination, Some(route_env)).await?;
        if let Some(stats) = outbound.stats_session() {
            *association
                .stats
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stats);
        }
        let spawn_downlink = outbound.has_downlink();
        let idle_timeout = outbound.idle_timeout(route_env.udp_idle_timeout);
        if let Ok(mut timeout) = association.idle_timeout.lock() {
            *timeout = idle_timeout;
        }
        *association.outbound.lock().await = Some(outbound);
        association.healthy.store(true, Ordering::Release);
        if spawn_downlink {
            ensure_downlink_task(association).await;
        }
        start_xudp_idle_monitor(association, idle_timeout);
        Ok(())
    }

    async fn expire_idle_association(
        &self,
        association: &Arc<XudpAssociation>,
        immediate: bool,
    ) -> bool {
        // Serialize expiration with reattachment. A stale idle tick must not
        // retire an association while its replacement owner is initializing.
        let _initialization = association.initialization.lock().await;
        let owner_id = {
            let state = association.state.lock().await;
            if state.status == XudpStatus::Initializing {
                association.activity_window.store(true, Ordering::Release);
                return false;
            }
            if !immediate && association.activity_window.swap(false, Ordering::AcqRel) {
                return false;
            }
            association.healthy.store(false, Ordering::Release);
            state.attached.as_ref().map(|attached| attached.owner_id)
        };

        if let Some(owner_id) = owner_id {
            self.detach_owned(association.global_id, owner_id).await;
        }
        abort_association_io_tasks(association).await;
        association.outbound.lock().await.take();
        true
    }

    async fn forward_packet(
        association: &Arc<XudpAssociation>,
        owner_id: u64,
        destination: Option<&VlessDestination>,
        packet: Bytes,
    ) -> bool {
        if !association.healthy.load(Ordering::Acquire) {
            return false;
        }
        let sender = association.uplink_tx.lock().await.clone();
        let Ok(permit) = sender.reserve().await else {
            return false;
        };
        let state = association.state.lock().await;
        let owns_association = state.pending_owner == Some(owner_id)
            || state
                .attached
                .as_ref()
                .is_some_and(|attached| attached.owner_id == owner_id);
        if !owns_association {
            return false;
        }
        let payload_len = packet.len() as u64;
        permit.send(UdpPacket {
            destination: destination.cloned(),
            payload: packet,
        });
        association.activity_window.store(true, Ordering::Release);
        if let Some(stats) = association
            .stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            stats.record_user_uplink(payload_len);
        }
        true
    }

    #[cfg(test)]
    pub(crate) async fn break_uplink_for_test(&self, global_id: MuxGlobalId) {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        let Some(association) = association else {
            return;
        };
        abort_association_tasks(&association).await;
        association.healthy.store(false, Ordering::Release);
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        *association.uplink_tx.lock().await = tx;
    }

    #[cfg(test)]
    pub(crate) async fn force_status_for_test(&self, global_id: MuxGlobalId, status: XudpStatus) {
        let association = { self.inner.lock().await.get(&global_id).cloned() };
        if let Some(association) = association {
            association.state.lock().await.status = status;
        }
    }

    #[cfg(test)]
    pub(crate) async fn association_count(&self) -> usize {
        self.inner.lock().await.len()
    }

    #[cfg(test)]
    pub(crate) async fn status_of(&self, global_id: MuxGlobalId) -> Option<XudpStatus> {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        match association {
            Some(association) => Some(association.state.lock().await.status),
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) async fn remove_expired_candidate_for_test(&self, global_id: MuxGlobalId) {
        let association = {
            let map = self.inner.lock().await;
            map.get(&global_id).cloned()
        };
        if let Some(association) = association {
            self.remove_association_if_expired(global_id, &association, Instant::now())
                .await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn force_expired_for_test(&self, global_id: MuxGlobalId) {
        let association = { self.inner.lock().await.get(&global_id).cloned() };
        if let Some(association) = association {
            let mut state = association.state.lock().await;
            state.status = XudpStatus::Expiring;
            state.attached = None;
            state.pending_owner = None;
            state.expire_at = Some(Instant::now() - Duration::from_secs(1));
        }
    }

    #[cfg(test)]
    pub(crate) async fn outbound_local_addr_for_test(
        &self,
        global_id: MuxGlobalId,
    ) -> Option<std::net::SocketAddr> {
        let association = { self.inner.lock().await.get(&global_id).cloned() }?;
        let outbound = association.outbound.lock().await.clone()?;
        outbound.local_addr_for_test()
    }
}

fn start_association_workers(
    association: &Arc<XudpAssociation>,
    mut uplink_rx: mpsc::Receiver<UdpPacket>,
    mut downlink_rx: mpsc::Receiver<(VlessDestination, Bytes)>,
) {
    let uplink_association = Arc::clone(association);
    let uplink = tokio::spawn(async move {
        while let Some(packet) = uplink_rx.recv().await {
            let outbound = uplink_association.outbound.lock().await.clone();
            let Some(outbound) = outbound else {
                continue;
            };
            match outbound
                .send_to(packet.destination.as_ref(), &packet.payload)
                .await
            {
                Ok(()) => {
                    uplink_association
                        .activity_window
                        .store(true, Ordering::Release);
                    if let Some(stats) = uplink_association
                        .stats
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_ref()
                    {
                        stats.record_outbound_uplink(packet.payload.len() as u64);
                    }
                }
                Err(err) => {
                    uplink_association.healthy.store(false, Ordering::Release);
                    warn!(
                        global_id = ?uplink_association.global_id,
                        destination_override = packet.destination.is_some(),
                        error = %err,
                        "xudp uplink send failed"
                    );
                    break;
                }
            }
        }
    });

    let response_association = Arc::clone(association);
    let response = tokio::spawn(async move {
        while let Some((destination, payload)) = downlink_rx.recv().await {
            // Hold the lifecycle lock through the nonblocking send. An attachment transfer
            // therefore either happens before this response is routed or after it is queued;
            // an old response task cannot observe one owner and enqueue to another owner's
            // parent after the transfer.
            let state = response_association.state.lock().await;
            let Some(attached) = state.attached.as_ref() else {
                continue;
            };
            let frame = match encode_mux_udp_packet(attached.mux_id, &destination, &payload) {
                Ok(frame) => frame,
                Err(err) => {
                    warn!(
                        global_id = ?response_association.global_id,
                        error = %err,
                        "xudp response encode failed"
                    );
                    continue;
                }
            };
            if let Some(stats) = response_association
                .stats
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                stats.record_user_downlink(payload.len() as u64);
            }
            match attached.tx.try_send(mux_xudp_response_actions(
                response_association.global_id,
                attached.owner_id,
                vec![frame],
            )) {
                Ok(()) => {
                    response_association
                        .activity_window
                        .store(true, Ordering::Release);
                }
                Err(err) => warn!(
                    global_id = ?response_association.global_id,
                    mux_id = attached.mux_id,
                    error = %err,
                    "xudp parent response queue unavailable"
                ),
            }
        }
    });

    let mut tasks = association
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tasks.uplink = Some(uplink);
    tasks.response = Some(response);
}

async fn ensure_downlink_task(association: &Arc<XudpAssociation>) {
    if association
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .downlink
        .is_some()
    {
        return;
    }
    let outbound = association.outbound.lock().await.clone();
    let Some(outbound) = outbound.filter(RoutedUdpAssociation::has_downlink) else {
        return;
    };
    let downlink_tx = association.downlink_tx.lock().await.clone();
    let global_id = association.global_id;
    let association_health = Arc::clone(association);
    let downlink = tokio::spawn(async move {
        let mut recv_buf = BytesMut::with_capacity(512);
        loop {
            recv_buf.clear();
            recv_buf.resize(XUDP_MAX_PACKET_LEN, 0);
            match outbound.recv_from(&mut recv_buf).await {
                Ok(Some((len, destination))) => {
                    let payload = recv_buf.split_to(len).freeze();
                    association_health
                        .activity_window
                        .store(true, Ordering::Release);
                    if let Some(stats) = association_health
                        .stats
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_ref()
                    {
                        stats.record_outbound_downlink(payload.len() as u64);
                    }
                    if downlink_tx.send((destination, payload)).await.is_err() {
                        association_health.healthy.store(false, Ordering::Release);
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    association_health.healthy.store(false, Ordering::Release);
                    warn!(global_id = ?global_id, error = %err, "xudp downlink recv failed");
                    break;
                }
            }
        }
    });
    let mut tasks = association
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if tasks.downlink.is_some() {
        downlink.abort();
    } else {
        tasks.downlink = Some(downlink);
    }
}

fn start_xudp_idle_monitor(association: &Arc<XudpAssociation>, idle_timeout: Duration) {
    let monitor_association = Arc::clone(association);
    let monitor = tokio::spawn(async move {
        loop {
            if idle_timeout.is_zero() {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(idle_timeout).await;
            }
            let Some(manager) = monitor_association.manager.upgrade() else {
                break;
            };
            if manager
                .expire_idle_association(&monitor_association, idle_timeout.is_zero())
                .await
            {
                break;
            }
        }
    });
    let previous = association
        .tasks
        .lock()
        .map(|mut tasks| tasks.idle.replace(monitor))
        .unwrap_or(None);
    if let Some(previous) = previous {
        previous.abort();
    }
}

async fn abort_association_io_tasks(association: &Arc<XudpAssociation>) {
    let handles = {
        let mut tasks = association
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [
            tasks.uplink.take(),
            tasks.downlink.take(),
            tasks.response.take(),
        ]
    };
    for task in handles.iter().flatten() {
        task.abort();
    }
    for task in handles.into_iter().flatten() {
        let _ = task.await;
    }
}

async fn abort_association_tasks(association: &Arc<XudpAssociation>) {
    let handles = {
        let mut tasks = association
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [
            tasks.uplink.take(),
            tasks.downlink.take(),
            tasks.response.take(),
            tasks.idle.take(),
        ]
    };
    for task in handles.iter().flatten() {
        task.abort();
    }
    for task in handles.into_iter().flatten() {
        let _ = task.await;
    }
}

impl Drop for XudpManager {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.lock().expect("xudp sweeper lock").take() {
            task.abort();
        }
    }
}

/// A parent-local XUDP attachment. `owner_id` prevents a stale parent with a
/// reused mux id from detaching or sending through the replacement attachment.
#[derive(Clone, Copy)]
pub(crate) struct XudpParentAttachment {
    pub(crate) global_id: MuxGlobalId,
    pub(crate) owner_id: u64,
}

/// Per-parent-mux session map from mux substream id to its current XUDP owner.
pub struct XudpMuxSessions {
    by_mux_id: Mutex<HashMap<u16, XudpParentAttachment>>,
    manager: Option<Arc<XudpManager>>,
}

impl Default for XudpMuxSessions {
    fn default() -> Self {
        Self {
            by_mux_id: Mutex::new(HashMap::new()),
            manager: None,
        }
    }
}

impl XudpMuxSessions {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_manager(manager: Arc<XudpManager>) -> Self {
        Self {
            by_mux_id: Mutex::new(HashMap::new()),
            manager: Some(manager),
        }
    }

    pub(crate) async fn register(
        &self,
        mux_id: u16,
        attachment: XudpParentAttachment,
    ) -> Option<XudpParentAttachment> {
        self.by_mux_id.lock().await.insert(mux_id, attachment)
    }

    pub(crate) async fn global_id(&self, mux_id: u16) -> Option<XudpParentAttachment> {
        self.by_mux_id.lock().await.get(&mux_id).copied()
    }

    pub(crate) async fn remove_if_current(&self, mux_id: u16, owner_id: u64) {
        let mut sessions = self.by_mux_id.lock().await;
        if sessions
            .get(&mux_id)
            .is_some_and(|attachment| attachment.owner_id == owner_id)
        {
            sessions.remove(&mux_id);
        }
    }

    pub(crate) async fn active_session_count(&self) -> usize {
        let Some(manager) = &self.manager else {
            return self.by_mux_id.lock().await.len();
        };
        let attachments: Vec<_> = self.by_mux_id.lock().await.values().copied().collect();
        let mut active = 0;
        for attachment in attachments {
            if manager
                .owns_attachment(attachment.global_id, attachment.owner_id)
                .await
            {
                active += 1;
            }
        }
        active
    }

    pub(crate) async fn entries(&self) -> Vec<(u16, XudpParentAttachment)> {
        self.by_mux_id
            .lock()
            .await
            .iter()
            .map(|(mux_id, attachment)| (*mux_id, *attachment))
            .collect()
    }
}

impl Drop for XudpMuxSessions {
    fn drop(&mut self) {
        let attachments: Vec<_> = self.by_mux_id.get_mut().drain().collect();
        let Some(manager) = self.manager.clone() else {
            return;
        };
        if attachments.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                for (_, attachment) in attachments {
                    manager
                        .detach_owned(attachment.global_id, attachment.owner_id)
                        .await;
                }
            });
        } else {
            manager
                .pending_detaches
                .lock()
                .expect("xudp pending detach lock")
                .extend(
                    attachments
                        .into_iter()
                        .map(|(_, attachment)| (attachment.global_id, attachment.owner_id)),
                );
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mux/xudp.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/mux/xudp_reality_overflow.rs"]
mod reality_overflow_tests;
