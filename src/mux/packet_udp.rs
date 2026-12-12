use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mux::encoder::encode_mux_udp_datagram;
use crate::mux::frame::XUDP_MAX_PACKET_LEN;
use crate::mux::payload::UdpPacket;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::routed_udp::{RoutedUdpAssociation, MUX_UDP_ASSOCIATION_QUEUE_CAPACITY};
use crate::mux::state::{
    mux_actions, mux_udp_end_actions, mux_udp_response_actions, MuxFrameActions, MuxOutTx,
};
use crate::routing::RouteDecision;
use crate::stats::StatsSession;
use crate::vless::protocol::VlessDestination;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MuxUdpSessionStatus {
    Initializing,
    Active,
    Closing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionTaskKind {
    Initializer,
    Uplink,
    Downlink,
    Response,
    Idle,
}

struct MuxUdpSession {
    mux_id: u16,
    generation: u64,
    status: Mutex<MuxUdpSessionStatus>,
    outbound: Mutex<Option<RoutedUdpAssociation>>,
    uplink_tx: Mutex<mpsc::Sender<UdpPacket>>,
    downlink_tx: Mutex<mpsc::Sender<(VlessDestination, Bytes)>>,
    tasks: StdMutex<SessionTaskHandles>,
    sessions: Weak<Mutex<HashMap<u16, Arc<MuxUdpSession>>>>,
    idle_timeout: StdMutex<Duration>,
    activity_window: AtomicBool,
    response_events: MuxOutTx,
    task_aborts: Weak<StdMutex<HashMap<u64, Vec<tokio::task::AbortHandle>>>>,
    stats: StdMutex<Option<StatsSession>>,
}

impl MuxUdpSession {
    fn stats(&self) -> Option<StatsSession> {
        self.stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_stats(&self, stats: Option<StatsSession>) {
        *self
            .stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = stats;
    }
}

struct SessionTaskHandles {
    initializer: Option<JoinHandle<()>>,
    uplink: Option<JoinHandle<()>>,
    downlink: Option<JoinHandle<()>>,
    response: Option<JoinHandle<()>>,
    idle: Option<JoinHandle<()>>,
}

pub struct MuxUdpSessionManager {
    sessions: Arc<Mutex<HashMap<u16, Arc<MuxUdpSession>>>>,
    task_aborts: Arc<StdMutex<HashMap<u64, Vec<tokio::task::AbortHandle>>>>,
    next_generation: AtomicU64,
    idle_timeout: Duration,
}

const MUX_UDP_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

fn activity_window_expired(activity_window: &AtomicBool) -> bool {
    !activity_window.swap(false, Ordering::AcqRel)
}

impl MuxUdpSessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            task_aborts: Arc::new(StdMutex::new(HashMap::new())),
            next_generation: AtomicU64::new(1),
            idle_timeout: MUX_UDP_CONNECTION_IDLE_TIMEOUT,
        }
    }

    pub(crate) fn with_idle_timeout(idle_timeout: Duration) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            task_aborts: Arc::new(StdMutex::new(HashMap::new())),
            next_generation: AtomicU64::new(1),
            idle_timeout,
        }
    }

    async fn shutdown_session(session: &Arc<MuxUdpSession>) {
        *session.status.lock().await = MuxUdpSessionStatus::Closing;
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        *session.downlink_tx.lock().await = tx;
        abort_session_tasks(session).await;
        session.outbound.lock().await.take();
        unregister_session_tasks(session);
    }

    pub async fn handle_new(
        &self,
        mux_id: u16,
        destination: VlessDestination,
        packet: Option<Bytes>,
        route_env: Option<&MuxRouteEnv>,
        udp_tx: MuxOutTx,
    ) -> std::io::Result<MuxFrameActions> {
        self.handle_new_with_decision(mux_id, destination, packet, route_env, udp_tx, None)
            .await
    }

    pub(crate) async fn handle_new_with_decision(
        &self,
        mux_id: u16,
        destination: VlessDestination,
        packet: Option<Bytes>,
        route_env: Option<&MuxRouteEnv>,
        udp_tx: MuxOutTx,
        route_decision: Option<RouteDecision>,
    ) -> std::io::Result<MuxFrameActions> {
        if packet
            .as_ref()
            .is_some_and(|packet| packet.len() > XUDP_MAX_PACKET_LEN)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "mux udp packet too large: {}",
                    packet.as_ref().map_or(0, Bytes::len)
                ),
            ));
        }

        let replaced = { self.sessions.lock().await.remove(&mux_id) };
        if let Some(replaced) = replaced {
            // Extract while holding the map lock, then stop workers after releasing it. Task
            // shutdown can await, and keeping the shared session map locked across that work
            // would stall unrelated UDP associations.
            Self::shutdown_session(&replaced).await;
            debug!(mux_id, "replaced existing generic mux udp session");
        }

        let (uplink_tx, uplink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
        let (downlink_tx, downlink_rx) = mpsc::channel(MUX_UDP_ASSOCIATION_QUEUE_CAPACITY);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(MuxUdpSession {
            mux_id,
            generation,
            status: Mutex::new(MuxUdpSessionStatus::Initializing),
            outbound: Mutex::new(None),
            uplink_tx: Mutex::new(uplink_tx),
            downlink_tx: Mutex::new(downlink_tx),
            tasks: StdMutex::new(SessionTaskHandles {
                initializer: None,
                uplink: None,
                downlink: None,
                response: None,
                idle: None,
            }),
            sessions: Arc::downgrade(&self.sessions),
            idle_timeout: StdMutex::new(self.idle_timeout),
            activity_window: AtomicBool::new(false),
            response_events: udp_tx.clone(),
            task_aborts: Arc::downgrade(&self.task_aborts),
            stats: StdMutex::new(route_env.and_then(|env| env.stats.clone())),
        });
        self.sessions
            .lock()
            .await
            .insert(mux_id, Arc::clone(&session));
        let initialize_session = Arc::clone(&session);
        let setup_destination = destination.clone();
        let route_env = route_env.cloned();
        let initializer = tokio::spawn(async move {
            initialize_udp_session(
                initialize_session,
                setup_destination,
                route_env,
                route_decision,
                uplink_rx,
                downlink_rx,
                udp_tx,
            )
            .await;
        });
        {
            let mut tasks = session
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tasks.initializer = Some(initializer);
            register_session_tasks(&session, tasks.initializer.iter());
        }
        if let Some(packet) = packet {
            if !forward_packet(&session, Some(&destination), packet).await {
                self.close_session(mux_id).await;
                return Ok(mux_actions(vec![crate::mux::encoder::encode_mux_end(
                    mux_id,
                )]));
            }
        }
        debug!(mux_id, "generic mux udp session initialization started");
        Ok(mux_actions(Vec::new()))
    }

    pub async fn handle_keep(
        &self,
        mux_id: u16,
        destination: Option<&VlessDestination>,
        packet: Option<Bytes>,
    ) -> std::io::Result<bool> {
        if packet
            .as_ref()
            .is_some_and(|packet| packet.len() > XUDP_MAX_PACKET_LEN)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "mux udp packet too large: {}",
                    packet.as_ref().map_or(0, Bytes::len)
                ),
            ));
        }
        let session = {
            let map = self.sessions.lock().await;
            map.get(&mux_id).cloned()
        };
        let Some(session) = session else {
            return Ok(false);
        };
        if *session.status.lock().await == MuxUdpSessionStatus::Closing {
            return Ok(false);
        }
        if let Some(packet) = packet {
            debug!(
                path = "mux_udp",
                mux_id,
                destination_override = destination.is_some(),
                packet_len = packet.len(),
                "mux keep routed to existing generic udp association"
            );
            if !forward_packet(&session, destination, packet).await {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) async fn contains_session(&self, mux_id: u16) -> bool {
        self.sessions.lock().await.contains_key(&mux_id)
    }

    pub(crate) async fn session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    pub(crate) async fn is_current(&self, mux_id: u16, generation: u64) -> bool {
        self.sessions
            .lock()
            .await
            .get(&mux_id)
            .is_some_and(|session| session.generation == generation)
    }

    pub(crate) async fn close_current(&self, mux_id: u16, generation: u64) -> bool {
        let session = {
            let mut map = self.sessions.lock().await;
            if map
                .get(&mux_id)
                .is_some_and(|session| session.generation == generation)
            {
                map.remove(&mux_id)
            } else {
                None
            }
        };
        let Some(session) = session else {
            return false;
        };
        Self::shutdown_session(&session).await;
        debug!(mux_id, generation, "generic mux udp session ended");
        true
    }

    pub async fn handle_end(&self, mux_id: u16) -> bool {
        self.close_session(mux_id).await
    }

    pub async fn shutdown_all(&self) {
        let ids: Vec<u16> = self.sessions.lock().await.keys().copied().collect();
        for mux_id in ids {
            self.close_session(mux_id).await;
        }
    }

    async fn close_session(&self, mux_id: u16) -> bool {
        let session = {
            let mut map = self.sessions.lock().await;
            map.remove(&mux_id)
        };
        let Some(session) = session else {
            return false;
        };
        Self::shutdown_session(&session).await;
        debug!(mux_id, "generic mux udp session closed");
        true
    }
}

impl Drop for MuxUdpSessionManager {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.try_lock() {
            for session in sessions.values() {
                abort_session_tasks_now(session);
            }
            sessions.clear();
        }
        let mut task_aborts = self
            .task_aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in task_aborts.values().flatten() {
            handle.abort();
        }
        task_aborts.clear();
    }
}

async fn initialize_udp_session(
    session: Arc<MuxUdpSession>,
    destination: VlessDestination,
    route_env: Option<MuxRouteEnv>,
    route_decision: Option<RouteDecision>,
    uplink_rx: mpsc::Receiver<UdpPacket>,
    downlink_rx: mpsc::Receiver<(VlessDestination, Bytes)>,
    udp_tx: MuxOutTx,
) {
    let outbound_result = match (route_env.as_ref(), route_decision) {
        (Some(route_env), Some(decision)) => {
            RoutedUdpAssociation::connect_with_decision(&destination, route_env, decision).await
        }
        _ => RoutedUdpAssociation::connect(&destination, route_env.as_ref()).await,
    };
    let outbound = match outbound_result {
        Ok(outbound) => outbound,
        Err(err) => {
            warn!(
                mux_id = session.mux_id,
                destination = %crate::outbound::freedom::format_vless_destination(&destination),
                error = %err,
                "generic mux udp association initialization failed"
            );
            terminate_session(&session, SessionTaskKind::Initializer, true).await;
            return;
        }
    };
    let has_downlink = outbound.has_downlink();
    if let Some(stats) = outbound.stats_session() {
        session.set_stats(Some(stats));
    }
    session.set_idle_timeout(outbound.idle_timeout(session.idle_timeout()));
    {
        let mut status = session.status.lock().await;
        if *status == MuxUdpSessionStatus::Closing {
            return;
        }
        *session.outbound.lock().await = Some(outbound);
        *status = MuxUdpSessionStatus::Active;
    }
    start_session_workers(&session, uplink_rx, downlink_rx, udp_tx);
    if has_downlink {
        ensure_downlink_task(&session).await;
    }
}

async fn forward_packet(
    session: &Arc<MuxUdpSession>,
    destination: Option<&VlessDestination>,
    packet: Bytes,
) -> bool {
    let payload_len = packet.len();
    let tx = session.uplink_tx.lock().await.clone();
    if let Some(stats) = session.stats() {
        // Xray's dispatcher reader counts bytes when they are handed to the
        // child writer, even if the child has already stopped accepting them.
        stats.record_user_uplink(payload_len as u64);
    }
    if tx
        .send(UdpPacket {
            destination: destination.cloned(),
            payload: packet,
        })
        .await
        .is_err()
    {
        return false;
    }
    session.record_activity();
    true
}

impl MuxUdpSession {
    fn idle_timeout(&self) -> Duration {
        *self
            .idle_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_idle_timeout(&self, timeout: Duration) {
        if let Ok(mut idle_timeout) = self.idle_timeout.lock() {
            *idle_timeout = timeout;
        }
    }

    fn record_activity(&self) {
        self.activity_window.store(true, Ordering::Release);
    }
}

fn start_session_workers(
    session: &Arc<MuxUdpSession>,
    mut uplink_rx: mpsc::Receiver<UdpPacket>,
    mut downlink_rx: mpsc::Receiver<(VlessDestination, Bytes)>,
    udp_tx: MuxOutTx,
) {
    let uplink_session = Arc::clone(session);
    let uplink = tokio::spawn(async move {
        while let Some(packet) = uplink_rx.recv().await {
            if *uplink_session.status.lock().await != MuxUdpSessionStatus::Active {
                break;
            }
            let outbound = uplink_session.outbound.lock().await.clone();
            let Some(outbound) = outbound else {
                continue;
            };
            match outbound
                .send_to(packet.destination.as_ref(), &packet.payload)
                .await
            {
                Ok(()) => {
                    uplink_session.record_activity();
                    if let Some(stats) = uplink_session.stats() {
                        stats.record_outbound_uplink(packet.payload.len() as u64);
                    }
                }
                Err(err) => {
                    warn!(
                        mux_id = uplink_session.mux_id,
                        destination_override = packet.destination.is_some(),
                        error = %err,
                        "generic mux udp uplink send failed"
                    );
                    terminate_session(&uplink_session, SessionTaskKind::Uplink, true).await;
                    break;
                }
            }
        }
    });

    let response_session = Arc::clone(session);
    let response = tokio::spawn(async move {
        while let Some((destination, payload)) = downlink_rx.recv().await {
            if *response_session.status.lock().await != MuxUdpSessionStatus::Active {
                break;
            }
            let frame =
                match encode_mux_udp_datagram(response_session.mux_id, &destination, &payload) {
                    Ok(frame) => frame,
                    Err(err) => {
                        warn!(
                            mux_id = response_session.mux_id,
                            error = %err,
                            "generic mux udp response encode failed"
                        );
                        continue;
                    }
                };
            match udp_tx
                .send(mux_udp_response_actions(
                    response_session.mux_id,
                    response_session.generation,
                    vec![frame],
                ))
                .await
            {
                Ok(()) => {
                    response_session.record_activity();
                }
                Err(err) => {
                    warn!(
                        mux_id = response_session.mux_id,
                        error = %err,
                        "generic mux udp response queue unavailable"
                    );
                    terminate_session(&response_session, SessionTaskKind::Response, true).await;
                    break;
                }
            }
        }
    });

    let idle_session = Arc::clone(session);
    let idle = tokio::spawn(async move {
        let timeout = idle_session.idle_timeout();
        if timeout.is_zero() {
            terminate_session(&idle_session, SessionTaskKind::Idle, false).await;
            return;
        }
        loop {
            if *idle_session.status.lock().await != MuxUdpSessionStatus::Active {
                break;
            }
            tokio::time::sleep(timeout).await;
            if activity_window_expired(&idle_session.activity_window) {
                terminate_session(&idle_session, SessionTaskKind::Idle, false).await;
                break;
            }
        }
    });

    let mut tasks = session
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tasks.uplink = Some(uplink);
    tasks.response = Some(response);
    tasks.idle = Some(idle);
    register_session_tasks(
        session,
        [
            tasks.uplink.as_ref(),
            tasks.downlink.as_ref(),
            tasks.response.as_ref(),
            tasks.idle.as_ref(),
        ]
        .into_iter()
        .flatten(),
    );
}

async fn ensure_downlink_task(session: &Arc<MuxUdpSession>) {
    {
        let tasks = session
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tasks.downlink.is_some() {
            return;
        }
    }
    let outbound = session.outbound.lock().await.clone();
    let Some(outbound) = outbound.filter(RoutedUdpAssociation::has_downlink) else {
        return;
    };
    let downlink_tx = session.downlink_tx.lock().await.clone();
    let mux_id = session.mux_id;
    let status = Arc::clone(session);
    let downlink = tokio::spawn(async move {
        let mut recv_buf = BytesMut::with_capacity(512);
        loop {
            if *status.status.lock().await != MuxUdpSessionStatus::Active {
                break;
            }
            recv_buf.clear();
            recv_buf.resize(XUDP_MAX_PACKET_LEN, 0);
            match outbound.recv_from(&mut recv_buf).await {
                Ok(Some((len, destination))) => {
                    let payload = recv_buf.split_to(len).freeze();
                    status.record_activity();
                    if let Some(stats) = status.stats() {
                        stats.record_outbound_downlink(payload.len() as u64);
                        stats.record_user_downlink(payload.len() as u64);
                    }
                    if downlink_tx.send((destination, payload)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    terminate_session(&status, SessionTaskKind::Downlink, false).await;
                    break;
                }
                Err(err) => {
                    warn!(mux_id, error = %err, "generic mux udp downlink recv failed");
                    terminate_session(&status, SessionTaskKind::Downlink, true).await;
                    break;
                }
            }
        }
    });
    let mut tasks = session
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tasks.downlink = Some(downlink);
    register_session_tasks(session, tasks.downlink.iter());
}

async fn abort_session_tasks(session: &Arc<MuxUdpSession>) {
    let handles = {
        let mut tasks = session
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [
            tasks.initializer.take(),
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
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    *session.uplink_tx.lock().await = tx;
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    *session.downlink_tx.lock().await = tx;
}

fn register_session_tasks<'a>(
    session: &MuxUdpSession,
    handles: impl Iterator<Item = &'a JoinHandle<()>>,
) {
    let Some(registry) = session.task_aborts.upgrade() else {
        return;
    };
    let mut registry = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    registry
        .entry(session.generation)
        .or_default()
        .extend(handles.map(JoinHandle::abort_handle));
}

fn unregister_session_tasks(session: &MuxUdpSession) {
    if let Some(registry) = session.task_aborts.upgrade() {
        registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session.generation);
    }
}

fn abort_session_tasks_now(session: &Arc<MuxUdpSession>) {
    let mut tasks = session
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for task in [
        tasks.initializer.take(),
        tasks.uplink.take(),
        tasks.downlink.take(),
        tasks.response.take(),
        tasks.idle.take(),
    ]
    .into_iter()
    .flatten()
    {
        task.abort();
    }
}

async fn terminate_session(
    session: &Arc<MuxUdpSession>,
    current_task: SessionTaskKind,
    error: bool,
) {
    {
        let mut status = session.status.lock().await;
        if *status == MuxUdpSessionStatus::Closing {
            return;
        }
        *status = MuxUdpSessionStatus::Closing;
    }

    let handles = {
        let mut tasks = session
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [
            (SessionTaskKind::Initializer, tasks.initializer.take()),
            (SessionTaskKind::Uplink, tasks.uplink.take()),
            (SessionTaskKind::Downlink, tasks.downlink.take()),
            (SessionTaskKind::Response, tasks.response.take()),
            (SessionTaskKind::Idle, tasks.idle.take()),
        ]
    };
    let mut sibling_tasks = Vec::new();
    for (kind, task) in handles
        .into_iter()
        .filter_map(|(kind, task)| task.map(|task| (kind, task)))
    {
        if kind == current_task {
            drop(task);
        } else {
            task.abort();
            sibling_tasks.push(task);
        }
    }
    for task in sibling_tasks {
        let _ = task.await;
    }

    let (uplink_tx, uplink_rx) = mpsc::channel(1);
    drop(uplink_rx);
    *session.uplink_tx.lock().await = uplink_tx;
    let (downlink_tx, downlink_rx) = mpsc::channel(1);
    drop(downlink_rx);
    *session.downlink_tx.lock().await = downlink_tx;
    session.outbound.lock().await.take();

    let current = if let Some(sessions) = session.sessions.upgrade() {
        sessions
            .lock()
            .await
            .get(&session.mux_id)
            .is_some_and(|registered| Arc::ptr_eq(registered, session))
    } else {
        false
    };
    if current {
        let _ = session
            .response_events
            .send(mux_udp_end_actions(
                session.mux_id,
                session.generation,
                error,
            ))
            .await;
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mux/packet_udp.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/mux/packet_udp_reality_overflow.rs"]
mod reality_overflow_tests;
