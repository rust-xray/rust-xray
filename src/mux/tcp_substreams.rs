use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mux::encoder::encode_mux_end;
use crate::mux::frame::{MuxCommand, MuxFrame};
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::state::{mux_actions, mux_terminal_actions, MuxFrameActions};
use crate::outbound::freedom::{connect_tcp_destination, format_vless_destination};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::routing::{
    connect_routed_outbound, route_context_from_vless, NetworkKind, RoutedOutbound,
    RoutedProxyStream,
};
use crate::stats::{StatsIo, StatsIoKind, StatsSession};

const TCP_DOWNLINK_QUEUE: usize = 32;

/// Downlink event from a mux TCP child reader task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpDownlinkEvent {
    Data(Bytes),
    Eof,
    Error,
}

/// Live TCP child plus the identity of its reader task generation.
///
/// Replacing a `mux_id` aborts its previous task, but already queued events can
/// still arrive. The generation makes those events unambiguously stale instead
/// of letting generation N affect a replacement at generation N+1.
struct MuxTcpEntry {
    writer: tokio::io::WriteHalf<StatsIo<crate::routing::RoutedProxyStream>>,
    generation: u64,
    reader_task: JoinHandle<()>,
    idle_task: Option<JoinHandle<()>>,
    activity: Arc<AtomicBool>,
    stats: Option<StatsSession>,
}

/// Parallel mux TCP substreams keyed by mux session id.
pub struct MuxTcpSubstreams {
    streams: HashMap<u16, MuxTcpEntry>,
    downlink_tx: mpsc::Sender<(u16, u64, TcpDownlinkEvent)>,
    next_generation: u64,
}

impl MuxTcpSubstreams {
    pub fn new(downlink_tx: mpsc::Sender<(u16, u64, TcpDownlinkEvent)>) -> Self {
        Self {
            streams: HashMap::new(),
            downlink_tx,
            next_generation: 1,
        }
    }

    pub fn downlink_channel() -> (
        mpsc::Sender<(u16, u64, TcpDownlinkEvent)>,
        mpsc::Receiver<(u16, u64, TcpDownlinkEvent)>,
    ) {
        mpsc::channel(TCP_DOWNLINK_QUEUE)
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub async fn shutdown(&mut self) {
        let entries = self
            .streams
            .drain()
            .map(|(_, entry)| (entry.reader_task, entry.idle_task))
            .collect::<Vec<_>>();
        for (reader_task, idle_task) in &entries {
            reader_task.abort();
            if let Some(idle_task) = idle_task {
                idle_task.abort();
            }
        }
        for (reader_task, idle_task) in entries {
            let _ = reader_task.await;
            if let Some(idle_task) = idle_task {
                let _ = idle_task.await;
            }
        }
    }

    pub(crate) fn contains(&self, mux_id: u16) -> bool {
        self.streams.contains_key(&mux_id)
    }

    pub fn remove(&mut self, mux_id: u16) {
        if let Some(entry) = self.streams.remove(&mux_id) {
            // The map entry owns its reader task. Abort on retirement so a disconnected child
            // cannot retain its socket or keep producing events after its mux_id is reused.
            entry.reader_task.abort();
            if let Some(task) = entry.idle_task {
                task.abort();
            }
        }
    }

    fn next_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        if self.next_generation == 0 {
            self.next_generation = 1;
        }
        generation
    }

    pub fn is_current(&self, mux_id: u16, generation: u64) -> bool {
        self.streams
            .get(&mux_id)
            .is_some_and(|entry| entry.generation == generation)
    }

    pub fn remove_if_current(&mut self, mux_id: u16, generation: u64) -> bool {
        if !self.is_current(mux_id, generation) {
            return false;
        }
        self.remove(mux_id);
        true
    }
}

impl Drop for MuxTcpSubstreams {
    fn drop(&mut self) {
        for entry in self.streams.values() {
            entry.reader_task.abort();
            if let Some(task) = &entry.idle_task {
                task.abort();
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mux/tcp_substreams.rs"]
mod tests;

fn spawn_tcp_downlink_reader<R>(
    mux_id: u16,
    generation: u64,
    mut reader: R,
    downlink_tx: mpsc::Sender<(u16, u64, TcpDownlinkEvent)>,
    activity: Arc<AtomicBool>,
    stats: Option<StatsSession>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(8192);
        loop {
            buf.clear();
            match reader.read_buf(&mut buf).await {
                Ok(0) if buf.is_empty() => {
                    let _ = downlink_tx
                        .send((mux_id, generation, TcpDownlinkEvent::Eof))
                        .await;
                    break;
                }
                Ok(0) => continue,
                Ok(_) => {
                    activity.store(true, Ordering::Release);
                    if let Some(stats) = stats.as_ref() {
                        stats.record_user_downlink(buf.len() as u64);
                    }
                    if downlink_tx
                        .send((
                            mux_id,
                            generation,
                            TcpDownlinkEvent::Data(buf.split().freeze()),
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = downlink_tx
                        .send((mux_id, generation, TcpDownlinkEvent::Error))
                        .await;
                    break;
                }
            }
        }
    })
}

fn spawn_tcp_idle_monitor(
    mux_id: u16,
    generation: u64,
    idle_timeout: Duration,
    activity: Arc<AtomicBool>,
    downlink_tx: mpsc::Sender<(u16, u64, TcpDownlinkEvent)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if idle_timeout.is_zero() {
            let _ = downlink_tx
                .send((mux_id, generation, TcpDownlinkEvent::Error))
                .await;
            return;
        }
        loop {
            tokio::time::sleep(idle_timeout).await;
            if !activity.swap(false, Ordering::AcqRel) {
                let _ = downlink_tx
                    .send((mux_id, generation, TcpDownlinkEvent::Error))
                    .await;
                return;
            }
        }
    })
}

async fn open_tcp_child(
    active: &mut MuxTcpSubstreams,
    mux_id: u16,
    outbound: RoutedProxyStream,
    initial_payload: Bytes,
    idle_timeout: Option<Duration>,
    stats: Option<StatsSession>,
) -> MuxFrameActions {
    let outbound = StatsIo::new(outbound, stats.clone(), StatsIoKind::OutboundRelay);
    let (reader, mut writer) = tokio::io::split(outbound);
    if !initial_payload.is_empty() {
        if let Some(stats) = stats.as_ref() {
            stats.record_user_uplink(initial_payload.len() as u64);
        }
        if let Err(err) = writer.write_all(&initial_payload).await {
            warn!(mux_id, error = %err, "closing mux child after initial payload write failure");
            return mux_terminal_actions(vec![encode_mux_end(mux_id)]);
        }
    }

    let generation = active.next_generation();
    let activity = Arc::new(AtomicBool::new(!initial_payload.is_empty()));
    let reader_task = spawn_tcp_downlink_reader(
        mux_id,
        generation,
        reader,
        active.downlink_tx.clone(),
        Arc::clone(&activity),
        stats.clone(),
    );
    let idle_task = idle_timeout.map(|timeout| {
        spawn_tcp_idle_monitor(
            mux_id,
            generation,
            timeout,
            Arc::clone(&activity),
            active.downlink_tx.clone(),
        )
    });
    active.streams.insert(
        mux_id,
        MuxTcpEntry {
            writer,
            generation,
            reader_task,
            idle_task,
            activity,
            stats,
        },
    );
    debug!(mux_id, "mux substream opened");
    mux_actions(Vec::new())
}

pub(crate) async fn handle_mux_tcp_command(
    active: &mut MuxTcpSubstreams,
    frame: MuxFrame,
    route_env: Option<&MuxRouteEnv>,
) -> std::io::Result<MuxFrameActions> {
    let id = frame.mux_id;
    let option = frame.option;
    match frame.command {
        MuxCommand::Tcp {
            destination,
            initial_payload,
        } => {
            if route_env.is_some_and(|env| env.vision_mux_udp_only) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "vision mux accepts only udp child substreams",
                ));
            }
            if active.streams.contains_key(&id) {
                debug!(mux_id = id, "replacing existing mux tcp substream");
                // Retire the old generation before allocating the replacement. Its queued
                // events carry the old generation token and therefore cannot affect the new
                // child that reuses this parent-local mux_id.
                active.remove(id);
            }
            let destination_label = format_vless_destination(&destination.destination);
            debug!(
                mux_id = id,
                network = destination.network.as_str(),
                destination = %destination_label,
                "mux substream destination parsed"
            );
            let (outbound, idle_timeout, stats) = if let Some(env) = route_env {
                let route_ctx = route_context_from_vless(
                    &env.inbound_tag,
                    &env.auth,
                    &destination.destination,
                    &initial_payload,
                    &env.socket_meta,
                    env.sniffing_enabled,
                    NetworkKind::Tcp,
                );
                let decision = env
                    .router
                    .pick_route_with_default(route_ctx)
                    .await
                    .map_err(|err| Error::other(err.to_string()))?;
                env.router.publish_route(&decision);
                let child_stats = env.stats_for_outbound(&decision.outbound_tag);
                let idle_timeout = env
                    .router
                    .outbound_manager()
                    .freedom_user_level(&decision.outbound_tag)
                    .map(|level| env.policy.freedom_timeouts_for_level(level).connection_idle);
                match connect_routed_outbound(
                    &decision.outbound_tag,
                    &destination.destination,
                    env.router.outbound_manager(),
                    OutboundConnectRuntime::shared(),
                    NetworkKind::Tcp,
                )
                .await?
                {
                    RoutedOutbound::Tcp(stream) => (
                        Box::new(stream) as crate::routing::RoutedProxyStream,
                        idle_timeout,
                        child_stats,
                    ),
                    RoutedOutbound::Stream(stream) => (stream, idle_timeout, child_stats),
                    RoutedOutbound::Blackhole => {
                        debug!(
                            mux_id = id,
                            destination = %destination_label,
                            "mux substream routed to blackhole outbound"
                        );
                        return Ok(mux_terminal_actions(vec![encode_mux_end(id)]));
                    }
                    RoutedOutbound::Udp { .. } => {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "mux TCP substream cannot use freedom UDP outbound",
                        ));
                    }
                    RoutedOutbound::UdpVless(_) => {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "mux TCP substream cannot use a VLESS UDP association",
                        ));
                    }
                    RoutedOutbound::Reverse => {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "mux TCP substream cannot use reverse outbound directly",
                        ));
                    }
                }
            } else {
                (
                    Box::new(connect_tcp_destination(&destination.destination).await?)
                        as crate::routing::RoutedProxyStream,
                    Some(Duration::from_secs(300)),
                    None,
                )
            };
            let actions =
                open_tcp_child(active, id, outbound, initial_payload, idle_timeout, stats).await;
            debug!(mux_id = id, destination = %destination_label, "mux substream open handled");
            return Ok(actions);
        }
        MuxCommand::Data { payload } => {
            if !option.has_data {
                return Ok(mux_actions(Vec::new()));
            }
            let Some(entry) = active.streams.get_mut(&id) else {
                warn!(mux_id = id, "mux keep frame without active substream");
                return Ok(mux_terminal_actions(vec![encode_mux_end(id)]));
            };
            if let Some(stats) = entry.stats.as_ref() {
                stats.record_user_uplink(payload.len() as u64);
            }
            if let Err(err) = entry.writer.write_all(&payload).await {
                warn!(mux_id = id, error = %err, "closing mux child after uplink write failure");
                active.remove(id);
                return Ok(mux_terminal_actions(vec![encode_mux_end(id)]));
            }
            if !payload.is_empty() {
                entry.activity.store(true, Ordering::Release);
            }
        }
        MuxCommand::Close { .. } => {
            let Some(mut entry) = active.streams.remove(&id) else {
                debug!(mux_id = id, "mux end frame without active substream");
                return Ok(mux_actions(Vec::new()));
            };
            let _ = entry.writer.shutdown().await;
            entry.reader_task.abort();
            debug!(mux_id = id, "mux substream close");
            return Ok(mux_terminal_actions(vec![encode_mux_end(id)]));
        }
        MuxCommand::KeepAlive => {
            debug!(mux_id = id, "mux keepalive");
        }
        MuxCommand::Udp { .. } => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "udp mux command must be handled by udp_dns module",
            ));
        }
    }
    Ok(mux_actions(Vec::new()))
}
