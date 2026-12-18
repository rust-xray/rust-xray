use std::collections::HashSet;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::dns::DnsEngine;
use crate::mux::encoder::{encode_mux_end, encode_mux_end_with_error};
use crate::mux::frame::{
    is_xudp_global_id, MuxCommand, MuxFrame, MuxNetwork, MuxSessionTrace, MuxStatus,
};
use crate::mux::packet_udp::MuxUdpSessionManager;
use crate::mux::parser::MuxFrameReader;
use crate::mux::route_env::MuxRouteEnv;
use crate::mux::state::{
    mux_actions, mux_response_channel, mux_terminal_actions, write_mux_out_frames, MuxFrameActions,
    MuxOutTx, MuxUdpEvent,
};
use crate::mux::tcp::{handle_mux_tcp_command, MuxTcpSubstreams, TcpDownlinkEvent};
use crate::mux::udp_dns;
use crate::mux::xudp::{XudpManager, XudpMuxSessions, XudpParentAttachment};
use crate::vless::reverse::{ReverseBridgeMetrics, REVERSE_INTERNAL_DOMAIN};

const MUX_PARENT_IDLE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
const REVERSE_CONTROL_LIVENESS_CHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(1);
static NEXT_MUX_PARENT_ID: AtomicU64 = AtomicU64::new(1);

pub async fn handle_mux_cool_inbound<S>(stream: &mut S) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_and_trace(stream, DnsEngine::shared(), None, None).await
}

pub async fn handle_mux_cool_inbound_traced<S>(
    stream: &mut S,
    trace: MuxSessionTrace,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_and_trace(stream, DnsEngine::shared(), Some(trace), None).await
}

pub async fn handle_mux_cool_inbound_with_dns<S>(
    stream: &mut S,
    dns: Arc<DnsEngine>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_and_trace(stream, dns, None, None).await
}

pub async fn handle_mux_cool_inbound_with_env<S>(
    stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_and_trace(stream, dns, trace, route_env).await
}

/// Reverse-bridge Mux entry point. The reserved UDP `reverse:0` destination is
/// intercepted only for this execution path; ordinary Mux traffic routes it.
pub(crate) async fn handle_reverse_mux_cool_inbound_with_env<S>(
    stream: &mut S,
    dns: Arc<DnsEngine>,
    route_env: MuxRouteEnv,
    metrics: Arc<ReverseBridgeMetrics>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_trace_idle_and_reverse_control(
        stream,
        dns,
        None,
        Some(route_env),
        MUX_PARENT_IDLE_CHECK_INTERVAL,
        Some(metrics),
    )
    .await
}

pub async fn handle_mux_cool_inbound_with_dns_and_trace<S>(
    stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_trace_and_idle_interval(
        stream,
        dns,
        trace,
        route_env,
        MUX_PARENT_IDLE_CHECK_INTERVAL,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn handle_mux_cool_inbound_with_idle_interval<S>(
    stream: &mut S,
    idle_interval: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_trace_and_idle_interval(
        stream,
        DnsEngine::shared(),
        None,
        None,
        idle_interval,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn handle_mux_cool_inbound_with_env_and_idle_interval<S>(
    stream: &mut S,
    route_env: MuxRouteEnv,
    idle_interval: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_trace_and_idle_interval(
        stream,
        DnsEngine::shared(),
        None,
        Some(route_env),
        idle_interval,
    )
    .await
}

async fn handle_mux_cool_inbound_with_dns_trace_and_idle_interval<S>(
    stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
    idle_interval: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_mux_cool_inbound_with_dns_trace_idle_and_reverse_control(
        stream,
        dns,
        trace,
        route_env,
        idle_interval,
        None,
    )
    .await
}

async fn handle_mux_cool_inbound_with_dns_trace_idle_and_reverse_control<S>(
    mut stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
    idle_interval: std::time::Duration,
    reverse_control: Option<Arc<ReverseBridgeMetrics>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let session_started = Instant::now();
    let mux_parent_id = NEXT_MUX_PARENT_ID.fetch_add(1, Ordering::Relaxed);
    info!(
        mux_parent_id,
        reverse_parent_id = reverse_control
            .as_ref()
            .map_or(0, |metrics| metrics.parent_id()),
        conn_id = trace.map(|trace| trace.conn_id),
        elapsed_ms_since_conn_start = trace.map(|trace| trace.conn_started.elapsed().as_millis()),
        "mux session started"
    );
    let (tcp_downlink_tx, mut tcp_downlink_rx) = MuxTcpSubstreams::downlink_channel();
    let mut active_tcp = MuxTcpSubstreams::new(tcp_downlink_tx);
    let (udp_tx, mut udp_rx) = mux_response_channel();
    let xudp_sessions = Arc::new(match route_env.as_ref() {
        Some(env) => XudpMuxSessions::with_manager(Arc::clone(&env.xudp)),
        None => XudpMuxSessions::new(),
    });
    let packet_sessions = Arc::new(match route_env.as_ref() {
        Some(env) => MuxUdpSessionManager::with_idle_timeout(env.udp_idle_timeout),
        None => MuxUdpSessionManager::new(),
    });
    let mut frame_reader = MuxFrameReader::default();
    let mut idle_check =
        tokio::time::interval_at(tokio::time::Instant::now() + idle_interval, idle_interval);
    idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut reverse_liveness_check = tokio::time::interval_at(
        tokio::time::Instant::now() + REVERSE_CONTROL_LIVENESS_CHECK_INTERVAL,
        REVERSE_CONTROL_LIVENESS_CHECK_INTERVAL,
    );
    reverse_liveness_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle_snapshot = MuxParentIdleSnapshot::default();
    let mut session_add_count = 0u64;
    let mut reverse_control_sessions = HashSet::new();
    let _reverse_metrics_guard = reverse_control.clone().map(ReverseMetricsCleanup);
    let mut reverse_shutdown = reverse_control
        .as_ref()
        .map(|metrics| metrics.shutdown_receiver());

    let relay_result = async {
        loop {
            tokio::select! {
                _ = wait_for_reverse_shutdown(&mut reverse_shutdown), if reverse_shutdown.is_some() => {
                    debug!(mux_parent_id, "Reverse bridge parent shutdown requested");
                    break;
                }
                _ = reverse_liveness_check.tick(), if reverse_control.is_some() => {
                    if reverse_control
                        .as_ref()
                        .is_some_and(|metrics| metrics.control_expired(Instant::now()))
                    {
                        warn!(mux_parent_id, "Reverse bridge control channel expired");
                        break;
                    }
                }
                _ = idle_check.tick() => {
                    let active_sessions = active_mux_session_count(
                        active_tcp.len(),
                        &packet_sessions,
                        &xudp_sessions,
                    )
                    .await + reverse_control_sessions.len();
                    let control_keeps_parent = reverse_control.as_ref().is_some_and(|metrics| {
                        metrics.control_opened() && !metrics.control_expired(Instant::now())
                    });
                    if !control_keeps_parent
                        && idle_snapshot.should_close(active_sessions, session_add_count)
                    {
                        info!(
                            mux_parent_id,
                            conn_id = trace.map(|trace| trace.conn_id),
                            "empty mux parent idle timeout reached"
                        );
                        break;
                    }
                }
                frame = frame_reader.read_frame(&mut stream) => {
                    match frame {
                        Ok(frame) => {
                            let is_new_session = frame.status == MuxStatus::New;
                            let application_new = reverse_control.is_some()
                                && is_new_session
                                && !is_reverse_control_new(&frame);
                            // Reserve before the first await in child setup. A
                            // supervisor retirement either wins this gate and
                            // the frame is explicitly ended, or admission wins
                            // and protects the child through setup/publication.
                            let admission = if application_new {
                                reverse_control
                                    .as_ref()
                                    .and_then(|metrics| metrics.begin_child_admission())
                            } else {
                                None
                            };
                            let reject_admission = application_new && admission.is_none();
                            let frame_id = frame.mux_id;
                            let (command_kind, xudp_global_id_present) = match &frame.command {
                                MuxCommand::Tcp { .. } => ("tcp", false),
                                MuxCommand::Udp { global_id, .. } => {
                                    ("udp", global_id.is_some())
                                }
                                MuxCommand::Data { .. } => ("data", false),
                                MuxCommand::Close { .. } => ("close", false),
                                MuxCommand::KeepAlive => ("keepalive", false),
                            };
                            debug!(
                                mux_parent_id,
                                reverse_parent_id = reverse_control.as_ref().map_or(0, |metrics| metrics.parent_id()),
                                conn_id = trace.map(|trace| trace.conn_id),
                                mux_id = frame.id(),
                                status = ?frame.status,
                                command_kind,
                                xudp_global_id_present,
                                elapsed_ms_since_conn_start =
                                    trace.map(|trace| trace.conn_started.elapsed().as_millis()),
                                "first/next mux frame received"
                            );
                            let actions = if reject_admission {
                                debug!(mux_parent_id, mux_id = frame_id, "rejected child admission because parent retirement already started");
                                mux_actions(vec![encode_mux_end(frame_id)])
                            } else if let Some(metrics) = reverse_control.as_ref() {
                                if let Some(actions) = handle_reverse_control_frame(
                                    &frame,
                                    &mut reverse_control_sessions,
                                    metrics,
                                    active_tcp.contains(frame.mux_id),
                                    &packet_sessions,
                                    &xudp_sessions,
                                )
                                .await?
                                {
                                    actions
                                } else {
                                    handle_client_frame(
                                        &mut active_tcp,
                                        frame,
                                        MuxFrameContext {
                                            dns: &dns,
                                            trace,
                                            udp_tx: &udp_tx,
                                            route_env: route_env.as_ref(),
                                            xudp_sessions: &xudp_sessions,
                                            packet_sessions: &packet_sessions,
                                        },
                                    )
                                    .await?
                                }
                            } else {
                                handle_client_frame(
                                    &mut active_tcp,
                                    frame,
                                    MuxFrameContext {
                                        dns: &dns,
                                        trace,
                                        udp_tx: &udp_tx,
                                        route_env: route_env.as_ref(),
                                        xudp_sessions: &xudp_sessions,
                                        packet_sessions: &packet_sessions,
                                    },
                                )
                                .await?
                            };
                            write_mux_actions(&mut stream, &actions).await?;
                            if is_new_session {
                                session_add_count = session_add_count.wrapping_add(1);
                            }
                            if let Some(admission) = admission {
                                let application_children = active_mux_session_count(
                                    active_tcp.len(),
                                    &packet_sessions,
                                    &xudp_sessions,
                                )
                                .await;
                                admission.complete(application_children);
                                let active_tcp_contains_child = active_tcp.contains(frame_id);
                                if application_session_exists(
                                    frame_id,
                                    active_tcp_contains_child,
                                    &packet_sessions,
                                    &xudp_sessions,
                                )
                                .await
                                {
                                    info!(
                                        reverse_parent_id = reverse_control
                                            .as_ref()
                                            .map_or(0, |metrics| metrics.parent_id()),
                                        mux_parent_id,
                                        mux_id = frame_id,
                                        "Reverse application child admitted"
                                    );
                                }
                                #[cfg(test)]
                                if application_children != 0 {
                                    if let Some(metrics) = reverse_control.as_ref() {
                                        metrics.wait_admission_metric_barrier().await;
                                    }
                                }
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
                        Err(err) => return Err(err),
                    }
                }
                Some(actions) = udp_rx.recv() => {
                    if let Some(event) = actions.xudp_event {
                        let is_current = match route_env.as_ref() {
                            Some(env) => env.xudp.owns_attachment(event.global_id, event.owner_id).await,
                            None => false,
                        };
                        if is_current {
                            write_mux_out_frames(&mut stream, &actions).await?;
                        } else {
                            debug!(global_id = ?event.global_id, owner_id = event.owner_id, "discarded stale xudp response");
                        }
                    } else {
                        match actions.mux_udp_event {
                            Some(MuxUdpEvent::Response { mux_id, generation }) => {
                                if packet_sessions.is_current(mux_id, generation).await {
                                    write_mux_out_frames(&mut stream, &actions).await?;
                                } else {
                                    debug!(mux_id, generation, "discarded stale generic mux udp response");
                                }
                            }
                            Some(MuxUdpEvent::End { mux_id, generation, error }) => {
                                if packet_sessions.close_current(mux_id, generation).await {
                                    let frame = if error {
                                        encode_mux_end_with_error(mux_id)
                                    } else {
                                        encode_mux_end(mux_id)
                                    };
                                    write_mux_actions(
                                        &mut stream,
                                        &mux_terminal_actions(vec![frame]),
                                    )
                                    .await?;
                                } else {
                                    debug!(mux_id, generation, "discarded stale generic mux udp end");
                                }
                            }
                            None => write_mux_actions(&mut stream, &actions).await?,
                        }
                    }
                }
                Some((mux_id, generation, event)) = tcp_downlink_rx.recv() => {
                    if !active_tcp.is_current(mux_id, generation) {
                        debug!(mux_id, generation, "discarded stale mux substream downlink event");
                        continue;
                    }
                    match event {
                        TcpDownlinkEvent::Data(data) => {
                            let frame = crate::mux::encoder::encode_mux_keep_data(mux_id, &data)?;
                            write_mux_out_frames(&mut stream, &mux_actions(vec![frame])).await?;
                        }
                        TcpDownlinkEvent::Eof => {
                            active_tcp.remove_if_current(mux_id, generation);
                            write_mux_actions(
                                &mut stream,
                                &mux_terminal_actions(vec![encode_mux_end(mux_id)]),
                            )
                            .await?;
                            debug!(mux_id, "mux substream relay completed");
                        }
                        TcpDownlinkEvent::Error => {
                            active_tcp.remove_if_current(mux_id, generation);
                            write_mux_actions(
                                &mut stream,
                                &mux_terminal_actions(vec![encode_mux_end_with_error(mux_id)]),
                            )
                            .await?;
                            debug!(mux_id, "mux substream relay failed");
                        }
                    }
                }
            }
            if let Some(metrics) = reverse_control.as_ref() {
                let active_sessions = active_mux_session_count(
                    active_tcp.len(),
                    &packet_sessions,
                    &xudp_sessions,
                )
                .await
                    + reverse_control_sessions.len();
                metrics.set_application_child_count(active_sessions - reverse_control_sessions.len());
                metrics.set_active_connections(active_sessions);
            }
        }
        Ok(())
    }
    .await;

    active_tcp.shutdown().await;
    packet_sessions.shutdown_all().await;
    if let Some(route_env) = route_env.as_ref() {
        for (mux_id, attachment) in xudp_sessions.entries().await {
            route_env
                .xudp
                .detach_owned(attachment.global_id, attachment.owner_id)
                .await;
            xudp_sessions
                .remove_if_current(mux_id, attachment.owner_id)
                .await;
        }
    }
    let remaining_application_sessions =
        active_mux_session_count(active_tcp.len(), &packet_sessions, &xudp_sessions).await;
    reverse_control_sessions.clear();
    info!(
        reverse_parent_id = reverse_control
            .as_ref()
            .map_or(0, |metrics| metrics.parent_id()),
        mux_parent_id,
        remaining_application_sessions,
        remaining_control_sessions = reverse_control_sessions.len(),
        "Reverse parent resources cleaned up"
    );
    if let Some(metrics) = reverse_control.as_ref() {
        metrics.set_application_child_count(remaining_application_sessions);
        metrics.set_active_connections(
            remaining_application_sessions + reverse_control_sessions.len(),
        );
    }

    if relay_result.is_ok() {
        debug!(
            mux_parent_id,
            duration_ms = session_started.elapsed().as_millis(),
            conn_id = trace.map(|trace| trace.conn_id),
            "mux session completed"
        );
        info!(mux_parent_id, "mux session completed");
    }
    relay_result
}

#[derive(Default)]
struct MuxParentIdleSnapshot {
    active_sessions: usize,
    session_add_count: u64,
}

impl MuxParentIdleSnapshot {
    fn should_close(&mut self, active_sessions: usize, session_add_count: u64) -> bool {
        let close = active_sessions == 0
            && self.active_sessions == 0
            && self.session_add_count == session_add_count;
        self.active_sessions = active_sessions;
        self.session_add_count = session_add_count;
        close
    }
}

async fn active_mux_session_count(
    tcp_sessions: usize,
    packet_sessions: &MuxUdpSessionManager,
    xudp_sessions: &XudpMuxSessions,
) -> usize {
    let packet_sessions = packet_sessions.session_count().await;
    let xudp_sessions = xudp_sessions.active_session_count().await;
    tcp_sessions + packet_sessions + xudp_sessions
}

async fn application_session_exists(
    mux_id: u16,
    active_tcp_contains_child: bool,
    packet_sessions: &MuxUdpSessionManager,
    xudp_sessions: &XudpMuxSessions,
) -> bool {
    if active_tcp_contains_child {
        return true;
    }
    if packet_sessions.contains_session(mux_id).await {
        return true;
    }
    xudp_sessions.global_id(mux_id).await.is_some()
}

async fn handle_reverse_control_frame(
    frame: &MuxFrame,
    control_sessions: &mut HashSet<u16>,
    metrics: &ReverseBridgeMetrics,
    active_tcp_collision: bool,
    packet_sessions: &MuxUdpSessionManager,
    xudp_sessions: &XudpMuxSessions,
) -> std::io::Result<Option<MuxFrameActions>> {
    let id = frame.mux_id;
    let reserved_new = is_reverse_control_new(frame);

    if control_sessions.contains(&id) && frame.status == MuxStatus::New {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("duplicate Mux session ID for Reverse control: {id}"),
        ));
    }

    if reserved_new {
        let collides = active_tcp_collision
            || packet_sessions.contains_session(id).await
            || xudp_sessions.global_id(id).await.is_some();
        if collides {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("Reverse control Mux ID collides with an ordinary child: {id}"),
            ));
        }
        // One control session per Reverse parent bounds internal session state.
        // A second distinct reserved New is rejected without disturbing the
        // already registered control or ordinary children.
        if !control_sessions.is_empty() {
            return Ok(Some(mux_actions(vec![encode_mux_end(id)])));
        }
        let MuxCommand::Udp { packet, .. } = &frame.command else {
            unreachable!("reserved Reverse control New was checked as UDP")
        };
        if frame.option.has_data && metrics.accept_payload(packet).is_err() {
            metrics.mark_control_error();
            metrics.request_shutdown();
            return Ok(Some(mux_actions(vec![encode_mux_end(id)])));
        }
        control_sessions.insert(id);
        metrics.mark_control_open();
        return Ok(Some(mux_actions(Vec::new())));
    }

    if !control_sessions.contains(&id) {
        return Ok(None);
    }

    match frame.status {
        MuxStatus::Keep => {
            // Upstream Xray opens this control session as UDP, but its
            // protobuf writer emits subsequent Keep frames as data-only
            // frames. The UDP network type is present on New; Keep carries
            // neither a destination nor a network marker unless the buffer
            // itself has UDP metadata. Accept both encodings and keep each
            // frame's payload as one control message.
            let payload = match &frame.command {
                MuxCommand::Data { payload } => payload.as_ref(),
                MuxCommand::Udp {
                    destination,
                    packet,
                    ..
                } if destination.network == MuxNetwork::Udp
                    && destination.destination
                        == crate::vless::protocol::VlessDestination::Domain(
                            REVERSE_INTERNAL_DOMAIN.to_string(),
                            0,
                        ) =>
                {
                    packet.as_ref()
                }
                MuxCommand::Udp { .. } => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "Reverse control Keep destination changed",
                    ));
                }
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "Reverse control Keep must carry a UDP packet or data payload",
                    ));
                }
            };
            if frame.option.has_data && metrics.accept_payload(payload).is_err() {
                control_sessions.remove(&id);
                metrics.mark_control_error();
                metrics.request_shutdown();
                return Ok(Some(mux_actions(vec![encode_mux_end(id)])));
            }
            Ok(Some(mux_actions(Vec::new())))
        }
        MuxStatus::End => {
            control_sessions.remove(&id);
            metrics.mark_control_end();
            Ok(Some(mux_actions(Vec::new())))
        }
        _ => Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("unexpected Mux status for Reverse control session {id}"),
        )),
    }
}

fn is_reverse_control_new(frame: &MuxFrame) -> bool {
    frame.status == MuxStatus::New
        && matches!(
            &frame.command,
            MuxCommand::Udp { destination, .. }
                if destination.network == MuxNetwork::Udp
                    && destination.destination
                        == crate::vless::protocol::VlessDestination::Domain(
                            REVERSE_INTERNAL_DOMAIN.to_string(), 0
                        )
        )
}

struct ReverseMetricsCleanup(Arc<ReverseBridgeMetrics>);

impl Drop for ReverseMetricsCleanup {
    fn drop(&mut self) {
        self.0.set_application_child_count(0);
        self.0.set_active_connections(0);
    }
}

async fn wait_for_reverse_shutdown(receiver: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    if let Some(receiver) = receiver.as_mut() {
        loop {
            if *receiver.borrow() || receiver.changed().await.is_err() {
                return;
            }
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(test)]
#[path = "../../tests/unit/mux/session.rs"]
mod tests;

async fn write_mux_actions<S>(stream: &mut S, actions: &MuxFrameActions) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    match write_mux_out_frames(stream, actions).await {
        Err(err) if actions.ignore_write_error => {
            debug!(error = %err, "failed to write terminal mux frame");
            Ok(())
        }
        result => result,
    }
}

struct MuxFrameContext<'a> {
    dns: &'a Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    udp_tx: &'a MuxOutTx,
    route_env: Option<&'a MuxRouteEnv>,
    xudp_sessions: &'a XudpMuxSessions,
    packet_sessions: &'a MuxUdpSessionManager,
}

async fn handle_client_frame(
    active: &mut MuxTcpSubstreams,
    mut frame: MuxFrame,
    context: MuxFrameContext<'_>,
) -> std::io::Result<MuxFrameActions> {
    let MuxFrameContext {
        dns,
        trace,
        udp_tx,
        route_env,
        xudp_sessions,
        packet_sessions,
    } = context;
    let id = frame.mux_id;
    let has_data = frame.option.has_data;

    if frame.status == MuxStatus::Keep {
        if let MuxCommand::Data { payload } = frame.command {
            if let Some(attachment) = xudp_sessions.global_id(id).await {
                if has_data {
                    if let Some(route_env) = route_env {
                        route_env
                            .xudp
                            .handle_keep_owned(
                                id,
                                attachment.global_id,
                                attachment.owner_id,
                                None,
                                payload,
                            )
                            .await?;
                    }
                }
                return Ok(mux_actions(Vec::new()));
            }
            if packet_sessions.contains_session(id).await {
                return if packet_sessions
                    .handle_keep(id, None, has_data.then_some(payload))
                    .await?
                {
                    Ok(mux_actions(Vec::new()))
                } else {
                    packet_sessions.handle_end(id).await;
                    Ok(mux_actions(vec![encode_mux_end(id)]))
                };
            }
            frame.command = MuxCommand::Data { payload };
        }
    }

    match frame.command {
        MuxCommand::Udp {
            destination,
            packet,
            global_id,
        } => {
            if let Some(global_id) = global_id.filter(is_xudp_global_id) {
                let Some(route_env) = route_env else {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        "xudp requires routed mux environment",
                    ));
                };
                debug!(mux_id = id, global_id = ?global_id, "mux xudp substream opened");
                let owner_id = XudpManager::new_attachment_id();
                let previous = xudp_sessions.global_id(id).await;
                if let Some(previous) = previous {
                    route_env
                        .xudp
                        .detach_owned(previous.global_id, previous.owner_id)
                        .await;
                }
                xudp_sessions
                    .register(
                        id,
                        XudpParentAttachment {
                            global_id,
                            owner_id,
                        },
                    )
                    .await;
                let (actions, accepted) = match route_env
                    .xudp
                    .handle_new_with_owner(
                        global_id,
                        id,
                        owner_id,
                        destination.destination,
                        packet,
                        route_env,
                        udp_tx.clone(),
                    )
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        xudp_sessions.remove_if_current(id, owner_id).await;
                        return Err(err);
                    }
                };
                if !accepted {
                    xudp_sessions.remove_if_current(id, owner_id).await;
                }
                return Ok(actions);
            }
            if let Some(attachment) = xudp_sessions.global_id(id).await {
                if has_data {
                    if let Some(route_env) = route_env {
                        route_env
                            .xudp
                            .handle_keep_owned(
                                id,
                                attachment.global_id,
                                attachment.owner_id,
                                Some(&destination.destination),
                                packet,
                            )
                            .await?;
                    }
                }
                return Ok(mux_actions(Vec::new()));
            }

            match frame.status {
                MuxStatus::New => {
                    if udp_dns::is_mux_udp_dns_request(&destination.destination, &packet) {
                        if let Some(route_env) = route_env {
                            if let Some(decision) = udp_dns::matching_vless_udp_route(
                                &destination.destination,
                                &packet,
                                route_env,
                            )
                            .await?
                            {
                                return packet_sessions
                                    .handle_new_with_decision(
                                        id,
                                        destination.destination,
                                        has_data.then_some(packet),
                                        Some(route_env),
                                        udp_tx.clone(),
                                        Some(decision),
                                    )
                                    .await;
                            }
                        }
                        debug!(mux_id = id, "mux udp dns substream opened");
                        return udp_dns::handle_udp_mux_dns_new(
                            id,
                            destination.destination,
                            packet,
                            dns,
                            trace,
                        )
                        .await;
                    }
                    debug!(mux_id = id, "generic mux udp session opened");
                    packet_sessions
                        .handle_new(
                            id,
                            destination.destination,
                            has_data.then_some(packet),
                            route_env,
                            udp_tx.clone(),
                        )
                        .await
                }
                MuxStatus::Keep => {
                    if packet_sessions.contains_session(id).await {
                        return if packet_sessions
                            .handle_keep(
                                id,
                                Some(&destination.destination),
                                has_data.then_some(packet),
                            )
                            .await?
                        {
                            Ok(mux_actions(Vec::new()))
                        } else {
                            packet_sessions.handle_end(id).await;
                            Ok(mux_actions(vec![encode_mux_end(id)]))
                        };
                    }
                    if !has_data {
                        return Ok(mux_actions(Vec::new()));
                    }
                    if udp_dns::is_mux_udp_dns_request(&destination.destination, &packet) {
                        if let Some(route_env) = route_env {
                            if let Some(decision) = udp_dns::matching_vless_udp_route(
                                &destination.destination,
                                &packet,
                                route_env,
                            )
                            .await?
                            {
                                return packet_sessions
                                    .handle_new_with_decision(
                                        id,
                                        destination.destination,
                                        has_data.then_some(packet),
                                        Some(route_env),
                                        udp_tx.clone(),
                                        Some(decision),
                                    )
                                    .await;
                            }
                        }
                        return udp_dns::handle_udp_mux_dns_new(
                            id,
                            destination.destination,
                            packet,
                            dns,
                            trace,
                        )
                        .await;
                    }
                    Ok(mux_actions(vec![encode_mux_end(id)]))
                }
                _ => Ok(mux_actions(Vec::new())),
            }
        }
        MuxCommand::Close { .. } => {
            if let Some(attachment) = xudp_sessions.global_id(id).await {
                if let Some(route_env) = route_env {
                    route_env
                        .xudp
                        .detach_owned(attachment.global_id, attachment.owner_id)
                        .await;
                }
                xudp_sessions
                    .remove_if_current(id, attachment.owner_id)
                    .await;
                return Ok(mux_actions(Vec::new()));
            }
            if packet_sessions.handle_end(id).await {
                return Ok(mux_actions(Vec::new()));
            }
            handle_mux_tcp_command(active, frame, route_env).await
        }
        _ => handle_mux_tcp_command(active, frame, route_env).await,
    }
}
