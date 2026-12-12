use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info};

use crate::dns::DnsEngine;
use crate::mux::encoder::{encode_mux_end, encode_mux_end_with_error};
use crate::mux::frame::{is_xudp_global_id, MuxCommand, MuxFrame, MuxSessionTrace, MuxStatus};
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

const MUX_PARENT_IDLE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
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
    mut stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
    idle_interval: std::time::Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let session_started = Instant::now();
    let mux_parent_id = NEXT_MUX_PARENT_ID.fetch_add(1, Ordering::Relaxed);
    info!(
        mux_parent_id,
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
    let mut idle_snapshot = MuxParentIdleSnapshot::default();
    let mut session_add_count = 0u64;

    let relay_result = async {
        loop {
            tokio::select! {
                _ = idle_check.tick() => {
                    let active_sessions = active_mux_session_count(
                        active_tcp.len(),
                        &packet_sessions,
                        &xudp_sessions,
                    )
                    .await;
                    if idle_snapshot.should_close(active_sessions, session_add_count) {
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
                                conn_id = trace.map(|trace| trace.conn_id),
                                mux_id = frame.id(),
                                status = ?frame.status,
                                command_kind,
                                xudp_global_id_present,
                                elapsed_ms_since_conn_start =
                                    trace.map(|trace| trace.conn_started.elapsed().as_millis()),
                                "first/next mux frame received"
                            );
                            let actions = handle_client_frame(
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
                            .await?;
                            write_mux_actions(&mut stream, &actions).await?;
                            if is_new_session {
                                session_add_count = session_add_count.wrapping_add(1);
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
        }
        Ok(())
    }
    .await;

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

    // Reverse control channel: the portal opens a TCP child to the reserved
    // internal domain instead of a routed destination. Consume it here (and
    // drop its Keep payloads via the unknown-substream path below) instead of
    // trying to dial it.
    if frame.status == MuxStatus::New {
        if let MuxCommand::Tcp { destination, .. } = &frame.command {
            if let crate::vless::protocol::VlessDestination::Domain(domain, _) =
                &destination.destination
            {
                if domain == crate::vless::reverse::REVERSE_INTERNAL_DOMAIN {
                    debug!(mux_id = id, "reverse control child accepted (not routed)");
                    return Ok(mux_actions(Vec::new()));
                }
            }
        }
    }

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
