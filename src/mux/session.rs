use std::io::ErrorKind;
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
use crate::mux::xudp::XudpMuxSessions;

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
    mut stream: &mut S,
    dns: Arc<DnsEngine>,
    trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let session_started = Instant::now();
    info!(
        conn_id = trace.map(|trace| trace.conn_id),
        elapsed_ms_since_conn_start = trace.map(|trace| trace.conn_started.elapsed().as_millis()),
        "mux session started"
    );
    let (tcp_downlink_tx, mut tcp_downlink_rx) = MuxTcpSubstreams::downlink_channel();
    let mut active_tcp = MuxTcpSubstreams::new(tcp_downlink_tx);
    let (udp_tx, mut udp_rx) = mux_response_channel();
    let xudp_sessions = Arc::new(XudpMuxSessions::new());
    let packet_sessions = Arc::new(match route_env.as_ref() {
        Some(env) => MuxUdpSessionManager::with_idle_timeout(env.udp_idle_timeout),
        None => MuxUdpSessionManager::new(),
    });
    let mut frame_reader = MuxFrameReader::default();

    let relay_result = async {
        loop {
            tokio::select! {
                frame = frame_reader.read_frame(&mut stream) => {
                    match frame {
                        Ok(frame) => {
                            debug!(
                                conn_id = trace.map(|trace| trace.conn_id),
                                mux_id = frame.id(),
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
                        }
                        Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
                        Err(err) => return Err(err),
                    }
                }
                Some(actions) = udp_rx.recv() => {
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
                        None => write_mux_out_frames(&mut stream, &actions).await?,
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
        for (mux_id, global_id) in xudp_sessions.drain().await {
            route_env.xudp.detach(global_id, mux_id).await;
        }
    }

    if relay_result.is_ok() {
        debug!(
            duration_ms = session_started.elapsed().as_millis(),
            conn_id = trace.map(|trace| trace.conn_id),
            "mux session completed"
        );
        info!("mux session completed");
    }
    relay_result
}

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
            if let Some(global_id) = xudp_sessions.global_id(id).await {
                if let Some(route_env) = route_env {
                    route_env
                        .xudp
                        .handle_keep(id, global_id, None, payload)
                        .await?;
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
                let actions = route_env
                    .xudp
                    .handle_new(
                        global_id,
                        id,
                        destination.destination,
                        packet,
                        route_env,
                        udp_tx.clone(),
                    )
                    .await?;
                if let Some(previous) = xudp_sessions.register(id, global_id).await {
                    if previous != global_id {
                        route_env.xudp.detach(previous, id).await;
                    }
                }
                return Ok(actions);
            }
            if let Some(global_id) = xudp_sessions.global_id(id).await {
                if let Some(route_env) = route_env {
                    route_env
                        .xudp
                        .handle_keep(id, global_id, Some(&destination.destination), packet)
                        .await?;
                }
                return Ok(mux_actions(Vec::new()));
            }

            match frame.status {
                MuxStatus::New => {
                    if udp_dns::is_mux_udp_dns_request(&destination.destination, &packet) {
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
            if let Some(global_id) = xudp_sessions.remove(id).await {
                if let Some(route_env) = route_env {
                    route_env.xudp.detach(global_id, id).await;
                }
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
