use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tracing::debug;

use crate::reality::tls13::{
    handle_split_relay_reader_overflow, useless_record_overflow_limit, Tls13OverflowAlertWriter,
};
use crate::stats::StatsConnection;
use crate::vless::udp_framing::{
    encode_vless_udp_packet, VlessUdpPacketDecoder, VLESS_UDP_MAX_PACKET_LEN,
};
use crate::vless::udp_session::{random_blackhole_inactivity_timeout, VlessUdpRelayOptions};

const UDP_RELAY_READ_BUF: usize = 16 * 1024;

/// Bidirectional VLESS UDP relay over a single reader/writer pair.
pub async fn relay_vless_udp_split<R, W>(
    mut reader: R,
    mut writer: W,
    udp: Option<Arc<UdpSocket>>,
    target: Option<SocketAddr>,
    blackhole: bool,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    relay_vless_udp_split_inner(
        &mut reader,
        &mut writer,
        udp,
        target,
        None,
        blackhole,
        initial_payload,
        stats,
        options,
    )
    .await
}

/// Bidirectional relay whose downlink rides a client-side VLESS UDP
/// association (native UDP over a VLESS outbound).
pub async fn relay_vless_udp_split_with_vless<R, W>(
    mut reader: R,
    mut writer: W,
    association: Arc<crate::vless::outbound::VlessOutboundUdpAssociation>,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    relay_vless_udp_split_inner(
        &mut reader,
        &mut writer,
        None,
        None,
        Some(association),
        false,
        initial_payload,
        stats,
        options,
    )
    .await
}

/// REALITY split relay with useless-record overflow fatal alert emission on the same writer.
pub async fn relay_vless_udp_split_with_overflow_alert<R, W>(
    mut reader: R,
    mut writer: W,
    udp: Option<Arc<UdpSocket>>,
    target: Option<SocketAddr>,
    blackhole: bool,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Tls13OverflowAlertWriter,
{
    match relay_vless_udp_split_inner(
        &mut reader,
        &mut writer,
        udp,
        target,
        None,
        blackhole,
        initial_payload,
        stats,
        options,
    )
    .await
    {
        Err(err) if useless_record_overflow_limit(&err).is_some() => {
            handle_split_relay_reader_overflow(&mut writer, err).await
        }
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_vless_udp_split_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    udp: Option<Arc<UdpSocket>>,
    target: Option<SocketAddr>,
    vless: Option<Arc<crate::vless::outbound::VlessOutboundUdpAssociation>>,
    blackhole: bool,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let activity = AtomicBool::new(false);
    let mut uplink_bytes = 0;
    let mut downlink_bytes = 0;
    let has_downlink = !blackhole && (udp.is_some() || vless.is_some());
    let connection_idle = if blackhole {
        options
            .blackhole_inactivity_timeout
            .unwrap_or_else(random_blackhole_inactivity_timeout)
    } else {
        options.connection_idle
    };

    // Keep both directions in the relay future. Cancellation and errors drop
    // pending socket I/O along with the association.
    {
        let uplink = async {
            let mut decoder = VlessUdpPacketDecoder::new();
            decoder.push(&initial_payload);
            let mut read_buf = vec![0; UDP_RELAY_READ_BUF];

            loop {
                // Drain coalesced request data before waiting for another read.
                while let Some(packet) = decoder.next_packet()? {
                    activity.store(true, Ordering::Relaxed);
                    if let Some(stats) = stats {
                        // User uplink is measured when the decoded packet is
                        // consumed from the dispatcher link. Outbound system
                        // stats advance only after a successful datagram send.
                        stats.record_user_uplink(packet.len() as u64);
                    }
                    if !blackhole {
                        if let Some(association) = &vless {
                            association.send(&packet).await?;
                            if let Some(stats) = stats {
                                stats.record_outbound_uplink(packet.len() as u64);
                            }
                        } else if let (Some(socket), Some(addr)) = (&udp, target) {
                            socket.send_to(&packet, addr).await?;
                            if let Some(stats) = stats {
                                stats.record_outbound_uplink(packet.len() as u64);
                            }
                            debug!(packet_len = packet.len(), %addr, "VLESS UDP uplink datagram sent");
                        }
                    }
                    uplink_bytes += packet.len() as u64;
                }

                let len = reader.read(&mut read_buf).await?;
                if len == 0 {
                    decoder.mark_eof();
                    // Complete packets were already drained. Any remaining
                    // bytes must be a truncated prefix or payload.
                    decoder.next_packet()?;
                    if let Some(association) = &vless {
                        association.shutdown_uplink().await?;
                    }
                    return Ok::<(), std::io::Error>(());
                }
                decoder.push(&read_buf[..len]);
            }
        };
        let downlink = async {
            let mut buf = vec![0; VLESS_UDP_MAX_PACKET_LEN];
            loop {
                let packet;
                let payload = if let Some(association) = &vless {
                    let Some(received) = association.recv().await? else {
                        return Ok::<(), std::io::Error>(());
                    };
                    packet = received;
                    packet.as_slice()
                } else {
                    let socket = udp.as_ref().expect("downlink has a UDP socket");
                    let (len, _) = socket.recv_from(&mut buf).await?;
                    &buf[..len]
                };
                if payload.is_empty() {
                    continue;
                }

                activity.store(true, Ordering::Relaxed);
                if let Some(stats) = stats {
                    // The outbound datagram was successfully read; Xray's
                    // outbound connection wrapper counts it even if writing
                    // the response toward the client later fails.
                    stats.record_outbound_downlink(payload.len() as u64);
                    stats.record_user_downlink(payload.len() as u64);
                }
                let framed = encode_vless_udp_packet(payload)?;
                writer.write_all(&framed).await?;
                writer.flush().await?;
                downlink_bytes += payload.len() as u64;
            }
        };
        tokio::pin!(uplink, downlink);
        let inactivity = wait_for_inactivity(&activity, connection_idle);
        tokio::pin!(inactivity);

        tokio::select! {
            _ = &mut inactivity => {}
            result = &mut uplink => {
                result?;
                if blackhole {
                    // Xray's Blackhole keeps draining until its randomized
                    // ActivityTimer window is quiet. Keep the existing sampled
                    // window across uplink EOF instead of restarting its clock.
                    inactivity.as_mut().await;
                } else if has_downlink {
                    activity.store(false, Ordering::Relaxed);
                    tokio::select! {
                        _ = wait_for_inactivity(&activity, options.downlink_grace_after_uplink_eof) => {}
                        result = &mut downlink => result?,
                    }
                }
            }
            result = &mut downlink, if has_downlink => {
                result?;
                activity.store(false, Ordering::Relaxed);
                tokio::select! {
                        _ = wait_for_inactivity(&activity, options.uplink_only) => {}
                    result = &mut uplink => result?,
                }
            }
        }
    }

    debug!(
        uplink_bytes,
        downlink_bytes, blackhole, "vless udp relay completed"
    );
    Ok((uplink_bytes, downlink_bytes))
}

async fn wait_for_inactivity(activity: &AtomicBool, interval: Duration) {
    // Xray's ActivityTimer checks periodically and consumes one activity flag
    // per interval. A change of direction starts a fresh interval.
    loop {
        tokio::time::sleep(interval).await;
        if !activity.swap(false, Ordering::Relaxed) {
            return;
        }
    }
}

pub async fn relay_vless_udp_bidirectional<S>(
    stream: S,
    udp: Option<Arc<UdpSocket>>,
    target: Option<SocketAddr>,
    blackhole: bool,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    relay_vless_udp_split(
        reader,
        writer,
        udp,
        target,
        blackhole,
        initial_payload,
        stats,
        options,
    )
    .await
}

/// Bidirectional relay over a client-side VLESS UDP association (native UDP
/// chained onto a VLESS outbound).
pub async fn relay_vless_udp_vless_bidirectional<S>(
    stream: S,
    association: Arc<crate::vless::outbound::VlessOutboundUdpAssociation>,
    initial_payload: Vec<u8>,
    stats: Option<&StatsConnection>,
    options: VlessUdpRelayOptions,
) -> std::io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    relay_vless_udp_split_with_vless(reader, writer, association, initial_payload, stats, options)
        .await
}

#[cfg(test)]
#[path = "../../tests/unit/vless/udp_relay.rs"]
mod udp_relay_tests;

#[cfg(test)]
#[path = "../../tests/unit/vless/udp_reality_overflow.rs"]
mod udp_reality_overflow_tests;
