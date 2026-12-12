use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::outbound::domain_strategy::OutboundDomainStrategy;
use crate::outbound::resolver::{dns_error_to_io, OutboundDnsResolver};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::vless::protocol::VlessDestination;
use tokio::io::{copy_bidirectional, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, trace};

pub fn format_vless_destination(destination: &VlessDestination) -> String {
    match destination {
        VlessDestination::Ip(addr, port) => match addr {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        },
        VlessDestination::Domain(domain, port) => format!("{domain}:{port}"),
    }
}

pub async fn connect_tcp_destination(destination: &VlessDestination) -> std::io::Result<TcpStream> {
    connect_tcp_destination_with_runtime(destination, OutboundConnectRuntime::shared()).await
}

pub async fn connect_tcp_destination_with_runtime(
    destination: &VlessDestination,
    runtime: Arc<OutboundConnectRuntime>,
) -> std::io::Result<TcpStream> {
    connect_tcp_destination_with_resolver(
        destination,
        runtime.domain_strategy,
        Some(runtime.dns.as_ref()),
    )
    .await
}

pub async fn connect_tcp_destination_with_resolver(
    destination: &VlessDestination,
    strategy: OutboundDomainStrategy,
    resolver: Option<&dyn OutboundDnsResolver>,
) -> std::io::Result<TcpStream> {
    let dest = format_vless_destination(destination);
    debug!(
        %dest,
        domain_strategy = ?strategy,
        uses_dns_engine = strategy.uses_dns_engine(),
        "freedom outbound connect started"
    );
    let connect_started = Instant::now();

    let stream = match destination {
        VlessDestination::Ip(addr, port) => {
            trace!(%dest, "freedom outbound bypasses DNS engine for literal IP");
            TcpStream::connect((*addr, *port)).await?
        }
        VlessDestination::Domain(domain, port) => {
            if strategy.uses_dns_engine() {
                let resolver = resolver.ok_or_else(|| {
                    std::io::Error::other(
                        "DNS engine resolver required for UseIP/UseIPv4/UseIPv6 outbound strategy",
                    )
                })?;
                let ips = resolver
                    .lookup_ip(domain, strategy.to_query_strategy())
                    .await
                    .map_err(dns_error_to_io)?;
                let record_count = ips.len();
                let ip = ips.into_iter().next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("DNS returned no records for {domain}"),
                    )
                })?;
                debug!(
                    %dest,
                    resolved_ip = %ip,
                    record_count,
                    domain_strategy = ?strategy,
                    "freedom outbound resolved domain via DnsEngine"
                );
                TcpStream::connect((ip, *port)).await?
            } else if strategy.uses_system_resolver() {
                trace!(
                    %dest,
                    domain_strategy = ?strategy,
                    "freedom outbound using explicit system resolver connect path"
                );
                TcpStream::connect((domain.as_str(), *port)).await?
            } else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!("unsupported outbound domain strategy: {strategy:?}"),
                ));
            }
        }
    };

    debug!(
        %dest,
        latency_ms = connect_started.elapsed().as_millis(),
        "freedom outbound connected"
    );
    Ok(stream)
}

pub async fn resolve_udp_target(
    destination: &VlessDestination,
    runtime: Arc<OutboundConnectRuntime>,
) -> std::io::Result<SocketAddr> {
    let strategy = runtime.domain_strategy;
    match destination {
        VlessDestination::Ip(addr, port) => Ok(SocketAddr::new(*addr, *port)),
        VlessDestination::Domain(domain, port) => {
            if strategy.uses_dns_engine() {
                let resolver = runtime.dns.as_ref();
                let ips = resolver
                    .lookup_ip(domain, strategy.to_query_strategy())
                    .await
                    .map_err(dns_error_to_io)?;
                let ip = ips.into_iter().next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("DNS returned no records for {domain}"),
                    )
                })?;
                debug!(
                    domain = %domain,
                    resolved_ip = %ip,
                    port,
                    domain_strategy = ?strategy,
                    "freedom outbound resolved UDP domain via DnsEngine"
                );
                Ok(SocketAddr::new(ip, *port))
            } else if strategy.uses_system_resolver() {
                trace!(
                    domain = %domain,
                    port,
                    domain_strategy = ?strategy,
                    "freedom outbound UDP using system resolver lookup"
                );
                let mut addrs = tokio::net::lookup_host((domain.as_str(), *port)).await?;
                addrs.next().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("system resolver returned no records for {domain}:{port}"),
                    )
                })
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!("unsupported outbound domain strategy for UDP: {strategy:?}"),
                ))
            }
        }
    }
}

pub async fn connect_udp_destination_with_runtime(
    destination: &VlessDestination,
    runtime: Arc<OutboundConnectRuntime>,
) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let target = resolve_udp_target(destination, Arc::clone(&runtime)).await?;
    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    debug!(%target, "freedom outbound UDP socket bound");
    Ok((socket, target))
}

pub async fn connect_udp_destination(
    destination: &VlessDestination,
) -> std::io::Result<(UdpSocket, SocketAddr)> {
    connect_udp_destination_with_runtime(destination, OutboundConnectRuntime::shared()).await
}

pub async fn forward_tcp_initial_payload<T>(
    outbound: &mut T,
    initial_payload: &[u8],
) -> std::io::Result<()>
where
    T: AsyncWrite + Unpin + ?Sized,
{
    if initial_payload.is_empty() {
        return Ok(());
    }

    outbound.write_all(initial_payload).await
}

pub async fn relay_tcp_bidirectional<S, T>(
    mut inbound: S,
    outbound: &mut T,
    stats: Option<&crate::stats::StatsSession>,
) -> std::io::Result<(u64, u64)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let (inbound_to_outbound, outbound_to_inbound) =
        copy_bidirectional(&mut inbound, outbound).await?;

    if let Some(stats) = stats {
        stats.record_data_relay(inbound_to_outbound, outbound_to_inbound);
    }

    debug!(
        inbound_to_outbound,
        outbound_to_inbound, "freedom relay ended"
    );

    Ok((inbound_to_outbound, outbound_to_inbound))
}

/// Bidirectional copy with Xray Freedom's sampled inactivity and directional
/// timeout policy. Each successful copy marks activity for the next timeout
/// window; one completed direction switches the surviving side to its policy.
pub async fn relay_tcp_bidirectional_with_timeouts<S, T>(
    client: S,
    outbound: &mut T,
    timeouts: crate::vless::policy::VlessTimeoutPolicy,
    initial_activity: bool,
) -> std::io::Result<(u64, u64)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    if timeouts.connection_idle.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "freedom connection idle timeout",
        ));
    }

    let activity = Arc::new(AtomicBool::new(initial_activity));
    let (client_read, client_write) = tokio::io::split(client);
    let (outbound_read, outbound_write) = tokio::io::split(outbound);
    let uplink_activity = Arc::clone(&activity);
    let downlink_activity = Arc::clone(&activity);
    let uplink = copy_direction(client_read, outbound_write, uplink_activity);
    let downlink = copy_direction(outbound_read, client_write, downlink_activity);
    tokio::pin!(uplink, downlink);

    let mut uplink_active = true;
    let mut downlink_active = true;
    let mut timeout = timeouts.connection_idle;
    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut uplink_bytes = 0;
    let mut downlink_bytes = 0;

    loop {
        if !uplink_active && !downlink_active {
            return Ok((uplink_bytes, downlink_bytes));
        }

        tokio::select! {
            result = &mut uplink, if uplink_active => {
                uplink_bytes = result?;
                uplink_active = false;
                if downlink_active {
                    timeout = timeouts.downlink_only;
                    if timeout.is_zero() {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "freedom downlink-only timeout"));
                    }
                    activity.store(false, Ordering::Release);
                    deadline = tokio::time::Instant::now() + timeout;
                }
            }
            result = &mut downlink, if downlink_active => {
                downlink_bytes = result?;
                downlink_active = false;
                if uplink_active {
                    timeout = timeouts.uplink_only;
                    if timeout.is_zero() {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "freedom uplink-only timeout"));
                    }
                    activity.store(false, Ordering::Release);
                    deadline = tokio::time::Instant::now() + timeout;
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                if activity.swap(false, Ordering::AcqRel) {
                    deadline += timeout;
                } else {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "freedom connection idle timeout"));
                }
            }
        }
    }
}

async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    activity: Arc<AtomicBool>,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 8192];
    let mut copied = 0u64;
    loop {
        let read = tokio::io::AsyncReadExt::read(&mut reader, &mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(copied);
        }
        tokio::io::AsyncWriteExt::write_all(&mut writer, &buffer[..read]).await?;
        copied += read as u64;
        activity.store(true, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/outbound/freedom.rs"]
mod tests;
