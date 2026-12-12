use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use tokio::net::UdpSocket;

use crate::mux::route_env::MuxRouteEnv;
use crate::outbound::freedom::{connect_udp_destination_with_runtime, resolve_udp_target};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::routing::{
    connect_routed_outbound, route_context_from_vless, NetworkKind, RouteDecision, RoutedOutbound,
};
use crate::stats::StatsSession;
use crate::vless::protocol::VlessDestination;

/// Per-association datagram queues shared by generic Mux UDP and XUDP.
pub(crate) const MUX_UDP_ASSOCIATION_QUEUE_CAPACITY: usize = 64;
/// Responses waiting for the sole parent-mux writer.
pub(crate) const MUX_UDP_RESPONSE_QUEUE_CAPACITY: usize = 64;

/// The routed packet-I/O portion shared by generic Mux UDP and XUDP.
///
/// Session identity, attachment, expiry, framing, and worker ownership stay in
/// their protocol-specific managers.
#[derive(Clone)]
pub(crate) enum RoutedUdpAssociation {
    Freedom {
        socket: Arc<UdpSocket>,
        runtime: Arc<OutboundConnectRuntime>,
        default_target: SocketAddr,
        idle_timeout: Option<Duration>,
        stats: Option<StatsSession>,
    },
    Vless(
        Arc<crate::vless::outbound::VlessOutboundUdpAssociation>,
        Option<StatsSession>,
    ),
    Blackhole(Option<StatsSession>),
}

impl RoutedUdpAssociation {
    #[cfg(test)]
    pub(crate) fn local_addr_for_test(&self) -> Option<SocketAddr> {
        match self {
            Self::Freedom { socket, .. } => socket.local_addr().ok(),
            Self::Vless(_, _) | Self::Blackhole(_) => None,
        }
    }

    pub(crate) fn idle_timeout(&self, default: Duration) -> Duration {
        match self {
            Self::Blackhole(_) => Duration::from_secs(rand::thread_rng().gen_range(30..=90)),
            Self::Freedom { idle_timeout, .. } => idle_timeout.unwrap_or(default),
            Self::Vless(_, _) => default,
        }
    }

    pub(crate) async fn connect(
        destination: &VlessDestination,
        route_env: Option<&MuxRouteEnv>,
    ) -> std::io::Result<Self> {
        if let Some(route_env) = route_env {
            let route_ctx = route_context_from_vless(
                &route_env.inbound_tag,
                &route_env.auth,
                destination,
                &[],
                &route_env.socket_meta,
                route_env.sniffing_enabled,
                NetworkKind::Udp,
            );
            let decision = route_env
                .router
                .pick_route_with_default(route_ctx)
                .await
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            return Self::connect_with_decision(destination, route_env, decision).await;
        }

        let runtime = OutboundConnectRuntime::shared();
        let (socket, default_target) =
            connect_udp_destination_with_runtime(destination, Arc::clone(&runtime)).await?;
        Ok(Self::Freedom {
            socket: Arc::new(socket),
            runtime,
            default_target,
            idle_timeout: None,
            stats: None,
        })
    }

    pub(crate) async fn connect_with_decision(
        destination: &VlessDestination,
        route_env: &MuxRouteEnv,
        decision: RouteDecision,
    ) -> std::io::Result<Self> {
        route_env.router.publish_route(&decision);

        #[cfg(test)]
        if let Some(counter) = &route_env.test_dispatch_counter {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        let runtime = OutboundConnectRuntime::shared();
        let freedom_user_level = route_env
            .router
            .outbound_manager()
            .freedom_user_level(&decision.outbound_tag);
        let stats = route_env.stats_for_outbound(&decision.outbound_tag);
        match connect_routed_outbound(
            &decision.outbound_tag,
            destination,
            route_env.router.outbound_manager(),
            Arc::clone(&runtime),
            NetworkKind::Udp,
        )
        .await?
        {
            RoutedOutbound::Udp { socket, target } => Ok(Self::Freedom {
                socket: Arc::new(socket),
                runtime,
                default_target: target,
                idle_timeout: Some(
                    route_env
                        .policy
                        .freedom_timeouts_for_level(freedom_user_level.unwrap_or(0))
                        .connection_idle,
                ),
                stats,
            }),
            RoutedOutbound::UdpVless(association) => Ok(Self::Vless(Arc::new(association), stats)),
            RoutedOutbound::Blackhole => Ok(Self::Blackhole(stats)),
            RoutedOutbound::Stream(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP association cannot use proxied stream outbound",
            )),
            RoutedOutbound::Tcp(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP association cannot use freedom TCP outbound",
            )),
            RoutedOutbound::Reverse => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP association cannot use reverse outbound",
            )),
        }
    }

    pub(crate) fn has_downlink(&self) -> bool {
        matches!(self, Self::Freedom { .. } | Self::Vless(_, _))
    }

    pub(crate) fn stats_session(&self) -> Option<StatsSession> {
        match self {
            Self::Freedom { stats, .. } | Self::Blackhole(stats) => stats.clone(),
            Self::Vless(_, stats) => stats.clone(),
        }
    }

    pub(crate) async fn send_to(
        &self,
        destination: Option<&VlessDestination>,
        payload: &[u8],
    ) -> std::io::Result<()> {
        match self {
            Self::Blackhole(_) => Ok(()),
            Self::Vless(association, _) => {
                // A native VLESS UDP association is fixed to its request
                // destination; per-packet overrides are not representable.
                if let Some(destination) = destination {
                    if destination != association.destination() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "vless outbound UDP association is fixed to its request destination",
                        ));
                    }
                }
                association.send(payload).await
            }
            Self::Freedom {
                socket,
                runtime,
                default_target,
                ..
            } => {
                // Xray's packet writer uses the association's connected target when
                // a Keep frame has no UDP destination metadata. An explicit packet
                // destination is a one-packet override and does not replace it.
                let target = match destination {
                    Some(destination) => {
                        resolve_udp_target(destination, Arc::clone(runtime)).await?
                    }
                    None => *default_target,
                };
                let sent = socket.send_to(payload, target).await?;
                if sent != payload.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        format!("partial UDP datagram send: {sent}/{} bytes", payload.len()),
                    ));
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<Option<(usize, VlessDestination)>> {
        match self {
            Self::Blackhole(_) => Ok(None),
            Self::Freedom { socket, .. } => {
                let (len, peer) = socket.recv_from(buf).await?;
                Ok(Some((len, VlessDestination::Ip(peer.ip(), peer.port()))))
            }
            Self::Vless(association, _) => match association.recv().await? {
                Some(payload) => {
                    if payload.len() > buf.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "vless outbound UDP datagram {} bytes exceeds read buffer {}",
                                payload.len(),
                                buf.len()
                            ),
                        ));
                    }
                    let len = payload.len();
                    buf[..len].copy_from_slice(&payload);
                    Ok(Some((len, association.destination().clone())))
                }
                None => Ok(None),
            },
        }
    }
}
