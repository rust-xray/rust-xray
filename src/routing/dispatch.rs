use std::net::IpAddr;
use std::sync::Arc;

use tokio::net::{TcpStream, UdpSocket};

use crate::dns::AsyncReadWrite;
use crate::outbound::freedom::{
    connect_tcp_destination_with_runtime, connect_udp_destination_with_runtime,
};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::routing::context::{NetworkKind, RouteContext};
use crate::routing::sniff::sniff_protocol_from_payload;
use crate::runtime::{OutboundProtocol, RuntimeOutboundManager};
use crate::vless::outbound::{connect_vless_outbound_tcp, connect_vless_outbound_udp};
use crate::vless::protocol::VlessDestination;
use crate::vless::user_manager::VlessAuthenticatedClient;

/// Relayable proxied stream (VLESS outbound and future protocol outbounds).
pub type RoutedProxyStream = Box<dyn AsyncReadWrite + Send + Unpin>;

pub enum RoutedOutbound {
    Tcp(TcpStream),
    Stream(RoutedProxyStream),
    Udp {
        socket: UdpSocket,
        target: std::net::SocketAddr,
    },
    /// Native VLESS UDP association over a VLESS outbound.
    UdpVless(crate::vless::outbound::VlessOutboundUdpAssociation),
    Blackhole,
    Reverse,
}

/// Socket metadata available on accepted TCP connections.
#[derive(Debug, Clone, Default)]
pub struct RouteSocketMeta {
    pub source_ip: Option<IpAddr>,
    pub source_port: u16,
    pub local_ips: Vec<IpAddr>,
    pub local_port: u16,
}

impl RouteSocketMeta {
    pub fn from_tcp_stream(stream: &TcpStream) -> Self {
        let source_ip = stream.peer_addr().ok().map(|addr| addr.ip());
        let source_port = stream.peer_addr().ok().map(|addr| addr.port()).unwrap_or(0);
        let local_ips = stream
            .local_addr()
            .ok()
            .map(|addr| vec![addr.ip()])
            .unwrap_or_default();
        let local_port = stream
            .local_addr()
            .ok()
            .map(|addr| addr.port())
            .unwrap_or(0);
        Self {
            source_ip,
            source_port,
            local_ips,
            local_port,
        }
    }
}

/// Upstream: VLESS UUID `bytes[6] << 8 | bytes[7]`.
pub fn vless_route_from_uuid(id: &uuid::Uuid) -> u16 {
    let bytes = id.as_bytes();
    u16::from_be_bytes([bytes[6], bytes[7]])
}

pub async fn connect_routed_outbound(
    outbound_tag: &str,
    destination: &VlessDestination,
    outbound_manager: &RuntimeOutboundManager,
    connect_runtime: Arc<OutboundConnectRuntime>,
    network: NetworkKind,
) -> std::io::Result<RoutedOutbound> {
    let protocol = outbound_manager.get_protocol(outbound_tag).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "outbound tag not found: requested_outbound_tag={outbound_tag} default_outbound_tag={:?} registered_outbound_count={}",
                outbound_manager.default_tag(),
                outbound_manager.registered_outbound_count(),
            ),
        )
    })?;

    match protocol {
        OutboundProtocol::Blackhole => Ok(RoutedOutbound::Blackhole),
        OutboundProtocol::Commander => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "commander outbound receives the inbound stream directly",
        )),
        OutboundProtocol::Reverse => {
            let _ = (destination, network);
            if outbound_manager.reverse_registry().is_some() {
                Ok(RoutedOutbound::Reverse)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("reverse outbound not active: {outbound_tag}"),
                ))
            }
        }
        OutboundProtocol::Freedom => match network {
            NetworkKind::Udp => {
                let (socket, target) =
                    connect_udp_destination_with_runtime(destination, connect_runtime).await?;
                Ok(RoutedOutbound::Udp { socket, target })
            }
            NetworkKind::Tcp | NetworkKind::Unix | NetworkKind::Unknown => {
                let stream =
                    connect_tcp_destination_with_runtime(destination, connect_runtime).await?;
                Ok(RoutedOutbound::Tcp(stream))
            }
        },
        OutboundProtocol::Vless => {
            let handler_config = outbound_manager
                .outbound_handler_config(outbound_tag)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("vless outbound config not found: {outbound_tag}"),
                    )
                })?;
            let dial = crate::runtime::vless_outbound_dial_from_handler_config(&handler_config)
                .map_err(|err| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string())
                })?;
            if let Some(reverse_tag) = dial.reverse_tag.as_deref() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "vless outbound {outbound_tag} is a reverse bridge (reverse tag \
                         {reverse_tag}); it cannot serve routed traffic directly"
                    ),
                ));
            }
            if network == NetworkKind::Udp {
                let association =
                    connect_vless_outbound_udp(&dial, destination, &connect_runtime).await?;
                return Ok(RoutedOutbound::UdpVless(association));
            }
            let stream =
                connect_vless_outbound_tcp(&dial, destination, &[], &connect_runtime).await?;
            Ok(RoutedOutbound::Stream(stream))
        }
    }
}

pub fn route_context_from_tunnel(inbound_tag: &str) -> RouteContext {
    RouteContext {
        inbound_tag: inbound_tag.to_string(),
        network: NetworkKind::Tcp,
        target_domain: "localhost".to_string(),
        ..RouteContext::default()
    }
}

pub fn route_context_from_vless(
    inbound_tag: &str,
    auth: &VlessAuthenticatedClient,
    destination: &VlessDestination,
    initial_payload: &[u8],
    socket: &RouteSocketMeta,
    sniffing_enabled: bool,
    network: NetworkKind,
) -> RouteContext {
    let (target_domain, target_ips, target_port) = match destination {
        VlessDestination::Ip(addr, port) => (String::new(), vec![*addr], *port),
        VlessDestination::Domain(domain, port) => (domain.clone(), Vec::new(), *port),
    };
    RouteContext {
        inbound_tag: inbound_tag.to_string(),
        network,
        source_ips: socket.source_ip.into_iter().collect(),
        target_ips,
        source_port: socket.source_port,
        target_port,
        target_domain,
        protocol: if sniffing_enabled {
            sniff_protocol_from_payload(initial_payload)
        } else {
            String::new()
        },
        user: auth.email.clone().unwrap_or_default(),
        attributes: Default::default(),
        local_ips: socket.local_ips.clone(),
        local_port: socket.local_port,
        vless_route: vless_route_from_uuid(&auth.id),
        skip_dns_resolve: false,
        process_name: String::new(),
        match_domain_lower: None,
        match_attributes_lower: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn vless_route_uses_uuid_bytes_six_and_seven() {
        let id = Uuid::parse_str("00000000-0000-1234-0000-000000000001").expect("uuid");
        assert_eq!(vless_route_from_uuid(&id), 0x1234);
    }
}
