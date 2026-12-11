//! VLESS reverse bridge: outbound-side `RequestCommandRvs` parent.
//!
//! The bridge dials the portal, registers itself with an Rvs request, then
//! serves portal-opened mux children through the shared inbound mux machinery.
//! Children are routed by the runtime router with the reverse tag as their
//! inbound tag (simplified outbound `settings.reverse.tag`), matching how the
//! pinned upstream bridge exposes children to routing rules.

use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

use crate::dns::DnsEngine;
use crate::mux::{handle_mux_cool_inbound_with_env, MuxRouteEnv, XudpManager};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::routing::{RouteSocketMeta, RuntimeRouter};
use crate::vless::outbound::{read_vless_response_header, VlessOutboundDialConfig};
use crate::vless::protocol::{
    encode_vless_request, VlessCommand, VlessDestination, VlessRequest, RVS_MARKER_DOMAIN,
};
use crate::vless::user_manager::VlessAuthenticatedClient;

/// Reconnect delay between bridge parents (implementation hardening).
pub const BRIDGE_RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// Run one bridge parent: dial, Rvs register, serve mux children until the
/// parent stream closes. Returns `Ok(())` on a clean parent EOF so the
/// supervisor can reconnect.
pub async fn run_reverse_bridge_parent(
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
) -> std::io::Result<()> {
    let reverse_tag = dial
        .reverse_tag
        .as_deref()
        .ok_or_else(|| invalid("reverse bridge: dial config is missing reverse tag"))?;

    let mut stream = crate::vless::outbound::connect_vless_server_stream(dial, connect_runtime)
        .await
        .map_err(|err| {
            Error::new(
                err.kind(),
                format!(
                    "reverse bridge portal dial {:?}: {err}",
                    dial.server_destination()
                ),
            )
        })?;
    let socket_meta = RouteSocketMeta::default();

    let request = VlessRequest {
        version: 0,
        user_id: dial.user_id,
        command: VlessCommand::Rvs,
        destination: VlessDestination::Domain(RVS_MARKER_DOMAIN.to_string(), 0),
        // flow="" encodes as empty addons (no protobuf Addons message).
        additional_info: Vec::new(),
    };
    stream.write_all(&encode_vless_request(&request)?).await?;
    let (version, _addons) = read_vless_response_header(&mut stream).await?;
    if version != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("reverse bridge: unsupported portal response version: {version}"),
        ));
    }
    info!(reverse_tag, "reverse bridge parent registered with portal");

    let route_env = MuxRouteEnv {
        router: Arc::clone(router),
        inbound_tag: reverse_tag.to_string(),
        auth: VlessAuthenticatedClient {
            id: dial.user_id,
            email: None,
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: reverse_tag.to_string(),
            reverse_tag: dial.reverse_tag.clone(),
        },
        socket_meta,
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: std::time::Duration::from_secs(300),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: None,
        xudp: XudpManager::shared(),
        #[cfg(test)]
        test_dispatch_counter: None,
    };
    let result =
        handle_mux_cool_inbound_with_env(&mut stream, DnsEngine::shared(), None, Some(route_env))
            .await
            .map_err(|err| Error::new(err.kind(), format!("reverse bridge mux session: {err}")));

    if result.is_ok() {
        debug!(reverse_tag, "reverse bridge parent closed cleanly");
    }
    result
}

/// Spawn the bridge supervisor for one reverse-tagged VLESS outbound. It keeps
/// one parent registered and reconnects after parent loss.
pub fn spawn_reverse_bridge(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match run_reverse_bridge_parent(&dial, &router, &connect_runtime).await {
                Ok(()) => {
                    info!(
                        outbound_tag,
                        "reverse bridge parent completed; reconnecting"
                    );
                }
                Err(err) => {
                    warn!(
                        outbound_tag,
                        error = %err,
                        "reverse bridge parent failed; reconnecting"
                    );
                }
            }
            tokio::time::sleep(BRIDGE_RECONNECT_DELAY).await;
        }
    })
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse_bridge.rs"]
mod tests;
