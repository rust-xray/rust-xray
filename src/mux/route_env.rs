use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

use crate::mux::xudp::XudpManager;
use crate::routing::{RouteSocketMeta, RuntimeRouter};
use crate::stats::StatsSession;
use crate::vless::policy::VlessInboundPolicy;
use crate::vless::user_manager::VlessAuthenticatedClient;

/// Per-mux-session routing context shared by substream dispatches.
#[derive(Clone)]
pub struct MuxRouteEnv {
    pub router: Arc<RuntimeRouter>,
    pub inbound_tag: String,
    pub auth: VlessAuthenticatedClient,
    pub socket_meta: RouteSocketMeta,
    pub sniffing_enabled: bool,
    /// When true, Vision+Mux accepts only UDP child substreams.
    pub vision_mux_udp_only: bool,
    /// Level-zero ConnectionIdle fallback for routes without Freedom metadata.
    pub udp_idle_timeout: Duration,
    /// Policy table used when a routed child selects its own Freedom outbound.
    pub policy: VlessInboundPolicy,
    pub stats: Option<StatsSession>,
    pub xudp: Arc<XudpManager>,
    /// Test-only counter incremented on each routed Mux UDP dispatch.
    #[cfg(test)]
    pub test_dispatch_counter: Option<Arc<AtomicUsize>>,
}

impl MuxRouteEnv {
    pub fn stats_for_outbound(&self, outbound_tag: &str) -> Option<StatsSession> {
        let stats = self.stats.as_ref()?;
        let selected = stats.with_outbound_tag(outbound_tag.to_string());
        if self
            .router
            .outbound_manager()
            .get_protocol(outbound_tag)
            .is_some_and(|protocol| protocol == crate::runtime::OutboundProtocol::Blackhole)
        {
            Some(selected.without_outbound_accounting())
        } else {
            Some(selected)
        }
    }
}
