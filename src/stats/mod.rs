mod io;
mod names;
mod online_map;
mod policy;
mod registry;
mod session;

pub use io::{StatsIo, StatsIoKind};
pub use names::{
    inbound_traffic_downlink, inbound_traffic_uplink, outbound_traffic_downlink,
    outbound_traffic_uplink, parse_user_online_email, user_online, user_traffic_downlink,
    user_traffic_uplink,
};
pub use online_map::OnlineMap;
pub use policy::{default_outbound_tag, stats_policy_from_config, StatsPolicy};
pub use registry::{GetStatError, StatEntry, StatsRegistry};
pub use session::{OnlineSessionGuard, StatsConnection, StatsSession};

use std::sync::Arc;

use crate::config::{PolicyConfig, XrayConfig};
/// Shared stats state wired into relay paths and the gRPC API.
#[derive(Debug, Clone)]
pub struct StatsState {
    pub registry: Arc<StatsRegistry>,
    pub base_policy: StatsPolicy,
    pub policy_config: Option<Arc<PolicyConfig>>,
    pub inbound_tag: String,
    pub outbound_tag: String,
    manager_enabled: bool,
}

impl StatsState {
    pub fn from_xray_config(config: &XrayConfig, inbound_tag: Option<String>) -> Self {
        Self::from_xray_config_with_registry(
            config,
            Arc::new(StatsRegistry::new()),
            inbound_tag.unwrap_or_default(),
        )
    }

    pub fn from_xray_config_with_registry(
        config: &XrayConfig,
        registry: Arc<StatsRegistry>,
        inbound_tag: String,
    ) -> Self {
        let state = Self {
            registry,
            base_policy: stats_policy_from_config(config),
            policy_config: config.policy.clone().map(Arc::new),
            inbound_tag,
            outbound_tag: default_outbound_tag(config),
            manager_enabled: config.stats.is_some(),
        };
        state.register_system_counters(config);
        state
    }

    pub fn enabled(&self) -> bool {
        self.manager_enabled
    }

    pub fn register_outbound_tag(&self, outbound_tag: &str) {
        if !self.manager_enabled || outbound_tag.is_empty() {
            return;
        }
        if self.base_policy.outbound_uplink {
            self.registry.ensure(&outbound_traffic_uplink(outbound_tag));
        }
        if self.base_policy.outbound_downlink {
            self.registry
                .ensure(&outbound_traffic_downlink(outbound_tag));
        }
    }

    fn register_system_counters(&self, config: &XrayConfig) {
        if !self.manager_enabled {
            return;
        }
        if !self.inbound_tag.is_empty() {
            if self.base_policy.inbound_uplink {
                self.registry
                    .ensure(&inbound_traffic_uplink(&self.inbound_tag));
            }
            if self.base_policy.inbound_downlink {
                self.registry
                    .ensure(&inbound_traffic_downlink(&self.inbound_tag));
            }
        }
        for outbound in &config.outbounds {
            if let Some(tag) = outbound.tag.as_deref().filter(|tag| !tag.is_empty()) {
                self.register_outbound_tag(tag);
            }
        }
    }

    pub fn session(
        &self,
        user_email: Option<String>,
        user_level: Option<u32>,
        source_ip: Option<std::net::IpAddr>,
    ) -> Option<StatsSession> {
        self.session_for_inbound_tag(self.inbound_tag.clone(), user_email, user_level, source_ip)
    }

    pub fn session_for_inbound_tag(
        &self,
        inbound_tag: String,
        user_email: Option<String>,
        user_level: Option<u32>,
        source_ip: Option<std::net::IpAddr>,
    ) -> Option<StatsSession> {
        if !self.enabled() {
            return None;
        }
        Some(StatsSession::new(
            Arc::clone(&self.registry),
            self.base_policy,
            self.policy_config.as_deref(),
            inbound_tag,
            self.outbound_tag.clone(),
            user_email,
            user_level,
            source_ip,
        ))
    }
}
