//! VLESS inbound policy hooks (handshake timeout from Xray `policy.levels`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{PolicyConfig, XrayConfig};

/// Effective inbound policy for VLESS header read (upstream uses level 0 before auth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessInboundPolicy {
    pub handshake_timeout: Duration,
    pub(crate) connection_idle_timeouts: Arc<HashMap<u32, Duration>>,
}

impl Default for VlessInboundPolicy {
    fn default() -> Self {
        Self {
            // Xray-core default level-0 handshake timeout.
            handshake_timeout: Duration::from_secs(4),
            connection_idle_timeouts: Arc::new(HashMap::new()),
        }
    }
}

impl VlessInboundPolicy {
    /// Resolve handshake timeout from config policy level `"0"` (matches upstream pre-auth read).
    pub fn from_xray_config(config: &XrayConfig) -> Self {
        config
            .policy
            .as_ref()
            .map(Self::from_policy_config_level_zero)
            .unwrap_or_default()
    }

    pub fn from_policy_config_level_zero(policy: &PolicyConfig) -> Self {
        let mut out = Self::default();
        let mut connection_idle_timeouts = HashMap::new();
        for (level, config) in &policy.levels {
            if let (Ok(level), Some(seconds)) =
                (level.parse::<u32>(), config.connection_idle_secs())
            {
                connection_idle_timeouts.insert(level, Duration::from_secs(u64::from(seconds)));
            }
        }
        out.connection_idle_timeouts = Arc::new(connection_idle_timeouts);
        if let Some(level) = policy.levels.get("0") {
            if let Some(secs) = level.handshake_secs() {
                out.handshake_timeout = Duration::from_secs(u64::from(secs));
            }
        }
        out
    }

    pub fn connection_idle_timeout_for_level(&self, level: Option<u32>) -> Duration {
        let level = level.unwrap_or(0);
        self.connection_idle_timeouts
            .get(&level)
            .copied()
            .unwrap_or_else(|| {
                if level == 1 {
                    Duration::from_secs(600)
                } else {
                    Duration::from_secs(300)
                }
            })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/vless/policy.rs"]
mod tests;
