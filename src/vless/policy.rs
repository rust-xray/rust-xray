//! Xray policy timeout defaults and per-level overrides used by forward VLESS.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{PolicyConfig, XrayConfig};

/// Effective timeout policy for one Xray policy level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlessTimeoutPolicy {
    pub handshake: Duration,
    pub connection_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    /// Xray configuration distinguishes an omitted field from an explicit zero.
    pub downlink_only_explicit: bool,
}

impl VlessTimeoutPolicy {
    /// Xray's `DefaultManager.ForLevel` special-cases level one. Explicit
    /// `app/policy` entries instead inherit from `SessionDefault`.
    pub fn defaults_for_level(level: u32) -> Self {
        Self {
            handshake: Duration::from_secs(60),
            connection_idle: Duration::from_secs(if level == 1 { 600 } else { 300 }),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
            downlink_only_explicit: false,
        }
    }

    fn configured_level_defaults() -> Self {
        Self {
            handshake: Duration::from_secs(60),
            connection_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
            downlink_only_explicit: false,
        }
    }
}

/// Resolved VLESS handshake and Freedom timeout policy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessInboundPolicy {
    pub handshake_timeout: Duration,
    pub(crate) timeouts: Arc<HashMap<u32, VlessTimeoutPolicy>>,
    /// The configured policy manager returns SessionDefault for missing
    /// levels. Without an `app/policy` section, DefaultManager gives level 1
    /// its separate 600 second ConnectionIdle default.
    pub(crate) policy_configured: bool,
}

impl Default for VlessInboundPolicy {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(60),
            timeouts: Arc::new(HashMap::new()),
            policy_configured: false,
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
        let mut out = Self {
            policy_configured: true,
            ..Self::default()
        };
        let mut timeouts = HashMap::new();
        for (level, config) in &policy.levels {
            if let Ok(level) = level.parse::<u32>() {
                let mut effective = VlessTimeoutPolicy::configured_level_defaults();
                if let Some(seconds) = config.handshake_secs() {
                    effective.handshake = Duration::from_secs(u64::from(seconds));
                }
                if let Some(seconds) = config.connection_idle_secs() {
                    effective.connection_idle = Duration::from_secs(u64::from(seconds));
                }
                if let Some(seconds) = config.uplink_only_secs() {
                    effective.uplink_only = Duration::from_secs(u64::from(seconds));
                }
                if let Some(seconds) = config.downlink_only_secs() {
                    effective.downlink_only = Duration::from_secs(u64::from(seconds));
                    effective.downlink_only_explicit = true;
                }
                timeouts.insert(level, effective);
            }
        }
        out.timeouts = Arc::new(timeouts);
        out.handshake_timeout = out.timeouts_for_level(0).handshake;
        out
    }

    pub fn timeouts_for_level(&self, level: u32) -> VlessTimeoutPolicy {
        self.timeouts.get(&level).copied().unwrap_or_else(|| {
            if self.policy_configured {
                VlessTimeoutPolicy::configured_level_defaults()
            } else {
                VlessTimeoutPolicy::defaults_for_level(level)
            }
        })
    }

    /// Xray's accepted VLESS forward path gets its relay timer from the
    /// selected Freedom outbound's configured `settings.userLevel`. The
    /// inbound's level-zero policy is used for handshake and fallback paths,
    /// not as a second timeout on accepted forwarding.
    pub fn freedom_timeouts_for_level(&self, freedom_level: u32) -> VlessTimeoutPolicy {
        self.timeouts_for_level(freedom_level)
    }

    pub fn routed_freedom_timeouts(
        &self,
        freedom_level: Option<u32>,
    ) -> Option<VlessTimeoutPolicy> {
        freedom_level.map(|level| self.freedom_timeouts_for_level(level))
    }

    pub fn connection_idle_timeout_for_level(&self, level: Option<u32>) -> Duration {
        self.timeouts_for_level(level.unwrap_or(0)).connection_idle
    }
}

#[cfg(test)]
#[path = "../../tests/unit/vless/policy.rs"]
mod tests;
