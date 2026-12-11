use std::time::Duration;

use crate::vless::policy::{VlessInboundPolicy, VlessTimeoutPolicy};
use rand::Rng;

// Default policy durations used by Xray Freedom for a UDP association.
pub(super) const DEFAULT_VLESS_UDP_CONNECTION_IDLE: Duration = Duration::from_secs(300);
pub(super) const DEFAULT_VLESS_UDP_UPLINK_ONLY: Duration = Duration::from_secs(1);

/// Grace period after VLESS uplink EOF before ending downlink relay.
///
/// Mirrors Xray policy `downlinkOnly`: when the client closes the uplink, the inbound
/// waits this long for remaining UDP responses before terminating the association.
pub const ENV_VLESS_UDP_DOWNLINK_GRACE_MS: &str = "RUST_XRAY_VLESS_UDP_DOWNLINK_GRACE_MS";
#[cfg(test)]
const DEFAULT_VLESS_UDP_DOWNLINK_GRACE_MS: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlessUdpRelayOptions {
    pub connection_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_grace_after_uplink_eof: Duration,
    /// Xray Blackhole uses a separate randomized inactivity timeout.
    pub blackhole_inactivity_timeout: Option<Duration>,
}

impl VlessUdpRelayOptions {
    pub fn from_env() -> Self {
        Self::from_env_with_policy(&VlessInboundPolicy::default().timeouts_for_level(0))
    }

    pub fn from_env_with_policy(policy: &VlessTimeoutPolicy) -> Self {
        let env_override = std::env::var(ENV_VLESS_UDP_DOWNLINK_GRACE_MS).ok();
        let downlink_grace_after_uplink_eof =
            resolve_downlink_grace(policy, env_override.as_deref());
        Self {
            connection_idle: policy.connection_idle,
            uplink_only: policy.uplink_only,
            downlink_grace_after_uplink_eof,
            blackhole_inactivity_timeout: None,
        }
    }

    /// Stable values for unit tests (ignores process env).
    pub fn for_test(downlink_grace_after_uplink_eof: Duration) -> Self {
        Self {
            connection_idle: DEFAULT_VLESS_UDP_CONNECTION_IDLE,
            uplink_only: DEFAULT_VLESS_UDP_UPLINK_ONLY,
            downlink_grace_after_uplink_eof,
            blackhole_inactivity_timeout: None,
        }
    }

    pub fn for_test_with_policy(policy: VlessTimeoutPolicy) -> Self {
        Self {
            connection_idle: policy.connection_idle,
            uplink_only: policy.uplink_only,
            downlink_grace_after_uplink_eof: policy.downlink_only,
            blackhole_inactivity_timeout: None,
        }
    }
}

pub(super) fn random_blackhole_inactivity_timeout() -> Duration {
    Duration::from_secs(rand::thread_rng().gen_range(30..=90))
}

impl Default for VlessUdpRelayOptions {
    fn default() -> Self {
        Self::from_env()
    }
}

fn resolve_downlink_grace(policy: &VlessTimeoutPolicy, env_override: Option<&str>) -> Duration {
    if policy.downlink_only_explicit {
        return policy.downlink_only;
    }
    env_override
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(policy.downlink_only)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_do_not_read_dns_timeout_env() {
        std::env::set_var("RUST_XRAY_DNS_TIMEOUT_MS", "999999");
        std::env::remove_var(ENV_VLESS_UDP_DOWNLINK_GRACE_MS);
        let opts = VlessUdpRelayOptions::from_env();
        assert_eq!(
            opts.downlink_grace_after_uplink_eof,
            Duration::from_millis(DEFAULT_VLESS_UDP_DOWNLINK_GRACE_MS)
        );
    }

    #[test]
    fn blackhole_inactivity_timeout_matches_xray_random_range() {
        for _ in 0..128 {
            let timeout = random_blackhole_inactivity_timeout();
            assert!((Duration::from_secs(30)..=Duration::from_secs(90)).contains(&timeout));
        }
    }

    #[test]
    fn explicit_downlink_only_policy_takes_precedence_over_legacy_environment_override() {
        let mut policy = VlessInboundPolicy::default().timeouts_for_level(0);
        policy.downlink_only = Duration::ZERO;
        policy.downlink_only_explicit = true;
        assert_eq!(resolve_downlink_grace(&policy, Some("700")), Duration::ZERO);

        policy.downlink_only = Duration::from_secs(3);
        assert_eq!(
            resolve_downlink_grace(&policy, Some("700")),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn legacy_environment_override_fills_only_an_omitted_downlink_only_setting() {
        let policy = VlessInboundPolicy::default().timeouts_for_level(0);
        assert_eq!(
            resolve_downlink_grace(&policy, Some("125")),
            Duration::from_millis(125)
        );
        assert_eq!(
            resolve_downlink_grace(&policy, Some("0")),
            Duration::from_secs(1)
        );
    }
}
