use std::collections::BTreeMap;
use std::time::Duration;

use crate::config::xray::raw::{PolicyConfig, PolicyLevel};
use crate::config::XrayConfig;
use crate::vless::policy::VlessInboundPolicy;

#[test]
fn default_handshake_timeout_is_four_seconds() {
    assert_eq!(
        VlessInboundPolicy::default().handshake_timeout,
        Duration::from_secs(4)
    );
}

#[test]
fn policy_level_zero_handshake_override() {
    let mut levels = BTreeMap::new();
    levels.insert(
        "0".to_string(),
        PolicyLevel {
            handshake: Some(8),
            ..Default::default()
        },
    );
    let policy = PolicyConfig {
        levels,
        ..Default::default()
    };
    assert_eq!(
        VlessInboundPolicy::from_policy_config_level_zero(&policy).handshake_timeout,
        Duration::from_secs(8)
    );
}

#[test]
fn connection_idle_timeout_uses_the_authenticated_policy_level() {
    let mut levels = BTreeMap::new();
    levels.insert(
        "4".to_string(),
        PolicyLevel {
            extra: BTreeMap::from([("connIdle".to_string(), serde_json::Value::from(45))]),
            ..Default::default()
        },
    );
    let policy = PolicyConfig {
        levels,
        ..Default::default()
    };
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&policy);
    assert_eq!(
        policy.connection_idle_timeout_for_level(Some(4)),
        Duration::from_secs(45)
    );
    assert_eq!(
        policy.connection_idle_timeout_for_level(Some(5)),
        Duration::from_secs(300)
    );
    assert_eq!(
        VlessInboundPolicy::default().connection_idle_timeout_for_level(Some(1)),
        Duration::from_secs(600)
    );
}

#[test]
fn missing_policy_uses_default() {
    let config = XrayConfig {
        log: None,
        api: None,
        dns: None,
        stats: None,
        policy: None,
        routing: None,
        observatory: None,
        burst_observatory: None,
        outbounds: Vec::new(),
        inbounds: Vec::new(),
        extra: BTreeMap::new(),
    };
    assert_eq!(
        VlessInboundPolicy::from_xray_config(&config).handshake_timeout,
        Duration::from_secs(4)
    );
}
