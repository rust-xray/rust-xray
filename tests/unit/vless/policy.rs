use std::collections::BTreeMap;
use std::time::Duration;

use crate::config::xray::raw::{PolicyConfig, PolicyLevel};
use crate::config::XrayConfig;
use crate::vless::policy::VlessInboundPolicy;

#[test]
fn default_handshake_timeout_matches_xray_sixty_seconds() {
    assert_eq!(
        VlessInboundPolicy::default().handshake_timeout,
        Duration::from_secs(60)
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
fn connection_idle_timeout_uses_the_resolved_level() {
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
fn policy_level_defaults_and_partial_overrides_match_xray() {
    let mut levels = BTreeMap::new();
    levels.insert(
        "7".to_string(),
        PolicyLevel {
            extra: BTreeMap::from([("uplinkOnly".to_string(), serde_json::Value::from(12))]),
            ..Default::default()
        },
    );
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
        levels,
        ..Default::default()
    });
    let level_zero = policy.timeouts_for_level(0);
    assert_eq!(level_zero.handshake, Duration::from_secs(60));
    assert_eq!(level_zero.connection_idle, Duration::from_secs(300));
    assert_eq!(level_zero.uplink_only, Duration::from_secs(1));
    assert_eq!(level_zero.downlink_only, Duration::from_secs(1));

    // An app/policy manager returns SessionDefault for missing levels,
    // including level one; the 600-second special case belongs to
    // DefaultManager only when policy is not configured.
    let level_one = policy.timeouts_for_level(1);
    assert_eq!(level_one.connection_idle, Duration::from_secs(300));
    let custom = policy.timeouts_for_level(7);
    assert_eq!(custom.connection_idle, Duration::from_secs(300));
    assert_eq!(custom.uplink_only, Duration::from_secs(12));
    assert_eq!(custom.downlink_only, Duration::from_secs(1));
}

#[test]
fn explicit_level_one_inherits_session_default_before_partial_override() {
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
        levels: BTreeMap::from([(
            "1".to_string(),
            PolicyLevel {
                extra: BTreeMap::from([("uplinkOnly".to_string(), serde_json::Value::from(8))]),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let level_one = policy.timeouts_for_level(1);
    assert_eq!(level_one.connection_idle, Duration::from_secs(300));
    assert_eq!(level_one.uplink_only, Duration::from_secs(8));
}

#[test]
fn freedom_runtime_uses_outbound_user_level_not_inbound_level_zero() {
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
        levels: BTreeMap::from([
            (
                "0".to_string(),
                PolicyLevel {
                    extra: BTreeMap::from([
                        ("connIdle".to_string(), serde_json::Value::from(2)),
                        ("uplinkOnly".to_string(), serde_json::Value::from(1)),
                        ("downlinkOnly".to_string(), serde_json::Value::from(1)),
                    ]),
                    ..Default::default()
                },
            ),
            (
                "9".to_string(),
                PolicyLevel {
                    extra: BTreeMap::from([
                        ("connIdle".to_string(), serde_json::Value::from(5)),
                        ("uplinkOnly".to_string(), serde_json::Value::from(2)),
                        ("downlinkOnly".to_string(), serde_json::Value::from(3)),
                    ]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    });
    let effective = policy.freedom_timeouts_for_level(9);
    assert_eq!(effective.connection_idle, Duration::from_secs(5));
    assert_eq!(effective.uplink_only, Duration::from_secs(2));
    assert_eq!(effective.downlink_only, Duration::from_secs(3));
    assert!(effective.downlink_only_explicit);
}

#[test]
fn non_freedom_routed_outbound_does_not_receive_a_freedom_timeout() {
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
        levels: BTreeMap::from([
            (
                "0".to_string(),
                PolicyLevel {
                    extra: BTreeMap::from([("connIdle".to_string(), serde_json::Value::from(1))]),
                    ..Default::default()
                },
            ),
            (
                "9".to_string(),
                PolicyLevel {
                    extra: BTreeMap::from([("connIdle".to_string(), serde_json::Value::from(5))]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    });
    assert_eq!(policy.routed_freedom_timeouts(None), None);
    assert_eq!(
        policy
            .routed_freedom_timeouts(Some(9))
            .unwrap()
            .connection_idle,
        Duration::from_secs(5)
    );
}

#[test]
fn explicit_zero_timeouts_are_preserved() {
    let mut levels = BTreeMap::new();
    levels.insert(
        "4".to_string(),
        PolicyLevel {
            extra: BTreeMap::from([
                ("connIdle".to_string(), serde_json::Value::from(0)),
                ("uplinkOnly".to_string(), serde_json::Value::from(0)),
                ("downlinkOnly".to_string(), serde_json::Value::from(0)),
            ]),
            ..Default::default()
        },
    );
    let policy = VlessInboundPolicy::from_policy_config_level_zero(&PolicyConfig {
        levels,
        ..Default::default()
    });
    let custom = policy.timeouts_for_level(4);
    assert_eq!(custom.connection_idle, Duration::ZERO);
    assert_eq!(custom.uplink_only, Duration::ZERO);
    assert_eq!(custom.downlink_only, Duration::ZERO);
    assert!(custom.downlink_only_explicit);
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
        Duration::from_secs(60)
    );
}
