use crate::config::xray::raw::VlessReverseClientConfig;
use crate::vless::config::{parse_vless_reverse_client, VlessClient};
use crate::vless::protocol::VlessCommand;
use crate::vless::reverse::{
    is_reverse_only_user, reject_forward_command_for_reverse_user, reject_rvs_for_forward_user,
    revalidate_reverse_user, MAX_REVERSE_WORKERS_PER_TAG,
};
use crate::vless::user_manager::{ManagedUser, VlessUserManager};
use std::io::ErrorKind;

const REVERSE_USER: [u8; 16] = [
    0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb,
];

fn reverse_users() -> VlessUserManager {
    VlessUserManager::new(
        "portal-in",
        vec![VlessClient {
            id: uuid::Uuid::from_bytes(REVERSE_USER),
            email: Some("reverse@portal".to_string()),
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: Some("rvs-out".to_string()),
        }],
    )
}

#[test]
fn reverse_only_user_rejects_forward_tcp() {
    let err = reject_forward_command_for_reverse_user(
        true,
        VlessCommand::Tcp,
        &uuid::Uuid::from_bytes(REVERSE_USER),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("forward proxy"));
}

#[test]
fn reverse_only_user_rejects_mux_and_udp() {
    for command in [VlessCommand::Udp, VlessCommand::Mux] {
        let err = reject_forward_command_for_reverse_user(
            true,
            command,
            &uuid::Uuid::from_bytes(REVERSE_USER),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    }
}

#[test]
fn reverse_only_user_accepts_rvs_command() {
    reject_forward_command_for_reverse_user(
        true,
        VlessCommand::Rvs,
        &uuid::Uuid::from_bytes(REVERSE_USER),
    )
    .expect("rvs allowed");
}

#[test]
fn forward_user_rejects_rvs_command() {
    let err = reject_rvs_for_forward_user(false, VlessCommand::Rvs).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("reverse-enabled"));
}

#[test]
fn forward_user_accepts_tcp_command() {
    reject_rvs_for_forward_user(false, VlessCommand::Tcp).expect("tcp allowed");
}

fn sample_managed_user(reverse_tag: Option<String>) -> ManagedUser {
    ManagedUser {
        id: crate::vless::uuid_lookup::vless_lookup_uuid(&uuid::Uuid::from_bytes(REVERSE_USER)),
        account_wire_id: uuid::Uuid::from_bytes(REVERSE_USER),
        email: "reverse@portal".to_string(),
        flow: None,
        level: None,
        testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
        expiry_secs: None,
        reverse_tag,
    }
}

#[test]
fn is_reverse_only_user_requires_non_empty_tag() {
    assert!(is_reverse_only_user(&sample_managed_user(Some(
        "rvs-out".to_string()
    ))));
    assert!(!is_reverse_only_user(&sample_managed_user(Some(
        String::new()
    ))));
    assert!(!is_reverse_only_user(&sample_managed_user(None)));
}

#[test]
fn revalidate_reverse_user_rejects_missing_user() {
    let users = reverse_users();
    let err =
        revalidate_reverse_user(&users, &uuid::Uuid::from_bytes([0u8; 16]), "rvs-out").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("doesn't exist"));
}

#[test]
fn revalidate_reverse_user_rejects_tag_mismatch() {
    let users = reverse_users();
    let err = revalidate_reverse_user(&users, &uuid::Uuid::from_bytes(REVERSE_USER), "other-tag")
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("tag changed"));
}

#[test]
fn parse_vless_reverse_client_rejects_empty_tag() {
    let err = parse_vless_reverse_client(&VlessReverseClientConfig {
        tag: String::new(),
        sniffing: None,
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn parse_vless_reverse_client_rejects_inbound_sniffing() {
    let err = parse_vless_reverse_client(&VlessReverseClientConfig {
        tag: "rvs-out".to_string(),
        sniffing: Some(serde_json::Value::Object(Default::default())),
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn max_reverse_workers_per_tag_is_bounded() {
    assert_eq!(MAX_REVERSE_WORKERS_PER_TAG, 32);
}
