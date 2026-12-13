use super::*;
use crate::config::{PolicyConfig, PolicyLevel, SystemPolicy};
use crate::stats::{user_online, StatsConnection, StatsIo, StatsIoKind, StatsState};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncWrite;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn policy_flags_disable_user_counters() {
    let registry = Arc::new(StatsRegistry::new());
    let mut levels = std::collections::BTreeMap::new();
    levels.insert(
        "0".to_string(),
        PolicyLevel {
            stats_user_uplink: false,
            stats_user_downlink: true,
            stats_user_online: false,
            handshake: None,
            extra: Default::default(),
        },
    );
    let policy_config = PolicyConfig {
        levels,
        system: Some(SystemPolicy {
            stats_inbound_uplink: true,
            stats_inbound_downlink: true,
            stats_outbound_uplink: false,
            stats_outbound_downlink: false,
            extra: Default::default(),
        }),
        extra: Default::default(),
    };
    let base = StatsPolicy {
        user_uplink: true,
        user_downlink: true,
        user_online: false,
        inbound_uplink: true,
        inbound_downlink: true,
        outbound_uplink: false,
        outbound_downlink: false,
    };
    let session = StatsSession::new(
        Arc::clone(&registry),
        base,
        Some(&policy_config),
        "in".to_string(),
        "direct".to_string(),
        Some("user@example.com".to_string()),
        Some(0),
        None,
    );
    session.record_relay(100, 200);
    assert_eq!(
        registry
            .get("user>>>user@example.com>>>traffic>>>uplink", false)
            .unwrap_err(),
        crate::stats::registry::GetStatError::NotFound
    );
    assert_eq!(
        registry
            .get("user>>>user@example.com>>>traffic>>>downlink", false)
            .unwrap(),
        200
    );
    assert_eq!(
        registry
            .get("inbound>>>in>>>traffic>>>uplink", false)
            .unwrap(),
        100
    );
    assert_eq!(
        registry
            .get("outbound>>>direct>>>traffic>>>uplink", false)
            .unwrap_err(),
        crate::stats::registry::GetStatError::NotFound
    );
}

#[test]
fn online_tracking_respects_policy_and_source_ip() {
    use std::net::{IpAddr, Ipv4Addr};

    let registry = Arc::new(StatsRegistry::new());
    let mut levels = std::collections::BTreeMap::new();
    levels.insert(
        "0".to_string(),
        PolicyLevel {
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: true,
            handshake: None,
            extra: Default::default(),
        },
    );
    let policy_config = PolicyConfig {
        levels,
        system: None,
        extra: Default::default(),
    };
    let base = StatsPolicy {
        user_uplink: true,
        user_downlink: true,
        user_online: true,
        inbound_uplink: false,
        inbound_downlink: false,
        outbound_uplink: false,
        outbound_downlink: false,
    };
    let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    let session = StatsSession::new(
        Arc::clone(&registry),
        base,
        Some(&policy_config),
        "in".to_string(),
        "direct".to_string(),
        Some("user@example.com".to_string()),
        Some(0),
        Some(ip),
    );
    let guard = session.begin_session().expect("online guard");
    assert_eq!(
        registry
            .get_online_map(&user_online("user@example.com"))
            .expect("map")
            .count(),
        1
    );
    drop(guard);
    assert_eq!(
        registry
            .get_online_map(&user_online("user@example.com"))
            .expect("map")
            .count(),
        0
    );
}

#[test]
fn online_tracking_disabled_without_policy_opt_in() {
    use std::net::{IpAddr, Ipv4Addr};

    let registry = Arc::new(StatsRegistry::new());
    let mut levels = std::collections::BTreeMap::new();
    levels.insert(
        "0".to_string(),
        PolicyLevel {
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: false,
            handshake: None,
            extra: Default::default(),
        },
    );
    let policy_config = PolicyConfig {
        levels,
        system: None,
        extra: Default::default(),
    };
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            user_online: true,
            inbound_uplink: false,
            inbound_downlink: false,
            outbound_uplink: false,
            outbound_downlink: false,
        },
        Some(&policy_config),
        "in".to_string(),
        "direct".to_string(),
        Some("user@example.com".to_string()),
        Some(0),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
    );
    assert!(session.begin_session().is_none());
    assert!(registry
        .get_online_map(&user_online("user@example.com"))
        .is_none());
}

#[tokio::test]
async fn selected_outbound_and_active_io_accounting_update_before_relay_ends() {
    let registry = Arc::new(StatsRegistry::new());
    let base = StatsPolicy {
        user_uplink: true,
        user_downlink: true,
        user_online: false,
        inbound_uplink: true,
        inbound_downlink: true,
        outbound_uplink: true,
        outbound_downlink: true,
    };
    let session = StatsSession::new(
        Arc::clone(&registry),
        base,
        None,
        "in-a".to_string(),
        "default-out".to_string(),
        Some("active@example.com".to_string()),
        None,
        None,
    )
    .with_outbound_tag("selected-out");

    let (client, mut client_peer) = tokio::io::duplex(64);
    let (outbound, mut target) = tokio::io::duplex(64);
    let mut client = StatsIo::new(client, Some(session.clone()), StatsIoKind::ClientRelay);
    let mut outbound = StatsIo::new(outbound, Some(session), StatsIoKind::OutboundRelay);

    client_peer.write_all(b"up").await.expect("client uplink");
    let mut upload = [0; 2];
    client
        .read_exact(&mut upload)
        .await
        .expect("read client uplink");
    outbound
        .write_all(&upload)
        .await
        .expect("write outbound uplink");
    let mut target_upload = [0; 2];
    target
        .read_exact(&mut target_upload)
        .await
        .expect("target receives uplink");

    target.write_all(b"down").await.expect("target downlink");
    let mut download = [0; 4];
    outbound
        .read_exact(&mut download)
        .await
        .expect("read outbound downlink");
    client
        .write_all(&download)
        .await
        .expect("write client downlink");
    let mut client_download = [0; 4];
    client_peer
        .read_exact(&mut client_download)
        .await
        .expect("client receives downlink");

    assert_eq!(
        registry.get("user>>>active@example.com>>>traffic>>>uplink", false),
        Ok(2)
    );
    assert_eq!(
        registry.get("user>>>active@example.com>>>traffic>>>downlink", false),
        Ok(4)
    );
    assert_eq!(
        registry.get("outbound>>>selected-out>>>traffic>>>uplink", false),
        Ok(2)
    );
    assert_eq!(
        registry.get("outbound>>>selected-out>>>traffic>>>downlink", false),
        Ok(4)
    );
    assert_eq!(
        registry.get("outbound>>>default-out>>>traffic>>>uplink", false),
        Ok(0)
    );
    assert_eq!(
        registry.get("inbound>>>in-a>>>traffic>>>uplink", false),
        Ok(0)
    );
}

#[test]
fn dynamic_outbound_stats_register_and_follow_selected_tag() {
    let registry = Arc::new(StatsRegistry::new());
    let config: crate::config::XrayConfig = serde_json::from_str(
        r#"{
            "stats": {},
            "policy": {
                "levels": {
                    "0": {
                        "statsUserUplink": true,
                        "statsUserDownlink": true
                    }
                },
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            },
            "outbounds": [{"tag": "default-direct", "protocol": "freedom"}]
        }"#,
    )
    .expect("parse stats config");
    let state = StatsState::from_xray_config_with_registry(
        &config,
        Arc::clone(&registry),
        "dynamic-in".to_string(),
    );

    // Runtime::register_outbound_stats calls this after HandlerService
    // AddOutbound successfully creates a dynamic outbound.
    state.register_outbound_tag("dynamic-direct");
    assert_eq!(
        registry.get("outbound>>>dynamic-direct>>>traffic>>>uplink", false),
        Ok(0)
    );
    assert_eq!(
        registry.get("outbound>>>dynamic-direct>>>traffic>>>downlink", false),
        Ok(0)
    );

    let mut connection = StatsConnection::open(
        state
            .session(Some("dynamic-user@example.test".to_string()), Some(0), None)
            .expect("stats manager enabled"),
    );
    connection.start_dispatch();
    connection.select_outbound_tag("dynamic-direct");
    connection.record_data_relay(7, 11);

    assert_eq!(
        registry.get("outbound>>>dynamic-direct>>>traffic>>>uplink", false),
        Ok(7)
    );
    assert_eq!(
        registry.get("outbound>>>dynamic-direct>>>traffic>>>downlink", false),
        Ok(11)
    );
    assert_eq!(
        registry.get("outbound>>>default-direct>>>traffic>>>uplink", false),
        Ok(0)
    );
    assert_eq!(
        registry.get("outbound>>>default-direct>>>traffic>>>downlink", false),
        Ok(0)
    );
    assert_eq!(
        registry.get("user>>>dynamic-user@example.test>>>traffic>>>uplink", false),
        Ok(7)
    );
    assert_eq!(
        registry.get(
            "user>>>dynamic-user@example.test>>>traffic>>>downlink",
            false
        ),
        Ok(11)
    );
    assert_eq!(
        registry.get("inbound>>>dynamic-in>>>traffic>>>uplink", false),
        Ok(0)
    );
    assert_eq!(
        registry.get("inbound>>>dynamic-in>>>traffic>>>downlink", false),
        Ok(0)
    );
}

#[tokio::test]
async fn inbound_transport_counts_each_physical_read_and_write() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            inbound_uplink: true,
            inbound_downlink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "physical-in".to_string(),
        String::new(),
        None,
        None,
        None,
    );
    let (stream, mut peer) = tokio::io::duplex(64);
    let mut stream = StatsIo::new(stream, Some(session), StatsIoKind::InboundTransport);
    peer.write_all(b"hello").await.expect("physical uplink");
    let mut request = [0; 5];
    stream
        .read_exact(&mut request)
        .await
        .expect("read physical uplink");
    stream.write_all(b"ok").await.expect("physical downlink");
    let mut response = [0; 2];
    peer.read_exact(&mut response).await.expect("read response");

    assert_eq!(
        registry.get("inbound>>>physical-in>>>traffic>>>uplink", false),
        Ok(5)
    );
    assert_eq!(
        registry.get("inbound>>>physical-in>>>traffic>>>downlink", false),
        Ok(2)
    );
    assert!(registry.query("outbound>>>", false).is_empty());
    assert!(registry.query("user>>>", false).is_empty());
}

#[tokio::test]
async fn mux_parent_dispatcher_bytes_are_visible_while_the_parent_is_open() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "in".to_string(),
        "default-out".to_string(),
        Some("mux-parent@example.com".to_string()),
        Some(0),
        None,
    );
    let (parent, mut peer) = tokio::io::duplex(128);
    let mut parent = StatsIo::new(parent, Some(session), StatsIoKind::ClientRelay);

    // The parent dispatcher link accounts Mux framing as well as payload.
    peer.write_all(b"mux-header+child-payload")
        .await
        .expect("parent uplink");
    let mut uplink = [0; 24];
    parent
        .read_exact(&mut uplink)
        .await
        .expect("read parent frame");
    parent
        .write_all(b"mux-response-frame")
        .await
        .expect("parent downlink");
    let mut downlink = [0; 18];
    peer.read_exact(&mut downlink)
        .await
        .expect("read response frame");

    assert_eq!(
        registry.get("user>>>mux-parent@example.com>>>traffic>>>uplink", false),
        Ok(24)
    );
    assert_eq!(
        registry.get("user>>>mux-parent@example.com>>>traffic>>>downlink", false),
        Ok(18)
    );
}

struct PartialThenFailWriter {
    wrote_prefix: bool,
}

impl AsyncWrite for PartialThenFailWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.wrote_prefix {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "controlled downstream failure",
            )))
        } else {
            self.wrote_prefix = true;
            Poll::Ready(Ok(buf.len().min(2)))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn user_downlink_counts_one_dispatcher_buffer_before_partial_failed_write() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_downlink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "in".to_string(),
        "out".to_string(),
        Some("partial@example.com".to_string()),
        Some(0),
        None,
    );
    let mut writer = StatsIo::new(
        PartialThenFailWriter {
            wrote_prefix: false,
        },
        Some(session),
        StatsIoKind::ClientRelay,
    );
    assert!(writer.write_all(b"abcdef").await.is_err());
    assert_eq!(
        registry.get("user>>>partial@example.com>>>traffic>>>downlink", false),
        Ok(6)
    );
}

#[tokio::test]
async fn outbound_system_counter_keeps_partial_bytes_from_failed_write() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            outbound_uplink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "in".to_string(),
        "out".to_string(),
        None,
        None,
        None,
    );
    let mut writer = StatsIo::new(
        PartialThenFailWriter {
            wrote_prefix: false,
        },
        Some(session),
        StatsIoKind::OutboundRelay,
    );
    assert!(writer.write_all(b"abcdef").await.is_err());
    assert_eq!(
        registry.get("outbound>>>out>>>traffic>>>uplink", false),
        Ok(2)
    );
}

#[tokio::test]
async fn inbound_transport_counter_keeps_partial_bytes_from_failed_write() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            inbound_downlink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "logical-in".to_string(),
        String::new(),
        None,
        None,
        None,
    );
    let mut writer = StatsIo::new(
        PartialThenFailWriter {
            wrote_prefix: false,
        },
        Some(session),
        StatsIoKind::InboundTransport,
    );
    assert!(writer.write_all(b"abcdef").await.is_err());
    assert_eq!(
        registry.get("inbound>>>logical-in>>>traffic>>>downlink", false),
        Ok(2)
    );
}

struct BytesThenFailReader {
    failed: bool,
}

impl tokio::io::AsyncRead for BytesThenFailReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.failed {
            return Poll::Ready(Ok(()));
        }
        self.failed = true;
        buf.put_slice(b"part");
        Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "controlled partial read error",
        )))
    }
}

#[tokio::test]
async fn inbound_transport_counter_keeps_bytes_returned_with_read_error() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            inbound_uplink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "physical-in".to_string(),
        String::new(),
        None,
        None,
        None,
    );
    let mut reader = StatsIo::new(
        BytesThenFailReader { failed: false },
        Some(session),
        StatsIoKind::InboundTransport,
    );
    let mut buf = [0; 8];
    assert_eq!(
        tokio::io::AsyncReadExt::read(&mut reader, &mut buf)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        registry.get("inbound>>>physical-in>>>traffic>>>uplink", false),
        Ok(4)
    );
}

#[test]
fn counters_and_online_visibility_start_at_dispatch_boundary() {
    let registry = Arc::new(StatsRegistry::new());
    let policy = PolicyConfig {
        levels: [(
            "0".to_string(),
            PolicyLevel {
                stats_user_uplink: true,
                stats_user_downlink: true,
                stats_user_online: true,
                handshake: None,
                extra: Default::default(),
            },
        )]
        .into_iter()
        .collect(),
        system: None,
        extra: Default::default(),
    };
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy::disabled(),
        Some(&policy),
        "in".to_string(),
        "out".to_string(),
        Some("dispatch@example.com".to_string()),
        Some(0),
        Some("192.0.2.10".parse().expect("source IP")),
    );
    let mut connection = StatsConnection::open(session);

    assert_eq!(
        registry.get("user>>>dispatch@example.com>>>traffic>>>uplink", false),
        Err(crate::stats::registry::GetStatError::NotFound)
    );
    assert!(registry
        .get_online_map(&user_online("dispatch@example.com"))
        .is_none());

    connection.start_dispatch();
    assert_eq!(
        registry.get("user>>>dispatch@example.com>>>traffic>>>uplink", false),
        Ok(0)
    );
    assert_eq!(
        registry
            .get_online_map(&user_online("dispatch@example.com"))
            .expect("online map")
            .count(),
        1
    );
    drop(connection);
    assert_eq!(
        registry
            .get_online_map(&user_online("dispatch@example.com"))
            .expect("registered online map")
            .count(),
        0
    );
}

#[test]
fn online_tracking_formats_ipv6_like_xray_address_string() {
    use std::net::{IpAddr, Ipv6Addr};

    let registry = Arc::new(StatsRegistry::new());
    let mut levels = std::collections::BTreeMap::new();
    levels.insert(
        "0".to_string(),
        PolicyLevel {
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: true,
            handshake: None,
            extra: Default::default(),
        },
    );
    let policy = PolicyConfig {
        levels,
        system: None,
        extra: Default::default(),
    };
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy::disabled(),
        Some(&policy),
        "in".to_string(),
        "out".to_string(),
        Some("ipv6@example.com".to_string()),
        Some(0),
        Some(IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().expect("IPv6"))),
    );
    let guard = session.begin_session().expect("online guard");
    let map = registry
        .get_online_map(&user_online("ipv6@example.com"))
        .expect("map");
    let mut entries = Vec::new();
    map.for_each(|ip, _| {
        entries.push(ip.to_string());
        true
    });
    assert_eq!(entries, ["2001:db8::5"]);
    drop(guard);
}

#[test]
fn empty_user_email_does_not_register_user_counters() {
    let registry = Arc::new(StatsRegistry::new());
    let session = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "in".to_string(),
        "out".to_string(),
        Some(String::new()),
        None,
        None,
    );
    session.begin_session();
    session.record_user_uplink(5);
    session.record_user_downlink(6);
    assert!(registry.query("user>>>", false).is_empty());
}
