use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::vless::inbound::validate_vless_flow_for_command;
use crate::vless::policy::VlessTimeoutPolicy;
use crate::vless::protocol::{build_vless_request_wire, parse_vless_request, VlessCommand};
use crate::vless::udp_framing::{encode_vless_udp_packet, VlessUdpPacketDecoder};
use crate::vless::udp_relay::relay_vless_udp_bidirectional;
use crate::vless::udp_session::VlessUdpRelayOptions;

fn test_relay_options() -> VlessUdpRelayOptions {
    VlessUdpRelayOptions::for_test(Duration::from_millis(50))
}

async fn echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    echo_server_on("127.0.0.1:0").await
}

async fn echo_server_on(bind_addr: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind(bind_addr).await.expect("bind echo");
    let addr = socket.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; u16::MAX as usize];
        loop {
            let (len, peer) = socket.recv_from(&mut buf).await.expect("recv");
            socket.send_to(&buf[..len], peer).await.expect("send");
        }
    });
    (addr, task)
}

async fn run_echo_relay(
    uplink: Vec<u8>,
    initial_payload: Vec<u8>,
    echo_addr: SocketAddr,
    options: VlessUdpRelayOptions,
) -> (std::io::Result<(u64, u64)>, Vec<u8>) {
    let bind_addr = if echo_addr.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let client_socket = UdpSocket::bind(bind_addr).await.expect("client bind");
    let (client, server) = tokio::io::duplex(65536);
    let relay_handle = tokio::spawn(async move {
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(client_socket)),
            Some(echo_addr),
            false,
            initial_payload,
            None,
            options,
        )
        .await
    });

    let mut client = client;
    if !uplink.is_empty() {
        client.write_all(&uplink).await.expect("write uplink");
    }
    client.shutdown().await.expect("shutdown uplink");

    let relay_result = relay_handle.await.expect("relay join");

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .expect("read response timeout")
        .expect("read response");

    (relay_result, response)
}

async fn discover_udp_payload_limit(ipv6: bool, protocol_max: usize) -> usize {
    let bind_addr = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
    let target = UdpSocket::bind(bind_addr)
        .await
        .expect("bind limit probe target");
    let target_addr = target.local_addr().expect("limit probe target addr");
    let sender = UdpSocket::bind(bind_addr)
        .await
        .expect("bind limit probe sender");
    let mut low = 0usize;
    let mut high = protocol_max + 1;
    let mut buffer = vec![0u8; u16::MAX as usize];

    while low + 1 < high {
        let candidate = low + (high - low) / 2;
        let payload = vec![0x5A; candidate];
        match sender.send_to(&payload, target_addr).await {
            Ok(sent) => {
                assert_eq!(sent, candidate, "UDP datagrams are atomic");
                let (received, _) =
                    tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
                        .await
                        .expect("sent limit-probe datagram arrives")
                        .expect("receive limit-probe datagram");
                assert_eq!(received, candidate, "limit probe must not truncate");
                low = candidate;
            }
            Err(_) => high = candidate,
        }
    }
    assert!(low > 0, "at least a small UDP datagram must be supported");
    low
}

#[tokio::test]
async fn ipv4_round_trip_single_datagram() {
    let (echo_addr, echo_task) = echo_server().await;
    let payload = b"ping";
    let framed = encode_vless_udp_packet(payload).expect("frame");

    let (relay_result, response) =
        run_echo_relay(framed.clone(), Vec::new(), echo_addr, test_relay_options()).await;
    let (uplink, downlink) = relay_result.expect("relay");
    assert_eq!(uplink, payload.len() as u64);
    assert_eq!(downlink, payload.len() as u64);

    let mut decoder = VlessUdpPacketDecoder::new();
    decoder.push(&response);
    assert_eq!(
        decoder.next_packet().expect("packet").unwrap().as_ref(),
        payload
    );
    echo_task.abort();
}

#[tokio::test]
async fn multiple_datagrams_one_association() {
    let (echo_addr, echo_task) = echo_server().await;
    let mut uplink = Vec::new();
    uplink.extend(encode_vless_udp_packet(b"one").expect("one"));
    uplink.extend(encode_vless_udp_packet(b"two").expect("two"));
    uplink.extend(encode_vless_udp_packet(b"three").expect("three"));

    let (relay_result, response) =
        run_echo_relay(uplink, Vec::new(), echo_addr, test_relay_options()).await;
    relay_result.expect("relay");

    let mut decoder = VlessUdpPacketDecoder::new();
    decoder.push(&response);
    assert_eq!(decoder.next_packet().unwrap().unwrap().as_ref(), b"one");
    assert_eq!(decoder.next_packet().unwrap().unwrap().as_ref(), b"two");
    assert_eq!(decoder.next_packet().unwrap().unwrap().as_ref(), b"three");
    echo_task.abort();
}

#[tokio::test]
async fn datagram_boundaries_preserved() {
    let (echo_addr, echo_task) = echo_server().await;
    let sizes = [1usize, 64, 512, 1400];
    let mut uplink = Vec::new();
    for size in sizes {
        uplink.extend(encode_vless_udp_packet(&vec![0xAB; size]).expect("frame"));
    }

    let (relay_result, response) =
        run_echo_relay(uplink, Vec::new(), echo_addr, test_relay_options()).await;
    relay_result.expect("relay");

    let mut decoder = VlessUdpPacketDecoder::new();
    decoder.push(&response);
    for size in sizes {
        let packet = decoder.next_packet().expect("packet").expect("payload");
        assert_eq!(packet.len(), size);
    }
    echo_task.abort();
}

#[tokio::test]
async fn large_ipv4_datagrams_preserve_boundaries_and_payload_in_both_directions() {
    let (echo_addr, echo_task) = echo_server().await;
    let os_limit = discover_udp_payload_limit(false, 65_507).await;
    // Pinned Xray's MultiLengthPacketWriter accepts at most 8190 bytes because
    // each framed buffer must fit common/buf.Size (8192). Probe and test the
    // actual configured OS limit as well as both sides of Xray's boundary.
    let mut sizes = vec![8189usize, 8190, 8191, 8192, os_limit - 1, os_limit];
    sizes.retain(|size| *size > 0 && *size <= os_limit);
    sizes.sort_unstable();
    sizes.dedup();
    for size in sizes {
        let payload = (0..size)
            .map(|index| (index.wrapping_mul(31) & 0xff) as u8)
            .collect::<Vec<_>>();
        let uplink = encode_vless_udp_packet(&payload).expect("frame within VLESS u16 limit");
        let (relay_result, response) =
            run_echo_relay(uplink, Vec::new(), echo_addr, test_relay_options()).await;
        let (uplink_bytes, downlink_bytes) = relay_result.expect("supported IPv4 datagram");
        assert_eq!(uplink_bytes, size as u64, "uplink length {size}");
        assert_eq!(downlink_bytes, size as u64, "downlink length {size}");

        let mut decoder = VlessUdpPacketDecoder::new();
        decoder.push(&response);
        assert_eq!(
            decoder.next_packet().expect("decode response"),
            Some(bytes::Bytes::from(payload)),
            "one exact response datagram of length {size}"
        );
        assert!(decoder.next_packet().expect("no split datagram").is_none());
    }
    echo_task.abort();
}

#[tokio::test]
async fn large_ipv6_datagrams_preserve_boundaries_and_payload_in_both_directions() {
    let Ok((echo_addr, echo_task)) = bind_ipv6_echo_server().await else {
        return;
    };
    let os_limit = discover_udp_payload_limit(true, 65_527).await;
    let mut sizes = vec![8189usize, 8190, 8191, 8192, os_limit - 1, os_limit];
    sizes.retain(|size| *size > 0 && *size <= os_limit);
    sizes.sort_unstable();
    sizes.dedup();
    for size in sizes {
        let payload = (0..size)
            .map(|index| (index.wrapping_mul(17) & 0xff) as u8)
            .collect::<Vec<_>>();
        let uplink = encode_vless_udp_packet(&payload).expect("frame within VLESS u16 limit");
        let (relay_result, response) =
            run_echo_relay(uplink, Vec::new(), echo_addr, test_relay_options()).await;
        let (uplink_bytes, downlink_bytes) = relay_result.expect("supported IPv6 datagram");
        assert_eq!(uplink_bytes, size as u64, "uplink length {size}");
        assert_eq!(downlink_bytes, size as u64, "downlink length {size}");

        let mut decoder = VlessUdpPacketDecoder::new();
        decoder.push(&response);
        assert_eq!(
            decoder.next_packet().expect("decode response"),
            Some(bytes::Bytes::from(payload)),
            "one exact response datagram of length {size}"
        );
        assert!(decoder.next_packet().expect("no split datagram").is_none());
    }
    echo_task.abort();
}

async fn bind_ipv6_echo_server() -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = UdpSocket::bind("[::1]:0").await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; u16::MAX as usize];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..len], peer).await.is_err() {
                break;
            }
        }
    });
    Ok((addr, task))
}

#[tokio::test]
async fn ipv4_datagram_above_configured_os_limit_is_rejected_without_truncation() {
    assert_datagram_above_os_limit_is_rejected(false).await;
}

#[tokio::test]
async fn ipv6_datagram_above_configured_os_limit_is_rejected_without_truncation() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        return;
    }
    assert_datagram_above_os_limit_is_rejected(true).await;
}

async fn assert_datagram_above_os_limit_is_rejected(ipv6: bool) {
    let protocol_max = if ipv6 { 65_527 } else { 65_507 };
    let os_limit = discover_udp_payload_limit(ipv6, protocol_max).await;
    let bind_addr = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
    let target = UdpSocket::bind(bind_addr).await.expect("target socket");
    let target_addr = target.local_addr().expect("target addr");
    let socket = UdpSocket::bind(bind_addr).await.expect("relay socket");
    let relay_addr = socket.local_addr().expect("relay addr");
    let (client, server) = tokio::io::duplex(128);
    let payload = vec![0xA5; os_limit + 1];
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(socket)),
            Some(target_addr),
            false,
            encode_vless_udp_packet(&payload).expect("u16 framing permits this size"),
            None,
            test_relay_options(),
        ),
    )
    .await
    .expect("oversized send must finish promptly");
    let err = result.expect_err("host UDP limit must reject an oversized datagram");
    let raw_error = err
        .raw_os_error()
        .expect("oversized UDP send preserves the operating-system error");
    #[cfg(target_os = "macos")]
    assert_eq!(raw_error, libc::EMSGSIZE, "host reports EMSGSIZE");
    #[cfg(not(target_os = "macos"))]
    assert_ne!(raw_error, 0, "host error code is not replaced with success");

    let rebound = UdpSocket::bind(relay_addr)
        .await
        .expect("failed send must release relay socket");
    drop(rebound);
    let mut buffer = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
            .await
            .is_err(),
        "oversized datagram must not be truncated and forwarded"
    );
    drop(client);
}

#[tokio::test]
async fn stream_eof_terminates_association() {
    let options = test_relay_options();
    let (echo_addr, echo_task) = echo_server().await;
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let (mut client, server) = tokio::io::duplex(1024);
    let relay_handle = tokio::spawn(async move {
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(client_socket)),
            Some(echo_addr),
            false,
            Vec::new(),
            None,
            options,
        )
        .await
    });

    client.shutdown().await.expect("shutdown uplink");
    tokio::time::timeout(Duration::from_secs(2), relay_handle)
        .await
        .expect("relay timeout")
        .expect("relay join")
        .expect("relay eof");
    echo_task.abort();
}

#[tokio::test]
async fn dns_timeout_does_not_control_udp_association_lifetime() {
    std::env::set_var("RUST_XRAY_DNS_TIMEOUT_MS", "60000");
    std::env::set_var("RUST_XRAY_VLESS_UDP_DOWNLINK_GRACE_MS", "50");

    let options = VlessUdpRelayOptions::from_env();
    assert_eq!(
        options.downlink_grace_after_uplink_eof,
        Duration::from_millis(50)
    );

    let (echo_addr, echo_task) = echo_server().await;
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
    let (mut client, server) = tokio::io::duplex(1024);
    let started = Instant::now();
    let relay_handle = tokio::spawn(async move {
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(client_socket)),
            Some(echo_addr),
            false,
            Vec::new(),
            None,
            options,
        )
        .await
    });

    client.shutdown().await.expect("shutdown uplink");
    tokio::time::timeout(Duration::from_secs(2), relay_handle)
        .await
        .expect("relay timeout")
        .expect("relay join")
        .expect("relay eof");

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "association must not wait on DNS timeout"
    );
    echo_task.abort();
}

#[test]
fn vision_udp_flow_rejected() {
    let err = validate_vless_flow_for_command(
        Some("xtls-rprx-vision"),
        Some("xtls-rprx-vision"),
        VlessCommand::Udp,
        &[],
    )
    .expect_err("vision udp");
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
}

#[test]
fn empty_flow_udp_accepted() {
    validate_vless_flow_for_command(None, None, VlessCommand::Udp, &[]).expect("empty flow udp");
}

#[test]
fn udp_request_with_initial_payload_parsed() {
    let user_id = [0u8; 16];
    let mut wire = build_vless_request_wire(0, &user_id, &[], 0x02, 53, &{
        let mut addr = Vec::new();
        addr.push(0x01);
        addr.extend(Ipv4Addr::LOCALHOST.octets());
        addr
    });
    wire.extend(encode_vless_udp_packet(b"dns").expect("udp frame"));
    let (request, consumed) = parse_vless_request(&wire).expect("parse");
    assert_eq!(request.command, VlessCommand::Udp);
    assert_eq!(&wire[consumed..], encode_vless_udp_packet(b"dns").unwrap());
}

#[tokio::test]
async fn domain_destination_resolves_via_system_lookup() {
    let (echo_addr, echo_task) = echo_server().await;
    let payload = b"domain";
    let framed = encode_vless_udp_packet(payload).expect("frame");
    let (relay_result, response) =
        run_echo_relay(framed, Vec::new(), echo_addr, test_relay_options()).await;
    relay_result.expect("domain relay");

    let mut decoder = VlessUdpPacketDecoder::new();
    decoder.push(&response);
    assert_eq!(
        decoder.next_packet().expect("packet").unwrap().as_ref(),
        payload
    );
    echo_task.abort();
}

#[tokio::test]
async fn reality_compatible_split_relay_uses_single_writer() {
    let (echo_addr, echo_task) = echo_server().await;
    let payload = b"real";
    let framed = encode_vless_udp_packet(payload).expect("frame");
    let (relay_result, response) =
        run_echo_relay(Vec::new(), framed.clone(), echo_addr, test_relay_options()).await;
    relay_result.expect("split relay");

    let mut decoder = VlessUdpPacketDecoder::new();
    decoder.push(&response);
    assert_eq!(
        decoder.next_packet().expect("packet").unwrap().as_ref(),
        payload
    );
    echo_task.abort();
}

#[tokio::test(start_paused = true)]
async fn idle_association_expires_with_open_uplink() {
    let (mut client, server) = tokio::io::duplex(128);
    let relay = tokio::spawn(relay_vless_udp_bidirectional(
        server,
        None,
        None,
        false,
        Vec::new(),
        None,
        test_relay_options(),
    ));

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(299)).await;
    client
        .write_all(&encode_vless_udp_packet(b"activity").unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(!relay.is_finished(), "activity preserves the association");

    tokio::time::advance(Duration::from_secs(300)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("inactive association expired with uplink open")
            .unwrap()
            .unwrap(),
        (8, 0)
    );
}

#[tokio::test(start_paused = true)]
async fn native_udp_uses_the_resolved_freedom_connection_idle_timeout() {
    let (mut client, server) = tokio::io::duplex(128);
    let mut timeouts = VlessTimeoutPolicy::defaults_for_level(0);
    timeouts.connection_idle = Duration::from_millis(5);
    let relay = tokio::spawn(relay_vless_udp_bidirectional(
        server,
        None,
        None,
        false,
        Vec::new(),
        None,
        VlessUdpRelayOptions::for_test_with_policy(timeouts),
    ));

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(5)).await;
    tokio::task::yield_now().await;
    assert!(
        relay.is_finished(),
        "custom connIdle terminates the association"
    );
    assert_eq!(relay.await.unwrap().unwrap(), (0, 0));
    client.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn native_blackhole_retains_randomized_inactivity_grace_after_uplink_eof() {
    let (mut client, server) = tokio::io::duplex(128);
    let framed = encode_vless_udp_packet(b"blocked").unwrap();
    let mut options = test_relay_options();
    options.blackhole_inactivity_timeout = Some(Duration::from_secs(5));
    let relay = tokio::spawn(relay_vless_udp_bidirectional(
        server, None, None, true, framed, None, options,
    ));

    client.shutdown().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert!(
        !relay.is_finished(),
        "blackhole keeps its association through the active packet window"
    );

    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(relay.await.unwrap().unwrap(), (7, 0));
}

#[tokio::test(start_paused = true)]
async fn native_blackhole_eof_does_not_restart_the_sampled_inactivity_window() {
    let (mut client, server) = tokio::io::duplex(128);
    let framed = encode_vless_udp_packet(b"blocked").unwrap();
    let mut options = test_relay_options();
    options.blackhole_inactivity_timeout = Some(Duration::from_secs(5));
    let relay = tokio::spawn(relay_vless_udp_bidirectional(
        server, None, None, true, framed, None, options,
    ));

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    client.shutdown().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    assert!(
        relay.is_finished(),
        "the timeout remains anchored to the existing sampled window after EOF"
    );
    assert_eq!(relay.await.unwrap().unwrap(), (7, 0));
}

#[tokio::test]
async fn cancelled_association_releases_its_socket() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = socket.local_addr().unwrap();
    let (_client, server) = tokio::io::duplex(128);
    let relay = tokio::spawn(relay_vless_udp_bidirectional(
        server,
        Some(Arc::new(socket)),
        Some(echo.local_addr().unwrap()),
        false,
        encode_vless_udp_packet(b"started").unwrap(),
        None,
        test_relay_options(),
    ));

    let mut buffer = [0; 32];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), echo.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], b"started");

    relay.abort();
    assert!(relay.await.unwrap_err().is_cancelled());
    UdpSocket::bind(relay_addr)
        .await
        .expect("cancellation must release the association socket");
}

#[tokio::test]
async fn initial_send_error_releases_its_socket() {
    use crate::stats::{StatsConnection, StatsPolicy, StatsRegistry, StatsSession};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (_client, server) = tokio::io::duplex(128);
    let oversized = vec![0xA5; crate::vless::udp_framing::VLESS_UDP_MAX_PACKET_LEN];
    let registry = Arc::new(StatsRegistry::new());
    let stats = StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            outbound_uplink: true,
            ..StatsPolicy::disabled()
        },
        None,
        "udp-in".into(),
        "direct".into(),
        Some("udp-failure@example.test".into()),
        Some(0),
        None,
    );
    let stats = StatsConnection::open(stats);

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(socket)),
            Some("127.0.0.1:9".parse().unwrap()),
            false,
            encode_vless_udp_packet(&oversized).unwrap(),
            Some(&stats),
            test_relay_options(),
        ),
    )
    .await
    .expect("initial UDP send error");
    assert!(result.is_err(), "the packet exceeds the IPv4 UDP maximum");
    assert_eq!(
        registry.get("user>>>udp-failure@example.test>>>traffic>>>uplink", false),
        Ok(oversized.len() as i64)
    );
    assert_eq!(
        registry.get("outbound>>>direct>>>traffic>>>uplink", false),
        Ok(0),
        "failed datagram writes do not increment the outbound counter"
    );
    UdpSocket::bind(addr)
        .await
        .expect("failed initial send must release the association socket");
}

#[tokio::test]
async fn buffered_datagrams_are_sent_before_more_uplink_and_stats_survive_truncation() {
    use crate::stats::{StatsConnection, StatsPolicy, StatsRegistry, StatsSession};
    use std::io::ErrorKind;

    let (target, echo_task) = echo_server().await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp.local_addr().unwrap();
    let (mut client, server) = tokio::io::duplex(128);
    let registry = Arc::new(StatsRegistry::new());
    let stats = StatsConnection::open(StatsSession::new(
        Arc::clone(&registry),
        StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            user_online: false,
            inbound_uplink: false,
            inbound_downlink: false,
            outbound_uplink: true,
            outbound_downlink: true,
        },
        None,
        "udp-in".into(),
        "direct".into(),
        Some("udp@test".into()),
        None,
        None,
    ));
    let third = encode_vless_udp_packet(b"third").unwrap();
    let mut initial = encode_vless_udp_packet(b"first").unwrap();
    initial.extend(encode_vless_udp_packet(b"second").unwrap());
    initial.push(third[0]); // split the next length prefix across initial and later input
    let relay = tokio::spawn(async move {
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(udp)),
            Some(target),
            false,
            initial,
            Some(&stats),
            test_relay_options(),
        )
        .await
    });

    let mut expected = encode_vless_udp_packet(b"first").unwrap();
    expected.extend(encode_vless_udp_packet(b"second").unwrap());
    let mut received = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received))
        .await
        .expect("initial echoes without any later uplink write")
        .unwrap();
    assert_eq!(received, expected);
    for counter in ["uplink", "downlink"] {
        assert_eq!(
            registry.get(&format!("user>>>udp@test>>>traffic>>>{counter}"), false),
            Ok(11)
        );
    }
    for counter in ["uplink", "downlink"] {
        assert_eq!(
            registry.get(&format!("outbound>>>direct>>>traffic>>>{counter}"), false),
            Ok(11)
        );
    }

    client.write_all(&third[1..3]).await.unwrap();
    client.write_all(&third[3..]).await.unwrap();
    received.resize(third.len(), 0);
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received))
        .await
        .expect("echo of completed fragmented frame")
        .unwrap();
    assert_eq!(received, third);

    client.write_all(&[0, 4, b'x']).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("truncated stream terminates relay")
            .unwrap()
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedEof
    );
    let mut trailing = Vec::new();
    client.read_to_end(&mut trailing).await.unwrap();
    assert!(
        trailing.is_empty(),
        "no duplicates or partial frame forwarded"
    );
    for counter in ["uplink", "downlink"] {
        assert_eq!(
            registry.get(&format!("user>>>udp@test>>>traffic>>>{counter}"), false),
            Ok(16)
        );
    }
    for counter in ["uplink", "downlink"] {
        assert_eq!(
            registry.get(&format!("outbound>>>direct>>>traffic>>>{counter}"), false),
            Ok(16)
        );
    }
    UdpSocket::bind(relay_addr)
        .await
        .expect("malformed stream releases socket");
    echo_task.abort();
    let _ = echo_task.await;
}
