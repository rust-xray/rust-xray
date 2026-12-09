use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::vless::inbound::validate_vless_flow_for_command;
use crate::vless::protocol::{build_vless_request_wire, parse_vless_request, VlessCommand};
use crate::vless::udp_framing::{encode_vless_udp_packet, VlessUdpPacketDecoder};
use crate::vless::udp_relay::relay_vless_udp_bidirectional;
use crate::vless::udp_session::VlessUdpRelayOptions;

fn test_relay_options() -> VlessUdpRelayOptions {
    VlessUdpRelayOptions::for_test(Duration::from_millis(50))
}

async fn echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = socket.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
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
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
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
        true,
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
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (_client, server) = tokio::io::duplex(128);
    let oversized = vec![0xA5; crate::vless::udp_framing::VLESS_UDP_MAX_PACKET_LEN];

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_vless_udp_bidirectional(
            server,
            Some(Arc::new(socket)),
            Some("127.0.0.1:9".parse().unwrap()),
            false,
            encode_vless_udp_packet(&oversized).unwrap(),
            None,
            test_relay_options(),
        ),
    )
    .await
    .expect("initial UDP send error");
    assert!(result.is_err(), "the packet exceeds the IPv4 UDP maximum");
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
            outbound_uplink: false,
            outbound_downlink: false,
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
    UdpSocket::bind(relay_addr)
        .await
        .expect("malformed stream releases socket");
    echo_task.abort();
    let _ = echo_task.await;
}
