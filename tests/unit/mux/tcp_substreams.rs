use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, DuplexStream, ReadBuf};
use tokio::net::TcpListener;

use super::*;
use crate::mux::encoder::encode_mux_end_with_error;
use crate::mux::frame::{MuxDestination, MuxNetwork, MuxOption, MuxStatus};
use crate::routing::RoutedProxyStream;
use crate::vless::protocol::VlessDestination;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn data_frame(id: u16, payload: &'static [u8]) -> MuxFrame {
    MuxFrame {
        mux_id: id,
        status: MuxStatus::Keep,
        option: MuxOption { has_data: true },
        command: MuxCommand::Data {
            payload: Bytes::from_static(payload),
        },
    }
}

fn install_duplex_child(active: &mut MuxTcpSubstreams, mux_id: u16, stream: DuplexStream) -> u64 {
    let stream: RoutedProxyStream = Box::new(stream);
    let stream = crate::stats::StatsIo::new(stream, None, crate::stats::StatsIoKind::OutboundRelay);
    let (reader, writer) = tokio::io::split(stream);
    let generation = active.next_generation();
    let activity = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_task = spawn_tcp_downlink_reader(
        mux_id,
        generation,
        reader,
        active.downlink_tx.clone(),
        Arc::clone(&activity),
        None,
    );
    active.streams.insert(
        mux_id,
        MuxTcpEntry {
            writer,
            generation,
            reader_task,
            idle_task: None,
            activity,
            stats: None,
        },
    );
    generation
}

#[test]
fn keep_with_data_for_unknown_session_returns_end_but_empty_keep_does_not() {
    block_on(async {
        let (downlink_tx, _downlink_rx) = MuxTcpSubstreams::downlink_channel();
        let mut active = MuxTcpSubstreams::new(downlink_tx);

        let actions = handle_mux_tcp_command(&mut active, data_frame(41, b"payload"), None)
            .await
            .expect("unknown Keep is handled locally");
        assert_eq!(actions.frames, vec![encode_mux_end(41)]);

        let actions = handle_mux_tcp_command(
            &mut active,
            MuxFrame {
                mux_id: 42,
                status: MuxStatus::Keep,
                option: MuxOption { has_data: false },
                command: MuxCommand::Data {
                    payload: Bytes::new(),
                },
            },
            None,
        )
        .await
        .expect("empty unknown Keep is ignored");
        assert!(actions.frames.is_empty());
    });
}

#[test]
fn end_payload_is_discarded_and_active_child_gets_end_response() {
    block_on(async {
        let (downlink_tx, _downlink_rx) = MuxTcpSubstreams::downlink_channel();
        let mut active = MuxTcpSubstreams::new(downlink_tx);
        let (stream, mut peer) = tokio::io::duplex(128);
        install_duplex_child(&mut active, 43, stream);

        let actions = handle_mux_tcp_command(
            &mut active,
            MuxFrame {
                mux_id: 43,
                status: MuxStatus::End,
                option: MuxOption { has_data: true },
                command: MuxCommand::Close {
                    payload: Bytes::from_static(b"must-not-be-forwarded"),
                },
            },
            None,
        )
        .await
        .expect("End closes only its child");

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut received))
            .await
            .expect("child write side closes")
            .expect("read child stream");
        assert!(
            received.is_empty(),
            "End payload reached outbound: {received:?}"
        );
        assert!(!active.contains(43));
        assert_eq!(actions.frames, vec![encode_mux_end(43)]);
    });
}

#[test]
fn failed_initial_payload_write_returns_end_without_registering_child() {
    block_on(async {
        let (downlink_tx, _downlink_rx) = MuxTcpSubstreams::downlink_channel();
        let mut active = MuxTcpSubstreams::new(downlink_tx);
        let (stream, peer) = tokio::io::duplex(128);
        drop(peer);

        let actions = open_tcp_child(
            &mut active,
            48,
            Box::new(stream),
            Bytes::from_static(b"initial"),
            None,
            None,
        )
        .await;

        assert_eq!(actions.frames, vec![encode_mux_end(48)]);
        assert!(!active.contains(48));
    });
}

#[test]
fn failed_child_write_closes_only_that_child_and_keeps_sibling_usable() {
    block_on(async {
        let (downlink_tx, _downlink_rx) = MuxTcpSubstreams::downlink_channel();
        let mut active = MuxTcpSubstreams::new(downlink_tx);
        let (failed_stream, failed_peer) = tokio::io::duplex(128);
        install_duplex_child(&mut active, 44, failed_stream);
        let (sibling_stream, mut sibling_peer) = tokio::io::duplex(128);
        install_duplex_child(&mut active, 45, sibling_stream);
        drop(failed_peer);

        let actions = handle_mux_tcp_command(&mut active, data_frame(44, b"fails"), None)
            .await
            .expect("a child write failure must not end the parent");
        assert_eq!(actions.frames, vec![encode_mux_end(44)]);
        assert!(!active.contains(44));
        assert!(active.contains(45));

        let actions = handle_mux_tcp_command(&mut active, data_frame(45, b"still-live"), None)
            .await
            .expect("sibling remains usable");
        assert!(actions.frames.is_empty());
        let mut received = [0; 10];
        tokio::time::timeout(
            Duration::from_secs(1),
            sibling_peer.read_exact(&mut received),
        )
        .await
        .expect("sibling payload arrives")
        .expect("read sibling payload");
        assert_eq!(&received, b"still-live");
    });
}

struct FailingReader;

impl AsyncRead for FailingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            ErrorKind::ConnectionReset,
            "test reset",
        )))
    }
}

struct CountingReader {
    next: u8,
    polls: Arc<AtomicUsize>,
}

impl AsyncRead for CountingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.next > 2 {
            return Poll::Ready(Ok(()));
        }
        let byte = self.next;
        self.next += 1;
        self.polls.fetch_add(1, Ordering::SeqCst);
        buf.put_slice(&[byte]);
        Poll::Ready(Ok(()))
    }
}

#[test]
fn tcp_downlink_queue_applies_backpressure_without_losing_chunks() {
    block_on(async {
        let polls = Arc::new(AtomicUsize::new(0));
        let reader = CountingReader {
            next: 0,
            polls: Arc::clone(&polls),
        };
        let (downlink_tx, mut downlink_rx) = tokio::sync::mpsc::channel(1);
        let reader_task = spawn_tcp_downlink_reader(
            49,
            9,
            reader,
            downlink_tx,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            None,
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while polls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader reaches full one-event queue");
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert!(!reader_task.is_finished(), "reader waits for queue space");

        for expected in [0, 1, 2] {
            let event = tokio::time::timeout(Duration::from_secs(1), downlink_rx.recv())
                .await
                .expect("downlink event arrives")
                .expect("downlink channel remains open");
            assert_eq!(event.0, 49);
            assert_eq!(event.1, 9);
            assert_eq!(event.2, TcpDownlinkEvent::Data(Bytes::from(vec![expected])));
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), downlink_rx.recv())
                .await
                .expect("EOF event arrives")
                .expect("downlink channel remains open")
                .2,
            TcpDownlinkEvent::Eof
        );
        reader_task.await.expect("reader task joins");
    });
}

#[test]
fn outbound_read_error_emits_terminal_event_for_child_cleanup() {
    block_on(async {
        let (downlink_tx, mut downlink_rx) = tokio::sync::mpsc::channel(1);
        let reader_task = spawn_tcp_downlink_reader(
            46,
            7,
            FailingReader,
            downlink_tx,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            None,
        );
        reader_task.await.expect("reader task joins");

        assert_eq!(
            downlink_rx.try_recv().expect("terminal child event"),
            (46, 7, TcpDownlinkEvent::Error)
        );
    });
}

#[tokio::test]
async fn mux_tcp_child_accounts_selected_outbound_and_user_while_parent_is_open() {
    let registry = Arc::new(crate::stats::StatsRegistry::new());
    let stats = crate::stats::StatsSession::new(
        Arc::clone(&registry),
        crate::stats::StatsPolicy {
            user_uplink: true,
            user_downlink: true,
            outbound_uplink: true,
            outbound_downlink: true,
            ..crate::stats::StatsPolicy::disabled()
        },
        None,
        "mux-in".into(),
        "default-out".into(),
        Some("mux@example.com".into()),
        None,
        None,
    )
    .with_outbound_tag("child-route");
    let (downlink_tx, mut downlink_rx) = MuxTcpSubstreams::downlink_channel();
    let mut active = MuxTcpSubstreams::new(downlink_tx);
    let (stream, mut target) = tokio::io::duplex(128);
    let actions = open_tcp_child(
        &mut active,
        53,
        Box::new(stream),
        Bytes::from_static(b"init"),
        None,
        Some(stats),
    )
    .await;
    assert!(actions.frames.is_empty());
    let mut initial = [0; 4];
    target
        .read_exact(&mut initial)
        .await
        .expect("initial child payload");
    assert_eq!(
        registry.get("user>>>mux@example.com>>>traffic>>>uplink", false),
        Ok(4)
    );
    assert_eq!(
        registry.get("outbound>>>child-route>>>traffic>>>uplink", false),
        Ok(4)
    );
    assert_eq!(
        registry.get("outbound>>>default-out>>>traffic>>>uplink", false),
        Ok(0)
    );

    target.write_all(b"down").await.expect("child downlink");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), downlink_rx.recv())
            .await
            .expect("downlink event")
            .expect("event")
            .2,
        TcpDownlinkEvent::Data(Bytes::from_static(b"down"))
    );
    assert_eq!(
        registry.get("user>>>mux@example.com>>>traffic>>>downlink", false),
        Ok(4)
    );
    assert_eq!(
        registry.get("outbound>>>child-route>>>traffic>>>downlink", false),
        Ok(4)
    );

    let actions = handle_mux_tcp_command(&mut active, data_frame(53, b"up"), None)
        .await
        .expect("mux child uplink");
    assert!(actions.frames.is_empty());
    let mut uplink = [0; 2];
    target.read_exact(&mut uplink).await.expect("child uplink");
    assert_eq!(
        registry.get("user>>>mux@example.com>>>traffic>>>uplink", false),
        Ok(6)
    );
    assert_eq!(
        registry.get("outbound>>>child-route>>>traffic>>>uplink", false),
        Ok(6)
    );
}

#[tokio::test(start_paused = true)]
async fn mux_tcp_child_uses_resolved_freedom_idle_timeout() {
    let (downlink_tx, mut downlink_rx) = MuxTcpSubstreams::downlink_channel();
    let mut active = MuxTcpSubstreams::new(downlink_tx);
    let (stream, _peer) = tokio::io::duplex(128);
    let actions = open_tcp_child(
        &mut active,
        52,
        Box::new(stream),
        Bytes::new(),
        Some(Duration::from_millis(5)),
        None,
    )
    .await;
    assert!(actions.frames.is_empty());

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        downlink_rx.try_recv().expect("idle child timeout event"),
        (
            52,
            active.streams.get(&52).unwrap().generation,
            TcpDownlinkEvent::Error
        )
    );
    active.remove(52);
    assert!(!active.contains(52));
}

#[test]
fn outbound_read_error_end_sets_xray_error_option() {
    assert_eq!(
        encode_mux_end_with_error(0x1234),
        [0, 4, 0x12, 0x34, MuxStatus::End.as_wire(), 0x02]
    );
}

#[test]
fn failed_outbound_connect_registers_no_child() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port");
        let port = listener.local_addr().expect("port").port();
        drop(listener);

        let (downlink_tx, _downlink_rx) = MuxTcpSubstreams::downlink_channel();
        let mut active = MuxTcpSubstreams::new(downlink_tx);
        let destination = MuxDestination {
            network: MuxNetwork::Tcp,
            destination: VlessDestination::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        };
        let result = handle_mux_tcp_command(
            &mut active,
            MuxFrame {
                mux_id: 47,
                status: MuxStatus::New,
                option: MuxOption { has_data: false },
                command: MuxCommand::Tcp {
                    destination,
                    initial_payload: Bytes::new(),
                },
            },
            None,
        )
        .await;

        assert!(result.is_err(), "connection refusal remains a parent error");
        assert!(!active.contains(47), "failed dial created no child");
    });
}
