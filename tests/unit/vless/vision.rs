use super::*;

#[test]
fn request_addons_match_upstream_protobuf_semantics() {
    assert_eq!(decode_vless_request_addons(&[]).unwrap().flow, "");
    assert_eq!(
        decode_vless_request_addons(&[0x0a, 4, b't', b'e', b's', b't'])
            .unwrap()
            .flow,
        "test"
    );
    // Seed is known field 2; field 3 is unknown and uses a valid varint wire type.
    let decoded = decode_vless_request_addons(&[0x12, 2, 0xaa, 0xbb, 0x18, 1]).unwrap();
    assert_eq!(decoded.flow, "");
    assert_eq!(decoded.seed, [0xaa, 0xbb]);
    assert_eq!(
        decode_vless_request_addons(&[0x0a, 1, b'a', 0x0a, 1, b'b'])
            .unwrap()
            .flow,
        "b"
    );
}

#[test]
fn request_addons_reject_malformed_protobuf() {
    for malformed in [
        &[0x80][..],          // truncated tag varint
        &[0x0a, 3, b'a'][..], // truncated length-delimited value
        &[0x08, 1][..],       // Flow with incorrect wire type
        &[0x00][..],          // invalid field number
        &[0x0a, 1, 0xff][..], // invalid UTF-8 string
    ] {
        assert_eq!(
            decode_vless_request_addons(malformed).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData,
            "accepted malformed addons {malformed:02x?}"
        );
    }
}

#[path = "vision_forced_partial.rs"]
mod forced_partial;

pub(crate) const USER_UUID: [u8; 16] = [0x11; 16];

#[test]
fn vision_padding_roundtrip_single_block() {
    let content = b"hello-vision-payload";
    let framed = wrap_vision_uplink_block(&USER_UUID, content);
    let mut state = TrafficState::new(USER_UUID);
    let plain = state.unpad_uplink_chunk(&framed).unwrap();
    assert_eq!(plain, content);
    assert!(!state.inbound.within_padding_buffers);
}

#[test]
fn vision_padding_roundtrip_multiple_blocks() {
    let mut state = TrafficState::new(USER_UUID);
    let mut write_once = Some(USER_UUID);
    let first = xtls_padding(
        b"part-one",
        COMMAND_PADDING_CONTINUE,
        &mut write_once,
        false,
        UPSTREAM_DEFAULT_TESTSEED,
    );
    let second = xtls_padding(
        b"part-two",
        COMMAND_PADDING_END,
        &mut None,
        false,
        UPSTREAM_DEFAULT_TESTSEED,
    );

    let out1 = state.unpad_uplink_chunk(&first).unwrap();
    assert_eq!(out1, b"part-one");
    assert!(state.inbound.within_padding_buffers);
    let out2 = state.unpad_uplink_chunk(&second).unwrap();
    assert_eq!(out2, b"part-two");
    assert!(!state.inbound.within_padding_buffers);
}

#[test]
fn unpad_inbound_test_shape_roundtrip() {
    let user_id = [0x11; 16];
    let tls_client_hello = [0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x02];
    let framed = wrap_vision_uplink_block(&user_id, &tls_client_hello);
    let mut state = TrafficState::new(user_id);
    assert_eq!(
        state.unpad_uplink_chunk(&framed).unwrap(),
        tls_client_hello.to_vec()
    );
}

#[test]
fn vision_unpadding_fragmented_frame() {
    let mut write_once = Some(USER_UUID);
    let framed = xtls_padding(
        b"fragment-me",
        COMMAND_PADDING_END,
        &mut write_once,
        false,
        UPSTREAM_DEFAULT_TESTSEED,
    );
    let mut state = TrafficState::new(USER_UUID);
    let split = 10;
    let part1 = state.unpad_uplink_chunk(&framed[..split]).unwrap();
    assert!(part1.is_empty());
    let part2 = state.unpad_uplink_chunk(&framed[split..]).unwrap();
    assert_eq!(part2, b"fragment-me");
}

#[test]
fn vision_unpadding_direct_command() {
    let mut framed = Vec::new();
    framed.extend_from_slice(&USER_UUID);
    framed.push(COMMAND_PADDING_DIRECT);
    framed.extend_from_slice(&(4u16).to_be_bytes());
    framed.extend_from_slice(&0u16.to_be_bytes());
    framed.extend_from_slice(b"tail");

    let mut state = TrafficState::new(USER_UUID);
    let plain = state.unpad_uplink_chunk(&framed).unwrap();
    assert_eq!(plain, b"tail");
    assert!(!state.inbound.within_padding_buffers);
    assert!(state.inbound.direct_copy);
}

#[test]
fn vision_unpadding_direct_command_sets_signal() {
    let mut framed = Vec::new();
    framed.extend_from_slice(&USER_UUID);
    framed.push(COMMAND_PADDING_DIRECT);
    framed.extend_from_slice(&(4u16).to_be_bytes());
    framed.extend_from_slice(&0u16.to_be_bytes());
    framed.extend_from_slice(b"tail");

    let mut state = TrafficState::new(USER_UUID);
    let (plain, signal) = state.unpad_uplink_chunk_with_signal(&framed).unwrap();
    assert_eq!(plain, b"tail");
    assert_eq!(signal, Some(VisionDirectStarted));
}

#[test]
fn vision_downlink_sends_direct_when_xtls_enabled() {
    let mut state = TrafficState::new(USER_UUID);
    state.enable_xtls = true;
    state.is_tls = true;
    state.is_tls12_or_above = true;
    let tls_app = [0x17, 0x03, 0x03, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
    let padded = state.pad_downlink_chunk(&tls_app, &mut Some(USER_UUID));
    assert!(padded.starts_with(&USER_UUID));
    assert_eq!(padded[16], COMMAND_PADDING_DIRECT);
    assert!(state.inbound.downlink_writer_direct_pending);
    assert!(!state.inbound.is_padding);
}

#[test]
fn vision_downlink_keeps_padding_after_uplink_direct() {
    let mut state = TrafficState::new(USER_UUID);
    state.inbound.direct_copy = true;
    state.inbound.is_padding = true;
    let padded = state.pad_downlink_chunk(b"still-padded", &mut Some(USER_UUID));
    assert_ne!(padded, b"still-padded");
    assert!(state.inbound.is_padding);
}

#[test]
fn vision_reject_udp_is_inbound_validation() {
    use crate::vless::protocol::VlessCommand;

    let err = crate::vless::inbound::validate_vless_flow_for_command(
        Some(FLOW_XTLS_RPRX_VISION),
        Some(FLOW_XTLS_RPRX_VISION),
        VlessCommand::Udp,
        &[],
    )
    .unwrap_err();
    assert!(err.to_string().contains("UDP"));
}

#[test]
fn account_requires_vision_rejects_empty_flow() {
    use crate::vless::protocol::VlessCommand;

    let err = crate::vless::inbound::validate_vless_flow_for_command(
        None,
        Some(FLOW_XTLS_RPRX_VISION),
        VlessCommand::Tcp,
        &[],
    )
    .unwrap_err();
    assert!(err.to_string().contains("empty"));
}

#[test]
fn parse_vision_flow_from_protobuf_addons() {
    let addons = encode_vision_flow_addons_protobuf();
    assert_eq!(
        parse_vless_request_flow(&addons).as_deref(),
        Some(FLOW_XTLS_RPRX_VISION)
    );
}

#[tokio::test]
async fn vision_relay_reader_enables_tls_direct_relay_on_direct_command() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::reality::tls13::ApplicationStreamDirectRelay;

    let traffic = new_shared_traffic_state(USER_UUID);
    let reader_flag = Arc::new(AtomicBool::new(false));
    let writer_flag = Arc::new(AtomicBool::new(false));
    let direct_relay =
        ApplicationStreamDirectRelay::from_shared(Arc::clone(&reader_flag), writer_flag);

    let mut framed = Vec::new();
    framed.extend_from_slice(&USER_UUID);
    framed.push(COMMAND_PADDING_DIRECT);
    framed.extend_from_slice(&(4u16).to_be_bytes());
    framed.extend_from_slice(&0u16.to_be_bytes());
    framed.extend_from_slice(b"tail");

    let (mut client, server) = tokio::io::duplex(4096);
    client.write_all(&framed).await.expect("write framed");
    drop(client);

    let mut reader = VisionRelayReader::new(server, traffic, Some(direct_relay));
    let mut out = [0u8; 16];
    let read = reader.read(&mut out).await.expect("read unpadded");
    assert_eq!(&out[..read], b"tail");
    assert!(reader_flag.load(Ordering::SeqCst));
}

#[test]
fn xtls_filter_detects_client_hello() {
    let mut state = TrafficState::new(USER_UUID);
    let client_hello = [0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01];
    xtls_filter_tls(&client_hello, &mut state);
    assert!(state.is_tls);
}

/// Underlying writer that performs one partial write, stalls once on the next
/// attempt, then accepts the full remainder — simulating backpressure without
/// hanging the test.
struct PartialWriteMock {
    data: Vec<u8>,
    chunk_size: usize,
    writes: usize,
}

impl PartialWriteMock {
    fn new(chunk_size: usize) -> Self {
        Self {
            data: Vec::new(),
            chunk_size,
            writes: 0,
        }
    }
}

impl AsyncWrite for PartialWriteMock {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.writes == 1 {
            self.writes += 1;
            return Poll::Pending;
        }

        let n = if self.writes == 0 {
            buf.len().min(self.chunk_size)
        } else {
            buf.len()
        };
        self.data.extend_from_slice(&buf[..n]);
        self.writes += 1;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn noop_waker() -> std::task::Waker {
    use std::task::{RawWaker, RawWakerVTable, Waker};
    static VTABLE: RawWakerVTable = RawWakerVTable::new(
        |_| RawWaker::new(std::ptr::null(), &VTABLE),
        |_| {},
        |_| {},
        |_| {},
    );
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

#[test]
fn vision_relay_write_survives_partial_write_backpressure() {
    let traffic = new_shared_traffic_state(USER_UUID);
    let inner = PartialWriteMock::new(7);
    let mut relay = VisionRelayStream::new(inner, Arc::clone(&traffic), USER_UUID, None);

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let payload = b"downlink-payload-for-partial-write-test";

    match Pin::new(&mut relay).poll_write(&mut cx, payload) {
        Poll::Pending => {}
        other => panic!("expected Pending while padded frame incomplete, got {other:?}"),
    }

    assert!(
        !relay.pending_write.is_empty(),
        "partial write must retain pending padded bytes"
    );
    assert_eq!(relay.pending_original_len, Some(payload.len()));
    let mut expected_frame = relay.inner.data.clone();
    expected_frame.extend_from_slice(&relay.pending_write);

    let mut completed = false;
    for _ in 0..8 {
        match Pin::new(&mut relay).poll_write(&mut cx, payload) {
            Poll::Ready(Ok(written)) => {
                assert_eq!(written, payload.len());
                completed = true;
                break;
            }
            Poll::Pending => continue,
            other => panic!("expected completed write, got {other:?}"),
        }
    }
    assert!(
        completed,
        "vision relay write must complete after backpressure"
    );

    assert!(relay.pending_write.is_empty());
    assert_eq!(
        relay.inner.data, expected_frame,
        "partial writes must deliver the full padded Vision frame"
    );
}

#[test]
fn vision_relay_flush_and_shutdown_drain_pending_frame() {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let payload = b"pending-frame-must-precede-flush-and-shutdown";

    for shutdown in [false, true] {
        let traffic = new_shared_traffic_state(USER_UUID);
        let mut stream = VisionRelayStream::new(
            PartialWriteMock::new(1),
            Arc::clone(&traffic),
            USER_UUID,
            None,
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, payload),
            Poll::Pending
        ));
        for _ in 0..payload.len() + 32 {
            let result = if shutdown {
                Pin::new(&mut stream).poll_shutdown(&mut cx)
            } else {
                Pin::new(&mut stream).poll_flush(&mut cx)
            };
            if matches!(result, Poll::Ready(Ok(()))) {
                break;
            }
        }
        assert!(stream.pending_write.is_empty());
        assert!(!stream.inner.data.is_empty());

        let mut writer = VisionRelayWriter::new(PartialWriteMock::new(1), traffic, USER_UUID, None);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, payload),
            Poll::Pending
        ));
        for _ in 0..payload.len() + 32 {
            let result = if shutdown {
                Pin::new(&mut writer).poll_shutdown(&mut cx)
            } else {
                Pin::new(&mut writer).poll_flush(&mut cx)
            };
            if matches!(result, Poll::Ready(Ok(()))) {
                break;
            }
        }
        assert!(writer.pending_write.is_empty());
        assert!(!writer.inner.data.is_empty());
    }
}

#[tokio::test]
async fn vision_direct_after_complete_tls_record_reads_subsequent_bytes_raw() {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use crate::reality::tls13::{
        tls13_cipher_suite, RealityTls13ApplicationStream, Tls13RecordDecryptor,
        Tls13RecordEncryptor, Tls13TrafficKeys, TLS_AES_128_GCM_SHA256,
    };

    fn keys(seed: u8) -> Tls13TrafficKeys {
        Tls13TrafficKeys {
            key: (seed..seed + 16).collect(),
            iv: (0x01..0x0d).collect(),
        }
    }

    let suite = tls13_cipher_suite(TLS_AES_128_GCM_SHA256).expect("suite");
    let c2s_keys = keys(0x10);
    let s2c_keys = keys(0x20);
    let mut client_encryptor =
        Tls13RecordEncryptor::new(suite, c2s_keys.clone()).expect("client encryptor");
    let server_decryptor = Tls13RecordDecryptor::new(suite, c2s_keys).expect("server decryptor");
    let server_encryptor = Tls13RecordEncryptor::new(suite, s2c_keys).expect("server encryptor");

    let mut framed = Vec::new();
    framed.extend_from_slice(&USER_UUID);
    framed.push(COMMAND_PADDING_DIRECT);
    framed.extend_from_slice(&(0u16).to_be_bytes());
    framed.extend_from_slice(&0u16.to_be_bytes());

    let encrypted = client_encryptor
        .encrypt_application_data(&framed)
        .expect("encrypted direct command");

    let (mut client_io, server_io) = duplex(8192);
    client_io.write_all(&encrypted).await.expect("write record");
    client_io
        .write_all(b"raw-after-direct")
        .await
        .expect("write raw tail");

    let stream = RealityTls13ApplicationStream::new(server_io, server_decryptor, server_encryptor);
    let split = stream.split_for_relay().expect("split");
    let direct_relay = split.direct_relay.clone();
    let traffic = new_shared_traffic_state(USER_UUID);
    let mut reader = VisionRelayReader::new(split.reader, traffic, Some(direct_relay.clone()));

    let mut out = [0u8; 32];
    let read = reader.read(&mut out).await.expect("read after direct");
    assert_eq!(&out[..read], b"raw-after-direct");
    assert!(direct_relay.is_reader_enabled());
}

#[tokio::test]
async fn vision_writer_direct_first_reader_enables_on_direct_copy() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::io::AsyncReadExt;

    use crate::reality::tls13::ApplicationStreamDirectRelay;

    let traffic = new_shared_traffic_state(USER_UUID);
    {
        let mut locked = traffic.lock().expect("lock");
        locked.inbound.direct_copy = true;
    }

    let reader_flag = Arc::new(AtomicBool::new(false));
    let writer_flag = Arc::new(AtomicBool::new(false));
    let direct_relay =
        ApplicationStreamDirectRelay::from_shared(Arc::clone(&reader_flag), writer_flag);
    direct_relay.enable_writer();

    let (client, server) = tokio::io::duplex(4096);
    drop(client);
    let mut reader = VisionRelayReader::new(server, traffic, Some(direct_relay));
    let mut out = [0u8; 8];
    let _ = reader.read(&mut out).await;

    assert!(
        reader_flag.load(Ordering::SeqCst),
        "reader must enable when direct_copy is already set"
    );
}

#[tokio::test]
async fn vision_fin_after_direct_transition_is_clean_eof() {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    use crate::reality::tls13::{
        tls13_cipher_suite, RealityTls13ApplicationStream, Tls13RecordDecryptor,
        Tls13RecordEncryptor, Tls13TrafficKeys, TLS_AES_128_GCM_SHA256,
    };

    fn keys(seed: u8) -> Tls13TrafficKeys {
        Tls13TrafficKeys {
            key: (seed..seed + 16).collect(),
            iv: (0x01..0x0d).collect(),
        }
    }

    let suite = tls13_cipher_suite(TLS_AES_128_GCM_SHA256).expect("suite");
    let c2s_keys = keys(0x10);
    let s2c_keys = keys(0x20);
    let mut client_encryptor =
        Tls13RecordEncryptor::new(suite, c2s_keys.clone()).expect("client encryptor");
    let server_decryptor = Tls13RecordDecryptor::new(suite, c2s_keys).expect("server decryptor");
    let server_encryptor = Tls13RecordEncryptor::new(suite, s2c_keys).expect("server encryptor");

    let mut framed = Vec::new();
    framed.extend_from_slice(&USER_UUID);
    framed.push(COMMAND_PADDING_DIRECT);
    framed.extend_from_slice(&(0u16).to_be_bytes());
    framed.extend_from_slice(&0u16.to_be_bytes());

    let encrypted = client_encryptor
        .encrypt_application_data(&framed)
        .expect("encrypted direct command");

    let (mut client_io, server_io) = duplex(4096);
    client_io.write_all(&encrypted).await.expect("write record");
    drop(client_io);

    let stream = RealityTls13ApplicationStream::new(server_io, server_decryptor, server_encryptor);
    let split = stream.split_for_relay().expect("split");
    let traffic = new_shared_traffic_state(USER_UUID);
    let mut reader = VisionRelayReader::new(split.reader, traffic, Some(split.direct_relay));

    let mut out = [0u8; 16];
    let read = reader.read(&mut out).await.expect("direct transition read");
    assert_eq!(read, 0);

    let read = reader.read(&mut out).await.expect("clean fin after direct");
    assert_eq!(read, 0);
}

#[tokio::test]
async fn vision_relay_propagates_half_close_and_preserves_response_in_padded_and_direct_states() {
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    for mode in ["padded", "direct", "padded-to-direct"] {
        let direct = mode == "direct";
        let transitioned = mode == "padded-to-direct";
        let request = if direct || transitioned {
            b"direct request bytes before client FIN".as_slice()
        } else {
            b"padded request bytes before client FIN".as_slice()
        };
        let response = if direct {
            b"direct response after origin observed EOF".as_slice()
        } else {
            b"padded response after origin observed EOF".as_slice()
        };
        let (mut client, server) = duplex(8192);
        let (mut outbound, mut origin) = duplex(8192);
        let vision =
            VisionRelayStream::new(server, new_shared_traffic_state(USER_UUID), USER_UUID, None);
        let relay = tokio::spawn(async move {
            crate::outbound::freedom::relay_tcp_bidirectional(vision, &mut outbound, None).await
        });

        let mut expected_request = Vec::new();
        let uplink = if transitioned {
            // A padded TLS ClientHello followed by the Vision DIRECT command
            // exercises the mode transition in the same inbound stream.
            let client_hello = [0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00];
            expected_request.extend_from_slice(&client_hello);
            expected_request.extend_from_slice(request);
            let mut write_once = Some(USER_UUID);
            let mut padded = xtls_padding(
                &client_hello,
                COMMAND_PADDING_CONTINUE,
                &mut write_once,
                false,
                UPSTREAM_DEFAULT_TESTSEED,
            );
            padded.extend_from_slice(&xtls_padding(
                request,
                COMMAND_PADDING_DIRECT,
                &mut None,
                false,
                UPSTREAM_DEFAULT_TESTSEED,
            ));
            padded
        } else if direct {
            expected_request.extend_from_slice(request);
            let mut frame = Vec::with_capacity(21 + request.len());
            frame.extend_from_slice(&USER_UUID);
            frame.push(COMMAND_PADDING_DIRECT);
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(request);
            frame
        } else {
            expected_request.extend_from_slice(request);
            wrap_vision_uplink_block(&USER_UUID, request)
        };
        client
            .write_all(&uplink)
            .await
            .expect("write Vision request");
        // The entire padded/DIRECT frame is buffered before the write side closes.
        client.shutdown().await.expect("client write-side shutdown");

        let mut observed_request = Vec::new();
        let origin_sequence = async {
            origin
                .read_to_end(&mut observed_request)
                .await
                .expect("origin read to client EOF");
            assert_eq!(
                observed_request, expected_request,
                "{mode} request survives buffered EOF"
            );
            origin.write_all(response).await.expect("origin response");
            origin.shutdown().await.expect("origin write-side shutdown");
        };
        let (relay_result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(relay, origin_sequence)
        })
        .await
        .expect("both directional relays finish after the second FIN");
        let (uplink_bytes, downlink_bytes) = relay_result
            .expect("relay task")
            .expect("bidirectional relay");
        assert_eq!(uplink_bytes, expected_request.len() as u64);
        assert_eq!(downlink_bytes, response.len() as u64);

        let mut encoded_response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            client.read_to_end(&mut encoded_response),
        )
        .await
        .expect("client receives EOF")
        .expect("read response through EOF");
        let mut client_traffic = TrafficState::new(USER_UUID);
        let decoded_response = client_traffic
            .unpad_uplink_chunk(&encoded_response)
            .expect("decode Vision response");
        assert_eq!(decoded_response, response, "response survives origin FIN");
    }
}

#[tokio::test]
async fn cancelling_vision_relay_drops_both_stream_sides() {
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt};

    let (mut client, server) = duplex(64);
    let (mut outbound, mut origin) = duplex(64);
    let vision =
        VisionRelayStream::new(server, new_shared_traffic_state(USER_UUID), USER_UUID, None);
    let relay = tokio::spawn(async move {
        crate::outbound::freedom::relay_tcp_bidirectional(vision, &mut outbound, None).await
    });
    tokio::task::yield_now().await;
    relay.abort();
    assert!(relay.await.expect_err("cancelled relay").is_cancelled());

    let mut client_tail = Vec::new();
    let mut origin_tail = Vec::new();
    let (client_result, origin_result) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            client.read_to_end(&mut client_tail),
            origin.read_to_end(&mut origin_tail)
        )
    })
    .await
    .expect("cancelled relay closes both stream halves");
    client_result.expect("client sees EOF");
    origin_result.expect("origin sees EOF");
    assert!(origin_tail.is_empty(), "origin sees EOF");
    assert!(client_tail.is_empty(), "client sees EOF");
}
