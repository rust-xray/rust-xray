use super::*;
use crate::vless::policy::VlessInboundPolicy;
use crate::vless::protocol::{VlessCommand, VlessDestination};
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

const USER_ID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

fn build_vless_request_bytes(
    additional_info: &[u8],
    command: u8,
    port: u16,
    address: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    buf.extend_from_slice(&USER_ID);
    buf.push(additional_info.len() as u8);
    buf.extend_from_slice(additional_info);
    buf.push(command);
    buf.extend_from_slice(&port.to_be_bytes());
    buf.extend_from_slice(address);
    buf
}

struct ChunkedReader {
    chunks: Vec<Vec<u8>>,
    index: usize,
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.index >= self.chunks.len() {
            return Poll::Ready(Ok(()));
        }

        let chunk = &self.chunks[self.index];
        buf.put_slice(chunk);
        self.index += 1;
        Poll::Ready(Ok(()))
    }
}

struct EofReader;

impl AsyncRead for EofReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(future)
}

fn expect_request(read: VlessRequestRead) -> VlessInboundRequest {
    match read {
        VlessRequestRead::Request(inbound) => inbound,
        VlessRequestRead::ClosedBeforeRequest => {
            panic!("expected VLESS request, got clean close before request")
        }
    }
}

#[test]
fn read_vless_request_header_only_has_empty_initial_payload() {
    let data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    let mut cursor = std::io::Cursor::new(data);

    let inbound = expect_request(block_on(read_vless_request(&mut cursor)).unwrap());

    assert!(inbound.initial_payload.is_empty());
    assert_eq!(inbound.request.command, VlessCommand::Tcp);
    assert_eq!(
        inbound.request.destination,
        VlessDestination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443)
    );
}

#[test]
fn read_vless_request_preserves_initial_payload() {
    let mut data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    data.extend_from_slice(b"POST / HTTP/1.1\r\n");
    let mut cursor = std::io::Cursor::new(data);

    let inbound = expect_request(block_on(read_vless_request(&mut cursor)).unwrap());

    assert_eq!(inbound.initial_payload, b"POST / HTTP/1.1\r\n");
}

#[test]
fn read_vless_request_reads_incrementally() {
    let header = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    let payload = b"hello";
    let mut data = header.clone();
    data.extend_from_slice(payload);

    let split_at = header.len() - 5;
    let mut reader = ChunkedReader {
        chunks: vec![data[..split_at].to_vec(), data[split_at..].to_vec()],
        index: 0,
    };

    let inbound = expect_request(block_on(read_vless_request(&mut reader)).unwrap());

    assert_eq!(inbound.initial_payload, payload);
}

#[test]
fn fragmented_addons_preserve_coalesced_payload_for_protobuf_decode() {
    let addons = [0x0a, 4, b't', b'e', b's', b't'];
    let mut request = build_vless_request_bytes(&addons, 0x01, 443, &[0x01, 127, 0, 0, 1]);
    request.extend_from_slice(b"application-payload");
    let header_len = request.len() - b"application-payload".len();
    let split = header_len - 2;
    let mut chunks: Vec<Vec<u8>> = request[..split].chunks(3).map(<[u8]>::to_vec).collect();
    chunks.push(request[split..].to_vec());
    let mut reader = ChunkedReader { chunks, index: 0 };

    let inbound = expect_request(block_on(read_vless_request(&mut reader)).unwrap());
    let decoded = decode_vless_request_addons(&inbound.request.additional_info).unwrap();
    assert_eq!(decoded.flow, "test");
    assert_eq!(inbound.initial_payload, b"application-payload");
}

#[test]
fn fragmented_malformed_addons_remain_an_error_with_payload_buffered() {
    let malformed = [0x0a, 3, b'x'];
    let mut request = build_vless_request_bytes(&malformed, 0x01, 443, &[0x01, 127, 0, 0, 1]);
    request.extend_from_slice(b"application-payload");
    let header_len = request.len() - b"application-payload".len();
    let split = header_len - 2;
    let mut chunks: Vec<Vec<u8>> = request[..split].chunks(2).map(<[u8]>::to_vec).collect();
    chunks.push(request[split..].to_vec());
    let mut reader = ChunkedReader { chunks, index: 0 };

    let inbound = expect_request(block_on(read_vless_request(&mut reader)).unwrap());
    assert_eq!(inbound.initial_payload, b"application-payload");
    assert_eq!(
        decode_vless_request_addons(&inbound.request.additional_info)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn read_vless_request_clean_eof_before_any_bytes_is_closed_before_request() {
    let mut reader = EofReader;
    let read = block_on(read_vless_request(&mut reader)).unwrap();
    assert_eq!(read, VlessRequestRead::ClosedBeforeRequest);
}

#[test]
fn read_vless_request_one_byte_then_eof_is_truncated_header() {
    let mut cursor = std::io::Cursor::new([0u8]);
    let err = block_on(read_vless_request(&mut cursor)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    assert!(is_vless_truncated_request_header(&err));
    assert!(!is_vless_closed_before_request(&err));
}

#[test]
fn read_vless_request_partial_uuid_then_eof_is_truncated_header() {
    let mut data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    data.truncate(10);
    let mut cursor = std::io::Cursor::new(data);

    let err = block_on(read_vless_request(&mut cursor)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    assert!(is_vless_truncated_request_header(&err));
    assert!(!is_vless_closed_before_request(&err));
}

#[test]
fn read_vless_request_truncated_header_is_unexpected_eof() {
    let mut data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    data.truncate(10);
    let mut cursor = std::io::Cursor::new(data);

    let err = block_on(read_vless_request(&mut cursor)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    assert!(is_vless_truncated_request_header(&err));
}

#[test]
fn read_vless_request_full_header_then_eof_is_success() {
    let data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    let mut cursor = std::io::Cursor::new(data);

    let inbound = expect_request(block_on(read_vless_request(&mut cursor)).unwrap());
    assert_eq!(inbound.request.command, VlessCommand::Tcp);
}

#[test]
fn read_vless_request_malformed_version_remains_error() {
    let mut data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    data[0] = 1;
    let mut cursor = std::io::Cursor::new(data);

    let err = block_on(read_vless_request(&mut cursor)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err
        .to_string()
        .contains("unsupported vless request version"));
}

#[test]
fn vless_closed_before_request_error_is_detectable() {
    let err = vless_closed_before_request_error();
    assert!(is_vless_closed_before_request(&err));
    assert!(!is_vless_truncated_request_header(&err));
}

#[test]
fn read_vless_request_over_limit_header_is_invalid_data() {
    let mut data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    data.truncate(10);
    data.resize(20, 0);

    let mut cursor = std::io::Cursor::new(data);
    let err = block_on(read_vless_request_with_limit(&mut cursor, 20)).unwrap_err();

    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(err.to_string().contains("20"));
}

struct StalledReader;

impl AsyncRead for StalledReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[tokio::test]
async fn read_vless_request_handshake_timeout_on_stalled_header() {
    let policy = VlessInboundPolicy {
        handshake_timeout: Duration::from_millis(50),
        ..VlessInboundPolicy::default()
    };
    let mut reader = StalledReader;
    let err = read_vless_request_with_policy(&mut reader, policy)
        .await
        .expect_err("stalled header should time out");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
}

#[tokio::test]
async fn read_vless_request_completes_before_handshake_deadline() {
    let data = build_vless_request_bytes(&[], 0x01, 443, &[0x01, 127, 0, 0, 1]);
    let mut cursor = std::io::Cursor::new(data);
    let policy = VlessInboundPolicy {
        handshake_timeout: Duration::from_secs(2),
        ..VlessInboundPolicy::default()
    };
    let read = read_vless_request_with_policy(&mut cursor, policy)
        .await
        .expect("accepted before deadline");
    assert!(matches!(read, VlessRequestRead::Request(_)));
}
