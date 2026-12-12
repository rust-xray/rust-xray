//! TLS 1.3 application-data stream adapter skeleton for the REALITY accepted path.
//!
//! This wraps an underlying byte stream, decrypting client ApplicationData records into
//! plaintext reads and encrypting plaintext writes into server ApplicationData records.
//!
//! # Limitations
//!
//! - One TLS record per [`AsyncWrite::poll_write`] call; no coalescing or partial-plaintext
//!   write buffering beyond the encrypted record write buffer.
//! - Reads at least one full TLS record before returning decrypted plaintext.
//! - Handles encrypted TLS alerts on the application stream (close_notify, fatal).
//! - Wired into VLESS through the accepted transport boundary on the REALITY accepted path.

use std::fmt;
use std::fmt::Write as _;
use std::io::{self, Error, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{
    split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf,
};
use tracing::{debug, trace, warn};

use crate::reality::stages;
use crate::stats::StatsSession;
use crate::tls::records::{
    TLS_RECORD_ALERT, TLS_RECORD_APPLICATION_DATA, TLS_RECORD_CHANGE_CIPHER_SPEC,
    TLS_RECORD_HANDSHAKE,
};
use crate::tls::{TlsRecord, TlsRecordContentType};

use super::messages::{
    parse_key_update_handshake, HANDSHAKE_TYPE_KEY_UPDATE, KEY_UPDATE_REQUESTED,
};
use super::record_crypto::{
    tls13_inner_plaintext_metadata, tls13_inner_plaintext_parts, tls13_record_aad_bytes,
    tls13_record_nonce_hex, Tls13RecordDecryptor, Tls13RecordEncryptor,
};
use super::useless_records::{
    classify_record_before_client_finished, classify_record_on_application_stream,
    too_many_ignored_records_error, useless_record_overflow_limit, UselessRecordCounter,
    UselessRecordOverflow,
};
use crate::reality::post_handshake::UselessRecordTolerance;

const TLS_RECORD_HEADER_LEN: usize = 5;
const MAX_DEBUG_VLESS_PLAINTEXT_BYTES: usize = 64;
const MAX_DEBUG_TLS_RECORD_PREFIX_BYTES: usize = 32;
const TLS13_AEAD_TAG_LEN: usize = 16;
const TLS13_APPLICATION_STREAM_DIRECTION: &str = "client_to_server";
const TLS13_APPLICATION_STREAM_WRITE_DIRECTION: &str = "server_to_client";
const TLS_ALERT_LEVEL_WARNING: u8 = 1;
const TLS_ALERT_LEVEL_FATAL: u8 = 2;
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;

#[derive(Debug)]
enum ApplicationStreamRecord {
    Plaintext(Vec<u8>),
    PeerClosed,
    PostHandshakeConsumed,
}

fn debug_vless_plaintext_enabled() -> bool {
    std::env::var("RUST_XRAY_DEBUG_VLESS_PLAINTEXT")
        .as_deref()
        .ok()
        .is_some_and(|value| value == "1")
}

fn vless_plaintext_debug_preview(plaintext: &[u8]) -> (String, usize) {
    let preview_len = plaintext.len().min(MAX_DEBUG_VLESS_PLAINTEXT_BYTES);
    (hex_encode(&plaintext[..preview_len]), preview_len)
}

fn debug_tls_record_prefix_enabled() -> bool {
    std::env::var("RUST_XRAY_DEBUG_TLS_RECORD_PREFIX")
        .as_deref()
        .ok()
        .is_some_and(|value| value == "1")
}

fn legacy_version_hex(version: [u8; 2]) -> String {
    format!("{:02x}{:02x}", version[0], version[1])
}

fn tls_record_header_hex(raw: &[u8]) -> String {
    hex_encode(&raw[..TLS_RECORD_HEADER_LEN.min(raw.len())])
}

fn encrypted_payload_prefix_hex(payload: &[u8]) -> String {
    let preview_len = payload.len().min(MAX_DEBUG_TLS_RECORD_PREFIX_BYTES);
    hex_encode(&payload[..preview_len])
}

fn encrypted_payload_suffix_hex(payload: &[u8]) -> String {
    if payload.is_empty() {
        return String::new();
    }
    let suffix_len = payload.len().min(MAX_DEBUG_TLS_RECORD_PREFIX_BYTES);
    hex_encode(&payload[payload.len() - suffix_len..])
}

fn plaintext_prefix_hex(plaintext: &[u8]) -> String {
    let preview_len = plaintext.len().min(MAX_DEBUG_TLS_RECORD_PREFIX_BYTES);
    hex_encode(&plaintext[..preview_len])
}

fn tls_record_payload_len(record: &[u8]) -> usize {
    record.len().saturating_sub(TLS_RECORD_HEADER_LEN)
}

fn log_application_stream_encrypt_start(
    encrypt_sequence: u64,
    plaintext_len: usize,
    cipher_suite: &str,
    plaintext: &[u8],
) {
    if debug_tls_record_prefix_enabled() {
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_ENCRYPT,
            direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
            encrypt_sequence,
            plaintext_len,
            cipher_suite,
            plaintext_prefix_hex = plaintext_prefix_hex(plaintext),
            debug_tls_record_prefix_enabled = true,
            "encrypt TLS application-stream record"
        );
    } else {
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_ENCRYPT,
            direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
            encrypt_sequence,
            plaintext_len,
            cipher_suite,
            "encrypt TLS application-stream record"
        );
    }
}

fn log_application_stream_encrypt_complete(record: &[u8]) {
    let encrypted_record_payload_len = tls_record_payload_len(record);
    let record_total_len = record.len();

    if debug_tls_record_prefix_enabled() {
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_ENCRYPT,
            direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
            encrypted_record_payload_len,
            record_total_len,
            record_header_hex = tls_record_header_hex(record),
            debug_tls_record_prefix_enabled = true,
            "encrypted TLS application-stream record"
        );
    } else {
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_ENCRYPT,
            direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
            encrypted_record_payload_len,
            record_total_len,
            "encrypted TLS application-stream record"
        );
    }
}

fn log_application_stream_writer_flush() {
    trace!(
        stage = stages::TLS13_APPLICATION_STREAM_FLUSH,
        direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
        "flush TLS application-stream writer"
    );
}

fn log_application_stream_writer_shutdown(
    pending_ciphertext_len: usize,
    transport_shutdown_called: bool,
) {
    trace!(
        stage = stages::TLS13_APPLICATION_STREAM_SHUTDOWN,
        direction = TLS13_APPLICATION_STREAM_WRITE_DIRECTION,
        pending_ciphertext_len,
        transport_shutdown_called,
        "TLS application-stream writer shutdown"
    );
}

fn tls_inner_content_type_name(content_type: u8) -> &'static str {
    match content_type {
        TLS_RECORD_CHANGE_CIPHER_SPEC => "change_cipher_spec",
        TLS_RECORD_ALERT => "alert",
        TLS_RECORD_HANDSHAKE => "handshake",
        TLS_RECORD_APPLICATION_DATA => "application_data",
        other => {
            if other == 0 {
                "invalid_zero"
            } else {
                "unknown"
            }
        }
    }
}

fn log_application_stream_decrypt_attempt(
    meta: &ApplicationStreamRecordMeta,
    cipher_suite: &str,
    decryptor: &Tls13RecordDecryptor,
    record: &TlsRecord,
) {
    let payload_len = u16::try_from(record.payload().len()).unwrap_or(u16::MAX);

    if debug_tls_record_prefix_enabled() {
        let aad = tls13_record_aad_bytes(record.legacy_version, payload_len);
        let aad_hex = hex_encode(&aad);
        let nonce_hex = tls13_record_nonce_hex(&decryptor.keys.iv, decryptor.sequence)
            .unwrap_or_else(|_| "invalid".to_string());
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
            direction = TLS13_APPLICATION_STREAM_DIRECTION,
            decrypt_sequence_before = meta.decrypt_sequence,
            record_header_hex = tls_record_header_hex(&record.raw),
            aad_hex,
            nonce_hex,
            legacy_version_hex = meta.legacy_version_hex(),
            record_payload_len = meta.record_payload_len,
            record_total_len = meta.record_total_len,
            cipher_suite,
            debug_tls_record_prefix_enabled = true,
            "attempting client application-data TLS record decrypt"
        );
    } else {
        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
            direction = TLS13_APPLICATION_STREAM_DIRECTION,
            decrypt_sequence_before = meta.decrypt_sequence,
            legacy_version_hex = meta.legacy_version_hex(),
            record_payload_len = meta.record_payload_len,
            record_total_len = meta.record_total_len,
            cipher_suite,
            "attempting client application-data TLS record decrypt"
        );
    }
}

fn log_application_stream_inner_plaintext(
    decrypt_sequence: u64,
    read_sequence_after: u64,
    inner_plaintext: &[u8],
    cipher_suite: &str,
) {
    let (body, content_type, padding_len) = match tls13_inner_plaintext_metadata(inner_plaintext) {
        Ok(metadata) => metadata,
        Err(err) => {
            warn!(
                stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
                direction = TLS13_APPLICATION_STREAM_DIRECTION,
                decrypt_sequence,
                read_sequence_after,
                inner_plaintext_len = inner_plaintext.len(),
                cipher_suite,
                error = %err,
                "failed to parse TLSInnerPlaintext after AEAD decrypt"
            );
            return;
        }
    };

    trace!(
        stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
        direction = TLS13_APPLICATION_STREAM_DIRECTION,
        decrypt_sequence,
        read_sequence_after,
        inner_plaintext_len = inner_plaintext.len(),
        inner_content_type = tls_inner_content_type_name(content_type),
        inner_content_type_byte = content_type,
        inner_content_len = body.len(),
        inner_padding_len = padding_len,
        cipher_suite,
        "parsed TLSInnerPlaintext after AEAD decrypt"
    );
}

struct ApplicationStreamRecordMeta {
    decrypt_sequence: u64,
    content_type: TlsRecordContentType,
    content_type_name: String,
    legacy_version: [u8; 2],
    record_payload_len: usize,
    record_total_len: usize,
}

impl ApplicationStreamRecordMeta {
    fn from_record(record: &TlsRecord, decrypt_sequence: u64) -> Self {
        Self {
            decrypt_sequence,
            content_type: record.content_type,
            content_type_name: tls_record_content_type_name(record.content_type),
            legacy_version: record.legacy_version,
            record_payload_len: record.payload().len(),
            record_total_len: record.raw.len(),
        }
    }

    fn legacy_version_hex(&self) -> String {
        legacy_version_hex(self.legacy_version)
    }

    fn content_type_byte(&self) -> u8 {
        match self.content_type {
            TlsRecordContentType::ChangeCipherSpec => TLS_RECORD_CHANGE_CIPHER_SPEC,
            TlsRecordContentType::Alert => TLS_RECORD_ALERT,
            TlsRecordContentType::Handshake => TLS_RECORD_HANDSHAKE,
            TlsRecordContentType::ApplicationData => TLS_RECORD_APPLICATION_DATA,
            TlsRecordContentType::Unknown(byte) => byte,
        }
    }
}

fn log_application_stream_record(meta: &ApplicationStreamRecordMeta) {
    trace!(
        stage = stages::TLS13_APPLICATION_STREAM_RECORD,
        direction = TLS13_APPLICATION_STREAM_DIRECTION,
        decrypt_sequence = meta.decrypt_sequence,
        record_content_type = %meta.content_type_name,
        record_content_type_byte = meta.content_type_byte(),
        legacy_version_hex = meta.legacy_version_hex(),
        record_payload_len = meta.record_payload_len,
        record_total_len = meta.record_total_len,
        "read client TLS application-stream record"
    );
}

fn log_application_stream_record_decrypt_failure(
    record: &TlsRecord,
    meta: &ApplicationStreamRecordMeta,
) {
    if !debug_tls_record_prefix_enabled() {
        return;
    }

    trace!(
        stage = stages::TLS13_APPLICATION_STREAM_RECORD,
        direction = TLS13_APPLICATION_STREAM_DIRECTION,
        decrypt_sequence = meta.decrypt_sequence,
        record_content_type = %meta.content_type_name,
        legacy_version_hex = meta.legacy_version_hex(),
        record_payload_len = meta.record_payload_len,
        record_total_len = meta.record_total_len,
        record_header_hex = tls_record_header_hex(&record.raw),
        encrypted_payload_prefix_hex = encrypted_payload_prefix_hex(record.payload()),
        encrypted_payload_suffix_hex = encrypted_payload_suffix_hex(record.payload()),
        debug_tls_record_prefix_enabled = true,
        "TLS application-stream record decrypt failed"
    );
}

fn validate_client_application_record(record: &TlsRecord) -> io::Result<()> {
    if record.content_type != TlsRecordContentType::ApplicationData {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "TLS application stream requires ApplicationData outer record, got {}",
                tls_record_content_type_name(record.content_type),
            ),
        ));
    }

    if record.payload().len() < TLS13_AEAD_TAG_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "TLS application record too short for AEAD tag",
        ));
    }

    Ok(())
}

fn application_stream_record_error(
    err: Error,
    meta: &ApplicationStreamRecordMeta,
    cipher_suite: &str,
) -> Error {
    Error::new(
        err.kind(),
        format!(
            "{} (stage={}, direction={}, decrypt_sequence={}, record_content_type={}, legacy_version_hex={}, record_payload_len={}, record_total_len={}, cipher_suite={})",
            err,
            stages::TLS13_APPLICATION_STREAM_DECRYPT,
            TLS13_APPLICATION_STREAM_DIRECTION,
            meta.decrypt_sequence,
            meta.content_type_name,
            meta.legacy_version_hex(),
            meta.record_payload_len,
            meta.record_total_len,
            cipher_suite,
        ),
    )
}

fn application_stream_decrypt_error(
    err: Error,
    meta: &ApplicationStreamRecordMeta,
    cipher_suite: &str,
) -> Error {
    application_stream_record_error(err, meta, cipher_suite)
}

fn handle_application_stream_inner_plaintext(
    read_decryptor: &mut Tls13RecordDecryptor,
    inner_plaintext: &[u8],
    decrypt_sequence: u64,
    server_key_update_requested: &AtomicBool,
) -> io::Result<ApplicationStreamRecord> {
    let (body, content_type) = tls13_inner_plaintext_parts(inner_plaintext)?;

    match content_type {
        TLS_RECORD_APPLICATION_DATA => Ok(ApplicationStreamRecord::Plaintext(body)),
        TLS_RECORD_ALERT => parse_application_stream_tls_alert(&body, decrypt_sequence),
        TLS_RECORD_HANDSHAKE => handle_application_stream_post_handshake(
            read_decryptor,
            &body,
            decrypt_sequence,
            server_key_update_requested,
        ),
        other => Err(Error::new(
            ErrorKind::InvalidData,
            format!("TLS 1.3 unexpected inner content type: {other}"),
        )),
    }
}

fn handle_application_stream_post_handshake(
    read_decryptor: &mut Tls13RecordDecryptor,
    handshake_message: &[u8],
    decrypt_sequence: u64,
    server_key_update_requested: &AtomicBool,
) -> io::Result<ApplicationStreamRecord> {
    match handshake_message.first().copied() {
        Some(HANDSHAKE_TYPE_KEY_UPDATE) => {
            let request_update = parse_key_update_handshake(handshake_message).map_err(|err| {
                Error::new(err.kind(), format!("TLS 1.3 KeyUpdate parse failed: {err}"))
            })?;

            debug!(
                stage = stages::TLS13_APPLICATION_STREAM_KEY_UPDATE,
                direction = TLS13_APPLICATION_STREAM_DIRECTION,
                decrypt_sequence,
                request_update,
                "received TLS 1.3 KeyUpdate on application stream"
            );

            read_decryptor.apply_receiving_traffic_key_update()?;

            if request_update == KEY_UPDATE_REQUESTED {
                server_key_update_requested.store(true, Ordering::SeqCst);
            }

            Ok(ApplicationStreamRecord::PostHandshakeConsumed)
        }
        Some(handshake_type) => Err(Error::new(
            ErrorKind::InvalidData,
            format!("TLS 1.3 unsupported post-handshake message type: 0x{handshake_type:02x}"),
        )),
        None => Err(Error::new(
            ErrorKind::InvalidData,
            "TLS 1.3 post-handshake message is empty",
        )),
    }
}

fn parse_application_stream_tls_alert(
    alert_bytes: &[u8],
    decrypt_sequence: u64,
) -> io::Result<ApplicationStreamRecord> {
    if alert_bytes.len() < 2 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "TLS alert inner plaintext too short",
        ));
    }

    let alert_level = alert_bytes[0];
    let alert_description = alert_bytes[1];

    debug!(
        stage = stages::TLS13_APPLICATION_STREAM_ALERT,
        alert_level, alert_description, decrypt_sequence, "received TLS application-stream alert"
    );

    match alert_level {
        TLS_ALERT_LEVEL_WARNING => {
            debug!(
                stage = stages::TLS13_APPLICATION_STREAM_ALERT,
                alert_level,
                alert_description,
                decrypt_sequence,
                close_notify = alert_description == TLS_ALERT_CLOSE_NOTIFY,
                "TLS warning alert on application stream"
            );
            // TLS close_notify is authenticated application-stream termination, so expose it
            // as clean EOF. A transport EOF in a partial TLS record is still truncation.
            Ok(ApplicationStreamRecord::PeerClosed)
        }
        TLS_ALERT_LEVEL_FATAL => Err(Error::new(
            ErrorKind::ConnectionAborted,
            format!("TLS alert received: level=fatal description={alert_description}"),
        )),
        level => Err(Error::new(
            ErrorKind::InvalidData,
            format!("TLS alert received: unknown level={level} description={alert_description}"),
        )),
    }
}

fn parse_tls_record_content_type(byte: u8) -> TlsRecordContentType {
    match byte {
        20 => TlsRecordContentType::ChangeCipherSpec,
        21 => TlsRecordContentType::Alert,
        22 => TlsRecordContentType::Handshake,
        23 => TlsRecordContentType::ApplicationData,
        other => TlsRecordContentType::Unknown(other),
    }
}

/// Reads one complete TLS record from an async byte stream.
pub async fn read_tls_record_from_stream<S>(stream: &mut S) -> io::Result<TlsRecord>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    stream.read_exact(&mut header).await?;

    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await?;

    let mut raw = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len());
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&payload);

    Ok(TlsRecord {
        content_type: parse_tls_record_content_type(header[0]),
        legacy_version: [header[1], header[2]],
        raw,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn tls_record_content_type_name(content_type: TlsRecordContentType) -> String {
    match content_type {
        TlsRecordContentType::ChangeCipherSpec => "ChangeCipherSpec".to_string(),
        TlsRecordContentType::Alert => "Alert".to_string(),
        TlsRecordContentType::Handshake => "Handshake".to_string(),
        TlsRecordContentType::ApplicationData => "ApplicationData".to_string(),
        TlsRecordContentType::Unknown(byte) => format!("Unknown(0x{byte:02x})"),
    }
}

fn client_finished_read_error(kind: ErrorKind, message: impl Into<String>) -> Error {
    Error::new(
        kind,
        format!("{}: {}", stages::TLS13_CLIENT_FINISHED_READ, message.into()),
    )
}

/// Error from the internal `read_client_finished_tls_record_from_stream` helper.
#[derive(Debug)]
pub enum ClientFinishedReadError {
    Io(Error),
    UselessOverflow(UselessRecordOverflow),
}

impl ClientFinishedReadError {
    pub fn into_io_error(self) -> Error {
        match self {
            Self::Io(err) => err,
            Self::UselessOverflow(overflow) => too_many_ignored_records_error(overflow.limit),
        }
    }
}

impl fmt::Display for ClientFinishedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::UselessOverflow(overflow) => write!(f, "{overflow}"),
        }
    }
}

impl std::error::Error for ClientFinishedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::UselessOverflow(overflow) => Some(overflow),
        }
    }
}

impl From<Error> for ClientFinishedReadError {
    fn from(err: Error) -> Self {
        Self::Io(err)
    }
}

/// Writes at most one encrypted fatal `unexpected_message` alert (best-effort).
///
/// It uses the current application traffic state. Alert-write failure is logged but never
/// replaces the triggering overflow error, which remains the reason the accepted connection
/// terminates and must not re-enter REALITY fallback.
pub(crate) async fn write_fatal_useless_overflow_alert<W>(
    stream: &mut W,
    encryptor: &mut Tls13RecordEncryptor,
    alert_sent: &mut bool,
) where
    W: AsyncWrite + Unpin,
{
    if *alert_sent {
        return;
    }
    *alert_sent = true;

    let record = match encryptor.encrypt_fatal_unexpected_message_alert() {
        Ok(record) => record,
        Err(err) => {
            warn!(
                stage = stages::TLS13_USELESS_RECORD_OVERFLOW_ALERT,
                error = %err,
                "failed to encrypt TLS fatal useless-record overflow alert"
            );
            return;
        }
    };

    if let Err(err) = stream.write_all(&record).await {
        warn!(
            stage = stages::TLS13_USELESS_RECORD_OVERFLOW_ALERT,
            error = %err,
            "failed to write TLS fatal useless-record overflow alert"
        );
    }
}

/// Reads the encrypted client Finished record, skipping permitted non-advancing TLS 1.3 records.
///
/// Dummy compatibility CCS records are not part of the TLS 1.3 transcript and must not affect
/// handshake secrets. The number of tolerated ignored records comes from target CCS probing
/// ([`UselessRecordTolerance`]); default `Finite(32)` when cache is absent or detecting.
pub(crate) async fn read_client_finished_tls_record_from_stream<S>(
    stream: &mut S,
    tolerance: UselessRecordTolerance,
) -> Result<TlsRecord, ClientFinishedReadError>
where
    S: AsyncRead + Unpin,
{
    let mut counter = UselessRecordCounter::new(tolerance);

    loop {
        let record = read_tls_record_from_stream(stream).await.map_err(|err| {
            if err.kind() == ErrorKind::UnexpectedEof {
                ClientFinishedReadError::Io(client_finished_read_error(
                    ErrorKind::UnexpectedEof,
                    format!("client closed connection before client Finished ({err})"),
                ))
            } else {
                ClientFinishedReadError::Io(err)
            }
        })?;

        match classify_record_before_client_finished(&record) {
            Ok(true) => {
                if let Err(overflow) = counter.observe_useless() {
                    return Err(ClientFinishedReadError::UselessOverflow(overflow));
                }

                if record.content_type == TlsRecordContentType::ChangeCipherSpec {
                    debug!(
                        stage = stages::TLS13_CLIENT_FINISHED_READ,
                        ignored_record_count = counter.consecutive(),
                        record_len = record.raw.len(),
                        effective_limit = ?tolerance.effective_limit(),
                        "skipping TLS 1.3 dummy ChangeCipherSpec"
                    );
                } else {
                    debug!(
                        stage = stages::TLS13_CLIENT_FINISHED_READ,
                        ignored_record_count = counter.consecutive(),
                        record_content_type = %tls_record_content_type_name(record.content_type),
                        record_len = record.raw.len(),
                        effective_limit = ?tolerance.effective_limit(),
                        "skipping non-advancing TLS record before client Finished"
                    );
                }
            }
            Ok(false) => {
                counter.observe_advancing();
                debug!(
                    stage = stages::TLS13_CLIENT_FINISHED_READ,
                    ignored_record_count = counter.consecutive(),
                    encrypted_record_len = record.raw.len(),
                    "read encrypted client Finished TLS record"
                );
                return Ok(record);
            }
            Err(err) => {
                if record.content_type == TlsRecordContentType::Alert {
                    warn!(
                        stage = stages::TLS13_CLIENT_FINISHED_READ,
                        ignored_record_count = counter.consecutive(),
                        alert_record_len = record.raw.len(),
                        alert_bytes_hex = hex_encode(record.payload()),
                        "client sent TLS alert before Finished"
                    );
                }
                return Err(ClientFinishedReadError::Io(client_finished_read_error(
                    err.kind(),
                    err.to_string(),
                )));
            }
        }
    }
}

struct ApplicationStreamRelaySplitGuard(Arc<AtomicBool>);

impl ApplicationStreamRelaySplitGuard {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn mark_split(&self) -> io::Result<()> {
        if self.0.swap(true, Ordering::SeqCst) {
            warn!(
                stage = stages::TLS13_APPLICATION_STREAM_SPLIT,
                "TLS application stream relay split called more than once"
            );
            return Err(io::Error::other(
                "TLS application stream relay split called more than once",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn split_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

/// Shared flags for Vision DIRECT / raw relay on the underlying REALITY transport.
#[derive(Debug, Clone)]
pub struct ApplicationStreamDirectRelay {
    reader_direct: Arc<AtomicBool>,
    writer_direct: Arc<AtomicBool>,
}

impl ApplicationStreamDirectRelay {
    fn new_shared() -> (Arc<AtomicBool>, Arc<AtomicBool>) {
        (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub fn from_shared(reader_direct: Arc<AtomicBool>, writer_direct: Arc<AtomicBool>) -> Self {
        Self {
            reader_direct,
            writer_direct,
        }
    }

    pub fn is_reader_enabled(&self) -> bool {
        self.reader_direct.load(Ordering::SeqCst)
    }

    pub fn is_writer_enabled(&self) -> bool {
        self.writer_direct.load(Ordering::SeqCst)
    }

    pub fn is_enabled(&self) -> bool {
        self.is_reader_enabled() || self.is_writer_enabled()
    }

    pub fn enable_reader(&self) {
        if self.reader_direct.swap(true, Ordering::SeqCst) {
            return;
        }
        debug!("switching REALITY application stream to raw direct relay");
    }

    pub fn enable_writer(&self) {
        if self.writer_direct.swap(true, Ordering::SeqCst) {
            return;
        }
        debug!("switching REALITY application stream writer to raw direct relay");
    }
}

/// Reader/writer halves plus shared direct-relay control for Vision DIRECT.
pub struct RealityTls13RelaySplit<S> {
    pub reader: RealityTls13ClientReader<ReadHalf<S>>,
    pub writer: RealityTls13ClientWriter<WriteHalf<S>>,
    pub direct_relay: ApplicationStreamDirectRelay,
}

struct Tls13ClientReadState {
    read_decryptor: Tls13RecordDecryptor,
    plaintext_read_buf: BytesMut,
    ciphertext_read_buf: BytesMut,
    read_eof: bool,
    server_key_update_requested: Arc<AtomicBool>,
    useless_counter: UselessRecordCounter,
}

impl Tls13ClientReadState {
    fn new(
        read_decryptor: Tls13RecordDecryptor,
        server_key_update_requested: Arc<AtomicBool>,
        useless_tolerance: UselessRecordTolerance,
    ) -> Self {
        Self {
            read_decryptor,
            plaintext_read_buf: BytesMut::new(),
            ciphertext_read_buf: BytesMut::new(),
            read_eof: false,
            server_key_update_requested,
            useless_counter: UselessRecordCounter::new(useless_tolerance),
        }
    }

    fn decrypt_sequence(&self) -> u64 {
        self.read_decryptor.sequence
    }

    async fn read_tls_record<S>(&mut self, inner: &mut S) -> io::Result<Option<TlsRecord>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if let Some(record) = try_take_tls_record(&mut self.ciphertext_read_buf)? {
                return Ok(Some(record));
            }

            let mut chunk = [0u8; 4096];
            let read = inner.read(&mut chunk).await?;
            if read == 0 {
                // EOF between complete records is a clean stream end; buffered TLS header or
                // body bytes prove that the peer truncated a record and must remain an error.
                return match classify_tls_ciphertext_eof(&self.ciphertext_read_buf) {
                    TlsCiphertextEofKind::CleanBetweenRecords => {
                        self.read_eof = true;
                        Ok(None)
                    }
                    kind => Err(tls_incomplete_record_error(
                        kind,
                        &self.ciphertext_read_buf,
                        false,
                        false,
                    )),
                };
            }
            self.ciphertext_read_buf.extend_from_slice(&chunk[..read]);
        }
    }

    fn fill_plaintext_read_buf<S>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        direct_reader_enabled: bool,
        direct_writer_enabled: bool,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if !self.plaintext_read_buf.is_empty() {
                return Poll::Ready(Ok(()));
            }

            if self.read_eof {
                return Poll::Ready(Ok(()));
            }

            let record = match poll_read_tls_record(
                Pin::new(inner),
                &mut self.ciphertext_read_buf,
                cx,
                direct_reader_enabled,
                direct_writer_enabled,
            )? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(record)) => record,
            };

            match classify_record_on_application_stream(&record) {
                Ok(true) => {
                    if let Err(overflow) = self.useless_counter.observe_useless() {
                        return Poll::Ready(Err(too_many_ignored_records_error(overflow.limit)));
                    }
                    debug!(
                        stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
                        direction = TLS13_APPLICATION_STREAM_DIRECTION,
                        ignored_record_count = self.useless_counter.consecutive(),
                        record_content_type = %tls_record_content_type_name(record.content_type),
                        record_len = record.raw.len(),
                        effective_limit = ?self.useless_counter.tolerance().effective_limit(),
                        "skipping non-advancing TLS record on application stream"
                    );
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    return Poll::Ready(Err(Error::new(err.kind(), err.to_string())));
                }
            }

            match self.decrypt_application_stream_record(&record)? {
                ApplicationStreamRecord::Plaintext(plaintext) => {
                    self.useless_counter.observe_advancing();
                    self.plaintext_read_buf.extend_from_slice(&plaintext);
                    return Poll::Ready(Ok(()));
                }
                ApplicationStreamRecord::PeerClosed => {
                    self.useless_counter.observe_advancing();
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                ApplicationStreamRecord::PostHandshakeConsumed => {
                    self.useless_counter.observe_advancing();
                }
            }
        }
    }

    fn decrypt_application_stream_record(
        &mut self,
        record: &TlsRecord,
    ) -> io::Result<ApplicationStreamRecord> {
        let meta = ApplicationStreamRecordMeta::from_record(record, self.read_decryptor.sequence);
        let cipher_suite = self.read_decryptor.suite.name;

        log_application_stream_record(&meta);

        if let Err(err) = validate_client_application_record(record) {
            return Err(application_stream_record_error(err, &meta, cipher_suite));
        }

        trace!(
            stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
            direction = TLS13_APPLICATION_STREAM_DIRECTION,
            tls_record_content_type = %meta.content_type_name,
            legacy_version_hex = meta.legacy_version_hex(),
            record_payload_len = meta.record_payload_len,
            record_total_len = meta.record_total_len,
            decrypt_sequence_before = meta.decrypt_sequence,
            cipher_suite,
            "decrypting client application-data TLS record"
        );

        log_application_stream_decrypt_attempt(&meta, cipher_suite, &self.read_decryptor, record);

        let inner_plaintext =
            self.read_decryptor
                .decrypt_record_payload(record)
                .map_err(|err| {
                    log_application_stream_record_decrypt_failure(record, &meta);
                    application_stream_decrypt_error(err, &meta, cipher_suite)
                })?;

        let read_sequence_after = self.read_decryptor.sequence;
        log_application_stream_inner_plaintext(
            meta.decrypt_sequence,
            read_sequence_after,
            &inner_plaintext,
            cipher_suite,
        );

        let result = handle_application_stream_inner_plaintext(
            &mut self.read_decryptor,
            &inner_plaintext,
            meta.decrypt_sequence,
            &self.server_key_update_requested,
        )
        .map_err(|err| application_stream_decrypt_error(err, &meta, cipher_suite))?;

        if let ApplicationStreamRecord::Plaintext(plaintext) = &result {
            trace!(
                stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
                direction = TLS13_APPLICATION_STREAM_DIRECTION,
                decrypt_sequence = meta.decrypt_sequence,
                record_payload_len = meta.record_payload_len,
                record_total_len = meta.record_total_len,
                decrypted_plaintext_len = plaintext.len(),
                cipher_suite,
                "decrypted client application-data TLS record"
            );
            if debug_vless_plaintext_enabled() {
                let (preview_hex, preview_len) = vless_plaintext_debug_preview(plaintext);
                trace!(
                    stage = stages::TLS13_APPLICATION_STREAM_DECRYPT,
                    debug_plaintext_enabled = true,
                    decrypt_sequence = meta.decrypt_sequence,
                    decrypted_plaintext_preview_hex = preview_hex,
                    decrypted_plaintext_preview_len = preview_len,
                    "debug plaintext enabled"
                );
            }
        }

        Ok(result)
    }
}

struct Tls13ClientWriteState {
    write_encryptor: Tls13RecordEncryptor,
    ciphertext_write_buf: BytesMut,
    pending_write_plaintext_len: Option<usize>,
    server_key_update_requested: Arc<AtomicBool>,
    fatal_useless_overflow_alert_sent: bool,
}

impl Tls13ClientWriteState {
    fn new(
        write_encryptor: Tls13RecordEncryptor,
        server_key_update_requested: Arc<AtomicBool>,
    ) -> Self {
        Self {
            write_encryptor,
            ciphertext_write_buf: BytesMut::new(),
            pending_write_plaintext_len: None,
            server_key_update_requested,
            fatal_useless_overflow_alert_sent: false,
        }
    }

    async fn flush_pending_ciphertext_async<S>(&mut self, inner: &mut S) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.ciphertext_write_buf.is_empty() {
            inner.write_all(&self.ciphertext_write_buf).await?;
            self.ciphertext_write_buf.clear();
        }
        self.pending_write_plaintext_len = None;
        Ok(())
    }

    async fn send_useless_overflow_fatal_alert<S>(&mut self, inner: &mut S) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        if self.fatal_useless_overflow_alert_sent {
            return Ok(());
        }
        self.flush_pending_ciphertext_async(inner).await?;
        write_fatal_useless_overflow_alert(
            inner,
            &mut self.write_encryptor,
            &mut self.fatal_useless_overflow_alert_sent,
        )
        .await;
        Ok(())
    }

    fn encrypt_sequence(&self) -> u64 {
        self.write_encryptor.sequence
    }

    fn poll_write_encrypted_record<S>(
        &mut self,
        mut inner: Pin<&mut S>,
        cx: &mut Context<'_>,
        plaintext_len: usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.ciphertext_write_buf.is_empty() {
            match inner.as_mut().poll_write(cx, &self.ciphertext_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 1.3 application stream write returned zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let _ = self.ciphertext_write_buf.split_to(written);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }

        self.pending_write_plaintext_len = None;
        Poll::Ready(Ok(plaintext_len))
    }

    fn poll_flush_pending_ciphertext<S>(
        &mut self,
        mut inner: Pin<&mut S>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.ciphertext_write_buf.is_empty() {
            match inner.as_mut().poll_write(cx, &self.ciphertext_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 1.3 application stream write returned zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let _ = self.ciphertext_write_buf.split_to(written);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }

        self.pending_write_plaintext_len = None;
        Poll::Ready(Ok(()))
    }

    fn poll_write<S>(
        &mut self,
        inner: Pin<&mut S>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin,
    {
        if !self.ciphertext_write_buf.is_empty() {
            let pending = self
                .pending_write_plaintext_len
                .expect("pending plaintext length while encrypted write buffer is non-empty");
            return self.poll_write_encrypted_record(inner, cx, pending);
        }

        if self
            .server_key_update_requested
            .swap(false, Ordering::SeqCst)
        {
            match self.write_encryptor.encrypt_server_key_update_response() {
                Ok(record) => {
                    self.ciphertext_write_buf.extend_from_slice(&record);
                    self.pending_write_plaintext_len = Some(0);
                    return self.poll_write_encrypted_record(inner, cx, 0);
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let encrypt_sequence = self.write_encryptor.sequence;
        let cipher_suite = self.write_encryptor.suite.name;
        log_application_stream_encrypt_start(encrypt_sequence, buf.len(), cipher_suite, buf);

        match self.write_encryptor.encrypt_application_data(buf) {
            Ok(record) => {
                log_application_stream_encrypt_complete(&record);
                self.ciphertext_write_buf.extend_from_slice(&record);
                self.pending_write_plaintext_len = Some(buf.len());
                self.poll_write_encrypted_record(inner, cx, buf.len())
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

fn log_application_stream_split(read_sequence: u64, write_sequence: u64) {
    debug!(
        stage = stages::TLS13_APPLICATION_STREAM_SPLIT,
        direction = TLS13_APPLICATION_STREAM_DIRECTION,
        read_sequence_preserved = read_sequence,
        write_sequence_preserved = write_sequence,
        read_sequence_current = read_sequence,
        write_sequence_current = write_sequence,
        "split TLS application stream for bidirectional relay"
    );
}

/// Client-to-server TLS 1.3 application reader with exclusive decrypt state.
pub struct RealityTls13ClientReader<S> {
    inner: S,
    read: Tls13ClientReadState,
    direct_relay: Arc<AtomicBool>,
    direct_mode_active: bool,
    inbound_stats: Option<StatsSession>,
}

impl<S> RealityTls13ClientReader<S> {
    fn record_inbound_read(&self, before: usize, buf: &ReadBuf<'_>) {
        let bytes = buf.filled().len().saturating_sub(before) as u64;
        if let Some(stats) = self.inbound_stats.as_ref() {
            stats.record_inbound_uplink(bytes);
        }
    }

    pub fn client_decrypt_sequence(&self) -> u64 {
        self.read.decrypt_sequence()
    }

    pub fn direct_relay_enabled(&self) -> bool {
        self.direct_relay.load(Ordering::SeqCst)
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S> AsyncRead for RealityTls13ClientReader<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let filled_before = buf.filled().len();

        let direct_reader_enabled = this.direct_relay.load(Ordering::SeqCst);
        if direct_reader_enabled {
            if !this.direct_mode_active {
                // The TLS parser may already own bytes read ahead of COMMAND_DIRECT. Hand them
                // to the caller before the raw reader takes over, or direct relay would skip
                // and reorder application payload.
                if !this.read.ciphertext_read_buf.is_empty() {
                    this.read
                        .plaintext_read_buf
                        .extend_from_slice(&this.read.ciphertext_read_buf);
                    this.read.ciphertext_read_buf.clear();
                }
                this.direct_mode_active = true;
            }
            if !this.read.plaintext_read_buf.is_empty() {
                let to_copy = this.read.plaintext_read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read.plaintext_read_buf[..to_copy]);
                let _ = this.read.plaintext_read_buf.split_to(to_copy);
                this.record_inbound_read(filled_before, buf);
                return Poll::Ready(Ok(()));
            }
            let result = Pin::new(&mut this.inner).poll_read(cx, buf);
            this.record_inbound_read(filled_before, buf);
            return result;
        }

        if this.read.plaintext_read_buf.is_empty() {
            match this.read.fill_plaintext_read_buf(
                &mut this.inner,
                cx,
                direct_reader_enabled,
                false,
            )? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }

        if this.read.plaintext_read_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }

        let to_copy = this.read.plaintext_read_buf.len().min(buf.remaining());
        buf.put_slice(&this.read.plaintext_read_buf[..to_copy]);
        let _ = this.read.plaintext_read_buf.split_to(to_copy);
        this.record_inbound_read(filled_before, buf);
        Poll::Ready(Ok(()))
    }
}

/// Client-to-server TLS 1.3 application writer with exclusive encrypt state.
pub struct RealityTls13ClientWriter<S> {
    inner: S,
    write: Tls13ClientWriteState,
    direct_relay: Arc<AtomicBool>,
    inbound_stats: Option<StatsSession>,
}

impl<S> RealityTls13ClientWriter<S> {
    pub fn client_encrypt_sequence(&self) -> u64 {
        self.write.encrypt_sequence()
    }

    pub fn direct_relay_enabled(&self) -> bool {
        self.direct_relay.load(Ordering::SeqCst)
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Sends at most one encrypted fatal alert for useless-record tolerance overflow.
    pub(crate) async fn send_useless_overflow_fatal_alert(&mut self) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        self.write
            .send_useless_overflow_fatal_alert(&mut self.inner)
            .await
    }
}

impl<S> AsyncWrite for RealityTls13ClientWriter<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let result = if this.direct_relay.load(Ordering::SeqCst) {
            // DIRECT writes are raw socket bytes. A TLS record already accepted from a
            // caller must drain first, or a partial encrypted record can be overtaken
            // on the wire by raw application data.
            if !this.write.ciphertext_write_buf.is_empty() {
                let pending = this
                    .write
                    .pending_write_plaintext_len
                    .expect("pending plaintext length while encrypted write buffer is non-empty");
                this.write
                    .poll_write_encrypted_record(Pin::new(&mut this.inner), cx, pending)
            } else {
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }
        } else {
            this.write.poll_write(Pin::new(&mut this.inner), cx, buf)
        };
        if let (Poll::Ready(Ok(bytes)), Some(stats)) = (&result, this.inbound_stats.as_ref()) {
            stats.record_inbound_downlink(*bytes as u64);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        log_application_stream_writer_flush();
        let this = self.as_mut().get_mut();
        match this
            .write
            .poll_flush_pending_ciphertext(Pin::new(&mut this.inner), cx)?
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let pending_ciphertext_len = this.write.ciphertext_write_buf.len();
        // TODO: send encrypted TLS close_notify before transport shutdown.
        match this
            .write
            .poll_flush_pending_ciphertext(Pin::new(&mut this.inner), cx)?
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        log_application_stream_writer_shutdown(pending_ciphertext_len, false);
        Poll::Ready(Ok(()))
    }
}

/// Bidirectional relay adapter: read decrypts via [`RealityTls13ClientReader`], write encrypts via [`RealityTls13ClientWriter`].
pub struct RealityTls13RelayClient<R, W> {
    reader: R,
    writer: W,
    direct_relay: ApplicationStreamDirectRelay,
}

impl<R, W> RealityTls13RelayClient<R, W> {
    pub fn new(reader: R, writer: W, direct_relay: ApplicationStreamDirectRelay) -> Self {
        Self {
            reader,
            writer,
            direct_relay,
        }
    }

    pub fn enable_reader_direct_relay(&self) {
        self.direct_relay.enable_reader();
    }

    pub fn enable_writer_direct_relay(&self) {
        self.direct_relay.enable_writer();
    }

    pub fn direct_relay_enabled(&self) -> bool {
        self.direct_relay.is_enabled()
    }
}

impl<R, W> AsyncRead for RealityTls13RelayClient<R, W>
where
    R: AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl<R, W> AsyncWrite for RealityTls13RelayClient<R, W>
where
    W: AsyncWrite + Unpin,
    R: Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// REALITY TLS 1.3 application-data stream adapter.
pub struct RealityTls13ApplicationStream<S> {
    inner: S,
    read: Tls13ClientReadState,
    write: Tls13ClientWriteState,
    relay_split_guard: ApplicationStreamRelaySplitGuard,
    inbound_stats: Option<StatsSession>,
}

impl<S> RealityTls13ApplicationStream<S> {
    pub fn new(
        inner: S,
        read_decryptor: Tls13RecordDecryptor,
        write_encryptor: Tls13RecordEncryptor,
    ) -> Self {
        Self::new_with_tolerance(
            inner,
            read_decryptor,
            write_encryptor,
            UselessRecordTolerance::DEFAULT,
        )
    }

    pub fn new_with_tolerance(
        inner: S,
        read_decryptor: Tls13RecordDecryptor,
        write_encryptor: Tls13RecordEncryptor,
        useless_tolerance: UselessRecordTolerance,
    ) -> Self {
        let server_key_update_requested = Arc::new(AtomicBool::new(false));
        Self {
            inner,
            read: Tls13ClientReadState::new(
                read_decryptor,
                Arc::clone(&server_key_update_requested),
                useless_tolerance,
            ),
            write: Tls13ClientWriteState::new(write_encryptor, server_key_update_requested),
            relay_split_guard: ApplicationStreamRelaySplitGuard::new(),
            inbound_stats: None,
        }
    }

    /// Attach inbound system accounting at the decrypted REALITY application
    /// boundary, matching Xray's post-handshake `CounterConnection` layer.
    pub fn with_inbound_stats(mut self, stats: Option<StatsSession>) -> Self {
        self.inbound_stats = stats;
        self
    }

    pub fn client_decrypt_sequence(&self) -> u64 {
        self.read.decrypt_sequence()
    }

    pub fn client_encrypt_sequence(&self) -> u64 {
        self.write.encrypt_sequence()
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Sends at most one encrypted fatal alert for useless-record tolerance overflow.
    pub(crate) async fn send_useless_overflow_fatal_alert(&mut self) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        self.write
            .send_useless_overflow_fatal_alert(&mut self.inner)
            .await
    }

    /// Splits into exclusive reader/writer halves for bidirectional relay.
    ///
    /// Decrypt state moves into the reader; encrypt state moves into the writer.
    /// Each half owns one [`tokio::io`] socket half so only one task reads ciphertext.
    pub fn split_for_relay(self) -> io::Result<RealityTls13RelaySplit<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let read_sequence = self.read.decrypt_sequence();
        let write_sequence = self.write.encrypt_sequence();
        self.relay_split_guard.mark_split()?;
        log_application_stream_split(read_sequence, write_sequence);

        let inbound_stats = self.inbound_stats;
        let (reader_direct, writer_direct) = ApplicationStreamDirectRelay::new_shared();
        let direct_relay = ApplicationStreamDirectRelay::from_shared(
            Arc::clone(&reader_direct),
            Arc::clone(&writer_direct),
        );

        let (read_half, write_half) = split(self.inner);
        Ok(RealityTls13RelaySplit {
            reader: RealityTls13ClientReader {
                inner: read_half,
                read: self.read,
                direct_relay: reader_direct,
                direct_mode_active: false,
                inbound_stats: inbound_stats.clone(),
            },
            writer: RealityTls13ClientWriter {
                inner: write_half,
                write: self.write,
                direct_relay: writer_direct,
                inbound_stats,
            },
            direct_relay,
        })
    }

    /// Reads and decrypts one client ApplicationData record.
    pub async fn read_plaintext_chunk(&mut self) -> io::Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if self.read.read_eof {
                return Ok(Vec::new());
            }

            let record = match self.read.read_tls_record(&mut self.inner).await? {
                Some(record) => record,
                None => return Ok(Vec::new()),
            };
            match self.read.decrypt_application_stream_record(&record)? {
                ApplicationStreamRecord::Plaintext(plaintext) => return Ok(plaintext),
                ApplicationStreamRecord::PeerClosed => {
                    self.read.read_eof = true;
                    return Ok(Vec::new());
                }
                ApplicationStreamRecord::PostHandshakeConsumed => {}
            }
        }
    }

    /// Encrypts and writes one server ApplicationData record.
    pub async fn write_plaintext_all(&mut self, data: &[u8]) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let record = self.write.write_encryptor.encrypt_application_data(data)?;
        self.inner.write_all(&record).await?;
        Ok(())
    }
}

impl<S> AsyncRead for RealityTls13ApplicationStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if this.read.plaintext_read_buf.is_empty() {
            match this
                .read
                .fill_plaintext_read_buf(&mut this.inner, cx, false, false)?
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {}
            }
        }

        if this.read.plaintext_read_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }

        let to_copy = this.read.plaintext_read_buf.len().min(buf.remaining());
        buf.put_slice(&this.read.plaintext_read_buf[..to_copy]);
        let _ = this.read.plaintext_read_buf.split_to(to_copy);
        if let Some(stats) = this.inbound_stats.as_ref() {
            stats.record_inbound_uplink(to_copy as u64);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncWrite for RealityTls13ApplicationStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let result = this.write.poll_write(Pin::new(&mut this.inner), cx, buf);
        if let (Poll::Ready(Ok(bytes)), Some(stats)) = (&result, this.inbound_stats.as_ref()) {
            stats.record_inbound_downlink(*bytes as u64);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this
            .write
            .poll_flush_pending_ciphertext(Pin::new(&mut this.inner), cx)?
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let pending_ciphertext_len = this.write.ciphertext_write_buf.len();
        log_application_stream_writer_shutdown(pending_ciphertext_len, true);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Writer side capable of emitting the useless-record overflow fatal alert.
pub trait Tls13OverflowAlertWriter {
    fn send_useless_overflow_fatal_alert(
        &mut self,
    ) -> impl std::future::Future<Output = io::Result<()>>;
}

impl<S> Tls13OverflowAlertWriter for RealityTls13ClientWriter<S>
where
    S: AsyncWrite + Unpin,
{
    fn send_useless_overflow_fatal_alert(
        &mut self,
    ) -> impl std::future::Future<Output = io::Result<()>> {
        RealityTls13ClientWriter::send_useless_overflow_fatal_alert(self)
    }
}

/// Bidirectional relay for split TLS 1.3 halves with useless-record overflow alert handling.
///
/// The writer remains the sole owner of outbound TLS encrypt state. When the reader side
/// returns a useless-record overflow error, this function emits one fatal alert via the writer
/// before propagating the original overflow error.
pub async fn relay_tls13_split_bidirectional<S, T>(
    reader: RealityTls13ClientReader<ReadHalf<S>>,
    writer: RealityTls13ClientWriter<WriteHalf<S>>,
    outbound: T,
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    relay_split_bidirectional_with_overflow_alert(reader, writer, outbound).await
}

/// REALITY split relay using the routed Freedom timeout policy while retaining
/// the useless-record overflow alert path and directional half-close behavior.
pub async fn relay_tls13_split_bidirectional_with_timeouts<S, T>(
    reader: RealityTls13ClientReader<ReadHalf<S>>,
    writer: RealityTls13ClientWriter<WriteHalf<S>>,
    outbound: T,
    timeouts: crate::vless::policy::VlessTimeoutPolicy,
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    relay_split_bidirectional_with_overflow_alert_and_timeouts(reader, writer, outbound, timeouts)
        .await
}

/// Split reader/writer relay with useless-record overflow alert emission on the alert writer.
pub async fn relay_split_bidirectional_with_overflow_alert<R, W, T>(
    mut reader: R,
    mut writer: W,
    outbound: T,
) -> io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Tls13OverflowAlertWriter,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut outbound_reader, mut outbound_writer) = tokio::io::split(outbound);

    tokio::select! {
        res = tokio::io::copy(&mut reader, &mut outbound_writer) => {
            let client_to_dest = match res {
                Ok(bytes) => bytes,
                Err(err) => return handle_split_relay_reader_overflow(&mut writer, err).await,
            };
            let dest_to_client = tokio::io::copy(&mut outbound_reader, &mut writer)
                .await
                .unwrap_or(0);
            Ok((client_to_dest, dest_to_client))
        }
        res = tokio::io::copy(&mut outbound_reader, &mut writer) => {
            let dest_to_client = res?;
            let client_to_dest = match tokio::io::copy(&mut reader, &mut outbound_writer).await {
                Ok(bytes) => bytes,
                Err(err) => return handle_split_relay_reader_overflow(&mut writer, err).await,
            };
            Ok((client_to_dest, dest_to_client))
        }
    }
}

pub async fn relay_split_bidirectional_with_overflow_alert_and_timeouts<R, W, T>(
    mut reader: R,
    mut writer: W,
    outbound: T,
    timeouts: crate::vless::policy::VlessTimeoutPolicy,
) -> io::Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Tls13OverflowAlertWriter,
    T: AsyncRead + AsyncWrite + Unpin,
{
    if timeouts.connection_idle.is_zero() {
        return Err(io::Error::new(
            ErrorKind::TimedOut,
            "freedom connection idle timeout",
        ));
    }

    let activity = Arc::new(AtomicBool::new(false));
    let (mut outbound_reader, mut outbound_writer) = split(outbound);
    let uplink_activity = Arc::clone(&activity);
    let downlink_activity = Arc::clone(&activity);
    let mut uplink = Box::pin(copy_with_activity(
        &mut reader,
        &mut outbound_writer,
        uplink_activity,
    ));
    let mut downlink = Box::pin(copy_with_activity(
        &mut outbound_reader,
        &mut writer,
        downlink_activity,
    ));
    let mut uplink_active = true;
    let mut downlink_active = true;
    let mut timeout = timeouts.connection_idle;
    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut uplink_bytes = 0;
    let mut downlink_bytes = 0;

    loop {
        if !uplink_active && !downlink_active {
            return Ok((uplink_bytes, downlink_bytes));
        }
        tokio::select! {
            result = &mut uplink, if uplink_active => {
                match result {
                    Ok(bytes) => {
                        uplink_bytes = bytes;
                        uplink_active = false;
                        if downlink_active {
                            timeout = timeouts.downlink_only;
                            if timeout.is_zero() {
                                return Err(io::Error::new(ErrorKind::TimedOut, "freedom downlink-only timeout"));
                            }
                            activity.store(false, Ordering::Release);
                            deadline = tokio::time::Instant::now() + timeout;
                        }
                    }
                    Err(err) => {
                        drop(uplink);
                        drop(downlink);
                        return handle_split_relay_reader_overflow(&mut writer, err).await;
                    }
                }
            }
            result = &mut downlink, if downlink_active => {
                downlink_bytes = result?;
                downlink_active = false;
                if uplink_active {
                    timeout = timeouts.uplink_only;
                    if timeout.is_zero() {
                        return Err(io::Error::new(ErrorKind::TimedOut, "freedom uplink-only timeout"));
                    }
                    activity.store(false, Ordering::Release);
                    deadline = tokio::time::Instant::now() + timeout;
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                if activity.swap(false, Ordering::AcqRel) {
                    deadline += timeout;
                } else {
                    return Err(io::Error::new(ErrorKind::TimedOut, "freedom connection idle timeout"));
                }
            }
        }
    }
}

async fn copy_with_activity<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: Arc<AtomicBool>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 8192];
    let mut copied = 0u64;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(copied);
        }
        writer.write_all(&buffer[..read]).await?;
        copied += read as u64;
        activity.store(true, Ordering::Release);
    }
}

/// Mux/control-plane inbound over split TLS halves (prefix served on read path only).
pub struct SplitMuxInbound<R, W> {
    reader: crate::tls::PrefixedReader<R>,
    writer: W,
}

impl<R, W> SplitMuxInbound<R, W> {
    pub fn new(reader: R, writer: W, initial_payload: Vec<u8>) -> Self {
        Self {
            reader: crate::tls::PrefixedReader::new(reader, initial_payload),
            writer,
        }
    }
}

impl<R, W> SplitMuxInbound<R, W>
where
    W: Tls13OverflowAlertWriter,
{
    /// Sends at most one encrypted fatal alert for useless-record tolerance overflow.
    pub async fn send_useless_overflow_fatal_alert(&mut self) -> io::Result<()> {
        self.writer.send_useless_overflow_fatal_alert().await
    }
}

impl<R, W> AsyncRead for SplitMuxInbound<R, W>
where
    R: AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().reader).poll_read(cx, buf)
    }
}

impl<R, W> AsyncWrite for SplitMuxInbound<R, W>
where
    W: AsyncWrite + Unpin,
    R: Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_shutdown(cx)
    }
}

pub(crate) async fn handle_split_relay_reader_overflow<W>(
    writer: &mut W,
    err: io::Error,
) -> io::Result<(u64, u64)>
where
    W: Tls13OverflowAlertWriter,
{
    if useless_record_overflow_limit(&err).is_some() {
        // The alert is best effort; preserve the reader's protocol error even if the peer has
        // already gone away while we try to send it.
        let _ = writer.send_useless_overflow_fatal_alert().await;
    }
    Err(err)
}

fn try_take_tls_record(buf: &mut BytesMut) -> io::Result<Option<TlsRecord>> {
    if buf.len() < TLS_RECORD_HEADER_LEN {
        return Ok(None);
    }

    let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_len = TLS_RECORD_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS record length overflow"))?;

    if buf.len() < record_len {
        return Ok(None);
    }

    let raw = buf.split_to(record_len).to_vec();
    let content_type = parse_tls_record_content_type(raw[0]);
    let legacy_version = [raw[1], raw[2]];

    Ok(Some(TlsRecord {
        content_type,
        legacy_version,
        raw,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsCiphertextEofKind {
    CleanBetweenRecords,
    TruncatedHeader,
    TruncatedBody {
        buffered_len: usize,
        expected_record_len: usize,
    },
}

fn classify_tls_ciphertext_eof(buf: &BytesMut) -> TlsCiphertextEofKind {
    if buf.is_empty() {
        return TlsCiphertextEofKind::CleanBetweenRecords;
    }
    if buf.len() < TLS_RECORD_HEADER_LEN {
        return TlsCiphertextEofKind::TruncatedHeader;
    }
    let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_len = TLS_RECORD_HEADER_LEN
        .checked_add(payload_len)
        .unwrap_or(TLS_RECORD_HEADER_LEN);
    if buf.len() < record_len {
        TlsCiphertextEofKind::TruncatedBody {
            buffered_len: buf.len(),
            expected_record_len: record_len,
        }
    } else {
        TlsCiphertextEofKind::CleanBetweenRecords
    }
}

fn tls_incomplete_record_error(
    kind: TlsCiphertextEofKind,
    buf: &BytesMut,
    direct_reader_enabled: bool,
    direct_writer_enabled: bool,
) -> io::Error {
    let mode = if direct_reader_enabled {
        "direct_reader"
    } else {
        "tls_framed"
    };
    let buffered_header_len = buf.len().min(TLS_RECORD_HEADER_LEN);
    let buffered_record_len = buf.len();
    let (expected_record_len, detail) = match kind {
        TlsCiphertextEofKind::CleanBetweenRecords => {
            unreachable!("clean EOF must not produce incomplete-record error")
        }
        TlsCiphertextEofKind::TruncatedHeader => (None, "eof mid TLS record header"),
        TlsCiphertextEofKind::TruncatedBody {
            expected_record_len,
            ..
        } => (Some(expected_record_len), "eof mid TLS record body"),
    };
    let expected_record_len = expected_record_len
        .map(|len| len.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!(
            "TLS 1.3 application stream closed before a complete record ({detail}; \
             mode={mode} buffered_header_len={buffered_header_len} \
             buffered_record_len={buffered_record_len} expected_record_len={expected_record_len} \
             direct_reader_enabled={direct_reader_enabled} \
             direct_writer_enabled={direct_writer_enabled})",
        ),
    )
}

fn poll_read_tls_record<S>(
    mut inner: Pin<&mut S>,
    ciphertext_read_buf: &mut BytesMut,
    cx: &mut Context<'_>,
    direct_reader_enabled: bool,
    direct_writer_enabled: bool,
) -> Poll<io::Result<Option<TlsRecord>>>
where
    S: AsyncRead + Unpin,
{
    loop {
        if let Some(record) = try_take_tls_record(ciphertext_read_buf)? {
            return Poll::Ready(Ok(Some(record)));
        }

        let mut chunk = [0u8; 4096];
        let mut read_buf = ReadBuf::new(&mut chunk);
        match inner.as_mut().poll_read(cx, &mut read_buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                if read_buf.filled().is_empty() {
                    return Poll::Ready(match classify_tls_ciphertext_eof(ciphertext_read_buf) {
                        TlsCiphertextEofKind::CleanBetweenRecords => Ok(None),
                        kind => Err(tls_incomplete_record_error(
                            kind,
                            ciphertext_read_buf,
                            direct_reader_enabled,
                            direct_writer_enabled,
                        )),
                    });
                }
                ciphertext_read_buf.extend_from_slice(read_buf.filled());
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/reality/tls13/stream.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/unit/reality/tls13/stream_perf_audit.rs"]
mod stream_perf_audit;

#[cfg(test)]
#[path = "../../../tests/unit/reality/tls13/useless_overflow_alert.rs"]
mod useless_overflow_alert_tests;
