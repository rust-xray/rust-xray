//! REALITY client-side handshake for outbound connections.
//!
//! Produces exactly what the server-side pre-auth path verifies: the auth
//! X25519 share doubles as the TLS 1.3 `key_share`, and the 32-byte
//! `session_id` carries the AES-256-GCM auth block (HKDF-derived key over the
//! X25519 shared secret with the server's *static* public key). The TLS 1.3
//! key schedule, record crypto, transcript, and application stream reuse the
//! shared `tls13` machinery.
//!
//! Scope: X25519 key exchange only. When the server mirrors an
//! X25519MLKEM768 target group the handshake fails fast with `Unsupported`.
//! ClientHello fingerprint parity with uTLS is not implemented; this is a
//! minimal, spec-shaped ClientHello (same class of divergence as the
//! rustls-based post-handshake probes).

use std::io::{Error, ErrorKind};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::reality::tls13::{
    build_finished, compute_finished_verify_data, derive_application_traffic_secrets,
    derive_finished_key, derive_handshake_traffic_secrets, derive_traffic_key, hash_len,
    read_tls_record_from_stream, resolve_tls13_cipher_suite, verify_finished_data,
    RealityTls13ApplicationStream, Tls13CipherSuite, Tls13RecordDecryptor, Tls13RecordEncryptor,
    TranscriptHash, HANDSHAKE_TYPE_CERTIFICATE, HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
    HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS, HANDSHAKE_TYPE_FINISHED, NAMED_GROUP_X25519,
};
use crate::tls::records::{build_handshake_record, TlsRecord, TlsRecordContentType};
use crate::tls::server_hello::{parse_server_hello_key_share, parse_tls_server_hello_handshake};

/// Default client version sent in the auth block (Xray-compatible default
/// `minClientVer` floor `26.3.27`).
pub const DEFAULT_REALITY_CLIENT_VERSION: [u8; 4] = [26, 3, 27, 0];

/// Offset of the 32-byte `session_id` inside a ClientHello handshake message
/// (mirrors the server-side AAD zeroing offset).
const CLIENT_HELLO_SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const AUTH_NONCE_LEN: usize = 12;
const AUTH_PLAINTEXT_LEN: usize = 16;

const EXTENSION_SERVER_NAME: u16 = 0x0000;
const EXTENSION_SUPPORTED_GROUPS: u16 = 0x000a;
const EXTENSION_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXTENSION_KEY_SHARE: u16 = 0x0033;

/// Bound for skipped useless records (CCS and friends) during the server
/// flight, matching the server-side default tolerance.
const MAX_USELESS_RECORDS: usize = 32;

/// Validated REALITY client dial parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    /// SNI sent in the ClientHello (must be in the server's `serverNames`).
    pub server_name: String,
    /// Server static X25519 public key (`realitySettings.publicKey`).
    pub server_public_key: [u8; 32],
    /// `realitySettings.shortId` (right-padded with zeros to 8 bytes).
    pub short_id: [u8; 8],
    /// Version sent in the auth block.
    pub client_version: [u8; 4],
}

impl RealityClientConfig {
    /// Validate simplified outbound `realitySettings`.
    pub fn from_outbound_settings(
        settings: &crate::config::xray::raw::RealityOutboundClientSettingsObject,
    ) -> std::io::Result<Self> {
        let server_name = settings
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "vless outbound reality: serverName is required",
                )
            })?
            .to_string();
        let public_key_b64 = settings
            .public_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "vless outbound reality: publicKey is required",
                )
            })?;
        let public_key_bytes = URL_SAFE_NO_PAD.decode(public_key_b64).map_err(|err| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("vless outbound reality: invalid publicKey base64: {err}"),
            )
        })?;
        let server_public_key: [u8; 32] =
            public_key_bytes.try_into().map_err(|bytes: Vec<u8>| {
                Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "vless outbound reality: publicKey must be 32 bytes, got {}",
                        bytes.len()
                    ),
                )
            })?;
        let mut short_id = [0u8; 8];
        if let Some(short_id_hex) = settings
            .short_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let decoded =
                crate::reality::short_id::parse_short_id_hex(short_id_hex).map_err(|err| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        format!("vless outbound reality: {err}"),
                    )
                })?;
            short_id[..decoded.len()].copy_from_slice(&decoded);
        }
        Ok(Self {
            server_name,
            server_public_key,
            short_id,
            client_version: DEFAULT_REALITY_CLIENT_VERSION,
        })
    }
}

/// Performs the REALITY client handshake over `stream` and returns the TLS 1.3
/// application stream (VLESS rides directly on top).
pub async fn connect_reality_client<S>(
    mut stream: S,
    config: &RealityClientConfig,
) -> std::io::Result<RealityTls13ApplicationStream<S>>
where
    S: tokio::io::AsyncRead + AsyncWriteExt + Unpin,
{
    // One X25519 keypair serves both the REALITY auth (with the server's
    // static public key) and the TLS 1.3 key share (with the server's
    // ephemeral ServerHello share).
    let client_secret = Zeroizing::new(StaticSecret::random());

    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);

    let (client_hello_message, session_id) =
        build_auth_client_hello(&client_secret, &random, config)?;

    stream
        .write_all(&build_handshake_record(&client_hello_message)?)
        .await?;
    stream.flush().await?;

    // --- ServerHello ---
    let server_hello_record = read_next_meaningful_record(&mut stream).await?;
    if server_hello_record.content_type != TlsRecordContentType::Handshake {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "reality client: expected ServerHello handshake record",
        ));
    }
    let server_hello = parse_tls_server_hello_handshake(server_hello_record.payload())?;
    if server_hello.session_id_echo != session_id {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "reality client: ServerHello session_id echo mismatch",
        ));
    }
    let suite = resolve_tls13_cipher_suite(server_hello.cipher_suite)?;
    let key_share_body = server_hello
        .get_extension(EXTENSION_KEY_SHARE)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "reality client: ServerHello missing key_share extension",
            )
        })?;
    let server_share = parse_server_hello_key_share(key_share_body)?;
    if server_share.group != NAMED_GROUP_X25519 || server_share.key_exchange.len() != 32 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "reality client: only X25519 server key shares are supported",
        ));
    }
    let mut server_share_bytes = [0u8; 32];
    server_share_bytes.copy_from_slice(&server_share.key_exchange);

    // --- transcript and handshake secrets ---
    let mut transcript = TranscriptHash::new(suite.hash);
    transcript.update(&client_hello_message);
    transcript.update(server_hello_record.payload());
    let handshake_shared =
        Zeroizing::new(client_secret.diffie_hellman(&PublicKey::from(server_share_bytes)));
    let handshake_secrets =
        derive_handshake_traffic_secrets(suite, handshake_shared.as_bytes(), &transcript.digest())?;

    // --- encrypted server flight: EE, Certificate, CertificateVerify, Finished ---
    let mut server_decryptor = Tls13RecordDecryptor::with_traffic_secret(
        suite,
        derive_traffic_key(suite, &handshake_secrets.server_handshake_traffic_secret)?,
        handshake_secrets.server_handshake_traffic_secret.clone(),
    )?;
    let mut server_finished_verified = false;
    let mut useless_records = 0usize;
    while !server_finished_verified {
        let record = read_tls_record_from_stream(&mut stream).await?;
        match record.content_type {
            TlsRecordContentType::ChangeCipherSpec => {
                useless_records += 1;
                if useless_records > MAX_USELESS_RECORDS {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "reality client: too many useless records before Finished",
                    ));
                }
            }
            TlsRecordContentType::ApplicationData => {
                let message = server_decryptor.decrypt_handshake_record(&record)?;
                match message.first() {
                    Some(&HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS)
                    | Some(&HANDSHAKE_TYPE_CERTIFICATE)
                    | Some(&HANDSHAKE_TYPE_CERTIFICATE_VERIFY) => {
                        transcript.update(&message);
                    }
                    Some(&HANDSHAKE_TYPE_FINISHED) => {
                        let verify_data = parse_finished_verify_data(&message, suite)?;
                        let finished_key = derive_finished_key(
                            suite,
                            &handshake_secrets.server_handshake_traffic_secret,
                        )?;
                        let transcript_hash = transcript.digest();
                        if !verify_finished_data(
                            suite,
                            &finished_key,
                            &transcript_hash,
                            &verify_data,
                        )? {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "reality client: server Finished verification failed",
                            ));
                        }
                        transcript.update(&message);
                        server_finished_verified = true;
                    }
                    other => {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            format!(
                                "reality client: unexpected handshake message type in flight: {other:?}"
                            ),
                        ))
                    }
                }
            }
            TlsRecordContentType::Alert => {
                return Err(Error::new(
                    ErrorKind::ConnectionAborted,
                    "reality client: alert during server flight",
                ));
            }
            TlsRecordContentType::Handshake => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "reality client: unexpected cleartext handshake record after ServerHello",
                ));
            }
            TlsRecordContentType::Unknown(_) => {
                useless_records += 1;
                if useless_records > MAX_USELESS_RECORDS {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "reality client: too many useless records before Finished",
                    ));
                }
            }
        }
    }

    // --- client Finished ---
    // Application secrets use the transcript through server Finished
    // (mirrors the server-side `application_secret_transcript_hash`).
    let application_transcript_hash = transcript.digest();
    let client_finished_key =
        derive_finished_key(suite, &handshake_secrets.client_handshake_traffic_secret)?;
    let client_verify_data =
        compute_finished_verify_data(suite, &client_finished_key, &application_transcript_hash)?;
    let client_finished = build_finished(&client_verify_data)?;
    let mut client_encryptor = Tls13RecordEncryptor::with_traffic_secret(
        suite,
        derive_traffic_key(suite, &handshake_secrets.client_handshake_traffic_secret)?,
        handshake_secrets.client_handshake_traffic_secret.clone(),
    )?;
    let client_finished_record = client_encryptor.encrypt_handshake_message(&client_finished)?;
    stream.write_all(&client_finished_record).await?;
    stream.flush().await?;

    // --- application traffic ---
    let application_secrets = derive_application_traffic_secrets(
        suite,
        &handshake_secrets.handshake_secret,
        &application_transcript_hash,
    )?;
    let app_decryptor = Tls13RecordDecryptor::with_traffic_secret(
        suite,
        derive_traffic_key(
            suite,
            &application_secrets.server_application_traffic_secret,
        )?,
        application_secrets.server_application_traffic_secret,
    )?;
    let app_encryptor = Tls13RecordEncryptor::with_traffic_secret(
        suite,
        derive_traffic_key(
            suite,
            &application_secrets.client_application_traffic_secret,
        )?,
        application_secrets.client_application_traffic_secret,
    )?;

    Ok(RealityTls13ApplicationStream::new(
        stream,
        app_decryptor,
        app_encryptor,
    ))
}

/// Reads records until a non-CCS record appears (bounded), returning it.
async fn read_next_meaningful_record<S>(stream: &mut S) -> std::io::Result<TlsRecord>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut useless = 0usize;
    loop {
        let record = read_tls_record_from_stream(stream).await?;
        match record.content_type {
            TlsRecordContentType::ChangeCipherSpec | TlsRecordContentType::Unknown(_) => {
                useless += 1;
                if useless > MAX_USELESS_RECORDS {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "reality client: too many useless records before ServerHello",
                    ));
                }
            }
            other => {
                return Ok(TlsRecord {
                    content_type: other,
                    ..record
                })
            }
        }
    }
}

/// Builds the ClientHello handshake message with the REALITY auth encrypted
/// into its `session_id`, returning the message and the session_id bytes.
fn build_auth_client_hello(
    client_secret: &StaticSecret,
    random: &[u8; 32],
    config: &RealityClientConfig,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let client_public = PublicKey::from(client_secret);
    let server_public = PublicKey::from(config.server_public_key);
    let auth_shared = Zeroizing::new(client_secret.diffie_hellman(&server_public));
    let hk = Hkdf::<Sha256>::new(Some(&random[..20]), auth_shared.as_bytes());
    let mut auth_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"REALITY", auth_key.as_mut())
        .map_err(|err| Error::new(ErrorKind::InvalidData, format!("HKDF expand failed: {err}")))?;

    let mut plaintext = [0u8; AUTH_PLAINTEXT_LEN];
    plaintext[0..4].copy_from_slice(&config.client_version);
    plaintext[4..8].copy_from_slice(&unix_time_seconds()?.to_be_bytes());
    plaintext[8..16].copy_from_slice(&config.short_id);

    let mut message = build_client_hello_message(&client_public, random, config)?;
    debug_assert_eq!(
        message[CLIENT_HELLO_SESSION_ID_OFFSET - 1] as usize,
        SESSION_ID_LEN
    );

    let mut aad = message.clone();
    aad[CLIENT_HELLO_SESSION_ID_OFFSET..CLIENT_HELLO_SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);

    let cipher = Aes256Gcm::new_from_slice(auth_key.as_slice()).map_err(|err| {
        Error::new(
            ErrorKind::InvalidData,
            format!("REALITY AEAD key invalid: {err}"),
        )
    })?;
    let nonce = &random[20..20 + AUTH_NONCE_LEN];
    let session_id = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::new(ErrorKind::InvalidData, "REALITY session_id encrypt failed"))?;
    if session_id.len() != SESSION_ID_LEN {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "REALITY session_id ciphertext has unexpected length",
        ));
    }

    message[CLIENT_HELLO_SESSION_ID_OFFSET..CLIENT_HELLO_SESSION_ID_OFFSET + SESSION_ID_LEN]
        .copy_from_slice(&session_id);
    Ok((message, session_id))
}

/// Serializes the minimal TLS 1.3 ClientHello with a zeroed session_id
/// placeholder (the auth block is patched in afterwards).
fn build_client_hello_message(
    client_public: &PublicKey,
    random: &[u8; 32],
    config: &RealityClientConfig,
) -> std::io::Result<Vec<u8>> {
    let server_name = config.server_name.as_bytes();
    if server_name.is_empty() || server_name.len() > u16::MAX as usize {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "reality client: serverName is required",
        ));
    }
    let mut sni_body = Vec::with_capacity(5 + server_name.len());
    sni_body.extend_from_slice(&(server_name.len() as u16 + 3).to_be_bytes());
    sni_body.push(0x00);
    sni_body.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(server_name);

    let supported_groups_body = [0x00, 0x02, 0x00, 0x1d];
    let signature_algorithms_body = [
        0x00, 0x06, // list byte-length (three 2-byte schemes)
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rs256_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
    ];
    // one TLS 1.3 version: list byte-length 1 + [0x0304]
    let supported_versions_body = [0x02, 0x03, 0x04];
    let mut key_share_body = Vec::with_capacity(38);
    key_share_body.extend_from_slice(&[0x00, 0x24]); // client shares list length (36)
    key_share_body.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
    key_share_body.extend_from_slice(&32u16.to_be_bytes());
    key_share_body.extend_from_slice(client_public.as_bytes());

    let mut extensions = Vec::new();
    push_extension(&mut extensions, EXTENSION_SERVER_NAME, &sni_body);
    push_extension(
        &mut extensions,
        EXTENSION_SUPPORTED_GROUPS,
        &supported_groups_body,
    );
    push_extension(
        &mut extensions,
        EXTENSION_SIGNATURE_ALGORITHMS,
        &signature_algorithms_body,
    );
    push_extension(
        &mut extensions,
        EXTENSION_SUPPORTED_VERSIONS,
        &supported_versions_body,
    );
    push_extension(&mut extensions, EXTENSION_KEY_SHARE, &key_share_body);

    // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    let cipher_suites: [u8; 6] = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03];

    let mut extensions_block = Vec::with_capacity(2 + extensions.len());
    extensions_block.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    extensions_block.extend_from_slice(&extensions);

    let body_len =
        2 + 32 + 1 + SESSION_ID_LEN + 2 + cipher_suites.len() + 1 + 1 + extensions_block.len();
    let mut message = Vec::with_capacity(4 + body_len);
    message.push(0x01); // handshake type ClientHello
    message.extend_from_slice(&(body_len as u32).to_be_bytes()[1..4]);
    message.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    message.extend_from_slice(random);
    message.push(SESSION_ID_LEN as u8);
    message.extend_from_slice(&[0u8; SESSION_ID_LEN]); // auth placeholder
    message.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    message.extend_from_slice(&cipher_suites);
    message.push(1); // compression methods length
    message.push(0x00); // null compression
    message.extend_from_slice(&extensions_block);
    Ok(message)
}

fn push_extension(out: &mut Vec<u8>, extension_type: u16, body: &[u8]) {
    out.extend_from_slice(&extension_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn parse_finished_verify_data(message: &[u8], suite: Tls13CipherSuite) -> std::io::Result<Vec<u8>> {
    let expected = hash_len(suite.hash);
    if message.len() < 4 || message[0] != HANDSHAKE_TYPE_FINISHED {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "reality client: malformed server Finished message",
        ));
    }
    // Handshake message length is a 3-byte big-endian field.
    let len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if message.len() < 4 + len || len != expected {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "reality client: server Finished verify_data length mismatch",
        ));
    }
    Ok(message[4..4 + len].to_vec())
}

fn unix_time_seconds() -> std::io::Result<u32> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Error::other(err.to_string()))?
        .as_secs();
    u32::try_from(secs).map_err(|_| Error::new(ErrorKind::InvalidData, "unix time out of range"))
}

#[cfg(test)]
#[path = "../../tests/unit/reality/client.rs"]
mod tests;
