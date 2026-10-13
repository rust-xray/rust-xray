//! Client-side 1-RTT session material and handshake response boundaries.
//!
//! Mirrors upstream client wrapping order after handshake:
//! write: plaintext → CommonConn AEAD → optional random XorConn (united+IV) → socket
//! read:  socket → optional random XorConn (united+ticket) → CommonConn AEAD → plaintext

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::reality::key_share::{MLKEM768_CIPHERTEXT_LEN, MLKEM768_ENCAPSULATION_KEY_LEN};

use super::aead::TrafficAead;
use super::config::{Mlkem768X25519PlusConfig, Mlkem768X25519PlusOutboundConfig, XorMode};
use super::handshake::{
    prefer_aes_hardware, TrafficDirectionKeys, ENCRYPTED_TICKET_LEN, NFS_ENCRYPTED_LENGTH_LEN,
    PFS_SERVER_EXCHANGE_LEN,
};
use super::hybrid::{compose_pfs_key, compose_united_key, encode_length, UNITED_KEY_LEN};
use super::keys::OutboundNfsKey;
use super::mlkem::{decapsulate_mlkem768, encapsulate_mlkem768};
use super::nonce::MAX_NONCE;
use super::padding::{create_padding_lengths, OsDrawRng, SeededRng};
use super::stream::{
    poll_encrypted_flush, poll_encrypted_read, poll_encrypted_write, EncryptedReader,
    EncryptedWriter, XorTrafficReader, XorTrafficWriter,
};
use super::xor::CtrStream;

/// Material captured while building a client hello (test/outbound handshake helpers).
#[derive(Debug, Clone)]
pub struct ClientHelloMaterial {
    pub iv: [u8; 16],
    pub nfs_key: [u8; 32],
    pub client_pfs_public: Vec<u8>,
    pub client_x25519_secret: [u8; 32],
    pub mlkem_seed: [u8; 64],
}

/// Derived 1-RTT traffic keys after reading the full server handshake response.
#[derive(Debug)]
pub struct ClientSessionMaterial {
    pub upload: TrafficDirectionKeys,
    pub download: TrafficDirectionKeys,
    pub united: [u8; UNITED_KEY_LEN],
    pub use_aes: bool,
    pub ticket: [u8; 16],
    pub client_iv: [u8; 16],
}

/// Total server 1-RTT response length (PFS exchange + encrypted ticket + server padding).
#[cfg_attr(not(test), allow(dead_code))] // full-buffer test-sim path
pub fn server_1rtt_response_len(config: &Mlkem768X25519PlusConfig, server_rng_seed: u64) -> usize {
    let (padding_total, _, _) =
        create_padding_lengths(&config.padding, &mut SeededRng::new(server_rng_seed));
    PFS_SERVER_EXCHANGE_LEN + ENCRYPTED_TICKET_LEN + padding_total
}

/// Read exactly the upstream server handshake response, including trailing server padding.
#[cfg_attr(not(test), allow(dead_code))] // full-buffer test-sim path
pub async fn read_server_1rtt_response<S>(
    stream: &mut S,
    config: &Mlkem768X25519PlusConfig,
    server_rng_seed: u64,
) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let len = server_1rtt_response_len(config, server_rng_seed);
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg_attr(not(test), allow(dead_code))] // full-buffer test-sim path
pub fn derive_client_session(
    parts: &ClientHelloMaterial,
    server_response: &[u8],
) -> io::Result<ClientSessionMaterial> {
    let min_len = PFS_SERVER_EXCHANGE_LEN + ENCRYPTED_TICKET_LEN;
    if server_response.len() < min_len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server handshake response too short",
        ));
    }

    let prefer_aes = prefer_aes_hardware();
    let mut nfs_aead = TrafficAead::new(&parts.iv, &parts.nfs_key, prefer_aes);
    let pfs_public = nfs_aead
        .open_with_nonce(&MAX_NONCE, &server_response[..PFS_SERVER_EXCHANGE_LEN], &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "PFS exchange open failed"))?;
    let use_aes = matches!(nfs_aead.kind(), super::aead::TrafficAeadKind::Aes256Gcm);

    let ct = &pfs_public[..MLKEM768_CIPHERTEXT_LEN];
    let mlkem_shared = decapsulate_mlkem768(&parts.mlkem_seed, ct)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM decaps failed"))?;
    let mut server_x25519 = [0u8; 32];
    server_x25519.copy_from_slice(&pfs_public[MLKEM768_CIPHERTEXT_LEN..]);
    let client_x25519 = StaticSecret::from(parts.client_x25519_secret);
    let server_public = PublicKey::from(server_x25519);
    let x25519_shared = client_x25519.diffie_hellman(&server_public);
    let pfs_key = compose_pfs_key(mlkem_shared.as_bytes(), x25519_shared.as_bytes());
    let united = compose_united_key(&pfs_key, &parts.nfs_key);

    let upload = TrafficDirectionKeys {
        aead: TrafficAead::new(&parts.client_pfs_public, united.as_bytes(), use_aes),
        context_label: parts.client_pfs_public.clone(),
    };
    let mut download = TrafficDirectionKeys {
        aead: TrafficAead::new(&pfs_public, united.as_bytes(), use_aes),
        context_label: pfs_public,
    };

    let enc_ticket =
        &server_response[PFS_SERVER_EXCHANGE_LEN..PFS_SERVER_EXCHANGE_LEN + ENCRYPTED_TICKET_LEN];
    let plain = download
        .aead
        .open(enc_ticket, &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ticket open failed"))?;
    if plain.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ticket length",
        ));
    }
    let mut ticket = [0u8; 16];
    ticket.copy_from_slice(&plain);

    let server_padding = &server_response[PFS_SERVER_EXCHANGE_LEN + ENCRYPTED_TICKET_LEN..];
    consume_upload_direction_padding(&mut download, server_padding)?;

    Ok(ClientSessionMaterial {
        upload,
        download,
        united: *united.as_bytes(),
        use_aes,
        ticket,
        client_iv: parts.iv,
    })
}

/// Advance client download AEAD nonce across server-hello padding sealed with upload keys.
#[cfg_attr(not(test), allow(dead_code))] // full-buffer test-sim path
fn consume_upload_direction_padding(
    download: &mut TrafficDirectionKeys,
    padding: &[u8],
) -> io::Result<()> {
    if padding.is_empty() {
        return Ok(());
    }
    if padding.len() < NFS_ENCRYPTED_LENGTH_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server padding shorter than length record",
        ));
    }
    let _ = download
        .aead
        .open(&padding[..NFS_ENCRYPTED_LENGTH_LEN], &[])
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "server padding length open failed",
            )
        })?;
    if padding.len() > NFS_ENCRYPTED_LENGTH_LEN {
        let _ = download
            .aead
            .open(&padding[NFS_ENCRYPTED_LENGTH_LEN..], &[])
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server padding body open failed",
                )
            })?;
    }
    Ok(())
}

/// Production client hello (native appearance mode) for a 1-RTT outbound
/// handshake against the server NFS chain `mlkem768x25519plus` grammar
/// describes: one X25519 public key, or X25519 followed by one ML-KEM-768
/// encapsulation key. Randomness comes from the OS CSPRNG.
pub fn build_native_client_hello(
    config: &Mlkem768X25519PlusOutboundConfig,
) -> io::Result<(Vec<u8>, ClientHelloMaterial)> {
    if config.xor_mode != XorMode::Native {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vless outbound encryption: xorpub/random appearance modes are not implemented",
        ));
    }

    let mut rng = rand::rngs::OsRng;
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut iv);

    match config.nfs_keys.as_slice() {
        [OutboundNfsKey::X25519Public(server_public)] => {
            let mut client_secret = [0u8; 32];
            rng.fill_bytes(&mut client_secret);
            let client_static = StaticSecret::from(client_secret);
            let client_public = PublicKey::from(&client_static);
            let nfs_key = *client_static
                .diffie_hellman(&PublicKey::from(*server_public))
                .as_bytes();
            build_client_hello_for_relays(config, &mut rng, &iv, client_public.as_bytes(), nfs_key)
        }
        [OutboundNfsKey::X25519Public(server_public), OutboundNfsKey::MlKem768Encapsulation(ek)] => {
            // X25519 → ML-KEM mixed chain: ephemeral X25519 NFS share with the
            // first key, then the ML-KEM public-key hash and an encapsulated
            // shared secret toward the second key.
            let mut client_nfs_secret = [0u8; 32];
            rng.fill_bytes(&mut client_nfs_secret);
            let client_nfs = StaticSecret::from(client_nfs_secret);
            let client_nfs_public = PublicKey::from(&client_nfs);
            let x25519_shared = client_nfs.diffie_hellman(&PublicKey::from(*server_public));

            let ek: [u8; MLKEM768_ENCAPSULATION_KEY_LEN] =
                ek.as_slice().try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vless outbound encryption: invalid ML-KEM encapsulation key length",
                    )
                })?;
            let (ciphertext, mlkem_shared) = encapsulate_mlkem768(&ek).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("vless outbound encryption: ML-KEM encapsulation failed: {err}"),
                )
            })?;

            let mut hash_region = super::keys::nfs_public_key_hash(ek.as_slice());
            let mut ctr = CtrStream::new(x25519_shared.as_bytes(), &iv);
            ctr.apply_keystream(&mut hash_region);

            let mut relays = Vec::with_capacity(64 + ciphertext.len());
            relays.extend_from_slice(client_nfs_public.as_bytes());
            relays.extend_from_slice(&hash_region);
            relays.extend_from_slice(&ciphertext);

            build_client_hello_for_relays(config, &mut rng, &iv, &relays, *mlkem_shared.as_bytes())
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "vless outbound encryption: unsupported NFS key chain ({})",
                match other.first() {
                    Some(OutboundNfsKey::X25519Public(_)) => "x25519-first chain",
                    Some(OutboundNfsKey::MlKem768Encapsulation(_)) => {
                        "ML-KEM-first chain"
                    }
                    None => "empty",
                }
            ),
        )),
    }
}

/// Assembles the hello wire for the prepared relay bytes and generates the
/// client PFS keypair (ML-KEM seed + X25519 ephemeral).
fn build_client_hello_for_relays(
    config: &Mlkem768X25519PlusOutboundConfig,
    rng: &mut rand::rngs::OsRng,
    iv: &[u8; 16],
    relays: &[u8],
    nfs_key: [u8; 32],
) -> io::Result<(Vec<u8>, ClientHelloMaterial)> {
    use ml_kem::ml_kem_768::MlKem768;
    use ml_kem::{FromSeed, KeyExport, Seed};

    let relays_len = relays.len();
    let pfs_exchange_len = 18 + MLKEM768_ENCAPSULATION_KEY_LEN + 32 + 16;
    let (padding_total, _, _) = create_padding_lengths(&config.padding, &mut OsDrawRng);
    let mut hello = vec![0u8; 16 + relays_len + pfs_exchange_len + padding_total];

    hello[..16].copy_from_slice(iv);
    hello[16..16 + relays_len].copy_from_slice(relays);

    let mut nfs_aead = TrafficAead::new(iv, &nfs_key, prefer_aes_hardware());

    let mut mlkem_seed = [0u8; 64];
    rng.fill_bytes(&mut mlkem_seed);
    let mlkem_ek = MlKem768::from_seed(&Seed::from(mlkem_seed))
        .1
        .to_bytes()
        .to_vec();

    let mut client_x25519_secret = [0u8; 32];
    rng.fill_bytes(&mut client_x25519_secret);
    let client_x25519 = StaticSecret::from(client_x25519_secret);
    let client_x25519_public = PublicKey::from(&client_x25519);

    let mut client_pfs_public = Vec::with_capacity(MLKEM768_ENCAPSULATION_KEY_LEN + 32);
    client_pfs_public.extend_from_slice(&mlkem_ek);
    client_pfs_public.extend_from_slice(client_x25519_public.as_bytes());

    let pfs_start = 16 + relays_len;
    let len_cipher = nfs_aead
        .seal(&encode_length((pfs_exchange_len - 18) as u16), &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "hello pfs length seal failed"))?;
    hello[pfs_start..pfs_start + len_cipher.len()].copy_from_slice(&len_cipher);

    let body_cipher = nfs_aead
        .seal(&client_pfs_public, &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "hello pfs body seal failed"))?;
    hello[pfs_start + 18..pfs_start + 18 + body_cipher.len()].copy_from_slice(&body_cipher);

    if padding_total > 0 {
        let pad_start = pfs_start + pfs_exchange_len;
        let padding = &mut hello[pad_start..];
        let len_plain = encode_length((padding_total.saturating_sub(18)) as u16);
        let len_pad_cipher = nfs_aead.seal(&len_plain, &[]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "hello pad length seal failed")
        })?;
        padding[..len_pad_cipher.len()].copy_from_slice(&len_pad_cipher);
        let body_len = padding_total.saturating_sub(18 + 16);
        let body = vec![0u8; body_len];
        let body_cipher = nfs_aead.seal(&body, &[]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "hello pad body seal failed")
        })?;
        padding[18..18 + body_cipher.len()].copy_from_slice(&body_cipher);
    }

    Ok((
        hello,
        ClientHelloMaterial {
            iv: *iv,
            nfs_key,
            client_pfs_public,
            client_x25519_secret,
            mlkem_seed,
        },
    ))
}

/// Derives the traffic material from an opened server PFS exchange
/// (shared by the full-buffer test path and the streaming handshake).
fn derive_session_keys_from_pfs(
    parts: &ClientHelloMaterial,
    pfs_public: &[u8],
    use_aes: bool,
) -> io::Result<(
    TrafficDirectionKeys,
    TrafficDirectionKeys,
    [u8; UNITED_KEY_LEN],
)> {
    if pfs_public.len() != MLKEM768_CIPHERTEXT_LEN + 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server PFS exchange has unexpected length",
        ));
    }
    let ct = &pfs_public[..MLKEM768_CIPHERTEXT_LEN];
    let mlkem_shared = decapsulate_mlkem768(&parts.mlkem_seed, ct)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM decaps failed"))?;
    let mut server_x25519 = [0u8; 32];
    server_x25519.copy_from_slice(&pfs_public[MLKEM768_CIPHERTEXT_LEN..]);
    let client_x25519 = StaticSecret::from(parts.client_x25519_secret);
    let server_public = PublicKey::from(server_x25519);
    let x25519_shared = client_x25519.diffie_hellman(&server_public);
    let pfs_key = compose_pfs_key(mlkem_shared.as_bytes(), x25519_shared.as_bytes());
    let united = compose_united_key(&pfs_key, &parts.nfs_key);

    let upload = TrafficDirectionKeys {
        aead: TrafficAead::new(&parts.client_pfs_public, united.as_bytes(), use_aes),
        context_label: parts.client_pfs_public.clone(),
    };
    let download = TrafficDirectionKeys {
        aead: TrafficAead::new(pfs_public, united.as_bytes(), use_aes),
        context_label: pfs_public.to_vec(),
    };
    Ok((upload, download, *united.as_bytes()))
}

/// Production streaming 1-RTT client handshake: write the hello, read the
/// server PFS exchange, ticket, and (self-describing) server padding
/// incrementally, then return the encrypted traffic stream.
pub async fn client_1rtt_handshake<S>(
    mut stream: S,
    config: &Mlkem768X25519PlusOutboundConfig,
) -> io::Result<ClientEncryptedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if config.handshake_mode != super::config::ClientHandshakeMode::OneRtt {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vless outbound encryption: only 1rtt handshakes are implemented",
        ));
    }
    let (hello, parts) = build_native_client_hello(config)?;
    stream.write_all(&hello).await?;
    stream.flush().await?;

    let prefer_aes = prefer_aes_hardware();
    let mut nfs_aead = TrafficAead::new(&parts.iv, &parts.nfs_key, prefer_aes);
    let use_aes = matches!(nfs_aead.kind(), super::aead::TrafficAeadKind::Aes256Gcm);

    let mut pfs_record = vec![0u8; PFS_SERVER_EXCHANGE_LEN];
    stream.read_exact(&mut pfs_record).await?;
    let pfs_public = nfs_aead
        .open_with_nonce(&MAX_NONCE, &pfs_record, &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "PFS exchange open failed"))?;

    let (upload, mut download, united) =
        derive_session_keys_from_pfs(&parts, &pfs_public, use_aes)?;

    let mut enc_ticket = vec![0u8; ENCRYPTED_TICKET_LEN];
    stream.read_exact(&mut enc_ticket).await?;
    let plain = download
        .aead
        .open(&enc_ticket, &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ticket open failed"))?;
    if plain.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ticket length",
        ));
    }
    let mut ticket = [0u8; 16];
    ticket.copy_from_slice(&plain);

    // Server padding: one sealed 2-byte length record followed by a sealed
    // body of that many bytes. Both must be opened to keep the download nonce
    // sequence aligned before traffic begins.
    let mut padding_len_record = vec![0u8; NFS_ENCRYPTED_LENGTH_LEN];
    stream.read_exact(&mut padding_len_record).await?;
    let padding_len_plain = download
        .aead
        .open(&padding_len_record, &[])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "padding length open failed"))?;
    if padding_len_plain.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected padding length record size",
        ));
    }
    let padding_body_len =
        u16::from_be_bytes(padding_len_plain.as_slice().try_into().expect("2 bytes")) as usize;
    let mut padding_body = vec![0u8; padding_body_len];
    if padding_body_len > 0 {
        stream.read_exact(&mut padding_body).await?;
        download
            .aead
            .open(&padding_body, &[])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "padding body open failed"))?;
    }

    let session = ClientSessionMaterial {
        upload,
        download,
        united,
        use_aes,
        ticket,
        client_iv: parts.iv,
    };
    ClientEncryptedStream::from_session(stream, session, XorMode::Native)
}

/// Client-side CommonConn (+ optional random XorConn) traffic adapter.
pub struct ClientEncryptedStream<S> {
    inner: S,
    reader: EncryptedReader,
    writer: EncryptedWriter,
    xor_reader: Option<XorTrafficReader>,
    xor_writer: Option<XorTrafficWriter>,
    pending_frame: Option<Bytes>,
}

impl<S> ClientEncryptedStream<S> {
    pub fn from_session(
        inner: S,
        session: ClientSessionMaterial,
        xor_mode: XorMode,
    ) -> io::Result<Self> {
        Self::from_session_inner(inner, session, xor_mode, false)
    }

    /// 0-RTT resume client session (mirrors server `outbound_skip: 16` on download).
    pub fn from_zero_rtt_session(
        inner: S,
        session: ClientSessionMaterial,
        xor_mode: XorMode,
    ) -> io::Result<Self> {
        Self::from_session_inner(inner, session, xor_mode, true)
    }

    fn from_session_inner(
        inner: S,
        session: ClientSessionMaterial,
        xor_mode: XorMode,
        zero_rtt_resume: bool,
    ) -> io::Result<Self> {
        let download_xor_skip = if xor_mode == XorMode::Random && zero_rtt_resume {
            16
        } else {
            0
        };
        let (xor_reader, xor_writer) = if xor_mode == XorMode::Random {
            (
                Some(XorTrafficReader::new_client_download_with_skip(
                    &session.united,
                    &session.ticket,
                    download_xor_skip,
                )),
                Some(XorTrafficWriter::new_client_upload(
                    &session.united,
                    &session.client_iv,
                )),
            )
        } else {
            (None, None)
        };

        let reader = if zero_rtt_resume && xor_mode != XorMode::Random {
            EncryptedReader::new(session.download, session.united, session.use_aes)
        } else {
            EncryptedReader::new_post_handshake(session.download, session.united, session.use_aes)
        };
        Ok(Self {
            inner,
            reader,
            writer: EncryptedWriter::new(session.upload),
            xor_reader,
            xor_writer,
            pending_frame: None,
        })
    }
}

impl<S> AsyncRead for ClientEncryptedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_encrypted_read(
            Pin::new(&mut this.inner),
            cx,
            &mut this.reader,
            this.xor_reader.as_mut(),
            buf,
        )
    }
}

impl<S> AsyncWrite for ClientEncryptedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_encrypted_write(
            Pin::new(&mut this.inner),
            cx,
            &mut this.writer,
            this.xor_writer.as_mut(),
            &mut this.pending_frame,
            &mut None,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_encrypted_flush(
            Pin::new(&mut this.inner),
            cx,
            &mut this.writer,
            this.xor_writer.as_mut(),
            &mut this.pending_frame,
            &mut None,
        )
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match poll_encrypted_flush(
            Pin::new(&mut this.inner),
            cx,
            &mut this.writer,
            this.xor_writer.as_mut(),
            &mut this.pending_frame,
            &mut None,
        ) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
