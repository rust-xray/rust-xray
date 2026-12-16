//! VLESS outbound: dial, request/response handshake, and relay stream (client side).
//!
//! Increment scope: `encryption: "none"` with `flow: ""` over plain TCP
//! (`streamSettings` absent or `security: "none"`). VLESS Encryption, Vision,
//! and REALITY/TLS client transports are explicit fail-fast rejections here
//! until implemented; see `docs/compatibility-status.md`.

use std::io::{Error, ErrorKind};
use std::net::IpAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::xray::raw::VlessOutboundSettingsObject;
use crate::dns::AsyncReadWrite;
use crate::outbound::freedom::connect_tcp_destination_with_runtime;
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::vless::protocol::{encode_vless_request, VlessCommand, VlessDestination, VlessRequest};

pub type VlessOutboundStream = Box<dyn AsyncReadWrite + Send + Unpin>;

/// Transport security for a VLESS outbound dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessOutboundSecurity {
    Plain,
    Reality(crate::reality::client::RealityClientConfig),
}

/// Validated dial parameters for one VLESS outbound server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessOutboundDialConfig {
    pub address: String,
    pub port: u16,
    pub user_id: uuid::Uuid,
    pub flow: String,
    /// Typed traffic-layer encryption (`None` = plain VLESS).
    pub encryption: crate::vless::encryption::VlessEncryption,
    /// Raw encryption config string (proto round-trip; public key material).
    pub encryption_raw: String,
    pub reverse_tag: Option<String>,
    pub security: VlessOutboundSecurity,
}

impl VlessOutboundDialConfig {
    /// Validate simplified-outbound settings (fail-fast; unsupported paths
    /// stay explicit).
    pub fn from_simplified_settings(settings: &VlessOutboundSettingsObject) -> Result<Self, Error> {
        let address = settings
            .address
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("vless outbound: settings.address is required"))?
            .to_string();
        let port = settings
            .port
            .filter(|port| *port > 0)
            .ok_or_else(|| invalid("vless outbound: settings.port is required"))?;
        let id = settings
            .id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("vless outbound: settings.id is required"))?;
        // The wire carries the parsed user id (bytes 6-7 preserved); the
        // server normalizes for lookup on its side.
        let user_id = crate::vless::config::parse_vless_user_id(id)
            .map_err(|err| invalid(format!("vless outbound: invalid settings.id: {err}")))?;

        let encryption_raw = settings.encryption.as_deref().map(str::trim).unwrap_or("");
        let encryption = if encryption_raw.is_empty() || encryption_raw.eq_ignore_ascii_case("none")
        {
            crate::vless::encryption::VlessEncryption::None
        } else {
            let parsed = crate::vless::encryption::parse_outbound_encryption(encryption_raw)
                .map_err(|err| {
                    invalid(format!(
                        "vless outbound: invalid settings.encryption: {err}"
                    ))
                })?;
            if let crate::vless::encryption::VlessEncryption::Mlkem768X25519Plus(config) = &parsed {
                if config.xor_mode != crate::vless::encryption::XorMode::Native {
                    return Err(unsupported(
                        "vless outbound: encryption xorpub/random appearance modes are not implemented (native only)",
                    ));
                }
                if config.handshake_mode != crate::vless::encryption::ClientHandshakeMode::OneRtt {
                    return Err(unsupported(
                        "vless outbound: encryption 0rtt handshakes are not implemented (1rtt only)",
                    ));
                }
            }
            parsed
        };
        let encryption_raw =
            if matches!(encryption, crate::vless::encryption::VlessEncryption::None) {
                "none".to_string()
            } else {
                encryption_raw.to_string()
            };
        let flow = match settings.flow.as_deref().map(str::trim) {
            None | Some("") => String::new(),
            Some(value) => {
                return Err(unsupported(format!(
                    "vless outbound: flow {value:?} is not implemented (only \"\")"
                )))
            }
        };
        let reverse_tag = settings
            .reverse
            .as_ref()
            .map(|reverse| {
                if reverse.sniffing.is_some() {
                    return Err(invalid("vless outbound: reverse.sniffing is not supported"));
                }
                let tag = reverse.tag.trim();
                if tag.is_empty() {
                    return Err(invalid(
                        "vless outbound: reverse.tag is required and must be nonempty",
                    ));
                }
                Ok(tag.to_string())
            })
            .transpose()?;

        Ok(Self {
            address,
            port,
            user_id,
            flow,
            encryption,
            encryption_raw,
            reverse_tag,
            security: VlessOutboundSecurity::Plain,
        })
    }

    /// Apply the outbound `streamSettings` security selection.
    pub fn with_stream_settings_security(
        mut self,
        stream_settings: Option<&serde_json::Value>,
    ) -> Result<Self, Error> {
        self.security = parse_outbound_security(stream_settings)?;
        Ok(self)
    }

    pub fn server_destination(&self) -> VlessDestination {
        match self.address.parse::<IpAddr>() {
            Ok(ip) => VlessDestination::Ip(ip, self.port),
            Err(_) => VlessDestination::Domain(self.address.clone(), self.port),
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidInput, message.into())
}

fn unsupported(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::Unsupported, message.into())
}

/// Resolves the outbound transport security from a raw `streamSettings` JSON
/// value. Absent/`"none"` stays plain TCP; `"reality"` builds the client
/// config; anything else (including `"tls"`) fails fast.
pub fn parse_outbound_security(
    stream_settings: Option<&serde_json::Value>,
) -> Result<VlessOutboundSecurity, Error> {
    let Some(stream_settings) = stream_settings else {
        return Ok(VlessOutboundSecurity::Plain);
    };
    let security = stream_settings
        .get("security")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .unwrap_or("");
    match security {
        "" | "none" => Ok(VlessOutboundSecurity::Plain),
        "reality" => {
            let raw = stream_settings.get("realitySettings").ok_or_else(|| {
                invalid("vless outbound: security=reality requires realitySettings")
            })?;
            let settings: crate::config::xray::raw::RealityOutboundClientSettingsObject =
                serde_json::from_value(raw.clone()).map_err(|err| {
                    invalid(format!("vless outbound: invalid realitySettings: {err}"))
                })?;
            let config =
                crate::reality::client::RealityClientConfig::from_outbound_settings(&settings)
                    .map_err(|err| invalid(err.to_string()))?;
            Ok(VlessOutboundSecurity::Reality(config))
        }
        other => Err(unsupported(format!(
            "vless outbound: streamSettings security {other:?} is not implemented (none or reality)"
        ))),
    }
}

/// Dial the configured VLESS server transport: plain TCP, or REALITY client
/// handshake over TCP when `security` is configured.
pub async fn connect_vless_server_stream(
    dial: &VlessOutboundDialConfig,
    connect_runtime: &Arc<OutboundConnectRuntime>,
) -> std::io::Result<VlessOutboundStream> {
    let tcp = connect_tcp_destination_with_runtime(
        &dial.server_destination(),
        Arc::clone(connect_runtime),
    )
    .await?;
    let transport: VlessOutboundStream = match &dial.security {
        VlessOutboundSecurity::Plain => Box::new(tcp),
        VlessOutboundSecurity::Reality(config) => {
            let stream = crate::reality::client::connect_reality_client(tcp, config).await?;
            Box::new(stream)
        }
    };
    // VLESS Encryption wraps the transport beneath the VLESS protocol layer.
    match &dial.encryption {
        crate::vless::encryption::VlessEncryption::None => Ok(transport),
        crate::vless::encryption::VlessEncryption::Mlkem768X25519Plus(config) => {
            let stream = crate::vless::encryption::client_1rtt_handshake(transport, config).await?;
            Ok(Box::new(stream))
        }
    }
}

/// Dial the configured VLESS server and open one TCP child request for
/// `destination`. Writes the coalesced request header plus any initial
/// payload, then consumes the response header before returning the relay
/// stream.
pub async fn connect_vless_outbound_tcp(
    dial: &VlessOutboundDialConfig,
    destination: &VlessDestination,
    initial_payload: &[u8],
    connect_runtime: &Arc<OutboundConnectRuntime>,
) -> std::io::Result<VlessOutboundStream> {
    let mut stream = connect_vless_server_stream(dial, connect_runtime).await?;

    let request = VlessRequest {
        version: 0,
        user_id: dial.user_id,
        command: VlessCommand::Tcp,
        destination: destination.clone(),
        // flow="" encodes as empty addons (no protobuf Addons message).
        additional_info: Vec::new(),
    };
    let mut wire = encode_vless_request(&request)?;
    wire.extend_from_slice(initial_payload);
    stream.write_all(&wire).await?;

    let (version, _addons) = read_vless_response_header(&mut stream).await?;
    if version != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("vless outbound: unsupported response version: {version}"),
        ));
    }

    Ok(stream)
}

/// Dial the configured VLESS server and open a native UDP association
/// (`command=Udp`) for `destination`.
pub async fn connect_vless_outbound_udp(
    dial: &VlessOutboundDialConfig,
    destination: &VlessDestination,
    connect_runtime: &Arc<OutboundConnectRuntime>,
) -> std::io::Result<VlessOutboundUdpAssociation> {
    VlessOutboundUdpAssociation::connect(dial, destination, connect_runtime).await
}

/// Read the bounded VLESS response header `[version, addons_len, addons...]`
/// from the server (addons length is inherently bounded to 255).
pub async fn read_vless_response_header<S>(stream: &mut S) -> std::io::Result<(u8, Vec<u8>)>
where
    S: AsyncReadWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let mut addons = vec![0u8; header[1] as usize];
    stream.read_exact(&mut addons).await?;
    Ok((header[0], addons))
}

/// Queue depth for datagrams decoded from the upstream server before a
/// receiver drains them (bounded; mirrors the mux downlink sizing).
const UDP_ASSOCIATION_DOWNLINK_QUEUE: usize = 64;

/// Client-side native VLESS UDP association (`command=Udp`).
///
/// Mirrors the server-side relay contract: the request destination is the
/// association's fixed target, uplink datagrams are framed
/// `[u16 length][payload]`, and the association lives until the uplink closes
/// (the server keeps draining downlink for a bounded grace period after EOF).
pub struct VlessOutboundUdpAssociation {
    destination: VlessDestination,
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<VlessOutboundStream>>>,
    downlink: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for VlessOutboundUdpAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessOutboundUdpAssociation")
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl Drop for VlessOutboundUdpAssociation {
    fn drop(&mut self) {
        if let Some(task) = self.reader_task.take() {
            task.abort();
        }
    }
}

impl VlessOutboundUdpAssociation {
    /// Open the association: dial, send the `command=Udp` request for
    /// `destination`, consume the response header, and start the downlink
    /// decoder.
    pub async fn connect(
        dial: &VlessOutboundDialConfig,
        destination: &VlessDestination,
        connect_runtime: &Arc<OutboundConnectRuntime>,
    ) -> std::io::Result<Self> {
        let mut stream = connect_vless_server_stream(dial, connect_runtime).await?;

        let request = VlessRequest {
            version: 0,
            user_id: dial.user_id,
            command: VlessCommand::Udp,
            destination: destination.clone(),
            additional_info: Vec::new(),
        };
        stream.write_all(&encode_vless_request(&request)?).await?;
        let (version, _addons) = read_vless_response_header(&mut stream).await?;
        if version != 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("vless outbound UDP: unsupported response version: {version}"),
            ));
        }

        let (reader, writer) = tokio::io::split(stream);
        let (downlink_tx, downlink_rx) =
            tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(UDP_ASSOCIATION_DOWNLINK_QUEUE);
        let reader_task = tokio::spawn(async move {
            let mut reader = reader;
            let mut decoder = crate::vless::udp_framing::VlessUdpPacketDecoder::new();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        decoder.mark_eof();
                        loop {
                            match decoder.next_packet() {
                                Ok(Some(payload)) => {
                                    if downlink_tx.send(Ok(payload.to_vec())).await.is_err() {
                                        return;
                                    }
                                }
                                Ok(None) => return,
                                Err(err) => {
                                    let _ = downlink_tx.send(Err(err.into())).await;
                                    return;
                                }
                            }
                        }
                    }
                    Ok(n) => {
                        decoder.push(&buf[..n]);
                        loop {
                            match decoder.next_packet() {
                                Ok(Some(payload)) => {
                                    if downlink_tx.send(Ok(payload.to_vec())).await.is_err() {
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    let _ = downlink_tx.send(Err(err.into())).await;
                                    return;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = downlink_tx.send(Err(err)).await;
                        return;
                    }
                }
            }
        });

        Ok(Self {
            destination: destination.clone(),
            writer: Arc::new(tokio::sync::Mutex::new(writer)),
            downlink: tokio::sync::Mutex::new(Some(downlink_rx)),
            reader_task: Some(reader_task),
        })
    }

    pub fn destination(&self) -> &VlessDestination {
        &self.destination
    }

    /// Sends one datagram upstream (framed; empty payloads are skipped the
    /// same way the server-side relay skips them).
    pub async fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        let framed = crate::vless::udp_framing::encode_vless_udp_packet(payload)?;
        if framed.is_empty() {
            return Ok(());
        }
        let mut writer = self.writer.lock().await;
        writer.write_all(&framed).await?;
        writer.flush().await
    }

    /// Shuts the uplink (sending EOF upstream) while keeping the downlink
    /// receiver alive for the server's bounded post-EOF grace window.
    pub async fn shutdown_uplink(&self) -> std::io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.shutdown().await
    }

    /// Receives the next downlink datagram, or `None` when the association
    /// closed.
    pub async fn recv(&self) -> std::io::Result<Option<Vec<u8>>> {
        let mut guard = self.downlink.lock().await;
        match guard.as_mut() {
            Some(receiver) => match receiver.recv().await {
                Some(Ok(payload)) => Ok(Some(payload)),
                Some(Err(err)) => Err(err),
                None => {
                    *guard = None;
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/vless/outbound.rs"]
mod tests;
