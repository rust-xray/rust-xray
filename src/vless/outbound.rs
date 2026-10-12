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
    pub encryption: String,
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

        let encryption = match settings.encryption.as_deref().map(str::trim) {
            None | Some("") => "none".to_string(),
            Some(value) if value.eq_ignore_ascii_case("none") => "none".to_string(),
            Some(value) => {
                return Err(unsupported(format!(
                    "vless outbound: encryption {value:?} is not implemented (only \"none\")"
                )))
            }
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
                Ok(reverse.tag.trim().to_string())
            })
            .transpose()?
            .filter(|tag| !tag.is_empty());

        Ok(Self {
            address,
            port,
            user_id,
            flow,
            encryption,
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
    match &dial.security {
        VlessOutboundSecurity::Plain => Ok(Box::new(tcp)),
        VlessOutboundSecurity::Reality(config) => {
            let stream = crate::reality::client::connect_reality_client(tcp, config).await?;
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

#[cfg(test)]
#[path = "../../tests/unit/vless/outbound.rs"]
mod tests;
