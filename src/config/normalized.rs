//! Typed, validated config model built from raw Xray panel JSON.

use crate::config::xray::is_internal_commander_listen;
use crate::config::xray::validate::{eq_ignore_ascii_case, validate_vless_reality_inbound_stream};
use crate::config::xray::{
    api_dokodemo_inbound_tag, api_inbound_listen_addr, effective_reality_max_client_ver,
    effective_reality_min_client_ver, extract_api_inbound_tls_material,
    get_inbound_reality_settings, inbound_listen_addr, inbound_vless_settings,
    is_vless_reality_inbound, reality_dest_addr, reality_dest_transport, reality_dest_xver,
    reality_mldsa65_seed, reality_private_key, reality_server_names, reality_short_ids,
    resolve_api_listen, validate_reality_inbound_config_policy, ApiListenSource, ApiTlsMaterial,
    InboundObject, LimitFallback, OutboundObject, RealityInboundRuntime, RoutingRuleObject,
    TransportNetwork, XHttpSettings, XrayConfig,
};
use crate::dns::{DnsConfig, DnsServerConfig, QueryStrategy};
use crate::reality::MLDSA65_SEED_LEN;
use crate::vless::encryption::VlessDecryption;
use crate::vless::{
    apply_inbound_vless_client_flows, validate_vless_client_flows, FallbackConfig, VlessClient,
};

pub type VlessUser = VlessClient;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedConfig {
    pub inbounds: Vec<NormalizedInbound>,
    pub outbounds: Vec<NormalizedOutbound>,
    pub api: Option<NormalizedApi>,
    pub dns: NormalizedDns,
    pub routing: NormalizedRouting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum NormalizedInbound {
    VlessReality(VlessRealityInbound),
    VlessPlain(VlessRealityInbound),
    Api(ApiInbound),
    Unsupported(UnsupportedInbound),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRealityInbound {
    pub tag: Option<String>,
    pub listen_addr: String,
    pub users: Vec<VlessUser>,
    pub transport: InboundTransportConfig,
    pub reality: RealityServerConfig,
    pub fallbacks: Vec<FallbackConfig>,
    pub sniffing_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundTransportConfig {
    RawTcp,
    XHttp(XHttpRuntimeConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XHttpRuntimeConfig {
    pub path: String,
    pub host: Option<String>,
    pub mode: String,
}

impl XHttpRuntimeConfig {
    pub fn from_settings(settings: &XHttpSettings) -> Self {
        Self {
            path: settings.effective_path().to_string(),
            host: settings
                .host
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            mode: settings.effective_mode().to_ascii_lowercase(),
        }
    }

    pub fn to_settings(&self) -> XHttpSettings {
        XHttpSettings {
            path: self.path.clone(),
            host: self.host.clone(),
            mode: Some(self.mode.clone()),
            ..XHttpSettings::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityServerConfig {
    pub dest_addr: String,
    pub private_key: String,
    pub server_names: Vec<String>,
    pub short_ids: Vec<Vec<u8>>,
    pub max_time_diff: u64,
    pub min_client_ver: Option<String>,
    pub max_client_ver: Option<String>,
    pub show: bool,
    pub mldsa65_seed: Option<[u8; MLDSA65_SEED_LEN]>,
    pub decryption: VlessDecryption,
    pub dest_xver: u8,
    pub dest_transport: crate::reality::RealityDestTransport,
    pub limit_fallback_upload: LimitFallback,
    pub limit_fallback_download: LimitFallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiInbound {
    pub tag: Option<String>,
    pub listen_addr: String,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedInbound {
    pub tag: Option<String>,
    pub protocol: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedOutbound {
    pub tag: Option<String>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedApi {
    pub tag: String,
    pub listen: String,
    pub listen_source: ApiListenSource,
    pub services: Vec<String>,
    pub dokodemo_inbound_tag: Option<String>,
    pub tls: Option<ApiTlsMaterial>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NormalizedDns {
    pub servers: Vec<DnsServerConfig>,
    pub query_strategy: QueryStrategy,
    pub disable_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedRouting {
    pub rules: Vec<NormalizedRoutingRule>,
    pub domain_strategy: Option<String>,
    /// Proxy traffic routing via RuntimeRouter (static + dynamic rules).
    pub enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedRoutingRule {
    pub rule_type: Option<String>,
    pub inbound_tags: Vec<String>,
    pub outbound_tag: Option<String>,
    pub balancer_tag: Option<String>,
}

/// Build a typed config model from parsed raw Xray JSON.
///
/// Panel-level validation (`validate_xray_panel_config`) must have run before calling this.
pub fn normalize_config(config: &XrayConfig) -> std::io::Result<NormalizedConfig> {
    let api = normalize_api(config)?;
    let dns = normalize_dns(config.dns.as_ref());
    let routing = normalize_routing(config.routing.as_ref());
    let outbounds = config.outbounds.iter().map(normalize_outbound).collect();
    let api_dokodemo_tag = resolve_api_dokodemo_inbound_tag(config);
    let inbounds = config
        .inbounds
        .iter()
        .map(|inbound| normalize_inbound(inbound, config, api_dokodemo_tag.as_deref()))
        .collect::<std::io::Result<Vec<_>>>()?;

    Ok(NormalizedConfig {
        inbounds,
        outbounds,
        api,
        dns,
        routing,
    })
}

fn resolve_api_dokodemo_inbound_tag(config: &XrayConfig) -> Option<String> {
    let api = config.api.as_ref()?;
    if let Some((_, _, Some(tag))) = resolve_api_listen(config).ok().flatten() {
        return Some(tag);
    }
    if api
        .listen
        .as_deref()
        .is_some_and(|listen| !listen.trim().is_empty())
    {
        return config
            .inbounds
            .iter()
            .find(|inbound| inbound.tag.as_deref() == Some(api.tag.as_str()))
            .and_then(|inbound| inbound.tag.clone());
    }
    api_dokodemo_inbound_tag(config)
}

fn normalize_inbound(
    inbound: &InboundObject,
    config: &XrayConfig,
    api_dokodemo_tag: Option<&str>,
) -> std::io::Result<NormalizedInbound> {
    if inbound
        .protocol
        .as_deref()
        .is_some_and(|protocol| eq_ignore_ascii_case(protocol, "vless"))
        && !is_vless_reality_inbound(inbound)
    {
        let stream = inbound.stream_settings.as_ref();
        let network = stream
            .and_then(|stream| stream.network.as_deref())
            .unwrap_or("tcp")
            .trim();
        let security = stream
            .and_then(|stream| stream.security.as_deref())
            .unwrap_or("none")
            .trim();
        let is_xhttp =
            eq_ignore_ascii_case(network, "xhttp") || eq_ignore_ascii_case(network, "splithttp");
        if !is_xhttp
            && !eq_ignore_ascii_case(security, "tls")
            && !eq_ignore_ascii_case(security, "reality")
            && stream.is_some()
            && (eq_ignore_ascii_case(network, "tcp") || eq_ignore_ascii_case(network, "raw"))
        {
            return Ok(NormalizedInbound::VlessPlain(
                normalize_vless_plain_tcp_inbound(inbound)?,
            ));
        }
        let reason = if is_xhttp {
            "VLESS XHTTP requires REALITY security with realitySettings; standalone plaintext or TLS-only XHTTP is unsupported"
        } else if eq_ignore_ascii_case(security, "tls") {
            "TLS-only VLESS inbound transport is not supported"
        } else if eq_ignore_ascii_case(security, "reality") {
            "VLESS REALITY inbound requires realitySettings"
        } else {
            "unsupported VLESS startup transport/security combination"
        };
        return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, reason));
    }

    if is_vless_reality_inbound(inbound) {
        return Ok(NormalizedInbound::VlessReality(
            normalize_vless_reality_inbound(inbound)?,
        ));
    }

    if is_api_dokodemo_inbound(inbound, config, api_dokodemo_tag) {
        return Ok(NormalizedInbound::Api(normalize_api_inbound(inbound)?));
    }

    Ok(NormalizedInbound::Unsupported(UnsupportedInbound {
        tag: inbound.tag.clone(),
        protocol: inbound.protocol.clone(),
        reason: unsupported_inbound_reason(inbound),
    }))
}

fn is_api_dokodemo_inbound(
    inbound: &InboundObject,
    config: &XrayConfig,
    api_dokodemo_tag: Option<&str>,
) -> bool {
    let Some(protocol) = inbound.protocol.as_deref() else {
        return false;
    };
    if !eq_ignore_ascii_case(protocol, "dokodemo-door") && !eq_ignore_ascii_case(protocol, "tunnel")
    {
        return false;
    }
    let Some(api) = config.api.as_ref() else {
        return false;
    };
    if is_internal_commander_listen(api.listen.as_deref()) {
        return api_dokodemo_inbound_tag(config)
            .is_some_and(|tag| inbound.tag.as_deref() == Some(tag.as_str()));
    }
    if api_dokodemo_tag.is_some_and(|tag| inbound.tag.as_deref() == Some(tag)) {
        return true;
    }
    config.api.as_ref().is_some_and(|api| {
        api.listen
            .as_deref()
            .is_some_and(|listen| !listen.trim().is_empty())
            && inbound.tag.as_deref() == Some(api.tag.as_str())
    })
}

fn unsupported_inbound_reason(inbound: &InboundObject) -> String {
    match inbound.protocol.as_deref() {
        Some(protocol) => format!("unsupported inbound protocol: {protocol}"),
        None => "inbound protocol is missing".to_string(),
    }
}

pub fn normalize_vless_reality_inbound(
    inbound: &InboundObject,
) -> std::io::Result<VlessRealityInbound> {
    validate_vless_reality_inbound_stream(inbound)?;

    let stream = inbound
        .stream_settings
        .as_ref()
        .expect("validated VLESS REALITY inbound has streamSettings");
    let settings = get_inbound_reality_settings(inbound)
        .expect("validated VLESS REALITY inbound has realitySettings");
    validate_reality_inbound_config_policy(stream, settings)?;

    let transport_network = TransportNetwork::parse(stream.network.as_deref())?;
    let transport = match transport_network {
        TransportNetwork::RawTcp => InboundTransportConfig::RawTcp,
        TransportNetwork::XHttp => {
            let xhttp = stream
                .xhttp_settings
                .as_ref()
                .or(stream.splithttp_settings.as_ref())
                .cloned()
                .unwrap_or_default();
            InboundTransportConfig::XHttp(normalize_xhttp_settings(&xhttp))
        }
    };

    let private_key = reality_private_key(settings)?.to_owned();
    crate::reality::validate_reality_private_key_b64(&private_key)?;
    let mldsa65_seed = reality_mldsa65_seed(settings, &private_key)?;

    let vless_settings = inbound_vless_settings(inbound)?;
    let (users, decryption, fallbacks) = match vless_settings {
        Some(settings) => {
            let mut clients = settings.clients;
            apply_inbound_vless_client_flows(
                &mut clients,
                settings.flow.as_deref(),
                stream.security.as_deref(),
                stream.network.as_deref(),
            )?;
            validate_vless_client_flows(&clients)?;
            if transport_network == TransportNetwork::XHttp
                && clients.iter().any(|client| {
                    client
                        .flow
                        .as_deref()
                        .is_some_and(|flow| flow.trim() == "xtls-rprx-vision")
                })
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "flow=xtls-rprx-vision over XHTTP is not supported in the stream-one MVP",
                ));
            }
            let users = crate::vless::build_vless_clients_with_default(
                &clients,
                settings.testseed.as_deref(),
            )?;
            let decryption = crate::config::xray::validate::validate_vless_decryption(
                settings.decryption.as_deref(),
                &settings.fallbacks,
            )?;
            if transport_network == TransportNetwork::XHttp && !decryption.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "VLESS Encryption over XHTTP is not supported by the current XHTTP runtime",
                ));
            }
            (users, decryption, settings.fallbacks)
        }
        None => (Vec::new(), VlessDecryption::None, Vec::new()),
    };

    Ok(VlessRealityInbound {
        tag: inbound.tag.clone(),
        listen_addr: inbound_listen_addr(inbound)?,
        users,
        transport,
        reality: RealityServerConfig {
            dest_addr: reality_dest_addr(settings)?,
            private_key,
            server_names: reality_server_names(settings)?,
            short_ids: reality_short_ids(settings)?,
            max_time_diff: settings.max_time_diff,
            min_client_ver: Some(effective_reality_min_client_ver(
                settings.min_client_ver.clone(),
            )),
            max_client_ver: effective_reality_max_client_ver(settings.max_client_ver.clone()),
            show: settings.show,
            mldsa65_seed: mldsa65_seed.map(|seed| *seed.as_bytes()),
            decryption,
            dest_xver: reality_dest_xver(settings)?,
            dest_transport: reality_dest_transport(settings),
            limit_fallback_upload: settings.limit_fallback_upload,
            limit_fallback_download: settings.limit_fallback_download,
        },
        fallbacks,
        sniffing_enabled: inbound
            .extra
            .get("sniffing")
            .and_then(|value| value.get("enabled"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

pub fn normalize_vless_plain_tcp_inbound(
    inbound: &InboundObject,
) -> std::io::Result<VlessRealityInbound> {
    let stream = inbound.stream_settings.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "plain VLESS inbound requires streamSettings",
        )
    })?;
    if stream
        .security
        .as_deref()
        .is_some_and(|security| !security.is_empty() && !security.eq_ignore_ascii_case("none"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "plain VLESS inbound requires empty security",
        ));
    }
    let transport_network = TransportNetwork::parse(stream.network.as_deref())?;
    if transport_network != TransportNetwork::RawTcp {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "plain VLESS inbound supports raw/tcp transport only",
        ));
    }

    let vless_settings = inbound_vless_settings(inbound)?;
    let (users, decryption, fallbacks) = match vless_settings {
        Some(settings) => {
            let mut clients = settings.clients;
            apply_inbound_vless_client_flows(
                &mut clients,
                settings.flow.as_deref(),
                stream.security.as_deref(),
                stream.network.as_deref(),
            )?;
            validate_vless_client_flows(&clients)?;
            let users = crate::vless::build_vless_clients_with_default(
                &clients,
                settings.testseed.as_deref(),
            )?;
            let decryption = crate::config::xray::validate::validate_vless_decryption(
                settings.decryption.as_deref(),
                &settings.fallbacks,
            )?;
            (users, decryption, settings.fallbacks)
        }
        None => (Vec::new(), VlessDecryption::None, Vec::new()),
    };

    Ok(VlessRealityInbound {
        tag: inbound.tag.clone(),
        listen_addr: inbound_listen_addr(inbound)?,
        users,
        transport: InboundTransportConfig::RawTcp,
        reality: RealityServerConfig {
            dest_addr: "127.0.0.1:1".to_string(),
            private_key: String::new(),
            server_names: Vec::new(),
            short_ids: Vec::new(),
            max_time_diff: 0,
            min_client_ver: None,
            max_client_ver: None,
            show: false,
            mldsa65_seed: None,
            decryption,
            dest_xver: 0,
            dest_transport: crate::reality::RealityDestTransport::Tcp,
            limit_fallback_upload: Default::default(),
            limit_fallback_download: Default::default(),
        },
        fallbacks,
        sniffing_enabled: inbound
            .extra
            .get("sniffing")
            .and_then(|value| value.get("enabled"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    })
}

fn normalize_xhttp_settings(settings: &XHttpSettings) -> XHttpRuntimeConfig {
    XHttpRuntimeConfig {
        path: settings.effective_path().to_string(),
        host: settings
            .host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        mode: settings.effective_mode().to_ascii_lowercase(),
    }
}

fn normalize_api_inbound(inbound: &InboundObject) -> std::io::Result<ApiInbound> {
    let protocol = inbound
        .protocol
        .clone()
        .unwrap_or_else(|| "dokodemo-door".to_string());
    Ok(ApiInbound {
        tag: inbound.tag.clone(),
        listen_addr: api_inbound_listen_addr(inbound)?,
        protocol,
    })
}

fn normalize_api(config: &XrayConfig) -> std::io::Result<Option<NormalizedApi>> {
    let Some(api) = config.api.as_ref() else {
        return Ok(None);
    };
    if is_internal_commander_listen(api.listen.as_deref()) {
        return Ok(Some(NormalizedApi {
            tag: api.tag.clone(),
            listen: String::new(),
            listen_source: ApiListenSource::InternalCommander,
            services: api.services.clone(),
            dokodemo_inbound_tag: api_dokodemo_inbound_tag(config),
            tls: None,
        }));
    }
    let Some((listen, listen_source, inbound_tag)) = resolve_api_listen(config)? else {
        return Ok(None);
    };
    let tls = extract_api_inbound_tls_material(config)?;
    Ok(Some(NormalizedApi {
        tag: api.tag.clone(),
        listen,
        listen_source,
        services: api.services.clone(),
        dokodemo_inbound_tag: inbound_tag.or_else(|| api_dokodemo_inbound_tag(config)),
        tls,
    }))
}

fn normalize_dns(dns: Option<&DnsConfig>) -> NormalizedDns {
    match dns {
        Some(dns) => NormalizedDns {
            servers: dns.servers.clone(),
            query_strategy: dns.query_strategy,
            disable_cache: dns.disable_cache,
        },
        None => NormalizedDns::default(),
    }
}

fn normalize_routing(routing: Option<&crate::config::xray::RoutingConfig>) -> NormalizedRouting {
    let Some(routing) = routing else {
        return NormalizedRouting {
            rules: Vec::new(),
            domain_strategy: None,
            enforced: false,
        };
    };
    NormalizedRouting {
        rules: routing.rules.iter().map(normalize_routing_rule).collect(),
        domain_strategy: routing.domain_strategy.clone(),
        enforced: true,
    }
}

fn normalize_routing_rule(rule: &RoutingRuleObject) -> NormalizedRoutingRule {
    NormalizedRoutingRule {
        rule_type: rule.rule_type.clone(),
        inbound_tags: routing_rule_inbound_tags(rule),
        outbound_tag: rule.outbound_tag.clone(),
        balancer_tag: rule.balancer_tag.clone(),
    }
}

fn routing_rule_inbound_tags(rule: &RoutingRuleObject) -> Vec<String> {
    use serde_json::Value;
    match rule.inbound_tag.as_ref() {
        Some(Value::String(tag)) => vec![tag.clone()],
        Some(Value::Array(tags)) => tags
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn normalize_outbound(outbound: &OutboundObject) -> NormalizedOutbound {
    NormalizedOutbound {
        tag: outbound.tag.clone(),
        protocol: outbound.protocol.clone(),
    }
}

/// Compare a normalized VLESS REALITY inbound with legacy runtime output (same merge group).
pub fn vless_reality_matches_runtime(
    normalized: &VlessRealityInbound,
    runtime: &RealityInboundRuntime,
) -> bool {
    normalized.tag == runtime.tag
        && normalized.listen_addr == runtime.listen_addr
        && normalized.reality.dest_addr == runtime.dest_addr
        && normalized.reality.private_key == runtime.private_key
        && normalized.reality.server_names == runtime.server_names
        && normalized.reality.short_ids == runtime.short_ids
        && normalized.reality.max_time_diff == runtime.max_time_diff
        && normalized.reality.min_client_ver == runtime.min_client_ver
        && normalized.reality.max_client_ver == runtime.max_client_ver
        && normalized.reality.show == runtime.show
        && normalized.reality.mldsa65_seed
            == runtime.mldsa65_seed.as_ref().map(|seed| *seed.as_bytes())
        && normalized.reality.decryption == runtime.vless_decryption
        && normalized.reality.dest_xver == runtime.dest_xver
        && normalized.reality.dest_transport == runtime.dest_transport
        && normalized.reality.limit_fallback_upload == runtime.limit_fallback_upload
        && normalized.reality.limit_fallback_download == runtime.limit_fallback_download
        && normalized.fallbacks == runtime.vless_fallbacks
        && normalized.users.len() == runtime.vless_clients.len()
        && transport_matches_runtime(&normalized.transport, runtime)
}

fn transport_matches_runtime(
    transport: &InboundTransportConfig,
    runtime: &RealityInboundRuntime,
) -> bool {
    match (transport, runtime.transport.clone()) {
        (InboundTransportConfig::RawTcp, TransportNetwork::RawTcp) => true,
        (InboundTransportConfig::XHttp(xhttp), TransportNetwork::XHttp) => {
            runtime.xhttp_settings.as_ref().is_some_and(|settings| {
                settings.effective_path() == xhttp.path
                    && settings.effective_mode().eq_ignore_ascii_case(&xhttp.mode)
                    && settings
                        .host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        == xhttp.host.as_deref()
            })
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/config/normalized.rs"]
mod tests;
