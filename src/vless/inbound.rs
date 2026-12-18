use std::future::Future;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::mux::{
    handle_mux_cool_inbound_with_env, MuxClientStream, MuxRouteEnv, MuxSessionTrace, XudpManager,
};
use crate::outbound::freedom::{
    connect_tcp_destination, connect_udp_destination_with_runtime, format_vless_destination,
    relay_tcp_bidirectional, relay_tcp_bidirectional_with_timeouts,
};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::reality::stages::{self, stage_error, RealityAcceptedStage};
use crate::reality::tls13::{
    relay_split_bidirectional_with_overflow_alert,
    relay_split_bidirectional_with_overflow_alert_and_timeouts, useless_record_overflow_limit,
    ApplicationStreamDirectRelay, RealityTls13ApplicationStream, RealityTls13RelaySplit,
    SplitMuxInbound,
};
use crate::routing::{connect_routed_outbound, NetworkKind, RouteSocketMeta, RuntimeRouter};
use crate::runtime::VlessInboundAuthContext;
use crate::stats::{StatsConnection, StatsIo, StatsIoKind, StatsState};
use crate::tls::PrefixedStream;
use crate::vless::policy::VlessInboundPolicy;
use crate::vless::protocol::{
    encode_vless_response_header, parse_vless_request, VlessCommand, VlessRequest,
};
use crate::vless::relay_debug::{
    log_outbound_stream_first_write, log_outbound_to_client_first_write,
    log_vless_request_diagnostics, log_vless_response_header_prefix,
};
use crate::vless::reverse::{
    register_rvs_parent, register_rvs_parent_for_user, reject_forward_command_for_reverse_user,
    reject_rvs_for_forward_user, revalidate_reverse_user,
};
use crate::vless::udp_relay::{
    relay_vless_udp_bidirectional, relay_vless_udp_split_with_overflow_alert,
    relay_vless_udp_split_with_vless, relay_vless_udp_vless_bidirectional,
};
use crate::vless::udp_session::VlessUdpRelayOptions;
use crate::vless::user_manager::{user_id_hint, VlessAuthenticatedClient, VlessUserManager};
use crate::vless::vision::{
    decode_vless_request_addons, is_vision_flow, new_shared_traffic_state_with_testseed,
    SharedTrafficState, VisionDirectCapability, VisionRelayReader, VisionRelayStream,
    VisionRelayWriter, FLOW_XTLS_RPRX_VISION,
};
use std::net::IpAddr;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use tracing::{debug, info, warn};

const MAX_VLESS_HEADER_SIZE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessInboundRequest {
    pub request: VlessRequest,
    pub initial_payload: Vec<u8>,
}

/// Outcome of an incremental VLESS request read.
///
/// A clean EOF before any request byte is normal peer shutdown. Once a byte has
/// been observed, EOF before a complete header is wire truncation and remains an
/// error so callers cannot authenticate or route a partial request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessRequestRead {
    Request(VlessInboundRequest),
    ClosedBeforeRequest,
}

pub(crate) const VLESS_CLOSED_BEFORE_REQUEST: &str = "connection closed before vless request";
const VLESS_TRUNCATED_REQUEST_HEADER: &str = "stream closed before complete vless request header";

pub fn vless_closed_before_request_error() -> std::io::Error {
    std::io::Error::new(ErrorKind::UnexpectedEof, VLESS_CLOSED_BEFORE_REQUEST)
}

pub fn is_vless_closed_before_request(err: &std::io::Error) -> bool {
    err.to_string().contains(VLESS_CLOSED_BEFORE_REQUEST)
}

pub fn is_vless_truncated_request_header(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::UnexpectedEof
        && err.to_string().contains(VLESS_TRUNCATED_REQUEST_HEADER)
}

fn vless_truncated_request_header_error() -> std::io::Error {
    std::io::Error::new(ErrorKind::UnexpectedEof, VLESS_TRUNCATED_REQUEST_HEADER)
}

fn swallow_vless_closed_before_request<T>(
    result: std::io::Result<T>,
) -> std::io::Result<Option<T>> {
    match result {
        Err(err) if is_vless_closed_before_request(&err) => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(err) => Err(err),
    }
}

pub async fn read_vless_request<S>(stream: &mut S) -> std::io::Result<VlessRequestRead>
where
    S: AsyncRead + Unpin,
{
    read_vless_request_with_policy(stream, VlessInboundPolicy::default()).await
}

pub async fn read_vless_request_with_policy<S>(
    stream: &mut S,
    policy: VlessInboundPolicy,
) -> std::io::Result<VlessRequestRead>
where
    S: AsyncRead + Unpin,
{
    match tokio::time::timeout(
        policy.handshake_timeout,
        read_vless_request_with_limit(stream, MAX_VLESS_HEADER_SIZE),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "vless handshake timeout",
        )),
    }
}

pub(crate) async fn read_vless_request_with_limit<S>(
    stream: &mut S,
    max_header_size: usize,
) -> std::io::Result<VlessRequestRead>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];

    loop {
        match parse_vless_request(&buffer) {
            Ok((request, consumed)) => {
                let initial_payload = buffer.split_off(consumed);
                return Ok(VlessRequestRead::Request(VlessInboundRequest {
                    request,
                    initial_payload,
                }));
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                if buffer.len() >= max_header_size {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        format!("vless request header exceeds {max_header_size} byte limit"),
                    ));
                }
            }
            Err(e) => return Err(e),
        }

        let remaining = max_header_size.saturating_sub(buffer.len());
        if remaining == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("vless request header exceeds {max_header_size} byte limit"),
            ));
        }

        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await?;
        if n == 0 {
            // EOF has no single VLESS meaning: distinguish a peer that never sent
            // a request from a peer that cut a request header short.
            if buffer.is_empty() {
                return Ok(VlessRequestRead::ClosedBeforeRequest);
            }
            return Err(vless_truncated_request_header_error());
        }

        buffer.extend_from_slice(&chunk[..n]);
    }
}

pub fn is_supported_vless_flow(flow: Option<&str>) -> bool {
    matches!(flow, None | Some("") | Some("xtls-rprx-vision"))
}

pub fn authenticate_vless_client(
    request: &VlessRequest,
    users: &VlessUserManager,
) -> std::io::Result<VlessAuthenticatedClient> {
    users.authenticate(request)
}

pub fn is_mux_and_not_xudp(command: VlessCommand, initial_payload: &[u8]) -> bool {
    if command != VlessCommand::Mux {
        return false;
    }
    if initial_payload.is_empty() {
        return true;
    }
    if initial_payload.len() < 7 {
        return true;
    }
    !(initial_payload[2] == 0 && initial_payload[3] == 0 && initial_payload[6] == 2)
}

pub fn validate_vless_flow_for_command(
    request_flow: Option<&str>,
    account_flow: Option<&str>,
    command: VlessCommand,
    initial_payload: &[u8],
) -> std::io::Result<()> {
    let request_flow = request_flow
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let account_flow = account_flow
        .map(str::trim)
        .filter(|value| !value.is_empty());

    match (request_flow, account_flow) {
        (Some(FLOW_XTLS_RPRX_VISION), Some(FLOW_XTLS_RPRX_VISION)) => {
            if command == VlessCommand::Udp {
                return Err(std::io::Error::new(
                    ErrorKind::Unsupported,
                    format!("{FLOW_XTLS_RPRX_VISION} doesn't support UDP"),
                ));
            }
            Ok(())
        }
        (Some(FLOW_XTLS_RPRX_VISION), _) => Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!("account flow does not match request flow {FLOW_XTLS_RPRX_VISION}"),
        )),
        (None, Some(FLOW_XTLS_RPRX_VISION)) if command == VlessCommand::Tcp => {
            Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "account requires xtls-rprx-vision but client request flow is empty",
            ))
        }
        (None, Some(FLOW_XTLS_RPRX_VISION))
            if command == VlessCommand::Rvs || is_mux_and_not_xudp(command, initial_payload) =>
        {
            Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "account requires xtls-rprx-vision but client request flow is empty",
            ))
        }
        (Some(unknown), _) => Err(std::io::Error::new(
            ErrorKind::Unsupported,
            format!("unsupported VLESS request flow: {unknown}"),
        )),
        _ => Ok(()),
    }
}

fn unsupported_vless_command_error(
    command: VlessCommand,
    additional_info: &[u8],
) -> std::io::Error {
    let message = match command {
        VlessCommand::Udp if looks_like_xudp_request(additional_info) => {
            "XUDP unsupported".to_string()
        }
        VlessCommand::Udp => "UDP unsupported".to_string(),
        VlessCommand::Mux => "Mux unsupported".to_string(),
        VlessCommand::Rvs => "Rvs unsupported".to_string(),
        other => format!("unsupported vless command: {:?}", other),
    };
    std::io::Error::new(ErrorKind::Unsupported, message)
}

fn looks_like_xudp_request(additional_info: &[u8]) -> bool {
    additional_info
        .windows(4)
        .any(|window| window.eq(b"xudp") || window.eq(b"XUDP"))
}

/// Writes and flushes the VLESS response header to the client stream.
pub async fn prepare_vless_tcp_response<W: AsyncWrite + Unpin>(
    client_stream: &mut W,
    version: u8,
) -> std::io::Result<()> {
    let header = encode_vless_response_header(version, None);
    let header_len = header.len();
    client_stream.write_all(&header).await?;
    client_stream.flush().await?;
    if crate::vless::relay_debug::debug_relay_prefix_enabled() {
        log_vless_response_header_prefix(&header, version, header_len);
    } else {
        debug!(
            stage = stages::VLESS_RESPONSE_HEADER_SENT,
            version, header_len, "sent VLESS response header"
        );
    }
    Ok(())
}

struct RelayClientWriteProbe<S> {
    inner: S,
    first_client_write_logged: bool,
}

impl<S> RelayClientWriteProbe<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            first_client_write_logged: false,
        }
    }
}

impl<S> AsyncRead for RelayClientWriteProbe<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for RelayClientWriteProbe<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            if !self.first_client_write_logged && written > 0 {
                log_outbound_to_client_first_write(buf, written);
                self.first_client_write_logged = true;
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn relay_vless_tcp_bidirectional<S>(
    client_stream: S,
    outbound: &mut crate::routing::RoutedProxyStream,
    vision: Option<(SharedTrafficState, [u8; 16])>,
    vision_direct: VisionDirectCapability,
    timeouts: Option<crate::vless::policy::VlessTimeoutPolicy>,
    initial_activity: bool,
    stats: Option<&StatsConnection>,
) -> std::io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let direct_relay = vision_direct.direct_relay();
    let probed_client = RelayClientWriteProbe::new(client_stream);
    let stats_session = stats
        .as_ref()
        .map(|connection| connection.session().clone());
    let mut outbound = StatsIo::new(outbound, stats_session.clone(), StatsIoKind::OutboundRelay);
    let relay_result = match vision {
        Some((traffic, user_uuid)) => {
            let vision_client =
                VisionRelayStream::new(probed_client, traffic, user_uuid, direct_relay.clone());
            let vision_client =
                StatsIo::new(vision_client, stats_session, StatsIoKind::ClientRelay);
            match timeouts {
                Some(timeouts) => {
                    relay_tcp_bidirectional_with_timeouts(
                        vision_client,
                        &mut outbound,
                        timeouts,
                        initial_activity,
                    )
                    .await
                }
                None => relay_tcp_bidirectional(vision_client, &mut outbound, None).await,
            }
        }
        None => {
            let client = StatsIo::new(probed_client, stats_session, StatsIoKind::ClientRelay);
            match timeouts {
                Some(timeouts) => {
                    relay_tcp_bidirectional_with_timeouts(
                        client,
                        &mut outbound,
                        timeouts,
                        initial_activity,
                    )
                    .await
                }
                None => relay_tcp_bidirectional(client, &mut outbound, None).await,
            }
        }
    };

    if direct_relay
        .as_ref()
        .is_some_and(ApplicationStreamDirectRelay::is_enabled)
    {
        debug!("vision direct relay completed");
    }

    relay_result
}

async fn forward_tcp_initial_payload_with_stats<T>(
    outbound: &mut T,
    payload: &[u8],
    stats: Option<&StatsConnection>,
) -> std::io::Result<()>
where
    T: AsyncWrite + Unpin + ?Sized,
{
    if payload.is_empty() {
        return Ok(());
    }
    if let Some(stats) = stats {
        // The dispatcher reader accounts bytes as soon as it consumes the
        // VLESS body, independent of whether the outbound write later fails.
        stats.record_user_uplink(payload.len() as u64);
        let session = stats.session().clone();
        let mut outbound = StatsIo::new(outbound, Some(session), StatsIoKind::OutboundRelay);
        outbound.write_all(payload).await
    } else {
        outbound.write_all(payload).await
    }
}

/// Writes a VLESS response header before relaying proxied target bytes to the client.
pub async fn write_vless_response_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: u8,
) -> std::io::Result<()> {
    prepare_vless_tcp_response(writer, version).await
}

struct VlessTcpRelayPrepared<S> {
    stream: S,
    outbound: crate::routing::RoutedProxyStream,
    vision: Option<(SharedTrafficState, [u8; 16])>,
    timeouts: Option<crate::vless::policy::VlessTimeoutPolicy>,
    initial_activity: bool,
    auth: VlessAuthenticatedClient,
    destination: String,
    command: VlessCommand,
}

struct VlessUdpRelayPrepared<S> {
    stream: S,
    udp: Option<Arc<tokio::net::UdpSocket>>,
    target: Option<std::net::SocketAddr>,
    udp_vless: Option<Arc<crate::vless::outbound::VlessOutboundUdpAssociation>>,
    blackhole: bool,
    relay_options: VlessUdpRelayOptions,
    initial_payload: Vec<u8>,
    auth: VlessAuthenticatedClient,
    destination: String,
    command: VlessCommand,
}

struct VlessMuxRelayPrepared<S> {
    stream: S,
    vision: Option<(SharedTrafficState, [u8; 16])>,
    auth: VlessAuthenticatedClient,
    initial_payload: Vec<u8>,
    version: u8,
}

struct VlessRvsRelayPrepared<S> {
    stream: S,
    vision: Option<(SharedTrafficState, [u8; 16])>,
    auth: VlessAuthenticatedClient,
    initial_payload: Vec<u8>,
    reverse_tag: String,
    user_manager: Option<Arc<VlessUserManager>>,
}

struct VlessReverseTcpRelayPrepared<S> {
    stream: S,
    mux_outbound: MuxClientStream,
    vision: Option<(SharedTrafficState, [u8; 16])>,
    auth: VlessAuthenticatedClient,
    destination: String,
    command: VlessCommand,
}

enum VlessRelayPrepared<S> {
    Tcp(VlessTcpRelayPrepared<S>),
    Udp(VlessUdpRelayPrepared<S>),
    Mux(VlessMuxRelayPrepared<S>),
    Rvs(VlessRvsRelayPrepared<S>),
    ReverseTcp(VlessReverseTcpRelayPrepared<S>),
    Blackhole,
    Commander,
}

async fn prepare_reality_vless_relay<S>(
    stream: RealityTls13ApplicationStream<S>,
    auth_ctx: &VlessInboundAuthContext,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<(
    VlessRelayPrepared<RealityTls13ApplicationStream<S>>,
    Option<StatsConnection>,
)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    prepare_reality_vless_relay_with_hook(stream, auth_ctx, socket_meta, router, || async {
        Ok(())
    })
    .await
}

async fn prepare_reality_vless_relay_with_hook<S, F, Fut>(
    mut stream: RealityTls13ApplicationStream<S>,
    auth_ctx: &VlessInboundAuthContext,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    on_ready_to_respond: F,
) -> std::io::Result<(
    VlessRelayPrepared<RealityTls13ApplicationStream<S>>,
    Option<StatsConnection>,
)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let inbound = match read_vless_request_with_policy(&mut stream, auth_ctx.vless_policy()).await {
        Ok(VlessRequestRead::ClosedBeforeRequest) => {
            return Err(vless_closed_before_request_error());
        }
        Ok(VlessRequestRead::Request(inbound)) => inbound,
        Err(err) if useless_record_overflow_limit(&err).is_some() => {
            let _ = stream.send_useless_overflow_fatal_alert().await;
            return Err(stage_error(RealityAcceptedStage::Vless, err));
        }
        Err(err) => return Err(stage_error(RealityAcceptedStage::Vless, err)),
    };

    prepare_vless_relay_from_inbound(
        stream,
        Some(auth_ctx),
        None,
        None,
        socket_meta,
        router,
        None,
        inbound,
        on_ready_to_respond,
    )
    .await
}

async fn prepare_vless_relay_with_router_and_policy<S>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    policy_override: Option<&VlessInboundPolicy>,
) -> std::io::Result<(VlessRelayPrepared<S>, Option<StatsConnection>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    prepare_vless_relay_with_hook_and_router(
        stream,
        None,
        Some(users),
        stats_state,
        socket_meta,
        router,
        policy_override,
        || async { Ok(()) },
    )
    .await
}

async fn prepare_vless_relay_with_hook_and_router<S, F, Fut>(
    stream: S,
    auth_ctx: Option<&VlessInboundAuthContext>,
    users: Option<&VlessUserManager>,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    policy_override: Option<&VlessInboundPolicy>,
    on_ready_to_respond: F,
) -> std::io::Result<(VlessRelayPrepared<S>, Option<StatsConnection>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let mut stream = stream;
    let policy = policy_override
        .cloned()
        .or_else(|| auth_ctx.map(VlessInboundAuthContext::vless_policy))
        .unwrap_or_default();
    let inbound = match read_vless_request_with_policy(&mut stream, policy).await {
        Ok(VlessRequestRead::ClosedBeforeRequest) => {
            return Err(vless_closed_before_request_error());
        }
        Ok(VlessRequestRead::Request(inbound)) => inbound,
        Err(err) => return Err(stage_error(RealityAcceptedStage::Vless, err)),
    };

    prepare_vless_relay_from_inbound(
        stream,
        auth_ctx,
        users,
        stats_state,
        socket_meta,
        router,
        policy_override,
        inbound,
        on_ready_to_respond,
    )
    .await
}

async fn prepare_vless_relay_from_inbound<S, F, Fut>(
    mut stream: S,
    auth_ctx: Option<&VlessInboundAuthContext>,
    users: Option<&VlessUserManager>,
    legacy_stats: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    policy_override: Option<&VlessInboundPolicy>,
    inbound: VlessInboundRequest,
    on_ready_to_respond: F,
) -> std::io::Result<(VlessRelayPrepared<S>, Option<StatsConnection>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let vless_started = Instant::now();
    enum AuthenticatedUsers<'a> {
        Shared(Arc<VlessUserManager>),
        Local(&'a VlessUserManager),
    }

    let (users, auth) = if let Some(auth_ctx) = auth_ctx {
        let (manager, auth) = auth_ctx
            .authenticate(&inbound.request)
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        (AuthenticatedUsers::Shared(manager), auth)
    } else {
        let users = users.ok_or_else(|| {
            stage_error(
                RealityAcceptedStage::Vless,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "vless auth source missing",
                ),
            )
        })?;
        let auth = authenticate_vless_client(&inbound.request, users)
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        (AuthenticatedUsers::Local(users), auth)
    };

    let users_ref: &VlessUserManager = match &users {
        AuthenticatedUsers::Shared(manager) => manager.as_ref(),
        AuthenticatedUsers::Local(manager) => manager,
    };
    let shared_user_manager = match &users {
        AuthenticatedUsers::Shared(manager) => Some(Arc::clone(manager)),
        AuthenticatedUsers::Local(_) => None,
    };

    let stats_state = if let Some(auth_ctx) = auth_ctx {
        auth_ctx.stats_for(&auth.inbound_tag)
    } else {
        legacy_stats.cloned().map(Arc::new)
    };
    let inbound_policy = policy_override
        .cloned()
        .unwrap_or_else(|| inbound_policy_from_sources(auth_ctx, stats_state.as_deref()));
    debug!(
        stage = stages::VLESS_AUTH_OK,
        duration_ms = vless_started.elapsed().as_millis(),
        user_id = %auth.id,
        inbound_tag = %auth.inbound_tag,
        command = ?inbound.request.command,
        "VLESS auth completed"
    );
    let mut stats = stats_state.as_ref().and_then(|state| {
        state
            .session(auth.email.clone(), auth.level, socket_meta.source_ip)
            .map(StatsConnection::open)
    });
    let destination = format_vless_destination(&inbound.request.destination);

    let request_addons = decode_vless_request_addons(&inbound.request.additional_info)
        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
    let request_flow = if request_addons.flow.is_empty() {
        None
    } else {
        Some(request_addons.flow)
    };
    if let Err(err) = validate_vless_flow_for_command(
        request_flow.as_deref(),
        auth.flow.as_deref(),
        inbound.request.command,
        &inbound.initial_payload,
    ) {
        warn!(
            request_flow = request_flow.as_deref().unwrap_or(""),
            account_flow = auth.flow.as_deref().unwrap_or(""),
            inbound_tag = %auth.inbound_tag,
            user_lookup_result = "matched",
            user_id_hint = user_id_hint(&auth.id),
            flow_distribution = %users_ref.flow_distribution_log_label(),
            error = %err,
            "VLESS flow mismatch"
        );
        return Err(stage_error(RealityAcceptedStage::Vless, err));
    }

    let vision_enabled =
        is_vision_flow(request_flow.as_deref()) && is_vision_flow(auth.flow.as_deref());
    let user_uuid = *auth.id.as_bytes();
    let raw_initial_payload = inbound.initial_payload;
    let mut vision = None;
    let initial_payload = if vision_enabled {
        let traffic = new_shared_traffic_state_with_testseed(user_uuid, auth.testseed);
        let unpadded = {
            let mut state = traffic.lock().expect("vision traffic lock");
            state.unpad_uplink_chunk(&raw_initial_payload)?
        };
        log_vless_request_diagnostics(
            inbound.request.version,
            inbound.request.additional_info.len(),
            &raw_initial_payload,
            &unpadded,
        );
        vision = Some((traffic, user_uuid));
        debug!(
            stage = stages::VLESS_AUTH_OK,
            user_id = %auth.id,
            request_flow = request_flow.as_deref(),
            "vision enabled for vless tcp"
        );
        unpadded
    } else {
        log_vless_request_diagnostics(
            inbound.request.version,
            inbound.request.additional_info.len(),
            &raw_initial_payload,
            &raw_initial_payload,
        );
        raw_initial_payload
    };

    debug!(
        stage = stages::VLESS_AUTH_OK,
        user_id = %auth.id,
        email = auth.email.as_deref(),
        flow = auth.flow.as_deref(),
        request_flow = request_flow.as_deref(),
        command = ?inbound.request.command,
        %destination,
        "VLESS client authenticated"
    );

    let reverse_only = auth
        .reverse_tag
        .as_deref()
        .is_some_and(|tag| !tag.is_empty());
    reject_forward_command_for_reverse_user(reverse_only, inbound.request.command, &auth.id)
        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
    reject_rvs_for_forward_user(reverse_only, inbound.request.command)
        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    if inbound.request.command == VlessCommand::Rvs {
        let reverse_tag = auth.reverse_tag.clone().ok_or_else(|| {
            stage_error(
                RealityAcceptedStage::Vless,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "RequestCommandRvs requires reverse-enabled account",
                ),
            )
        })?;
        revalidate_reverse_user(users_ref, &auth.id, &reverse_tag)
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

        on_ready_to_respond()
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        prepare_vless_tcp_response(&mut stream, inbound.request.version)
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        if let Some(stats) = stats.as_mut() {
            stats.start_dispatch();
        }

        return Ok((
            VlessRelayPrepared::Rvs(VlessRvsRelayPrepared {
                stream,
                vision,
                auth,
                initial_payload,
                reverse_tag,
                user_manager: shared_user_manager,
            }),
            stats,
        ));
    }

    if inbound.request.command == VlessCommand::Mux {
        on_ready_to_respond()
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

        prepare_vless_tcp_response(&mut stream, inbound.request.version)
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        if let Some(stats) = stats.as_mut() {
            stats.start_dispatch();
        }

        return Ok((
            VlessRelayPrepared::Mux(VlessMuxRelayPrepared {
                stream,
                vision,
                auth,
                initial_payload,
                version: inbound.request.version,
            }),
            stats,
        ));
    }

    if inbound.request.command == VlessCommand::Udp {
        if looks_like_xudp_request(&inbound.request.additional_info) {
            return Err(stage_error(
                RealityAcceptedStage::Vless,
                unsupported_vless_command_error(
                    inbound.request.command,
                    &inbound.request.additional_info,
                ),
            ));
        }
        if let Some(stats) = stats.as_mut() {
            // Xray wraps the dispatcher link before route setup, so its user
            // counters and online map are active during outbound creation.
            stats.start_dispatch();
        }

        let mut udp_socket = None;
        let mut udp_target = None;
        let mut udp_vless: Option<Arc<crate::vless::outbound::VlessOutboundUdpAssociation>> = None;
        let mut blackhole = false;
        // Keep the historical relay defaults for a routed non-Freedom UDP
        // association; this Freedom policy applies only to direct or selected
        // Freedom routes.
        let mut relay_options = if router.is_none() {
            VlessUdpRelayOptions::from_env_with_policy(
                &inbound_policy.freedom_timeouts_for_level(0),
            )
        } else {
            VlessUdpRelayOptions::from_env()
        };

        if let Some(router) = router {
            let route_ctx = crate::routing::route_context_from_vless(
                &auth.inbound_tag,
                &auth,
                &inbound.request.destination,
                &initial_payload,
                socket_meta,
                users_ref.sniffing_enabled(),
                NetworkKind::Udp,
            );
            match router.pick_route_with_default(route_ctx).await {
                Ok(decision) => {
                    router.publish_route(&decision);
                    if let Some(stats) = stats.as_mut() {
                        select_route_stats_outbound(
                            stats,
                            router.outbound_manager(),
                            &decision.outbound_tag,
                        );
                    }
                    debug!(
                        stage = stages::VLESS_AUTH_OK,
                        outbound_tag = %decision.outbound_tag,
                        rule_tag = %decision.rule_tag,
                        %destination,
                        "VLESS UDP route selected"
                    );
                    let outbound_manager = router.outbound_manager();
                    if let Some(level) = outbound_manager.freedom_user_level(&decision.outbound_tag)
                    {
                        let timeouts = inbound_policy.freedom_timeouts_for_level(level);
                        relay_options = VlessUdpRelayOptions::from_env_with_policy(&timeouts);
                    }
                    if outbound_manager.is_commander_outbound(&decision.outbound_tag) {
                        return Err(stage_error(
                            RealityAcceptedStage::Vless,
                            std::io::Error::new(
                                std::io::ErrorKind::Unsupported,
                                "commander outbound does not support native VLESS UDP",
                            ),
                        ));
                    }
                    match connect_routed_outbound(
                        &decision.outbound_tag,
                        &inbound.request.destination,
                        outbound_manager,
                        OutboundConnectRuntime::shared(),
                        NetworkKind::Udp,
                    )
                    .await
                    {
                        Ok(crate::routing::RoutedOutbound::Udp { socket, target }) => {
                            udp_socket = Some(Arc::new(socket));
                            udp_target = Some(target);
                        }
                        Ok(crate::routing::RoutedOutbound::Blackhole) => {
                            blackhole = true;
                        }
                        Ok(crate::routing::RoutedOutbound::Tcp(_)) => {
                            return Err(stage_error(
                                RealityAcceptedStage::Vless,
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "freedom TCP outbound selected for VLESS UDP request",
                                ),
                            ));
                        }
                        Ok(crate::routing::RoutedOutbound::UdpVless(association)) => {
                            udp_vless = Some(Arc::new(association));
                        }
                        Ok(crate::routing::RoutedOutbound::Stream(_)) => {
                            return Err(stage_error(
                                RealityAcceptedStage::Vless,
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "proxied TCP stream outbound selected for VLESS UDP request",
                                ),
                            ));
                        }
                        Ok(crate::routing::RoutedOutbound::Reverse) => {
                            return Err(stage_error(
                                RealityAcceptedStage::Vless,
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "reverse outbound cannot serve native VLESS UDP",
                                ),
                            ));
                        }
                        Err(err) => return Err(stage_error(RealityAcceptedStage::Vless, err)),
                    }
                }
                Err(err) => {
                    return Err(stage_error(
                        RealityAcceptedStage::Vless,
                        std::io::Error::other(err.to_string()),
                    ));
                }
            }
        } else {
            let (socket, target) = connect_udp_destination_with_runtime(
                &inbound.request.destination,
                OutboundConnectRuntime::shared(),
            )
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
            udp_socket = Some(Arc::new(socket));
            udp_target = Some(target);
        }

        debug!(
            stage = stages::VLESS_OUTBOUND_CONNECTED,
            %destination,
            blackhole,
            "VLESS outbound UDP ready"
        );

        on_ready_to_respond()
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

        prepare_vless_tcp_response(&mut stream, inbound.request.version)
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        if let Some(stats) = stats.as_mut() {
            stats.start_dispatch();
        }

        return Ok((
            VlessRelayPrepared::Udp(VlessUdpRelayPrepared {
                stream,
                udp: udp_socket,
                target: udp_target,
                udp_vless,
                blackhole,
                relay_options,
                initial_payload,
                auth,
                destination,
                command: inbound.request.command,
            }),
            stats,
        ));
    }

    if inbound.request.command != VlessCommand::Tcp {
        return Err(stage_error(
            RealityAcceptedStage::Vless,
            unsupported_vless_command_error(
                inbound.request.command,
                &inbound.request.additional_info,
            ),
        ));
    }

    if let Some(stats) = stats.as_mut() {
        // Dispatcher accounting starts before route dialing; failed setup
        // leaves registered zero counters while the RAII online guard drops.
        stats.start_dispatch();
    }

    // Without a router this handler dials the default Freedom path directly.
    // With routing enabled, only a selected Freedom outbound supplies this
    // stage's timeout; other outbound protocols own their own policy.
    let mut freedom_timeouts = if router.is_none() {
        inbound_policy.routed_freedom_timeouts(Some(0))
    } else {
        None
    };
    let mut outbound = if let Some(router) = router {
        let route_ctx = crate::routing::route_context_from_vless(
            &auth.inbound_tag,
            &auth,
            &inbound.request.destination,
            &initial_payload,
            socket_meta,
            users_ref.sniffing_enabled(),
            NetworkKind::Tcp,
        );
        match router.pick_route_with_default(route_ctx).await {
            Ok(decision) => {
                router.publish_route(&decision);
                if let Some(stats) = stats.as_mut() {
                    select_route_stats_outbound(
                        stats,
                        router.outbound_manager(),
                        &decision.outbound_tag,
                    );
                }
                debug!(
                    stage = stages::VLESS_AUTH_OK,
                    outbound_tag = %decision.outbound_tag,
                    rule_tag = %decision.rule_tag,
                    %destination,
                    "VLESS route selected"
                );
                let outbound_manager = router.outbound_manager();
                if let Some(level) = outbound_manager.freedom_user_level(&decision.outbound_tag) {
                    freedom_timeouts = inbound_policy.routed_freedom_timeouts(Some(level));
                }
                if outbound_manager.is_commander_outbound(&decision.outbound_tag) {
                    on_ready_to_respond()
                        .await
                        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                    prepare_vless_tcp_response(&mut stream, inbound.request.version)
                        .await
                        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                    if let Some(stats) = stats.as_mut() {
                        stats.start_dispatch();
                    }
                    if !initial_payload.is_empty() {
                        log_outbound_stream_first_write(&initial_payload);
                        stream
                            .write_all(&initial_payload)
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        if let Some(stats) = stats.as_ref() {
                            stats.record_user_uplink(initial_payload.len() as u64);
                        }
                    }
                    let listener = outbound_manager.commander_listener().ok_or_else(|| {
                        stage_error(
                            RealityAcceptedStage::Vless,
                            std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                "commander outbound listener is not active",
                            ),
                        )
                    })?;
                    if !listener.try_push_io(stream) {
                        return Err(stage_error(
                            RealityAcceptedStage::Vless,
                            std::io::Error::new(
                                std::io::ErrorKind::WouldBlock,
                                "commander outbound connection queue full",
                            ),
                        ));
                    }
                    return Ok((VlessRelayPrepared::Commander, stats));
                }
                match connect_routed_outbound(
                    &decision.outbound_tag,
                    &inbound.request.destination,
                    router.outbound_manager(),
                    OutboundConnectRuntime::shared(),
                    NetworkKind::Tcp,
                )
                .await
                {
                    Ok(crate::routing::RoutedOutbound::Tcp(outbound_stream)) => {
                        Box::new(outbound_stream) as crate::routing::RoutedProxyStream
                    }
                    Ok(crate::routing::RoutedOutbound::Stream(stream)) => stream,
                    Ok(crate::routing::RoutedOutbound::Reverse) => {
                        let registry =
                            router
                                .outbound_manager()
                                .reverse_registry()
                                .ok_or_else(|| {
                                    stage_error(
                                        RealityAcceptedStage::Vless,
                                        std::io::Error::new(
                                            std::io::ErrorKind::NotFound,
                                            "reverse registry unavailable",
                                        ),
                                    )
                                })?;
                        let mux_outbound = registry
                            .dispatch_tcp(
                                &decision.outbound_tag,
                                &inbound.request.destination,
                                &initial_payload,
                            )
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        if !initial_payload.is_empty() {
                            if let Some(stats) = stats.as_ref() {
                                // The initial bytes were submitted as part of
                                // the mux NEW frame before the relay starts.
                                // Attribute them to the selected Reverse route
                                // once the portal accepted that child.
                                stats.record_outbound_uplink(initial_payload.len() as u64);
                                stats.record_user_uplink(initial_payload.len() as u64);
                            }
                        }
                        on_ready_to_respond()
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        prepare_vless_tcp_response(&mut stream, inbound.request.version)
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        if let Some(stats) = stats.as_mut() {
                            stats.start_dispatch();
                        }
                        return Ok((
                            VlessRelayPrepared::ReverseTcp(VlessReverseTcpRelayPrepared {
                                stream,
                                mux_outbound,
                                vision,
                                auth,
                                destination,
                                command: inbound.request.command,
                            }),
                            stats,
                        ));
                    }
                    Ok(crate::routing::RoutedOutbound::Udp { .. }) => {
                        return Err(stage_error(
                            RealityAcceptedStage::Vless,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "freedom UDP outbound selected for VLESS TCP request",
                            ),
                        ));
                    }
                    Ok(crate::routing::RoutedOutbound::UdpVless(_)) => {
                        return Err(stage_error(
                            RealityAcceptedStage::Vless,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "vless outbound UDP association selected for VLESS TCP request",
                            ),
                        ));
                    }
                    Ok(crate::routing::RoutedOutbound::Blackhole) => {
                        on_ready_to_respond()
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        prepare_vless_tcp_response(&mut stream, inbound.request.version)
                            .await
                            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
                        if let Some(stats) = stats.as_mut() {
                            stats.start_dispatch();
                        }
                        return Ok((VlessRelayPrepared::Blackhole, stats));
                    }
                    Err(err) => return Err(stage_error(RealityAcceptedStage::Vless, err)),
                }
            }
            Err(err) => {
                return Err(stage_error(
                    RealityAcceptedStage::Vless,
                    std::io::Error::other(err.to_string()),
                ));
            }
        }
    } else {
        Box::new(
            connect_tcp_destination(&inbound.request.destination)
                .await
                .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?,
        ) as crate::routing::RoutedProxyStream
    };

    debug!(
        stage = stages::VLESS_OUTBOUND_CONNECTED,
        %destination,
        "VLESS outbound TCP connected"
    );

    on_ready_to_respond()
        .await
        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    prepare_vless_tcp_response(&mut stream, inbound.request.version)
        .await
        .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
    if let Some(stats) = stats.as_mut() {
        stats.start_dispatch();
    }

    if !initial_payload.is_empty() {
        log_outbound_stream_first_write(&initial_payload);
        forward_tcp_initial_payload_with_stats(&mut outbound, &initial_payload, stats.as_ref())
            .await
            .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
        debug!(
            stage = stages::VLESS_INITIAL_PAYLOAD_FORWARDED,
            initial_payload_len = initial_payload.len(),
            "forwarded VLESS initial payload to outbound"
        );
    }

    Ok((
        VlessRelayPrepared::Tcp(VlessTcpRelayPrepared {
            stream,
            outbound,
            vision,
            timeouts: freedom_timeouts,
            initial_activity: !initial_payload.is_empty(),
            auth,
            destination,
            command: inbound.request.command,
        }),
        stats,
    ))
}

struct VlessTcpRelayFinished {
    auth: VlessAuthenticatedClient,
    destination: String,
    command: VlessCommand,
}

fn finish_vless_tcp_relay(
    finished: VlessTcpRelayFinished,
    relay_result: std::io::Result<(u64, u64)>,
    _stats: Option<&StatsConnection>,
    relay_started: Instant,
) -> std::io::Result<()> {
    let (inbound_to_outbound, outbound_to_inbound) =
        relay_result.map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    debug!(
        stage = stages::VLESS_RELAY_DONE,
        email = finished.auth.email.as_deref(),
        flow = finished.auth.flow.as_deref(),
        command = ?finished.command,
        destination = %finished.destination,
        duration_ms = relay_started.elapsed().as_millis(),
        inbound_to_outbound,
        outbound_to_inbound,
        "vless relay completed"
    );

    info!(
        stage = stages::VLESS_RELAY_DONE,
        email = finished.auth.email.as_deref(),
        flow = finished.auth.flow.as_deref(),
        command = ?finished.command,
        destination = %finished.destination,
        inbound_to_outbound,
        outbound_to_inbound,
        "VLESS TCP relay completed"
    );

    Ok(())
}

struct VlessUdpRelayFinished {
    auth: VlessAuthenticatedClient,
    destination: String,
    command: VlessCommand,
}

fn finish_vless_udp_relay(
    finished: VlessUdpRelayFinished,
    relay_result: std::io::Result<(u64, u64)>,
    relay_started: Instant,
) -> std::io::Result<()> {
    let (uplink, downlink) =
        relay_result.map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    debug!(
        stage = stages::VLESS_RELAY_DONE,
        email = finished.auth.email.as_deref(),
        flow = finished.auth.flow.as_deref(),
        command = ?finished.command,
        destination = %finished.destination,
        duration_ms = relay_started.elapsed().as_millis(),
        uplink,
        downlink,
        "vless udp relay completed"
    );

    info!(
        stage = stages::VLESS_RELAY_DONE,
        email = finished.auth.email.as_deref(),
        flow = finished.auth.flow.as_deref(),
        command = ?finished.command,
        destination = %finished.destination,
        uplink,
        downlink,
        "VLESS UDP relay completed"
    );

    Ok(())
}

async fn run_prepared_udp_relay<S>(
    prepared: VlessUdpRelayPrepared<S>,
    stats: Option<&StatsConnection>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS UDP relay started"
    );
    let VlessUdpRelayPrepared {
        stream,
        udp,
        target,
        udp_vless,
        blackhole,
        relay_options,
        initial_payload,
        auth,
        destination,
        command,
    } = prepared;
    let relay_started = Instant::now();
    let relay_result = if let Some(association) = udp_vless {
        relay_vless_udp_vless_bidirectional(
            stream,
            association,
            initial_payload,
            stats,
            relay_options,
        )
        .await
    } else {
        relay_vless_udp_bidirectional(
            stream,
            udp,
            target,
            blackhole,
            initial_payload,
            stats,
            relay_options,
        )
        .await
    };
    finish_vless_udp_relay(
        VlessUdpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        relay_started,
    )
}

async fn run_prepared_reality_udp_relay<S>(
    prepared: VlessUdpRelayPrepared<RealityTls13ApplicationStream<S>>,
    stats: Option<&StatsConnection>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS UDP relay started"
    );
    let VlessUdpRelayPrepared {
        stream,
        udp,
        target,
        udp_vless,
        blackhole,
        relay_options,
        initial_payload,
        auth,
        destination,
        command,
    } = prepared;
    let RealityTls13RelaySplit { reader, writer, .. } = stream.split_for_relay()?;
    let relay_started = Instant::now();
    let relay_result = if let Some(association) = udp_vless {
        relay_vless_udp_split_with_vless(
            reader,
            writer,
            association,
            initial_payload,
            stats,
            relay_options,
        )
        .await
    } else {
        relay_vless_udp_split_with_overflow_alert(
            reader,
            writer,
            udp,
            target,
            blackhole,
            initial_payload,
            stats,
            relay_options,
        )
        .await
    };
    finish_vless_udp_relay(
        VlessUdpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        relay_started,
    )
}

pub async fn handle_vless_tcp_inbound<S>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    source_ip: Option<IpAddr>,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let socket_meta = RouteSocketMeta {
        source_ip,
        ..Default::default()
    };
    handle_vless_tcp_inbound_with_socket_meta(stream, users, stats_state, &socket_meta, router)
        .await
}

pub async fn handle_vless_tcp_inbound_with_auth_context<S>(
    stream: S,
    auth_ctx: &VlessInboundAuthContext,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared_result = prepare_vless_relay_with_hook_and_router(
        stream,
        Some(auth_ctx),
        None,
        None,
        socket_meta,
        router,
        None,
        || async { Ok(()) },
    )
    .await;
    let Some((prepared, stats)) = swallow_vless_closed_before_request(prepared_result)? else {
        return Ok(());
    };

    let prepared = match prepared {
        VlessRelayPrepared::Blackhole => return Ok(()),
        VlessRelayPrepared::Commander => return Ok(()),
        VlessRelayPrepared::Rvs(prepared) => {
            return run_prepared_rvs_relay(prepared, router, stats.as_ref()).await;
        }
        VlessRelayPrepared::ReverseTcp(prepared) => {
            return run_prepared_reverse_tcp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Mux(prepared) => {
            let sniffing = auth_ctx
                .auth_set()
                .get_manager(&prepared.auth.inbound_tag)
                .map(|manager| manager.sniffing_enabled())
                .unwrap_or(false);
            let route_env = mux_route_env(
                router,
                &prepared.auth,
                prepared.vision.is_some(),
                stats.as_ref(),
                socket_meta,
                sniffing,
                auth_ctx.vless_policy(),
            );
            return run_prepared_mux_relay(
                prepared,
                VisionDirectCapability::blocked_by_vless_encryption(),
                stats.as_ref(),
                None,
                route_env,
            )
            .await;
        }
        VlessRelayPrepared::Udp(prepared) => {
            return run_prepared_udp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Tcp(prepared) => prepared,
    };

    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS TCP relay started"
    );

    let VlessTcpRelayPrepared {
        stream,
        mut outbound,
        vision,
        timeouts,
        initial_activity,
        auth,
        destination,
        command,
    } = prepared;

    let relay_started = Instant::now();
    let relay_result = relay_vless_tcp_bidirectional(
        stream,
        &mut outbound,
        vision,
        VisionDirectCapability::blocked_by_vless_encryption(),
        timeouts,
        initial_activity,
        stats.as_ref(),
    )
    .await;

    finish_vless_tcp_relay(
        VlessTcpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        stats.as_ref(),
        relay_started,
    )
}

pub async fn handle_vless_tcp_inbound_with_socket_meta<S>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let policy = inbound_policy_from_sources(None, stats_state);
    handle_vless_tcp_inbound_with_socket_meta_and_policy(
        stream,
        users,
        stats_state,
        socket_meta,
        router,
        &policy,
    )
    .await
}

pub async fn handle_vless_tcp_inbound_with_socket_meta_and_policy<S>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    policy: &VlessInboundPolicy,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared_result = swallow_vless_closed_before_request(
        prepare_vless_relay_with_router_and_policy(
            stream,
            users,
            stats_state,
            socket_meta,
            router,
            Some(policy),
        )
        .await,
    )?;
    let Some((prepared, stats)) = prepared_result else {
        return Ok(());
    };

    let prepared = match prepared {
        VlessRelayPrepared::Blackhole => return Ok(()),
        VlessRelayPrepared::Commander => return Ok(()),
        VlessRelayPrepared::Rvs(prepared) => {
            return run_prepared_rvs_relay(prepared, router, stats.as_ref()).await;
        }
        VlessRelayPrepared::ReverseTcp(prepared) => {
            return run_prepared_reverse_tcp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Mux(prepared) => {
            let route_env = mux_route_env(
                router,
                &prepared.auth,
                prepared.vision.is_some(),
                stats.as_ref(),
                socket_meta,
                users.sniffing_enabled(),
                policy.clone(),
            );
            return run_prepared_mux_relay(
                prepared,
                VisionDirectCapability::blocked_by_vless_encryption(),
                stats.as_ref(),
                None,
                route_env,
            )
            .await;
        }
        VlessRelayPrepared::Udp(prepared) => {
            return run_prepared_udp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Tcp(prepared) => prepared,
    };

    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS TCP relay started"
    );

    let VlessTcpRelayPrepared {
        stream,
        mut outbound,
        vision,
        timeouts,
        initial_activity,
        auth,
        destination,
        command,
    } = prepared;

    let relay_started = Instant::now();
    let relay_result = relay_vless_tcp_bidirectional(
        stream,
        &mut outbound,
        vision,
        VisionDirectCapability::blocked_by_vless_encryption(),
        timeouts,
        initial_activity,
        stats.as_ref(),
    )
    .await;

    finish_vless_tcp_relay(
        VlessTcpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        stats.as_ref(),
        relay_started,
    )
}

pub async fn handle_vless_tcp_inbound_with_response_hook<S, F, Fut>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    source_ip: Option<IpAddr>,
    router: Option<&Arc<RuntimeRouter>>,
    on_ready_to_respond: F,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let socket_meta = RouteSocketMeta {
        source_ip,
        ..Default::default()
    };
    handle_vless_tcp_inbound_with_socket_meta_and_response_hook(
        stream,
        users,
        stats_state,
        &socket_meta,
        router,
        on_ready_to_respond,
    )
    .await
}

pub async fn handle_vless_tcp_inbound_with_socket_meta_and_response_hook<S, F, Fut>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    on_ready_to_respond: F,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let policy = inbound_policy_from_sources(None, stats_state);
    handle_vless_tcp_inbound_with_socket_meta_and_response_hook_and_policy(
        stream,
        users,
        stats_state,
        socket_meta,
        router,
        &policy,
        on_ready_to_respond,
    )
    .await
}

pub async fn handle_vless_tcp_inbound_with_socket_meta_and_response_hook_and_policy<S, F, Fut>(
    stream: S,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
    policy: &VlessInboundPolicy,
    on_ready_to_respond: F,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = std::io::Result<()>>,
{
    let prepared_result = prepare_vless_relay_with_hook_and_router(
        stream,
        None,
        Some(users),
        stats_state,
        socket_meta,
        router,
        Some(policy),
        on_ready_to_respond,
    )
    .await;
    let Some((prepared, stats)) = swallow_vless_closed_before_request(prepared_result)? else {
        return Ok(());
    };

    let prepared = match prepared {
        VlessRelayPrepared::Blackhole => return Ok(()),
        VlessRelayPrepared::Commander => return Ok(()),
        VlessRelayPrepared::Rvs(prepared) => {
            return run_prepared_rvs_relay(prepared, router, stats.as_ref()).await;
        }
        VlessRelayPrepared::ReverseTcp(prepared) => {
            return run_prepared_reverse_tcp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Tcp(prepared) => prepared,
        VlessRelayPrepared::Mux(prepared) => {
            let route_env = mux_route_env(
                router,
                &prepared.auth,
                prepared.vision.is_some(),
                stats.as_ref(),
                socket_meta,
                users.sniffing_enabled(),
                policy.clone(),
            );
            return run_prepared_mux_relay(
                prepared,
                VisionDirectCapability::blocked_by_vless_encryption(),
                stats.as_ref(),
                None,
                route_env,
            )
            .await;
        }
        VlessRelayPrepared::Udp(prepared) => {
            return run_prepared_udp_relay(prepared, stats.as_ref()).await;
        }
    };

    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS TCP relay started"
    );

    let VlessTcpRelayPrepared {
        stream,
        mut outbound,
        vision,
        timeouts,
        initial_activity,
        auth,
        destination,
        command,
    } = prepared;

    let relay_started = Instant::now();
    let relay_result = relay_vless_tcp_bidirectional(
        stream,
        &mut outbound,
        vision,
        VisionDirectCapability::blocked_by_vless_encryption(),
        timeouts,
        initial_activity,
        stats.as_ref(),
    )
    .await;

    finish_vless_tcp_relay(
        VlessTcpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        stats.as_ref(),
        relay_started,
    )
}

async fn prepare_reality_vless_relay_legacy<S>(
    stream: RealityTls13ApplicationStream<S>,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<(
    VlessRelayPrepared<RealityTls13ApplicationStream<S>>,
    Option<StatsConnection>,
)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = stream;
    let inbound =
        match read_vless_request_with_policy(&mut stream, VlessInboundPolicy::default()).await {
            Ok(VlessRequestRead::ClosedBeforeRequest) => {
                return Err(vless_closed_before_request_error());
            }
            Ok(VlessRequestRead::Request(inbound)) => inbound,
            Err(err) if useless_record_overflow_limit(&err).is_some() => {
                let _ = stream.send_useless_overflow_fatal_alert().await;
                return Err(stage_error(RealityAcceptedStage::Vless, err));
            }
            Err(err) => return Err(stage_error(RealityAcceptedStage::Vless, err)),
        };
    prepare_vless_relay_from_inbound(
        stream,
        None,
        Some(users),
        stats_state,
        socket_meta,
        router,
        None,
        inbound,
        || async { Ok(()) },
    )
    .await
}

pub async fn handle_reality_vless_tcp_inbound<S>(
    stream: RealityTls13ApplicationStream<S>,
    users: &VlessUserManager,
    stats_state: Option<&StatsState>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_reality_vless_tcp_inbound_traced(
        stream,
        None,
        Some(users),
        stats_state,
        None,
        &RouteSocketMeta::default(),
        None,
    )
    .await
}

pub async fn handle_reality_vless_tcp_inbound_traced<S>(
    stream: RealityTls13ApplicationStream<S>,
    auth_ctx: Option<&VlessInboundAuthContext>,
    users: Option<&VlessUserManager>,
    stats_state: Option<&StatsState>,
    mux_trace: Option<MuxSessionTrace>,
    socket_meta: &RouteSocketMeta,
    router: Option<&Arc<RuntimeRouter>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prepared_result = if let Some(auth_ctx) = auth_ctx {
        swallow_vless_closed_before_request(
            prepare_reality_vless_relay(stream, auth_ctx, socket_meta, router).await,
        )?
    } else {
        swallow_vless_closed_before_request(
            prepare_reality_vless_relay_legacy(
                stream,
                users.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "vless auth source missing",
                    )
                })?,
                stats_state,
                socket_meta,
                router,
            )
            .await,
        )?
    };
    let Some((prepared, stats)) = prepared_result else {
        debug!(
            conn_id = mux_trace.map(|trace| trace.conn_id),
            stage = stages::VLESS_START,
            "REALITY accepted connection closed before VLESS request"
        );
        return Ok(());
    };

    let prepared = match prepared {
        VlessRelayPrepared::Blackhole => return Ok(()),
        VlessRelayPrepared::Commander => return Ok(()),
        VlessRelayPrepared::Rvs(prepared) => {
            return run_prepared_rvs_relay(prepared, router, stats.as_ref()).await;
        }
        VlessRelayPrepared::ReverseTcp(prepared) => {
            return run_prepared_reverse_tcp_relay(prepared, stats.as_ref()).await;
        }
        VlessRelayPrepared::Tcp(prepared) => prepared,
        VlessRelayPrepared::Mux(prepared) => {
            let sniffing = if let Some(auth_ctx) = auth_ctx {
                auth_ctx
                    .auth_set()
                    .get_manager(&prepared.auth.inbound_tag)
                    .map(|manager| manager.sniffing_enabled())
                    .unwrap_or(false)
            } else {
                users
                    .map(VlessUserManager::sniffing_enabled)
                    .unwrap_or(false)
            };
            let route_env = mux_route_env(
                router,
                &prepared.auth,
                prepared.vision.is_some(),
                stats.as_ref(),
                socket_meta,
                sniffing,
                inbound_policy_from_sources(auth_ctx, stats_state),
            );
            return run_prepared_reality_mux_relay(prepared, stats.as_ref(), mux_trace, route_env)
                .await;
        }
        VlessRelayPrepared::Udp(prepared) => {
            return run_prepared_reality_udp_relay(prepared, stats.as_ref()).await;
        }
    };

    info!(
        stage = stages::VLESS_RELAY_STARTED,
        "VLESS TCP relay started"
    );

    let VlessTcpRelayPrepared {
        stream,
        outbound,
        vision,
        timeouts,
        auth,
        destination,
        command,
        ..
    } = prepared;

    let RealityTls13RelaySplit {
        reader,
        writer,
        direct_relay,
    } = stream.split_for_relay()?;
    let relay_started = Instant::now();
    let vision_direct = VisionDirectCapability::from_reality_tls_split(direct_relay);
    let stats_session = stats
        .as_ref()
        .map(|connection| connection.session().clone());
    let outbound = StatsIo::new(outbound, stats_session.clone(), StatsIoKind::OutboundRelay);
    let relay_result = match vision {
        Some((traffic, user_uuid)) => {
            let vision_reader =
                VisionRelayReader::new(reader, Arc::clone(&traffic), vision_direct.direct_relay());
            let vision_writer =
                VisionRelayWriter::new(writer, traffic, user_uuid, vision_direct.direct_relay());
            let vision_reader = StatsIo::new(
                vision_reader,
                stats_session.clone(),
                StatsIoKind::ClientRelay,
            );
            let vision_writer =
                StatsIo::new(vision_writer, stats_session, StatsIoKind::ClientRelay);
            match timeouts {
                Some(timeouts) => {
                    relay_split_bidirectional_with_overflow_alert_and_timeouts(
                        vision_reader,
                        vision_writer,
                        outbound,
                        timeouts,
                    )
                    .await
                }
                None => {
                    relay_split_bidirectional_with_overflow_alert(
                        vision_reader,
                        vision_writer,
                        outbound,
                    )
                    .await
                }
            }
        }
        None => {
            let reader = StatsIo::new(reader, stats_session.clone(), StatsIoKind::ClientRelay);
            let writer = StatsIo::new(writer, stats_session, StatsIoKind::ClientRelay);
            match timeouts {
                Some(timeouts) => {
                    relay_split_bidirectional_with_overflow_alert_and_timeouts(
                        reader, writer, outbound, timeouts,
                    )
                    .await
                }
                None => {
                    relay_split_bidirectional_with_overflow_alert(reader, writer, outbound).await
                }
            }
        }
    };

    finish_vless_tcp_relay(
        VlessTcpRelayFinished {
            auth,
            destination,
            command,
        },
        relay_result,
        stats.as_ref(),
        relay_started,
    )
}

async fn run_reality_split_mux_inbound<R, W>(
    mux_stream: &mut SplitMuxInbound<R, W>,
    mux_trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + crate::reality::tls13::Tls13OverflowAlertWriter,
{
    let result = handle_mux_cool_inbound_with_env(
        mux_stream,
        crate::dns::DnsEngine::shared(),
        mux_trace,
        route_env,
    )
    .await;
    if let Err(err) = result {
        if useless_record_overflow_limit(&err).is_some() {
            let _ = mux_stream.send_useless_overflow_fatal_alert().await;
        }
        return Err(err);
    }
    Ok(())
}

async fn run_prepared_reality_mux_relay<S>(
    prepared: VlessMuxRelayPrepared<RealityTls13ApplicationStream<S>>,
    stats: Option<&StatsConnection>,
    mux_trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    info!(
        stage = stages::VLESS_RELAY_STARTED,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        version = prepared.version,
        "VLESS mux relay started"
    );

    let mux_started = Instant::now();
    let RealityTls13RelaySplit {
        reader,
        writer,
        direct_relay,
    } = prepared.stream.split_for_relay()?;
    let vision_direct = VisionDirectCapability::from_reality_tls_split(direct_relay);
    let stats_session = stats.map(|connection| connection.session().clone());
    if let Some(stats) = stats_session.as_ref() {
        // Xray's dispatcher wraps the Mux parent link, so its user counter sees
        // the first Mux bytes even though VLESS parsing buffered them earlier.
        stats.record_user_uplink(prepared.initial_payload.len() as u64);
    }

    let mux_result = if let Some((traffic, user_uuid)) = prepared.vision {
        let reader = StatsIo::new(
            VisionRelayReader::new(reader, Arc::clone(&traffic), vision_direct.direct_relay()),
            stats_session.clone(),
            StatsIoKind::ClientRelay,
        );
        let writer = StatsIo::new(
            VisionRelayWriter::new(writer, traffic, user_uuid, vision_direct.direct_relay()),
            stats_session.clone(),
            StatsIoKind::ClientRelay,
        );
        let mut mux_stream = SplitMuxInbound::new(reader, writer, prepared.initial_payload);
        run_reality_split_mux_inbound(&mut mux_stream, mux_trace, route_env.clone()).await
    } else {
        let reader = StatsIo::new(reader, stats_session.clone(), StatsIoKind::ClientRelay);
        let writer = StatsIo::new(writer, stats_session, StatsIoKind::ClientRelay);
        let mut mux_stream = SplitMuxInbound::new(reader, writer, prepared.initial_payload);
        run_reality_split_mux_inbound(&mut mux_stream, mux_trace, route_env).await
    };

    mux_result.map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    debug!(
        stage = stages::VLESS_RELAY_DONE,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        duration_ms = mux_started.elapsed().as_millis(),
        "vless mux relay completed"
    );
    info!(
        stage = stages::VLESS_RELAY_DONE,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        "VLESS mux relay completed"
    );

    Ok(())
}

async fn run_prepared_mux_relay<S>(
    prepared: VlessMuxRelayPrepared<S>,
    vision_direct: VisionDirectCapability,
    stats: Option<&StatsConnection>,
    mux_trace: Option<MuxSessionTrace>,
    route_env: Option<MuxRouteEnv>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    info!(
        stage = stages::VLESS_RELAY_STARTED,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        version = prepared.version,
        "VLESS mux relay started"
    );

    let mux_started = Instant::now();
    let stats_session = stats.map(|connection| connection.session().clone());
    let result = if let Some((traffic, user_uuid)) = prepared.vision {
        let vision_stream = VisionRelayStream::new(
            prepared.stream,
            traffic,
            user_uuid,
            vision_direct.direct_relay(),
        );
        let prefixed = PrefixedStream::new(vision_stream, prepared.initial_payload);
        let mut counted = StatsIo::new(prefixed, stats_session, StatsIoKind::ClientRelay);
        handle_mux_cool_inbound_with_env(
            &mut counted,
            crate::dns::DnsEngine::shared(),
            mux_trace,
            route_env,
        )
        .await
    } else {
        let prefixed = PrefixedStream::new(prepared.stream, prepared.initial_payload);
        let mut counted = StatsIo::new(prefixed, stats_session, StatsIoKind::ClientRelay);
        handle_mux_cool_inbound_with_env(
            &mut counted,
            crate::dns::DnsEngine::shared(),
            mux_trace,
            route_env,
        )
        .await
    };

    result.map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;

    debug!(
        stage = stages::VLESS_RELAY_DONE,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        duration_ms = mux_started.elapsed().as_millis(),
        "vless mux relay completed"
    );
    info!(
        stage = stages::VLESS_RELAY_DONE,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Mux,
        "VLESS mux relay completed"
    );

    Ok(())
}

async fn run_prepared_rvs_relay<S>(
    prepared: VlessRvsRelayPrepared<S>,
    router: Option<&Arc<RuntimeRouter>>,
    stats: Option<&StatsConnection>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let router = router.ok_or_else(|| {
        stage_error(
            RealityAcceptedStage::Vless,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reverse registration requires routing runtime",
            ),
        )
    })?;
    let registry = router
        .outbound_manager()
        .reverse_registry()
        .ok_or_else(|| {
            stage_error(
                RealityAcceptedStage::Vless,
                std::io::Error::new(std::io::ErrorKind::NotFound, "reverse registry unavailable"),
            )
        })?;
    let outbound_manager = Arc::clone(router.outbound_manager());

    info!(
        stage = stages::VLESS_RELAY_STARTED,
        email = prepared.auth.email.as_deref(),
        flow = prepared.auth.flow.as_deref(),
        command = ?VlessCommand::Rvs,
        reverse_tag = %prepared.reverse_tag,
        "VLESS reverse parent registration started"
    );

    let user_id = prepared.auth.id;
    let user_manager = prepared.user_manager.as_ref();
    let stats_session = stats.map(|connection| connection.session().clone());
    let registration = if let Some((traffic, user_uuid)) = prepared.vision {
        let vision_direct = VisionDirectCapability::blocked_by_vless_encryption();
        let parent = PrefixedStream::new(
            VisionRelayStream::new(
                prepared.stream,
                traffic,
                user_uuid,
                vision_direct.direct_relay(),
            ),
            prepared.initial_payload,
        );
        let parent = StatsIo::new(parent, stats_session, StatsIoKind::ClientRelay);
        if let Some(users) = user_manager {
            register_rvs_parent_for_user(
                &registry,
                &outbound_manager,
                users,
                &user_id,
                &prepared.reverse_tag,
                parent,
            )
            .await
        } else {
            register_rvs_parent(&registry, &outbound_manager, &prepared.reverse_tag, parent).await
        }
    } else {
        let parent = PrefixedStream::new(prepared.stream, prepared.initial_payload);
        let parent = StatsIo::new(parent, stats_session, StatsIoKind::ClientRelay);
        if let Some(users) = user_manager {
            register_rvs_parent_for_user(
                &registry,
                &outbound_manager,
                users,
                &user_id,
                &prepared.reverse_tag,
                parent,
            )
            .await
        } else {
            register_rvs_parent(&registry, &outbound_manager, &prepared.reverse_tag, parent).await
        }
    }
    .map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
    registration.wait_until_closed().await;

    info!(
        stage = stages::VLESS_RELAY_DONE,
        email = prepared.auth.email.as_deref(),
        reverse_tag = %prepared.reverse_tag,
        "VLESS reverse parent registration closed"
    );
    Ok(())
}

async fn run_prepared_reverse_tcp_relay<S>(
    prepared: VlessReverseTcpRelayPrepared<S>,
    stats: Option<&StatsConnection>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let relay_started = Instant::now();
    let VlessReverseTcpRelayPrepared {
        mut stream,
        mut mux_outbound,
        vision,
        auth,
        destination,
        command,
    } = prepared;

    let relay_result = if let Some((traffic, user_uuid)) = vision {
        let vision_direct = VisionDirectCapability::blocked_by_vless_encryption();
        let mut vision_client =
            VisionRelayStream::new(stream, traffic, user_uuid, vision_direct.direct_relay());
        tokio::io::copy_bidirectional(&mut vision_client, &mut mux_outbound).await
    } else {
        tokio::io::copy_bidirectional(&mut stream, &mut mux_outbound).await
    };

    let (inbound_to_outbound, outbound_to_inbound) =
        relay_result.map_err(|err| stage_error(RealityAcceptedStage::Vless, err))?;
    if let Some(stats) = stats {
        // The accepted physical inbound wrapper owns inbound system counts;
        // this legacy reverse path records only its dispatcher data boundary.
        stats.record_data_relay(inbound_to_outbound, outbound_to_inbound);
    }
    debug!(
        stage = stages::VLESS_RELAY_DONE,
        email = auth.email.as_deref(),
        command = ?command,
        destination = %destination,
        duration_ms = relay_started.elapsed().as_millis(),
        inbound_to_outbound,
        outbound_to_inbound,
        "vless reverse tcp relay completed"
    );
    Ok(())
}

fn inbound_policy_from_sources(
    auth_ctx: Option<&VlessInboundAuthContext>,
    stats_state: Option<&StatsState>,
) -> VlessInboundPolicy {
    auth_ctx
        .map(VlessInboundAuthContext::vless_policy)
        .or_else(|| {
            stats_state.map(|state| {
                state
                    .policy_config
                    .as_deref()
                    .map(VlessInboundPolicy::from_policy_config_level_zero)
                    .unwrap_or_default()
            })
        })
        .unwrap_or_default()
}

fn select_route_stats_outbound(
    stats: &mut StatsConnection,
    outbound_manager: &crate::runtime::RuntimeOutboundManager,
    outbound_tag: &str,
) {
    if outbound_manager.get_protocol(outbound_tag)
        == Some(crate::runtime::OutboundProtocol::Blackhole)
    {
        stats.select_blackhole_outbound(outbound_tag.to_string());
    } else {
        stats.select_outbound_tag(outbound_tag.to_string());
    }
}

fn mux_route_env(
    router: Option<&Arc<RuntimeRouter>>,
    auth: &VlessAuthenticatedClient,
    vision_mux_udp_only: bool,
    stats: Option<&StatsConnection>,
    socket_meta: &RouteSocketMeta,
    sniffing_enabled: bool,
    policy: VlessInboundPolicy,
) -> Option<MuxRouteEnv> {
    router.map(|router| MuxRouteEnv {
        router: Arc::clone(router),
        inbound_tag: auth.inbound_tag.clone(),
        auth: auth.clone(),
        socket_meta: socket_meta.clone(),
        sniffing_enabled,
        vision_mux_udp_only,
        udp_idle_timeout: policy.connection_idle_timeout_for_level(Some(0)),
        policy,
        stats: stats.map(|connection| connection.session().clone()),
        xudp: XudpManager::shared(),
        #[cfg(test)]
        test_dispatch_counter: None,
    })
}

/// Placeholder entry point for future VLESS inbound handling.
pub async fn handle_vless_inbound<S>(stream: S) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = stream;

    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "VLESS inbound is not implemented yet",
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/vless/inbound.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/vless/inbound_read_vless_request_tests.rs"]
mod read_vless_request_tests;

#[cfg(test)]
#[path = "../../tests/unit/vless/inbound_handle_vless_tcp_inbound_tests.rs"]
mod handle_vless_tcp_inbound_tests;
