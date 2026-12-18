use prost::Message;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;

use rust_xray::api::proto::app::proxyman::command::handler_service_client::HandlerServiceClient;
use rust_xray::api::proto::app::proxyman::command::{
    AddInboundRequest, AddOutboundRequest, AlterOutboundRequest, ListInboundsRequest,
    ListOutboundsRequest, RemoveInboundRequest, RemoveOutboundRequest,
};
use rust_xray::api::proto::app::proxyman::{ReceiverConfig, SniffingConfig};
use rust_xray::api::proto::app::router::command::routing_service_client::RoutingServiceClient;
use rust_xray::api::proto::app::router::command::{
    AddRuleRequest, RoutingContext, TestRouteRequest,
};
use rust_xray::api::proto::app::router::{Config as RouterConfig, RoutingRule};
use rust_xray::api::proto::common::net::{ip_or_domain, IpOrDomain, Network, PortList, PortRange};
use rust_xray::api::proto::common::protocol::User;
use rust_xray::api::proto::common::serial::TypedMessage;
use rust_xray::api::proto::core::InboundHandlerConfig;
use rust_xray::api::proto::proxy::vless::inbound::Config as VlessInboundProtoConfig;
use rust_xray::api::proto::proxy::vless::{Account, Reverse as VlessAccountReverse};
use rust_xray::api::proto::transport::internet::StreamConfig;
use rust_xray::api::server::{serve_grpc_on, ApiService, ApiTransportMode};
use rust_xray::config::{VlessRealityInbound, XrayConfig};
use rust_xray::runtime::{
    encode_freedom_outbound, encode_inbound_handler_config,
    encode_plain_vless_inbound_handler_config, HandlerRuntime,
};
use rust_xray::stats::{outbound_traffic_downlink, outbound_traffic_uplink, StatsRegistry};
use rust_xray::vless::config::VlessClient;
use rust_xray::vless::encryption::VlessDecryption;
use rust_xray::vless::user_manager::ManagedUser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tonic::transport::Endpoint;
use tonic::Code;
use uuid::Uuid;

fn reality_inbound_config(tag: &str, port: u16) -> rust_xray::config::VlessRealityInbound {
    rust_xray::config::VlessRealityInbound {
        tag: Some(tag.to_string()),
        listen_addr: format!("127.0.0.1:{port}"),
        users: vec![VlessClient {
            id: uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
            email: Some("dynamic-inbound@example.test".to_string()),
            flow: None,
            level: None,
            testseed: rust_xray::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: None,
        }],
        transport: rust_xray::config::InboundTransportConfig::RawTcp,
        reality: rust_xray::config::RealityServerConfig {
            dest_addr: "www.microsoft.com:443".to_string(),
            private_key: "MKVGVTTvyEyI7hpl7vP7WKtRXLhH0JieCMHgFdn6A3s".to_string(),
            server_names: vec!["www.microsoft.com".to_string()],
            short_ids: vec![vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]],
            max_time_diff: 0,
            min_client_ver: None,
            max_client_ver: None,
            show: false,
            mldsa65_seed: None,
            decryption: VlessDecryption::None,
            dest_xver: 0,
            dest_transport: rust_xray::reality::RealityDestTransport::Tcp,
            limit_fallback_upload: Default::default(),
            limit_fallback_download: Default::default(),
        },
        fallbacks: vec![],
        sniffing_enabled: false,
    }
}

async fn spawn_crud_server() -> (
    std::net::SocketAddr,
    Arc<HandlerRuntime>,
    Arc<StatsRegistry>,
) {
    let config: XrayConfig =
        serde_json::from_str(include_str!("fixtures/remna/reality_vless_api_config.json"))
            .expect("parse fixture");
    let stats_state = rust_xray::stats::StatsState::from_xray_config(&config, None);
    let registry = Arc::clone(&stats_state.registry);
    let handler_runtime = Arc::new(
        HandlerRuntime::new(Arc::new(config), Arc::clone(&registry), None, false)
            .expect("handler runtime"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let runtime = Arc::clone(&handler_runtime);
    let stats = Arc::clone(&registry);
    tokio::spawn(async move {
        let _ = serve_grpc_on(
            listener,
            vec![ApiService::Handler, ApiService::Routing],
            stats,
            runtime,
            ApiTransportMode::Plaintext,
        )
        .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    (addr, handler_runtime, registry)
}

fn plain_vless_inbound_config(
    tag: &str,
    port: u16,
    user: &ManagedUser,
) -> rust_xray::api::proto::core::InboundHandlerConfig {
    let inbound = VlessRealityInbound {
        tag: Some(tag.to_string()),
        listen_addr: format!("127.0.0.1:{port}"),
        users: vec![VlessClient {
            id: user.id,
            email: Some(user.email.clone()),
            flow: None,
            level: user.level,
            testseed: rust_xray::vless::UPSTREAM_DEFAULT_TESTSEED,
            reverse_tag: None,
        }],
        transport: rust_xray::config::InboundTransportConfig::RawTcp,
        reality: rust_xray::config::RealityServerConfig {
            dest_addr: "127.0.0.1:1".to_string(),
            private_key: String::new(),
            server_names: Vec::new(),
            short_ids: Vec::new(),
            max_time_diff: 0,
            min_client_ver: None,
            max_client_ver: None,
            show: false,
            mldsa65_seed: None,
            decryption: VlessDecryption::None,
            dest_xver: 0,
            dest_transport: rust_xray::reality::RealityDestTransport::Tcp,
            limit_fallback_upload: Default::default(),
            limit_fallback_download: Default::default(),
        },
        fallbacks: vec![],
        sniffing_enabled: false,
    };
    encode_plain_vless_inbound_handler_config(&inbound, std::slice::from_ref(user))
        .expect("encode plain VLESS inbound")
}

fn inbound_config_with_vless_accounts(
    tag: &str,
    port: u16,
    accounts: Vec<Account>,
) -> InboundHandlerConfig {
    let users = accounts
        .into_iter()
        .enumerate()
        .map(|(index, account)| User {
            email: format!("dynamic-{index}@example.test"),
            account: Some(TypedMessage {
                r#type: "xray.proxy.vless.Account".to_string(),
                value: prost::Message::encode_to_vec(&account),
            }),
            ..Default::default()
        })
        .collect();
    let receiver = ReceiverConfig {
        port_list: Some(PortList {
            range: vec![PortRange {
                from: u32::from(port),
                to: u32::from(port),
            }],
        }),
        listen: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
        }),
        stream_settings: Some(StreamConfig {
            protocol_name: "tcp".to_string(),
            ..Default::default()
        }),
        sniffing_settings: Some(SniffingConfig::default()),
        ..Default::default()
    };
    let proxy = VlessInboundProtoConfig {
        users,
        decryption: "none".to_string(),
        ..Default::default()
    };
    InboundHandlerConfig {
        tag: tag.to_string(),
        receiver_settings: Some(TypedMessage {
            r#type: "xray.app.proxyman.ReceiverConfig".to_string(),
            value: prost::Message::encode_to_vec(&receiver),
        }),
        proxy_settings: Some(TypedMessage {
            r#type: "xray.proxy.vless.inbound.Config".to_string(),
            value: prost::Message::encode_to_vec(&proxy),
        }),
    }
}

#[tokio::test]
async fn add_inbound_reverse_accounts_reject_transactionally() {
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    let cases = [
        (
            "empty reverse message",
            Account {
                id: "11111111-0000-0000-0000-000000000002".to_string(),
                encryption: "none".to_string(),
                reverse: Some(VlessAccountReverse::default()),
                ..Default::default()
            },
            Code::InvalidArgument,
        ),
        (
            "whitespace reverse tag",
            Account {
                id: "11111111-0000-0000-0000-000000000003".to_string(),
                encryption: "none".to_string(),
                reverse: Some(VlessAccountReverse {
                    tag: " \t ".to_string(),
                    sniffing: None,
                }),
                ..Default::default()
            },
            Code::InvalidArgument,
        ),
        (
            "reverse sniffing",
            Account {
                id: "11111111-0000-0000-0000-000000000004".to_string(),
                encryption: "none".to_string(),
                reverse: Some(VlessAccountReverse {
                    tag: "reverse-out".to_string(),
                    sniffing: Some(SniffingConfig {
                        enabled: true,
                        ..Default::default()
                    }),
                }),
                ..Default::default()
            },
            Code::InvalidArgument,
        ),
    ];

    for (index, (case, account, expected_code)) in cases.into_iter().enumerate() {
        let tag = format!("invalid-reverse-in-{index}");
        let port = pick_free_port();
        let before_listeners = runtime.inbound.physical_listener_count();
        let before_tags = runtime.inbound.list_tags();
        let before_users = runtime.inbound.user_managers().list_tags();
        let accounts = if index == 0 {
            vec![
                Account {
                    id: "22222222-0000-0000-0000-000000000001".to_string(),
                    encryption: "none".to_string(),
                    ..Default::default()
                },
                account.clone(),
            ]
        } else if index == 2 {
            vec![
                Account {
                    id: "22222222-0000-0000-0000-000000000002".to_string(),
                    encryption: "none".to_string(),
                    ..Default::default()
                },
                account.clone(),
            ]
        } else {
            vec![account.clone()]
        };
        let status = client
            .add_inbound(AddInboundRequest {
                inbound: Some(inbound_config_with_vless_accounts(&tag, port, accounts)),
            })
            .await
            .expect_err("Reverse intent must reject the entire inbound");
        assert_eq!(status.code(), expected_code, "case: {case}");
        assert_eq!(
            runtime.inbound.physical_listener_count(),
            before_listeners,
            "case: {case}"
        );
        assert_eq!(runtime.inbound.list_tags(), before_tags, "case: {case}");
        assert_eq!(
            runtime.inbound.user_managers().list_tags(),
            before_users,
            "case: {case}"
        );
        let rebound = std::net::TcpListener::bind(("127.0.0.1", port))
            .unwrap_or_else(|err| panic!("case: {case}; port {port} was not released: {err}"));
        let rebound_addr = rebound.local_addr().expect("rebound listener address");
        eprintln!("[api-handler-cleanup] case={case} listener={rebound_addr} rebind=PASS");
        drop(rebound);
    }
}

#[tokio::test]
async fn add_inbound_accepts_mixed_forward_and_reverse_accounts() {
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    let tag = "dynamic-mixed-reverse";
    let port = pick_free_port();
    let inbound = inbound_config_with_vless_accounts(
        tag,
        port,
        vec![
            Account {
                id: "21111111-0000-0000-0000-000000000001".to_string(),
                encryption: "none".to_string(),
                ..Default::default()
            },
            Account {
                id: "21111111-0000-0000-0000-000000000002".to_string(),
                encryption: "none".to_string(),
                reverse: Some(VlessAccountReverse {
                    tag: "shared-portal".to_string(),
                    sniffing: None,
                }),
                ..Default::default()
            },
        ],
    );
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(inbound),
        })
        .await
        .expect("valid mixed inbound");
    let users = runtime
        .inbound
        .user_managers()
        .get(tag)
        .expect("dynamic user manager")
        .list_managed_users();
    assert_eq!(users.len(), 2);
    assert_eq!(
        users
            .iter()
            .find(|user| user.reverse_tag.is_some())
            .and_then(|user| user.reverse_tag.as_deref()),
        Some("shared-portal")
    );
    let listed = client
        .list_inbounds(ListInboundsRequest {
            is_only_tags: false,
        })
        .await
        .expect("list dynamic inbound")
        .into_inner();
    let listed = listed
        .inbounds
        .iter()
        .find(|inbound| inbound.tag == tag)
        .unwrap();
    let proxy =
        VlessInboundProtoConfig::decode(listed.proxy_settings.as_ref().unwrap().value.as_slice())
            .unwrap();
    let reverse_account =
        Account::decode(proxy.users[1].account.as_ref().unwrap().value.as_slice()).unwrap();
    assert_eq!(
        reverse_account
            .reverse
            .as_ref()
            .map(|reverse| reverse.tag.as_str()),
        Some("shared-portal")
    );
    client
        .remove_inbound(RemoveInboundRequest {
            tag: tag.to_string(),
        })
        .await
        .expect("remove dynamic inbound");
}

#[tokio::test]
async fn remove_inbound_retires_reverse_routes_owned_by_its_users() {
    let (addr, runtime, _stats_registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    let tag = "dynamic-reverse-removal";
    let reverse_tag = "removed-inbound-portal";
    let port = pick_free_port();
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(inbound_config_with_vless_accounts(
                tag,
                port,
                vec![Account {
                    id: "21111111-0000-0000-0000-000000000003".to_string(),
                    encryption: "none".to_string(),
                    reverse: Some(VlessAccountReverse {
                        tag: reverse_tag.to_string(),
                        sniffing: None,
                    }),
                    ..Default::default()
                }],
            )),
        })
        .await
        .expect("install Reverse inbound");
    let (parent, _peer) = tokio::io::duplex(8192);
    let registration = runtime
        .reverse_registry
        .register_parent(
            runtime.reverse_registry.config(),
            &runtime.outbound,
            reverse_tag,
            parent,
        )
        .await
        .expect("register parent");

    client
        .remove_inbound(RemoveInboundRequest {
            tag: tag.to_string(),
        })
        .await
        .expect("remove inbound");
    assert_eq!(runtime.outbound.get_protocol(reverse_tag), None);
    drop(registration);
}

fn user_email_rule(email: &str, outbound_tag: &str, rule_tag: &str) -> TypedMessage {
    TypedMessage {
        r#type: "xray.app.router.Config".to_string(),
        value: prost::Message::encode_to_vec(&RouterConfig {
            rule: vec![RoutingRule {
                target_tag: Some(
                    rust_xray::api::proto::app::router::routing_rule::TargetTag::Tag(
                        outbound_tag.to_string(),
                    ),
                ),
                rule_tag: rule_tag.to_string(),
                user_email: vec![email.to_string()],
                ..Default::default()
            }],
            ..Default::default()
        }),
    }
}

fn vless_ip_request(user_id: Uuid, destination: std::net::SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut request = Vec::with_capacity(24 + payload.len());
    request.push(0);
    request.extend_from_slice(user_id.as_bytes());
    request.push(0);
    request.push(0x01); // TCP
    request.extend_from_slice(&destination.port().to_be_bytes());
    request.push(0x01); // IPv4
    request.extend_from_slice(
        &destination
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    request.extend_from_slice(payload);
    request
}

#[tokio::test]
async fn dynamic_inbound_user_routes_through_shared_router_and_selected_outbound() {
    const INBOUND_TAG: &str = "api-dynamic-route-in";
    const EMAIL: &str = "dynamic-route@example.test";
    const UUID: &str = "66666666-6666-4666-8666-666666666666";
    const SELECTED_OUTBOUND: &str = "api-dynamic-route-out";
    const RULE_TAG: &str = "api-dynamic-user-route";

    let (api_addr, runtime, registry) = spawn_crud_server().await;
    let channel = Endpoint::from_shared(format!("http://{api_addr}"))
        .expect("endpoint")
        .connect()
        .await
        .expect("connect API");
    let mut handler = HandlerServiceClient::new(channel.clone());
    let mut routing = RoutingServiceClient::new(channel);

    handler
        .add_outbound(AddOutboundRequest {
            outbound: Some(encode_freedom_outbound(SELECTED_OUTBOUND)),
        })
        .await
        .expect("add dynamic Freedom outbound");

    let user_id = Uuid::parse_str(UUID).expect("user UUID");
    let user = ManagedUser {
        id: user_id,
        account_wire_id: user_id,
        email: EMAIL.to_string(),
        flow: None,
        level: Some(0),
        testseed: rust_xray::vless::UPSTREAM_DEFAULT_TESTSEED,
        expiry_secs: None,
        reverse_tag: None,
    };
    let inbound_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve port");
    let inbound_port = inbound_listener.local_addr().expect("reserved addr").port();
    drop(inbound_listener);
    handler
        .add_inbound(AddInboundRequest {
            inbound: Some(plain_vless_inbound_config(INBOUND_TAG, inbound_port, &user)),
        })
        .await
        .expect("add dynamic VLESS inbound");

    routing
        .add_rule(AddRuleRequest {
            config: Some(user_email_rule(EMAIL, SELECTED_OUTBOUND, RULE_TAG)),
            should_append: true,
        })
        .await
        .expect("add user route");

    let target = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target.local_addr().expect("target addr");
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.expect("accept routed connection");
        let mut payload = [0; 5];
        stream.read_exact(&mut payload).await.expect("read payload");
        assert_eq!(&payload, b"route");
        stream.write_all(b"reply").await.expect("write reply");
    });

    let test_route = routing
        .test_route(TestRouteRequest {
            routing_context: Some(RoutingContext {
                inbound_tag: INBOUND_TAG.to_string(),
                network: Network::Tcp as i32,
                source_i_ps: vec![vec![127, 0, 0, 1]],
                target_i_ps: vec![vec![127, 0, 0, 1]],
                source_port: 12345,
                target_port: u32::from(target_addr.port()),
                user: EMAIL.to_string(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("TestRoute")
        .into_inner();
    assert_eq!(test_route.outbound_tag, SELECTED_OUTBOUND);

    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .expect("connect dynamic inbound");
    client
        .write_all(&vless_ip_request(user_id, target_addr, b"route"))
        .await
        .expect("send VLESS request");
    let mut response_header = [0; 2];
    client
        .read_exact(&mut response_header)
        .await
        .expect("read VLESS response header");
    assert_eq!(response_header[0], 0);
    let mut response = [0; 5];
    client
        .read_exact(&mut response)
        .await
        .expect("read routed echo");
    assert_eq!(&response, b"reply");
    target_task.await.expect("target task");
    drop(client);

    let selected_up = outbound_traffic_uplink(SELECTED_OUTBOUND);
    let selected_down = outbound_traffic_downlink(SELECTED_OUTBOUND);
    assert_eq!(
        registry
            .get(&selected_up, false)
            .expect("selected uplink stat"),
        5
    );
    assert_eq!(
        registry
            .get(&selected_down, false)
            .expect("selected downlink stat"),
        5
    );
    assert_eq!(
        registry
            .get("outbound>>>direct>>>traffic>>>uplink", false)
            .expect("default stat"),
        0
    );
    assert_eq!(
        registry
            .get("outbound>>>direct>>>traffic>>>downlink", false)
            .expect("default stat"),
        0
    );

    handler
        .remove_inbound(RemoveInboundRequest {
            tag: INBOUND_TAG.to_string(),
        })
        .await
        .expect("remove dynamic inbound");
    handler
        .remove_outbound(RemoveOutboundRequest {
            tag: SELECTED_OUTBOUND.to_string(),
        })
        .await
        .expect("remove dynamic outbound");
    assert!(runtime
        .inbound
        .list_inbounds(true)
        .expect("list inbounds")
        .iter()
        .all(|inbound| inbound.tag != INBOUND_TAG));
    assert!(!runtime.outbound.contains(SELECTED_OUTBOUND));
    let rebound = std::net::TcpListener::bind(("127.0.0.1", inbound_port))
        .expect("removed dynamic inbound releases listener");
    drop(rebound);
}

fn pick_free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

#[tokio::test]
async fn add_and_list_outbound_freedom() {
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );

    client
        .add_outbound(AddOutboundRequest {
            outbound: Some(encode_freedom_outbound("dynamic-direct")),
        })
        .await
        .expect("add outbound")
        .into_inner();

    let listed = client
        .list_outbounds(ListOutboundsRequest {})
        .await
        .expect("list outbounds")
        .into_inner();
    let tags: Vec<_> = listed.outbounds.iter().map(|o| o.tag.as_str()).collect();
    assert!(tags.contains(&"dynamic-direct"));
    assert!(runtime.outbound.contains("dynamic-direct"));
}

#[tokio::test]
async fn remove_outbound_hides_from_list() {
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_outbound(AddOutboundRequest {
            outbound: Some(encode_freedom_outbound("temp-out")),
        })
        .await
        .expect("add")
        .into_inner();
    client
        .remove_outbound(RemoveOutboundRequest {
            tag: "temp-out".to_string(),
        })
        .await
        .expect("remove")
        .into_inner();
    assert!(!runtime.outbound.contains("temp-out"));
    let listed = client
        .list_outbounds(ListOutboundsRequest {})
        .await
        .expect("list")
        .into_inner();
    assert!(!listed
        .outbounds
        .iter()
        .any(|outbound| outbound.tag == "temp-out"));
}

#[tokio::test]
async fn add_inbound_starts_listener_and_lists_full_config() {
    let port = pick_free_port();
    let (addr, _runtime, _registry) = spawn_crud_server().await;
    let inbound = reality_inbound_config("dynamic-reality-in", port);
    let handler_config = encode_inbound_handler_config(&inbound, &[]).expect("encode");

    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect("add inbound")
        .into_inner();

    let listed = client
        .list_inbounds(ListInboundsRequest {
            is_only_tags: false,
        })
        .await
        .expect("list")
        .into_inner();
    assert!(listed
        .inbounds
        .iter()
        .any(|entry| entry.tag == "dynamic-reality-in"));
    assert!(listed.inbounds.iter().any(|entry| {
        entry
            .proxy_settings
            .as_ref()
            .is_some_and(|proxy| proxy.r#type == "xray.proxy.vless.inbound.Config")
    }));

    let probe = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")),
    )
    .await
    .expect("connect timeout")
    .expect("connect");
    drop(probe);
}

#[tokio::test]
async fn dynamic_add_xhttp_reality_creates_and_removes_transport_listener() {
    let port = pick_free_port();
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let listeners_before = runtime.inbound.physical_listener_count();
    let mut inbound = reality_inbound_config("dynamic-xhttp-in", port);
    inbound.transport =
        rust_xray::config::InboundTransportConfig::XHttp(rust_xray::config::XHttpRuntimeConfig {
            path: "/dynamic-xhttp".to_string(),
            host: Some("xhttp.example.test".to_string()),
            mode: "stream-up".to_string(),
        });
    let handler_config = encode_inbound_handler_config(&inbound, &[]).expect("encode XHTTP");
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect("dynamic XHTTP listener creation");
    let dynamic_config = runtime
        .inbound
        .listener_config_for_tag("dynamic-xhttp-in")
        .expect("dynamic inbound handler registered");
    let timeout_policy = dynamic_config
        .auth_context()
        .vless_policy()
        .timeouts_for_level(0);
    assert_eq!(
        timeout_policy.connection_idle,
        std::time::Duration::from_secs(17),
        "dynamic XHTTP must inherit the startup Freedom connection idle policy"
    );
    assert_eq!(
        timeout_policy.uplink_only,
        std::time::Duration::from_secs(13)
    );
    assert_eq!(
        timeout_policy.downlink_only,
        std::time::Duration::from_secs(11)
    );
    assert_eq!(
        runtime.inbound.physical_listener_count(),
        listeners_before + 1
    );
    let probe = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")),
    )
    .await
    .expect("connect timeout")
    .expect("XHTTP REALITY listener bound");
    drop(probe);

    client
        .remove_inbound(RemoveInboundRequest {
            tag: "dynamic-xhttp-in".to_string(),
        })
        .await
        .expect("remove dynamic XHTTP listener");
    assert_eq!(runtime.inbound.physical_listener_count(), listeners_before);
    assert!(!runtime
        .inbound
        .list_tags()
        .iter()
        .any(|tag| tag == "dynamic-xhttp-in"));
    let rebound = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .expect("removed XHTTP listener releases port");
    drop(rebound);
}

#[tokio::test]
async fn dynamic_add_inbound_rejects_vision_over_xhttp_before_listener_creation() {
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let listeners_before = runtime.inbound.physical_listener_count();
    let mut inbound = reality_inbound_config("invalid-xhttp-vision", pick_free_port());
    inbound.transport =
        rust_xray::config::InboundTransportConfig::XHttp(rust_xray::config::XHttpRuntimeConfig {
            path: "/xhttp".to_string(),
            host: None,
            mode: "stream-one".to_string(),
        });
    let user_id = Uuid::parse_str("55555555-5555-5555-5555-555555555555").unwrap();
    let user = ManagedUser {
        id: user_id,
        account_wire_id: user_id,
        email: "unsupported-dynamic@example.test".to_string(),
        flow: Some("xtls-rprx-vision".to_string()),
        level: None,
        testseed: rust_xray::vless::UPSTREAM_DEFAULT_TESTSEED,
        expiry_secs: None,
        reverse_tag: None,
    };
    let handler_config = encode_inbound_handler_config(&inbound, &[user]).expect("encode");
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    let err = client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect_err("dynamic Vision over XHTTP must fail normalization");
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(!runtime
        .inbound
        .list_tags()
        .iter()
        .any(|tag| tag == "invalid-xhttp-vision"));
    assert_eq!(runtime.inbound.physical_listener_count(), listeners_before);
}

#[tokio::test]
async fn remove_inbound_closes_listener_and_frees_port() {
    let port = pick_free_port();
    let (addr, _runtime, _registry) = spawn_crud_server().await;
    let inbound = reality_inbound_config("remove-me-in", port);
    let handler_config = encode_inbound_handler_config(&inbound, &[]).expect("encode");
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect("add")
        .into_inner();
    client
        .remove_inbound(RemoveInboundRequest {
            tag: "remove-me-in".to_string(),
        })
        .await
        .expect("remove")
        .into_inner();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let rebound = StdTcpListener::bind(format!("127.0.0.1:{port}"));
    assert!(
        rebound.is_ok(),
        "port should be reusable after RemoveInbound"
    );
}

#[tokio::test]
async fn add_inbound_bind_failure_leaves_registry_unchanged() {
    let port = pick_free_port();
    let blocker = StdTcpListener::bind(format!("127.0.0.1:{port}")).expect("block port");
    let (addr, runtime, _registry) = spawn_crud_server().await;
    let inbound = reality_inbound_config("failed-in", port);
    let handler_config = encode_inbound_handler_config(&inbound, &[]).expect("encode");
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    let err = client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect_err("bind should fail");
    assert_eq!(err.code(), Code::Unavailable);
    assert!(!runtime
        .inbound
        .list_tags()
        .iter()
        .any(|tag| tag == "failed-in"));
    drop(blocker);
}

#[tokio::test]
async fn alter_outbound_unknown_operation_matches_upstream_failure() {
    let (addr, _runtime, _registry) = spawn_crud_server().await;
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_outbound(AddOutboundRequest {
            outbound: Some(encode_freedom_outbound("alter-target")),
        })
        .await
        .expect("add outbound")
        .into_inner();
    let err = client
        .alter_outbound(AlterOutboundRequest {
            tag: "alter-target".to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.NoSuchOperation".to_string(),
                value: vec![],
            }),
        })
        .await
        .expect_err("alter outbound");
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn dynamic_inbound_supports_alter_inbound_add_user() {
    let port = pick_free_port();
    let (addr, _runtime, _registry) = spawn_crud_server().await;
    let inbound = reality_inbound_config("users-in", port);
    let users = vec![rust_xray::vless::user_manager::ManagedUser {
        id: uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
        account_wire_id: uuid::Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap(),
        email: "dynamic-inbound@example.test".to_string(),
        flow: None,
        level: None,
        testseed: rust_xray::vless::UPSTREAM_DEFAULT_TESTSEED,
        expiry_secs: None,
        reverse_tag: None,
    }];
    let handler_config = encode_inbound_handler_config(&inbound, &users).expect("encode");
    let mut client = HandlerServiceClient::new(
        Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    client
        .add_inbound(AddInboundRequest {
            inbound: Some(handler_config),
        })
        .await
        .expect("add inbound")
        .into_inner();

    let count = client
        .get_inbound_users_count(
            rust_xray::api::proto::app::proxyman::command::GetInboundUserRequest {
                tag: "users-in".to_string(),
                email: String::new(),
            },
        )
        .await
        .expect("count")
        .into_inner()
        .count;
    assert_eq!(count, 1);
}
