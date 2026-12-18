use prost::Message;

use crate::api::handler::HandlerServiceImpl;
use crate::api::proto::app::proxyman::command::handler_service_server::HandlerService;
use crate::api::proto::app::proxyman::command::{
    AddOutboundRequest, AddUserOperation, AlterInboundRequest, ListOutboundsRequest,
    RemoveOutboundRequest, RemoveUserOperation,
};
use crate::api::proto::common::protocol::User;
use crate::api::proto::common::serial::TypedMessage;
use crate::api::proto::proxy::vless::Account;
use crate::runtime::HandlerRuntime;
use crate::vless::user_manager::VlessUserManager;
use std::sync::Arc;
use tonic::Code;

fn handler() -> HandlerServiceImpl {
    let runtime = HandlerRuntime::for_handler_tests(Arc::new(crate::stats::StatsRegistry::new()));
    runtime
        .inbound
        .user_managers()
        .register(Arc::new(VlessUserManager::new("in", vec![])));
    HandlerServiceImpl::new(runtime)
}

fn vless_user_proto(email: &str, id: &str, flow: &str, level: u32, encryption: &str) -> User {
    let account = Account {
        id: id.to_string(),
        flow: flow.to_string(),
        encryption: encryption.to_string(),
        ..Default::default()
    };
    User {
        level,
        email: email.to_string(),
        account: Some(TypedMessage {
            r#type: "xray.proxy.vless.Account".to_string(),
            value: account.encode_to_vec(),
        }),
    }
}

fn vless_user_with_reverse(
    email: &str,
    id: &str,
    reverse: crate::api::proto::proxy::vless::Reverse,
) -> User {
    let account = Account {
        id: id.to_string(),
        encryption: "none".to_string(),
        reverse: Some(reverse),
        ..Default::default()
    };
    User {
        email: email.to_string(),
        account: Some(TypedMessage {
            r#type: "xray.proxy.vless.Account".to_string(),
            value: account.encode_to_vec(),
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn add_user_reverse_accounts_preserve_reverse_authorization() {
    use crate::api::proto::app::proxyman::SniffingConfig;
    use crate::api::proto::proxy::vless::Reverse;

    let cases = [
        (
            "valid reverse tag",
            Reverse {
                tag: "reverse-out".to_string(),
                sniffing: None,
            },
            Code::Ok,
        ),
        (
            "empty reverse message",
            Reverse::default(),
            Code::InvalidArgument,
        ),
        (
            "whitespace reverse tag",
            Reverse {
                tag: "  \t".to_string(),
                sniffing: None,
            },
            Code::InvalidArgument,
        ),
        (
            "reverse sniffing",
            Reverse {
                tag: "reverse-out".to_string(),
                sniffing: Some(SniffingConfig {
                    enabled: true,
                    ..Default::default()
                }),
            },
            Code::InvalidArgument,
        ),
    ];

    for (index, (case, reverse, expected_code)) in cases.into_iter().enumerate() {
        let service = handler();
        let manager = service
            .runtime
            .inbound
            .user_managers()
            .get("in")
            .expect("test inbound");
        let id = format!("10000000-0000-0000-0000-{index:012}");
        let operation = AddUserOperation {
            user: Some(vless_user_with_reverse(
                &format!("reverse-{index}@example.test"),
                &id,
                reverse,
            )),
        };
        let result = service
            .alter_inbound(tonic::Request::new(AlterInboundRequest {
                tag: "in".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: operation.encode_to_vec(),
                }),
            }))
            .await;

        if expected_code == Code::Ok {
            result.expect("valid dynamic Reverse account");
            assert_eq!(manager.user_count(), 1, "case: {case}");
            let request = crate::vless::protocol::VlessRequest {
                version: 0,
                user_id: uuid::Uuid::parse_str(&id).unwrap(),
                command: crate::vless::protocol::VlessCommand::Rvs,
                destination: crate::vless::protocol::VlessDestination::Domain(
                    "v1.rvs.cool".to_string(),
                    0,
                ),
                additional_info: vec![],
            };
            let authenticated = manager.authenticate(&request).expect("authenticate RVS");
            assert_eq!(authenticated.reverse_tag.as_deref(), Some("reverse-out"));
            for command in [
                crate::vless::protocol::VlessCommand::Tcp,
                crate::vless::protocol::VlessCommand::Udp,
                crate::vless::protocol::VlessCommand::Mux,
            ] {
                assert!(
                    crate::vless::reverse::reject_forward_command_for_reverse_user(
                        true,
                        command,
                        &authenticated.id,
                    )
                    .is_err()
                );
            }
            assert_eq!(
                crate::vless::reverse::reject_rvs_for_forward_user(false, request.command)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied,
            );
            continue;
        }

        let status = result.expect_err("malformed dynamic Reverse account");

        assert_eq!(status.code(), expected_code, "case: {case}");
        assert_eq!(manager.user_count(), 0, "case: {case}");
        let request = crate::vless::protocol::VlessRequest {
            version: 0,
            user_id: uuid::Uuid::parse_str(&id).unwrap(),
            command: crate::vless::protocol::VlessCommand::Tcp,
            destination: crate::vless::protocol::VlessDestination::Domain(
                "example.test".to_string(),
                80,
            ),
            additional_info: vec![],
        };
        assert_eq!(
            manager.authenticate(&request).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "case: {case}"
        );
    }
}

#[tokio::test]
async fn removing_one_shared_reverse_user_retires_only_its_tag_route() {
    let service = handler();
    let add_user = |email: &str, id: &str, tag: &str| AddUserOperation {
        user: Some(vless_user_with_reverse(
            email,
            id,
            crate::api::proto::proxy::vless::Reverse {
                tag: tag.to_string(),
                sniffing: None,
            },
        )),
    };
    for (email, id, tag) in [
        (
            "shared-a@example.test",
            "aaaaaaaa-0000-0000-0000-000000000001",
            "shared",
        ),
        (
            "shared-b@example.test",
            "aaaaaaaa-0000-0000-0000-000000000002",
            "shared",
        ),
        (
            "independent@example.test",
            "aaaaaaaa-0000-0000-0000-000000000003",
            "independent",
        ),
    ] {
        service
            .alter_inbound(tonic::Request::new(AlterInboundRequest {
                tag: "in".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: add_user(email, id, tag).encode_to_vec(),
                }),
            }))
            .await
            .expect("add dynamic Reverse user");
    }
    service
        .runtime
        .outbound
        .register_reverse_outbound("shared")
        .expect("shared route");
    service
        .runtime
        .outbound
        .register_reverse_outbound("independent")
        .expect("independent route");
    let (shared_parent, _shared_peer) = tokio::io::duplex(8192);
    let shared_registration = service
        .runtime
        .reverse_registry
        .register_parent(
            service.runtime.reverse_registry.config(),
            &service.runtime.outbound,
            "shared",
            shared_parent,
        )
        .await
        .expect("shared parent");
    let (independent_parent, _independent_peer) = tokio::io::duplex(8192);
    let independent_registration = service
        .runtime
        .reverse_registry
        .register_parent(
            service.runtime.reverse_registry.config(),
            &service.runtime.outbound,
            "independent",
            independent_parent,
        )
        .await
        .expect("independent parent");

    service
        .alter_inbound(tonic::Request::new(AlterInboundRequest {
            tag: "in".to_string(),
            operation: Some(TypedMessage {
                r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                value: RemoveUserOperation {
                    email: "shared-a@example.test".to_string(),
                }
                .encode_to_vec(),
            }),
        }))
        .await
        .expect("remove shared-tag user");

    assert_eq!(service.runtime.outbound.get_protocol("shared"), None);
    assert_eq!(
        service
            .runtime
            .reverse_registry
            .worker_count_for_tag("shared")
            .await,
        0,
        "Xray tag-scoped RemoveUser detaches the shared handler"
    );
    assert_eq!(
        service.runtime.outbound.get_protocol("independent"),
        Some(crate::runtime::OutboundProtocol::Reverse),
        "removing one tag preserves unrelated Reverse routes"
    );
    assert_eq!(
        service
            .runtime
            .reverse_registry
            .worker_count_for_tag("independent")
            .await,
        1
    );
    drop(shared_registration);
    drop(independent_registration);
}

#[tokio::test]
async fn dynamic_reverse_outbound_is_supervised_and_ordinary_crud_remains() {
    let service = handler();
    let make_config = |tag: &str, reverse_tag: Option<&str>| {
        let dial = crate::vless::outbound::VlessOutboundDialConfig {
            address: "127.0.0.1".to_string(),
            port: 443,
            user_id: uuid::Uuid::parse_str("33333333-0000-0000-0000-000000000001").unwrap(),
            flow: String::new(),
            encryption: crate::vless::encryption::VlessEncryption::None,
            encryption_raw: "none".to_string(),
            reverse_tag: reverse_tag.map(str::to_string),
            security: crate::vless::outbound::VlessOutboundSecurity::Plain,
        };
        crate::runtime::encode_vless_outbound_handler_config(tag, &dial)
    };

    service
        .add_outbound(tonic::Request::new(AddOutboundRequest {
            outbound: Some(make_config("ordinary-vless", None)),
        }))
        .await
        .expect("ordinary dynamic outbound remains supported");
    let listed = service
        .list_outbounds(tonic::Request::new(ListOutboundsRequest {}))
        .await
        .expect("list ordinary outbound")
        .into_inner();
    assert!(listed
        .outbounds
        .iter()
        .any(|entry| entry.tag == "ordinary-vless"));

    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        service.add_outbound(tonic::Request::new(AddOutboundRequest {
            outbound: Some(make_config("managed-reverse", Some("bridge-in"))),
        })),
    )
    .await
    .expect("dynamic installation must not wait for remote availability")
    .expect("valid dynamic Reverse outbound");
    assert!(service.runtime.outbound.contains("managed-reverse"));
    assert_eq!(
        service.runtime.outbound.reverse_bridge_supervisor_count(),
        1
    );
    let listed = service
        .list_outbounds(tonic::Request::new(ListOutboundsRequest {}))
        .await
        .expect("list managed Reverse outbound")
        .into_inner();
    let listed = listed
        .outbounds
        .iter()
        .find(|entry| entry.tag == "managed-reverse")
        .expect("dynamic bridge config is listed");
    let dial = crate::runtime::vless_outbound_dial_from_handler_config(listed).unwrap();
    assert_eq!(dial.reverse_tag.as_deref(), Some("bridge-in"));

    let duplicate = service
        .add_outbound(tonic::Request::new(AddOutboundRequest {
            outbound: Some(make_config("managed-reverse", Some("bridge-in"))),
        }))
        .await
        .expect_err("duplicate dynamic outbound");
    assert_eq!(duplicate.code(), Code::AlreadyExists);

    service
        .remove_outbound(tonic::Request::new(RemoveOutboundRequest {
            tag: "managed-reverse".to_string(),
        }))
        .await
        .expect("remove and join dynamic supervisor");
    assert!(!service.runtime.outbound.contains("managed-reverse"));
    assert_eq!(
        service.runtime.outbound.reverse_bridge_supervisor_count(),
        0
    );

    service
        .add_outbound(tonic::Request::new(AddOutboundRequest {
            outbound: Some(make_config("managed-reverse", Some("bridge-in"))),
        }))
        .await
        .expect("same-tag replacement");
    assert_eq!(
        service.runtime.outbound.reverse_bridge_supervisor_count(),
        1
    );

    service
        .remove_outbound(tonic::Request::new(RemoveOutboundRequest {
            tag: "ordinary-vless".to_string(),
        }))
        .await
        .expect("ordinary dynamic outbound removal remains supported");
    assert!(!service.runtime.outbound.contains("ordinary-vless"));
    service
        .remove_outbound(tonic::Request::new(RemoveOutboundRequest {
            tag: "managed-reverse".to_string(),
        }))
        .await
        .expect("clean replacement supervisor");
}

#[test]
fn rejects_unknown_operation_type() {
    let handler = handler();
    let request = AlterInboundRequest {
        tag: "in".to_string(),
        operation: Some(TypedMessage {
            r#type: "xray.app.proxyman.command.NoSuchOperation".to_string(),
            value: vec![],
        }),
    };
    let err = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(handler.alter_inbound(tonic::Request::new(request)))
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[test]
fn rejects_malformed_add_user_payload() {
    let handler = handler();
    let request = AlterInboundRequest {
        tag: "in".to_string(),
        operation: Some(TypedMessage {
            r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
            value: vec![0xff, 0xff],
        }),
    };
    let err = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(handler.alter_inbound(tonic::Request::new(request)))
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[test]
fn rejects_unsupported_vless_encryption() {
    let add = AddUserOperation {
        user: Some(vless_user_proto(
            "user@example.com",
            "11111111-1111-1111-1111-111111111111",
            "",
            0,
            "mlkem768x25519plus",
        )),
    };
    let request = AlterInboundRequest {
        tag: "in".to_string(),
        operation: Some(TypedMessage {
            r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
            value: add.encode_to_vec(),
        }),
    };
    let err = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(handler().alter_inbound(tonic::Request::new(request)))
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[test]
fn accepts_remna_style_vless_account_with_encryption_none() {
    let handler = handler();
    let add = AddUserOperation {
        user: Some(vless_user_proto(
            "remna@example.com",
            "22222222-2222-2222-2222-222222222222",
            "xtls-rprx-vision",
            0,
            "none",
        )),
    };
    let request = AlterInboundRequest {
        tag: "in".to_string(),
        operation: Some(TypedMessage {
            r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
            value: add.encode_to_vec(),
        }),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(handler.alter_inbound(tonic::Request::new(request)))
        .expect("add user");
}

#[test]
fn remove_user_operation_decodes_by_exact_type() {
    let handler = handler();
    let add = AddUserOperation {
        user: Some(vless_user_proto(
            "remove-me@example.com",
            "33333333-3333-3333-3333-333333333333",
            "",
            0,
            "none",
        )),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(
            handler.alter_inbound(tonic::Request::new(AlterInboundRequest {
                tag: "in".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: add.encode_to_vec(),
                }),
            })),
        )
        .expect("add");

    let remove = RemoveUserOperation {
        email: "remove-me@example.com".to_string(),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(
            handler.alter_inbound(tonic::Request::new(AlterInboundRequest {
                tag: "in".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                    value: remove.encode_to_vec(),
                }),
            })),
        )
        .expect("remove");
}
