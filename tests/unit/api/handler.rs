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
async fn add_user_reverse_accounts_fail_closed_without_mutating_auth() {
    use crate::api::proto::app::proxyman::SniffingConfig;
    use crate::api::proto::proxy::vless::Reverse;

    let cases = [
        (
            "valid reverse tag",
            Reverse {
                tag: "reverse-out".to_string(),
                sniffing: None,
            },
            Code::Unimplemented,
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
        let status = service
            .alter_inbound(tonic::Request::new(AlterInboundRequest {
                tag: "in".to_string(),
                operation: Some(TypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                    value: operation.encode_to_vec(),
                }),
            }))
            .await
            .expect_err("dynamic Reverse account must fail closed");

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
async fn dynamic_outbound_reverse_is_rejected_and_ordinary_crud_remains() {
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

    let status = service
        .add_outbound(tonic::Request::new(AddOutboundRequest {
            outbound: Some(make_config("dormant-reverse", Some("bridge-in"))),
        }))
        .await
        .expect_err("dynamic Reverse outbound has no bridge supervisor");
    assert_eq!(status.code(), Code::Unimplemented);
    assert!(!service.runtime.outbound.contains("dormant-reverse"));

    service
        .remove_outbound(tonic::Request::new(RemoveOutboundRequest {
            tag: "ordinary-vless".to_string(),
        }))
        .await
        .expect("ordinary dynamic outbound removal remains supported");
    assert!(!service.runtime.outbound.contains("ordinary-vless"));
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
