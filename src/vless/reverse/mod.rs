//! VLESS reverse portal: `RequestCommandRvs` registration and routed child dispatch.
//!
//! Portal-side reverse exposes a dynamically registered outbound tag. Routed TCP
//! traffic opens mux child streams on registered parent workers (Xray bridge peers).

mod bridge;
mod control;
mod portal;
mod registry;

pub use bridge::{
    run_reverse_bridge_parent, spawn_reverse_bridge, spawn_reverse_bridge_with_stats,
    ReverseBridgeSupervisor, BRIDGE_RECONNECT_DELAY, MAX_REVERSE_BRIDGE_WORKERS,
};
pub use control::{
    decode_reverse_control, encode_reverse_control, encode_reverse_control_active,
    encode_reverse_control_drain, ControlState, ReverseBridgeMetrics, ReverseControl,
    REVERSE_INTERNAL_DOMAIN,
};
pub use portal::{PortalWorker, REVERSE_MARKER_DOMAIN};
pub use registry::{
    ReverseEndpoint, ReverseRegistration, ReverseRegistry, ReverseRegistryConfig,
    MAX_REVERSE_WORKERS_PER_TAG,
};

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::runtime::RuntimeOutboundManager;
use crate::vless::protocol::VlessDestination;
use crate::vless::user_manager::{ManagedUser, VlessUserManager};

/// Revalidate reverse-only user state after authentication (upstream `GetReverse`).
pub fn revalidate_reverse_user(
    users: &VlessUserManager,
    user_id: &uuid::Uuid,
    expected_tag: &str,
) -> std::io::Result<()> {
    let lookup = crate::vless::uuid_lookup::vless_lookup_uuid(user_id);
    let managed = users.get_managed_user_by_id(lookup).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("reverse: user {user_id} doesn't exist anymore"),
        )
    })?;
    let tag = managed
        .reverse_tag
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("reverse: user {user_id} is not allowed to create reverse proxy"),
            )
        })?;
    if tag != expected_tag {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("reverse: user {user_id} reverse tag changed"),
        ));
    }
    Ok(())
}

pub fn is_reverse_only_user(user: &ManagedUser) -> bool {
    user.reverse_tag
        .as_deref()
        .is_some_and(|tag| !tag.is_empty())
}

pub fn reject_forward_command_for_reverse_user(
    reverse_only: bool,
    command: crate::vless::protocol::VlessCommand,
    user_id: &uuid::Uuid,
) -> std::io::Result<()> {
    use crate::vless::protocol::VlessCommand;
    if !reverse_only {
        return Ok(());
    }
    if command != VlessCommand::Rvs {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("for safety reasons, user {user_id} is not allowed to use forward proxy"),
        ));
    }
    Ok(())
}

pub fn reject_rvs_for_forward_user(
    reverse_only: bool,
    command: crate::vless::protocol::VlessCommand,
) -> std::io::Result<()> {
    use crate::vless::protocol::VlessCommand;
    if reverse_only || command != VlessCommand::Rvs {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "RequestCommandRvs requires reverse-enabled account",
    ))
}

/// Register a parent Rvs stream as a portal mux worker under `reverse_tag`.
pub async fn register_rvs_parent<S>(
    registry: &Arc<ReverseRegistry>,
    outbound_manager: &Arc<RuntimeOutboundManager>,
    reverse_tag: &str,
    parent: S,
) -> std::io::Result<ReverseRegistration>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    registry
        .register_parent(registry.config(), outbound_manager, reverse_tag, parent)
        .await
}

/// Register a parent only while the authenticated dynamic user still owns the
/// requested Reverse tag. Validation is repeated at reservation under the
/// same lifecycle lock used by removal; endpoint epochs reject a later stale
/// commit if removal wins while the mux control session is being prepared.
pub async fn register_rvs_parent_for_user<S>(
    registry: &Arc<ReverseRegistry>,
    outbound_manager: &Arc<RuntimeOutboundManager>,
    users: &Arc<VlessUserManager>,
    user_id: &uuid::Uuid,
    reverse_tag: &str,
    parent: S,
) -> std::io::Result<ReverseRegistration>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    registry
        .register_parent_for_user(
            registry.config(),
            outbound_manager,
            users,
            user_id,
            reverse_tag,
            parent,
        )
        .await
}

pub async fn dispatch_reverse_tcp(
    registry: &ReverseRegistry,
    outbound_tag: &str,
    destination: &VlessDestination,
    initial_payload: &[u8],
) -> std::io::Result<crate::mux::MuxClientStream> {
    registry
        .dispatch_tcp(outbound_tag, destination, initial_payload)
        .await
}

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse_registry.rs"]
mod reverse_registry_tests;

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse_integration.rs"]
mod reverse_integration_tests;
