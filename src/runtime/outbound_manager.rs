//! Runtime registry for static and dynamic outbound handlers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use prost::Message;

use crate::api::proto::core::OutboundHandlerConfig;
use crate::api::proto::proxy::freedom::Config as FreedomConfig;
use crate::config::xray::raw::OutboundObject;
use crate::runtime::commander_listener::CommanderOutboundListener;
use crate::runtime::handler_config::{
    decode_outbound_handler_config, encode_commander_outbound, encode_outbound_from_startup,
    encode_outbound_handler_config, HandlerConfigError, OutboundProtocol,
};
use crate::vless::reverse::ReverseRegistry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundManagerError {
    AlreadyExists { tag: String },
    NotFound { tag: String },
    InvalidConfig { message: String },
    Unsupported { message: String },
}

impl std::fmt::Display for OutboundManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExists { tag } => write!(f, "outbound tag already exists: {tag}"),
            Self::NotFound { tag } => write!(f, "outbound tag not found: {tag}"),
            Self::InvalidConfig { message } | Self::Unsupported { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for OutboundManagerError {}

#[derive(Debug, Clone)]
pub struct OutboundEntry {
    pub tag: String,
    pub protocol: OutboundProtocol,
    pub handler_config: OutboundHandlerConfig,
}

#[derive(Debug, Default)]
struct OutboundRegistry {
    entries: HashMap<String, OutboundEntry>,
    /// Explicit registration order (first registered outbound is the initial default).
    registration_order: Vec<String>,
    default_tag: Option<String>,
}

impl OutboundRegistry {
    fn first_registered_tag(&self) -> Option<String> {
        self.registration_order
            .iter()
            .find(|tag| self.entries.contains_key(*tag))
            .cloned()
    }

    fn reassign_default_if_removed(&mut self, removed_tag: &str) {
        if self.default_tag.as_deref() == Some(removed_tag) {
            self.default_tag = self.first_registered_tag();
        }
    }

    fn append_registration(&mut self, tag: String) {
        if !self
            .registration_order
            .iter()
            .any(|existing| existing == &tag)
        {
            self.registration_order.push(tag);
        }
    }

    fn remove_registration(&mut self, tag: &str) {
        self.registration_order.retain(|existing| existing != tag);
    }
}

#[derive(Debug)]
pub struct RuntimeOutboundManager {
    reverse_lifecycle: Mutex<()>,
    registry: RwLock<OutboundRegistry>,
    commander_listener: RwLock<Option<Arc<CommanderOutboundListener>>>,
    reverse_registry: RwLock<Option<Arc<ReverseRegistry>>>,
}

impl Default for RuntimeOutboundManager {
    fn default() -> Self {
        Self {
            reverse_lifecycle: Mutex::new(()),
            registry: RwLock::new(OutboundRegistry::default()),
            commander_listener: RwLock::new(None),
            reverse_registry: RwLock::new(None),
        }
    }
}

impl RuntimeOutboundManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_startup_outbound(
        self: &Arc<Self>,
        outbound: &OutboundObject,
    ) -> Result<(), OutboundManagerError> {
        let _lifecycle = self.reverse_lifecycle_guard();
        let config = encode_outbound_from_startup(outbound).map_err(map_config_error)?;
        self.insert_outbound(config, false)
    }

    pub fn add_outbound(
        self: &Arc<Self>,
        config: OutboundHandlerConfig,
    ) -> Result<(), OutboundManagerError> {
        let _lifecycle = self.reverse_lifecycle_guard();
        let (protocol, config) =
            decode_outbound_handler_config(&config).map_err(map_config_error)?;
        if protocol == OutboundProtocol::Vless
            && crate::runtime::vless_outbound_dial_from_handler_config(&config)
                .map_err(map_config_error)?
                .reverse_tag
                .is_some()
        {
            return Err(OutboundManagerError::Unsupported {
                message: "dynamic VLESS Reverse outbounds are not supported".to_string(),
            });
        }
        let _ = protocol;
        self.insert_outbound(config, true)
    }

    pub fn remove_outbound(self: &Arc<Self>, tag: &str) -> Result<(), OutboundManagerError> {
        let _lifecycle = self.reverse_lifecycle_guard();
        self.remove_outbound_locked(tag)
    }

    fn remove_outbound_locked(&self, tag: &str) -> Result<(), OutboundManagerError> {
        let tag = tag.trim();
        if tag.is_empty() {
            return Err(OutboundManagerError::InvalidConfig {
                message: "outbound tag is required".to_string(),
            });
        }

        let mut registry = self.registry.write().expect("outbound registry lock");
        let removed =
            registry
                .entries
                .remove(tag)
                .ok_or_else(|| OutboundManagerError::NotFound {
                    tag: tag.to_string(),
                })?;
        registry.remove_registration(tag);
        registry.reassign_default_if_removed(tag);
        drop(registry);
        if removed.protocol == OutboundProtocol::Reverse {
            if let Some(reverse_registry) = self.reverse_registry() {
                reverse_registry.remove_endpoint_sync(tag);
            }
        }
        Ok(())
    }

    /// Remove a Reverse route only if it is still Reverse while holding the
    /// lifecycle lock. User-removal cleanup must not delete a replacement or
    /// an ordinary outbound that reused the same tag.
    pub(crate) fn remove_reverse_outbound_locked(
        &self,
        tag: &str,
    ) -> Result<bool, OutboundManagerError> {
        let tag = tag.trim();
        if tag.is_empty() {
            return Err(OutboundManagerError::InvalidConfig {
                message: "outbound tag is required".to_string(),
            });
        }
        let mut registry = self.registry.write().expect("outbound registry lock");
        let Some(entry) = registry.entries.get(tag) else {
            return Ok(false);
        };
        if entry.protocol != OutboundProtocol::Reverse {
            return Ok(false);
        }
        registry.entries.remove(tag);
        registry.remove_registration(tag);
        registry.reassign_default_if_removed(tag);
        drop(registry);
        if let Some(reverse_registry) = self.reverse_registry() {
            reverse_registry.remove_endpoint_sync(tag);
        }
        Ok(true)
    }

    pub fn list_outbounds(&self) -> Vec<OutboundHandlerConfig> {
        let registry = self.registry.read().expect("outbound registry lock");
        let mut outbounds: Vec<_> = registry
            .entries
            .values()
            .filter(|entry| entry.protocol != OutboundProtocol::Commander)
            .map(|entry| entry.handler_config.clone())
            .collect();
        outbounds.sort_by(|left, right| left.tag.cmp(&right.tag));
        outbounds
    }

    pub fn is_commander_outbound(&self, tag: &str) -> bool {
        self.registry
            .read()
            .expect("outbound registry lock")
            .entries
            .get(tag)
            .is_some_and(|entry| entry.protocol == OutboundProtocol::Commander)
    }

    pub fn commander_listener(&self) -> Option<Arc<CommanderOutboundListener>> {
        self.commander_listener
            .read()
            .expect("commander listener lock")
            .clone()
    }

    /// Install/replace the internal Commander outbound (Xray internal `api.listen == ""` mode).
    pub fn install_commander_outbound(
        self: &Arc<Self>,
        tag: &str,
        listener: Arc<CommanderOutboundListener>,
    ) -> Result<(), OutboundManagerError> {
        let _lifecycle = self.reverse_lifecycle_guard();
        let tag = tag.trim().to_string();
        if tag.is_empty() {
            return Err(OutboundManagerError::InvalidConfig {
                message: "commander outbound tag is required".to_string(),
            });
        }

        let config = encode_commander_outbound(&tag);
        let mut registry = self.registry.write().expect("outbound registry lock");
        let replacing = registry.entries.contains_key(&tag);
        registry.entries.insert(
            tag.clone(),
            OutboundEntry {
                tag: tag.clone(),
                protocol: OutboundProtocol::Commander,
                handler_config: config,
            },
        );
        if !replacing {
            registry.append_registration(tag.clone());
        }
        if registry.default_tag.is_none() {
            registry.default_tag = Some(tag);
        }
        *self
            .commander_listener
            .write()
            .expect("commander listener lock") = Some(listener);
        Ok(())
    }

    pub fn contains(&self, tag: &str) -> bool {
        self.registry
            .read()
            .expect("outbound registry lock")
            .entries
            .contains_key(tag)
    }

    pub fn attach_reverse_registry(&self, registry: Arc<ReverseRegistry>) {
        let _lifecycle = self.reverse_lifecycle_guard();
        *self
            .reverse_registry
            .write()
            .expect("reverse registry lock") = Some(registry);
    }

    pub fn reverse_registry(&self) -> Option<Arc<ReverseRegistry>> {
        self.reverse_registry
            .read()
            .expect("reverse registry lock")
            .clone()
    }

    pub fn register_reverse_outbound(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<(), OutboundManagerError> {
        let _lifecycle = self.reverse_lifecycle_guard();
        self.register_reverse_outbound_locked(tag)
    }

    pub(crate) fn reverse_lifecycle_guard(&self) -> MutexGuard<'_, ()> {
        self.reverse_lifecycle
            .lock()
            .expect("reverse outbound lifecycle lock")
    }

    pub(crate) fn register_reverse_outbound_locked(
        &self,
        tag: &str,
    ) -> Result<(), OutboundManagerError> {
        let tag = tag.trim();
        if tag.is_empty() {
            return Err(OutboundManagerError::InvalidConfig {
                message: "reverse outbound tag is required".to_string(),
            });
        }
        let config = encode_commander_outbound(tag);
        let mut registry = self.registry.write().expect("outbound registry lock");
        if registry.entries.contains_key(tag) {
            let existing = registry.entries.get(tag).expect("outbound");
            if existing.protocol != OutboundProtocol::Reverse {
                return Err(OutboundManagerError::InvalidConfig {
                    message: format!("reverse: outbound {tag} is not type Reverse"),
                });
            }
            return Ok(());
        }
        registry.append_registration(tag.to_string());
        registry.entries.insert(
            tag.to_string(),
            OutboundEntry {
                tag: tag.to_string(),
                protocol: OutboundProtocol::Reverse,
                handler_config: config,
            },
        );
        if registry.default_tag.is_none() {
            registry.default_tag = Some(tag.to_string());
        }
        Ok(())
    }

    pub fn get_protocol(&self, tag: &str) -> Option<OutboundProtocol> {
        self.registry
            .read()
            .expect("outbound registry lock")
            .entries
            .get(tag)
            .map(|entry| entry.protocol.clone())
    }

    /// Xray Freedom chooses timeout policy by its configured `settings.userLevel`.
    /// Omitted settings and omitted userLevel both resolve to level zero.
    pub fn freedom_user_level(&self, tag: &str) -> Option<u32> {
        let registry = self.registry.read().expect("outbound registry lock");
        let entry = registry.entries.get(tag)?;
        if entry.protocol != OutboundProtocol::Freedom {
            return None;
        }
        let typed = entry.handler_config.proxy_settings.as_ref()?;
        if typed.r#type != crate::runtime::handler_config::FREEDOM_CONFIG_TYPE {
            return None;
        }
        FreedomConfig::decode(typed.value.as_slice())
            .ok()
            .map(|config| config.user_level)
    }

    /// Stored proto config for a registered outbound (dial-time decoding).
    pub fn outbound_handler_config(&self, tag: &str) -> Option<OutboundHandlerConfig> {
        self.registry
            .read()
            .expect("outbound registry lock")
            .entries
            .get(tag)
            .map(|entry| entry.handler_config.clone())
    }

    pub fn default_tag(&self) -> Option<String> {
        self.registry
            .read()
            .expect("outbound registry lock")
            .default_tag
            .clone()
    }

    pub fn registered_outbound_count(&self) -> usize {
        self.registry
            .read()
            .expect("outbound registry lock")
            .entries
            .len()
    }

    pub fn outbound_tags(&self) -> Vec<String> {
        let mut tags: Vec<_> = self
            .registry
            .read()
            .expect("outbound registry lock")
            .entries
            .keys()
            .cloned()
            .collect();
        tags.sort();
        tags
    }

    /// Registration order of outbound tags (includes Commander when installed).
    pub fn registration_order(&self) -> Vec<String> {
        self.registry
            .read()
            .expect("outbound registry lock")
            .registration_order
            .clone()
    }

    /// Select outbound tags whose tag starts with any of the selector prefixes (Xray HandlerSelector).
    pub fn select_outbounds(&self, selectors: &[String]) -> Vec<String> {
        let tags = self.outbound_tags();
        if selectors.is_empty() {
            return tags;
        }
        tags.into_iter()
            .filter(|tag| selectors.iter().any(|selector| tag.starts_with(selector)))
            .collect()
    }

    fn insert_outbound(
        self: &Arc<Self>,
        config: OutboundHandlerConfig,
        strict_duplicate: bool,
    ) -> Result<(), OutboundManagerError> {
        let tag = config.tag.trim().to_string();
        if tag.is_empty() {
            return Err(OutboundManagerError::InvalidConfig {
                message: "outbound tag is required".to_string(),
            });
        }

        let (protocol, _) = decode_outbound_handler_config(&config).map_err(map_config_error)?;

        let mut registry = self.registry.write().expect("outbound registry lock");
        if registry.entries.contains_key(&tag) {
            if strict_duplicate {
                return Err(OutboundManagerError::AlreadyExists { tag });
            }
            return Ok(());
        }

        registry.append_registration(tag.clone());
        registry.entries.insert(
            tag.clone(),
            OutboundEntry {
                tag: tag.clone(),
                protocol,
                handler_config: config,
            },
        );

        if registry.default_tag.is_none() {
            registry.default_tag = Some(tag);
        }
        Ok(())
    }
}

fn map_config_error(err: HandlerConfigError) -> OutboundManagerError {
    match err {
        HandlerConfigError::InvalidArgument(message) => {
            OutboundManagerError::InvalidConfig { message }
        }
        HandlerConfigError::Unsupported(message) => OutboundManagerError::Unsupported { message },
    }
}

pub fn encode_freedom_outbound(tag: &str) -> OutboundHandlerConfig {
    encode_outbound_handler_config(tag, OutboundProtocol::Freedom)
}

pub fn encode_blackhole_outbound(tag: &str) -> OutboundHandlerConfig {
    encode_outbound_handler_config(tag, OutboundProtocol::Blackhole)
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/outbound_manager.rs"]
mod tests;
