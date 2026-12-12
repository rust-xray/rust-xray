use std::net::IpAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::PolicyConfig;
use crate::stats::names::{
    inbound_traffic_downlink, inbound_traffic_uplink, outbound_traffic_downlink,
    outbound_traffic_uplink, user_online, user_traffic_downlink, user_traffic_uplink,
};
use crate::stats::online_map::OnlineMap;
use crate::stats::policy::{user_policy_for_level, StatsPolicy};
use crate::stats::registry::{Counter, StatsRegistry};

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn canonical_ip_string(ip: IpAddr) -> String {
    ip.to_string()
}

/// RAII guard that decrements online IP reference count on drop.
#[derive(Debug)]
pub struct OnlineSessionGuard {
    map: Arc<OnlineMap>,
    ip: String,
}

impl Drop for OnlineSessionGuard {
    fn drop(&mut self) {
        self.map.remove_ip(&self.ip);
    }
}

/// Active stats context for one authenticated VLESS connection.
#[derive(Debug)]
pub struct StatsConnection {
    session: StatsSession,
    _online: Option<OnlineSessionGuard>,
}

impl StatsConnection {
    pub fn open(session: StatsSession) -> Self {
        Self {
            session,
            _online: None,
        }
    }

    /// Begin user accounting and online tracking at the accepted dispatcher
    /// boundary, after VLESS validation and response setup have succeeded.
    pub fn start_dispatch(&mut self) {
        if self._online.is_none() {
            self._online = self.session.begin_session();
        }
    }

    pub fn session(&self) -> &StatsSession {
        &self.session
    }

    pub fn select_outbound_tag(&mut self, outbound_tag: impl Into<String>) {
        self.session = self.session.with_outbound_tag(outbound_tag);
    }

    pub fn select_blackhole_outbound(&mut self, outbound_tag: impl Into<String>) {
        self.session = self
            .session
            .with_outbound_tag(outbound_tag)
            .without_outbound_accounting();
    }
}

impl std::ops::Deref for StatsConnection {
    type Target = StatsSession;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

/// Per-connection stats context (inbound tag, optional user email/level, source IP).
#[derive(Debug, Clone)]
pub struct StatsSession {
    registry: Arc<StatsRegistry>,
    policy: StatsPolicy,
    outbound_tag: String,
    user_email: Option<String>,
    source_ip: Option<IpAddr>,
    inbound_uplink: Option<Arc<Counter>>,
    inbound_downlink: Option<Arc<Counter>>,
    outbound_uplink: Option<Arc<Counter>>,
    outbound_downlink: Option<Arc<Counter>>,
    user_counters: Arc<UserCounters>,
}

#[derive(Debug, Default)]
struct UserCounters {
    uplink: OnceLock<Option<Arc<Counter>>>,
    downlink: OnceLock<Option<Arc<Counter>>>,
}

impl StatsSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: Arc<StatsRegistry>,
        base_policy: StatsPolicy,
        policy_config: Option<&PolicyConfig>,
        inbound_tag: String,
        outbound_tag: String,
        user_email: Option<String>,
        user_level: Option<u32>,
        source_ip: Option<IpAddr>,
    ) -> Self {
        let policy = user_policy_for_level(base_policy, policy_config, user_level);
        let inbound_uplink = enabled_counter(
            &registry,
            policy.inbound_uplink && !inbound_tag.is_empty(),
            &inbound_traffic_uplink(&inbound_tag),
        );
        let inbound_downlink = enabled_counter(
            &registry,
            policy.inbound_downlink && !inbound_tag.is_empty(),
            &inbound_traffic_downlink(&inbound_tag),
        );
        let outbound_uplink = enabled_counter(
            &registry,
            policy.outbound_uplink && !outbound_tag.is_empty(),
            &outbound_traffic_uplink(&outbound_tag),
        );
        let outbound_downlink = enabled_counter(
            &registry,
            policy.outbound_downlink && !outbound_tag.is_empty(),
            &outbound_traffic_downlink(&outbound_tag),
        );
        Self {
            registry,
            policy,
            outbound_tag,
            user_email,
            source_ip,
            inbound_uplink,
            inbound_downlink,
            outbound_uplink,
            outbound_downlink,
            user_counters: Arc::new(UserCounters::default()),
        }
    }

    /// Return a copy bound to the outbound selected for this dispatch.
    pub fn with_outbound_tag(&self, outbound_tag: impl Into<String>) -> Self {
        let outbound_tag = outbound_tag.into();
        let mut selected = self.clone();
        selected.outbound_uplink = enabled_counter(
            &selected.registry,
            selected.policy.outbound_uplink && !outbound_tag.is_empty(),
            &outbound_traffic_uplink(&outbound_tag),
        );
        selected.outbound_downlink = enabled_counter(
            &selected.registry,
            selected.policy.outbound_downlink && !outbound_tag.is_empty(),
            &outbound_traffic_downlink(&outbound_tag),
        );
        selected.outbound_tag = outbound_tag;
        selected
    }

    pub fn without_outbound_accounting(&self) -> Self {
        let mut selected = self.clone();
        selected.outbound_uplink = None;
        selected.outbound_downlink = None;
        selected
    }

    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    /// Register counters and begin online IP tracking after successful VLESS auth.
    pub fn begin_session(&self) -> Option<OnlineSessionGuard> {
        self.ensure_registered();
        self.begin_online_tracking()
    }

    /// Register Xray-compatible user counters when the accepted dispatcher
    /// boundary starts (values stay 0 until traffic).
    pub fn ensure_registered(&self) {
        let email = self.user_email.as_deref().filter(|email| !email.is_empty());
        self.user_counters.uplink.get_or_init(|| {
            email.and_then(|email| {
                enabled_counter(
                    &self.registry,
                    self.policy.user_uplink,
                    &user_traffic_uplink(email),
                )
            })
        });
        self.user_counters.downlink.get_or_init(|| {
            email.and_then(|email| {
                enabled_counter(
                    &self.registry,
                    self.policy.user_downlink,
                    &user_traffic_downlink(email),
                )
            })
        });
    }

    /// Track the authenticated user as online for the connection lifetime.
    pub fn begin_online_tracking(&self) -> Option<OnlineSessionGuard> {
        if !self.policy.user_online {
            return None;
        }
        let email = self.user_email.as_deref()?.trim();
        if email.is_empty() {
            return None;
        }
        let ip = self.source_ip?;
        let ip_string = canonical_ip_string(ip);
        let map = self
            .registry
            .get_or_register_online_map(&user_online(email));
        map.add_ip(&ip_string, current_unix_secs());
        Some(OnlineSessionGuard { map, ip: ip_string })
    }

    pub fn record_uplink(&self, bytes: u64) {
        self.record_inbound_uplink(bytes);
        self.record_data_uplink(bytes);
    }

    /// Record the physical inbound connection read boundary.
    pub fn record_inbound_uplink(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        add_counter(&self.inbound_uplink, bytes);
    }

    pub fn record_downlink(&self, bytes: u64) {
        self.record_inbound_downlink(bytes);
        self.record_data_downlink(bytes);
    }

    /// Record the physical inbound connection write boundary.
    pub fn record_inbound_downlink(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        add_counter(&self.inbound_downlink, bytes);
    }

    /// Record dispatcher payload transferred from the client toward its route.
    pub fn record_data_uplink(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        add_counter(&self.outbound_uplink, bytes);
        self.record_user_uplink(bytes);
    }

    /// Record dispatcher payload transferred from the route toward the client.
    pub fn record_data_downlink(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        add_counter(&self.outbound_downlink, bytes);
        self.record_user_downlink(bytes);
    }

    pub fn record_user_uplink(&self, bytes: u64) {
        if self.user_counters.uplink.get().is_none() {
            self.ensure_registered();
        }
        if let Some(counter) = self.user_counters.uplink.get().and_then(Option::as_ref) {
            counter.add(bytes);
        }
    }

    pub fn record_user_downlink(&self, bytes: u64) {
        if self.user_counters.downlink.get().is_none() {
            self.ensure_registered();
        }
        if let Some(counter) = self.user_counters.downlink.get().and_then(Option::as_ref) {
            counter.add(bytes);
        }
    }

    pub fn record_outbound_uplink(&self, bytes: u64) {
        add_counter(&self.outbound_uplink, bytes);
    }

    pub fn record_outbound_downlink(&self, bytes: u64) {
        add_counter(&self.outbound_downlink, bytes);
    }

    /// Record a bidirectional relay result (`copy_bidirectional` tuple).
    pub fn record_relay(&self, client_to_dest: u64, dest_to_client: u64) {
        self.record_uplink(client_to_dest);
        self.record_downlink(dest_to_client);
    }

    pub fn record_data_relay(&self, client_to_dest: u64, dest_to_client: u64) {
        self.record_data_uplink(client_to_dest);
        self.record_data_downlink(dest_to_client);
    }
}

fn enabled_counter(
    registry: &Arc<StatsRegistry>,
    enabled: bool,
    name: &str,
) -> Option<Arc<Counter>> {
    (enabled && !name.is_empty()).then(|| registry.counter(name))
}

fn add_counter(counter: &Option<Arc<Counter>>, bytes: u64) {
    if bytes > 0 {
        if let Some(counter) = counter {
            counter.add(bytes);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stats/session.rs"]
mod tests;
