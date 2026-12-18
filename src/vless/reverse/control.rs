//! Reverse portal/bridge control messages, matching `app/reverse/config.proto`.

use prost::Message;
use rand::{Rng, RngCore};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};
use tracing::debug;

use crate::api::proto::app::reverse::Control as ProtoControl;

pub const REVERSE_INTERNAL_DOMAIN: &str = "reverse";
pub const MIN_CONTROL_RANDOM_LEN: usize = 1;
pub const MAX_CONTROL_RANDOM_LEN: usize = 64;
pub const CONTROL_ACTIVE_VALUE: i32 = 0;
pub const CONTROL_DRAIN_VALUE: i32 = 1;
const MAX_CONTROL_WIRE_LEN: usize = 256;
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_ENDED_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// Known Reverse control state, preserving forward-compatible enum values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    Active,
    Drain,
    Unknown(i32),
}

impl ControlState {
    fn as_i32(self) -> i32 {
        match self {
            Self::Active => CONTROL_ACTIVE_VALUE,
            Self::Drain => CONTROL_DRAIN_VALUE,
            Self::Unknown(value) => value,
        }
    }

    fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Active,
            1 => Self::Drain,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseControl {
    pub state: ControlState,
    /// Xray calls this field `random`; it carries no authentication material.
    pub random: Vec<u8>,
}

/// Per-parent state observed by the Reverse bridge supervisor and Mux control
/// interceptor. Each bridge parent receives its own instance.
#[derive(Debug)]
pub struct ReverseBridgeMetrics {
    parent_id: AtomicU64,
    state: AtomicI32,
    active_connections: AtomicU32,
    admission: Mutex<ReverseAdmissionState>,
    control_opened: AtomicBool,
    active_message_seen: AtomicBool,
    control_ended: AtomicBool,
    last_control_activity: Mutex<Instant>,
    control_open_notify: Notify,
    active_message_notify: Notify,
    shutdown_tx: watch::Sender<bool>,
    #[cfg(test)]
    active_messages: AtomicUsize,
    #[cfg(test)]
    drain_messages: AtomicUsize,
    #[cfg(test)]
    admission_metric_barrier: Mutex<
        Option<(
            std::sync::Arc<tokio::sync::Barrier>,
            std::sync::Arc<tokio::sync::Barrier>,
        )>,
    >,
    #[cfg(test)]
    worker_completion_barrier: Mutex<
        Option<(
            std::sync::Arc<tokio::sync::Barrier>,
            std::sync::Arc<tokio::sync::Barrier>,
        )>,
    >,
}

#[derive(Debug, Default)]
struct ReverseAdmissionState {
    pending: usize,
    application_children: usize,
    retiring: bool,
}

/// A pending application child setup reserves its parent against empty-parent
/// retirement before the Mux owner awaits routing or outbound connection work.
pub(crate) struct ReverseChildAdmission {
    metrics: std::sync::Arc<ReverseBridgeMetrics>,
    completed: bool,
}

impl ReverseBridgeMetrics {
    pub fn new() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            parent_id: AtomicU64::new(0),
            state: AtomicI32::new(CONTROL_ACTIVE_VALUE),
            active_connections: AtomicU32::new(0),
            admission: Mutex::new(ReverseAdmissionState::default()),
            control_opened: AtomicBool::new(false),
            active_message_seen: AtomicBool::new(false),
            control_ended: AtomicBool::new(false),
            last_control_activity: Mutex::new(Instant::now()),
            control_open_notify: Notify::new(),
            active_message_notify: Notify::new(),
            shutdown_tx,
            #[cfg(test)]
            active_messages: AtomicUsize::new(0),
            #[cfg(test)]
            drain_messages: AtomicUsize::new(0),
            #[cfg(test)]
            admission_metric_barrier: Mutex::new(None),
            #[cfg(test)]
            worker_completion_barrier: Mutex::new(None),
        }
    }

    pub fn state(&self) -> ControlState {
        ControlState::from_i32(self.state.load(Ordering::Acquire))
    }

    pub(crate) fn set_parent_id(&self, parent_id: u64) {
        self.parent_id.store(parent_id, Ordering::Release);
    }

    pub(crate) fn parent_id(&self) -> u64 {
        self.parent_id.load(Ordering::Acquire)
    }

    pub fn is_active(&self) -> bool {
        self.control_opened.load(Ordering::Acquire)
            && self.state.load(Ordering::Acquire) == CONTROL_ACTIVE_VALUE
    }

    pub fn active_connections(&self) -> u32 {
        self.active_connections.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn test_control_message_counts(&self) -> (usize, usize) {
        (
            self.active_messages.load(Ordering::Acquire),
            self.drain_messages.load(Ordering::Acquire),
        )
    }

    pub fn control_opened(&self) -> bool {
        self.control_opened.load(Ordering::Acquire)
    }

    pub async fn wait_control_open(&self) {
        loop {
            let notified = self.control_open_notify.notified();
            if self.control_opened() {
                return;
            }
            notified.await;
        }
    }

    pub async fn wait_initial_active(&self) {
        loop {
            let notified = self.active_message_notify.notified();
            if self.active_message_seen.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    pub fn mark_control_open(&self) {
        self.control_opened.store(true, Ordering::Release);
        self.control_open_notify.notify_one();
    }

    pub(crate) fn mark_parent_ready(&self) {
        self.control_ended.store(false, Ordering::Release);
        *self
            .last_control_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    pub fn request_shutdown(&self) {
        let mut admission = self
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !admission.retiring {
            admission.retiring = true;
            self.shutdown_tx.send_replace(true);
        }
    }

    /// Begin an application-child admission before the Mux owner performs any
    /// asynchronous setup. Empty-parent retirement and admission share this
    /// lock, so exactly one operation wins their ordering.
    pub(crate) fn begin_child_admission(
        self: &std::sync::Arc<Self>,
    ) -> Option<ReverseChildAdmission> {
        let mut admission = self
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if admission.retiring {
            return None;
        }
        admission.pending += 1;
        Some(ReverseChildAdmission {
            metrics: std::sync::Arc::clone(self),
            completed: false,
        })
    }

    /// Request retirement only when the authoritative Mux owner reports no
    /// pending setup and no admitted application children. The state transition
    /// is linearized with `begin_child_admission`.
    pub(crate) fn request_empty_parent_retirement(&self) -> bool {
        let mut admission = self
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if admission.retiring || admission.pending != 0 || admission.application_children != 0 {
            return false;
        }
        admission.retiring = true;
        self.shutdown_tx.send_replace(true);
        true
    }

    pub(crate) fn set_application_child_count(&self, count: usize) {
        self.admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .application_children = count;
    }

    #[cfg(test)]
    pub(crate) fn application_child_count(&self) -> usize {
        self.admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .application_children
    }

    #[cfg(test)]
    pub(crate) fn pending_admission_count(&self) -> usize {
        self.admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
    }

    #[cfg(test)]
    pub(crate) fn install_admission_metric_barrier(
        &self,
        after_admission: std::sync::Arc<tokio::sync::Barrier>,
        before_metric_publish: std::sync::Arc<tokio::sync::Barrier>,
    ) {
        *self
            .admission_metric_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((after_admission, before_metric_publish));
    }

    #[cfg(test)]
    pub(crate) async fn wait_admission_metric_barrier(&self) {
        let barrier = self
            .admission_metric_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some((after_admission, before_metric_publish)) = barrier {
            after_admission.wait().await;
            before_metric_publish.wait().await;
        }
    }

    #[cfg(test)]
    pub(crate) fn install_worker_completion_barrier(
        &self,
        entered: std::sync::Arc<tokio::sync::Barrier>,
        release: std::sync::Arc<tokio::sync::Barrier>,
    ) {
        *self
            .worker_completion_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((entered, release));
    }

    #[cfg(test)]
    pub(crate) async fn wait_worker_completion_barrier(&self) {
        let barrier = self
            .worker_completion_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some((entered, release)) = barrier {
            entered.wait().await;
            release.wait().await;
        }
    }

    pub(crate) fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn is_shutdown_requested(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    pub fn control_expired(&self, now: Instant) -> bool {
        let last = *self
            .last_control_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let timeout = if self.control_ended.load(Ordering::Acquire) {
            CONTROL_ENDED_GRACE
        } else {
            CONTROL_IDLE_TIMEOUT
        };
        now.saturating_duration_since(last) >= timeout
    }

    pub(crate) fn set_active_connections(&self, count: usize) {
        self.active_connections
            .store(count.min(u32::MAX as usize) as u32, Ordering::Release);
    }

    pub(crate) fn accept_payload(&self, bytes: &[u8]) -> std::io::Result<()> {
        let control = decode_reverse_control(bytes)?;
        if let ControlState::Unknown(value) = control.state {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported Reverse Control state: {value}"),
            ));
        }
        #[cfg(test)]
        match control.state {
            ControlState::Active => {
                self.active_messages.fetch_add(1, Ordering::AcqRel);
            }
            ControlState::Drain => {
                self.drain_messages.fetch_add(1, Ordering::AcqRel);
            }
            ControlState::Unknown(_) => unreachable!("unknown states returned above"),
        }
        self.state.store(control.state.as_i32(), Ordering::Release);
        debug!(
            parent_id = self.parent_id(),
            state = ?control.state,
            "Reverse bridge control message received"
        );
        if control.state == ControlState::Active
            && !self.active_message_seen.swap(true, Ordering::AcqRel)
        {
            self.active_message_notify.notify_waiters();
        }
        *self
            .last_control_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        self.control_ended.store(false, Ordering::Release);
        Ok(())
    }

    pub(crate) fn mark_control_end(&self) {
        self.control_ended.store(true, Ordering::Release);
        *self
            .last_control_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    pub(crate) fn mark_control_error(&self) {
        self.state.store(i32::MIN, Ordering::Release);
        *self
            .last_control_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }
}

impl Default for ReverseBridgeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ReverseChildAdmission {
    /// Publish the Mux owner's current session-table count and release the
    /// pending reservation atomically after setup has either succeeded or
    /// failed. The control child is excluded from this count.
    pub(crate) fn complete(mut self, application_children: usize) {
        let mut admission = self
            .metrics
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        admission.pending = admission.pending.saturating_sub(1);
        admission.application_children = application_children;
        self.completed = true;
    }
}

impl Drop for ReverseChildAdmission {
    fn drop(&mut self) {
        if !self.completed {
            let mut admission = self
                .metrics
                .admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            admission.pending = admission.pending.saturating_sub(1);
        }
    }
}

impl ReverseControl {
    pub fn active(random: Vec<u8>) -> Self {
        Self {
            state: ControlState::Active,
            random,
        }
    }

    pub fn drain(random: Vec<u8>) -> Self {
        Self {
            state: ControlState::Drain,
            random,
        }
    }
}

/// Serialize a deterministic Control message from its supplied random bytes.
pub fn encode_reverse_control(control: &ReverseControl) -> std::io::Result<Vec<u8>> {
    validate_random_len(control.random.len())?;
    Ok(ProtoControl {
        state: control.state.as_i32(),
        random: control.random.clone(),
    }
    .encode_to_vec())
}

/// Decode one bounded protobuf Control message.
///
/// Unknown protobuf fields are ignored by Prost. Unknown enum integers are
/// retained as `ControlState::Unknown`, matching Go protobuf's open enum wire
/// behavior at the pinned Xray revision.
pub fn decode_reverse_control(bytes: &[u8]) -> std::io::Result<ReverseControl> {
    if bytes.len() > MAX_CONTROL_WIRE_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Reverse Control message exceeds {MAX_CONTROL_WIRE_LEN} bytes"),
        ));
    }
    let message = ProtoControl::decode(bytes).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed Reverse Control protobuf: {error}"),
        )
    })?;
    if message.random.len() > MAX_CONTROL_RANDOM_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Reverse Control random field exceeds {MAX_CONTROL_RANDOM_LEN} bytes"),
        ));
    }
    Ok(ReverseControl {
        state: ControlState::from_i32(message.state),
        random: message.random,
    })
}

/// Generate the upstream-compatible 1..=64 byte heartbeat random field.
pub fn encode_reverse_control_active() -> Vec<u8> {
    encode_reverse_control(&ReverseControl::active(random_payload()))
        .expect("generated Reverse Control payload is bounded")
}

pub fn encode_reverse_control_drain() -> Vec<u8> {
    encode_reverse_control(&ReverseControl::drain(random_payload()))
        .expect("generated Reverse Control payload is bounded")
}

fn random_payload() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let length = rng.gen_range(MIN_CONTROL_RANDOM_LEN..=MAX_CONTROL_RANDOM_LEN);
    let mut bytes = vec![0; length];
    rng.fill_bytes(&mut bytes);
    bytes
}

fn validate_random_len(length: usize) -> std::io::Result<()> {
    if !(MIN_CONTROL_RANDOM_LEN..=MAX_CONTROL_RANDOM_LEN).contains(&length) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Reverse Control random length must be {MIN_CONTROL_RANDOM_LEN}..={MAX_CONTROL_RANDOM_LEN}"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE_GOLDEN: &[u8] = &[0x9a, 0x06, 0x02, 0xab, 0xcd];
    const DRAIN_GOLDEN: &[u8] = &[0x08, 0x01, 0x9a, 0x06, 0x02, 0xab, 0xcd];

    #[test]
    fn a01_active_golden_vector() {
        assert_eq!(
            encode_reverse_control(&ReverseControl::active(vec![0xab, 0xcd])).unwrap(),
            ACTIVE_GOLDEN
        );
    }

    #[test]
    fn a02_drain_golden_vector() {
        assert_eq!(
            encode_reverse_control(&ReverseControl::drain(vec![0xab, 0xcd])).unwrap(),
            DRAIN_GOLDEN
        );
    }

    #[test]
    fn a03_omitted_state_decodes_to_active() {
        let control = decode_reverse_control(ACTIVE_GOLDEN).unwrap();
        assert_eq!(control.state, ControlState::Active);
        assert_eq!(control.random, [0xab, 0xcd]);
    }

    #[test]
    fn a04_explicit_active_state_uses_proto3_default_encoding() {
        let bytes = ProtoControl {
            state: 0,
            random: vec![0xab, 0xcd],
        }
        .encode_to_vec();
        assert_eq!(bytes, ACTIVE_GOLDEN);
        assert_eq!(
            decode_reverse_control(&bytes).unwrap().state,
            ControlState::Active
        );
    }

    #[test]
    fn a05_minimum_random_payload_roundtrips() {
        let random = vec![0x42; MIN_CONTROL_RANDOM_LEN];
        let encoded = encode_reverse_control(&ReverseControl::active(random.clone())).unwrap();
        assert_eq!(decode_reverse_control(&encoded).unwrap().random, random);
    }

    #[test]
    fn a06_maximum_random_payload_roundtrips() {
        let random = (0..MAX_CONTROL_RANDOM_LEN)
            .map(|index| index as u8)
            .collect::<Vec<_>>();
        let encoded = encode_reverse_control(&ReverseControl::active(random.clone())).unwrap();
        assert_eq!(decode_reverse_control(&encoded).unwrap().random, random);
    }

    #[test]
    fn production_random_payload_uses_upstream_length_range() {
        for encoded in [
            encode_reverse_control_active(),
            encode_reverse_control_drain(),
        ] {
            let control = decode_reverse_control(&encoded).unwrap();
            assert!(
                (MIN_CONTROL_RANDOM_LEN..=MAX_CONTROL_RANDOM_LEN).contains(&control.random.len())
            );
        }
    }

    #[test]
    fn a07_truncated_field_tag_varint_is_rejected() {
        assert_eq!(
            decode_reverse_control(&[0x9a]).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a08_truncated_random_payload_is_rejected() {
        assert_eq!(
            decode_reverse_control(&[0x9a, 0x06, 0x02, 0xab])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a09_malformed_protobuf_is_rejected() {
        assert!(decode_reverse_control(&[0x00]).is_err());
        assert!(decode_reverse_control(&[0x0b]).is_err());
        assert_eq!(
            decode_reverse_control(&vec![0; MAX_CONTROL_WIRE_LEN + 1])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a10_unknown_fields_are_ignored() {
        let mut bytes = vec![0x20, 0x7b]; // unknown field 4, varint 123
        bytes.extend_from_slice(ACTIVE_GOLDEN);
        assert_eq!(
            decode_reverse_control(&bytes).unwrap(),
            ReverseControl::active(vec![0xab, 0xcd])
        );
    }

    #[test]
    fn a11_unknown_enum_integer_is_preserved() {
        let bytes = [0x08, 0x07, 0x9a, 0x06, 0x01, 0xab];
        let decoded = decode_reverse_control(&bytes).unwrap();
        assert_eq!(decoded.state, ControlState::Unknown(7));
        assert_eq!(encode_reverse_control(&decoded).unwrap(), bytes);
    }

    #[test]
    fn control_random_field_bound_is_enforced() {
        assert_eq!(
            encode_reverse_control(&ReverseControl::active(vec![]))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let overlong = ProtoControl {
            state: 0,
            random: vec![0; MAX_CONTROL_RANDOM_LEN + 1],
        }
        .encode_to_vec();
        assert_eq!(
            decode_reverse_control(&overlong).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn bridge_worker_requires_open_control_and_tracks_upstream_liveness_windows() {
        let metrics = ReverseBridgeMetrics::new();
        assert!(!metrics.is_active(), "an unregistered parent is not ACTIVE");
        let now = Instant::now();
        assert!(metrics.control_expired(now + CONTROL_IDLE_TIMEOUT));

        metrics.mark_control_open();
        metrics.accept_payload(ACTIVE_GOLDEN).unwrap();
        assert!(metrics.is_active());
        assert!(!metrics
            .control_expired(Instant::now() + CONTROL_IDLE_TIMEOUT - Duration::from_secs(1)));
        metrics.accept_payload(DRAIN_GOLDEN).unwrap();
        assert!(!metrics.is_active());
        metrics.mark_control_end();
        assert!(
            !metrics.control_expired(Instant::now() + CONTROL_ENDED_GRACE - Duration::from_secs(1))
        );
        assert!(
            metrics.control_expired(Instant::now() + CONTROL_ENDED_GRACE + Duration::from_secs(1))
        );
    }
}
