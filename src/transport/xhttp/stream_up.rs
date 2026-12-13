//! Stream-up upload/download session runtime (separate from packet-up).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use super::mode::EffectiveXHttpMode;
use super::packet_up_input::{
    PacketUpBoundedInput, PacketUpInputError, PacketUpSessionInputReader,
};
use super::session::{
    cross_mode_session_lock, XHttpSessionEnsureOutcome, XHttpSessionError, XHttpSessionManager,
};
use crate::config::XHttpSettings;
use crate::routing::RouteSocketMeta;
use crate::stats::StatsState;
use crate::vless::VlessUserManager;

const STREAM_UP_DOWNLOAD_CHANNEL: usize = 32;
const MAX_STREAM_UP_EARLY_DOWNLOAD_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamUpLimits {
    pub max_upload_bytes: u64,
}

impl StreamUpLimits {
    pub fn from_settings(settings: &XHttpSettings) -> Self {
        Self {
            max_upload_bytes: settings.sc_max_each_post_bytes(),
        }
    }
}

pub struct XHttpStreamUpManager {
    sessions: Mutex<HashMap<String, Arc<StreamUpSessionRuntime>>>,
    meta: XHttpSessionManager,
    test_input_override: Mutex<Option<(usize, usize)>>,
}

pub(crate) struct StreamUpBridgeLaunch {
    pub(crate) session_id: String,
    pub(crate) reader: PacketUpSessionInputReader,
    pub(crate) runtime: Arc<StreamUpSessionRuntime>,
    pub(crate) download_peer: watch::Receiver<Option<RouteSocketMeta>>,
    pub(crate) peer_wait_timeout: Duration,
}

pub struct StreamUpUploadHandle {
    pub session_id: String,
    pub session_outcome: XHttpSessionEnsureOutcome,
    pub(crate) runtime: Arc<StreamUpSessionRuntime>,
    limits: StreamUpLimits,
    upload_bytes: u64,
}

impl std::fmt::Debug for StreamUpUploadHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamUpUploadHandle")
            .field("session_id", &self.session_id)
            .field("session_outcome", &self.session_outcome)
            .finish_non_exhaustive()
    }
}

pub(crate) struct StreamUpDownloadAttachment {
    pub(crate) receiver: mpsc::Receiver<Bytes>,
    pub(crate) runtime: Arc<StreamUpSessionRuntime>,
}

pub(crate) struct StreamUpSessionRuntime {
    session_id: String,
    input: PacketUpBoundedInput,
    bridge_started: AtomicBool,
    upload_attached: AtomicBool,
    bytes_streamed: AtomicU64,
    download_listeners: Mutex<Vec<mpsc::Sender<Bytes>>>,
    pending_download: Mutex<PendingDownload>,
    download_peer_tx: watch::Sender<Option<RouteSocketMeta>>,
}

#[derive(Default)]
struct PendingDownload {
    chunks: VecDeque<Bytes>,
    bytes: usize,
}

impl XHttpStreamUpManager {
    pub fn from_env() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            meta: XHttpSessionManager::from_env(),
            test_input_override: Mutex::new(None),
        }
    }

    pub fn for_test(idle_timeout: std::time::Duration, max_sessions: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            meta: XHttpSessionManager::for_test(idle_timeout, max_sessions),
            test_input_override: Mutex::new(None),
        }
    }

    pub fn for_test_with_input(
        idle_timeout: std::time::Duration,
        max_sessions: usize,
        max_queued_bytes: usize,
        channel_slots: usize,
    ) -> Self {
        let manager = Self::for_test(idle_timeout, max_sessions);
        *manager
            .test_input_override
            .lock()
            .expect("stream-up test input override lock poisoned") =
            Some((max_queued_bytes, channel_slots));
        manager
    }

    pub fn meta_session_count(&self) -> usize {
        self.meta.session_count()
    }

    pub fn has_runtime_session(&self, session_id: &str) -> bool {
        self.sessions
            .lock()
            .expect("stream-up sessions lock poisoned")
            .contains_key(session_id)
    }

    pub fn bridge_started_for(&self, session_id: &str) -> bool {
        self.get_or_create_runtime(session_id)
            .bridge_started
            .load(Ordering::SeqCst)
    }

    pub fn session_input_closed(&self, session_id: &str) -> bool {
        self.get_or_create_runtime(session_id).input.is_closed()
    }

    pub fn download_wait_timeout(&self, session_id: &str) -> Duration {
        let runtime = self.get_or_create_runtime(session_id);
        Self::download_wait_timeout_for(&runtime)
    }

    pub(crate) fn download_wait_timeout_for(runtime: &Arc<StreamUpSessionRuntime>) -> Duration {
        if runtime.upload_attached.load(Ordering::SeqCst)
            || runtime.bytes_streamed.load(Ordering::SeqCst) > 0
            || runtime.bridge_started.load(Ordering::SeqCst)
        {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        }
    }

    pub fn upload_attached_for(&self, session_id: &str) -> bool {
        self.get_or_create_runtime(session_id)
            .upload_attached
            .load(Ordering::SeqCst)
    }

    pub(crate) fn upload_attached_for_runtime(runtime: &Arc<StreamUpSessionRuntime>) -> bool {
        runtime.upload_attached.load(Ordering::SeqCst)
    }

    fn touch_active_sessions(&self) {
        let sessions = self
            .sessions
            .lock()
            .expect("stream-up sessions lock poisoned");
        for (session_id, runtime) in sessions.iter() {
            let has_download = !runtime
                .download_listeners
                .lock()
                .expect("stream-up download listeners lock poisoned")
                .is_empty();
            if runtime.upload_attached.load(Ordering::SeqCst)
                || runtime.bridge_started.load(Ordering::SeqCst)
                || has_download
            {
                let _ = self.meta.touch(session_id);
            }
        }
    }

    fn ensure_stream_up_session(
        &self,
        session_id: &str,
    ) -> Result<XHttpSessionEnsureOutcome, XHttpSessionError> {
        self.touch_active_sessions();
        self.meta
            .ensure_session(session_id, EffectiveXHttpMode::StreamUp)
    }
    pub fn attach_upload(
        &self,
        session_id: &str,
        limits: StreamUpLimits,
    ) -> Result<StreamUpUploadHandle, XHttpSessionError> {
        let _mode_guard = cross_mode_session_lock();
        if super::packet_up::shared_packet_up_manager().has_runtime_session(session_id) {
            return Err(XHttpSessionError::ModeConflict);
        }
        let session_outcome = self.ensure_stream_up_session(session_id)?;
        match session_outcome {
            XHttpSessionEnsureOutcome::Created => {
                debug!(session_id = %session_id, "xhttp stream-up session created");
            }
            XHttpSessionEnsureOutcome::Reused => {
                debug!(session_id = %session_id, "xhttp stream-up session reused");
            }
        }

        let runtime = self.get_or_create_runtime(session_id);
        if runtime
            .upload_attached
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(XHttpSessionError::UploadAlreadyAttached);
        }

        Ok(StreamUpUploadHandle {
            session_id: session_id.to_string(),
            session_outcome,
            runtime,
            limits,
            upload_bytes: 0,
        })
    }

    pub(crate) fn append_upload_chunk(
        &self,
        handle: &mut StreamUpUploadHandle,
        chunk: Bytes,
    ) -> Result<(), StreamUpUploadError> {
        if chunk.is_empty() {
            return Ok(());
        }
        let new_total = handle.upload_bytes.saturating_add(chunk.len() as u64);
        if new_total > handle.limits.max_upload_bytes {
            return Err(StreamUpUploadError::UploadTooLarge {
                max_bytes: handle.limits.max_upload_bytes,
                received: new_total,
            });
        }
        handle.upload_bytes = new_total;
        let runtime = Arc::clone(&handle.runtime);
        self.touch_if_current(&handle.session_id, &runtime);
        self.write_input(runtime.as_ref(), chunk)
    }

    #[cfg(test)]
    pub(crate) fn launch_upload_bridge(
        &self,
        session_id: &str,
    ) -> Result<Option<StreamUpBridgeLaunch>, StreamUpUploadError> {
        let runtime = self.get_or_create_runtime(session_id);
        self.try_launch_bridge(&runtime)
    }

    pub(crate) fn launch_upload_bridge_for_handle(
        &self,
        handle: &StreamUpUploadHandle,
    ) -> Result<Option<StreamUpBridgeLaunch>, StreamUpUploadError> {
        let runtime = Arc::clone(&handle.runtime);
        self.try_launch_bridge(&runtime)
    }

    pub fn finish_upload(&self, session_id: &str) {
        let runtime = self.get_or_create_runtime(session_id);
        runtime.upload_attached.store(false, Ordering::SeqCst);
        runtime.input.close();
        self.touch_session(session_id);
        debug!(session_id = %session_id, "xhttp stream-up upload stream finished");
    }

    pub fn finish_upload_handle(&self, handle: &StreamUpUploadHandle) {
        let runtime = Arc::clone(&handle.runtime);
        runtime.upload_attached.store(false, Ordering::SeqCst);
        runtime.input.close();
        self.touch_if_current(&handle.session_id, &runtime);
        debug!(session_id = %handle.session_id, "xhttp stream-up upload stream finished");
    }

    pub fn bind_download_session(
        &self,
        session_id: &str,
    ) -> Result<mpsc::Receiver<Bytes>, XHttpSessionError> {
        self.bind_download_attachment(session_id)
            .map(|attachment| attachment.receiver)
    }

    pub(crate) fn bind_download_attachment(
        &self,
        session_id: &str,
    ) -> Result<StreamUpDownloadAttachment, XHttpSessionError> {
        self.bind_download_attachment_with_socket_meta(session_id, RouteSocketMeta::default())
    }

    pub(crate) fn bind_download_attachment_with_socket_meta(
        &self,
        session_id: &str,
        socket_meta: RouteSocketMeta,
    ) -> Result<StreamUpDownloadAttachment, XHttpSessionError> {
        let _mode_guard = cross_mode_session_lock();
        if super::packet_up::shared_packet_up_manager().has_runtime_session(session_id) {
            return Err(XHttpSessionError::ModeConflict);
        }
        let session_outcome = self.ensure_stream_up_session(session_id)?;
        match session_outcome {
            XHttpSessionEnsureOutcome::Created => {
                debug!(session_id = %session_id, "xhttp stream-up session created");
            }
            XHttpSessionEnsureOutcome::Reused => {
                debug!(session_id = %session_id, "xhttp stream-up session reused");
            }
        }
        let runtime = self.get_or_create_runtime(session_id);
        let mut listeners = runtime
            .download_listeners
            .lock()
            .expect("stream-up download listeners lock poisoned");
        listeners.retain(|tx| !tx.is_closed());
        if !listeners.is_empty() {
            return Err(XHttpSessionError::DownloadAlreadyAttached);
        }
        runtime.download_peer_tx.send_replace(Some(socket_meta));
        let (tx, rx) = mpsc::channel(STREAM_UP_DOWNLOAD_CHANNEL);
        let mut pending = runtime
            .pending_download
            .lock()
            .expect("stream-up pending download lock poisoned");
        while let Some(chunk) = pending.chunks.pop_front() {
            if tx.try_send(chunk).is_err() {
                return Err(XHttpSessionError::MaxSessionsReached);
            }
        }
        pending.bytes = 0;
        listeners.push(tx);
        Ok(StreamUpDownloadAttachment {
            receiver: rx,
            runtime: Arc::clone(&runtime),
        })
    }

    pub fn detach_download_session(&self, session_id: &str) {
        if let Ok(runtime) = self.runtime_for_existing(session_id) {
            runtime
                .download_listeners
                .lock()
                .expect("stream-up download listeners lock poisoned")
                .clear();
        }
    }

    pub(crate) fn detach_download_attachment(
        &self,
        session_id: &str,
        expected: &Arc<StreamUpSessionRuntime>,
    ) {
        if self
            .runtime_for_existing(session_id)
            .is_ok_and(|current| Arc::ptr_eq(&current, expected))
        {
            expected
                .download_listeners
                .lock()
                .expect("stream-up download listeners lock poisoned")
                .clear();
        }
    }

    pub fn cleanup_idle_sessions(&self) -> usize {
        let _mode_guard = cross_mode_session_lock();
        let now = Instant::now();
        let idle_timeout = self.meta.idle_timeout();
        let stale_ids: Vec<String> = self
            .sessions
            .lock()
            .expect("stream-up sessions lock poisoned")
            .iter()
            .filter_map(|(session_id, runtime)| {
                if runtime.upload_attached.load(Ordering::SeqCst)
                    || runtime.bridge_started.load(Ordering::SeqCst)
                    || !runtime
                        .download_listeners
                        .lock()
                        .expect("stream-up download listeners lock poisoned")
                        .is_empty()
                {
                    return None;
                }
                match self.meta.get(session_id) {
                    Ok(session) => {
                        let idle = now
                            .checked_duration_since(session.last_seen)
                            .unwrap_or(Duration::ZERO)
                            >= idle_timeout;
                        idle.then(|| session_id.clone())
                    }
                    Err(_) => Some(session_id.clone()),
                }
            })
            .collect();
        let mut removed = 0usize;
        for session_id in stale_ids {
            if self.meta.close(&session_id, "idle_timeout").is_ok() {
                removed += 1;
            }
            let mut sessions = self
                .sessions
                .lock()
                .expect("stream-up sessions lock poisoned");
            if let Some(runtime) = sessions.remove(&session_id) {
                Self::close_runtime(&runtime);
            }
        }
        removed
    }

    pub fn close_session(&self, session_id: &str, reason: &str) {
        let _mode_guard = cross_mode_session_lock();
        let _ = self.meta.close(session_id, reason);
        let mut sessions = self
            .sessions
            .lock()
            .expect("stream-up sessions lock poisoned");
        if let Some(runtime) = sessions.remove(session_id) {
            Self::close_runtime(&runtime);
        }
    }

    pub(crate) fn close_session_if_current(
        &self,
        session_id: &str,
        expected: &Arc<StreamUpSessionRuntime>,
        reason: &str,
    ) -> bool {
        let _mode_guard = cross_mode_session_lock();
        let mut sessions = self
            .sessions
            .lock()
            .expect("stream-up sessions lock poisoned");
        if !sessions
            .get(session_id)
            .is_some_and(|runtime| Arc::ptr_eq(runtime, expected))
        {
            return false;
        }
        let _ = self.meta.close(session_id, reason);
        if let Some(runtime) = sessions.remove(session_id) {
            Self::close_runtime(&runtime);
            return true;
        }
        false
    }

    fn close_runtime(runtime: &StreamUpSessionRuntime) {
        runtime.input.close();
        runtime
            .download_listeners
            .lock()
            .expect("stream-up download listeners lock poisoned")
            .clear();
    }

    pub fn touch_session(&self, session_id: &str) {
        let _ = self.meta.touch(session_id);
    }

    pub(crate) fn touch_if_current(
        &self,
        session_id: &str,
        expected: &Arc<StreamUpSessionRuntime>,
    ) {
        if self
            .runtime_for_existing(session_id)
            .is_ok_and(|current| Arc::ptr_eq(&current, expected))
        {
            self.touch_session(session_id);
        }
    }

    fn runtime_for(&self, session_id: &str) -> Arc<StreamUpSessionRuntime> {
        let input = {
            let override_limits = self
                .test_input_override
                .lock()
                .expect("stream-up test input override lock poisoned");
            if let Some((max_queued, slots)) = *override_limits {
                PacketUpBoundedInput::for_test(max_queued, slots)
            } else {
                PacketUpBoundedInput::from_env()
            }
        };
        Arc::new(StreamUpSessionRuntime {
            session_id: session_id.to_string(),
            input,
            bridge_started: AtomicBool::new(false),
            upload_attached: AtomicBool::new(false),
            bytes_streamed: AtomicU64::new(0),
            download_listeners: Mutex::new(Vec::new()),
            pending_download: Mutex::new(PendingDownload::default()),
            download_peer_tx: watch::channel(None).0,
        })
    }

    fn runtime_for_existing(
        &self,
        session_id: &str,
    ) -> Result<Arc<StreamUpSessionRuntime>, XHttpSessionError> {
        self.sessions
            .lock()
            .expect("stream-up sessions lock poisoned")
            .get(session_id)
            .cloned()
            .ok_or(XHttpSessionError::SessionNotFound)
    }

    pub(crate) fn get_or_create_runtime(&self, session_id: &str) -> Arc<StreamUpSessionRuntime> {
        let mut sessions = self
            .sessions
            .lock()
            .expect("stream-up sessions lock poisoned");
        if let Some(runtime) = sessions.get(session_id) {
            return Arc::clone(runtime);
        }
        let runtime = self.runtime_for(session_id);
        sessions.insert(session_id.to_string(), Arc::clone(&runtime));
        runtime
    }

    fn write_input(
        &self,
        runtime: &StreamUpSessionRuntime,
        chunk: Bytes,
    ) -> Result<(), StreamUpUploadError> {
        let len = chunk.len() as u64;
        runtime
            .input
            .try_write_chunk(chunk)
            .map_err(|err| match err {
                PacketUpInputError::SessionClosed => StreamUpUploadError::UploadClosed,
                PacketUpInputError::Backpressure => StreamUpUploadError::Backpressure,
            })?;
        runtime.bytes_streamed.fetch_add(len, Ordering::SeqCst);
        Ok(())
    }

    fn try_launch_bridge(
        &self,
        runtime: &Arc<StreamUpSessionRuntime>,
    ) -> Result<Option<StreamUpBridgeLaunch>, StreamUpUploadError> {
        if !self
            .runtime_for_existing(&runtime.session_id)
            .is_ok_and(|current| Arc::ptr_eq(&current, runtime))
        {
            return Err(StreamUpUploadError::UploadClosed);
        }
        if runtime
            .bridge_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Ok(None);
        }

        let Some(reader) = runtime.input.take_reader() else {
            runtime.bridge_started.store(false, Ordering::SeqCst);
            return Err(StreamUpUploadError::UploadClosed);
        };

        Ok(Some(StreamUpBridgeLaunch {
            session_id: runtime.session_id.clone(),
            reader,
            runtime: Arc::clone(runtime),
            download_peer: runtime.download_peer_tx.subscribe(),
            peer_wait_timeout: self.meta.idle_timeout(),
        }))
    }
}

pub(crate) fn broadcast_download(runtime: &StreamUpSessionRuntime, chunk: Bytes) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let mut listeners = runtime
        .download_listeners
        .lock()
        .expect("stream-up download listeners lock poisoned");
    listeners.retain(|tx| !tx.is_closed());
    if let Some(listener) = listeners.first() {
        return listener.try_send(chunk).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => io::Error::new(
                io::ErrorKind::WouldBlock,
                "stream-up download receiver is not draining",
            ),
            mpsc::error::TrySendError::Closed(_) => io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream-up download receiver closed",
            ),
        });
    }
    let mut pending = runtime
        .pending_download
        .lock()
        .expect("stream-up pending download lock poisoned");
    let next_bytes = pending.bytes.saturating_add(chunk.len());
    if pending.chunks.len() >= STREAM_UP_DOWNLOAD_CHANNEL
        || next_bytes > MAX_STREAM_UP_EARLY_DOWNLOAD_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "stream-up early download buffer is full",
        ));
    }
    pending.bytes = next_bytes;
    pending.chunks.push_back(chunk);
    Ok(())
}

pub(crate) fn spawn_stream_up_bridge(
    launch: StreamUpBridgeLaunch,
    users: Arc<VlessUserManager>,
    stats_state: Option<StatsState>,
    inbound_tag: String,
    conn_id: u64,
    router: Option<Arc<crate::routing::RuntimeRouter>>,
    vless_policy: crate::vless::VlessInboundPolicy,
) {
    let session_id = launch.session_id.clone();
    let runtime_for_download = Arc::clone(&launch.runtime);
    let runtime_for_broadcast = Arc::clone(&runtime_for_download);
    let manager = shared_stream_up_manager();
    tokio::spawn(async move {
        let started = Instant::now();
        let socket_meta =
            match wait_for_download_peer(launch.download_peer, launch.peer_wait_timeout).await {
                Some(socket_meta) => socket_meta,
                None => {
                    manager.close_session_if_current(
                        &session_id,
                        &runtime_for_download,
                        "download_peer_timeout",
                    );
                    return;
                }
            };
        let result =
            crate::transport::xhttp::bridge::run_packet_up_bridge_with_socket_meta_and_policy(
                launch.reader,
                move |chunk| broadcast_download(&runtime_for_broadcast, chunk),
                &inbound_tag,
                conn_id,
                &session_id,
                &users,
                stats_state.as_ref(),
                &socket_meta,
                router.as_ref(),
                &vless_policy,
            )
            .await;
        manager.close_session_if_current(&session_id, &runtime_for_download, "bridge_completed");
        if let Err(err) = result {
            warn!(
                inbound_tag = %inbound_tag,
                conn_id,
                session_id = %session_id,
                error = %err,
                "xhttp stream-up bridge failed"
            );
        } else {
            debug!(
                inbound_tag = %inbound_tag,
                conn_id,
                session_id = %session_id,
                duration_ms = started.elapsed().as_millis(),
                "xhttp stream-up bridge completed"
            );
        }
    });
}

async fn wait_for_download_peer(
    mut receiver: watch::Receiver<Option<RouteSocketMeta>>,
    wait_timeout: Duration,
) -> Option<RouteSocketMeta> {
    tokio::time::timeout(wait_timeout, async move {
        loop {
            if let Some(socket_meta) = receiver.borrow_and_update().clone() {
                return Some(socket_meta);
            }
            if receiver.changed().await.is_err() {
                return None;
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamUpUploadError {
    UploadClosed,
    Backpressure,
    UploadTooLarge { max_bytes: u64, received: u64 },
}

impl std::fmt::Display for StreamUpUploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UploadClosed => write!(f, "stream-up upload channel closed"),
            Self::Backpressure => write!(f, "stream-up upload backpressure"),
            Self::UploadTooLarge {
                max_bytes,
                received,
            } => write!(
                f,
                "stream-up upload exceeds scMaxEachPostBytes max={max_bytes} received={received}"
            ),
        }
    }
}

impl std::error::Error for StreamUpUploadError {}

static STREAM_UP_MANAGER: OnceLock<XHttpStreamUpManager> = OnceLock::new();

pub fn shared_stream_up_manager() -> &'static XHttpStreamUpManager {
    STREAM_UP_MANAGER.get_or_init(XHttpStreamUpManager::from_env)
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/xhttp/stream_up.rs"]
mod tests;
