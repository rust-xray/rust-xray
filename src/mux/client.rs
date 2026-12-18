//! Mux.Cool client worker for reverse portal parent streams.
//!
//! Opens child substreams by writing `New` frames and demuxes `Keep`/`End`
//! responses back to each session. One parent stream owns one worker instance.

use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Notify, RwLock};
use tracing::{debug, warn};

use crate::mux::encoder::{
    encode_mux_end, encode_mux_keep_data, encode_mux_keep_udp, encode_mux_new_tcp,
    encode_mux_new_udp,
};
use crate::mux::frame::{MuxStatus, MAX_MUX_DATA_LEN};
use crate::mux::parser::MuxFrameReader;
use crate::vless::protocol::VlessDestination;

/// Default max concurrent mux child sessions per reverse parent (implementation hardening).
pub const DEFAULT_MUX_CLIENT_MAX_CONCURRENCY: u32 = 256;
/// Default max lifetime opened sessions per parent (implementation hardening).
pub const DEFAULT_MUX_CLIENT_MAX_CONNECTIONS: u32 = 4096;
pub const SESSION_DOWNLINK_QUEUE: usize = 32;
pub const PARENT_WRITE_QUEUE: usize = 64;

struct MuxClientSession {
    downlink_tx: mpsc::Sender<SessionDownlink>,
    closed: AtomicBool,
}

#[derive(Debug)]
enum SessionDownlink {
    Data(Bytes),
    Eof,
}

/// Bidirectional stream for one mux child opened by [`MuxClientWorker::open_tcp`].
pub struct MuxClientStream {
    session_id: u16,
    uplink_tx: mpsc::Sender<Bytes>,
    downlink_rx: mpsc::Receiver<SessionDownlink>,
    read_buffer: Option<Bytes>,
    eof_seen: bool,
    write_closed: bool,
    shutdown: Option<oneshot::Sender<()>>,
    unregister: Option<oneshot::Sender<()>>,
}

/// One persistent packet child on a Mux parent.
///
/// Reverse control uses this API so each protobuf heartbeat remains one UDP
/// packet and the internal `reverse:0` destination never enters ordinary UDP
/// association management.
pub(crate) struct MuxClientUdpSession {
    worker: Arc<MuxClientWorker>,
    session_id: u16,
    destination: VlessDestination,
    unregister: Option<oneshot::Sender<()>>,
    finished: Option<oneshot::Receiver<()>>,
    closed: bool,
}

impl MuxClientUdpSession {
    #[cfg(test)]
    pub fn session_id(&self) -> u16 {
        self.session_id
    }

    pub async fn send_packet(&self, packet: &[u8]) -> std::io::Result<()> {
        if self.closed {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                "mux UDP session is closed",
            ));
        }
        if !self.worker.session_is_open(self.session_id).await {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                "mux UDP session was closed by its parent",
            ));
        }
        if packet.is_empty() || packet.len() > MAX_MUX_DATA_LEN {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("invalid mux UDP packet length: {}", packet.len()),
            ));
        }
        self.worker
            .write_parent_frame(encode_mux_keep_udp(
                self.session_id,
                &self.destination,
                packet,
            ))
            .await
    }

    pub async fn close(mut self) {
        self.close_inner().await;
    }

    async fn close_inner(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(unregister) = self.unregister.take() {
            let _ = unregister.send(());
        }
        if let Some(finished) = self.finished.take() {
            let _ = finished.await;
        }
    }
}

impl Drop for MuxClientUdpSession {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        if let Some(unregister) = self.unregister.take() {
            let _ = unregister.send(());
        }
    }
}

impl MuxClientStream {
    pub(crate) fn session_id(&self) -> u16 {
        self.session_id
    }

    fn new(
        session_id: u16,
        uplink_tx: mpsc::Sender<Bytes>,
        downlink_rx: mpsc::Receiver<SessionDownlink>,
        shutdown: oneshot::Sender<()>,
        unregister: oneshot::Sender<()>,
    ) -> Self {
        Self {
            session_id,
            uplink_tx,
            downlink_rx,
            read_buffer: None,
            eof_seen: false,
            write_closed: false,
            shutdown: Some(shutdown),
            unregister: Some(unregister),
        }
    }
}

impl AsyncRead for MuxClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(pending) = self.read_buffer.take() {
            let to_copy = pending.len().min(buf.remaining());
            buf.put_slice(&pending[..to_copy]);
            if to_copy < pending.len() {
                self.read_buffer = Some(pending.slice(to_copy..));
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof_seen {
            return Poll::Ready(Ok(()));
        }
        match self.downlink_rx.poll_recv(cx) {
            Poll::Ready(Some(SessionDownlink::Data(data))) => {
                let to_copy = data.len().min(buf.remaining());
                buf.put_slice(&data[..to_copy]);
                if to_copy < data.len() {
                    self.read_buffer = Some(data.slice(to_copy..));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(SessionDownlink::Eof)) => {
                self.eof_seen = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                self.eof_seen = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MuxClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "mux client stream write closed",
            )));
        }
        let chunk = if buf.len() > MAX_MUX_DATA_LEN {
            &buf[..MAX_MUX_DATA_LEN]
        } else {
            buf
        };
        match this.uplink_tx.try_send(Bytes::copy_from_slice(chunk)) {
            Ok(()) => Poll::Ready(Ok(chunk.len())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "mux client uplink channel closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.write_closed {
            this.write_closed = true;
            debug!(
                session_id = this.session_id,
                "mux client stream write half-closed"
            );
            if let Some(shutdown) = this.shutdown.take() {
                let _ = shutdown.send(());
            }
        }
        Pin::new(&mut *this).poll_flush(cx)
    }
}

impl Drop for MuxClientStream {
    fn drop(&mut self) {
        if let Some(unregister) = self.unregister.take() {
            let _ = unregister.send(());
        }
    }
}

struct MuxClientInner {
    sessions: RwLock<HashMap<u16, Arc<MuxClientSession>>>,
    next_session_id: AtomicU16,
    active_sessions: AtomicU32,
    total_sessions: AtomicU32,
    max_concurrency: u32,
    max_connections: u32,
    parent_write_tx: mpsc::Sender<Vec<u8>>,
    close_tx: watch::Sender<bool>,
    closing: AtomicBool,
    closed: AtomicBool,
    closed_notify: Notify,
}

/// Mux client over one parent byte stream (VLESS body after response header).
pub struct MuxClientWorker {
    inner: Arc<MuxClientInner>,
    parent_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for MuxClientWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxClientWorker")
            .field("closed", &self.closed())
            .field("active_connections", &self.active_connections())
            .finish()
    }
}

impl MuxClientWorker {
    pub fn spawn<S>(
        parent: S,
        max_concurrency: u32,
        max_connections: u32,
    ) -> std::io::Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (parent_write_tx, mut parent_write_rx) = mpsc::channel(PARENT_WRITE_QUEUE);
        let (close_tx, mut close_rx) = watch::channel(false);
        let inner = Arc::new(MuxClientInner {
            sessions: RwLock::new(HashMap::new()),
            next_session_id: AtomicU16::new(1),
            active_sessions: AtomicU32::new(0),
            total_sessions: AtomicU32::new(0),
            max_concurrency: max_concurrency.max(1),
            max_connections: max_connections.max(1),
            parent_write_tx,
            close_tx,
            closing: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            closed_notify: Notify::new(),
        });

        let inner_for_reader = Arc::clone(&inner);

        let parent_task = tokio::spawn(async move {
            let (mut parent_reader, mut parent_writer) = tokio::io::split(parent);
            let mut frame_reader = MuxFrameReader::default();
            'parent: loop {
                tokio::select! {
                    changed = close_rx.changed() => {
                        if changed.is_err() || *close_rx.borrow() {
                            break 'parent;
                        }
                    }
                    frame = frame_reader.read_frame(&mut parent_reader) => {
                        match frame {
                            Ok(frame) => {
                                let session_id = frame.id();
                                match frame.status {
                                    MuxStatus::Keep => {
                                        if let crate::mux::frame::MuxCommand::Data { payload } =
                                            &frame.command
                                        {
                                            if !payload.is_empty() {
                                                let sessions =
                                                    inner_for_reader.sessions.read().await;
                                                if let Some(session) = sessions.get(&session_id) {
                                                    let tx = session.downlink_tx.clone();
                                                    let data =
                                                        SessionDownlink::Data(payload.clone());
                                                    if tx.try_send(data).is_err() {
                                                        let _ = tx
                                                            .send(SessionDownlink::Data(
                                                                payload.clone(),
                                                            ))
                                                            .await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    MuxStatus::End => {
                                        let mut sessions = inner_for_reader.sessions.write().await;
                                        if let Some(session) = sessions.remove(&session_id) {
                                            session.closed.store(true, Ordering::Release);
                                            inner_for_reader
                                                .active_sessions
                                                .fetch_sub(1, Ordering::AcqRel);
                                            let _ = session.downlink_tx.try_send(SessionDownlink::Eof);
                                        }
                                    }
                                    MuxStatus::KeepAlive | MuxStatus::New => {
                                        // Client ignores server-originated New on this path.
                                    }
                                }
                            }
                            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
                            Err(err) => {
                                debug!(error = %err, "mux client parent read ended");
                                break;
                            }
                        }
                    }
                    Some(frame) = parent_write_rx.recv() => {
                        let write_result = tokio::select! {
                            changed = close_rx.changed() => {
                                let _ = changed;
                                break 'parent;
                            }
                            result = async {
                                parent_writer.write_all(&frame).await?;
                                parent_writer.flush().await
                            } => result,
                        };
                        if write_result.is_err() {
                            break 'parent;
                        }
                    }
                    else => break 'parent,
                }
            }
            let mut sessions = inner_for_reader.sessions.write().await;
            for (_, session) in sessions.drain() {
                session.closed.store(true, Ordering::Release);
                let _ = session.downlink_tx.try_send(SessionDownlink::Eof);
            }
            inner_for_reader.active_sessions.store(0, Ordering::Release);
            inner_for_reader.closed.store(true, Ordering::Release);
            inner_for_reader.closed_notify.notify_waiters();
        });

        Ok(Arc::new(Self {
            inner,
            parent_task: std::sync::Mutex::new(Some(parent_task)),
        }))
    }

    pub fn closed(&self) -> bool {
        self.inner.closing.load(Ordering::Acquire) || self.inner.closed.load(Ordering::Acquire)
    }

    /// Cancel the parent task and close its owned byte stream.
    pub fn close(&self) {
        if !self.inner.closed.load(Ordering::Acquire)
            && !self.inner.closing.swap(true, Ordering::AcqRel)
        {
            self.inner.close_tx.send_replace(true);
        }
    }

    pub async fn wait_closed(&self) {
        loop {
            let notified = self.inner.closed_notify.notified();
            if self.inner.closed.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
        let parent_task = self
            .parent_task
            .lock()
            .expect("mux parent task lock")
            .take();
        if let Some(parent_task) = parent_task {
            let _ = parent_task.await;
        }
    }

    pub fn active_connections(&self) -> u32 {
        self.inner.active_sessions.load(Ordering::Acquire)
    }

    pub fn total_connections(&self) -> u32 {
        self.inner.total_sessions.load(Ordering::Acquire)
    }

    async fn unregister_session(&self, session_id: u16) {
        let removed = self.inner.sessions.write().await.remove(&session_id);
        if removed.is_some() {
            self.inner.active_sessions.fetch_sub(1, Ordering::AcqRel);
        }
    }

    async fn session_is_open(&self, session_id: u16) -> bool {
        self.inner
            .sessions
            .read()
            .await
            .get(&session_id)
            .is_some_and(|session| !session.closed.load(Ordering::Acquire))
    }

    pub fn is_full(&self) -> bool {
        if self.closed() {
            return true;
        }
        let active = self.active_connections();
        let total = self.total_connections();
        active >= self.inner.max_concurrency || total >= self.inner.max_connections
    }

    fn allocate_session_id(&self) -> Option<u16> {
        for _ in 0..=u16::MAX {
            let id = self
                .inner
                .next_session_id
                .fetch_add(1, Ordering::AcqRel)
                .max(1);
            if id == 0 {
                continue;
            }
            if self
                .inner
                .sessions
                .try_read()
                .ok()
                .is_some_and(|sessions| !sessions.contains_key(&id))
            {
                return Some(id);
            }
        }
        None
    }

    async fn write_parent_frame(&self, frame: Vec<u8>) -> std::io::Result<()> {
        if self.closed() {
            return Err(Error::new(
                ErrorKind::NotConnected,
                "mux client parent closed",
            ));
        }
        self.inner
            .parent_write_tx
            .send(frame)
            .await
            .map_err(|_| Error::new(ErrorKind::BrokenPipe, "mux client parent write closed"))
    }

    pub async fn open_tcp(
        self: &Arc<Self>,
        destination: &VlessDestination,
        initial_payload: &[u8],
    ) -> std::io::Result<MuxClientStream> {
        if self.is_full() {
            return Err(Error::new(
                ErrorKind::ResourceBusy,
                "mux client worker saturated",
            ));
        }
        let session_id = self.allocate_session_id().ok_or_else(|| {
            Error::new(ErrorKind::ResourceBusy, "mux client session ids exhausted")
        })?;

        let (downlink_tx, downlink_rx) = mpsc::channel(SESSION_DOWNLINK_QUEUE);
        let session = Arc::new(MuxClientSession {
            downlink_tx,
            closed: AtomicBool::new(false),
        });
        {
            let mut sessions = self.inner.sessions.write().await;
            sessions.insert(session_id, Arc::clone(&session));
        }
        self.inner.active_sessions.fetch_add(1, Ordering::AcqRel);
        self.inner.total_sessions.fetch_add(1, Ordering::AcqRel);

        let new_frame = encode_mux_new_tcp(session_id, destination, initial_payload);
        if let Err(error) = self.write_parent_frame(new_frame).await {
            self.unregister_session(session_id).await;
            return Err(error);
        }

        let (uplink_tx, mut uplink_rx) = mpsc::channel::<Bytes>(SESSION_DOWNLINK_QUEUE);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let (unregister_tx, mut unregister_rx) = oneshot::channel();
        let inner = Arc::clone(&self.inner);
        let worker = Arc::clone(self);
        tokio::spawn(async move {
            let mut end_sent = false;
            loop {
                tokio::select! {
                    payload = uplink_rx.recv() => {
                        match payload {
                            Some(bytes) if !bytes.is_empty() => {
                                match encode_mux_keep_data(session_id, &bytes) {
                                    Ok(frame) => {
                                        if worker.write_parent_frame(frame).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        warn!(session_id, error = %err, "mux client keep encode failed");
                                        break;
                                    }
                                }
                            }
                            Some(_) => continue,
                            None => break,
                        }
                    }
                    _ = &mut shutdown_rx, if !end_sent => {
                        let end = encode_mux_end(session_id);
                        let _ = worker.write_parent_frame(end).await;
                        end_sent = true;
                    }
                    _ = &mut unregister_rx => {
                        if !end_sent {
                            let end = encode_mux_end(session_id);
                            let _ = worker.write_parent_frame(end).await;
                        }
                        break;
                    }
                }
            }
            let mut sessions = inner.sessions.write().await;
            if sessions.remove(&session_id).is_some() {
                inner.active_sessions.fetch_sub(1, Ordering::AcqRel);
            }
        });

        Ok(MuxClientStream::new(
            session_id,
            uplink_tx,
            downlink_rx,
            shutdown_tx,
            unregister_tx,
        ))
    }

    /// Open an ordinary UDP Mux child without an XUDP GlobalID. This is used
    /// for the Reverse bridge's private `reverse:0` control channel.
    pub(crate) async fn open_udp_session(
        self: &Arc<Self>,
        destination: &VlessDestination,
        initial_packet: Option<&[u8]>,
    ) -> std::io::Result<MuxClientUdpSession> {
        if self.is_full() {
            return Err(Error::new(
                ErrorKind::ResourceBusy,
                "mux client worker saturated",
            ));
        }
        if initial_packet.is_some_and(|packet| packet.is_empty() || packet.len() > MAX_MUX_DATA_LEN)
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid initial mux UDP packet length",
            ));
        }
        let session_id = self.allocate_session_id().ok_or_else(|| {
            Error::new(ErrorKind::ResourceBusy, "mux client session ids exhausted")
        })?;
        let (downlink_tx, _downlink_rx) = mpsc::channel(SESSION_DOWNLINK_QUEUE);
        {
            let mut sessions = self.inner.sessions.write().await;
            sessions.insert(
                session_id,
                Arc::new(MuxClientSession {
                    downlink_tx,
                    closed: AtomicBool::new(false),
                }),
            );
        }
        self.inner.active_sessions.fetch_add(1, Ordering::AcqRel);
        self.inner.total_sessions.fetch_add(1, Ordering::AcqRel);

        let frame = encode_mux_new_udp(session_id, destination, initial_packet.unwrap_or_default());
        if let Err(error) = self.write_parent_frame(frame).await {
            self.unregister_session(session_id).await;
            return Err(error);
        }
        let worker = Arc::clone(self);
        let (unregister, unregister_rx) = oneshot::channel();
        let (finished_tx, finished) = oneshot::channel();
        tokio::spawn(async move {
            let _ = unregister_rx.await;
            let _ = worker.write_parent_frame(encode_mux_end(session_id)).await;
            worker.unregister_session(session_id).await;
            let _ = finished_tx.send(());
        });
        Ok(MuxClientUdpSession {
            worker: Arc::clone(self),
            session_id,
            destination: destination.clone(),
            unregister: Some(unregister),
            finished: Some(finished),
            closed: false,
        })
    }
}

impl Drop for MuxClientWorker {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mux/client.rs"]
mod tests;
