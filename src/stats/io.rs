use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::StatsSession;

/// Accounting side of an I/O wrapper.
#[derive(Debug, Clone, Copy)]
pub enum StatsIoKind {
    /// Bytes read from / written to the accepted client connection.
    InboundTransport,
    /// Bytes read from / written to the VLESS dispatcher link.
    ClientRelay,
    /// Bytes read from / written to the selected outbound link.
    OutboundRelay,
}

/// Counts successful reads and writes at one accounting boundary.
///
/// It retains the StatsSession's counter handles so byte-level polling does not
/// perform a registry lookup.
pub struct StatsIo<T> {
    inner: T,
    stats: Option<StatsSession>,
    kind: StatsIoKind,
    pending_user_write: Option<PendingUserWrite>,
}

#[derive(Debug, Clone, Copy)]
struct PendingUserWrite {
    next_ptr: usize,
    remaining: usize,
}

impl<T> StatsIo<T> {
    pub fn new(inner: T, stats: Option<StatsSession>, kind: StatsIoKind) -> Self {
        Self {
            inner,
            stats,
            kind,
            pending_user_write: None,
        }
    }

    pub fn into_inner(self) -> T {
        self.inner
    }

    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl std::ops::Deref for StatsIo<TcpStream> {
    type Target = TcpStream;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StatsIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled_before = buf.filled().len();
        let this = self.as_mut().get_mut();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        let bytes = (buf.filled().len() - filled_before) as u64;
        if bytes > 0 {
            if let Some(stats) = this.stats.as_ref() {
                match this.kind {
                    StatsIoKind::InboundTransport => stats.record_inbound_uplink(bytes),
                    StatsIoKind::ClientRelay => stats.record_user_uplink(bytes),
                    StatsIoKind::OutboundRelay => stats.record_outbound_downlink(bytes),
                }
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StatsIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let ptr = buf.as_ptr() as usize;
        let is_user_write = matches!(this.kind, StatsIoKind::ClientRelay);
        let continues_user_write = is_user_write
            && this
                .pending_user_write
                .is_some_and(|pending| pending.next_ptr == ptr && pending.remaining == buf.len());
        if is_user_write && !continues_user_write {
            if let Some(stats) = this.stats.as_ref() {
                // Xray's SizeStatWriter counts a whole dispatcher buffer before
                // invoking its writer. Count this logical async write once,
                // even if the underlying writer accepts only a prefix or fails.
                stats.record_user_downlink(buf.len() as u64);
            }
            this.pending_user_write = Some(PendingUserWrite {
                next_ptr: ptr,
                remaining: buf.len(),
            });
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        match &result {
            Poll::Pending => {}
            Poll::Ready(Ok(bytes)) => {
                if is_user_write {
                    this.pending_user_write = if *bytes > 0 && *bytes < buf.len() {
                        Some(PendingUserWrite {
                            next_ptr: ptr.saturating_add(*bytes),
                            remaining: buf.len() - *bytes,
                        })
                    } else {
                        None
                    };
                }
                if let Some(stats) = this.stats.as_ref() {
                    match this.kind {
                        StatsIoKind::InboundTransport => {
                            stats.record_inbound_downlink(*bytes as u64)
                        }
                        StatsIoKind::ClientRelay => {}
                        StatsIoKind::OutboundRelay => stats.record_outbound_uplink(*bytes as u64),
                    }
                }
            }
            Poll::Ready(Err(_)) => {
                if is_user_write {
                    this.pending_user_write = None;
                }
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

impl<T> crate::reality::tls13::Tls13OverflowAlertWriter for StatsIo<T>
where
    T: crate::reality::tls13::Tls13OverflowAlertWriter,
{
    fn send_useless_overflow_fatal_alert(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<()>> {
        self.inner_mut().send_useless_overflow_fatal_alert()
    }
}
