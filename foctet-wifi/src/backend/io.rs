use super::*;
use futures_lite::io::{AsyncRead, AsyncWrite};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

type Completion = Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send>>;

/// Only one outstanding command. Waiting for each write completion makes
/// flush a barrier without an additional host round trip.
pub(crate) struct WifiIo {
    pub lease: Arc<Lease>,
    pending: Option<Completion>,
    op: u64,
    buffer: Vec<u8>,
    offset: usize,
    pub progress: Arc<Mutex<Instant>>,
}
impl Drop for WifiIo {
    fn drop(&mut self) {
        self.lease.stop(WifiError::Closed)
    }
}
impl WifiIo {
    pub fn new(lease: Arc<Lease>) -> Self {
        Self {
            lease,
            pending: None,
            op: 0,
            buffer: Vec::new(),
            offset: 0,
            progress: Arc::new(Mutex::new(Instant::now())),
        }
    }
    fn submit(&mut self, cx: &mut Context<'_>, write: Option<&[u8]>) -> Poll<io::Result<Vec<u8>>> {
        let port = &self.lease.port;
        port.check().map_err(io::Error::other)?;
        if self.pending.is_none() {
            self.op += 1;
            let (tx, rx) = bounded(1);
            *port.0.pending.lock().unwrap() = Some((self.op, tx));
            port.check().map_err(io::Error::other)?;
            let host = &self.lease.session;
            let result = match write {
                Some(bytes) => host.write(self.op, bytes),
                None => host.read(self.op),
            };
            if let Err(e) = result {
                port.fail(e);
                return Poll::Ready(Err(io::Error::other(e)));
            }
            self.pending = Some(Box::pin(async move {
                rx.recv()
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe.into())
            }));
        }
        let result = self.pending.as_mut().unwrap().as_mut().poll(cx);
        let mut m = self.lease.metrics.lock().unwrap();
        if result.is_pending() {
            m.stalls += 1;
            return Poll::Pending;
        }
        self.pending = None;
        let bytes = ready!(result)?;
        m.completions += 1;
        m.peak_block = m.peak_block.max(write.map_or(bytes.len(), |w| w.len()));
        *self.progress.lock().unwrap() = Instant::now();
        Poll::Ready(Ok(bytes))
    }
}
impl AsyncRead for WifiIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.lease.port.check().map_err(io::Error::other)?;
        if this.offset == this.buffer.len() {
            this.buffer = ready!(this.submit(cx, None))?;
            this.offset = 0
        }
        let n = out.len().min(this.buffer.len() - this.offset);
        out[..n].copy_from_slice(&this.buffer[this.offset..this.offset + n]);
        this.offset += n;
        Poll::Ready(Ok(n))
    }
}
impl AsyncWrite for WifiIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(BLOCK);
        let ack = ready!(self.submit(cx, Some(&buf[..n])))?;
        if !ack.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.lease.port.check().map_err(io::Error::other))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
