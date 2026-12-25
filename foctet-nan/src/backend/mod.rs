//! Trusted host boundary. Implementations must retain the discovery session, restrict
//! sockets to the selected protected NAN link and close orphaned native objects.
//! Every command must return promptly. Never block waiting for its callback.
use super::*;
use async_channel::{Receiver, Sender, bounded};
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
mod io;
#[cfg(feature = "native")]
mod native;
pub(crate) use io::NanIo;

pub const BLOCK: usize = 65536;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Probe,
    Publish,
    Subscribe,
}
pub trait Backend: Send + Sync + 'static {
    fn start(&self, mode: Mode, service: &str, port: Port) -> Result<Box<dyn Session>, NanError>;
}
/// One generation. Select retires all other candidates. Read returns up to BLOCK
/// bytes (empty means EOF). Complete writes only after OS send completion.
pub trait Session: Send + Sync {
    fn select(&self, peer: u64) -> Result<(), NanError>;
    fn read(&self, id: u64) -> Result<(), NanError>;
    fn write(&self, id: u64, data: &[u8]) -> Result<(), NanError>;
    fn stop(&self);
}

struct Events {
    key: u64,
    failure: OnceLock<NanError>,
    started: OnceLock<(Sender<()>, Receiver<()>)>,
    found: Sender<u64>,
    caps: Sender<NanCapabilities>,
    pairing: OnceLock<()>,
    paired: Sender<()>,
    path: Sender<()>,
    tcp: Sender<()>,
    pending: Mutex<Option<(u64, Sender<Vec<u8>>)>>,
    failed: Sender<()>,
}
/// Generation-specific callback sink. Late and duplicate completions are ignored.
#[derive(Clone)]
pub struct Port(Arc<Events>);
impl Port {
    pub fn generation(&self) -> u64 {
        self.0.key
    }
    pub fn capabilities(&self, caps: NanCapabilities) {
        let _ = self.0.caps.try_send(caps);
    }
    /// Declare a separate pairing step before reporting candidates.
    pub fn require_pairing(&self) {
        let _ = self.0.pairing.set(());
    }
    pub fn paired(&self) {
        let _ = self.0.paired.try_send(());
    }
    /// Call synchronously in Backend::start before requesting asynchronous
    /// registration. The public discovery future then waits for OS confirmation.
    pub fn defer_registration(&self) {
        self.0.started.get_or_init(|| bounded(1));
    }
    /// Confirm OS registration. This does not indicate a peer match or a path.
    pub fn registered(&self) {
        if let Some((tx, _)) = self.0.started.get() {
            let _ = tx.try_send(());
        }
    }
    pub fn discovered(&self, id: u64) {
        let _ = self.0.found.try_send(id);
    }
    /// Explicit assertion by the host of a protected, peer-specific NAN data path.
    pub fn verified_path(&self) {
        let _ = self.0.path.try_send(());
    }
    pub fn tcp_ready(&self) {
        let _ = self.0.tcp.try_send(());
    }
    pub fn complete(&self, id: u64, data: Vec<u8>) {
        let mut slot = self.0.pending.lock().unwrap();
        if slot.as_ref().is_some_and(|(op, _)| *op == id) {
            let (_, tx) = slot.take().unwrap();
            drop(slot);
            if data.len() > BLOCK {
                self.fail(NanError::TooLarge)
            } else {
                let _ = tx.try_send(data);
            }
        }
    }
    pub fn fail(&self, error: NanError) {
        if self.0.failure.set(error).is_ok() {
            self.0.failed.close();
            if let Some((tx, _)) = self.0.started.get() {
                tx.close();
            }
            self.0.caps.close();
            self.0.paired.close();
            self.0.path.close();
            self.0.tcp.close();
            let pending = self.0.pending.lock().unwrap().take();
            drop(pending);
        }
    }
    fn error(&self) -> NanError {
        self.0.failure.get().copied().unwrap_or(NanError::Closed)
    }
    fn check(&self) -> Result<(), NanError> {
        self.0.failure.get().copied().map_or(Ok(()), Err)
    }
}
const DISCOVERING: u8 = 0;
const SELECTED: u8 = 1;
const STOPPED: u8 = 2;
pub(crate) struct Lease {
    port: Port,
    session: Box<dyn Session>,
    state: AtomicU8,
    found: Receiver<u64>,
    caps: Receiver<NanCapabilities>,
    paired: Receiver<()>,
    path: Receiver<()>,
    tcp: Receiver<()>,
    pub service: String,
    pub start: Instant,
    window: Duration,
    pub metrics: Arc<Mutex<NanStats>>,
}
impl Lease {
    pub fn start(
        backend: &Arc<dyn Backend>,
        mode: Mode,
        cfg: Option<DiscoveryConfig>,
    ) -> Result<Arc<Self>, NanError> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        #[allow(deprecated)] // try_update is newer than Rust 1.88.
        let key = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| NanError::NoResources)?;
        let (found_tx, found) = bounded(32);
        let (caps_tx, caps) = bounded(1);
        let (path_tx, path) = bounded(1);
        let (tcp_tx, tcp) = bounded(1);
        let (failure, failed) = bounded(1);
        let (paired_tx, paired) = bounded(1);
        let port = Port(Arc::new(Events {
            key,
            failure: OnceLock::new(),
            started: OnceLock::new(),
            found: found_tx,
            caps: caps_tx,
            pairing: OnceLock::new(),
            paired: paired_tx,
            path: path_tx,
            tcp: tcp_tx,
            pending: Mutex::default(),
            failed: failure,
        }));
        let DiscoveryConfig { service, window } = cfg.unwrap_or_default();
        let start = Instant::now();
        let session = backend.start(mode, &service, port.clone())?;
        let lease = Arc::new(Self {
            port,
            session,
            state: AtomicU8::new(DISCOVERING),
            found,
            caps,
            path,
            tcp,
            paired,
            service,
            start,
            window,
            metrics: Arc::default(),
        });
        if mode != Mode::Probe {
            let weak = Arc::downgrade(&lease);
            std::thread::Builder::new()
                .name("nan-lease".into())
                .spawn(move || {
                    future::block_on(async {
                        // Expire an idle discovery even when nobody is polling next().
                        // A selected link keeps its failure watcher until shutdown.
                        let deadline = Delay::new(window.saturating_sub(start.elapsed()));
                        if future::or(
                            async {
                                deadline.await;
                                true
                            },
                            async {
                                let _ = failed.recv().await;
                                false
                            },
                        )
                        .await
                        {
                            if let Some(l) = weak.upgrade() {
                                l.cancel_discovery(NanError::Timeout(Phase::Discovery))
                            }
                            let _ = failed.recv().await;
                        }
                        if let Some(l) = weak.upgrade() {
                            l.stop(l.port.error())
                        }
                    })
                })
                .map_err(|_| NanError::NoResources)?;
        }
        Ok(lease)
    }
    async fn receive<T>(&self, rx: &Receiver<T>) -> Result<T, NanError> {
        let item = rx.recv().await.map_err(|_| self.port.error())?;
        self.port.check()?;
        Ok(item)
    }
    async fn discovery_event<T>(&self, rx: &Receiver<T>) -> Result<T, NanError> {
        if self.state.load(Ordering::Acquire) == DISCOVERING
            && self.port.check().is_ok()
            && let Ok(event) = self.receive(rx).await
            && self.state.load(Ordering::Acquire) == DISCOVERING
        {
            return Ok(event);
        }
        // Selection transfers the session to the link. Otherwise discovery
        // ends only after stop returns, even for a queued event or a late poll.
        self.port.0.found.closed().await;
        Err(self.cause().unwrap_or(NanError::StalePeer))
    }
    pub async fn registered(&self) -> Result<(), NanError> {
        if let Some((_, rx)) = self.port.0.started.get() {
            self.discovery_event(rx).await?;
        }
        Ok(())
    }
    pub async fn capabilities(&self) -> Result<NanCapabilities, NanError> {
        self.receive(&self.caps).await
    }
    pub async fn next(&self) -> Result<u64, NanError> {
        self.discovery_event(&self.found).await
    }
    pub fn select(&self, id: u64) -> Result<(), NanError> {
        if self.start.elapsed() >= self.window {
            self.cancel_discovery(NanError::StalePeer);
            return Err(NanError::StalePeer);
        }
        self.state
            .compare_exchange(DISCOVERING, SELECTED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| NanError::StalePeer)?;
        self.port.0.found.close();
        self.port
            .check()
            .and_then(|_| self.session.select(id))
            .inspect_err(|&e| self.stop(e))
    }
    pub async fn pair(&self, limit: Duration) -> Result<Duration, NanError> {
        if self.port.0.pairing.get().is_none() {
            return Ok(Duration::ZERO);
        }
        let start = Instant::now();
        timed(Phase::Pairing, limit, self.receive(&self.paired)).await?;
        Ok(start.elapsed())
    }
    pub async fn path(&self) -> Result<(), NanError> {
        self.receive(&self.path).await
    }
    pub async fn tcp(&self) -> Result<(), NanError> {
        self.receive(&self.tcp).await
    }
    pub fn cancel_discovery(&self, reason: NanError) {
        if self
            .state
            .compare_exchange(DISCOVERING, STOPPED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.shutdown(reason)
        }
    }
    pub fn stop(&self, reason: NanError) {
        if self.state.swap(STOPPED, Ordering::AcqRel) != STOPPED {
            self.shutdown(reason)
        }
    }
    fn shutdown(&self, reason: NanError) {
        self.port.fail(reason);
        self.session.stop();
        self.port.0.found.close();
    }
    pub fn cause(&self) -> Option<NanError> {
        self.port.0.failure.get().copied()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.stop(NanError::Closed)
    }
}
