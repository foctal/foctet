//! Trusted host integration. Scope sockets and observe path changes throughout
//! a lease. Dispatch commands without blocking. Cancel all resources on stop.
use super::*;
use async_channel::{Receiver, Sender, bounded};
use std::{
    net::IpAddr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};
mod io;
pub(crate) use io::WifiIo;
#[cfg(any(
    test,
    feature = "test-util",
    all(feature = "native", any(target_os = "linux", windows))
))]
pub(crate) mod desktop;
#[cfg(all(
    feature = "native",
    any(target_os = "android", target_vendor = "apple")
))]
mod mobile;
#[cfg(feature = "native")]
impl WifiAdapter {
    pub fn native() -> Result<Self> {
        #[cfg(any(target_os = "android", target_vendor = "apple"))]
        {
            Ok(Self::new(mobile::Native))
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            Ok(Self::new(desktop::Native))
        }
        #[cfg(not(any(
            target_os = "android",
            target_vendor = "apple",
            target_os = "linux",
            windows
        )))]
        {
            Err(WifiError::Unsupported)
        }
    }
}
pub const BLOCK: usize = 65536;
pub enum Endpoint {
    Address(IpAddr, u16),
    Service(String),
}
/// Private to the trusted host boundary. Never log or persist.
pub struct Link {
    pub ssid: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub endpoint: Endpoint,
}
impl Link {
    pub(crate) fn check(&self, method: HostMethod) -> Result<()> {
        let valid = match &self.endpoint {
            Endpoint::Service(name) => {
                method == HostMethod::ApplePeer
                    && self.ssid.is_empty()
                    && self.password.is_empty()
                    && name.len() == 32
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }
            Endpoint::Address(ip, port) => {
                method != HostMethod::ApplePeer
                    && *port != 0
                    && (1..=32).contains(&self.ssid.len())
                    && !self.ssid.contains('\0')
                    && (8..=63).contains(&self.password.len())
                    && profile::protocol(&self.password)
                    && match ip {
                        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
                        IpAddr::V6(v) => v.is_unicast_link_local() || v.is_unique_local(),
                    }
            }
        };
        if valid {
            Ok(())
        } else {
            Err(WifiError::InvalidOffer)
        }
    }
}
pub enum Mode {
    Probe,
    Host(HostConfig),
    Join(HostMethod, JoinConfig, Link),
}
pub trait Backend: Send + Sync + 'static {
    fn start(&self, mode: Mode, port: Port) -> Result<Box<dyn Session>>;
}
pub trait Session: Send + Sync {
    fn read(&self, id: u64) -> Result<()>;
    /// Complete only after all bytes are written.
    fn write(&self, id: u64, data: &[u8]) -> Result<()>;
    fn stop(&self) -> Result<()>;
    /// Return a completion signal for asynchronous teardown. Synchronous
    /// backends use the default after releasing resources in stop.
    fn stopped(&self) -> Option<Receiver<Result<()>>> {
        None
    }
}
struct Events {
    key: u64,
    failure: OnceLock<WifiError>,
    caps: Sender<WifiCapabilities>,
    link: Sender<Link>,
    consent: Sender<()>,
    path: Sender<()>,
    tcp: Sender<()>,
    failed: Sender<()>,
    pending: Mutex<Option<(u64, Sender<Vec<u8>>)>>,
    metrics: Arc<Mutex<WifiStats>>,
    start: Instant,
}
#[derive(Clone)]
pub struct Port(Arc<Events>);
impl Port {
    pub fn generation(&self) -> u64 {
        self.0.key
    }
    pub fn capabilities(&self, caps: WifiCapabilities) {
        let _ = self.0.caps.try_send(caps);
    }
    pub fn bound(&self, link: Link, band: Option<Band>) {
        self.verified_path(band);
        let _ = self.0.link.try_send(link);
    }
    pub fn consent(&self) {
        self.0.metrics.lock().unwrap().consent = self.0.start.elapsed();
        let _ = self.0.consent.try_send(());
    }
    pub fn verified_path(&self, band: Option<Band>) {
        let mut m = self.0.metrics.lock().unwrap();
        m.observed_band = band;
        m.addressing = self.0.start.elapsed().saturating_sub(m.consent);
        drop(m);
        let _ = self.0.path.try_send(());
    }
    pub fn path_evidence(&self, evidence: PathEvidence) {
        self.0.metrics.lock().unwrap().path_evidence = evidence;
    }
    pub fn tcp_ready(&self) {
        let mut m = self.0.metrics.lock().unwrap();
        m.tcp = self
            .0
            .start
            .elapsed()
            .saturating_sub(m.consent + m.addressing);
        drop(m);
        let _ = self.0.tcp.try_send(());
    }
    pub fn complete(&self, id: u64, data: Vec<u8>) {
        let mut slot = self.0.pending.lock().unwrap();
        if slot.as_ref().is_some_and(|(op, _)| *op == id) {
            let (_, tx) = slot.take().unwrap();
            drop(slot);
            if data.len() > BLOCK {
                self.fail(WifiError::TooLarge)
            } else {
                let _ = tx.try_send(data);
            }
        }
    }
    pub fn fail(&self, error: WifiError) {
        if self.0.failure.set(error).is_ok() {
            self.0.failed.close();
            self.0.link.close();
            self.0.caps.close();
            self.0.consent.close();
            self.0.path.close();
            self.0.tcp.close();
            let pending = self.0.pending.lock().unwrap().take();
            drop(pending);
        }
    }
    fn error(&self) -> WifiError {
        self.0.failure.get().copied().unwrap_or(WifiError::Closed)
    }
    fn check(&self) -> Result<()> {
        self.0.failure.get().copied().map_or(Ok(()), Err)
    }
}
pub(crate) struct Lease {
    port: Port,
    session: Box<dyn Session>,
    state: AtomicU8,
    expiry: Sender<Instant>,
    pub caps: Receiver<WifiCapabilities>,
    pub link: Receiver<Link>,
    pub consent: Receiver<()>,
    pub path: Receiver<()>,
    pub tcp: Receiver<()>,
    pub metrics: Arc<Mutex<WifiStats>>,
}
impl Lease {
    pub fn start(adapter: &WifiAdapter, mode: Mode) -> Result<Arc<Self>> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        #[allow(deprecated)] // try_update is newer than the workspace MSRV.
        let key = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| WifiError::Busy)?;
        let (ctx, caps) = bounded(1);
        let (ltx, link) = bounded(1);
        let (atx, consent) = bounded(1);
        let (ptx, path) = bounded(1);
        let (ttx, tcp) = bounded(1);
        let (ftx, failed) = bounded(1);
        let (expiry, deadline) = bounded::<Instant>(1);
        let mut stats = WifiStats::default();
        match &mode {
            Mode::Host(c) => {
                stats.method = Some(c.method);
                stats.requested_band = c.link.band
            }
            Mode::Join(m, c, _) => {
                stats.method = Some(*m);
                stats.requested_band = c.band
            }
            Mode::Probe => {}
        }
        let metrics = Arc::new(Mutex::new(stats));
        let port = Port(Arc::new(Events {
            key,
            failure: OnceLock::new(),
            caps: ctx,
            link: ltx,
            consent: atx,
            path: ptx,
            tcp: ttx,
            failed: ftx,
            pending: Mutex::default(),
            metrics: metrics.clone(),
            start: Instant::now(),
        }));
        let session = adapter.0.backend.start(mode, port.clone())?;
        let lease = Arc::new(Self {
            port,
            session,
            state: AtomicU8::new(0),
            expiry,
            caps,
            link,
            consent,
            path,
            tcp,
            metrics,
        });
        let weak = Arc::downgrade(&lease);
        std::thread::Builder::new()
            .spawn(move || {
                // A single watcher per lease. Closing the lease wakes it even
                // when an invitation has most of its lifetime remaining.
                let expired = future::block_on(future::or(
                    async {
                        let _ = failed.recv().await;
                        false
                    },
                    async {
                        if let Ok(end) = deadline.recv().await {
                            Delay::new(end.saturating_duration_since(Instant::now())).await;
                            true
                        } else {
                            false
                        }
                    },
                ));
                if expired {
                    if let Some(l) = weak.upgrade()
                        && l.state
                            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        l.shutdown(WifiError::Expired)
                    }
                    let _ = failed.recv_blocking();
                }
                if let Some(l) = weak.upgrade() {
                    l.stop(l.port.error())
                }
            })
            .map_err(|_| WifiError::Busy)?;
        Ok(lease)
    }
    pub fn expire_at(self: &Arc<Self>, deadline: Instant) -> Result<()> {
        self.expiry
            .try_send(deadline)
            .map_err(|_| self.port.error())
    }
    pub fn opened(&self) -> Result<()> {
        self.state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| self.port.error())?;
        self.check()
    }
    pub fn check_band(&self, band: BandRequest) -> Result<()> {
        if band == BandRequest::Require5GHz
            && self.metrics.lock().unwrap().observed_band != Some(Band::Ghz5)
        {
            return Err(WifiError::PathUnverifiable);
        }
        Ok(())
    }
    pub async fn receive<T>(&self, rx: &Receiver<T>) -> Result<T> {
        let data = rx.recv().await.map_err(|_| self.port.error())?;
        self.check()?;
        Ok(data)
    }
    pub fn cause(&self) -> Option<WifiError> {
        self.port.0.failure.get().copied()
    }
    pub fn check(&self) -> Result<()> {
        self.port.check()
    }
    pub fn stop(&self, e: WifiError) {
        if self.state.swap(2, Ordering::AcqRel) != 2 {
            self.shutdown(e)
        }
    }
    fn shutdown(&self, e: WifiError) {
        self.port.fail(e);
        let failed = self.session.stop().is_err();
        self.metrics.lock().unwrap().cleanup_failed = failed;
    }
    pub async fn cleanup(&self) -> Result<()> {
        if let Some(rx) = self.session.stopped() {
            let result = timed(Phase::Close, Duration::from_secs(5), async {
                rx.recv().await.map_err(|_| WifiError::Cleanup)?
            })
            .await;
            if result.is_err() {
                self.metrics.lock().unwrap().cleanup_failed = true;
            }
        }
        if self.metrics.lock().unwrap().cleanup_failed {
            Err(WifiError::Cleanup)
        } else {
            Ok(())
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.stop(WifiError::Closed)
    }
}
