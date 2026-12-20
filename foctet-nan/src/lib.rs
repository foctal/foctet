//! Experimental pinned Wi-Fi Aware streams. Discovery hints are untrusted.
//! Use bounded turns. Cancelling a pending secure operation retires the channel.
//!
//! ```no_run
//! use foctet_nan::{NanAdapter, NanChannel, NanError, PinnedNanAuth};
//! async fn connect(adapter: &NanAdapter, pins: PinnedNanAuth) -> Result<NanChannel, NanError> {
//!     let mut scan = adapter.subscribe(Default::default()).await?;
//!     let peer = scan.next().await?.ok_or(NanError::StalePeer)?;
//!     adapter.connect(peer, pins, Default::default()).await
//! }
//! ```
#![cfg(not(target_arch = "wasm32"))]

pub mod backend;
mod channel;
pub mod profile;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
#[cfg(test)]
mod tests;

use backend::{Backend, Lease, Mode};
pub use channel::{NanChannel, NanStats, PinnedNanAuth};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakeRateLimiter};
use futures_lite::future;
use futures_timer::Delay;
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    Probe,
    Discovery,
    Pairing,
    DataPath,
    Tcp,
    Authentication,
    Confirmation,
    Progress,
    Close,
}

/// Redacted failures. Native error strings and discovery metadata are never attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NanError {
    #[error("unsupported NAN integration")]
    Unsupported,
    #[error("native bridge unavailable")]
    BridgeUnavailable,
    #[error("missing Wi-Fi Aware capability")]
    MissingCapability,
    #[error("permission denied")]
    Permission,
    #[error("radio or required system service unavailable")]
    RadioUnavailable,
    #[error("no free NAN resources")]
    NoResources,
    #[error("pairing or one-time credential required")]
    PairingRequired,
    #[error("pairing denied")]
    PairingDenied,
    #[error("incompatible pairing or link protection during {0:?}")]
    Incompatible(Phase),
    #[error("missing entitlement")]
    Entitlement,
    #[error("undeclared service")]
    UndeclaredService,
    #[error("service mismatch")]
    ServiceMismatch,
    #[error("expired or foreign peer selection")]
    StalePeer,
    #[error("protected NAN path unavailable")]
    PathUnavailable,
    #[error("NAN path lost")]
    PathLost,
    #[error("handshake admission denied")]
    Admission,
    #[error("timeout during {0:?}")]
    Timeout(Phase),
    #[error("peer authentication failed")]
    Authentication,
    #[error("application profile mismatch")]
    ProtocolMismatch,
    #[error("invalid profile or configuration")]
    Malformed,
    #[error("size limit exceeded")]
    TooLarge,
    #[error("cancelled")]
    Cancelled,
    #[error("transport I/O failure")]
    Io,
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("channel closed")]
    Closed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Support {
    Available,
    Unsupported,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NanCapabilities {
    pub publish: Support,
    pub subscribe: Support,
    pub pairing: Support,
    pub protected_tcp: Support,
    pub psk: Support,
    pub system_paired_path: Support,
    pub unavailable: Option<NanError>,
}
impl NanCapabilities {
    pub fn new(
        publish: Support,
        subscribe: Support,
        pairing: Support,
        psk: Support,
        system_paired_path: Support,
        protected_tcp: Support,
    ) -> Self {
        Self {
            publish,
            subscribe,
            pairing,
            psk,
            system_paired_path,
            protected_tcp,
            unavailable: None,
        }
    }
}

#[derive(Clone)]
pub struct DiscoveryConfig {
    service: String,
    window: Duration,
}
pub type PublishConfig = DiscoveryConfig;
pub type SubscribeConfig = DiscoveryConfig;
impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            service: profile::SERVICE.into(),
            window: Duration::from_secs(30),
        }
    }
}
impl DiscoveryConfig {
    pub fn new(service: &str, window: Duration) -> Result<Self, NanError> {
        if !profile::valid_service(service) || window.is_zero() || window > Duration::from_secs(120)
        {
            return Err(NanError::Malformed);
        }
        Ok(Self {
            service: service.into(),
            window,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NanConfig {
    pub max_payload: usize,
    pub pairing: Duration,
    pub data_path: Duration,
    pub tcp: Duration,
    pub authentication: Duration,
    pub confirmation: Duration,
    pub progress: Duration,
    pub close: Duration,
}
impl Default for NanConfig {
    fn default() -> Self {
        let s = Duration::from_secs;
        Self {
            max_payload: profile::MAX,
            pairing: s(120),
            data_path: s(30),
            tcp: s(10),
            authentication: s(10),
            confirmation: s(5),
            progress: s(30),
            close: s(2),
        }
    }
}
impl NanConfig {
    fn check(self) -> Result<(), NanError> {
        if !profile::RANGE.contains(&self.max_payload)
            || [
                self.pairing,
                self.data_path,
                self.tcp,
                self.authentication,
                self.confirmation,
                self.progress,
                self.close,
            ]
            .iter()
            .any(|d| d.is_zero() || *d > Duration::from_secs(300))
        {
            return Err(NanError::Malformed);
        }
        Ok(())
    }
}
async fn timed<T>(
    phase: Phase,
    d: Duration,
    f: impl Future<Output = Result<T, NanError>>,
) -> Result<T, NanError> {
    future::or(
        async {
            Delay::new(d).await;
            Err(NanError::Timeout(phase))
        },
        f,
    )
    .await
}

struct Adapter {
    backend: Arc<dyn Backend>,
    rate: HandshakeRateLimiter,
    concurrency: HandshakeConcurrencyLimiter,
}
/// Clones share handshake limits and backend identity.
#[derive(Clone)]
pub struct NanAdapter(Arc<Adapter>);
impl NanAdapter {
    pub fn new(backend: impl Backend) -> Self {
        Self(Arc::new(Adapter {
            backend: Arc::new(backend),
            rate: HandshakeRateLimiter::new(1., 4),
            concurrency: HandshakeConcurrencyLimiter::new(2),
        }))
    }
    pub async fn capabilities(&self) -> Result<NanCapabilities, NanError> {
        let lease = Lease::start(&self.0.backend, Mode::Probe, None)?;
        timed(Phase::Probe, Duration::from_secs(5), lease.capabilities()).await
    }
    pub async fn subscribe(&self, cfg: SubscribeConfig) -> Result<NanSubscription, NanError> {
        let lease = Lease::start(&self.0.backend, Mode::Subscribe, Some(cfg))?;
        lease.registered().await?;
        Ok(NanSubscription {
            owner: Arc::downgrade(&self.0),
            lease,
            seen: Vec::new(),
        })
    }
    pub async fn publish(&self, cfg: PublishConfig) -> Result<NanListener, NanError> {
        let lease = Lease::start(&self.0.backend, Mode::Publish, Some(cfg))?;
        lease.registered().await?;
        Ok(NanListener {
            adapter: self.clone(),
            lease: Some(lease),
            active: None,
        })
    }
    pub async fn connect(
        &self,
        hint: NanPeerHint,
        auth: PinnedNanAuth,
        cfg: NanConfig,
    ) -> Result<NanChannel, NanError> {
        if !hint.owner.ptr_eq(&Arc::downgrade(&self.0)) {
            return Err(NanError::StalePeer);
        }
        cfg.check()?;
        let lease = hint.lease.upgrade().ok_or(NanError::StalePeer)?;
        lease.select(hint.id)?;
        channel::open(self, lease, true, auth, cfg).await
    }
}
/// Single-use routing token. Keep the subscription alive until selection.
pub struct NanPeerHint {
    owner: Weak<Adapter>,
    lease: Weak<Lease>,
    id: u64,
}
pub struct NanSubscription {
    owner: Weak<Adapter>,
    lease: Arc<Lease>,
    seen: Vec<u64>,
}
impl Drop for NanSubscription {
    fn drop(&mut self) {
        self.lease.cancel_discovery(NanError::Cancelled)
    }
}
impl NanSubscription {
    pub async fn next(&mut self) -> Result<Option<NanPeerHint>, NanError> {
        while self.seen.len() < 32 {
            let id = match self.lease.next().await {
                Err(NanError::Timeout(Phase::Discovery) | NanError::StalePeer) => return Ok(None),
                result => result?,
            };
            if !self.seen.contains(&id) {
                self.seen.push(id);
                return Ok(Some(NanPeerHint {
                    owner: self.owner.clone(),
                    lease: Arc::downgrade(&self.lease),
                    id,
                }));
            }
        }
        Ok(None)
    }
    pub fn cancel(self) {}
}
/// One publication per trial. Drop preserves an accepted link. Explicit close revokes it.
pub struct NanListener {
    adapter: NanAdapter,
    lease: Option<Arc<Lease>>,
    active: Option<Weak<Lease>>,
}
impl NanListener {
    pub async fn accept(
        &mut self,
        auth: PinnedNanAuth,
        cfg: NanConfig,
    ) -> Result<NanChannel, NanError> {
        cfg.check()?;
        let lease = self.lease.take().ok_or(NanError::Closed)?;
        let id = lease.next().await?;
        lease.select(id)?;
        self.active = Some(Arc::downgrade(&lease));
        channel::open(&self.adapter, lease, false, auth, cfg).await
    }
    pub fn close(self) {
        if let Some(link) = self.active.and_then(|l| l.upgrade()) {
            link.stop(NanError::Cancelled)
        }
    }
}
