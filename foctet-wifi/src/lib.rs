//! Experimental single-use temporary Wi-Fi links. Authorize both identities
//! independently. A network name or service match never authenticates a peer.
#![cfg(not(target_arch = "wasm32"))]
pub mod backend;
#[cfg(feature = "ble")]
pub mod ble;
pub mod bulk;
mod channel;
mod config;
mod offer;
pub mod profile;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
#[cfg(test)]
mod tests;

use backend::{Backend, Lease, Mode};
pub use channel::{PinnedWifiAuth, WifiChannel, WifiStats};
pub use config::*;
use foctet_core::AuthenticatedPeer;
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakeRateLimiter};
use futures_lite::future;
use futures_timer::Delay;
pub use offer::{JoinOffer, Request};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, WifiError>;
async fn timed<T>(phase: Phase, d: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    if d.is_zero() {
        return Err(WifiError::Timeout(phase));
    }
    future::or(
        async {
            Delay::new(d).await;
            Err(WifiError::Timeout(phase))
        },
        work,
    )
    .await
}
struct Adapter {
    backend: Arc<dyn Backend>,
    rate: HandshakeRateLimiter,
    concurrency: HandshakeConcurrencyLimiter,
}
#[derive(Clone)]
pub struct WifiAdapter(Arc<Adapter>);
impl WifiAdapter {
    pub fn new(backend: impl Backend) -> Self {
        Self(Arc::new(Adapter {
            backend: Arc::new(backend),
            rate: HandshakeRateLimiter::new(0.1, 2),
            concurrency: HandshakeConcurrencyLimiter::new(1),
        }))
    }
    pub async fn capabilities(&self) -> Result<WifiCapabilities> {
        let lease = Lease::start(self, Mode::Probe)?;
        timed(
            Phase::Probe,
            Duration::from_secs(5),
            lease.receive(&lease.caps),
        )
        .await
    }
    /// Call after explicit authorization. The listener is bound before this returns.
    pub async fn host(&self, cfg: HostConfig, auth: PinnedWifiAuth) -> Result<WifiListener> {
        cfg.link.check(cfg.method)?;
        if !(1..=120).contains(&cfg.lifetime_secs)
            || (cfg.custom_lohs && cfg.method != HostMethod::AndroidLohs)
            || cfg.ubuntu_5ghz_channel.is_some_and(|ch| {
                cfg.method != HostMethod::UbuntuAp
                    || cfg.link.band != BandRequest::Prefer5GHz
                    || !matches!(ch, 36..=64 | 100..=144 | 149..=177)
                    || ch % 4 != u8::from(ch >= 149)
            })
        {
            return Err(WifiError::Malformed);
        }
        let lease = Lease::start(self, Mode::Host(cfg))?;
        let link = timed(
            Phase::Preparing,
            Duration::from_secs(30),
            lease.receive(&lease.link),
        )
        .await?;
        link.check(cfg.method)?;
        lease.check_band(cfg.link.band)?;
        let issued = Instant::now();
        let deadline = issued + Duration::from_secs(cfg.lifetime_secs.into());
        lease.expire_at(deadline)?;
        Ok(WifiListener {
            adapter: self.clone(),
            lease,
            auth,
            cfg,
            link: Some(link),
            deadline,
            context: None,
        })
    }
    /// Consume a fresh invitation after sending its receipt over the same trusted channel.
    pub async fn join(
        &self,
        offer: JoinOffer,
        cfg: JoinConfig,
        auth: PinnedWifiAuth,
    ) -> Result<WifiChannel> {
        auth.check(&offer.binding)?;
        let deadline = offer.deadline;
        let context = offer.context;
        let lease = self.acquire(offer, cfg).await?;
        timed(
            Phase::Offering,
            deadline.saturating_duration_since(Instant::now()),
            channel::open(self, lease, true, auth, cfg, context),
        )
        .await
        .map_err(expiry)
    }
    async fn acquire(&self, offer: JoinOffer, cfg: JoinConfig) -> Result<Arc<Lease>> {
        let method = offer.context.method;
        cfg.check(method)?;
        let remaining = offer.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WifiError::Expired);
        }
        let lease = Lease::start(self, Mode::Join(method, cfg, offer.link))?;
        lease.expire_at(offer.deadline)?;
        timed(Phase::Offering, remaining, async {
            timed(
                Phase::Consent,
                Duration::from_secs(60),
                lease.receive(&lease.consent),
            )
            .await?;
            timed(
                Phase::Joining,
                Duration::from_secs(30),
                lease.receive(&lease.path),
            )
            .await?;
            lease.check_band(cfg.band)?;
            timed(
                Phase::Tcp,
                Duration::from_secs(10),
                lease.receive(&lease.tcp),
            )
            .await?;
            Ok(lease)
        })
        .await
        .map_err(expiry)
    }
}
fn expiry(e: WifiError) -> WifiError {
    if e == WifiError::Timeout(Phase::Offering) {
        WifiError::Expired
    } else {
        e
    }
}
pub struct WifiListener {
    adapter: WifiAdapter,
    lease: Arc<Lease>,
    auth: PinnedWifiAuth,
    cfg: HostConfig,
    link: Option<backend::Link>,
    deadline: Instant,
    context: Option<profile::Context>,
}
impl WifiListener {
    /// The caller guarantees an authenticated, confidential, replay-protected
    /// provisioning channel. Supply its live peer, never a discovery hint.
    pub fn take_offer(
        &mut self,
        peer: AuthenticatedPeer,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.lease.check()?;
        if Instant::now() >= self.deadline {
            return Err(WifiError::Expired);
        }
        self.auth.verify(peer)?;
        let id = profile::request(request, &self.auth.protocol, self.cfg.method)?;
        let context = profile::Context {
            request: id,
            attempt: profile::random()?,
            method: self.cfg.method,
        };
        let link = self.link.take().ok_or(WifiError::Closed)?;
        let bytes = profile::offer(context, &self.auth.protocol, self.cfg.lifetime_secs, &link);
        self.context = Some(context);
        Ok(bytes)
    }
    /// A receipt commits this listener to exactly one candidate and one attempt.
    pub async fn accept(self, peer: AuthenticatedPeer, receipt: &[u8]) -> Result<WifiChannel> {
        self.auth.verify(peer)?;
        let context = self.context.ok_or(WifiError::InvalidOffer)?;
        if receipt != context.receipt().as_slice() {
            return Err(WifiError::InvalidOffer);
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        timed(Phase::Offering, remaining, async {
            self.lease.receive(&self.lease.tcp).await?;
            channel::open(
                &self.adapter,
                self.lease,
                false,
                self.auth,
                self.cfg.link,
                context,
            )
            .await
        })
        .await
        .map_err(expiry)
    }
    pub async fn close(self) -> Result<()> {
        self.lease.stop(WifiError::Closed);
        self.lease.cleanup().await
    }
}
