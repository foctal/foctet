//! Experimental authenticated BLE message channels. Discovery is untrusted.
//! Use explicit application turns. Dropping a pending secure operation closes the link.
#![cfg(not(target_arch = "wasm32"))]

pub mod backend;
mod channel;
mod link;
mod metrics;
pub mod profile;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
mod transport;

use backend::{Backend, Device, Driver, Mode};
pub use channel::{BleChannel, PinnedBleAuth};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakeRateLimiter};
use futures_lite::future;
use futures_timer::Delay;
pub use metrics::{GattStats, OperationStats};
pub use profile::Limits;
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
pub use transport::LinkStats;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    Discovery,
    Setup,
    Authentication,
    Progress,
    Message,
    Idle,
    Rotation,
    Close,
}

/// Redacted failures. No native error strings, addresses or wire data are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BleError {
    #[error("Bluetooth permission denied")]
    Permission,
    #[error("Bluetooth radio unavailable")]
    RadioUnavailable,
    #[error("no complementary BLE role")]
    NoComplementaryRole,
    #[error("per-request peer isolation unavailable")]
    PeerIsolation,
    #[error("unsupported BLE profile or configuration")]
    UnsupportedProfile,
    #[error("BLE admission limit reached")]
    Admission,
    #[error("BLE timeout during {0:?}")]
    Timeout(Phase),
    #[error("peer or message authentication failed")]
    Authentication,
    #[error("payload exceeds negotiated limit")]
    TooLarge,
    #[error("invalid BLE fragment or state")]
    InvalidFragment,
    #[error("stale BLE connection")]
    StaleConnection,
    #[error("BLE transport failed")]
    Transport,
    #[error("BLE operation cancelled")]
    Cancelled,
    /// The link ended without completing the encrypted close exchange.
    #[error("BLE link disconnected unexpectedly")]
    Disconnected,
    #[error("BLE channel closed")]
    Closed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Support {
    Available,
    Unavailable(BleError),
    #[default]
    Unknown,
}

impl Support {
    fn check(self) -> Result<(), BleError> {
        if let Self::Unavailable(e) = self {
            Err(e)
        } else {
            Ok(())
        }
    }
}

/// Unknown roles require a successful trial before use.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct BleCapabilities {
    pub radio: Support,
    pub permission: Support,
    pub scan: Support,
    pub advertise: Support,
    pub gatt_client: Support,
    pub gatt_server: Support,
    pub peer_isolation: Support,
    pub limits: Limits,
}

impl BleCapabilities {
    fn check(&self, mode: Mode) -> Result<(), BleError> {
        self.permission.check()?;
        self.radio.check()?;
        match mode {
            Mode::Probe => Ok(()),
            Mode::Scan => self.scan.check(),
            Mode::Connect(_) => self.gatt_client.check(),
            Mode::Publish => {
                self.advertise.check()?;
                self.gatt_server.check()?;
                if self.peer_isolation != Support::Available {
                    return Err(BleError::PeerIsolation);
                }
                Ok(())
            }
        }
    }
}

/// Connection policy. By default negotiate up to the backend's proven
/// single-operation limits. Unknown capabilities remain at 20 bytes.
#[derive(Clone, Copy)]
pub struct BleConfig {
    limits: Limits,
}

impl Default for BleConfig {
    fn default() -> Self {
        Self {
            limits: Limits::MAXIMUM,
        }
    }
}

impl BleConfig {
    /// Cap each direction independently. Use `Limits::default()` to force 20 bytes.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
}

/// Explicit discovery window, at most thirty seconds.
#[derive(Clone, Copy)]
pub struct ScanConfig(Duration);
impl Default for ScanConfig {
    fn default() -> Self {
        Self(Duration::from_secs(30))
    }
}
impl ScanConfig {
    pub fn new(duration: Duration) -> Result<Self, BleError> {
        if duration.is_zero() || duration > Self::default().0 {
            return Err(BleError::UnsupportedProfile);
        }
        Ok(Self(duration))
    }
}
/// The publication window applies until reservation.
pub type ListenConfig = ScanConfig;

async fn timed<T>(
    phase: Phase,
    seconds: u64,
    task: impl Future<Output = Result<T, BleError>>,
) -> Result<T, BleError> {
    future::or(
        async {
            Delay::new(Duration::from_secs(seconds)).await;
            Err(BleError::Timeout(phase))
        },
        task,
    )
    .await
}

struct Adapter {
    backend: Arc<dyn Backend>,
    rate: HandshakeRateLimiter,
    concurrency: HandshakeConcurrencyLimiter,
    listener: HandshakeConcurrencyLimiter,
}

/// Clones share listener and handshake admission.
#[derive(Clone)]
pub struct BleAdapter(Arc<Adapter>);
impl BleAdapter {
    pub fn new(backend: impl Backend) -> Self {
        Self(Arc::new(Adapter {
            backend: Arc::new(backend),
            rate: HandshakeRateLimiter::new(0.1, 2),
            concurrency: HandshakeConcurrencyLimiter::new(1),
            listener: HandshakeConcurrencyLimiter::new(1),
        }))
    }
    pub async fn capabilities(&self) -> Result<BleCapabilities, BleError> {
        Driver::start(self.0.backend.clone(), Mode::Probe)?
            .capabilities()
            .await
    }
    async fn start(&self, mode: Mode) -> Result<(Driver, Limits), BleError> {
        let driver = Driver::start(self.0.backend.clone(), mode)?;
        let caps = driver.capabilities().await?;
        caps.check(mode)?;
        Ok((driver, caps.limits))
    }
    pub async fn scan(&self, config: ScanConfig) -> Result<BleScan, BleError> {
        let (driver, _) = self.start(Mode::Scan).await?;
        let window = driver.window(config.0)?;
        Ok(BleScan {
            driver,
            window,
            owner: Arc::downgrade(&self.0),
            seen: Vec::new(),
        })
    }
    pub async fn listen(&self, config: ListenConfig) -> Result<BleListener, BleError> {
        let permit = self.0.listener.acquire().map_err(|_| BleError::Admission)?;
        let mut listener = BleListener {
            adapter: self.clone(),
            pending: None,
            active: None,
            config,
            slot: HandshakeConcurrencyLimiter::new(1),
            permit: Arc::new(permit),
        };
        listener.pending = Some(listener.publish().await?);
        Ok(listener)
    }
    /// Consumes the hint and stops that scan before opening the connection.
    pub async fn connect(
        &self,
        peer: BlePeerHint,
        auth: PinnedBleAuth,
        config: BleConfig,
    ) -> Result<BleChannel, BleError> {
        if !peer.owner.ptr_eq(&Arc::downgrade(&self.0)) || !peer.window.stop() {
            return Err(BleError::StaleConnection);
        }
        let transport = timed(Phase::Setup, 10, async {
            // Closing the scan queue only requests cancellation. Wait until
            // the OS registration has been released before reusing the radio.
            let _ = peer.retired.recv().await;
            let (driver, limits) = self.start(Mode::Connect(peer.device)).await?;
            transport::start(driver, limits.intersect(config.limits), None).await
        })
        .await?;
        self.authenticate(transport, auth, true).await
    }
    async fn authenticate(
        &self,
        transport: transport::BleMessageTransport,
        auth: PinnedBleAuth,
        initiator: bool,
    ) -> Result<BleChannel, BleError> {
        let _permit = self
            .0
            .concurrency
            .acquire()
            .map_err(|_| BleError::Admission)?;
        self.0.rate.admit().map_err(|_| BleError::Admission)?;
        timed(
            Phase::Authentication,
            30,
            channel::open(transport, auth, initiator),
        )
        .await
    }
}

/// A scan-local routing hint. The address is intentionally opaque.
pub struct BlePeerHint {
    owner: Weak<Adapter>,
    retired: async_channel::Receiver<()>,
    device: Device,
    window: backend::Window,
    rssi: i16,
}
impl BlePeerHint {
    pub fn rssi(&self) -> i16 {
        self.rssi
    }
}

pub struct BleScan {
    driver: Driver,
    owner: Weak<Adapter>,
    window: backend::Window,
    seen: Vec<Device>,
}
impl Drop for BleScan {
    fn drop(&mut self) {
        self.window.stop();
    }
}
impl BleScan {
    pub async fn next(&mut self) -> Result<Option<BlePeerHint>, BleError> {
        while !self.window.discovery_ended() && self.seen.len() < 32 {
            let result = future::or(
                async { Err(self.driver.failure.recv().await.unwrap_or(BleError::Closed)) },
                async {
                    self.driver
                        .found
                        .recv()
                        .await
                        .map_err(|_| self.driver.error())
                },
            )
            .await;
            if self.window.discovery_ended() {
                return Ok(None);
            }
            let (device, rssi) = result.inspect_err(|_| {
                self.window.stop();
            })?;
            if !self.seen.contains(&device) {
                self.seen.push(device);
                return Ok(Some(BlePeerHint {
                    owner: self.owner.clone(),
                    retired: self.driver.retired.clone(),
                    window: self.window.clone(),
                    device,
                    rssi,
                }));
            }
        }
        Ok(None)
    }
    pub fn cancel(self) {}
}

/// One reserved connection. Publication is transferred to the channel on success.
/// A subsequent accept starts a fresh publication after that channel retires.
pub struct BleListener {
    adapter: BleAdapter,
    config: ListenConfig,
    pending: Option<(Driver, Limits, backend::Window)>,
    active: Option<async_channel::Sender<()>>,
    slot: HandshakeConcurrencyLimiter,
    permit: Arc<foctet_transport::HandshakePermit>,
}
impl BleListener {
    async fn publish(&self) -> Result<(Driver, Limits, backend::Window), BleError> {
        let slot = self.slot.acquire().map_err(|_| BleError::Admission)?;
        let driver = Driver::start_with_lease(
            self.adapter.0.backend.clone(),
            Mode::Publish,
            (slot, self.permit.clone()),
        )?;
        let caps = driver.capabilities().await?;
        caps.check(Mode::Publish)?;
        let window = driver.window(self.config.0)?;
        Ok((driver, caps.limits, window))
    }

    pub async fn accept(
        &mut self,
        auth: PinnedBleAuth,
        config: BleConfig,
    ) -> Result<BleChannel, BleError> {
        let (driver, limits, window) = match self.pending.take() {
            Some(pending) => pending,
            None => self.publish().await?,
        };
        let transport =
            transport::start(driver, limits.intersect(config.limits), Some(window)).await?;
        self.active = Some(transport.shutdown_handle());
        self.adapter.authenticate(transport, auth, false).await
    }
    /// Revoke any active connection and stop publication. For orderly shutdown
    /// first await the channel's encrypted close exchange.
    pub fn close(self) {
        if let Some(stop) = self.active {
            stop.close();
        }
    }
}

#[cfg(test)]
mod tests;
