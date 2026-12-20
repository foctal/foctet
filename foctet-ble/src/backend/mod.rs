//! Host integration boundary. Each invocation owns a fresh generation of queues.
//! Keep native handles on the driver thread or its serial delegate queue.

use crate::*;
use async_channel::{Receiver, Sender, bounded};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(all(feature = "native", target_os = "android"))]
pub mod android;
#[cfg(all(feature = "native", target_vendor = "apple"))]
mod apple;
#[cfg(all(
    feature = "native",
    any(target_vendor = "apple", target_os = "android")
))]
mod callbacks;
#[cfg(all(feature = "native", target_os = "linux"))]
mod linux;
#[cfg(all(feature = "native", windows))]
mod windows;

/// An opaque native lookup token. Never use this as a peer identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Device(pub [u8; 16]);

#[derive(Clone, Copy)]
pub enum Mode {
    Probe,
    Scan,
    Publish,
    Connect(Device),
}

/// Implement this on a host with its own BLE lifecycle. Return promptly on
/// cancellation, releasing all native resources and callback registrations.
pub trait Backend: Send + Sync + 'static {
    /// Runs on a dedicated thread. Report readiness once, then service the port.
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError>;
}

/// Exactly one uncached read or one offset-zero write with response.
pub enum Operation {
    Read,
    Write(Vec<u8>),
}

type Reply = Sender<Result<Vec<u8>, BleError>>;

/// A single-use operation capability. Late completion cannot satisfy a new request.
pub struct Command {
    id: u64,
    op: Operation,
    reply: Reply,
    started: Instant,
    metrics: Arc<Mutex<GattStats>>,
}

impl Command {
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn operation(&self) -> &Operation {
        &self.op
    }
    /// Supply an empty value on a successful acknowledged write.
    pub fn complete(self, value: Result<Vec<u8>, BleError>) {
        let value = value.and_then(|v| {
            if v.len() <= 244 {
                Ok(v)
            } else {
                Err(BleError::InvalidFragment)
            }
        });
        if let Ok(response) = &value
            && !self.reply.is_closed()
        {
            let elapsed = self.started.elapsed();
            self.metrics
                .lock()
                .unwrap()
                .record(&self.op, response, elapsed);
        }
        let _ = self.reply.try_send(value);
    }
}

/// Owned callbacks for one generation. Clones must never be reused after stop.
#[derive(Clone)]
pub struct Port {
    generation: u64,
    ready: Sender<BleCapabilities>,
    found: Sender<(Device, i16)>,
    requests: Sender<Request>,
    commands: Receiver<Command>,
    failure: Sender<BleError>,
    reserved: Receiver<()>,
    owner: Arc<OnceLock<Device>>,
    selected: Arc<OnceLock<Limits>>,
}

pub(crate) struct Request {
    pub device: Device,
    pub op: Operation,
    pub reply: Reply,
    pub limits: Limits,
}

impl Port {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn ready(&self, caps: BleCapabilities) -> Result<(), BleError> {
        self.ready.try_send(caps).map_err(|_| BleError::Cancelled)
    }
    pub fn discovered(&self, device: Device, rssi: i16) {
        // Discovery is best effort. Reserved ATT events use a separate queue.
        let _ = self.found.try_send((device, rssi));
    }
    pub fn fail(&self, error: BleError) {
        let _ = self.failure.try_send(error);
        // Keep the first error buffered, but wake all native stop waiters
        // even if the application is not currently polling the channel.
        self.failure.close();
        self.commands.close();
    }
    /// OPEN reserved a requester. Stop advertising where the host allows it
    /// without withdrawing the dynamic service. Reject all other requesters.
    pub async fn reserved(&self) -> Option<Device> {
        let _ = self.reserved.recv().await;
        self.owner.get().copied()
    }
    pub async fn stopped(&self) {
        self.failure.closed().await
    }
    pub async fn next(&self) -> Option<Command> {
        let command = self.commands.recv().await.ok()?;
        // A closed async channel still yields its buffered item.
        (!self.failure.is_closed()).then_some(command)
    }
    /// Only pass validated offset-zero requests with a proven requester.
    /// Reject commands, prepared writes, batches and blobs at the OS boundary.
    pub async fn request(&self, device: Device, op: Operation) -> Result<Vec<u8>, BleError> {
        self.request_with_limits(device, op, Limits::MAXIMUM).await
    }

    /// Constrain the publication ceiling with this requester's current ATT limits.
    /// Pass `Limits::default()` when the connection MTU is unknown.
    pub async fn request_with_limits(
        &self,
        device: Device,
        op: Operation,
        limits: Limits,
    ) -> Result<Vec<u8>, BleError> {
        if self.failure.is_closed() {
            return Err(BleError::Closed);
        }
        if self.owner.get().is_some_and(|owner| owner != &device) {
            return Err(BleError::PeerIsolation);
        }
        if self.owner.get() == Some(&device) {
            self.check_limits(limits)?;
        }
        if matches!(&op, Operation::Write(v) if v.len() > usize::from(limits.up())) {
            return Err(BleError::InvalidFragment);
        }
        let (reply, rx) = bounded(1);
        if self
            .requests
            .try_send(Request {
                device,
                op,
                reply,
                limits,
            })
            .is_err()
        {
            self.fail(BleError::Transport);
            return Err(BleError::Transport);
        }
        let result = timed(
            Phase::Progress,
            5,
            future::or(
                async { rx.recv().await.map_err(|_| BleError::Closed)? },
                async {
                    self.stopped().await;
                    Err(BleError::Closed)
                },
            ),
        )
        .await;
        if matches!(result, Err(BleError::Timeout(_))) {
            self.fail(BleError::Timeout(Phase::Progress));
        }
        result
    }

    /// Report the current bound for the connected client or reserved requester.
    /// After ACCEPT the transcript is immutable, even if the link grows.
    pub fn check_limits(&self, current: Limits) -> Result<(), BleError> {
        if self.failure.is_closed() {
            return Err(BleError::Closed);
        }
        if let Some(&fixed) = self.selected.get()
            && current.intersect(fixed) != fixed
        {
            self.fail(BleError::UnsupportedProfile);
            return Err(BleError::UnsupportedProfile);
        }
        Ok(())
    }
}

pub(crate) struct Driver {
    pub ready: Receiver<BleCapabilities>,
    pub found: Receiver<(Device, i16)>,
    pub requests: Receiver<Request>,
    commands: Sender<Command>,
    pub failure: Receiver<BleError>,
    pub retired: Receiver<()>,
    ids: AtomicU64,
    pub metrics: Arc<Mutex<GattStats>>,
    pub selected: Arc<OnceLock<Limits>>,
    reserved: Sender<()>,
    owner: Arc<OnceLock<Device>>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.failure.close();
        self.commands.close();
    }
}

impl Driver {
    pub fn start(backend: Arc<dyn Backend>, mode: Mode) -> Result<Self, BleError> {
        Self::start_with_lease(backend, mode, ())
    }
    pub fn start_with_lease(
        backend: Arc<dyn Backend>,
        mode: Mode,
        lease: impl Send + 'static,
    ) -> Result<Self, BleError> {
        static GENERATION: AtomicU64 = AtomicU64::new(1);
        let (ready, ready_rx) = bounded(1);
        let (found, found_rx) = bounded(16);
        let (requests, requests_rx) = bounded(16);
        let (commands, commands_rx) = bounded(1);
        let (failure, failure_rx) = bounded(1);
        let (retire, retired) = bounded(1);
        let (reserved, reservation) = bounded(1);
        let owner = Arc::new(OnceLock::new());
        let selected = Arc::new(OnceLock::new());
        let port = Port {
            selected: selected.clone(),
            owner: owner.clone(),
            generation: GENERATION.fetch_add(1, Ordering::Relaxed),
            ready,
            found,
            requests,
            commands: commands_rx,
            failure,
            reserved: reservation,
        };
        std::thread::Builder::new()
            .name("foctet-ble-radio".into())
            .spawn(move || {
                let result = backend.run(mode, port.clone());
                port.fail(result.err().unwrap_or(BleError::Closed));
                // Do not admit the next publication before native teardown,
                // including cancellation while waiting for readiness or OPEN.
                drop(lease);
                drop(retire);
            })
            .map_err(|_| BleError::Transport)?;
        Ok(Self {
            ready: ready_rx,
            found: found_rx,
            requests: requests_rx,
            commands,
            failure: failure_rx,
            retired,
            ids: AtomicU64::new(1),
            metrics: Arc::default(),
            selected,
            reserved,
            owner,
        })
    }
    pub fn reserve(&self, device: Device) {
        let _ = self.owner.set(device);
        self.reserved.close();
    }
    pub async fn capabilities(&self) -> Result<BleCapabilities, BleError> {
        timed(
            Phase::Setup,
            10,
            future::or(
                async { self.ready.recv().await.map_err(|_| self.error()) },
                async { Err(self.failure.recv().await.unwrap_or(BleError::Closed)) },
            ),
        )
        .await
    }
    pub fn error(&self) -> BleError {
        self.failure.try_recv().unwrap_or(BleError::Closed)
    }
    async fn execute(&self, op: Operation) -> Result<Vec<u8>, BleError> {
        let (reply, rx) = bounded(1);
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        self.commands
            .try_send(Command {
                id,
                op,
                reply,
                started: Instant::now(),
                metrics: self.metrics.clone(),
            })
            .map_err(|_| self.error())?;
        timed(
            Phase::Progress,
            5,
            future::or(
                async { Err(self.failure.recv().await.unwrap_or(BleError::Closed)) },
                async {
                    let result = rx.recv().await.map_err(|_| self.error())?;
                    // The radio can fail between polling the two queues.
                    if self.failure.is_closed() {
                        return Err(self.error());
                    }
                    result
                },
            ),
        )
        .await
    }
    pub async fn read(&self) -> Result<Vec<u8>, BleError> {
        self.execute(Operation::Read).await
    }
    pub async fn write(&self, bytes: Vec<u8>) -> Result<(), BleError> {
        if !self.execute(Operation::Write(bytes)).await?.is_empty() {
            return Err(BleError::InvalidFragment);
        }
        Ok(())
    }
}

#[cfg(feature = "native")]
impl BleAdapter {
    /// Opens the system backend. Mobile hosts must supply permissions and lifecycle.
    #[allow(unreachable_code)]
    pub fn native() -> Result<Self, BleError> {
        #[cfg(target_os = "linux")]
        return Ok(Self::new(linux::Bluez));
        #[cfg(windows)]
        return Ok(Self::new(windows::WinRt));
        #[cfg(target_vendor = "apple")]
        return Ok(Self::new(apple::CoreBluetooth));
        #[cfg(target_os = "android")]
        return android::adapter();
        Err(BleError::NoComplementaryRole)
    }
}

#[derive(Clone)]
pub(crate) struct Window {
    expiry: Instant,
    stop: Receiver<BleError>,
    disarm: Sender<()>,
}

impl Window {
    #[cfg(test)]
    pub fn expire_for_test(&mut self) {
        self.expiry = Instant::now();
    }
    // Driver failure also closes the stop channel. Only a deadline or an
    // explicit stop ends discovery without reporting the driver's error.
    pub fn discovery_ended(&self) -> bool {
        Instant::now() >= self.expiry || self.disarm.is_closed()
    }
    pub fn active(&self) -> bool {
        Instant::now() < self.expiry && !self.stop.is_closed()
    }
    pub fn stop(&self) -> bool {
        // A late caller can disarm the deadline before its task wakes.
        // Always stop the driver, including when the hint has expired.
        let first = self.disarm.close();
        self.stop.close() && first && Instant::now() < self.expiry
    }
    pub fn reserve(self) -> Result<(), BleError> {
        if !self.disarm.close() || !self.active() {
            return Err(BleError::Timeout(Phase::Discovery));
        }
        Ok(())
    }
}

impl Driver {
    pub fn window(&self, duration: Duration) -> Result<Window, BleError> {
        let (disarm, armed) = bounded(1);
        let stop = self.failure.clone();
        let expiry = Instant::now() + duration;
        std::thread::Builder::new()
            .name("foctet-ble-window".into())
            .spawn(move || {
                future::block_on(future::or(
                    async {
                        let _ = armed.recv().await;
                    },
                    async {
                        Delay::new(expiry.saturating_duration_since(Instant::now())).await;
                        if armed.close() {
                            stop.close();
                        }
                    },
                ));
            })
            .map_err(|_| BleError::Transport)?;
        Ok(Window {
            expiry,
            stop: self.failure.clone(),
            disarm,
        })
    }
}
