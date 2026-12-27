use crate::{
    backend::{Operation, Window},
    link::{Incoming, Outgoing},
    profile::{BUSY, Cursor, EMPTY, MAX, Setup},
    *,
};
use BleError::InvalidFragment;
use async_channel::{Receiver, Sender, bounded};
use foctet_transport::MessageTransport;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// Aggregate counters only. No peer identifiers or application bytes.
#[derive(Debug, Clone, Copy)]
pub struct LinkStats {
    pub limits: Limits,
    pub elapsed: Duration,
    pub empty_polls: usize,
    pub inbound_high_water: usize,
    pub failure: Option<BleError>,
}

#[derive(Default)]
struct Shared {
    active: AtomicBool,
    waiting: AtomicBool,
    closing: AtomicBool,
    error: OnceLock<BleError>,
    polls: AtomicUsize,
    high: AtomicUsize,
}

pub(crate) struct BleMessageTransport {
    incoming: Receiver<Vec<u8>>,
    outgoing: Sender<link::Send>,
    stop: Sender<()>,
    retired: Receiver<()>,
    shared: Arc<Shared>,
    pub setup: (Setup, Setup),
    started: Instant,
    pub expect_rekey: std::cell::Cell<bool>,
    metrics: Option<Arc<std::sync::Mutex<GattStats>>>,
}
impl Drop for BleMessageTransport {
    fn drop(&mut self) {
        self.stop.close();
    }
}
impl BleMessageTransport {
    pub fn shutdown_handle(&self) -> Sender<()> {
        self.stop.clone()
    }
    pub fn begin_close(&self) {
        self.shared.closing.store(true, Ordering::Release);
    }
    // The final ADVANCE can wake the application before the native delegate
    // has submitted its ATT response. Drain the driver on orderly close.
    pub async fn shutdown(&self) {
        self.stop.close();
        let _ = self.retired.recv().await;
    }
    pub fn activate(&self) {
        self.shared.active.store(true, Ordering::Release);
    }
    pub fn gatt_stats(&self) -> Option<GattStats> {
        self.metrics.as_ref().map(|m| *m.lock().unwrap())
    }
    pub fn stats(&self) -> LinkStats {
        LinkStats {
            limits: self.setup.1.limits,
            elapsed: self.started.elapsed(),
            empty_polls: self.shared.polls.load(Ordering::Relaxed),
            inbound_high_water: self.shared.high.load(Ordering::Relaxed),
            failure: self.shared.error.get().copied(),
        }
    }
    fn error(&self) -> BleError {
        self.shared.error.get().copied().unwrap_or(BleError::Closed)
    }
}
impl MessageTransport for BleMessageTransport {
    type Error = BleError;
    async fn send_message(&self, data: Vec<u8>) -> Result<(), BleError> {
        let (done, rx) = bounded(1);
        self.outgoing
            .send(link::Send { data, done })
            .await
            .map_err(|_| self.error())?;
        // A queued command can still hold its reply sender after the driver exits.
        future::or(async { rx.recv().await.map_err(|_| self.error()) }, async {
            self.stop.closed().await;
            Err(self.error())
        })
        .await
    }
    async fn recv_message(&self) -> Result<Vec<u8>, BleError> {
        self.shared.waiting.store(true, Ordering::Relaxed);
        let bytes = self.incoming.recv().await.map_err(|_| self.error())?;
        self.shared.waiting.store(false, Ordering::Relaxed);
        if let Some(&reason) = self.shared.error.get()
            && reason != BleError::Closed
        {
            return Err(reason);
        }
        if self.shared.active.load(Ordering::Acquire) {
            use foctet_core::frame::{FRAME_HEADER_LEN, FrameHeader, flags};
            let header = FrameHeader::decode(bytes.get(..FRAME_HEADER_LEN).ok_or(InvalidFragment)?)
                .map_err(|_| InvalidFragment)?;
            let expected = if self.expect_rekey.get() {
                (0, flags::IS_CONTROL)
            } else {
                (1, 0)
            };
            if (header.stream_id, header.flags) != expected {
                return Err(InvalidFragment);
            }
        }
        Ok(bytes)
    }
    fn max_message_size(&self) -> Option<usize> {
        Some(MAX)
    }
}

struct Link {
    driver: Driver,
    shared: Arc<Shared>,
    incoming: Sender<Vec<u8>>,
    outgoing: Receiver<link::Send>,
    rx: Incoming,
    tx: Outgoing,
    limits: Limits,
    idle: Instant,
    ready: Sender<(Setup, Setup)>,
}

pub(crate) async fn start(
    driver: Driver,
    limits: Limits,
    window: Option<Window>,
) -> Result<BleMessageTransport, BleError> {
    let started = Instant::now();
    let (incoming, inbox) = bounded(4);
    let (outbox, outgoing) = bounded(4);
    let (stop, cancel) = bounded(1);
    let (ready, setup) = bounded(1);
    let shared = Arc::new(Shared::default());
    let retired = driver.retired.clone();
    let metrics = window.is_none().then(|| driver.metrics.clone());
    let mut link = Link {
        driver,
        shared: shared.clone(),
        incoming,
        outgoing,
        rx: Incoming::new(),
        tx: Outgoing::new(),
        limits,
        idle: started,
        ready,
    };
    std::thread::Builder::new()
        .name("foctet-ble-link".into())
        .spawn(move || {
            let failure = link.driver.failure.clone();
            let on_disconnect = if window.is_some() {
                BleError::Timeout(Phase::Discovery)
            } else {
                BleError::Closed
            };
            let result = future::block_on(future::or(
                async {
                    let _ = cancel.recv().await;
                    Err(BleError::Cancelled)
                },
                future::or(
                    async { Err(failure.recv().await.unwrap_or(on_disconnect)) },
                    async {
                        match window {
                            Some(window) => link.peripheral(window).await,
                            None => link.central().await,
                        }
                    },
                ),
            ));
            // A radio failure also wakes native ATT callbacks. If a callback
            // drops its reply receiver while the link is servicing the same
            // request, preserve the queued failure over the secondary cancellation.
            let error = match result {
                Err(BleError::Cancelled) => failure.try_recv().unwrap_or(BleError::Cancelled),
                Err(error) => error,
                Ok(()) => BleError::Closed,
            };
            let _ = link.shared.error.set(error);
        })
        .map_err(|_| BleError::Transport)?;
    let setup = setup
        .recv()
        .await
        .map_err(|_| shared.error.get().copied().unwrap_or(BleError::Closed))?;
    Ok(BleMessageTransport {
        incoming: inbox,
        outgoing: outbox,
        stop,
        retired,
        shared,
        setup,
        started,
        expect_rekey: std::cell::Cell::new(false),
        metrics,
    })
}

impl Link {
    fn active(&self) -> bool {
        self.shared.active.load(Ordering::Acquire)
    }
    fn deadline(&self) -> impl Future<Output = BleError> + use<> {
        let mut end = (self.idle + Duration::from_secs(60), Phase::Idle);
        self.rx.clock.deadline(&mut end);
        self.tx.clock.deadline(&mut end);
        async move {
            if let Some(remaining) = end.0.checked_duration_since(Instant::now()) {
                Delay::new(remaining).await;
            }
            BleError::Timeout(end.1)
        }
    }
    fn deliver(&mut self) -> Result<(), BleError> {
        self.idle = Instant::now();
        if let Some(bytes) = self.rx.finish()? {
            self.shared
                .high
                .fetch_max(self.incoming.len() + 1, Ordering::Relaxed);
            self.incoming
                .try_send(bytes)
                .map_err(|_| BleError::Transport)?;
        }
        Ok(())
    }
    fn submit(&mut self) -> Result<(), BleError> {
        if !self.tx.pending()
            && let Ok(send) = self.outgoing.try_recv()
        {
            self.tx.start(send)?;
        }
        Ok(())
    }
    async fn peripheral(&mut self, window: Window) -> Result<(), BleError> {
        if !window.active() {
            return Err(BleError::Timeout(Phase::Discovery));
        }
        let (device, accept) = loop {
            let req = self
                .driver
                .requests
                .recv()
                .await
                .map_err(|_| self.driver.error())?;
            let Operation::Write(ref bytes) = req.op else {
                let _ = req.reply.try_send(Err(InvalidFragment));
                continue;
            };
            let Ok(open) = Setup::parse(bytes, false) else {
                let _ = req.reply.try_send(Err(InvalidFragment));
                continue;
            };
            window.reserve()?;
            self.driver.reserve(req.device);
            let accept = open.select(self.limits.intersect(req.limits));
            self.driver
                .selected
                .set(accept.limits)
                .map_err(|_| InvalidFragment)?;
            self.limits = accept.limits;
            req.reply
                .try_send(Ok(vec![]))
                .map_err(|_| BleError::Cancelled)?;
            self.ready
                .try_send((open, accept))
                .map_err(|_| BleError::Cancelled)?;
            break (req.device, accept);
        };
        let mut first = true;
        let mut accepted = false;
        let mut credit = true;
        self.idle = Instant::now();
        loop {
            self.submit()?;
            // A new outbound message starts its deadline even if the central stops polling.
            let deadline = self.deadline();
            let request = async {
                self.driver
                    .requests
                    .recv()
                    .await
                    .map(Some)
                    .map_err(|_| self.driver.error())
            };
            let sending = async {
                if self.tx.pending() {
                    return std::future::pending().await;
                }
                let item = self
                    .outgoing
                    .recv()
                    .await
                    .map_err(|_| BleError::Cancelled)?;
                self.tx.start(item)?;
                Ok(None)
            };
            let Some(req) =
                future::or(async { Err(deadline.await) }, future::or(request, sending)).await?
            else {
                continue;
            };
            if req.device != device {
                let _ = req.reply.try_send(Err(BleError::PeerIsolation));
                continue;
            }
            // A request can already have been queued while OPEN was being reserved.
            if req.limits.intersect(self.limits) != self.limits {
                return Err(BleError::UnsupportedProfile);
            }
            self.submit()?;
            let value = match req.op {
                Operation::Read if first => {
                    accepted = true;
                    accept.encode(true)
                }
                Operation::Read => {
                    if let Some((bytes, _)) = self.tx.expose(self.limits.down) {
                        bytes
                    } else if self.incoming.is_full() || (self.rx.hello_done() && !self.active()) {
                        vec![BUSY]
                    } else {
                        if !self.rx.partial() {
                            credit = true;
                        }
                        vec![EMPTY]
                    }
                }
                Operation::Write(bytes) if bytes.first() == Some(&0x13) => {
                    self.tx.advance(Cursor::parse_advance(&bytes)?)?;
                    self.idle = Instant::now();
                    vec![]
                }
                Operation::Write(bytes) => {
                    if !accepted || (!self.rx.partial() && (!credit || self.incoming.is_full())) {
                        return Err(InvalidFragment);
                    }
                    self.rx.push(&bytes, self.limits.up, self.active())?;
                    credit = false;
                    first = false;
                    self.deliver()?;
                    vec![]
                }
            };
            req.reply
                .try_send(Ok(value))
                .map_err(|_| BleError::Cancelled)?;
        }
    }

    async fn central(&mut self) -> Result<(), BleError> {
        let open = Setup {
            id: getrandom::u64().map_err(|_| BleError::Transport)?,
            limits: self.limits,
        };
        self.driver.write(open.encode(false)).await?;
        let accept = Setup::parse(&self.driver.read().await?, true)?;
        if accept.id != open.id || open.select(accept.limits) != accept {
            return Err(InvalidFragment);
        }
        self.driver
            .selected
            .set(accept.limits)
            .map_err(|_| InvalidFragment)?;
        self.limits = accept.limits;
        self.ready
            .try_send((open, accept))
            .map_err(|_| BleError::Cancelled)?;
        let mut first = true;
        let mut writes = 0;
        let mut delay = 30;
        loop {
            self.submit()?;
            let deadline = self.deadline();
            let step = async {
                if first && !self.tx.pending() {
                    self.tx
                        .start(self.outgoing.recv().await.map_err(|_| BleError::Closed)?)?;
                }
                let mut write = first || (self.tx.partial() && writes < 4);
                if !write {
                    writes = 0;
                    match self.driver.read().await?.as_slice() {
                        [EMPTY] => {
                            self.shared.polls.fetch_add(1, Ordering::Relaxed);
                            write = self.tx.pending();
                        }
                        [BUSY] => write = self.tx.partial(),
                        bytes => {
                            if self.incoming.is_full() {
                                timed(Phase::Progress, 5, async {
                                    while self.incoming.is_full() {
                                        Delay::new(Duration::from_millis(10)).await;
                                    }
                                    Ok(())
                                })
                                .await?;
                            }
                            let end = self.rx.push(bytes, self.limits.down, self.active())?;
                            self.driver.write(end.advance()).await?;
                            self.deliver()?;
                            // Do not poll a retiring service after the close reply.
                            // A simultaneous peer CLOSE may precede our own send.
                            if !self.rx.partial()
                                && !self.tx.pending()
                                && self.shared.closing.load(Ordering::Acquire)
                            {
                                self.tx.start(
                                    self.outgoing.recv().await.map_err(|_| BleError::Closed)?,
                                )?;
                            }
                            delay = 30;
                            return Ok(());
                        }
                    }
                }
                if write {
                    let (bytes, end) = self.tx.expose(self.limits.up).ok_or(InvalidFragment)?;
                    self.driver.write(bytes).await?;
                    self.tx.advance(end)?;
                    self.idle = Instant::now();
                    first = false;
                    writes += 1;
                    delay = 30;
                } else if self.tx.pending() {
                    Delay::new(Duration::from_millis(30)).await;
                } else {
                    let send = future::or(async { self.outgoing.recv().await.ok() }, async {
                        Delay::new(Duration::from_millis(delay)).await;
                        None
                    })
                    .await;
                    if let Some(send) = send {
                        self.tx.start(send)?;
                    } else if self.shared.waiting.load(Ordering::Relaxed) {
                        delay = 30;
                    } else if self.active() && !self.rx.partial() {
                        delay = (delay * 2).min(250);
                    }
                }
                Ok(())
            };
            future::or(async { Err(deadline.await) }, step).await?;
        }
    }
}
