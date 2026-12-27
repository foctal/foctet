use super::*;
use backend::WifiIo;
use foctet_core::{
    AuthenticatedPeer, CoreError, HandshakeSigner, PeerIdentity, ProductionSessionAuth, tlv_type,
};
use foctet_transport::{FuturesTransportBuilder, FuturesTransportChannel, SecureChannel};
use profile::Record;
use std::sync::Mutex;

/// Signing material and the independent peer pin are supplied by the application.
pub struct PinnedWifiAuth {
    pub(crate) local: [u8; 32],
    auth: ProductionSessionAuth,
    expected: PeerIdentity,
    pub(crate) protocol: String,
    #[cfg(test)]
    pub(crate) thresholds: foctet_core::RekeyThresholds,
}
impl PinnedWifiAuth {
    pub(crate) fn binding(&self) -> offer::Binding {
        offer::Binding {
            local: self.local,
            remote: self.expected,
            protocol: self.protocol.clone(),
        }
    }
    pub(crate) fn verify(&self, peer: AuthenticatedPeer) -> Result<()> {
        if peer.matches(&self.expected) {
            Ok(())
        } else {
            Err(WifiError::Authentication)
        }
    }
    pub(crate) fn check(&self, b: &offer::Binding) -> Result<()> {
        if self.local != b.local || self.expected != b.remote || self.protocol != b.protocol {
            return Err(WifiError::Authentication);
        }
        Ok(())
    }
    pub fn new(
        local: impl HandshakeSigner + 'static,
        expected: PeerIdentity,
        protocol: &str,
    ) -> std::result::Result<Self, WifiError> {
        if !profile::protocol(protocol) {
            return Err(WifiError::Malformed);
        }
        if local.public_key() == expected.public_key {
            return Err(WifiError::Authentication);
        }
        Ok(Self {
            local: local.public_key(),
            auth: ProductionSessionAuth::pinned_signer(local, expected),
            expected,
            protocol: protocol.into(),
            #[cfg(test)]
            thresholds: Default::default(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WifiStats {
    pub method: Option<HostMethod>,
    pub requested_band: BandRequest,
    pub observed_band: Option<Band>,
    pub path_evidence: PathEvidence,
    pub consent: Duration,
    pub addressing: Duration,
    pub cleanup_failed: bool,
    pub tcp: Duration,
    pub authentication: Duration,
    pub confirmation: Duration,
    pub sent: u64,
    pub received: u64,
    pub stalls: u64,
    pub completions: u64,
    pub peak_block: usize,
    pub terminal: Option<WifiError>,
}

type Wire = FuturesTransportChannel<WifiIo>;

fn map_error(e: CoreError) -> WifiError {
    match e {
        CoreError::UnexpectedEof => WifiError::UnexpectedEof,
        CoreError::Io(_) => WifiError::Io,
        CoreError::FrameTooLarge | CoreError::TlvTooLarge => WifiError::TooLarge,
        _ => WifiError::Malformed,
    }
}
async fn write(w: &mut Wire, r: Record<'_>) -> std::result::Result<(), WifiError> {
    w.send_application(&r.encode()?).await.map_err(map_error)
}
async fn read(w: &mut Wire) -> std::result::Result<Vec<u8>, WifiError> {
    let mut list = w
        .core_channel_mut()
        .recv_tlvs_for(1, 0)
        .await
        .map_err(map_error)?;
    if list.len() != 1 || list[0].typ != tlv_type::APPLICATION_DATA {
        return Err(WifiError::Malformed);
    }
    Ok(list.remove(0).value)
}
async fn confirm(
    w: &mut Wire,
    client: bool,
    s: profile::Context,
    p: &str,
    n: usize,
) -> std::result::Result<usize, WifiError> {
    if client {
        write(w, Record::Hello(s, p, n)).await?
    }
    let bytes = read(w).await?;
    let (service, app, max) = match (client, profile::decode(&bytes)?) {
        (true, Record::Ready(s, p, n)) | (false, Record::Hello(s, p, n)) => (s, p, n),
        _ => return Err(WifiError::Malformed),
    };
    if service != s {
        return Err(WifiError::InvalidOffer);
    }
    if app != p {
        return Err(WifiError::ProtocolMismatch);
    }
    if !client {
        write(w, Record::Ready(s, p, n)).await?
    }
    Ok(max.min(n))
}

pub(crate) async fn open(
    adapter: &WifiAdapter,
    lease: Arc<Lease>,
    client: bool,
    auth: PinnedWifiAuth,
    cfg: JoinConfig,
    context: profile::Context,
) -> std::result::Result<WifiChannel, WifiError> {
    // Own shutdown before the first await, even if a subscription is still alive.
    let io = WifiIo::new(lease.clone());
    let progress = io.progress.clone();
    let metrics = lease.metrics.clone();
    let start = Instant::now();
    let mut wire = {
        let _permit = adapter
            .0
            .concurrency
            .acquire()
            .map_err(|_| WifiError::Admission)?;
        adapter.0.rate.admit().map_err(|_| WifiError::Admission)?;
        let builder = FuturesTransportBuilder::new()
            .with_app_stream_id(1)
            .with_app_flags(0);
        #[cfg(test)]
        let thresholds = auth.thresholds;
        #[cfg(not(test))]
        let thresholds = foctet_core::RekeyThresholds::default();
        timed(Phase::Authentication, Duration::from_secs(15), async {
            let result = if client {
                builder
                    .establish_production_initiator(io, thresholds, auth.auth)
                    .await
            } else {
                builder
                    .establish_production_responder(io, thresholds, auth.auth)
                    .await
            };
            result.map_err(|_| {
                lease
                    .cause()
                    .filter(|e| *e != WifiError::Closed)
                    .unwrap_or(WifiError::Authentication)
            })
        })
        .await?
    };
    let peer = wire
        .session()
        .authenticated_peer()
        .filter(|p| p.matches(&auth.expected))
        .ok_or(WifiError::Authentication)?;
    metrics.lock().unwrap().authentication = start.elapsed();
    wire.framed_mut()
        .set_max_ciphertext_len(profile::MAX + 1 + 6 + 16);
    let start = Instant::now();
    let max = timed(
        Phase::Confirmation,
        Duration::from_secs(5),
        confirm(&mut wire, client, context, &auth.protocol, cfg.max_payload),
    )
    .await
    .map_err(|e| lease.cause().unwrap_or(e))?;
    metrics.lock().unwrap().confirmation = start.elapsed();
    lease.opened()?;
    wire.framed_mut().set_max_ciphertext_len(max + 23);
    Ok(WifiChannel {
        protocol: auth.protocol,
        wire: Some(wire),
        peer,
        max,
        cfg,
        progress,
        metrics,
        lease,
    })
}

/// Single-owner secure stream. A dropped pending operation permanently retires it.
pub struct WifiChannel {
    pub(crate) protocol: String,
    pub(crate) wire: Option<Wire>,
    peer: AuthenticatedPeer,
    max: usize,
    pub(crate) cfg: JoinConfig,
    progress: Arc<Mutex<Instant>>,
    metrics: Arc<Mutex<WifiStats>>,
    lease: Arc<Lease>,
}
async fn monitor<T>(
    clock: Arc<Mutex<Instant>>,
    limit: Duration,
    work: impl Future<Output = std::result::Result<T, WifiError>>,
) -> std::result::Result<T, WifiError> {
    *clock.lock().unwrap() = Instant::now();
    future::or(
        async {
            loop {
                let elapsed = clock.lock().unwrap().elapsed();
                if elapsed >= limit {
                    return Err(WifiError::Timeout(Phase::Progress));
                }
                Delay::new(limit - elapsed).await;
            }
        },
        work,
    )
    .await
}
impl WifiChannel {
    pub fn peer(&self) -> AuthenticatedPeer {
        self.peer
    }
    pub fn max_payload_len(&self) -> usize {
        self.max
    }
    pub fn stats(&self) -> WifiStats {
        let mut stats = *self.metrics.lock().unwrap();
        if stats.terminal.is_none() {
            stats.terminal = if self.wire.is_none() {
                Some(WifiError::Cancelled)
            } else {
                self.lease.cause()
            };
        }
        stats
    }
    pub(crate) fn retire(&mut self, error: WifiError) {
        self.lease.stop(error);
        self.metrics.lock().unwrap().terminal.get_or_insert(error);
    }
    fn finish<T>(
        &mut self,
        wire: Wire,
        result: std::result::Result<T, WifiError>,
    ) -> std::result::Result<T, WifiError> {
        match result {
            Ok(value) => {
                self.wire = Some(wire);
                Ok(value)
            }
            Err(e) => {
                let cause = self.lease.cause().unwrap_or(e);
                self.retire(cause);
                Err(cause)
            }
        }
    }
    pub async fn send(&mut self, bytes: &[u8]) -> std::result::Result<(), WifiError> {
        if self.wire.is_none() {
            return Err(WifiError::Closed);
        }
        if bytes.len() > self.max {
            return Err(WifiError::TooLarge);
        }
        let mut wire = self.wire.take().unwrap();
        let result = monitor(
            self.progress.clone(),
            self.cfg.progress,
            write(&mut wire, Record::Data(bytes)),
        )
        .await;
        self.finish(wire, result)?;
        self.metrics.lock().unwrap().sent += bytes.len() as u64;
        Ok(())
    }
    pub async fn recv(&mut self) -> std::result::Result<Vec<u8>, WifiError> {
        let mut wire = self.wire.take().ok_or(WifiError::Closed)?;
        let result = async {
            let mut bytes =
                monitor(self.progress.clone(), self.cfg.progress, read(&mut wire)).await?;
            match profile::decode(&bytes)? {
                Record::Data(b) if b.len() > self.max => Err(WifiError::TooLarge),
                Record::Data(_) => {
                    bytes.remove(0);
                    Ok(bytes)
                }
                Record::Close => {
                    timed(
                        Phase::Close,
                        Duration::from_secs(5),
                        write(&mut wire, Record::Closed),
                    )
                    .await?;
                    Err(WifiError::Closed)
                }
                _ => Err(WifiError::Malformed),
            }
        }
        .await;
        let bytes = self.finish(wire, result)?;
        self.metrics.lock().unwrap().received += bytes.len() as u64;
        Ok(bytes)
    }
    /// Wait for bounded native cleanup even if the close exchange fails
    /// or a cancelled operation has already retired the stream.
    pub async fn close(mut self) -> std::result::Result<(), WifiError> {
        let result = self.close_wire().await;
        self.lease.stop(WifiError::Closed);
        let cleanup = self.lease.cleanup().await;
        result.and(cleanup)
    }

    async fn close_wire(&mut self) -> std::result::Result<(), WifiError> {
        let wire = self.wire.as_mut().ok_or(WifiError::Closed)?;
        timed(Phase::Close, Duration::from_secs(5), async {
            write(wire, Record::Close).await?;
            match profile::decode(&read(wire).await?)? {
                Record::Close | Record::Closed => Ok(()),
                _ => Err(WifiError::Malformed),
            }
        })
        .await
        .map_err(|e| self.lease.cause().unwrap_or(e))
    }
}
impl SecureChannel for WifiChannel {
    type Error = WifiError;
    async fn send_payload(&mut self, data: &[u8]) -> std::result::Result<(), WifiError> {
        self.send(data).await
    }
    async fn recv_payload(&mut self) -> std::result::Result<Vec<u8>, WifiError> {
        self.recv().await
    }
}
