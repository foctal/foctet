use super::*;
use backend::NanIo;
use foctet_core::{
    AuthenticatedPeer, CoreError, HandshakeSigner, PeerIdentity, ProductionSessionAuth, tlv_type,
};
use foctet_transport::{FuturesTransportBuilder, FuturesTransportChannel, SecureChannel};
use profile::Record;
use std::sync::Mutex;

/// Signing material and the independent peer pin are supplied by the application.
pub struct PinnedNanAuth {
    auth: ProductionSessionAuth,
    expected: PeerIdentity,
    protocol: String,
    #[cfg(test)]
    pub(crate) thresholds: foctet_core::RekeyThresholds,
}
impl PinnedNanAuth {
    pub fn new(
        local: impl HandshakeSigner + 'static,
        expected: PeerIdentity,
        protocol: &str,
    ) -> Result<Self, NanError> {
        if !profile::protocol(protocol) {
            return Err(NanError::Malformed);
        }
        if local.public_key() == expected.public_key {
            return Err(NanError::Authentication);
        }
        Ok(Self {
            auth: ProductionSessionAuth::pinned_signer(local, expected),
            expected,
            protocol: protocol.into(),
            #[cfg(test)]
            thresholds: Default::default(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NanStats {
    pub discovery: Duration,
    pub pairing: Duration,
    pub data_path: Duration,
    pub tcp: Duration,
    pub authentication: Duration,
    pub confirmation: Duration,
    pub sent: u64,
    pub received: u64,
    pub stalls: u64,
    pub completions: u64,
    pub peak_block: usize,
    pub terminal: Option<NanError>,
}

type Wire = FuturesTransportChannel<NanIo>;

fn map_error(e: CoreError) -> NanError {
    match e {
        CoreError::UnexpectedEof => NanError::UnexpectedEof,
        CoreError::Io(_) => NanError::Io,
        CoreError::FrameTooLarge | CoreError::TlvTooLarge => NanError::TooLarge,
        _ => NanError::Malformed,
    }
}
async fn write(w: &mut Wire, r: Record<'_>) -> Result<(), NanError> {
    w.send_application(&r.encode()?).await.map_err(map_error)
}
async fn read(w: &mut Wire) -> Result<Vec<u8>, NanError> {
    let mut list = w
        .core_channel_mut()
        .recv_tlvs_for(1, 0)
        .await
        .map_err(map_error)?;
    if list.len() != 1 || list[0].typ != tlv_type::APPLICATION_DATA {
        return Err(NanError::Malformed);
    }
    Ok(list.remove(0).value)
}
async fn confirm(
    w: &mut Wire,
    client: bool,
    s: &str,
    p: &str,
    n: usize,
) -> Result<usize, NanError> {
    if client {
        write(w, Record::Hello(s, p, n)).await?
    }
    let bytes = read(w).await?;
    let (service, app, max) = match (client, profile::decode(&bytes)?) {
        (true, Record::Ready(s, p, n)) | (false, Record::Hello(s, p, n)) => (s, p, n),
        _ => return Err(NanError::Malformed),
    };
    if service != s {
        return Err(NanError::ServiceMismatch);
    }
    if app != p {
        return Err(NanError::ProtocolMismatch);
    }
    if !client {
        write(w, Record::Ready(s, p, n)).await?
    }
    Ok(max.min(n))
}

pub(crate) async fn open(
    adapter: &NanAdapter,
    lease: Arc<Lease>,
    client: bool,
    auth: PinnedNanAuth,
    cfg: NanConfig,
) -> Result<NanChannel, NanError> {
    // Own shutdown before the first await, even if a subscription is still alive.
    let io = NanIo::new(lease.clone());
    let progress = io.progress.clone();
    let metrics = lease.metrics.clone();
    metrics.lock().unwrap().discovery = lease.start.elapsed();
    let pairing = lease.pair(cfg.pairing).await?;
    metrics.lock().unwrap().pairing = pairing;
    let start = Instant::now();
    timed(Phase::DataPath, cfg.data_path, lease.path()).await?;
    metrics.lock().unwrap().data_path = start.elapsed();
    let start = Instant::now();
    timed(Phase::Tcp, cfg.tcp, lease.tcp()).await?;
    metrics.lock().unwrap().tcp = start.elapsed();
    let start = Instant::now();
    let mut wire = {
        let _permit = adapter
            .0
            .concurrency
            .acquire()
            .map_err(|_| NanError::Admission)?;
        adapter.0.rate.admit().map_err(|_| NanError::Admission)?;
        let builder = FuturesTransportBuilder::new()
            .with_app_stream_id(1)
            .with_app_flags(0);
        #[cfg(test)]
        let thresholds = auth.thresholds;
        #[cfg(not(test))]
        let thresholds = foctet_core::RekeyThresholds::default();
        timed(Phase::Authentication, cfg.authentication, async {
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
                    .filter(|e| *e != NanError::Closed)
                    .unwrap_or(NanError::Authentication)
            })
        })
        .await?
    };
    let peer = wire
        .session()
        .authenticated_peer()
        .filter(|p| p.matches(&auth.expected))
        .ok_or(NanError::Authentication)?;
    metrics.lock().unwrap().authentication = start.elapsed();
    wire.framed_mut()
        .set_max_ciphertext_len(profile::MAX + 1 + 6 + 16);
    let start = Instant::now();
    let max = timed(
        Phase::Confirmation,
        cfg.confirmation,
        confirm(
            &mut wire,
            client,
            &lease.service,
            &auth.protocol,
            cfg.max_payload,
        ),
    )
    .await
    .map_err(|e| lease.cause().unwrap_or(e))?;
    metrics.lock().unwrap().confirmation = start.elapsed();
    wire.framed_mut().set_max_ciphertext_len(max + 1 + 6 + 16);
    Ok(NanChannel {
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
pub struct NanChannel {
    pub(crate) wire: Option<Wire>,
    peer: AuthenticatedPeer,
    max: usize,
    cfg: NanConfig,
    progress: Arc<Mutex<Instant>>,
    metrics: Arc<Mutex<NanStats>>,
    lease: Arc<Lease>,
}
async fn monitor<T>(
    clock: Arc<Mutex<Instant>>,
    limit: Duration,
    work: impl Future<Output = Result<T, NanError>>,
) -> Result<T, NanError> {
    *clock.lock().unwrap() = Instant::now();
    future::or(
        async {
            loop {
                let elapsed = clock.lock().unwrap().elapsed();
                if elapsed >= limit {
                    return Err(NanError::Timeout(Phase::Progress));
                }
                Delay::new(limit - elapsed).await;
            }
        },
        work,
    )
    .await
}
impl NanChannel {
    pub fn peer(&self) -> AuthenticatedPeer {
        self.peer
    }
    pub fn max_payload_len(&self) -> usize {
        self.max
    }
    pub fn stats(&self) -> NanStats {
        let mut stats = *self.metrics.lock().unwrap();
        if stats.terminal.is_none() {
            stats.terminal = if self.wire.is_none() {
                Some(NanError::Cancelled)
            } else {
                self.lease.cause()
            };
        }
        stats
    }
    fn finish<T>(&mut self, wire: Wire, result: Result<T, NanError>) -> Result<T, NanError> {
        match result {
            Ok(value) => {
                self.wire = Some(wire);
                Ok(value)
            }
            Err(e) => {
                let cause = self.lease.cause().unwrap_or(e);
                self.metrics.lock().unwrap().terminal = Some(cause);
                Err(cause)
            }
        }
    }
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), NanError> {
        if self.wire.is_none() {
            return Err(NanError::Closed);
        }
        if bytes.len() > self.max {
            return Err(NanError::TooLarge);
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
    pub async fn recv(&mut self) -> Result<Vec<u8>, NanError> {
        let mut wire = self.wire.take().ok_or(NanError::Closed)?;
        let result = async {
            let mut bytes =
                monitor(self.progress.clone(), self.cfg.progress, read(&mut wire)).await?;
            match profile::decode(&bytes)? {
                Record::Data(b) if b.len() > self.max => Err(NanError::TooLarge),
                Record::Data(_) => {
                    bytes.remove(0);
                    Ok(bytes)
                }
                Record::Close => {
                    timed(
                        Phase::Close,
                        self.cfg.close,
                        write(&mut wire, Record::Closed),
                    )
                    .await?;
                    Err(NanError::Closed)
                }
                _ => Err(NanError::Malformed),
            }
        }
        .await;
        let bytes = self.finish(wire, result)?;
        self.metrics.lock().unwrap().received += bytes.len() as u64;
        Ok(bytes)
    }
    pub async fn close(mut self) -> Result<(), NanError> {
        let mut wire = self.wire.take().ok_or(NanError::Closed)?;
        timed(Phase::Close, self.cfg.close, async {
            write(&mut wire, Record::Close).await?;
            match profile::decode(&read(&mut wire).await?)? {
                Record::Close | Record::Closed => Ok(()),
                _ => Err(NanError::Malformed),
            }
        })
        .await
        .map_err(|e| self.lease.cause().unwrap_or(e))
    }
}
impl SecureChannel for NanChannel {
    type Error = NanError;
    async fn send_payload(&mut self, data: &[u8]) -> Result<(), NanError> {
        self.send(data).await
    }
    async fn recv_payload(&mut self) -> Result<Vec<u8>, NanError> {
        self.recv().await
    }
}
