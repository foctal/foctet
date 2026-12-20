use crate::{
    profile::{MAX, Setup},
    transport::BleMessageTransport,
    *,
};
use foctet_core::{
    AuthenticatedPeer, ControlMessage, HandshakeSigner, MESSAGE_FRAME_OVERHEAD, MessageConfig,
    PeerIdentity, ProductionSessionAuth, Session,
};
use foctet_transport::{
    MessageChannelError, MessageTransport, SecureChannel, SecureMessageChannel,
};

const CONFIRM: u8 = 1;
const CONFIRMED: u8 = 2;
const PAYLOAD: u8 = 3;
const REKEY_NEXT: u8 = 4;
const CLOSE: u8 = 5;
const CLOSED: u8 = 6;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const LIFETIME: Duration = Duration::from_secs(900);

/// Both the signing key and the remote pin come from the application.
pub struct PinnedBleAuth {
    auth: ProductionSessionAuth,
    expected: PeerIdentity,
    protocol: String,
}
impl PinnedBleAuth {
    pub fn new(
        local: impl HandshakeSigner + 'static,
        expected: PeerIdentity,
        protocol: &str,
    ) -> Result<Self, BleError> {
        if !(1..=64).contains(&protocol.len()) || !protocol.bytes().all(|c| (32..=126).contains(&c))
        {
            return Err(BleError::UnsupportedProfile);
        }
        Ok(Self {
            auth: ProductionSessionAuth::pinned_signer(local, expected),
            expected,
            protocol: protocol.into(),
        })
    }
}

pub(crate) fn preface((open, accept): (Setup, Setup), protocol: &str) -> Vec<u8> {
    let mut bytes = open.encode(false);
    bytes.extend(accept.encode(true));
    bytes.push(protocol.len() as u8);
    bytes.extend(protocol.as_bytes());
    bytes
}

fn error(err: MessageChannelError<BleError>) -> BleError {
    match err {
        MessageChannelError::Core(_) => BleError::Authentication,
        MessageChannelError::Transport(BleError::Closed) => BleError::Disconnected,
        MessageChannelError::Transport(e) => e,
    }
}

pub(crate) async fn open(
    io: BleMessageTransport,
    auth: PinnedBleAuth,
    initiator: bool,
) -> Result<BleChannel, BleError> {
    let config = auth.auth.into_session_auth();
    let local = config
        .local_identity_public_key()
        .ok_or(BleError::Authentication)?;
    let invalid = |_| BleError::Authentication;
    let session = if initiator {
        let (mut session, hello) =
            Session::try_new_initiator_with_auth(Default::default(), config).map_err(invalid)?;
        io.send_message(hello.encode()).await?;
        let hello = ControlMessage::decode(&io.recv_message().await?).map_err(invalid)?;
        if !matches!(hello, ControlMessage::ServerHello { auth: Some(_), .. })
            || session.handle_control(&hello).map_err(invalid)?.is_some()
        {
            return Err(BleError::Authentication);
        }
        io.activate();
        session
    } else {
        let mut session =
            Session::try_new_responder_with_auth(Default::default(), config).map_err(invalid)?;
        let hello = ControlMessage::decode(&io.recv_message().await?).map_err(invalid)?;
        if !matches!(hello, ControlMessage::ClientHello { auth: Some(_), .. }) {
            return Err(BleError::Authentication);
        }
        let reply = session
            .handle_control(&hello)
            .map_err(invalid)?
            .ok_or(BleError::Authentication)?;
        io.activate();
        io.send_message(reply.encode()).await?;
        session
    };
    let peer = session
        .authenticated_peer()
        .filter(|p| p.matches(&auth.expected))
        .ok_or(BleError::Authentication)?;
    let body = preface(io.setup, &auth.protocol);
    let wire = SecureMessageChannel::from_active_session_with_config(
        io,
        &session,
        MessageConfig {
            max_message_size: MAX,
            max_retained_keys: 1,
            max_replay_windows: 4,
            max_outbound_streams: 2,
            replay_window: 64,
        },
    )
    .map_err(invalid)?;
    let max = wire.max_plaintext_len().saturating_sub(1);
    let mut live = Live {
        session,
        wire,
        usage: Usage::new(),
    };
    if initiator {
        live.write(CONFIRM, &body).await?;
    }
    let (kind, received) = live.read().await?;
    if kind != (if initiator { CONFIRMED } else { CONFIRM }) || body != received {
        return Err(BleError::Authentication);
    }
    if !initiator {
        live.write(CONFIRMED, &body).await?;
    }
    Ok(BleChannel {
        local,
        protocol: auth.protocol,
        live: Some(live),
        max,
        peer,
    })
}

struct Usage {
    started: Instant,
    tx: usize,
    rx: usize,
}
impl Usage {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            tx: 0,
            rx: 0,
        }
    }
    fn due(&self) -> bool {
        self.started.elapsed() >= LIFETIME / 2 || self.tx.max(self.rx) >= MAX_BYTES / 2
    }
    fn account(&mut self, sending: bool, len: usize) -> Result<(), BleError> {
        let counter = if sending { &mut self.tx } else { &mut self.rx };
        *counter += len + MESSAGE_FRAME_OVERHEAD;
        if *counter > MAX_BYTES || self.started.elapsed() >= LIFETIME {
            return Err(BleError::Timeout(Phase::Rotation));
        }
        Ok(())
    }
    fn expiry<T>(&self) -> impl Future<Output = Result<T, BleError>> + use<T> {
        let left = LIFETIME.saturating_sub(self.started.elapsed());
        async move {
            Delay::new(left).await;
            Err(BleError::Timeout(Phase::Rotation))
        }
    }
}

struct Live {
    session: Session,
    wire: SecureMessageChannel<BleMessageTransport>,
    usage: Usage,
}

impl Live {
    async fn write(&mut self, kind: u8, data: &[u8]) -> Result<(), BleError> {
        self.usage.account(true, data.len() + 1)?;
        let mut plain = Vec::with_capacity(data.len() + 1);
        plain.push(kind);
        plain.extend(data);
        future::or(self.usage.expiry(), async {
            self.wire.send_message(1, 0, &plain).await.map_err(error)
        })
        .await
    }
    async fn read(&mut self) -> Result<(u8, Vec<u8>), BleError> {
        let msg = future::or(self.usage.expiry(), async {
            self.wire.recv_message().await.map_err(error)
        })
        .await?;
        self.usage.account(false, msg.plaintext.len())?;
        if msg.header.stream_id != 1
            || msg.header.flags != 0
            || self
                .session
                .active_keys()
                .is_none_or(|k| k.key_id != msg.header.key_id)
        {
            return Err(BleError::Authentication);
        }
        let (&kind, bytes) = msg
            .plaintext
            .split_first()
            .ok_or(BleError::InvalidFragment)?;
        Ok((kind, bytes.to_vec()))
    }
    async fn rotate(&mut self, sending: bool) -> Result<(), BleError> {
        if self.session.can_rekey() != sending {
            return Err(BleError::Authentication);
        }
        if sending {
            self.write(REKEY_NEXT, &[]).await?;
        }
        // Draft v0 rekey control has a six-byte prefix and a 66-byte body.
        self.usage.account(sending, 72)?;
        let exchange = async {
            if sending {
                self.wire.send_rekey(&mut self.session).await.map_err(error)
            } else {
                self.wire.transport().expect_rekey.set(true);
                self.wire
                    .recv_rekey(&mut self.session)
                    .await
                    .map_err(error)?;
                self.wire.transport().expect_rekey.set(false);
                Ok(())
            }
        };
        future::or(self.usage.expiry(), exchange).await?;
        self.usage = Usage::new();
        Ok(())
    }
}

/// A single-owner, ordered secure channel. Dropping an in-flight future
/// discards the entire session, including the endpoint lease.
pub struct BleChannel {
    local: [u8; 32],
    protocol: String,
    live: Option<Live>,
    max: usize,
    peer: AuthenticatedPeer,
}
impl BleChannel {
    /// Local signer and application identifier used by this authenticated exchange.
    pub fn local_binding(&self) -> ([u8; 32], &str) {
        (self.local, &self.protocol)
    }
    #[cfg(test)]
    pub(crate) fn rotation_due(&mut self) {
        self.live.as_mut().unwrap().usage.tx = MAX_BYTES / 2;
    }
    pub fn peer(&self) -> AuthenticatedPeer {
        self.peer
    }
    pub fn max_payload_len(&self) -> usize {
        self.max
    }
    /// Snapshot of successful GATT operations. Only available on a live central.
    pub fn gatt_stats(&self) -> Option<GattStats> {
        self.live.as_ref()?.wire.transport().gatt_stats()
    }
    pub fn stats(&self) -> Option<LinkStats> {
        self.live.as_ref().map(|l| l.wire.transport().stats())
    }
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), BleError> {
        if bytes.len() > self.max {
            return Err(BleError::TooLarge);
        }
        let mut live = self.live.take().ok_or(BleError::Closed)?;
        if live.usage.due() && live.session.can_rekey() {
            live.rotate(true).await?;
        }
        live.write(PAYLOAD, bytes).await?;
        self.live = Some(live);
        Ok(())
    }
    pub async fn recv(&mut self) -> Result<Vec<u8>, BleError> {
        let mut live = self.live.take().ok_or(BleError::Closed)?;
        loop {
            let (kind, data) = live.read().await?;
            match (kind, data.is_empty()) {
                (PAYLOAD, _) => {
                    self.live = Some(live);
                    return Ok(data);
                }
                (REKEY_NEXT, true) => live.rotate(false).await?,
                (CLOSE, true) => {
                    timed(Phase::Close, 2, async {
                        live.write(CLOSED, &[]).await?;
                        live.wire.transport().shutdown().await;
                        Ok(())
                    })
                    .await?;
                    return Err(BleError::Closed);
                }
                _ => return Err(BleError::InvalidFragment),
            }
        }
    }
    pub async fn close(mut self) -> Result<(), BleError> {
        let mut live = self.live.take().ok_or(BleError::Closed)?;
        timed(Phase::Close, 2, async {
            live.wire.transport().begin_close();
            live.write(CLOSE, &[]).await?;
            match live.read().await? {
                (CLOSED | CLOSE, body) if body.is_empty() => {
                    live.wire.transport().shutdown().await;
                    Ok(())
                }
                _ => Err(BleError::InvalidFragment),
            }
        })
        .await
    }
}
impl SecureChannel for BleChannel {
    type Error = BleError;
    async fn send_payload(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        self.send(data).await
    }
    async fn recv_payload(&mut self) -> Result<Vec<u8>, Self::Error> {
        self.recv().await
    }
}

#[cfg(test)]
#[test]
fn alternating_rotation_and_hard_limit() {
    future::block_on(async {
        let (mut a, mut b) = tests::connected(Default::default()).await;
        for _ in 0..2 {
            a.rotation_due();
            a.send(b"new generation").await.unwrap();
            assert_eq!(b.recv().await.unwrap(), b"new generation");
            assert!(b.live.as_ref().unwrap().session.can_rekey());
            std::mem::swap(&mut a, &mut b);
        }
        b.live.as_mut().unwrap().usage.tx = MAX_BYTES;
        assert_eq!(b.send(&[]).await, Err(BleError::Timeout(Phase::Rotation)));
    });
}
