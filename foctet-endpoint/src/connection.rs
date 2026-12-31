use super::*;
use foctet_discovery::confirmation;
use foctet_transport::TokioTransportChannel;
use tokio::io::{AsyncRead, AsyncWrite};

/// Authenticated inputs for application-specific path selection and binding.
#[derive(Clone, Copy)]
pub struct Metadata {
    pub namespace: Id,
    pub exchange: Id,
    pub transcript: Hash,
    pub carrier: Carrier,
    pub mode: Mode,
    pub scope: Scope,
}
pub(crate) enum Path {
    Tcp(Box<TokioTransportChannel<TcpStream>>),
    #[cfg(feature = "internet")]
    Punch(Box<quic::Punched>),
    #[cfg(feature = "ice-quion")]
    Ice(Box<foctet_p2p::ice::DirectQuion>),
}
enum Operation {
    Send(Vec<u8>),
    Receive(usize),
    Close,
}
struct Command {
    op: Operation,
    done: oneshot::Sender<Result<Vec<u8>>>,
}
async fn operate<T: AsyncRead + AsyncWrite + Unpin>(
    ch: &mut TokioTransportChannel<T>,
    op: Operation,
) -> Result<Vec<u8>> {
    if ch.framed().active_key_id() >= 200 {
        return Err(Error::Interrupted);
    }
    match op {
        Operation::Send(bytes) => {
            ch.send_application(&bytes)
                .await
                .map_err(|_| Error::Interrupted)?;
            Ok(vec![])
        }
        Operation::Receive(max) => {
            ch.framed_mut().set_max_ciphertext_len(max + 22);
            let mut tlvs = ch
                .core_channel_mut()
                .recv_tlvs_for(0, 0)
                .await
                .map_err(|_| Error::Interrupted)?;
            if tlvs.len() != 1
                || tlvs[0].typ != foctet_core::tlv_type::APPLICATION_DATA
                || tlvs[0].value.len() > max
            {
                return Err(Error::Protocol);
            }
            Ok(tlvs.remove(0).value)
        }
        Operation::Close => {
            ch.close().await.map_err(|_| Error::Interrupted)?;
            Ok(vec![])
        }
    }
}
impl Path {
    async fn perform(&mut self, op: Operation) -> Result<Vec<u8>> {
        match self {
            Self::Tcp(ch) => operate(ch, op).await,
            #[cfg(feature = "internet")]
            Self::Punch(p) => operate(&mut p.channel, op).await,
            #[cfg(feature = "ice-quion")]
            Self::Ice(p) => operate(&mut p.channel, op).await,
        }
    }
    async fn serve(
        &mut self,
        rx: &mut mpsc::Receiver<Command>,
        state: &State,
        peer: EndpointId,
        metadata: Metadata,
    ) {
        let mut remaining = state.limits.traffic_bytes;
        let mut frames = state.limits.frames;
        while let Some(Command { op, mut done }) = rx.recv().await {
            if state.check(peer).is_err() {
                let _ = done.send(Err(Error::Revoked));
                break;
            }
            let close = matches!(op, Operation::Close);
            let sent = if let Operation::Send(b) = &op {
                b.len()
            } else {
                0
            };
            if !close && (frames == 0 || sent as u64 > remaining) {
                let _ = done.send(Err(Error::PolicyDenied));
                break;
            }
            let op = if let Operation::Receive(n) = op {
                Operation::Receive(n.min(usize::try_from(remaining).unwrap_or(usize::MAX)))
            } else {
                op
            };
            let result = tokio::select! {
                biased;
                _ = done.closed() => break,
                r = self.perform(op) => r,
            };
            if !close && let Ok(b) = &result {
                remaining -= (sent + b.len()) as u64;
                frames -= 1;
                if b == &confirmation(&metadata.transcript, true)
                    || b == &confirmation(&metadata.transcript, false)
                {
                    let _ = done.send(Err(Error::Protocol));
                    break;
                }
            }
            let failed = result.is_err();
            if done.send(result).is_err() || failed || close {
                break;
            }
        }
    }
    pub async fn confirm(mut self, requester: bool, f: &Hash, peer: EndpointId) -> Result<Self> {
        let session = match &self {
            Self::Tcp(ch) => ch.session(),
            #[cfg(feature = "internet")]
            Self::Punch(p) => p.channel.session(),
            #[cfg(feature = "ice-quion")]
            Self::Ice(p) => p.channel.session(),
        };
        if !session
            .authenticated_peer()
            .is_some_and(|p| p.matches(&peer.into()))
        {
            return Err(Error::Authentication);
        }
        timeout(seconds(5), async {
            for sender in [true, false] {
                let expected = confirmation(f, sender);
                if requester == sender {
                    self.perform(Operation::Send(expected.to_vec())).await?;
                } else if self.perform(Operation::Receive(37)).await? != expected {
                    return Err(Error::Authentication);
                }
            }
            Ok(self)
        })
        .await?
    }
}

/// Unique serialized record owner. A dropped partial read or write retires the path.
pub struct DirectConnection {
    pub(crate) owner: std::sync::Weak<State>,
    peer: EndpointId,
    metadata: Metadata,
    max: usize,
    stop: CancellationToken,
    done: CancellationToken,
    tx: mpsc::Sender<Command>,
}
impl Drop for DirectConnection {
    fn drop(&mut self) {
        self.stop.cancel()
    }
}
impl DirectConnection {
    pub fn peer_id(&self) -> EndpointId {
        self.peer
    }
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
    pub fn transcript(&self) -> &Hash {
        &self.metadata.transcript
    }
    pub fn is_closed(&self) -> bool {
        self.stop.is_cancelled() || self.done.is_cancelled()
    }
    /// Wait for owner termination. An idle TCP peer's disconnect may only be
    /// detected on the next read, write or network change.
    pub async fn closed(&self) {
        self.done.cancelled().await
    }
    /// Drain local ownership, allowing up to two seconds for transport shutdown.
    /// A successful close gives no remote delivery guarantee. Obtain a receipt first.
    pub async fn close(&mut self) -> Result<()> {
        if !self.is_closed() {
            let _ = timeout(seconds(2), self.command(Operation::Close)).await;
        }
        self.stop.cancel();
        self.closed().await;
        Ok(())
    }
    pub async fn send_record(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.max {
            return Err(Error::PolicyDenied);
        }
        self.command(Operation::Send(bytes.to_vec())).await?;
        Ok(())
    }
    pub async fn recv_record(&mut self, max: usize) -> Result<Vec<u8>> {
        if max > self.max {
            return Err(Error::PolicyDenied);
        }
        self.command(Operation::Receive(max)).await
    }
    async fn command(&mut self, op: Operation) -> Result<Vec<u8>> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let guard = self.stop.clone().drop_guard();
        let (done, rx) = oneshot::channel();
        self.tx
            .send(Command { op, done })
            .await
            .map_err(|_| Error::Interrupted)?;
        let result = rx.await.map_err(|_| Error::Interrupted)??;
        guard.disarm();
        Ok(result)
    }
    pub(crate) fn activate(
        path: Path,
        peer: EndpointId,
        metadata: Metadata,
        state: Arc<State>,
        epoch: &Epoch,
        pair: Arc<Pair>,
        link: network::Link,
    ) -> Result<Self> {
        state.check(peer)?;
        if epoch.stop.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let slot = permit(&state.connections)?;
        pair.commit()?;
        let (tx, mut rx) = mpsc::channel::<Command>(1);
        let stop = epoch.stop.child_token();
        let token = stop.clone();
        let done = CancellationToken::new();
        let finish = done.clone().drop_guard();
        let limits = state.limits;
        let owner = Arc::downgrade(&state);
        let generation = epoch.clone();
        epoch.tasks.spawn(async move {
            let _finish = finish;
            let _resources = (slot, pair);
            let mut path = path;
            let check = async {
                loop {
                    tokio::time::sleep(seconds(5)).await;
                    if !state
                        .snapshot(&generation)
                        .await
                        .is_ok_and(|s| s.links.contains(&link))
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = token.cancelled() => {},
                _ = tokio::time::sleep(limits.age) => {},
                _ = check => {},
                _ = path.serve(&mut rx, &state, peer, metadata) => {},
            }
        });
        Ok(Self {
            owner,
            peer,
            metadata,
            max: limits.record_bytes,
            stop,
            done,
            tx,
        })
    }
}
