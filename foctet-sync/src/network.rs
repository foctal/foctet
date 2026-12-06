//! Bounded request/response protocol over an authenticated Foctet channel.
use super::*;
use crate::rpc::{Request, Response};
use foctet_core::{ChannelBinding, IdentityKeyPair, ProductionSessionAuth};
use foctet_transport::{TokioTransportBuilder, TokioTransportChannel};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
fn auth(
    local: IdentityKeyPair,
    peer: PeerIdentity,
    ns: Id,
) -> Result<ProductionSessionAuth, Error> {
    let mut context = b"foctet sync gateway rpc v1\0".to_vec();
    context.extend_from_slice(&ns);
    Ok(ProductionSessionAuth::pinned_identity(local, peer)
        .with_channel_binding(ChannelBinding::new(context).map_err(|_| Error::Invalid)?))
}
/// Reusable authenticated gateway client. Dropping it closes the connection.
pub struct Client<T> {
    channel: TokioTransportChannel<T>,
    failed: bool,
}
impl<T: AsyncRead + AsyncWrite + Unpin> Client<T> {
    /// Pins the gateway in addition to end-to-end archive and directory pins.
    pub async fn connect(
        mut io: T,
        ns: Id,
        local: IdentityKeyPair,
        gateway: PeerIdentity,
    ) -> Result<Self, Error> {
        let id = local.public_key();
        let mut channel = tokio::time::timeout(Duration::from_secs(10), async {
            io.write_all(&id).await.map_err(|_| Error::Storage)?;
            io.flush().await.map_err(|_| Error::Storage)?;
            TokioTransportBuilder::new()
                .establish_production_initiator(io, Default::default(), auth(local, gateway, ns)?)
                .await
                .map_err(|_| Error::Unauthorized)
        })
        .await
        .map_err(|_| Error::Storage)??;
        channel
            .core_channel_mut()
            .framed_mut()
            .set_max_ciphertext_len(MAX_ENVELOPE + 4096);
        Ok(Self {
            channel,
            failed: false,
        })
    }
    async fn request(&mut self, req: Request) -> Result<Response, Error> {
        if self.failed {
            return Err(Error::Storage);
        }
        self.failed = true;
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            self.channel
                .send_application(&req.to_bytes()?)
                .await
                .map_err(|_| Error::Storage)?;
            Response::from_bytes(
                &self
                    .channel
                    .recv_application()
                    .await
                    .map_err(|_| Error::Storage)?,
            )
        })
        .await
        .map_err(|_| Error::Storage)??;
        self.failed = false;
        if let Response::Rejected(e) = result {
            return Err(e.into());
        }
        Ok(result)
    }
    /// Publishes or reconciles the same signed delivery.
    pub async fn publish(&mut self, env: &Envelope) -> Result<u64, Error> {
        match self.request(Request::Publish(env.clone())).await? {
            Response::Accepted(c) if c > 0 => Ok(c),
            _ => Err(Error::Invalid),
        }
    }
    /// Fetches the next authorized delivery after a cursor.
    pub async fn next(
        &mut self,
        after: u64,
        history: bool,
    ) -> Result<Option<(u64, Envelope)>, Error> {
        match self.request(Request::Fetch { after, history }).await? {
            Response::Page(p) if p.is_empty() => Ok(None),
            Response::Page(mut p) if p.len() == 1 && p[0].0 > after => Ok(p.pop()),
            _ => Err(Error::Invalid),
        }
    }
    /// Submits a durable-commit receipt. Repeating an accepted receipt is safe.
    pub async fn acknowledge(&mut self, r: &Receipt) -> Result<(), Error> {
        match self.request(Request::Ack(r.clone())).await? {
            Response::Done => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
    /// Fetches evidence for local verification against the original delivery.
    pub async fn receipts(&mut self, env: &Envelope) -> Result<Vec<Receipt>, Error> {
        match self.request(Request::Receipts(env.commitment())).await? {
            Response::Receipts(rs) if rs.len() <= MAX_DEVICES => {
                for r in &rs {
                    r.verify(env)?;
                }
                Ok(rs)
            }
            _ => Err(Error::Invalid),
        }
    }
    /// Requests logical deletion of the caller's delivery.
    pub async fn delete(&mut self, env: &Envelope) -> Result<(), Error> {
        match self.request(Request::Delete(env.commitment())).await? {
            Response::Done => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
    /// Downloads the authority-signed directory. Verify against an independent
    /// authority pin and a trusted epoch before using any advertised device.
    pub async fn directory(&mut self) -> Result<Vec<u8>, Error> {
        match self.request(Request::Directory).await? {
            Response::Directory(d) => Ok(d),
            _ => Err(Error::Invalid),
        }
    }
}

#[cfg(feature = "server")]
/// Serves one bounded, authenticated session. The caller enforces shared admission limits.
pub async fn serve<T: AsyncRead + AsyncWrite + Unpin, B: gateway::Backend>(
    io: T,
    local: IdentityKeyPair,
    ns: Id,
    gw: &mut gateway::Gateway<B>,
) -> Result<(), Error> {
    serve_with_limit(
        io,
        local,
        ns,
        gw,
        &foctet_transport::HandshakeRateLimiter::new(64., 128),
    )
    .await
}

#[cfg(feature = "server")]
/// Serves one session with an operation budget shared across gateway connections.
pub async fn serve_with_limit<T: AsyncRead + AsyncWrite + Unpin, B: gateway::Backend>(
    mut io: T,
    local: IdentityKeyPair,
    ns: Id,
    gw: &mut gateway::Gateway<B>,
    operations: &foctet_transport::HandshakeRateLimiter,
) -> Result<(), Error> {
    use tokio::io::AsyncReadExt;
    let mut id = [0; 32];
    tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut id))
        .await
        .map_err(|_| Error::Storage)?
        .map_err(|_| Error::Storage)?;
    gw.authorized_directory(id).await?;
    let mut channel = TokioTransportBuilder::new()
        .establish_production_responder(
            io,
            Default::default(),
            auth(local, PeerIdentity::new(id), ns)?,
        )
        .await
        .map_err(|_| Error::Unauthorized)?;
    channel
        .core_channel_mut()
        .framed_mut()
        .set_max_ciphertext_len(MAX_ENVELOPE + 4096);
    for _ in 0..256 {
        tokio::time::timeout(Duration::from_secs(30), async {
            let req = Request::from_bytes(
                &channel
                    .recv_application()
                    .await
                    .map_err(|_| Error::Storage)?,
            )?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::Storage)?
                .as_secs();
            let response = if operations.admit().is_ok() {
                crate::rpc::handle(gw, id, now, req).await
            } else {
                Response::Rejected(crate::rpc::Fault::Quota)
            };
            channel
                .send_application(&response.to_bytes()?)
                .await
                .map_err(|_| Error::Storage)
        })
        .await
        .map_err(|_| Error::Storage)??;
    }
    channel.close().await.map_err(|_| Error::Storage)
}

/// Runs a bounded retry loop with exponential backoff and random jitter.
/// Use for idempotent operations. Each attempt must open a fresh channel after
/// an ambiguous network failure and reuse the original signed data.
pub async fn retry<T, F, Fut>(attempts: u8, mut operation: F) -> Result<T, Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    if !(1..=8).contains(&attempts) {
        return Err(Error::Invalid);
    }
    for step in 0..attempts {
        match operation().await {
            Err(Error::Storage | Error::Conflict) if step + 1 < attempts => {
                let mut random = [0; 2];
                getrandom::fill(&mut random).map_err(|_| Error::Storage)?;
                let ceiling = 100u64 << step;
                let delay = ceiling / 2 + u64::from(u16::from_le_bytes(random)) % (ceiling / 2 + 1);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            result => return result,
        }
    }
    unreachable!("positive bounded retry count")
}

#[cfg(feature = "journal")]
impl<T: AsyncRead + AsyncWrite + Unpin> Client<T> {
    /// Uploads one outbox page and verifies available receipts. Returns the
    /// last sequence scanned. Start the next pass at zero to revisit partial fan-out.
    pub async fn upload_page(
        &mut self,
        journal: &crate::journal::Journal,
        ns: Id,
        writer: Key,
        after: u64,
    ) -> Result<Option<u64>, Error> {
        let mut last = None;
        for envelope in journal.outbox_after(ns, writer, after).await? {
            self.publish(&envelope).await?;
            let receipts = self.receipts(&envelope).await?;
            if receipts
                .iter()
                .map(Receipt::device)
                .collect::<BTreeSet<_>>()
                .len()
                == envelope.recipients().len()
            {
                journal.finish(&envelope, &receipts).await?;
            }
            last = Some(envelope.sequence());
        }
        Ok(last)
    }
    /// Verifies one pending envelope against its trusted historical roster,
    /// commits it locally, then submits the receipt. On interruption, restart at zero.
    pub async fn download_one(
        &mut self,
        journal: &crate::journal::Journal,
        scope: Id,
        authority: PeerIdentity,
        identity: &dyn HandshakeSigner,
        key_for: impl FnOnce(u64) -> Result<Key, Error>,
        after: u64,
    ) -> Result<Option<u64>, Error> {
        let Some((cursor, envelope)) = self.next(after, false).await? else {
            return Ok(None);
        };
        let directory = journal
            .directory(scope, envelope.epoch(), authority)
            .await?;
        let receipt = journal
            .accept(&envelope, &directory, identity, key_for(envelope.epoch())?)
            .await?;
        self.acknowledge(&receipt).await?;
        Ok(Some(cursor))
    }
}
