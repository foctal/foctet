//! Quion adapter for an authorized, single-peer ICE path.
use super::*;
use foctet_transport::SplitIo;
use socket::NominatedSocket;
use std::{
    sync::Mutex,
    task::{Context, Poll},
};

pub(super) struct Path {
    socket: NominatedSocket,
    buffered: Mutex<Option<Vec<u8>>>,
}

impl Path {
    pub(super) fn new(socket: NominatedSocket) -> Self {
        Self {
            socket,
            buffered: Mutex::new(None),
        }
    }
}

impl std::fmt::Debug for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NominatedPath")
    }
}

impl quion::PacketIo for Path {
    fn local_addr(&self) -> SocketAddr {
        self.socket.local
    }
    fn try_send(&self, remote: SocketAddr, data: &[u8]) -> io::Result<()> {
        self.socket.send(remote, data)
    }
    fn try_recv(&self) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        self.socket.check_consent()?;
        let mut slot = self
            .buffered
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let packet = match slot.take() {
            Some(packet) => packet,
            None => match self
                .socket
                .packets
                .lock()
                .map_err(|_| io::ErrorKind::BrokenPipe)?
                .try_recv()
            {
                Ok(packet) => packet,
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            },
        };
        Ok(Some((packet, self.socket.remote)))
    }
    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<()> {
        let Ok(mut slot) = self.buffered.lock() else {
            return Poll::Ready(());
        };
        if slot.is_some() || self.socket.check_consent().is_err() {
            return Poll::Ready(());
        }
        let Ok(mut queue) = self.socket.packets.lock() else {
            return Poll::Ready(());
        };
        // A cancelled wait must leave the first packet available to try_recv.
        queue.poll_recv(cx).map(|packet| *slot = packet)
    }
}

/// Required ALPN on the nominated QUIC path.
pub const QUION_ALPN: &[u8] = b"foctet-ice-quic/1";

/// The lower identity acts as the QUIC client. Configure only [`QUION_ALPN`],
/// trusted roots and server name. The adapter disables active migration.
pub enum QuionRole {
    /// Client policy and authenticated server name.
    Client(quion::ClientConfig, String),
    /// Server policy with a certificate and private key.
    Server(quion::ServerConfig),
}

struct Owner {
    endpoint: quion::Endpoint,
    driver: Option<quion::EndpointServerUdpDriverHandle>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.endpoint.abort();
        if let Some(driver) = &self.driver {
            driver.abort();
        }
    }
}

/// A pinned channel and the ICE and QUIC drivers that keep it alive.
pub struct DirectQuion {
    /// Authenticated, ordered Foctet channel.
    pub channel: TokioTransportChannel<SplitIo<quion::RecvStream, quion::SendStream>>,
    connection: quion::Connection,
    owner: Owner,
}

impl DirectQuion {
    /// The local address selected by ICE.
    pub fn local_address(&self) -> SocketAddr {
        self.owner.endpoint.local_addr()
    }
    /// The authorized peer address.
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }
    /// Wait for transport closure, including loss of the consent driver.
    pub async fn closed(&self) -> quion::ConnectionError {
        self.connection.closed().await
    }
    /// Close after all application receipts have arrived.
    pub async fn close(mut self) {
        self.owner.endpoint.close();
        if let Some(driver) = self.owner.driver.take() {
            let _ = driver.stop().await;
        }
    }
}

impl Gathering {
    /// Perform regular ICE nomination, QUIC and a pinned Foctet handshake.
    /// Dropping this future cancels the generation and releases the path.
    pub async fn connect_quion(
        self,
        offer: &[u8],
        tls: QuionRole,
        allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> Result<DirectQuion, Error> {
        let initiate = self.local.public_key() < self.peer.public_key;
        if initiate != matches!(tls, QuionRole::Client(..)) {
            return Err(Error::Offer);
        }
        let protocols = match &tls {
            QuionRole::Client(cfg, _) => &cfg.alpn_protocols,
            QuionRole::Server(cfg) => &cfg.alpn_protocols,
        };
        if !matches!(protocols.as_slice(), [protocol] if protocol == QUION_ALPN) {
            return Err(Error::Configuration);
        }
        let (socket, path, mut guard) = self.nominate(offer, allow).await?;
        let remote = socket.remote;
        let io = Arc::new(Path::new(socket));
        let (endpoint, client) = match tls {
            QuionRole::Client(mut cfg, name) => {
                cfg.transport.set_disable_active_migration(true);
                let ep = quion::Endpoint::client_from_io(Default::default(), io)
                    .map_err(io::Error::other)?;
                ep.set_default_client_config(cfg);
                (ep, Some(name))
            }
            QuionRole::Server(mut cfg) => {
                cfg.transport
                    .set_disable_active_migration(true)
                    .set_max_connections(1)
                    .set_max_pending_handshakes(1)
                    .set_max_established_connections(1);
                (
                    quion::Endpoint::server_from_io(cfg, io).map_err(io::Error::other)?,
                    None,
                )
            }
        };
        let mut owner = Owner {
            endpoint,
            driver: None,
        };
        let result = timeout(Duration::from_secs(15), async move {
            let connection = if let Some(name) = client {
                owner.endpoint.connect(remote, &name)?.await?
            } else {
                owner.driver = Some(owner.endpoint.spawn_default_server_udp_driver(65535)?);
                owner
                    .endpoint
                    .accept()
                    .await
                    .ok_or(Error::Exhausted)?
                    .await?
            };
            if connection.alpn_protocol().as_deref() != Some(QUION_ALPN) {
                return Err(Error::Offer);
            }
            let channel = path.open_quion(&connection).await?;
            Ok::<_, Error>(DirectQuion {
                channel,
                connection,
                owner,
            })
        })
        .await
        .map_err(|_| Error::Timeout)??;
        guard.0.take();
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quion::PacketIo;
    use tokio::{sync::watch, time::Instant};

    #[tokio::test]
    async fn cancelled_readiness_retains_data_and_consent_is_rechecked() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        let (valid, consent) = watch::channel(Instant::now() + Duration::from_secs(10));
        let (packets, rx) = mpsc::channel(2);
        let driver = tokio::spawn(std::future::pending::<()>());
        let path = Path {
            socket: NominatedSocket {
                local: socket.local_addr().unwrap(),
                socket,
                remote,
                packets: Mutex::new(rx),
                consent,
                driver: driver.abort_handle(),
            },
            buffered: Mutex::new(None),
        };
        assert_eq!(
            path.try_send(path.local_addr(), b"blocked")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        packets.send(vec![7]).await.unwrap();
        packets.send(vec![8]).await.unwrap();
        for _ in 0..2 {
            std::future::poll_fn(|cx| path.poll_readable(cx)).await;
        }
        assert_eq!(path.try_recv().unwrap(), Some((vec![7], remote)));
        valid.send_replace(Instant::now());
        assert_eq!(
            path.try_send(remote, b"expired").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            path.try_recv().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        valid.send_replace(Instant::now() + Duration::from_secs(10));
        drop(valid);
        assert_eq!(
            path.try_send(remote, b"revoked").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(path);
        assert!(driver.await.unwrap_err().is_cancelled());
    }
}
