//! Same-socket STUN discovery, UDP hole punching and pinned QUIC streams.
use super::*;
#[cfg(any(feature = "udp-quic", feature = "udp-quion"))]
use foctet_transport::SplitIo;
#[cfg(feature = "udp-quic")]
use std::sync::Arc;
use stun_types::{
    attribute::XorMappedAddress,
    message::{BINDING, Message, MessageClass, MessageWriteVec},
    prelude::*,
};
use tokio::net::UdpSocket;

/// Discovers a reflexive UDP candidate with a caller-authorized STUN server.
/// Only a response from that address with the matching transaction is accepted.
pub async fn discover(socket: &UdpSocket, server: SocketAddr) -> Result<SocketAddr, Error> {
    let req = Message::builder_request(BINDING, MessageWriteVec::new()).finish();
    let transaction = Message::from_bytes(&req)
        .map_err(|_| Error::Offer)?
        .transaction_id();
    let mut buffer = [0u8; 1501];
    for wait in [500, 1000, 2000] {
        socket.send_to(&req, server).await?;
        let response = timeout(Duration::from_millis(wait), async {
            loop {
                let (n, from) = socket.recv_from(&mut buffer).await?;
                if from != server
                    || !(20..=1500).contains(&n)
                    || usize::from(u16::from_be_bytes([buffer[2], buffer[3]])) + 20 != n
                {
                    continue;
                }
                let Ok(msg) = Message::from_bytes(&buffer[..n]) else {
                    continue;
                };
                if !msg.has_method(BINDING)
                    || !msg.has_class(MessageClass::Success)
                    || msg.transaction_id() != transaction
                {
                    continue;
                }
                let mapped = msg
                    .attribute::<XorMappedAddress>()
                    .map_err(|_| Error::Offer)?;
                let addr = mapped.addr(transaction);
                check_addresses(&[addr])?;
                return Ok::<_, Error>(addr);
            }
        })
        .await;
        if let Ok(r) = response {
            return r;
        }
    }
    Err(Error::Timeout)
}

/// Signs UDP/QUIC candidates for the selected negotiation.
pub fn advertise(
    exchange: Exchange,
    local: &IdentityKeyPair,
    peer: PeerIdentity,
    addresses: &[SocketAddr],
) -> Result<Vec<u8>, Error> {
    advertise_for(Transport::Quic, exchange, local, peer, addresses)
}
/// A bounded set of checked direct candidates and the pinned handshake context.
pub struct DirectPath {
    addresses: Vec<SocketAddr>,
    initiate: bool,
    auth: ProductionSessionAuth,
}
impl DirectPath {
    /// Remote addresses authorized by both the signed offer and local policy.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    /// Whether this endpoint opens the QUIC connection and first stream.
    pub fn is_initiator(&self) -> bool {
        self.initiate
    }

    /// Authenticates an existing Quion stream on the approved path. Keep the
    /// connection and its server UDP driver alive for the channel's lifetime.
    #[cfg(feature = "udp-quion")]
    pub async fn open_quion(
        self,
        connection: &quion::Connection,
    ) -> Result<TokioTransportChannel<SplitIo<quion::RecvStream, quion::SendStream>>, Error> {
        if !self.addresses.contains(&connection.remote_address()) {
            return Err(Error::Offer);
        }
        let run = async {
            let (send, recv) = if self.initiate {
                connection.open_bi().await
            } else {
                connection.accept_bi().await
            }?;
            self.authenticate(SplitIo::from_split(recv, send)).await
        };
        timeout(Duration::from_secs(10), run)
            .await
            .map_err(|_| Error::Timeout)?
    }

    /// Establishes the pinned Foctet session on the selected direct carrier.
    pub async fn authenticate<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        self,
        io: T,
    ) -> Result<TokioTransportChannel<T>, Error> {
        let builder = TokioTransportBuilder::new();
        Ok(if self.initiate {
            builder
                .establish_production_initiator(io, Default::default(), self.auth)
                .await?
        } else {
            builder
                .establish_production_responder(io, Default::default(), self.auth)
                .await?
        })
    }
}
/// Validates candidates and opens NAT bindings with bounded STUN indications.
/// Transfer this socket to the QUIC backend after both peers have exchanged offers.
pub async fn prepare(
    socket: &UdpSocket,
    remote: &[u8],
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    allow: impl Fn(SocketAddr) -> bool,
) -> Result<DirectPath, Error> {
    prepare_inner(socket, remote, exchange, local, peer, allow, false).await
}

/// Require exactly one signed destination before sending any UDP indication.
pub async fn prepare_single(
    socket: &UdpSocket,
    remote: &[u8],
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    allow: impl Fn(SocketAddr) -> bool,
) -> Result<DirectPath, Error> {
    prepare_inner(socket, remote, exchange, local, peer, allow, true).await
}

async fn prepare_inner(
    socket: &UdpSocket,
    remote: &[u8],
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    allow: impl Fn(SocketAddr) -> bool,
    single: bool,
) -> Result<DirectPath, Error> {
    let offer = verified_offer(remote, peer, local.public_key())?;
    if (single && offer.addresses.len() != 1)
        || offer.exchange != exchange
        || offer.transport != Transport::Quic
        || local.public_key() == peer.public_key
    {
        return Err(Error::Offer);
    }
    let addresses: Vec<_> = offer.addresses.into_iter().filter(|a| allow(*a)).collect();
    if addresses.is_empty() {
        return Err(Error::Exhausted);
    }
    let indication = Message::builder_indication(BINDING, MessageWriteVec::new()).finish();
    for addr in &addresses {
        socket.send_to(&indication, *addr).await?;
    }
    direct_path(addresses, exchange, local, peer)
}

pub(super) fn direct_path(
    addresses: Vec<SocketAddr>,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
) -> Result<DirectPath, Error> {
    let initiate = local.public_key() < peer.public_key;
    let mut context = b"foctet direct quic v1\0".to_vec();
    context.extend_from_slice(&exchange.namespace);
    context.extend_from_slice(&exchange.id);
    let auth = ProductionSessionAuth::pinned_identity(local, peer)
        .with_channel_binding(ChannelBinding::new(context)?);
    Ok(DirectPath {
        addresses,
        initiate,
        auth,
    })
}
#[cfg(feature = "udp-quic")]
/// The lower Ed25519 identity is the TLS client. Configure trusted roots and a
/// matching server name at that endpoint. The responder supplies its certificate.
pub enum TlsRole {
    /// Validating QUIC client configuration and expected DNS name.
    Client(quinn::ClientConfig, String),
    /// QUIC listener with its TLS certificate.
    Server(quinn::ServerConfig),
}
/// Authenticated Foctet data stream and its owning QUIC endpoint.
#[cfg(feature = "udp-quic")]
pub struct DirectQuic {
    /// The pinned Foctet stream for application data.
    pub channel: TokioTransportChannel<SplitIo<quinn::RecvStream, quinn::SendStream>>,
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
}
#[cfg(feature = "udp-quic")]
impl DirectQuic {
    /// Current remote UDP address of the authenticated QUIC connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Waits for connection closure and reports the transport reason.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.connection.closed().await
    }

    /// Closes the connection and drains the endpoint. Await any outstanding
    /// application receipts before calling this operation.
    pub async fn close(self) {
        self.connection.close(0u32.into(), b"");
        self.endpoint.wait_idle().await;
    }
}
/// Sends bounded STUN indications to authorized signed candidates and gives
/// that exact socket to QUIC. The successful path must finish mutual Foctet authentication.
#[cfg(feature = "udp-quic")]
pub async fn connect(
    socket: UdpSocket,
    remote: &[u8],
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    tls: TlsRole,
    allow: impl Fn(SocketAddr) -> bool,
) -> Result<DirectQuic, Error> {
    let initiate = local.public_key() < peer.public_key;
    if initiate != matches!(tls, TlsRole::Client(..)) {
        return Err(Error::Offer);
    }
    timeout(Duration::from_secs(24), async {
        let path = prepare(&socket, remote, exchange, local, peer, allow).await?;
        let (server, client) = match tls {
            TlsRole::Client(c, n) => (None, Some((c, n))),
            TlsRole::Server(s) => (Some(s), None),
        };
        let endpoint = quinn::Endpoint::new(
            Default::default(),
            server,
            socket.into_std()?,
            Arc::new(quinn::TokioRuntime),
        )?;
        establish(endpoint, path, client, Duration::from_secs(3)).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

#[cfg(feature = "udp-quic")]
pub(super) async fn establish(
    endpoint: quinn::Endpoint,
    path: DirectPath,
    client: Option<(quinn::ClientConfig, String)>,
    handshake_timeout: Duration,
) -> Result<DirectQuic, Error> {
    let initiate = path.is_initiator();
    let addrs = path.addresses();
    let connection = if let Some((cfg, name)) = client {
        let mut conn = None;
        for &addr in addrs {
            if let Ok(connecting) = endpoint.connect_with(cfg.clone(), addr, &name)
                && let Ok(Ok(c)) = timeout(handshake_timeout, connecting).await
            {
                conn = Some(c);
                break;
            }
        }
        conn.ok_or(Error::Exhausted)?
    } else {
        loop {
            let incoming = endpoint.accept().await.ok_or(Error::Exhausted)?;
            if !addrs.contains(&incoming.remote_address()) {
                incoming.ignore();
                continue;
            }
            if !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            break incoming.await.map_err(|_| Error::Exhausted)?;
        }
    };
    let (send, recv) = if initiate {
        connection.open_bi().await
    } else {
        connection.accept_bi().await
    }
    .map_err(|_| Error::Exhausted)?;
    let io = SplitIo::from_split(recv, send);
    let channel = path.authenticate(io).await?;
    Ok(DirectQuic {
        channel,
        connection,
        endpoint,
    })
}
