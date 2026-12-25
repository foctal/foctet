//! Authenticated, single-stream native clients. Use separate ALPN identifiers
//! for each service and carrier. No application bytes are retried.
use crate::{
    SplitIo,
    selection::{DialError, Preference, Selected},
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, timeout_at},
};

pub use crate::selection::Protocol;

/// Failure before the application takes ownership of a stream.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid server name, ALPN, deadline or early data policy.
    #[error("invalid native client configuration")]
    Configuration,
    /// Missing identity or incorrect negotiated protocol or address.
    #[error("unexpected carrier identity, ALPN or remote address")]
    Authentication,
    /// The connection or first stream exceeded the establishment budget.
    #[error("carrier deadline exceeded")]
    Timeout,
    /// UDP endpoint setup failed.
    #[error(transparent)]
    Endpoint(#[from] quion::EndpointError),
    /// QUIC handshake or stream failure.
    #[error(transparent)]
    Quic(#[from] quion::ConnectionError),
    /// TCP connection failure.
    #[error(transparent)]
    Tcp(#[from] io::Error),
    /// TLS or multiplexing failure.
    #[error(transparent)]
    Muxtls(#[from] muxtls::Error),
}

/// Immutable TLS trust policy and server name shared by both carriers.
#[derive(Clone)]
pub struct Client {
    tls: rustls::ClientConfig,
    name: String,
    budget: Duration,
}

impl Client {
    /// Supply a verifying rustls configuration, including any client certificate.
    /// ALPN is set per dial. Disable 0-RTT and leave ALPN empty in the input.
    /// Each connection performs fresh certificate authentication.
    pub fn new(mut tls: rustls::ClientConfig, name: impl Into<String>) -> Result<Self, Error> {
        let name = name.into();
        if tls.enable_early_data
            || !tls.alpn_protocols.is_empty()
            || rustls::pki_types::ServerName::try_from(name.as_str()).is_err()
        {
            return Err(Error::Configuration);
        }
        tls.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            tls,
            name,
            budget: Duration::from_secs(3),
        })
    }

    /// Set a per-carrier deadline covering connection setup and stream opening.
    pub fn with_timeout(mut self, budget: Duration) -> Result<Self, Error> {
        if budget.is_zero() || Instant::now().checked_add(budget).is_none() {
            return Err(Error::Configuration);
        }
        self.budget = budget;
        Ok(self)
    }

    /// Dial one authorized destination using the selected policy.
    pub async fn dial(
        &self,
        preference: Preference,
        address: SocketAddr,
        quic_alpn: &[u8],
        mux_alpn: &[u8],
    ) -> Result<Stream, DialError<Error>> {
        match preference
            .dial(
                || self.open(Protocol::Quic, address, quic_alpn),
                || self.open(Protocol::Muxtls, address, mux_alpn),
            )
            .await?
        {
            Selected::Quic(io) | Selected::Tls(io) => Ok(io),
        }
    }

    /// Open a single carrier. Only transport unavailability before the
    /// handshake completes can authorize a subsequent alternative dial.
    pub async fn open(
        &self,
        protocol: Protocol,
        address: SocketAddr,
        alpn: &[u8],
    ) -> Result<Stream, DialError<Error>> {
        if !(1..=255).contains(&alpn.len())
            || address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
        {
            return Err(Error::Configuration.into());
        }
        let deadline = Instant::now()
            .checked_add(self.budget)
            .ok_or(Error::Configuration)?;
        let mut tls = self.tls.clone();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let unavailable = |_| DialError::Unavailable(Error::Timeout);
        let (inner, leaf) = match protocol {
            Protocol::Quic => {
                let bind = if address.is_ipv4() {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                };
                let ep = Box::new(ClientEndpoint(
                    quion::Endpoint::client(bind).map_err(Error::from)?,
                ));
                let mut limits = quion::TransportConfig::default();
                limits
                    .set_disable_active_migration(true)
                    .set_initial_max_streams_uni(0u32.into())
                    .set_initial_max_streams_bidi(0u32.into())
                    .set_max_buffered_qlog_events(0);
                ep.0.set_default_client_config(
                    quion::ClientConfig::builder()
                        .with_rustls_config(tls)
                        .with_alpn_protocols([alpn.to_vec()])
                        .with_transport_config(limits)
                        .build(),
                );
                let connecting = ep.0.connect(address, &self.name).map_err(Error::from)?;
                let conn = match timeout_at(deadline, connecting).await {
                    Err(_) | Ok(Err(quion::ConnectionError::TimedOut)) => {
                        // A peer rejecting TLS can leave the handshake pending.
                        // This private endpoint has exactly one destination.
                        let stats = ep.0.stats();
                        return Err(if stats.packets_sent > 0 && stats.packets_received == 0 {
                            DialError::Unavailable(Error::Timeout)
                        } else {
                            DialError::Terminal(Error::Timeout)
                        });
                    }
                    Ok(result) => result.map_err(Error::from)?,
                };
                if conn.alpn_protocol().as_deref() != Some(alpn) || conn.remote_address() != address
                {
                    return Err(Error::Authentication.into());
                }
                let leaf = conn.peer_identity().ok_or(Error::Authentication)?;
                let (tx, rx) = timeout_at(deadline, conn.open_bi())
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(Error::from)?;
                (
                    Inner::Quic {
                        io: SplitIo::from_split(rx, tx),
                        _connection: conn,
                        _endpoint: ep,
                    },
                    leaf,
                )
            }
            Protocol::Muxtls => {
                let config = muxtls::ClientConfig::from_rustls(tls).map_err(Error::from)?;
                let ep = muxtls::Endpoint::client(config).with_limits(muxtls::Limits {
                    max_open_streams: 1,
                    ..Default::default()
                });
                let tcp = timeout_at(deadline, tokio::net::TcpStream::connect(address))
                    .await
                    .map_err(unavailable)?
                    .map_err(|e| match e.kind() {
                        io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::TimedOut => DialError::Unavailable(Error::Tcp(e)),
                        _ => DialError::Terminal(Error::Tcp(e)),
                    })?;
                tcp.set_nodelay(true).map_err(Error::from)?;
                let connecting = ep.connect_from(tcp, &self.name).map_err(Error::from)?;
                let conn = timeout_at(deadline, connecting)
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(Error::from)?;
                let leaf = conn
                    .peer_identity()
                    .and_then(|id| id.certificates().first())
                    .ok_or(Error::Authentication)?
                    .as_ref()
                    .to_vec();
                let (tx, rx) = timeout_at(deadline, conn.open_bi())
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(Error::from)?;
                (
                    Inner::Mux {
                        io: SplitIo::from_split(rx, tx),
                        _connection: conn,
                    },
                    leaf,
                )
            }
        };
        Ok(Stream {
            inner,
            leaf,
            address,
        })
    }
}

// Bound the lifetime of the private UDP driver, including cancelled dials.
struct ClientEndpoint(quion::Endpoint);
impl Drop for ClientEndpoint {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Inner {
    Quic {
        io: SplitIo<quion::RecvStream, quion::SendStream>,
        _connection: quion::Connection,
        _endpoint: Box<ClientEndpoint>,
    },
    Mux {
        io: SplitIo<muxtls::RecvStream, muxtls::SendStream>,
        _connection: muxtls::Connection,
    },
}

/// One authenticated ordered stream and its connection. Keep it alive
/// until the application has received confirmation of delivery.
pub struct Stream {
    inner: Inner,
    leaf: Vec<u8>,
    address: SocketAddr,
}

impl Stream {
    /// Actual carrier, suitable for status displays.
    pub fn protocol(&self) -> Protocol {
        match self.inner {
            Inner::Quic { .. } => Protocol::Quic,
            Inner::Mux { .. } => Protocol::Muxtls,
        }
    }
    /// Authenticated server leaf in DER encoding.
    pub fn peer_leaf(&self) -> &[u8] {
        &self.leaf
    }
    /// Connected socket destination.
    pub fn remote_address(&self) -> SocketAddr {
        self.address
    }
    fn io(&mut self) -> Pin<&mut (dyn Ordered + Send)> {
        match &mut self.inner {
            Inner::Quic { io, .. } => Pin::new(io),
            Inner::Mux { io, .. } => Pin::new(io),
        }
    }
}

trait Ordered: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Ordered for T {}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.io().poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io().poll_shutdown(cx)
    }
}
