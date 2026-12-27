//! Accept one ordered stream per authenticated connection.
use super::*;
#[cfg(feature = "dual-server")]
use foctet_relay::{MUXTLS_ALPN, QUIC_ALPN};
#[cfg(feature = "dual-server")]
use foctet_transport::SplitIo;

pub(super) trait Stream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

pub(super) enum Owner {
    Tls,
    #[cfg(feature = "dual-server")]
    Mux(muxtls::Connection),
    #[cfg(feature = "dual-server")]
    Quic(Quic),
}

#[cfg(feature = "dual-server")]
pub(super) struct Quic {
    connection: quion::Connection,
    forwarding: bool,
}
#[cfg(feature = "dual-server")]
impl Drop for Quic {
    fn drop(&mut self) {
        if self.forwarding {
            // Discard pending writes immediately, including on revocation.
            self.connection.abort();
        } else {
            // No forwarded bytes exist during admission. Signal rejection
            // without disclosing which admission check failed.
            self.connection.close(1u32.into(), b"");
        }
    }
}

#[cfg(feature = "dual-server")]
impl Drop for Owner {
    fn drop(&mut self) {
        // ACL removal must also discard pending multiplexed writes.
        if let Self::Mux(conn) = self {
            conn.abort();
        }
    }
}

pub(super) enum Incoming {
    Tls(TcpStream, TlsAcceptor),
    #[cfg(feature = "dual-server")]
    Mux(TcpStream, Arc<muxtls::Endpoint>),
    #[cfg(feature = "dual-server")]
    Quic(Quic),
}

enum Listener {
    Tls(TcpListener, TlsAcceptor),
    #[cfg(feature = "dual-server")]
    Mux(Arc<muxtls::Endpoint>),
}

pub(super) struct Listeners {
    pub address: SocketAddr,
    tcp: Option<Listener>,
    #[cfg(feature = "dual-server")]
    udp: Option<(quion::Endpoint, quion::EndpointServerUdpDriverHandle)>,
}

impl Listeners {
    pub async fn bind(
        mut address: SocketAddr,
        config: ServerConfig,
        _clients: usize,
    ) -> Result<Self, Failure> {
        let mode = match std::env::var("FOCTET_RELAY_TRANSPORT") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => if cfg!(feature = "dual-server") {
                "dual"
            } else {
                "tls"
            }
            .into(),
            Err(e) => return Err(e.into()),
        };
        let tcp = match mode.as_str() {
            "tls" => {
                let listener = TcpListener::bind(address).await?;
                address = listener.local_addr()?;
                Some(Listener::Tls(
                    listener,
                    TlsAcceptor::from(Arc::new(config.clone())),
                ))
            }
            #[cfg(feature = "dual-server")]
            "muxtls" | "dual" => {
                let mut tls = config.clone();
                tls.alpn_protocols = vec![MUXTLS_ALPN.to_vec()];
                let ep = muxtls::Endpoint::server(address, muxtls::ServerConfig::from_rustls(tls)?)
                    .await?
                    .with_handshake_timeout(Duration::from_secs(5))
                    .with_limits(muxtls::Limits {
                        max_open_streams: 1,
                        ..Default::default()
                    });
                address = ep.local_addr()?;
                Some(Listener::Mux(Arc::new(ep)))
            }
            #[cfg(feature = "dual-server")]
            "quic" => None,
            _ => return Err("unsupported FOCTET_RELAY_TRANSPORT for this build".into()),
        };
        #[cfg(feature = "dual-server")]
        let udp = if matches!(mode.as_str(), "dual" | "quic") {
            let mut transport = quion::TransportConfig::default();
            transport
                .set_max_connections(_clients)
                .set_max_pending_handshakes(_clients.min(128))
                .set_max_established_connections(_clients)
                .set_disable_active_migration(true)
                .set_retry_enabled(true)
                .set_initial_max_streams_uni(0u32.into())
                .set_initial_max_streams_bidi(1u32.into())
                // This also bounds receive reassembly slots. A single busy
                // stream can have hundreds of packets awaiting a relay write.
                .set_initial_max_data((512u32 * 1024).into())
                .set_initial_max_stream_data_bidi_remote((512u32 * 1024).into())
                .set_max_stream_metadata_entries(1024)
                .set_max_endpoint_memory_bytes(64 * 1024 * 1024)
                .set_max_buffered_qlog_events(0);
            let cfg = quion::ServerConfig::builder()
                .with_rustls_config(config)
                .with_alpn_protocols([QUIC_ALPN.to_vec()])
                .with_transport_config(transport)
                .build()?;
            let ep = quion::Endpoint::server(cfg, address)?;
            address = ep.local_addr();
            let driver = ep.spawn_default_server_udp_driver(65535)?;
            Some((ep, driver))
        } else {
            None
        };
        Ok(Self {
            address,
            tcp,
            #[cfg(feature = "dual-server")]
            udp,
        })
    }
    pub async fn accept(&self) -> Result<(Incoming, SocketAddr), Failure> {
        let tcp = async {
            match &self.tcp {
                Some(Listener::Tls(listener, tls)) => {
                    let (s, peer) = listener.accept().await?;
                    Ok((Incoming::Tls(s, tls.clone()), peer))
                }
                #[cfg(feature = "dual-server")]
                Some(Listener::Mux(ep)) => {
                    let (s, peer) = ep.accept_tcp().await.map_err(|e| match e {
                        muxtls::Error::Io(io) => Failure::from(io),
                        error => Failure::from(error),
                    })?;
                    Ok((Incoming::Mux(s, ep.clone()), peer))
                }
                None => std::future::pending().await,
            }
        };
        #[cfg(feature = "dual-server")]
        if let Some((ep, _)) = &self.udp {
            tokio::select! {
                result=tcp=>return result,
                incoming=ep.accept()=>{
                    let connection = incoming.ok_or("QUIC endpoint closed")?.await?;
                    let peer = connection.remote_address();
                    return Ok((Incoming::Quic(Quic { connection, forwarding: false }),peer))
                }
            }
        }
        tcp.await
    }

    pub fn check(&self) -> Result<(), Failure> {
        #[cfg(feature = "dual-server")]
        if self
            .udp
            .as_ref()
            .is_some_and(|(_, driver)| driver.is_finished())
        {
            return Err("QUIC driver stopped".into());
        }
        Ok(())
    }
}

impl Incoming {
    pub async fn authenticate(self) -> Result<([u8; 32], Owner, Option<Box<dyn Stream>>), Failure> {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        match self {
            Self::Tls(socket, acceptor) => {
                socket.set_nodelay(true)?;
                let stream = acceptor.accept(socket).await?;
                let cert = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .ok_or_else(denied)?;
                Ok((
                    Sha256::digest(cert.as_ref()).into(),
                    Owner::Tls,
                    Some(Box::new(stream)),
                ))
            }
            #[cfg(feature = "dual-server")]
            Self::Mux(socket, ep) => {
                socket.set_nodelay(true)?;
                let connection = ep.accept_from(socket).await?;
                let cert = connection
                    .peer_identity()
                    .and_then(|id| id.certificates().first())
                    .ok_or_else(denied)?;
                Ok((
                    Sha256::digest(cert.as_ref()).into(),
                    Owner::Mux(connection),
                    None,
                ))
            }
            #[cfg(feature = "dual-server")]
            Self::Quic(q) => {
                if q.connection.alpn_protocol().as_deref() != Some(QUIC_ALPN) {
                    return Err(denied().into());
                }
                let cert = q.connection.peer_identity().ok_or_else(denied)?;
                Ok((Sha256::digest(cert).into(), Owner::Quic(q), None))
            }
        }
    }
}

impl Owner {
    #[cfg(feature = "dual-server")]
    pub async fn reject_unlisted(&self) {
        if let Self::Quic(q) = self {
            // A close before the client finishes opening its first stream
            // can be lost during handshake confirmation. Allow one bounded
            // opportunity to open it. Never read a circuit or forward bytes.
            let _ = timeout(Duration::from_millis(250), q.connection.accept_bi()).await;
        }
    }

    pub fn begin_forwarding(&mut self) {
        #[cfg(feature = "dual-server")]
        if let Self::Quic(q) = self {
            q.forwarding = true;
        }
    }

    pub async fn stream(&self, tls: Option<Box<dyn Stream>>) -> Result<Box<dyn Stream>, Failure> {
        match self {
            Self::Tls => tls.ok_or_else(|| "missing TLS stream".into()),
            #[cfg(feature = "dual-server")]
            Self::Mux(conn) => {
                let (tx, rx) = conn.accept_bi().await?;
                Ok(Box::new(SplitIo::from_split(rx, tx)))
            }
            #[cfg(feature = "dual-server")]
            Self::Quic(q) => {
                let (tx, rx) = q.connection.accept_bi().await?;
                Ok(Box::new(SplitIo::from_split(rx, tx)))
            }
        }
    }
}
