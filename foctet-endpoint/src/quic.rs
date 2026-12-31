//! Keep UDP ownership from STUN through the final receipt.
use super::*;
use crate::{attempt::Trial, connection::Path};
use foctet_discovery::Candidates;
#[cfg(feature = "ice-quion")]
use foctet_p2p::ice;
use foctet_p2p::{Exchange, udp};
use foctet_transport::{SplitIo, TokioTransportChannel};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use tokio::net::UdpSocket;
const NAME: &str = "peer.foctet.invalid";
const PUNCH: &[u8] = b"foctet-punch/1";

/// The normal WebPKI verifier also validates the TLS handshake signatures.
struct Exact {
    leaf: CertificateDer<'static>,
    inner: Arc<dyn ServerCertVerifier>,
}
impl std::fmt::Debug for Exact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FD01 certificate verifier")
    }
}
impl ServerCertVerifier for Exact {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !chain.is_empty() || cert != &self.leaf {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        self.inner.verify_server_cert(cert, chain, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, s)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, s)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
fn auth<E>(_: E) -> Error {
    Error::Authentication
}
fn client(der: &[u8], alpn: &[u8]) -> Result<quion::ClientConfig> {
    let leaf = CertificateDer::from(der.to_vec());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf.clone()).map_err(auth)?;
    let provider = crate::provider();
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(auth)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(auth)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Exact { leaf, inner }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let mut cfg = quion::ClientConfig::builder()
        .with_rustls_config(tls)
        .with_alpn_protocols([alpn.to_vec()])
        .build();
    cfg.transport.set_disable_active_migration(true);
    Ok(cfg)
}
fn server(alpn: &[u8]) -> Result<(quion::ServerConfig, Vec<u8>)> {
    let mut params = rcgen::CertificateParams::new(vec![NAME.into()]).map_err(auth)?;
    let time = time::OffsetDateTime::now_utc();
    params.not_before = time - time::Duration::minutes(1);
    params.not_after = time + time::Duration::minutes(5);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().map_err(auth)?;
    let cert = params.self_signed(&key).map_err(auth)?;
    let mut cfg = quion::ServerConfig::builder()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .map_err(auth)?
        .with_alpn_protocols([alpn.to_vec()])
        .build()
        .map_err(auth)?;
    cfg.transport
        .set_disable_active_migration(true)
        .set_max_connections(1)
        .set_max_pending_handshakes(1)
        .set_max_established_connections(1);
    Ok((cfg, cert.der().to_vec()))
}

enum Socket {
    Punch(UdpSocket),
    #[cfg(feature = "ice-quion")]
    Ice(Box<ice::Gathering>),
}
pub struct Pending {
    socket: Socket,
    server: Option<quion::ServerConfig>,
}
pub async fn prepare(
    t: &Trial,
    ex: Exchange,
    carrier: Carrier,
) -> Result<(Pending, Vec<u8>, Vec<u8>)> {
    let state = &t.state;
    let ip = t.route.link.ip();
    let socket = UdpSocket::bind((ip, 0)).await?;
    let profile = state.profile.as_ref().ok_or(Error::ProfileUnavailable)?;
    let servers = profile.stun();
    let (socket, offer, alpn) = match carrier {
        Carrier::Punch => {
            let addr = if let Some(server) = servers.iter().find(|a| a.is_ipv4() == ip.is_ipv4()) {
                udp::discover(&socket, *server)
                    .await
                    .map_err(|_| Error::DirectUnavailable)?
            } else {
                socket.local_addr()?
            };
            if !(network::public(addr.ip()) || cfg!(test) && addr.ip().is_loopback())
                || addr.is_ipv4() != ip.is_ipv4()
                || addr.port() < 1024
            {
                return Err(Error::PolicyDenied);
            }
            if !(state.network.disclose)(addr) {
                return Err(Error::PolicyDenied);
            }
            let offer = udp::advertise(ex, &state.key, t.peer.into(), &[addr]).map_err(auth)?;
            (Socket::Punch(socket), offer, PUNCH)
        }
        #[cfg(feature = "ice-quion")]
        Carrier::Ice => {
            let gathering =
                ice::Gathering::new(vec![socket], servers, ex, state.key.clone(), t.peer.into())
                    .await
                    .map_err(|_| Error::DirectUnavailable)?;
            let offer = gathering
                .offer_with_policy(|a| state.internet.disclose(a) && (state.network.disclose)(a))
                .map_err(|_| Error::PolicyDenied)?;
            (Socket::Ice(Box::new(gathering)), offer, ice::QUION_ALPN)
        }
        _ => return Err(Error::Unsupported),
    };
    let (server, leaf) = if state.id() > t.peer {
        let (s, l) = server(alpn)?;
        (Some(s), l)
    } else {
        (None, vec![])
    };
    Ok((Pending { socket, server }, leaf, offer))
}
struct Owner {
    endpoint: quion::Endpoint,
    driver: Option<quion::EndpointServerUdpDriverHandle>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.endpoint.abort();
        if let Some(d) = &self.driver {
            d.abort()
        }
    }
}
pub struct Punched {
    pub channel: TokioTransportChannel<SplitIo<quion::RecvStream, quion::SendStream>>,
    _connection: quion::Connection,
    _owner: Owner,
}
impl Pending {
    pub async fn connect(self, t: &Trial, ex: Exchange, remote: Candidates<'_>) -> Result<Path> {
        let route = t.route.clone();
        match self.socket {
            Socket::Punch(socket) => {
                let path = udp::prepare_single(
                    &socket,
                    remote.offer,
                    ex,
                    t.state.key.clone(),
                    t.peer.into(),
                    |d| route.allows(d),
                )
                .await
                .map_err(auth)?;
                let dest = path.addresses()[0];
                let (endpoint, serve) = if let Some(cfg) = self.server {
                    (
                        quion::Endpoint::server_from_socket(cfg, socket.into_std()?)
                            .map_err(auth)?,
                        true,
                    )
                } else {
                    let endpoint =
                        quion::Endpoint::client_from_socket(Default::default(), socket.into_std()?)
                            .map_err(auth)?;
                    endpoint.set_default_client_config(client(remote.leaf, PUNCH)?);
                    (endpoint, false)
                };
                let mut owner = Owner {
                    endpoint,
                    driver: None,
                };
                let connection = if serve {
                    owner.driver = Some(
                        owner
                            .endpoint
                            .spawn_default_server_udp_driver(65535)
                            .map_err(auth)?,
                    );
                    owner
                        .endpoint
                        .accept()
                        .await
                        .ok_or(Error::Interrupted)?
                        .await
                        .map_err(auth)?
                } else {
                    owner
                        .endpoint
                        .connect(dest, NAME)
                        .map_err(auth)?
                        .await
                        .map_err(auth)?
                };
                if connection.remote_address() != dest
                    || connection.alpn_protocol().as_deref() != Some(PUNCH)
                {
                    return Err(Error::Authentication);
                }
                let channel = path.open_quion(&connection).await.map_err(auth)?;
                Ok(Path::Punch(Box::new(Punched {
                    channel,
                    _connection: connection,
                    _owner: owner,
                })))
            }
            #[cfg(feature = "ice-quion")]
            Socket::Ice(g) => {
                let role = if let Some(cfg) = self.server {
                    ice::QuionRole::Server(cfg)
                } else {
                    ice::QuionRole::Client(client(remote.leaf, ice::QUION_ALPN)?, NAME.into())
                };
                let path = g
                    .connect_quion(remote.offer, role, move |d| route.allows(d))
                    .await
                    .map_err(auth)?;
                Ok(Path::Ice(Box::new(path)))
            }
        }
    }
}

#[cfg(test)]
#[test]
fn require_exact_leaf_and_dns_name() {
    let (_, first) = server(PUNCH).unwrap();
    let (_, second) = server(PUNCH).unwrap();
    let leaf = CertificateDer::from(first);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        crate::provider(),
    )
    .build()
    .unwrap();
    let verifier = Exact {
        leaf: leaf.clone(),
        inner,
    };
    let validate = |cert: &CertificateDer<'_>, host: &'static str, time| {
        verifier.verify_server_cert(cert, &[], &ServerName::try_from(host).unwrap(), &[], time)
    };
    assert!(validate(&leaf, NAME, UnixTime::now()).is_ok());
    assert!(validate(&CertificateDer::from(second), NAME, UnixTime::now()).is_err());
    assert!(validate(&leaf, "other.foctet.invalid", UnixTime::now()).is_err());
    assert!(validate(&leaf, NAME, UnixTime::since_unix_epoch(seconds(1))).is_err());
}
