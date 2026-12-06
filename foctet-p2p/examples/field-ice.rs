//! Two-device ICE field test using a pinned Foctet signaling service.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{
    Exchange,
    ice::Gathering,
    mapping::{Lease, Method, Policy},
    rendezvous,
    udp::TlsRole,
};
use serde::Deserialize;
use std::{
    error::Error,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    seed: PathBuf,
    peer: String,
    signaling: SocketAddr,
    signaling_pin: String,
    namespace: String,
    exchange: String,
    bind: SocketAddr,
    stun: Vec<SocketAddr>,
    allowed_peer_ips: Vec<IpAddr>,
    gateway: Option<Ipv4Addr>,
    certificate_der: PathBuf,
    server_name: String,
    server_pkcs8_der: Option<PathBuf>,
}

fn identity(path: &Path) -> Result<IdentityKeyPair, Box<dyn Error>> {
    let bytes = Zeroizing::new(fs::read(path)?);
    Ok(IdentityKeyPair::from_secret_key_bytes(
        bytes.as_slice().try_into()?,
    ))
}

fn decode<const N: usize>(hex: &str) -> Result<[u8; N], hex::FromHexError> {
    let mut bytes = [0; N];
    hex::decode_to_slice(hex, &mut bytes)?;
    Ok(bytes)
}

impl Config {
    fn tls(&self, client: bool) -> Result<TlsRole, Box<dyn Error>> {
        let cert = rustls::pki_types::CertificateDer::from(fs::read(&self.certificate_der)?);
        if client {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert)?;
            Ok(TlsRole::Client(
                quinn::ClientConfig::with_root_certificates(Arc::new(roots))?,
                self.server_name.clone(),
            ))
        } else {
            let path = self
                .server_pkcs8_der
                .as_ref()
                .ok_or("the server needs its PKCS#8 key file")?;
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(fs::read(path)?);
            Ok(TlsRole::Server(quinn::ServerConfig::with_single_cert(
                vec![cert],
                key.into(),
            )?))
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let path = match args.as_slice() {
        [cmd, path] if cmd == "identity" => {
            println!("{}", hex::encode(identity(Path::new(path))?.public_key()));
            return Ok(());
        }
        [path] => path,
        _ => return Err("usage: field-ice CONFIG.json | field-ice identity RAW-SEED-FILE".into()),
    };
    let cfg: Config = serde_json::from_slice(&fs::read(path)?)?;
    let local = identity(&cfg.seed)?;
    let peer = PeerIdentity::new(decode(&cfg.peer)?);
    if peer.public_key == local.public_key() {
        return Err(
            "peer matches the local seed; set peer to the other device's public key".into(),
        );
    }
    if cfg.bind.ip().is_unspecified() {
        return Err("bind needs a local interface IP address; port 0 is allowed".into());
    }
    let service = PeerIdentity::new(decode(&cfg.signaling_pin)?);
    let exchange = Exchange {
        namespace: decode(&cfg.namespace)?,
        id: decode(&cfg.exchange)?,
    };
    let client = local.public_key() < peer.public_key;
    let tls = cfg.tls(client)?;
    if cfg.allowed_peer_ips.is_empty() {
        return Err("configure the allowed peer IPs".into());
    }
    let socket = UdpSocket::bind(cfg.bind).await?;
    let base = socket.local_addr()?;
    let lease = match cfg.gateway {
        Some(gateway) => Some(
            Lease::udp(
                &socket,
                Policy {
                    gateway,
                    methods: vec![Method::Pcp, Method::NatPmp, Method::Upnp],
                    lifetime_seconds: 120,
                },
            )
            .await
            .map_err(|e| format!("request router port mapping: {e}"))?,
        ),
        None => None,
    };
    let run = async {
        let mut gathering = Gathering::new(vec![socket], &cfg.stun, exchange, local.clone(), peer)
            .await
            .map_err(|e| format!("gather local ICE candidates: {e}"))?;
        if let Some(lease) = &lease {
            let grant = lease.current().ok_or("router lease expired")?;
            gathering
                .add_mapped(base, grant.external)
                .map_err(|e| format!("add router-mapped ICE candidate: {e}"))?;
            eprintln!("mapping={:?} external={}", grant.method, grant.external);
        }
        let signal = TcpStream::connect(cfg.signaling)
            .await
            .map_err(|e| format!("connect to signaling service: {e}"))?;
        let offer = rendezvous(signal, local, service, |_| gathering.offer())
            .await
            .map_err(|e| format!("exchange offers through signaling service: {e}"))?;
        let mut direct = gathering
            .connect(&offer, tls, move |addr| {
                cfg.allowed_peer_ips.contains(&addr.ip())
            })
            .await
            .map_err(|e| format!("establish direct connection using peer offer: {e}"))?;
        eprintln!("nominated_peer={}", direct.remote_address());
        if client {
            direct.channel.send_application(b"field ping").await?;
            if direct.channel.recv_application().await? != b"field pong" {
                return Err("unexpected reply".into());
            }
            direct.channel.send_application(b"verified").await?;
            // Allow QUIC to acknowledge delivery before dropping the endpoint.
            match direct.closed().await {
                quinn::ConnectionError::ApplicationClosed(reason)
                    if reason.error_code == 0u32.into() => {}
                e => return Err(e.into()),
            }
        } else {
            if direct.channel.recv_application().await? != b"field ping" {
                return Err("unexpected request".into());
            }
            direct.channel.send_application(b"field pong").await?;
            if direct.channel.recv_application().await? != b"verified" {
                return Err("missing receipt".into());
            }
            direct.close().await;
        }
        Ok::<_, Box<dyn Error>>(())
    };
    let result = timeout(Duration::from_secs(110), run).await;
    let cleanup = match lease {
        Some(lease) => lease.close().await,
        None => Ok(()),
    };
    result??;
    cleanup.map_err(|e| format!("release router port mapping: {e}"))?;
    println!("verified bidirectional Foctet transfer");
    Ok(())
}
