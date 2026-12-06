//! Self-hosted mutual-TLS relay. See the crate README for provisioning.
#[path = "relayd/status.rs"]
mod status;
use foctet_relay::{Circuit, Limits, forward, read_circuit};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakePermit, HandshakeRateLimiter};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    fs, io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::WebPkiClientVerifier,
    },
    server::TlsStream,
};

type Failure = Box<dyn Error + Send + Sync>;
type Carrier = (TlsStream<TcpStream>, (HandshakePermit, HandshakePermit));
type Pending = (bool, Instant, Carrier);
type Route = ([u8; 16], Circuit);
type Acl = HashMap<[u8; 32], ([u8; 16], bool, HandshakeConcurrencyLimiter)>;

fn limit(name: &str, default: u64, max: u64) -> Result<u64, Failure> {
    match std::env::var(name) {
        Ok(v) => {
            let n: u64 = v.parse()?;
            if !(1..=max).contains(&n) {
                return Err(format!("invalid {name}").into());
            }
            Ok(n)
        }
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(e.into()),
    }
}
fn load_acl(path: &Path, per_tenant: usize) -> Result<Acl, Failure> {
    let mut acl = HashMap::new();
    let mut tenants = std::collections::HashSet::new();
    for line in fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [tenant, a, b] = fields[..] else {
            return Err("expected tenant and two certificate digests".into());
        };
        let mut id = [0; 16];
        hex::decode_to_slice(tenant, &mut id)?;
        if !tenants.insert(id) {
            return Err("duplicate route".into());
        }
        let limiter = HandshakeConcurrencyLimiter::new(per_tenant);
        for (side, key) in [(false, a), (true, b)] {
            let mut fingerprint = [0; 32];
            hex::decode_to_slice(key, &mut fingerprint)?;
            if acl
                .insert(fingerprint, (id, side, limiter.clone()))
                .is_some()
            {
                return Err("duplicate certificate".into());
            }
        }
    }
    if acl.is_empty() {
        return Err("empty route ACL".into());
    }
    Ok(acl)
}

async fn admit(
    socket: TcpStream,
    permit: HandshakePermit,
    tls: TlsAcceptor,
    acl: Arc<Acl>,
) -> Result<(Route, bool, Carrier), Failure> {
    socket.set_nodelay(true)?;
    let mut stream = timeout(Duration::from_secs(5), tls.accept(socket)).await??;
    let cert = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let digest: [u8; 32] = Sha256::digest(cert.as_ref()).into();
    let (tenant, side, limiter) = acl
        .get(&digest)
        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let tenant_permit = limiter.acquire()?;
    let circuit = read_circuit(&mut stream).await?;
    Ok(((*tenant, circuit), *side, (stream, (permit, tenant_permit))))
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [addr, cert, key, ca, routes] = args.as_slice() else {
        return Err("usage: foctet-relayd LISTEN CERT.pem KEY.pem CLIENT-CA.pem ROUTES".into());
    };
    let clients = limit("FOCTET_RELAY_MAX_CLIENTS", 256, 65536)? as usize;
    let per_tenant = limit("FOCTET_RELAY_TENANT_CLIENTS", 32, 65536)? as usize;
    if clients < 2 || per_tenant < 2 {
        return Err("a circuit requires two admission slots".into());
    }
    let limits = Limits {
        idle: Duration::from_secs(limit("FOCTET_RELAY_IDLE_SECONDS", 120, 86400)?),
        lifetime: Duration::from_secs(limit("FOCTET_RELAY_LIFETIME_SECONDS", 3600, 604800)?),
        bytes: limit("FOCTET_RELAY_BYTES", 1 << 30, u64::MAX)?,
        bytes_per_second: limit("FOCTET_RELAY_BYTES_PER_SECOND", 16 << 20, u32::MAX.into())? as u32,
    };
    let acl = Arc::new(load_acl(Path::new(routes), per_tenant)?);
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca)? {
        roots.add(cert?)?;
    }
    #[allow(
        deprecated,
        reason = "Select the explicitly enabled ring TLS provider."
    )]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_file_iter(cert)?.collect::<Result<_, _>>()?,
            PrivateKeyDer::from_pem_file(key)?,
        )?;
    let tls = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr.parse::<SocketAddr>()?).await?;
    let slots = HandshakeConcurrencyLimiter::new(clients);
    let rate = HandshakeRateLimiter::new(32., 64);
    let monitor = match std::env::var("FOCTET_RELAY_MONITOR") {
        Ok(addr) => {
            let addr: SocketAddr = addr.parse()?;
            if !addr.ip().is_loopback() {
                return Err("monitor requires a loopback address".into());
            }
            Some(TcpListener::bind(addr).await?)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    let mut probes = JoinSet::new();
    let mut admissions = JoinSet::new();
    let mut sessions = JoinSet::new();
    let mut waiting: HashMap<Route, Pending> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut complete = 0u64;
    let mut rejected = 0u64;
    let shutdown = foctet_transport::shutdown_signal();
    tokio::pin!(shutdown);
    eprintln!("event=ready address={}", listener.local_addr()?);
    loop {
        tokio::select! {
            probe=async {match &monitor{Some(m)=>m.accept().await,None=>std::future::pending().await}}, if probes.is_empty() =>{
                let (socket,_)=probe?;
                probes.spawn(timeout(Duration::from_secs(2),status::respond(socket,slots.active(),waiting.len(),sessions.len(),complete,rejected)));
            }
            Some(_) = probes.join_next()=>{}
            signal = &mut shutdown => {signal?; break;}
            accepted = listener.accept() => {
                let (socket,_) = accepted?;
                if rate.admit().is_ok() && let Ok(permit) = slots.acquire() {
                    admissions.spawn(admit(socket,permit,tls.clone(),acl.clone()));
                } else { rejected += 1; }
            }
            Some(result) = admissions.join_next() => {
                let Ok(Ok((route,side,carrier))) = result else { rejected += 1; continue; };
                match waiting.entry(route) {
                    Entry::Occupied(mut entry) if entry.get().1 <= Instant::now() => {
                        entry.insert((side,Instant::now()+Duration::from_secs(30),carrier));
                    }
                    Entry::Occupied(entry) if entry.get().0 != side => {
                        let (_,_,(other,other_permit)) = entry.remove();
                        let (stream,permit) = carrier;
                        sessions.spawn(async move {
                            let _permits = (permit,other_permit);
                            forward(other,stream,limits).await
                        });
                    }
                    Entry::Vacant(entry) => { entry.insert((side,Instant::now()+Duration::from_secs(30),carrier)); }
                    _ => {rejected += 1;}
                }
            }
            Some(result) = sessions.join_next() => {
                if matches!(result,Ok(Ok(()))) { complete += 1; } else { rejected += 1; }
            }
            _ = tick.tick() => { waiting.retain(|_,v|v.1 > Instant::now()); }
        }
    }
    drop(listener);
    drop(waiting);
    admissions.shutdown().await;
    let _ = timeout(Duration::from_secs(5), async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    sessions.shutdown().await;
    eprintln!("event=shutdown completed={complete} rejected_or_failed={rejected}");
    Ok(())
}
