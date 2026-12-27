//! Self-hosted mutual-TLS relay. See the crate README for provisioning.
#[path = "relayd/carrier.rs"]
mod carrier;
#[path = "relayd/status.rs"]
mod status;
use carrier::{Incoming, Listeners, Owner, Stream};
use foctet_relay::{Circuit, Limits, forward, read_circuit};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakePermit, HandshakeRateLimiter};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    fs, io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::WebPkiClientVerifier,
    },
};

type Failure = Box<dyn Error + Send + Sync>;
type Carrier = (Box<dyn Stream>, (Owner, [HandshakePermit; 4]));
type Pending = (bool, Instant, Carrier);
type Route = ([u8; 16], Circuit);
#[derive(Clone)]
struct EntryPolicy {
    tenant: [u8; 16],
    side: bool,
    partner: [u8; 32],
    route_limit: HandshakeConcurrencyLimiter,
    certificate_limit: HandshakeConcurrencyLimiter,
}
type Acl = HashMap<[u8; 32], EntryPolicy>;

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
fn load_acl(contents: &str, per_tenant: usize, per_cert: usize) -> Result<Acl, Failure> {
    let mut acl = HashMap::new();
    let mut tenants = std::collections::HashSet::new();
    for line in contents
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
        for (side, key, other) in [(false, a, b), (true, b, a)] {
            let mut partner = [0; 32];
            hex::decode_to_slice(other, &mut partner)?;
            let mut fingerprint = [0; 32];
            hex::decode_to_slice(key, &mut fingerprint)?;
            if acl
                .insert(
                    fingerprint,
                    EntryPolicy {
                        tenant: id,
                        side,
                        partner,
                        route_limit: limiter.clone(),
                        certificate_limit: HandshakeConcurrencyLimiter::new(per_cert),
                    },
                )
                .is_some()
            {
                return Err("duplicate certificate".into());
            }
        }
    }
    Ok(acl)
}

// Preserve the counters for unchanged pairs. A changed certificate on
// either side invalidates both registrations for the tenant.
fn reconcile_acl(previous: &Acl, next: &mut Acl) -> std::collections::HashSet<[u8; 16]> {
    let mut retained = std::collections::HashSet::new();
    for (fingerprint, policy) in next {
        if let Some(old) = previous.get(fingerprint)
            && old.tenant == policy.tenant
            && old.side == policy.side
            && old.partner == policy.partner
        {
            *policy = old.clone();
            retained.insert(policy.tenant);
        }
    }
    retained
}

async fn admit(
    incoming: Incoming,
    global: HandshakePermit,
    source: HandshakePermit,
    acl: Arc<Acl>,
) -> Result<(Route, bool, Carrier), Failure> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let (digest, owner, tls) = timeout_at(deadline, incoming.authenticate()).await??;
    let Some(entry) = acl.get(&digest) else {
        #[cfg(feature = "dual-server")]
        owner.reject_unlisted().await;
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    };
    let permits = [
        global,
        source,
        entry.route_limit.acquire()?,
        entry.certificate_limit.acquire()?,
    ];
    let mut stream = timeout_at(deadline, owner.stream(tls)).await??;
    let circuit = timeout_at(deadline, read_circuit(&mut stream)).await??;
    Ok((
        (entry.tenant, circuit),
        entry.side,
        (stream, (owner, permits)),
    ))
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
    let per_source = limit("FOCTET_RELAY_SOURCE_CLIENTS", 64, 65536)? as usize;
    let per_cert = limit("FOCTET_RELAY_CERT_CLIENTS", 16, 65536)? as usize;
    let mut policies = fs::read_to_string(routes)?;
    let mut acl = Arc::new(load_acl(&policies, per_tenant, per_cert)?);
    if acl.is_empty() {
        return Err("empty route ACL".into());
    }
    let mut sources = HashMap::new();
    let mut active: HashMap<Route, Option<tokio::sync::oneshot::Sender<()>>> = HashMap::new();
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
    let listener = Listeners::bind(addr.parse::<SocketAddr>()?, config, clients).await?;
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
    eprintln!("event=ready address={}", listener.address);
    loop {
        tokio::select! {
            probe=async {match &monitor{Some(m)=>m.accept().await,None=>std::future::pending().await}}, if probes.is_empty() =>{
                let (socket,_)=probe?;
                probes.spawn(timeout(Duration::from_secs(2),status::respond(socket,slots.active(),waiting.len(),sessions.len(),complete,rejected)));
            }
            Some(_) = probes.join_next()=>{}
            signal = &mut shutdown => {signal?; break;}
            accepted = listener.accept() => {
                let (incoming,peer) = match accepted {
                    Err(e) if e.downcast_ref::<io::Error>().is_some_and(|io| matches!(io.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset |
                        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut)) => {
                        rejected += 1;
                        continue;
                    }
                    result => result?,
                };
                if rate.admit().is_ok() && let Ok(permit) = slots.acquire()
                    && let Ok(source) = sources.entry(peer.ip().to_canonical()).or_insert_with(||HandshakeConcurrencyLimiter::new(per_source)).acquire() {
                    admissions.spawn(admit(incoming,permit,source,acl.clone()));
                } else { rejected += 1; }
            }
            Some(result) = admissions.join_next() => {
                let Ok(Ok((route,side,carrier))) = result else { rejected += 1; continue; };
                if active.contains_key(&route) {rejected += 1; continue;}
                match waiting.entry(route) {
                    Entry::Occupied(mut entry) if entry.get().1 <= Instant::now() => {
                        entry.insert((side,Instant::now()+Duration::from_secs(30),carrier));
                    }
                    Entry::Occupied(entry) if entry.get().0 != side => {
                        let (_,_,(other,mut other_permit)) = entry.remove();
                        let (stream,mut permit) = carrier;
                        other_permit.0.begin_forwarding();
                        permit.0.begin_forwarding();
                        let (cancel,revoked) = tokio::sync::oneshot::channel();
                        active.insert(route,Some(cancel));
                        sessions.spawn(async move {
                            let _permits = (permit,other_permit);
                            let result = tokio::select! {
                                biased;
                                _ = revoked => Err(io::ErrorKind::PermissionDenied.into()),
                                result = forward(other,stream,limits) => result,
                            };
                            (route,result)
                        });
                    }
                    Entry::Vacant(entry) => { entry.insert((side,Instant::now()+Duration::from_secs(30),carrier)); }
                    _ => {rejected += 1;}
                }
            }
            Some(result) = sessions.join_next() => {
                let (route,outcome)=result?;
                active.remove(&route);
                if outcome.is_ok() { complete += 1; } else { rejected += 1; }
            }
            _ = tick.tick() => {
                listener.check()?;
                sources.retain(|_,limiter|limiter.active()!=0);
                waiting.retain(|_,v|v.1 > Instant::now());
                let contents = tokio::fs::read_to_string(routes).await?;
                if policies != contents {
                    let mut next = load_acl(&contents,per_tenant,per_cert)?;
                    let retained = reconcile_acl(&acl,&mut next);
                    // A task admitted under the previous snapshot must
                    // never register after the new snapshot takes effect.
                    admissions.shutdown().await;
                    waiting.retain(|(tenant,_),_|retained.contains(tenant));
                    for ((tenant,_),cancel) in &mut active {
                        if !retained.contains(tenant) {
                            cancel.take();
                        }
                    }
                    acl = Arc::new(next);
                    policies = contents;
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotating_either_certificate_revokes_the_pair_and_preserves_other_limits() {
        let row = |t: u8, a: u8, b: u8| {
            format!(
                "{} {} {}\n",
                hex::encode([t; 16]),
                hex::encode([a; 32]),
                hex::encode([b; 32])
            )
        };
        let previous = load_acl(&(row(1, 1, 2) + &row(2, 3, 4)), 2, 1).unwrap();
        let _permit = previous[&[3; 32]].certificate_limit.acquire().unwrap();
        let mut next = load_acl(&(row(1, 1, 5) + &row(2, 3, 4)), 2, 1).unwrap();
        let retained = reconcile_acl(&previous, &mut next);
        assert_eq!(retained.len(), 1);
        assert!(retained.contains(&[2; 16]));
        assert!(next[&[3; 32]].certificate_limit.acquire().is_err());
        assert!(load_acl(&(row(1, 1, 2) + &row(2, 2, 3)), 2, 1).is_err());
    }
}
