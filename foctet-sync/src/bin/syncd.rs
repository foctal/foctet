//! Authenticated native gateway for one namespace. Database credentials stay on the server.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_sync::{
    gateway::{Gateway, Policy, SqlBackend},
    network::serve_with_limit,
};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakeRateLimiter};
use std::{
    error::Error,
    fs,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use zeroize::Zeroizing;
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [addr, seed_file, namespace, authority, roster_file, mode] = args.as_slice() else {
        return Err("usage: foctet-syncd LISTEN SEED-FILE NAMESPACE-HEX AUTHORITY-HEX SIGNED-ROSTER ttl-only|allow-unbounded".into());
    };
    let mut ns = [0; 16];
    hex::decode_to_slice(namespace, &mut ns)?;
    let mut key = [0; 32];
    hex::decode_to_slice(authority, &mut key)?;
    let pin = PeerIdentity::new(key);
    let seed = Zeroizing::new(fs::read(seed_file)?);
    let local = IdentityKeyPair::from_secret_key_bytes(seed.as_slice().try_into()?);
    let policy = Policy {
        allow_unbounded: match mode.as_str() {
            "ttl-only" => false,
            "allow-unbounded" => true,
            _ => return Err("invalid retention policy".into()),
        },
        ..Policy::default()
    };
    let db = SqlBackend::open(&Zeroizing::new(std::env::var("FOCTET_SYNC_DATABASE_URL")?)).await?;
    let mut maintenance = Gateway::new(db.clone(), ns, pin, policy)?;
    maintenance.install(&fs::read(roster_file)?).await?;
    let listener = TcpListener::bind(addr.parse::<SocketAddr>()?).await?;
    let slots = HandshakeConcurrencyLimiter::new(32);
    let rate = HandshakeRateLimiter::new(8., 16);
    let operations = HandshakeRateLimiter::new(64., 128);
    let mut jobs = JoinSet::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    let mut failures = 0u64;
    let signal = foctet_transport::shutdown_signal();
    tokio::pin!(signal);
    eprintln!(
        "event=ready address={} identity={}",
        listener.local_addr()?,
        hex::encode(local.public_key())
    );
    loop {
        tokio::select! {
            stop=&mut signal=>{stop?;break;}
            Some(r)=jobs.join_next()=>{if !matches!(r,Ok(Ok(Ok(())))){failures+=1;}}
            _=sweep.tick()=>{
                if maintenance.sweep(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()).await.is_err(){eprintln!("event=maintenance_deferred");}
            }
            accepted=listener.accept()=>{
                let (io,_)=accepted?;
                if rate.admit().is_err(){continue;}
                let Ok(permit)=slots.acquire() else{continue;};
                let mut gateway=Gateway::new(db.clone(),ns,pin,policy)?;
                let identity=local.clone();
                let operations=operations.clone();
                jobs.spawn(async move{let _permit=permit;timeout(Duration::from_secs(300),serve_with_limit(io,identity,ns,&mut gateway,&operations)).await});
            }
        }
    }
    drop(listener);
    let _ = timeout(Duration::from_secs(5), async {
        while jobs.join_next().await.is_some() {}
    })
    .await;
    jobs.shutdown().await;
    db.close().await;
    eprintln!("event=shutdown session_errors={failures}");
    Ok(())
}
