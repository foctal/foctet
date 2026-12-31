//! Run with "send" on one machine and "receive" on another.
//! Exchange the displayed IDs independently and paste the verified peer ID on each side.
use foctet_endpoint::*;
use sha2::{Digest, Sha256};
use std::io::Write;
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let key = IdentityKeyPair::try_generate()?;
    let id = key.endpoint_id();
    println!("{id}");
    std::io::stdout().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    let peer: EndpointId = input.trim().parse()?;
    let mut builder = Endpoint::builder()
        .identity(key)
        .namespace(*b"foctet-example01")
        .discovery(Discovery::local_only())
        .policy(ConnectionPolicy::DirectOnly);
    if let Ok(ip) = std::env::var("FOCTET_SOURCE") {
        builder = builder.source(ip.parse()?)
    }
    let payload = vec![0xa5; 65536];
    let mut digest = Sha256::new();
    let endpoint = builder.allow_peer(peer).bind().await?;
    match std::env::args().nth(1).as_deref() {
        Some("receive") => {
            let lease = endpoint.listen().await?;
            println!("ready");
            std::io::stdout().flush()?;
            let pending =
                tokio::time::timeout(std::time::Duration::from_secs(20), endpoint.accept())
                    .await??;
            if pending.peer_id() != peer {
                return Err(Error::Authentication.into());
            }
            let mut c = pending.approve().await?;
            for _ in 0..16 {
                let r = c.recv_record(payload.len()).await?;
                assert_eq!(r, payload);
                digest.update(&r)
            }
            c.send_record(&digest.finalize()).await?;
            assert_eq!(c.recv_record(2).await?, b"ok");
            c.close().await?;
            lease.close().await?;
        }
        Some("send") => {
            let mut c = endpoint.connect(peer).await?;
            assert_eq!(c.peer_id(), peer);
            for _ in 0..16 {
                c.send_record(&payload).await?;
                digest.update(&payload)
            }
            assert_eq!(c.recv_record(32).await?, digest.finalize().as_slice());
            c.send_record(b"ok").await?;
            c.close().await?;
        }
        _ => return Err("expected send or receive".into()),
    }
    endpoint.close().await;
    println!("verified 1048576");
    Ok(())
}
