//! A lost receipt can be recovered across authenticated direct, relay and sync paths.
use foctet::routing::{Path, Policy, Requirements};
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::Exchange;
use foctet_relay::{Circuit, Limits};
use foctet_sync::{
    gateway::{Gateway, Memory},
    journal::Journal,
    *,
};
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey, StaticSecret};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ns = [7; 16];
    let dir = tempfile::tempdir()?;
    let inbox = Journal::open(&dir.path().join("recipient.db")).await?;
    let outbox = Journal::open(&dir.path().join("sender.db")).await?;
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let authority = IdentityKeyPair::try_generate()?;
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let keys = [StaticSecret::random(), StaticSecret::random()];
    let devices = [&a, &b]
        .into_iter()
        .zip(&keys)
        .map(|(id, key)| Device {
            identity: id.public_key(),
            encryption: PublicKey::from(key).to_bytes(),
        })
        .collect();
    let roster = TrustedDirectory::issue(ns, 1, devices, &authority)?;
    let env = outbox
        .compose(ns, a.public_key(), |seq| {
            Envelope::seal(
                &roster,
                [8; 16],
                seq,
                Retention::UntilDeliveredOrExpired(3600),
                vec![b.public_key()],
                b"one logical update",
                &a,
            )
        })
        .await?;
    let bytes = env.to_bytes()?;
    let mut routes = Requirements {
        direct: true,
        relay: true,
        sync: true,
        ..Default::default()
    };
    assert_eq!(Policy::Adaptive.select(routes), Some(Path::Direct));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let exchange = Exchange::new(ns)?;
    let offer = foctet_p2p::advertise(exchange, &b, pa, &[addr])?;
    let (mut tx, mut rx) = tokio::try_join!(
        foctet_p2p::connect(&offer, exchange, a.clone(), pb, None, |candidate| candidate
            == addr),
        async { foctet_p2p::secure(listener.accept().await?.0, exchange, b.clone(), pa).await }
    )?;
    tx.send_application(&bytes).await?;
    let incoming = Envelope::from_bytes(&rx.recv_application().await?)?;
    let first = inbox
        .accept(&incoming, &roster, &b, keys[1].to_bytes())
        .await?;
    drop((tx, rx)); // Connection lost before the sender receives the receipt.

    routes.direct = false;
    assert_eq!(Policy::Adaptive.select(routes), Some(Path::Relay));
    // The in-process relay has two pre-authorized carriers. The daemon uses mTLS.
    let (a_io, mut left) = tokio::io::duplex(8192);
    let (b_io, mut right) = tokio::io::duplex(8192);
    let circuit = Circuit(exchange.id);
    let relay = tokio::spawn(async move {
        let (x, y) = tokio::try_join!(
            foctet_relay::read_circuit(&mut left),
            foctet_relay::read_circuit(&mut right)
        )?;
        assert_eq!((x, y), (circuit, circuit));
        foctet_relay::forward(left, right, Limits::default()).await
    });
    let (mut tx, mut rx) = tokio::try_join!(
        foctet_relay::connect(a_io, ns, circuit, a.clone(), pb),
        foctet_relay::connect(b_io, ns, circuit, b.clone(), pa)
    )?;
    tx.send_application(&bytes).await?;
    let duplicate = Envelope::from_bytes(&rx.recv_application().await?)?;
    let again = inbox
        .accept(&duplicate, &roster, &b, keys[1].to_bytes())
        .await?;
    again.verify(&env)?;
    drop((tx, rx));
    relay.await??;

    routes.relay = false;
    assert_eq!(Policy::Adaptive.select(routes), Some(Path::Sync));
    let mut gateway = Gateway::new(
        Memory::default(),
        ns,
        PeerIdentity::new(authority.public_key()),
        Default::default(),
    )?;
    gateway.install(&roster.to_bytes()?).await?;
    gateway.publish(a.public_key(), &env, 100).await?;
    // A receipt produced after a durable inbox commit works on any authorized path.
    gateway.acknowledge(b.public_key(), &first, 101).await?;
    let receipts = gateway
        .receipts(a.public_key(), env.commitment(), 102)
        .await?;
    outbox.finish(&env, &receipts).await?;
    assert!(outbox.outbox(ns, a.public_key()).await?.is_empty());
    Ok(())
}
