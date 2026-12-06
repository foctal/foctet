//! Durable offline group delivery, restart recovery, and authenticated deletion.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_sync::{gateway::*, journal::Journal, *};
use x25519_dalek::{PublicKey, StaticSecret};
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let ns = [1; 16];
    let collection = [2; 16];
    let authority = IdentityKeyPair::try_generate()?;
    let pin = PeerIdentity::new(authority.public_key());
    let ids = (0..3)
        .map(|_| IdentityKeyPair::try_generate())
        .collect::<Result<Vec<_>, _>>()?;
    let keys = (0..3).map(|_| StaticSecret::random()).collect::<Vec<_>>();
    let devices = ids
        .iter()
        .zip(&keys)
        .map(|(id, key)| Device {
            identity: id.public_key(),
            encryption: PublicKey::from(key).to_bytes(),
        })
        .collect();
    let roster = TrustedDirectory::issue(ns, 1, devices, &authority)?;
    let sender = Journal::open(&dir.path().join("sender.db")).await?;
    let roster = sender.checkpoint(&roster.to_bytes()?, ns, 1, pin).await?;
    let cloud = SqlBackend::open_sqlite(&dir.path().join("cloud.db")).await?;
    let mut gateway = Gateway::new(cloud, ns, pin, Policy::default())?;
    gateway.install(&roster.to_bytes()?).await?;
    let recipients = ids[1..]
        .iter()
        .map(IdentityKeyPair::public_key)
        .collect::<Vec<_>>();
    let message = sender
        .compose(ns, ids[0].public_key(), |seq| {
            Envelope::seal(
                &roster,
                collection,
                seq,
                Retention::UntilDeliveredOrExpired(86400),
                recipients,
                b"offline group update",
                &ids[0],
            )
        })
        .await?;
    gateway.publish(ids[0].public_key(), &message, 1000).await?;
    for n in 1..3 {
        let receiver = Journal::open(&dir.path().join(format!("device-{n}.db"))).await?;
        let (_, envelope) = gateway
            .fetch(ids[n].public_key(), 0, 1, false, 1100)
            .await?
            .pop()
            .ok_or(Error::Storage)?;
        let receipt = receiver
            .accept(&envelope, &roster, &ids[n], keys[n].to_bytes())
            .await?;
        gateway
            .acknowledge(ids[n].public_key(), &receipt, 1100)
            .await?;
    }
    sender
        .finish(
            &message,
            &gateway
                .receipts(ids[0].public_key(), message.commitment(), 1101)
                .await?,
        )
        .await?;
    assert!(
        gateway
            .fetch(ids[1].public_key(), 0, 1, true, 1102)
            .await?
            .is_empty()
    );
    println!("Both devices committed the encrypted update and the gateway deleted its payload.");
    Ok(())
}
