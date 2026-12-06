//! Publish four retained deliveries and inspect history after ACKs and expiry.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_sync::{
    gateway::{Gateway, Policy, SqlBackend},
    *,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let authority = IdentityKeyPair::try_generate()?;
    let id = IdentityKeyPair::try_generate()?;
    let secret = StaticSecret::random();
    let ns = [1; 16];
    let roster = TrustedDirectory::issue(
        ns,
        1,
        vec![Device {
            identity: id.public_key(),
            encryption: PublicKey::from(&secret).to_bytes(),
        }],
        &authority,
    )?;
    let temp = tempfile::tempdir()?;
    let mut cloud = Gateway::new(
        SqlBackend::open_sqlite(&temp.path().join("archive.db")).await?,
        ns,
        PeerIdentity::new(authority.public_key()),
        Policy {
            allow_unbounded: true,
            ..Default::default()
        },
    )?;
    let journal = journal::Journal::open(&temp.path().join("inbox.db")).await?;
    cloud.install(&roster.to_bytes()?).await?;
    for (i, retention) in [
        Retention::Persistent,
        Retention::TimeToLive(60),
        Retention::UntilDelivered,
        Retention::UntilDeliveredOrExpired(60),
    ]
    .into_iter()
    .enumerate()
    {
        let env = Envelope::seal(
            &roster,
            [2; 16],
            i as u64 + 1,
            retention,
            vec![id.public_key()],
            b"encrypted history",
            &id,
        )?;
        cloud.publish(id.public_key(), &env, 1000).await?;
        let ack = journal
            .accept(&env, &roster, &id, secret.to_bytes())
            .await?;
        cloud.acknowledge(id.public_key(), &ack, 1001).await?;
    }
    let retained = cloud.fetch(id.public_key(), 0, 4, true, 1002).await?;
    assert_eq!(retained.len(), 2);
    cloud.sweep(1060).await?;
    let history = cloud.fetch(id.public_key(), 0, 4, true, 1061).await?;
    assert_eq!(history.len(), 1);
    let persistent = &history[0].1;
    assert_eq!(persistent.retention(), Retention::Persistent);
    assert_eq!(
        persistent
            .open(&roster, id.public_key(), secret.to_bytes())?
            .as_slice(),
        b"encrypted history"
    );
    cloud
        .delete(id.public_key(), persistent.commitment(), 1062)
        .await?;
    assert!(
        cloud
            .fetch(id.public_key(), 0, 4, true, 1063)
            .await?
            .is_empty()
    );
    Ok(())
}
