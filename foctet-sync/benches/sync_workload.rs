//! SQL publish/fetch/receipt cycles and endpoint state materialization.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_sync::{gateway::*, *};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    for fanout in [1, 4] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cloud.db");
        // Set this only to a disposable benchmark database. Each run creates a new mailbox.
        let database = std::env::var("FOCTET_BENCH_DATABASE_URL").ok();
        let (engine, backend) = match database.as_deref() {
            Some(url) => (
                url.split_once(':').ok_or("missing database scheme")?.0,
                SqlBackend::open(url).await?,
            ),
            None => ("sqlite", SqlBackend::open_sqlite(&path).await?),
        };
        let authority = IdentityKeyPair::try_generate()?;
        let ids = (0..=fanout)
            .map(|_| IdentityKeyPair::try_generate())
            .collect::<Result<Vec<_>, _>>()?;
        let devices = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Device {
                identity: id.public_key(),
                encryption: PublicKey::from(&StaticSecret::from([i as u8 + 1; 32])).to_bytes(),
            })
            .collect();
        let ns = authority.public_key()[..16].try_into()?;
        let roster = TrustedDirectory::issue(ns, 1, devices, &authority)?;
        let mut gw = Gateway::new(
            backend,
            ns,
            PeerIdentity::new(authority.public_key()),
            Policy::default(),
        )?;
        gw.install(&roster.to_bytes()?).await?;
        let mut publishing = Duration::ZERO;
        let mut receipts = Duration::ZERO;
        let clock = Instant::now();
        for seq in 1..=64 {
            let env = Envelope::seal(
                &roster,
                [2; 16],
                seq,
                Retention::UntilDeliveredOrExpired(60),
                ids[1..].iter().map(IdentityKeyPair::public_key).collect(),
                &[42; 4096],
                &ids[0],
            )?;
            let start = Instant::now();
            gw.publish(ids[0].public_key(), &env, seq).await?;
            publishing += start.elapsed();
            for (i, id) in ids.iter().enumerate().skip(1) {
                let (_, copy) = gw
                    .fetch(id.public_key(), 0, 1, false, seq)
                    .await?
                    .pop()
                    .ok_or(Error::Storage)?;
                let ack = copy.receive(&roster, id, [i as u8 + 1; 32], |_, p| {
                    assert_eq!(p.len(), 4096);
                    Ok(())
                })?;
                let start = Instant::now();
                gw.acknowledge(id.public_key(), &ack, seq).await?;
                receipts += start.elapsed();
            }
        }
        let elapsed = clock.elapsed();
        let start = Instant::now();
        gw.sweep(1000000).await?;
        println!(
            "engine={engine} fanout={fanout} publications=64 plaintext_bytes=4096 elapsed_ms={} mean_publish_us={} mean_ack_us={} cleanup_us={} local_db_bytes={:?}",
            elapsed.as_millis(),
            publishing.as_micros() / 64,
            receipts.as_micros() / (64 * fanout as u128),
            start.elapsed().as_micros(),
            std::fs::metadata(path).ok().map(|file| file.len())
        );
    }
    for kind in [state::UpdateKind::Snapshot, state::UpdateKind::Delta] {
        measure_state(kind)?;
    }
    Ok(())
}

fn measure_state(kind: state::UpdateKind) -> Result<(), Error> {
    use state::{Mutation, Replica, UpdateKind, VersionVector};
    let mut object = Replica::new([0; 16]);
    let mut version = VersionVector::default();
    let begin = Instant::now();
    for n in 0..4096 {
        let base = version.clone();
        version.advance([1; 32])?;
        let contents = if kind == UpdateKind::Snapshot {
            vec![n as u8; 4096]
        } else {
            vec![n as u8]
        };
        let mutation = Mutation {
            object: [0; 16],
            base,
            version: version.clone(),
            kind,
            content: contents,
        };
        let encoded = mutation.to_bytes()?;
        let mutation = Mutation::from_bytes(&encoded)?;
        object.apply(&mutation, |_, old, delta| {
            let mut value = old.map(<[u8]>::to_vec).unwrap_or_else(|| vec![0; 4096]);
            value[n % 4096] = delta.content[0];
            Ok(Some(value))
        })?;
        std::hint::black_box(object.content());
    }
    println!(
        "state={kind:?} updates=4096 object_bytes=4096 mean_encode_decode_apply_ns={}",
        begin.elapsed().as_nanos() / 4096
    );
    Ok(())
}
