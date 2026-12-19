//! Run once per endpoint. Exchange the ephemeral public pin files out of band.
use foctet_ble::{BleAdapter, BleChannel, BleError, Phase, PinnedBleAuth};
use foctet_core::{IdentityKeyPair, PeerIdentity};
use std::{fs::File, io::Write, time::Instant};

async fn echo(mut channel: BleChannel, extended: bool) -> Result<(), BleError> {
    let max = channel.max_payload_len();
    let mut workloads = vec![0, 1024, max];
    if extended {
        workloads.extend([4096, 65536]);
    }
    for size in workloads {
        let start = Instant::now();
        let mut offset = 0;
        loop {
            let end = (offset + max).min(size);
            let message: Vec<_> = (offset..end).map(|i| (i % 251) as u8).collect();
            channel.send(&message).await?;
            if channel.recv().await? != message {
                return Err(BleError::InvalidFragment);
            }
            offset = end;
            if offset == size {
                break;
            }
        }
        println!("Verified {size} bytes each way in {:?}", start.elapsed());
    }
    println!("Link counters {:?}", channel.stats());
    channel.close().await
}

async fn respond(mut channel: BleChannel) -> Result<(), BleError> {
    loop {
        match channel.recv().await {
            Ok(bytes) => channel.send(&bytes).await?,
            Err(BleError::Closed) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let role = args
        .next()
        .ok_or("expected central or peripheral and a new pin file")?;
    if !matches!(role.as_str(), "central" | "peripheral") {
        return Err("invalid role".into());
    }
    let output = args.next().ok_or("missing public pin output path")?;
    let extended = match args.next().as_deref() {
        Some("--extended") if role == "central" => true,
        None => false,
        _ => return Err("only the central accepts --extended".into()),
    };
    let identity = IdentityKeyPair::try_generate()?;
    File::create_new(output)?.write_all(&identity.public_key())?;
    println!(
        "Exchange public pin files over a trusted channel. Enter the verified peer file path."
    );
    let mut path = String::new();
    std::io::stdin().read_line(&mut path)?;
    let key: [u8; 32] = std::fs::read(path.trim())?
        .try_into()
        .map_err(|_| "invalid pin length")?;
    let auth = PinnedBleAuth::new(identity, PeerIdentity::new(key), "foctet-ble-echo/1")?;
    let adapter = BleAdapter::native()?;
    futures_lite::future::block_on(async {
        if role == "central" {
            let start = Instant::now();
            let mut scan = adapter.scan(Default::default()).await?;
            let hint = scan
                .next()
                .await?
                .ok_or(BleError::Timeout(Phase::Discovery))?;
            println!("Discovery took {:?}", start.elapsed());
            let start = Instant::now();
            let channel = adapter.connect(hint, auth, Default::default()).await?;
            println!("Connection and authentication took {:?}", start.elapsed());
            echo(channel, extended).await
        } else {
            let mut listener = adapter.listen(Default::default()).await?;
            respond(listener.accept(auth, Default::default()).await?).await
        }
    })?;
    Ok(())
}

#[cfg(all(test, feature = "test-util"))]
#[test]
fn extended_echo() {
    use foctet_ble::{BleConfig, Limits, testing};
    use futures_lite::future;
    future::block_on(async {
        let limits = Limits::new(247, 182, 244).unwrap();
        let config = BleConfig::default().with_limits(limits);
        let (a, b) = testing::pair(limits, limits);
        let alice = IdentityKeyPair::try_generate().unwrap();
        let bob = IdentityKeyPair::try_generate().unwrap();
        let auth = |signer: IdentityKeyPair, other: &IdentityKeyPair| {
            PinnedBleAuth::new(
                signer,
                PeerIdentity::new(other.public_key()),
                "foctet-ble-echo/1",
            )
            .unwrap()
        };
        let mut listener = b.listen(Default::default()).await.unwrap();
        let mut scan = a.scan(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let (client, server) = future::zip(
            a.connect(hint, auth(alice.clone(), &bob), config),
            listener.accept(auth(bob, &alice), config),
        )
        .await;
        let (sent, received) =
            future::zip(echo(client.unwrap(), true), respond(server.unwrap())).await;
        sent.unwrap();
        received.unwrap();
    });
}
