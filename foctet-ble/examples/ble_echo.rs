//! Run once per endpoint. Exchange the ephemeral public pin files out of band.
mod common;
use foctet_ble::BleAdapter;
use foctet_core::IdentityKeyPair;
use std::{
    fs::File,
    io::{Read, Write},
};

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
        "Exchange public pin files over a trusted channel. Enter the verified peer file path or hex:<64 digits>."
    );
    let mut path = String::new();
    std::io::stdin().read_line(&mut path)?;
    let key = if let Some(hex) = path.trim().strip_prefix("hex:") {
        common::decode_pin(hex).ok_or("invalid peer pin")?
    } else {
        let mut bytes = Vec::new();
        File::open(path.trim())?.take(33).read_to_end(&mut bytes)?;
        bytes.try_into().map_err(|_| "invalid pin length")?
    };
    futures_lite::future::block_on(common::run(
        &BleAdapter::native()?,
        identity,
        key,
        role == "central",
        extended,
        |line| println!("{line}"),
    ))?;
    println!("Orderly close completed");
    Ok(())
}

#[cfg(all(test, feature = "test-util"))]
#[test]
fn basic_and_extended_echo() {
    use foctet_ble::{BleConfig, Limits, PinnedBleAuth, testing};
    use foctet_core::PeerIdentity;
    use futures_lite::future;
    for extended in [false, true] {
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
            let (sent, received) = future::zip(
                common::verify(client.unwrap(), true, extended, |_| {}),
                common::verify(server.unwrap(), false, false, |_| {}),
            )
            .await;
            sent.unwrap();
            received.unwrap();
        });
    }
}
