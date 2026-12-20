//! Run once per endpoint. Exchange the ephemeral public pin files out of band.
mod common;
use foctet_core::IdentityKeyPair;
use foctet_nan::NanAdapter;
use std::{
    fs::File,
    io::{Read, Write},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let role = args
        .next()
        .ok_or("expected subscriber or publisher and a new pin file")?;
    if !matches!(role.as_str(), "subscriber" | "publisher") {
        return Err("invalid role".into());
    }
    let output = args.next().ok_or("missing public pin output path")?;
    let extended = match args.next().as_deref() {
        Some("--extended") if role == "subscriber" => true,
        None => false,
        _ => return Err("only the subscriber accepts --extended".into()),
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
        &NanAdapter::native()?,
        identity,
        key,
        role == "subscriber",
        extended,
        |line| println!("{line}"),
    ))?;
    println!("Orderly close completed");
    Ok(())
}

#[cfg(all(test, feature = "test-util"))]
#[test]
fn shared_mobile_workload() {
    use futures_lite::future;
    let (a, b) = foctet_nan::testing::pair();
    let x = IdentityKeyPair::try_generate().unwrap();
    let y = IdentityKeyPair::try_generate().unwrap();
    let (px, py) = (x.public_key(), y.public_key());
    let report = |line: String| println!("{line}");
    let (tx, rx) = future::block_on(future::zip(
        common::run(&a, x, py, true, false, report),
        common::run(&b, y, px, false, false, report),
    ));
    assert_eq!((tx, rx), (Ok(()), Ok(())));
}
