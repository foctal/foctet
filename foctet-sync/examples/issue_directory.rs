//! Issue an offline enrollment snapshot from independently verified public keys.
use foctet_core::IdentityKeyPair;
use foctet_sync::{Device, TrustedDirectory};
use std::{
    error::Error,
    fs,
    io::{self, Write},
};
use zeroize::Zeroizing;

fn key<const N: usize>(text: &str) -> Result<[u8; N], hex::FromHexError> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [seed_file, namespace, epoch, devices_file] = args.as_slice() else {
        return Err(
            "usage: issue_directory RAW-AUTHORITY-SEED NAMESPACE-HEX EPOCH VERIFIED-DEVICES".into(),
        );
    };
    let seed = Zeroizing::new(fs::read(seed_file)?);
    let authority = IdentityKeyPair::from_secret_key_bytes(seed.as_slice().try_into()?);
    let mut devices = Vec::new();
    for line in fs::read_to_string(devices_file)?.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let identity = key(fields.next().ok_or("missing identity")?)?;
        let encryption = key(fields.next().ok_or("missing encryption key")?)?;
        if fields.next().is_some() {
            return Err("expected two public keys per line".into());
        }
        devices.push(Device {
            identity,
            encryption,
        });
    }
    let roster = TrustedDirectory::issue(key(namespace)?, epoch.parse()?, devices, &authority)?;
    io::stdout().lock().write_all(&roster.to_bytes()?)?;
    eprintln!(
        "authority={} epoch={}",
        hex::encode(authority.public_key()),
        roster.epoch()
    );
    Ok(())
}
