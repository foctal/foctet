//! Shared foreground device trial. No secrets are read from arguments or printed.
use foctet_ble::{BleAdapter, BleError};
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_wifi::*;
use futures_lite::io;
use std::time::Instant;
pub fn decode_pin(input: &str) -> Option<[u8; 32]> {
    let input = input.trim();
    if input.len() != 64 || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut pin = [0; 32];
    for (byte, pair) in pin.iter_mut().zip(input.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(pin)
}
fn bootstrap(e: BleError) -> WifiError {
    match e {
        BleError::Authentication => WifiError::Authentication,
        BleError::Permission => WifiError::Permission,
        _ => WifiError::Ble(e),
    }
}
pub async fn run(
    adapter: &BleAdapter,
    identity: IdentityKeyPair,
    key: [u8; 32],
    central: bool,
    options: i32,
    ubuntu_5ghz_channel: Option<u8>,
    report: impl Fn(String),
) -> Result<(), WifiError> {
    let start = Instant::now();
    let method = HostMethod::try_from((options & 7) as u8)?;
    let host = options & 8 != 0;
    let mut config = HostConfig::new(method);
    config.ubuntu_5ghz_channel = ubuntu_5ghz_channel;
    config.custom_lohs = options & 16 != 0;
    config.link.band = match (options >> 5) & 3 {
        1 => BandRequest::Prefer5GHz,
        2 => BandRequest::Require5GHz,
        _ => BandRequest::SystemDefault,
    };
    config.link.allow_apple_peer = method == HostMethod::ApplePeer;
    let wifi = WifiAdapter::native()?;
    let (auth, pins) = ble::pinned(identity, PeerIdentity::new(key), bulk::PROTOCOL)?;
    report(format!(
        "BLE {} • {method:?}",
        if central { "scan" } else { "advertise" }
    ));
    let mut ch = if central {
        let mut scan = adapter.scan(Default::default()).await.map_err(bootstrap)?;
        let hint = scan
            .next()
            .await
            .map_err(bootstrap)?
            .ok_or(WifiError::Provisioning)?;
        adapter
            .connect(hint, auth, Default::default())
            .await
            .map_err(bootstrap)?
    } else {
        let mut listener = adapter
            .listen(Default::default())
            .await
            .map_err(bootstrap)?;
        listener
            .accept(auth, Default::default())
            .await
            .map_err(bootstrap)?
    };
    report(format!("BLE verified in {:.2?}", start.elapsed()));
    let channel = if host {
        report("Preparing listener".into());
        let listener = wifi.host(config, pins).await?;
        report("Waiting for receipt".into());
        let handoff = ble::provide(&mut ch, listener).await?;
        ch.close().await.map_err(bootstrap)?;
        report("Accepting Wi-Fi peer".into());
        handoff.accept().await?
    } else {
        report("Requesting offer".into());
        let offer = ble::request(&mut ch, &pins, &[method]).await?;
        ch.close().await.map_err(bootstrap)?;
        report("Joining temporary network".into());
        wifi.join(offer, config.link, pins).await?
    };
    transfer(channel, start, host, options, report).await
}
async fn transfer(
    mut channel: WifiChannel,
    start: Instant,
    host: bool,
    options: i32,
    report: impl Fn(String),
) -> Result<(), WifiError> {
    report(format!("Wi-Fi verified in {:.2?}", start.elapsed()));
    let sizes: &[u64] = match options >> 8 {
        1 => &[16, 256, 256, 256, 256, 256],
        2 => &[1024],
        3 => &[4097],
        _ => &[64],
    };
    for &size in sizes {
        let n = size * 1048576;
        for from_host in [options & 128 == 0, options & 128 != 0] {
            let sending = host == from_host;
            let label = if sending { "send" } else { "receive" };
            report(format!("{label} {size} MiB"));
            let mut last = Instant::now();
            let progress = |bytes: u64| {
                if last.elapsed() >= std::time::Duration::from_millis(250) {
                    report(format!("Progress {label} {} / {size} MiB", bytes / 1048576));
                    last = Instant::now();
                }
            };
            let m = if sending {
                bulk::send_with_progress(&mut channel, &mut io::repeat(0x5a), n, progress).await?
            } else {
                bulk::receive_with_progress(&mut channel, &mut io::sink(), n, progress).await?
            };
            if m.verified_bytes != n {
                return Err(WifiError::Integrity);
            }
            report(format!(
                "Verified {} bytes in {:.2?} ({:.2} Mbps)",
                m.verified_bytes,
                m.elapsed,
                m.mbps().unwrap_or_default()
            ));
        }
    }
    let stats = channel.stats();
    report(format!(
        "Path {:?}, largest bridge block {} bytes",
        stats.path_evidence, stats.peak_block
    ));
    channel.close().await
}
