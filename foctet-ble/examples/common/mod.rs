//! Shared desktop and mobile verification workload.
use foctet_ble::{BleAdapter, BleChannel, BleError, Phase, PinnedBleAuth};
use foctet_core::{IdentityKeyPair, PeerIdentity};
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

/// Both endpoints check the complete sequence. A peripheral learns whether
/// this is an extended trial when the central sends the fourth message.
pub async fn verify(
    mut channel: BleChannel,
    central: bool,
    extended: bool,
    report: impl Fn(String),
) -> Result<(), BleError> {
    let max = channel.max_payload_len();
    for size in [0, 1024, max, 4096, 65536] {
        if central && !extended && size > max {
            break;
        }
        let start = Instant::now();
        for offset in (0..size.max(1)).step_by(max) {
            let end = (offset + max).min(size);
            let expected: Vec<_> = (offset..end).map(|i| (i % 251) as u8).collect();
            if central {
                channel.send(&expected).await?;
            }
            match channel.recv().await {
                Ok(bytes) if bytes == expected => {
                    if !central {
                        channel.send(&bytes).await?;
                    }
                }
                Err(BleError::Closed) if !central && size == 4096 && offset == 0 => return Ok(()),
                Err(e) => return Err(e),
                Ok(_) => return Err(BleError::InvalidFragment),
            }
        }
        report(format!(
            "Verified {size} bytes each way in {:?}",
            start.elapsed()
        ));
    }
    if let Some(stats) = channel.gatt_stats() {
        let mut summary = String::from("GATT count / mean / max");
        for (label, timing) in [
            ("Setup", stats.setup),
            ("Write", stats.data_writes),
            ("Read", stats.data_reads),
            ("Advance", stats.advance_writes),
            ("Empty", stats.empty_reads),
            ("Busy", stats.busy_reads),
        ] {
            if let Some(mean) = timing.mean() {
                summary.push_str(&format!(
                    "\n{label} {} / {mean:.2?} / {:.2?}",
                    timing.count, timing.max
                ));
            }
        }
        report(summary);
    }
    if let Some(stats) = channel.stats() {
        report(format!("Link counters {stats:?}"));
    }
    if central {
        channel.close().await
    } else {
        match channel.recv().await {
            Err(BleError::Closed) => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(BleError::InvalidFragment),
        }
    }
}

pub async fn run(
    adapter: &BleAdapter,
    identity: IdentityKeyPair,
    key: [u8; 32],
    central: bool,
    extended: bool,
    report: impl Fn(String),
) -> Result<(), BleError> {
    if key == identity.public_key() {
        return Err(BleError::Authentication);
    }
    let auth = PinnedBleAuth::new(identity, PeerIdentity::new(key), "foctet-ble-echo/1")?;

    let channel = if central {
        report("Scanning".into());
        let start = Instant::now();
        let mut scan = adapter.scan(Default::default()).await?;
        let hint = scan
            .next()
            .await?
            .ok_or(BleError::Timeout(Phase::Discovery))?;
        report(format!("Discovery took {:?}", start.elapsed()));
        let start = Instant::now();
        let channel = adapter.connect(hint, auth, Default::default()).await?;
        report(format!(
            "Connection and authentication took {:?}",
            start.elapsed()
        ));
        channel
    } else {
        let mut listener = adapter.listen(Default::default()).await?;
        report("Advertising".into());
        let channel = listener.accept(auth, Default::default()).await?;
        report("Authenticated".into());
        channel
    };
    verify(channel, central, extended, report).await
}
