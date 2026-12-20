//! Shared desktop and mobile verification workload.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_nan::{NanAdapter, NanChannel, NanError, Phase, PinnedNanAuth};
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

fn require(ok: bool) -> Result<(), NanError> {
    if ok { Ok(()) } else { Err(NanError::Malformed) }
}

async fn bulk(
    c: &mut NanChannel,
    sender: bool,
    total: usize,
    chunk: usize,
    report: &impl Fn(String),
) -> Result<(), NanError> {
    let ready = [
        b"GO".as_slice(),
        &(total as u64).to_be_bytes(),
        &(chunk as u32).to_be_bytes(),
    ]
    .concat();
    if sender {
        require(c.recv().await? == ready)?
    } else {
        c.send(&ready).await?
    }
    // Offset the same periodic binary pattern without regenerating each chunk.
    let pattern: Vec<u8> = if sender {
        (0..chunk + 250).map(|i| (i % 251) as u8).collect()
    } else {
        Vec::new()
    };
    let mut hash = blake3::Hasher::new();
    let start = Instant::now();
    for offset in (0..total).step_by(chunk) {
        let n = chunk.min(total - offset);
        if sender {
            let start = offset % 251;
            let data = &pattern[start..start + n];
            hash.update(data);
            c.send(data).await?;
        } else {
            let data = c.recv().await?;
            require(data.len() == n)?;
            hash.update(&data);
        }
    }
    let elapsed = start.elapsed();
    let verify = Instant::now();
    let digest = [
        (total as u64).to_be_bytes().as_slice(),
        hash.finalize().as_bytes(),
    ]
    .concat();
    if sender {
        require(c.recv().await? == digest)?;
        c.send(b"OK").await?;
    } else {
        c.send(&digest).await?;
        require(c.recv().await? == b"OK")?;
    }
    let direction = if sender { "sent" } else { "received" };
    report(format!(
        "Verified {direction} {total} B, {chunk} B records, {:.0} B/s, final check {:.2?}",
        total as f64 / elapsed.as_secs_f64(),
        verify.elapsed()
    ));
    Ok(())
}
pub async fn verify(
    mut c: NanChannel,
    client: bool,
    extended: bool,
    report: impl Fn(String),
) -> Result<(), NanError> {
    let first = Instant::now();
    let soak = if client {
        c.send(&[u8::from(extended)]).await?;
        extended
    } else {
        match c.recv().await?.as_slice() {
            [0] => false,
            [1] => true,
            _ => return Err(NanError::Malformed),
        }
    };
    report(format!(
        "First application byte ({}) {:.2?}",
        if client { "submitted" } else { "received" },
        first.elapsed()
    ));
    for size in [0, 64, 1024, 4096] {
        let data: Vec<_> = (0..size).map(|n| n as u8).collect();
        let start = Instant::now();
        if client {
            c.send(&data).await?
        }
        require(c.recv().await? == data)?;
        if !client {
            c.send(&data).await?
        }
        report(format!("Verified {size} B turn in {:.2?}", start.elapsed()));
    }
    for chunk in [16384, 65536, 262144] {
        if chunk > c.max_payload_len() {
            continue;
        }
        for mib in [1, 16, 128, 512] {
            if cfg!(all(test, debug_assertions)) && mib > 1 {
                break;
            }
            if mib == 512 && !soak {
                continue;
            }
            for sender in [client, !client] {
                bulk(&mut c, sender, mib * 1024 * 1024, chunk, &report).await?
            }
        }
    }
    report(format!("Counters {:?}", c.stats()));
    c.close().await
}

pub async fn run(
    adapter: &NanAdapter,
    identity: IdentityKeyPair,
    key: [u8; 32],
    subscriber: bool,
    extended: bool,
    report: impl Fn(String),
) -> Result<(), NanError> {
    let auth = PinnedNanAuth::new(identity, PeerIdentity::new(key), "foctet-nan-check/1")?;
    report(format!("Capabilities {:?}", adapter.capabilities().await?));
    let cfg = foctet_nan::NanConfig::default();
    let c = if subscriber {
        report("Subscribing".into());
        let mut scan = adapter.subscribe(Default::default()).await?;
        let hint = scan
            .next()
            .await?
            .ok_or(NanError::Timeout(Phase::Discovery))?;
        report("Selected peer. Waiting for protected path, TCP and pins.".into());
        adapter.connect(hint, auth, cfg).await?
    } else {
        report("Publishing. Waiting for protected path, TCP and pins.".into());
        adapter
            .publish(Default::default())
            .await?
            .accept(auth, cfg)
            .await?
    };
    report(format!(
        "NAN path, TCP, pins and profile verified {:?}",
        c.stats()
    ));
    verify(c, subscriber, extended, report).await
}
