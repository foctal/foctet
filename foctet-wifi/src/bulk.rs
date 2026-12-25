//! One non-seekable transfer per turn. COMPLETE confirms a flushed sink.
//! Applications own atomic publication and storage durability.
use super::*;
use WifiError::{Integrity, Io, Malformed};
use futures_lite::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub const PROTOCOL: &str = "foctet-wifi-bulk/1";
#[derive(Debug, Clone, Copy)]
pub struct Measurement {
    pub verified_bytes: u64,
    pub elapsed: Duration,
}
impl Measurement {
    pub fn mbps(self) -> Option<f64> {
        if self.elapsed.is_zero() {
            return None;
        }
        Some(8.0 * self.verified_bytes as f64 / self.elapsed.as_secs_f64() / 1e6)
    }
}
pub(crate) fn parse(b: &[u8]) -> Result<u8> {
    match b {
        [1, ..] if b.len() == 25 => Ok(1),
        [2 | 6, ..] if b.len() == 17 => Ok(b[0]),
        [3, _, ..] if b.len() <= profile::MAX => Ok(3),
        [4 | 5, ..] if b.len() == 57 => Ok(b[0]),
        _ => Err(Malformed),
    }
}
fn message(kind: u8, id: &[u8]) -> Vec<u8> {
    [&[kind][..], id].concat()
}
struct Transfer<'a> {
    channel: &'a mut WifiChannel,
    complete: bool,
}
impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.channel.wire.take();
        }
    }
}
impl<'a> Transfer<'a> {
    fn begin(channel: &'a mut WifiChannel) -> Result<Self> {
        if channel.protocol != PROTOCOL {
            return Err(WifiError::ProtocolMismatch);
        }
        if channel.wire.is_none() {
            return Err(WifiError::Closed);
        }
        Ok(Self {
            channel,
            complete: false,
        })
    }
    fn finish(mut self, result: Result<Measurement>) -> Result<Measurement> {
        match result {
            Ok(_) | Err(WifiError::Quota) => self.complete = true,
            Err(error) => self.channel.retire(error),
        }
        result
    }
}
pub async fn send(
    ch: &mut WifiChannel,
    source: &mut (impl AsyncRead + Unpin),
    total: u64,
) -> Result<Measurement> {
    send_with_progress(ch, source, total, |_| {}).await
}

/// Report cumulative bytes after each successful chunk. A progress event
/// does not imply confirmed delivery. Keep the callback nonblocking.
pub async fn send_with_progress(
    ch: &mut WifiChannel,
    source: &mut (impl AsyncRead + Unpin),
    total: u64,
    progress: impl FnMut(u64),
) -> Result<Measurement> {
    let id = profile::random()?;
    let transfer = Transfer::begin(ch)?;
    let result = send_inner(transfer.channel, source, total, progress, id).await;
    transfer.finish(result)
}

async fn send_inner(
    ch: &mut WifiChannel,
    source: &mut (impl AsyncRead + Unpin),
    total: u64,
    mut progress: impl FnMut(u64),
    id: [u8; 16],
) -> Result<Measurement> {
    let mut end = message(1, &id);
    end.extend(total.to_be_bytes());
    let start = Instant::now();
    ch.send(&end).await?;
    let reply = ch.recv().await?;
    if reply == message(6, &id) {
        return Err(WifiError::Quota);
    }
    if reply != message(2, &id) {
        return Err(Malformed);
    }
    let mut hash = blake3::Hasher::new();
    let mut block = vec![3; ch.max_payload_len()];
    let mut left = total;
    while left != 0 {
        let n = left.min((block.len() - 1) as u64) as usize;
        let count = timed(Phase::Progress, ch.cfg.progress, async {
            source.read(&mut block[1..=n]).await.map_err(|_| Io)
        })
        .await?;
        if count == 0 {
            return Err(WifiError::UnexpectedEof);
        }
        hash.update(&block[1..=count]);
        ch.send(&block[..=count]).await?;
        left -= count as u64;
        progress(total - left);
    }
    end[0] = 4;
    end.extend(hash.finalize().as_bytes());
    ch.send(&end).await?;
    end[0] = 5;
    if ch.recv().await? != end {
        return Err(Integrity);
    }
    Ok(Measurement {
        verified_bytes: total,
        elapsed: start.elapsed(),
    })
}
pub async fn receive(
    ch: &mut WifiChannel,
    sink: &mut (impl AsyncWrite + Unpin),
    quota: u64,
) -> Result<Measurement> {
    receive_with_progress(ch, sink, quota, |_| {}).await
}

/// Report cumulative bytes after each successful chunk. A progress event
/// does not imply confirmed delivery. Keep the callback nonblocking.
pub async fn receive_with_progress(
    ch: &mut WifiChannel,
    sink: &mut (impl AsyncWrite + Unpin),
    quota: u64,
    progress: impl FnMut(u64),
) -> Result<Measurement> {
    let transfer = Transfer::begin(ch)?;
    let result = receive_inner(transfer.channel, sink, quota, progress).await;
    transfer.finish(result)
}

async fn receive_inner(
    ch: &mut WifiChannel,
    sink: &mut (impl AsyncWrite + Unpin),
    quota: u64,
    mut progress: impl FnMut(u64),
) -> Result<Measurement> {
    let mut end = ch.recv().await?;
    if parse(&end)? != 1 {
        return Err(Malformed);
    }
    let total = u64::from_be_bytes(end[17..].try_into().map_err(|_| Malformed)?);
    let id = &end[1..17];
    if total > quota {
        ch.send(&message(6, id)).await?;
        return Err(WifiError::Quota);
    }
    ch.send(&message(2, id)).await?;
    let mut hash = blake3::Hasher::new();
    let mut left = total;
    let mut start = None;
    while left != 0 {
        let b = ch.recv().await?;
        start.get_or_insert_with(Instant::now);
        if parse(&b)? != 3 {
            return Err(Malformed);
        }
        let mut data = &b[1..];
        left = left.checked_sub(data.len() as u64).ok_or(Integrity)?;
        hash.update(data);
        while !data.is_empty() {
            let n = timed(Phase::Progress, ch.cfg.progress, async {
                sink.write(data).await.map_err(|_| Io)
            })
            .await?;
            if n == 0 {
                return Err(Io);
            }
            data = &data[n..];
        }
        progress(total - left);
    }
    end[0] = 4;
    end.extend(hash.finalize().as_bytes());
    if ch.recv().await? != end {
        return Err(Integrity);
    }
    timed(Phase::Progress, ch.cfg.progress, async {
        sink.flush().await.map_err(|_| Io)
    })
    .await?;
    let elapsed = start.map_or(Duration::ZERO, |s| s.elapsed());
    end[0] = 5;
    ch.send(&end).await?;
    Ok(Measurement {
        verified_bytes: total,
        elapsed,
    })
}
