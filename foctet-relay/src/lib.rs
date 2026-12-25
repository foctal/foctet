//! Real-time relay client and bounded forwarding over ordered byte streams.
#![forbid(unsafe_code)]
use foctet_core::{
    ChannelBinding, CoreError, IdentityKeyPair, PeerIdentity, ProductionSessionAuth,
};
use foctet_transport::{TokioTransportBuilder, TokioTransportChannel};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// ALPN for one Foctet relay circuit per QUIC connection.
pub const QUIC_ALPN: &[u8] = b"foctet-relay-quic/1";
/// ALPN for one Foctet relay circuit per muxtls connection.
pub const MUXTLS_ALPN: &[u8] = b"foctet-relay-muxtls/1";

/// Fixed routing header. The tenant and authorized peers come from carrier authentication.
const MAGIC: &[u8; 4] = b"FRL1";

/// A prearranged circuit identifier, unique per concurrent logical stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Circuit(pub [u8; 16]);

#[cfg(feature = "dual-client")]
mod client;
#[cfg(feature = "dual-client")]
pub use client::{ConnectError, connect_auto};

/// Establishes a pinned end-to-end channel over an authenticated relay carrier.
/// Both clients supply the same tenant and circuit. Key ordering selects roles.
pub async fn connect<T: AsyncRead + AsyncWrite + Unpin>(
    mut io: T,
    tenant: [u8; 16],
    circuit: Circuit,
    local: IdentityKeyPair,
    peer: PeerIdentity,
) -> Result<TokioTransportChannel<T>, CoreError> {
    let own = local.public_key();
    if own == peer.public_key {
        return Err(CoreError::InvalidControlMessage);
    }
    let initiate = own < peer.public_key;
    let mut context = b"foctet relay circuit v1\0".to_vec();
    context.extend_from_slice(&tenant);
    context.extend_from_slice(&circuit.0);
    let auth = ProductionSessionAuth::pinned_identity(local, peer)
        .with_channel_binding(ChannelBinding::new(context)?);
    timeout(Duration::from_secs(35), async {
        let mut header = [0; 20];
        header[..4].copy_from_slice(MAGIC);
        header[4..].copy_from_slice(&circuit.0);
        io.write_all(&header).await?;
        io.flush().await?;
        if io.read_u8().await? != 1 {
            return Err(CoreError::InvalidControlMessage);
        }
        Ok(())
    })
    .await
    .map_err(|_| CoreError::HandshakeTimeout)??;
    let builder = TokioTransportBuilder::new();
    if initiate {
        builder
            .establish_production_initiator(io, Default::default(), auth)
            .await
    } else {
        builder
            .establish_production_responder(io, Default::default(), auth)
            .await
    }
}

/// Reads exactly one fixed-size rendezvous request from an authorized carrier.
pub async fn read_circuit<T: AsyncRead + Unpin>(io: &mut T) -> io::Result<Circuit> {
    let mut header = [0; 20];
    timeout(Duration::from_secs(5), io.read_exact(&mut header)).await??;
    if &header[..4] != MAGIC {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Circuit(header[4..].try_into().expect("fixed header")))
}

/// Resource policy per circuit. The byte budget and rate apply in each direction.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum inactivity before closing both streams.
    pub idle: Duration,
    /// Absolute circuit lifetime.
    pub lifetime: Duration,
    /// Maximum forwarded bytes per direction over the lifetime.
    pub bytes: u64,
    /// Maximum sustained bytes per second per direction with an 8 KiB burst.
    pub bytes_per_second: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(120),
            lifetime: Duration::from_secs(3600),
            bytes: 1 << 30,
            bytes_per_second: 16 << 20,
        }
    }
}

/// Forwards a matched pair after the caller has authorized both ends. Buffers
/// at most 8 KiB per direction beyond the underlying carrier. EOF closes both ends.
pub async fn forward<A, B>(mut a: A, mut b: B, limits: Limits) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if limits.idle.is_zero()
        || limits.lifetime.is_zero()
        || limits.bytes == 0
        || limits.bytes_per_second == 0
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    timeout(limits.lifetime, async {
        let (activity, mut progress) = tokio::sync::watch::channel(());
        let ready = async {
            a.write_u8(1).await?;
            a.flush().await?;
            b.write_u8(1).await?;
            b.flush().await
        };
        timeout(limits.idle, ready).await??;
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let idle = async {
            loop {
                timeout(limits.idle, progress.changed())
                    .await?
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
        };
        tokio::select! {
            r = pump(ar, bw, limits, &activity) => r,
            r = pump(br, aw, limits, &activity) => r,
            r = idle => r,
        }
    })
    .await?
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    limits: Limits,
    activity: &tokio::sync::watch::Sender<()>,
) -> io::Result<()> {
    let mut buffer = [0; 8192];
    let mut remaining = limits.bytes;
    // A virtual finish time limits sustained throughput and credits one buffer
    // of idle time. Timer overshoot never accumulates into an unbounded burst.
    let rate = f64::from(limits.bytes_per_second);
    let burst = Duration::from_secs_f64(buffer.len() as f64 / rate);
    let mut next = tokio::time::Instant::now();
    loop {
        // After the budget is exhausted, distinguish clean EOF from excess data.
        let capacity = remaining.clamp(1, buffer.len() as u64) as usize;
        let n = reader.read(&mut buffer[..capacity]).await?;
        if n == 0 {
            return Ok(());
        }
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or(io::ErrorKind::QuotaExceeded)?;
        let now = tokio::time::Instant::now();
        next = next.max(now) + Duration::from_secs_f64(n as f64 / rate);
        if next > now + burst {
            tokio::time::sleep_until(next - burst).await;
        }
        writer.write_all(&buffer[..n]).await?;
        writer.flush().await?;
        activity.send_replace(());
    }
}
