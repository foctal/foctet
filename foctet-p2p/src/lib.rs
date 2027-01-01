//! Direct-only TCP and QUIC connectivity with independently authenticated candidate exchange.
#![forbid(unsafe_code)]
use foctet_core::{
    ChannelBinding, CoreError, IdentityKeyPair, PeerIdentity, ProductionSessionAuth,
    sign_ciphertext, verify_ciphertext,
};
use foctet_transport::{TokioTransportBuilder, TokioTransportChannel};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpSocket, TcpStream},
    time::timeout,
};

#[cfg(any(feature = "ice", feature = "ice-quion"))]
pub mod ice;
#[cfg(feature = "lan")]
pub mod lan;
#[cfg(feature = "port-mapping")]
pub mod mapping;
#[cfg(feature = "udp")]
pub mod udp;

/// The maximum number of candidates in one peer announcement.
pub const MAX_CANDIDATES: usize = 8;
/// Maximum size of a signed signaling frame, including its detached signature.
pub const MAX_OFFER: usize = 4096;
const OFFER_DOMAIN: &[u8] = b"foctet p2p signed offer v1\0";
/// A discovery or connectivity failure. No error initiates a relay fallback.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid, stale, oversized or misaddressed offer.
    #[error("invalid candidate offer")]
    Offer,
    /// Invalid local socket, gateway or lease policy.
    #[error("invalid connectivity configuration")]
    Configuration,
    /// No eligible direct candidate was available.
    #[error("direct paths exhausted")]
    Exhausted,
    /// Timed out during establishment.
    #[error("connection deadline exceeded")]
    Timeout,
    /// A Quion protocol or endpoint failure. Do not infer reachability
    /// from authentication or protocol errors.
    #[cfg(feature = "udp-quion")]
    #[error(transparent)]
    Quion(#[from] quion::ConnectionError),
    /// Native carrier failure, before any Foctet handshake.
    #[cfg(feature = "lan-auto")]
    #[error(transparent)]
    Carrier(#[from] foctet_transport::selection::DialError<foctet_transport::native::Error>),
    /// Direct socket failure.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Cryptographic or protocol failure.
    #[error(transparent)]
    Protocol(#[from] CoreError),
}

/// Application-provisioned negotiation context. Use a new random exchange ID
/// for each negotiation, distributed through the application's invitation channel.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// Tenant or application context.
    pub namespace: [u8; 16],
    /// Shared, single-negotiation identifier.
    pub id: [u8; 16],
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Transport {
    Tcp,
    Quic,
    Ice,
    LanQuicV1([u8; 32]),
    LanMuxtlsV1([u8; 32]),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    transport: Transport,
    exchange: Exchange,
    audience: [u8; 32],
    expires: u64,
    addresses: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ice: Option<IceParameters>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IceParameters {
    ufrag: String,
    password: String,
    candidates: Vec<String>,
}

impl Exchange {
    /// Generates a fresh random negotiation ID for sharing through a trusted invitation.
    pub fn new(namespace: [u8; 16]) -> Result<Self, Error> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| CoreError::RandomSource)?;
        Ok(Self { namespace, id })
    }
}

fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Offer)?
        .as_secs())
}
fn check_addresses(addrs: &[SocketAddr]) -> Result<(), Error> {
    if addrs.is_empty()
        || addrs.len() > MAX_CANDIDATES
        || addrs.iter().any(|a| {
            a.port() == 0
                || a.ip().is_unspecified()
                || a.ip().is_multicast()
                || matches!(a.ip(), std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
                || matches!(a.ip(),std::net::IpAddr::V4(ip) if ip.is_broadcast())
        })
    {
        return Err(Error::Offer);
    }
    Ok(())
}

/// Encodes a short-lived signed advertisement addressed to one peer.
pub fn advertise(
    exchange: Exchange,
    local: &IdentityKeyPair,
    peer: PeerIdentity,
    addresses: &[SocketAddr],
) -> Result<Vec<u8>, Error> {
    advertise_for(Transport::Tcp, exchange, local, peer, addresses)
}

fn advertise_for(
    transport: Transport,
    exchange: Exchange,
    local: &IdentityKeyPair,
    peer: PeerIdentity,
    addresses: &[SocketAddr],
) -> Result<Vec<u8>, Error> {
    check_addresses(addresses)?;
    sign_offer(
        Offer {
            transport,
            exchange,
            audience: peer.public_key,
            expires: now()? + 120,
            addresses: addresses.to_vec(),
            ice: None,
        },
        local,
    )
}

fn sign_offer(offer: Offer, local: &IdentityKeyPair) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(&offer).map_err(|_| Error::Offer)?;
    if body.len() > MAX_OFFER - 64 {
        return Err(Error::Offer);
    }
    let mut bytes = sign_ciphertext(&body, OFFER_DOMAIN, local).to_vec();
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

/// Validates the exact signed bytes, pinned author, audience, scope and expiry.
pub fn candidates(
    bytes: &[u8],
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
) -> Result<Vec<SocketAddr>, Error> {
    let offer = verified_offer(bytes, peer, audience)?;
    if offer.exchange != exchange || offer.transport != Transport::Tcp {
        return Err(Error::Offer);
    }
    Ok(offer.addresses)
}

/// Check the complete audience, author and exchange before using the signed
/// expiry as an admission deadline. Carrier-specific validation still applies.
pub fn offer_expiry(
    bytes: &[u8],
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
) -> Result<u64, Error> {
    let offer = verified_offer(bytes, peer, audience)?;
    if offer.exchange != exchange {
        return Err(Error::Offer);
    }
    Ok(offer.expires)
}

/// Verifies an offer at a signaling service before accepting it for rendezvous.
pub fn verify_advertisement(
    bytes: &[u8],
    peer: PeerIdentity,
    audience: [u8; 32],
) -> Result<Exchange, Error> {
    Ok(verified_offer(bytes, peer, audience)?.exchange)
}

/// Ensures two verified offers can participate in the same negotiation.
pub fn match_offers(
    first: &[u8],
    second: &[u8],
    a: PeerIdentity,
    b: PeerIdentity,
) -> Result<(), Error> {
    let left = verified_offer(first, a, b.public_key)?;
    let right = verified_offer(second, b, a.public_key)?;
    if left.exchange != right.exchange || left.transport != right.transport {
        return Err(Error::Offer);
    }
    Ok(())
}

fn verified_offer(bytes: &[u8], peer: PeerIdentity, audience: [u8; 32]) -> Result<Offer, Error> {
    verified_offer_at(bytes, peer, audience, now()?)
}

fn verified_offer_at(
    bytes: &[u8],
    peer: PeerIdentity,
    audience: [u8; 32],
    time: u64,
) -> Result<Offer, Error> {
    if !(65..=MAX_OFFER).contains(&bytes.len()) {
        return Err(Error::Offer);
    }
    let (signature, body) = bytes.split_at(64);
    verify_ciphertext(
        body,
        OFFER_DOMAIN,
        signature.try_into().expect("fixed signature"),
        peer,
    )?;
    let offer: Offer = serde_json::from_slice(body).map_err(|_| Error::Offer)?;
    if offer.audience != audience
        || offer.expires <= time
        || offer.expires > time.saturating_add(120)
    {
        return Err(Error::Offer);
    }
    if (offer.transport == Transport::Ice) != offer.ice.is_some() {
        return Err(Error::Offer);
    }
    check_addresses(&offer.addresses)?;
    if let Some(params) = &offer.ice {
        let valid = |s: &str, min| {
            (min..=256).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        };
        if !valid(&params.ufrag, 4)
            || !valid(&params.password, 22)
            || params.candidates.len() != offer.addresses.len()
        {
            return Err(Error::Offer);
        }
    }
    Ok(offer)
}

/// Authenticates a direct socket. Key ordering lets both endpoints actively
/// connect during TCP simultaneous open while retaining complementary Foctet roles.
pub async fn secure(
    stream: TcpStream,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
) -> Result<TokioTransportChannel<TcpStream>, Error> {
    if local.public_key() == peer.public_key {
        return Err(Error::Offer);
    }
    let initiate = local.public_key() < peer.public_key;
    let mut context = b"foctet direct tcp v1\0".to_vec();
    context.extend_from_slice(&exchange.namespace);
    context.extend_from_slice(&exchange.id);
    let auth = ProductionSessionAuth::pinned_identity(local, peer)
        .with_channel_binding(ChannelBinding::new(context)?);
    stream.set_nodelay(true)?;
    let builder = TokioTransportBuilder::new();
    Ok(if initiate {
        builder
            .establish_production_initiator(stream, Default::default(), auth)
            .await?
    } else {
        builder
            .establish_production_responder(stream, Default::default(), auth)
            .await?
    })
}

/// Opens a reusable local TCP endpoint for signaling or simultaneous open.
/// Pass the same concrete local address and port to each outbound connection.
pub fn bound_socket(addr: SocketAddr) -> io::Result<TcpSocket> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    #[cfg(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx"
        ))
    ))]
    socket.set_reuseport(true)?;
    socket.bind(addr)?;
    Ok(socket)
}

/// Tries eligible signed candidates within a total deadline. The local
/// authorization callback must allow each destination before any socket is opened.
pub async fn connect(
    offer: &[u8],
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    source: Option<SocketAddr>,
    allow: impl Fn(SocketAddr) -> bool,
) -> Result<TokioTransportChannel<TcpStream>, Error> {
    let addresses = candidates(offer, exchange, peer, local.public_key())?;
    timeout(Duration::from_secs(24), async {
        let mut last = Error::Exhausted;
        for addr in addresses.into_iter().filter(|addr| allow(*addr)) {
            let attempt = async {
                let stream = match source {
                    Some(bind) => bound_socket(bind)?.connect(addr).await?,
                    None => TcpStream::connect(addr).await?,
                };
                secure(stream, exchange, local.clone(), peer).await
            };
            last = match timeout(Duration::from_secs(3), attempt).await {
                Ok(Ok(channel)) => return Ok(channel),
                Ok(Err(error)) => error,
                Err(_) => Error::Timeout,
            };
        }
        Err(last)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Repeats direct negotiation after transient failures, bounded by eight attempts.
/// The callback must issue a fresh exchange and rediscover addresses on each call.
/// Notify the watch channel after an interface change to skip the current backoff.
/// Dropping this future cancels the active attempt and all remaining retries.
pub async fn retry_direct<T, F, Fut>(
    attempts: u8,
    mut interfaces: tokio::sync::watch::Receiver<()>,
    mut negotiate: F,
) -> Result<T, Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    if !(1..=8).contains(&attempts) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid attempt count").into());
    }
    for step in 0..attempts {
        let result = timeout(Duration::from_secs(64), negotiate())
            .await
            .unwrap_or(Err(Error::Timeout));
        match result {
            Err(Error::Io(_) | Error::Timeout | Error::Exhausted) if step + 1 < attempts => {
                let mut jitter = [0; 2];
                getrandom::fill(&mut jitter).map_err(|_| CoreError::RandomSource)?;
                let base = 100u64 << step;
                let delay =
                    Duration::from_millis(base + u64::from(u16::from_be_bytes(jitter)) % base);
                let sleep = tokio::time::sleep(delay);
                tokio::pin!(sleep);
                tokio::select! {
                    _ = &mut sleep => {}
                    event = interfaces.changed() => if event.is_err() { sleep.await; }
                }
            }
            result => return result,
        }
    }
    unreachable!("positive bounded attempt count")
}

/// Exchanges signed offers over a pinned signaling session. The server reports
/// the observed source socket so the caller may add a server-reflexive candidate.
/// Reuse that socket's local port for a subsequent TCP simultaneous open.
pub async fn rendezvous(
    stream: TcpStream,
    local: IdentityKeyPair,
    server: PeerIdentity,
    make_offer: impl FnOnce(SocketAddr) -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    timeout(Duration::from_secs(38), async {
        let mut stream = stream;
        stream.write_all(&local.public_key()).await?;
        let auth = signaling_auth(local, server)?;
        let mut channel = TokioTransportBuilder::new()
            .establish_production_initiator(stream, Default::default(), auth)
            .await?;
        channel
            .core_channel_mut()
            .framed_mut()
            .set_max_ciphertext_len(MAX_OFFER + 64);
        let observed = channel.recv_application().await?;
        let addr = std::str::from_utf8(&observed)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Error::Offer)?;
        let offer = make_offer(addr)?;
        if !(65..=MAX_OFFER).contains(&offer.len()) {
            return Err(Error::Offer);
        }
        channel.send_application(&offer).await?;
        let remote = channel.recv_application().await?;
        if !(65..=MAX_OFFER).contains(&remote.len()) {
            return Err(Error::Offer);
        }
        Ok(remote)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Constructs the mutually pinned control-plane authentication configuration.
pub fn signaling_auth(
    local: IdentityKeyPair,
    peer: PeerIdentity,
) -> Result<ProductionSessionAuth, CoreError> {
    Ok(ProductionSessionAuth::pinned_identity(local, peer)
        .with_channel_binding(ChannelBinding::new(b"foctet p2p signaling v1")?))
}

#[test]
fn fd01_fixed_clock_offer() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/discovery/v1.json")).unwrap();
    let decode = |s: &str| {
        let (pairs, tail) = s.as_bytes().as_chunks::<2>();
        assert!(tail.is_empty());
        pairs
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect::<Vec<_>>()
    };
    let tcp = &fixture["tcp_case"];
    let raw = decode(tcp["expected"]["signed_offer"].as_str().unwrap());
    let key = |name: &str| {
        PeerIdentity::new(
            decode(fixture["public_keys"][name].as_str().unwrap())
                .try_into()
                .unwrap(),
        )
    };
    let verify = |time| verified_offer_at(&raw, key("B"), key("A").public_key, time);
    let offer = verify(fixture["input"]["unix_seconds"].as_u64().unwrap()).unwrap();
    assert_eq!(offer.addresses[0].to_string(), tcp["address"]);
    assert_eq!(
        offer.exchange.id.as_slice(),
        decode(fixture["expected"]["exchange_id"].as_str().unwrap())
    );
    assert!(verify(offer.expires).is_err());
    assert!(verify(offer.expires - 121).is_err());
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/discovery/quic-v1.json")).unwrap();
    for (name, kind) in [("Ice", Transport::Ice), ("Quic", Transport::Quic)] {
        for (author, audience) in [("A", "B"), ("B", "A")] {
            let case = &cases[name];
            let mut raw = decode(case[format!("signed_{author}")].as_str().unwrap());
            let verify = |bytes: &[u8], time: u64| {
                verified_offer_at(bytes, key(author), key(audience).public_key, time)
            };
            let signed = verify(&raw, offer.expires - 120).unwrap();
            assert!(signed.transport == kind);
            assert_eq!(
                signed.exchange.id.as_slice(),
                decode(case["exchange"].as_str().unwrap())
            );
            assert!(verify(&raw, offer.expires).is_err());
            raw[0] ^= 1;
            assert!(verify(&raw, offer.expires - 120).is_err());
        }
    }
}
