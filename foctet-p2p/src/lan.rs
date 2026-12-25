//! Opt-in DNS-SD publication and discovery of short-lived signed LAN offers.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::IpAddr};
use tokio::{net::TcpListener, task::JoinHandle};

const SERVICE: &str = "_foctet._tcp.local.";
const CHUNK: usize = 220;
const MAX_CHUNKS: usize = 13;

fn failure(err: mdns_sd::Error) -> Error {
    io::Error::other(err).into()
}

struct Daemon(ServiceDaemon);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}
impl Daemon {
    fn new(interface: Option<IpAddr>) -> Result<Self, Error> {
        let d = Self(ServiceDaemon::new().map_err(failure)?);
        if let Some(ip) = interface {
            d.0.disable_interface(IfKind::All).map_err(failure)?;
            d.0.enable_interface(IfKind::Addr(ip)).map_err(failure)?;
        }
        Ok(d)
    }
}

fn addresses(bind: SocketAddr, interface: Option<IpAddr>) -> Result<Vec<SocketAddr>, Error> {
    let mut ips = if bind.ip().is_unspecified() {
        netdev::get_interfaces()
            .iter()
            .flat_map(netdev::Interface::ip_addrs)
            .collect()
    } else {
        vec![bind.ip()]
    };
    ips.retain(|ip| {
        ip.is_ipv4() == bind.is_ipv4()
            && interface.is_none_or(|i| i == *ip)
            && !ip.is_multicast()
            && !ip.is_unspecified()
            && (!ip.is_loopback() || interface == Some(*ip) || bind.ip().is_loopback())
            && !matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local())
    });
    ips.sort_unstable();
    ips.dedup();
    let addresses: Vec<_> = ips
        .into_iter()
        .take(MAX_CANDIDATES)
        .map(|ip| SocketAddr::new(ip, bind.port()))
        .collect();
    check_addresses(&addresses)?;
    Ok(addresses)
}

#[test]
fn wildcard_listener_advertises_only_the_selected_interface() {
    let bind = SocketAddr::from(([0, 0, 0, 0], 1234));
    let selected = SocketAddr::from(([127, 0, 0, 1], bind.port()));
    assert_eq!(addresses(bind, Some(selected.ip())).unwrap(), [selected]);
}

/// A live advertisement. Dropping it stops refreshing and withdraws the service.
pub struct Advertisement {
    daemon: Daemon,
    fullname: String,
    refresh: JoinHandle<Result<(), Error>>,
}
impl Advertisement {
    /// Waits for a registration/refresh failure while the listener is running.
    pub async fn stopped(&mut self) -> Result<(), Error> {
        (&mut self.refresh).await.map_err(io::Error::other)?
    }
}
impl Drop for Advertisement {
    fn drop(&mut self) {
        self.refresh.abort();
        let _ = self.daemon.0.unregister(&self.fullname);
    }
}

/// Announces an already-bound TCP listener. A wildcard listener re-enumerates
/// interfaces on refresh. An optional interface IP restricts multicast traffic.
pub fn publish(
    listener: &TcpListener,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    interface: Option<IpAddr>,
) -> Result<Advertisement, Error> {
    publish_bound(
        listener.local_addr()?,
        exchange,
        local,
        peer,
        interface,
        Transport::Tcp,
    )
}

/// Announces a bound listener with a signed protocol and leaf certificate
/// fingerprint. Refresh with a new handle when rotating the certificate.
pub fn publish_secure(
    bind: SocketAddr,
    service: Service,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    interface: Option<IpAddr>,
) -> Result<Advertisement, Error> {
    publish_bound(bind, exchange, local, peer, interface, service.transport())
}

fn publish_bound(
    bind: SocketAddr,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    interface: Option<IpAddr>,
    transport: Transport,
) -> Result<Advertisement, Error> {
    let kind = if matches!(transport, Transport::LanQuicV1(_)) {
        UDP_SERVICE
    } else {
        SERVICE
    };
    let daemon = Daemon::new(interface)?;
    let service = daemon.0.clone();
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| CoreError::RandomSource)?;
    let name = hex::encode(nonce);
    let host = format!("{name}.local.");
    let announce = move || -> Result<String, Error> {
        let addrs = addresses(bind, interface)?;
        let offer =
            URL_SAFE_NO_PAD.encode(advertise_for(transport, exchange, &local, peer, &addrs)?);
        let properties: HashMap<String, String> = offer
            .as_bytes()
            .chunks(CHUNK)
            .enumerate()
            .map(|(i, b)| (format!("f{i}"), String::from_utf8_lossy(b).into_owned()))
            .collect();
        let ips: Vec<_> = addrs.iter().map(|a| a.ip()).collect();
        let record = ServiceInfo::new(kind, &name, &host, &ips[..], bind.port(), properties)
            .map_err(failure)?;
        let fullname = record.get_fullname().to_owned();
        service.register(record).map_err(failure)?;
        Ok(fullname)
    };
    let fullname = announce()?;
    let refresh = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            announce()?;
        }
    });
    Ok(Advertisement {
        daemon,
        fullname,
        refresh,
    })
}

/// Waits for a signed offer addressed to this endpoint. The DNS name, SRV and
/// address records are untrusted. Pass the returned offer to the direct dialer.
pub async fn discover(
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
    interface: Option<IpAddr>,
    deadline: Duration,
) -> Result<Vec<u8>, Error> {
    browse(SERVICE, interface, deadline, |offer| {
        candidates(&offer, exchange, peer, audience)?;
        Ok(offer)
    })
    .await
}

/// Discover only signed offers for the requested protocol.
pub async fn discover_secure(
    protocol: Protocol,
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
    interface: Option<IpAddr>,
    deadline: Duration,
) -> Result<VerifiedService, Error> {
    let kind = match protocol {
        Protocol::Quic => UDP_SERVICE,
        Protocol::Muxtls => SERVICE,
    };
    browse(kind, interface, deadline, |offer| {
        verify(&offer, protocol, exchange, peer, audience)
    })
    .await
}

async fn browse<T>(
    kind: &'static str,
    interface: Option<IpAddr>,
    deadline: Duration,
    parse: impl Fn(Vec<u8>) -> Result<T, Error>,
) -> Result<T, Error> {
    let daemon = Daemon::new(interface)?;
    let events = daemon.0.browse(kind).map_err(failure)?;
    timeout(deadline, async {
        loop {
            if let ServiceEvent::ServiceResolved(record) =
                events.recv_async().await.map_err(io::Error::other)?
            {
                let mut txt = String::new();
                for i in 0..MAX_CHUNKS {
                    let Some(chunk) = record.get_property_val_str(&format!("f{i}")) else {
                        break;
                    };
                    if chunk.len() > CHUNK {
                        txt.clear();
                        break;
                    }
                    txt.push_str(chunk);
                }
                if let Ok(offer) = URL_SAFE_NO_PAD.decode(txt)
                    && let Ok(value) = parse(offer)
                {
                    return Ok(value);
                }
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

const UDP_SERVICE: &str = "_foctet._udp.local.";

pub use foctet_transport::selection::Protocol;

/// ALPN for a signed QUIC listener.
pub const QUIC_ALPN: &[u8] = b"foctet-lan-quic/1";
/// ALPN for a signed muxtls listener.
pub const MUXTLS_ALPN: &[u8] = b"foctet-lan-muxtls/1";

#[cfg(feature = "lan-auto")]
mod native;
#[cfg(feature = "lan-auto")]
pub use native::connect_auto;

/// An authenticated service profile. Generate a fresh certificate for
/// each discovery context to avoid a stable fingerprint across rotations.
#[derive(Clone, Copy)]
pub struct Service {
    protocol: Protocol,
    pin: [u8; 32],
}

impl Service {
    /// Construct from the exact DER leaf served by the listener.
    pub fn new(protocol: Protocol, leaf_der: &[u8]) -> Result<Self, Error> {
        if leaf_der.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            protocol,
            pin: Sha256::digest(leaf_der).into(),
        })
    }

    fn transport(self) -> Transport {
        match self.protocol {
            Protocol::Quic => Transport::LanQuicV1(self.pin),
            Protocol::Muxtls => Transport::LanMuxtlsV1(self.pin),
        }
    }

    /// Sign an invitation for use without multicast.
    pub fn advertise(
        self,
        exchange: Exchange,
        local: &IdentityKeyPair,
        peer: PeerIdentity,
        addresses: &[SocketAddr],
    ) -> Result<Vec<u8>, Error> {
        advertise_for(self.transport(), exchange, local, peer, addresses)
    }

    /// Authenticate a stream accepted by this listener. Use only after TLS
    /// and application ALPN checks have succeeded.
    pub async fn accept<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        self,
        io: T,
        exchange: Exchange,
        local: IdentityKeyPair,
        peer: PeerIdentity,
    ) -> Result<TokioTransportChannel<T>, Error> {
        let auth = self.auth(exchange, local, peer)?;
        Ok(TokioTransportBuilder::new()
            .establish_production_responder(io, Default::default(), auth)
            .await?)
    }

    fn auth(
        self,
        exchange: Exchange,
        local: IdentityKeyPair,
        peer: PeerIdentity,
    ) -> Result<ProductionSessionAuth, Error> {
        if local.public_key() == peer.public_key {
            return Err(Error::Offer);
        }
        let mut context = b"foctet lan tls v1\0".to_vec();
        context.push(match self.protocol {
            Protocol::Quic => 1,
            Protocol::Muxtls => 2,
        });
        context.extend_from_slice(&exchange.namespace);
        context.extend_from_slice(&exchange.id);
        context.extend_from_slice(&self.pin);
        Ok(ProductionSessionAuth::pinned_identity(local, peer)
            .with_channel_binding(ChannelBinding::new(context)?))
    }
}

/// A verified, audience-bound listener invitation. Apply local address
/// policy before dialing. Refresh the invitation after its expiry.
pub struct VerifiedService {
    service: Service,
    addresses: Vec<SocketAddr>,
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
    expires: u64,
}

/// Verify a multicast or out-of-band invitation against an existing trust anchor.
pub fn verify(
    bytes: &[u8],
    protocol: Protocol,
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
) -> Result<VerifiedService, Error> {
    let offer = verified_offer(bytes, peer, audience)?;
    if offer.exchange != exchange || peer.public_key == audience {
        return Err(Error::Offer);
    }
    let pin = match (protocol, offer.transport) {
        (Protocol::Quic, Transport::LanQuicV1(pin))
        | (Protocol::Muxtls, Transport::LanMuxtlsV1(pin)) => pin,
        _ => return Err(Error::Offer),
    };
    Ok(VerifiedService {
        service: Service { protocol, pin },
        addresses: offer.addresses,
        exchange,
        peer,
        audience,
        expires: offer.expires,
    })
}

impl VerifiedService {
    /// Signed candidates. DNS-SD addresses and ports are not authoritative.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    /// SHA-256 of the expected leaf certificate for the TLS verifier.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.service.pin
    }

    /// Recheck the negotiated carrier, actual address and authenticated TLS
    /// leaf before sending the first pinned Foctet handshake byte.
    pub async fn connect<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        io: T,
        protocol: Protocol,
        remote: SocketAddr,
        leaf_der: &[u8],
        local: IdentityKeyPair,
    ) -> Result<TokioTransportChannel<T>, Error> {
        self.check(protocol, remote, leaf_der, local.public_key())?;
        self.establish(io, local).await
    }

    fn check(
        &self,
        protocol: Protocol,
        remote: SocketAddr,
        leaf_der: &[u8],
        audience: [u8; 32],
    ) -> Result<(), Error> {
        if now()? >= self.expires
            || protocol != self.service.protocol
            || !self.addresses.contains(&remote)
            || audience != self.audience
            || Service::new(protocol, leaf_der)?.pin != self.service.pin
        {
            return Err(Error::Offer);
        }
        Ok(())
    }

    async fn establish<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        io: T,
        local: IdentityKeyPair,
    ) -> Result<TokioTransportChannel<T>, Error> {
        let auth = self.service.auth(self.exchange, local, self.peer)?;
        Ok(TokioTransportBuilder::new()
            .establish_production_initiator(io, Default::default(), auth)
            .await?)
    }
}
