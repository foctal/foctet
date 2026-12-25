//! Native carrier selection for signed LAN profiles.
use super::*;
use foctet_transport::{
    native::{Client, Stream},
    selection::{DialError, Preference, Selected},
};

/// Open a pinned channel to one authorized device. Supply independently verified
/// announcements from the same exchange. The filter must authorize each signed
/// destination on the current network. Each candidate has its own dial budget.
/// Only network unavailability permits another attempt. After selection, a pin
/// or Foctet failure always ends the operation.
pub async fn connect_auto(
    client: &Client,
    preference: Preference,
    quic: Option<&VerifiedService>,
    mux: Option<&VerifiedService>,
    local: IdentityKeyPair,
    allow: impl Fn(SocketAddr) -> bool,
) -> Result<(Protocol, TokioTransportChannel<Stream>), Error> {
    let audience = local.public_key();
    let quic = quic.filter(|_| preference != Preference::TlsOnly);
    let mux = mux.filter(|_| preference != Preference::QuicOnly);
    if let (Some(q), Some(t)) = (quic, mux)
        && (q.exchange != t.exchange || q.peer.public_key != t.peer.public_key)
    {
        return Err(Error::Offer);
    }
    for (profile, protocol) in [(quic, Protocol::Quic), (mux, Protocol::Muxtls)] {
        if let Some(p) = profile
            && (p.audience != audience || p.service.protocol != protocol || now()? >= p.expires)
        {
            return Err(Error::Offer);
        }
    }
    let selected = preference
        .dial(
            || open(client, quic, QUIC_ALPN, &allow),
            || open(client, mux, MUXTLS_ALPN, &allow),
        )
        .await
        .map_err(|e| match e {
            DialError::Unavailable(e) | DialError::Terminal(e) => e,
        })?;
    let (profile, io) = match selected {
        Selected::Quic(v) | Selected::Tls(v) => v,
    };
    let protocol = io.protocol();
    profile.check(protocol, io.remote_address(), io.peer_leaf(), audience)?;
    Ok((protocol, profile.establish(io, local).await?))
}

async fn open<'a>(
    client: &Client,
    profile: Option<&'a VerifiedService>,
    alpn: &[u8],
    allow: &impl Fn(SocketAddr) -> bool,
) -> Result<(&'a VerifiedService, Stream), DialError<Error>> {
    let profile = profile.ok_or(DialError::Unavailable(Error::Exhausted))?;
    let mut last = Error::Exhausted;
    for &addr in profile.addresses() {
        if !allow(addr) {
            continue;
        }
        if now()? >= profile.expires {
            return Err(Error::Offer.into());
        }
        match client.open(profile.service.protocol, addr, alpn).await {
            Ok(stream) => return Ok((profile, stream)),
            Err(e @ DialError::Unavailable(_)) => last = Error::Carrier(e),
            Err(e) => return Err(Error::Carrier(e).into()),
        }
    }
    Err(DialError::Unavailable(last))
}
