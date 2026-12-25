//! One authenticated carrier and one circuit registration per connection.
use super::*;
use foctet_transport::{
    native::{self, Client, Protocol, Stream},
    selection::{DialError, Preference},
};
use std::net::SocketAddr;

/// A carrier failure is distinct from a circuit or end-to-end failure.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The relay carrier could not be established.
    #[error(transparent)]
    Carrier(#[from] DialError<native::Error>),
    /// Registration or the end-to-end handshake failed. Never retry implicitly.
    #[error(transparent)]
    Circuit(#[from] CoreError),
}

/// Dial a dual relay using its authorized socket address and mTLS client.
/// Selection finishes before a circuit identifier is sent.
pub async fn connect_auto(
    client: &Client,
    preference: Preference,
    address: SocketAddr,
    tenant: [u8; 16],
    circuit: Circuit,
    local: IdentityKeyPair,
    peer: PeerIdentity,
) -> Result<(Protocol, TokioTransportChannel<Stream>), ConnectError> {
    if local.public_key() == peer.public_key {
        return Err(CoreError::InvalidControlMessage.into());
    }
    let io = client
        .dial(preference, address, QUIC_ALPN, MUXTLS_ALPN)
        .await?;
    Ok((
        io.protocol(),
        connect(io, tenant, circuit, local, peer).await?,
    ))
}
