#![doc = include_str!("../README.md")]
//! Direct-only FD01 orchestration. Binding performs no discovery. Keep the receive
//! lease alive through approval. Applications are responsible for pin distribution.
#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]
mod attempt;
mod connection;
mod endpoint;
#[cfg(feature = "lan")]
mod lan;
mod network;
#[cfg(feature = "internet")]
mod quic;
#[cfg(feature = "internet")]
mod remote;

pub use connection::{DirectConnection, Metadata};
pub use endpoint::*;
pub use foctet_core::{EndpointId, IdentityKeyPair};
pub use foctet_discovery::{
    Carrier, Credentials, DiscoveryProfile, EndpointAddr, EndpointHint, GuestCard, Mode,
    Provenance, ServicePin,
};
use foctet_discovery::{Hash, Id, LOCAL, Record, Room};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

/// Coarse diagnostics, free of addresses, key material and foreign error strings.
#[derive(thiserror::Error, Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid endpoint configuration")]
    Configuration,
    #[error("service profile unavailable")]
    ProfileUnavailable,
    #[error("unsupported capability")]
    Unsupported,
    #[error("peer unavailable")]
    PeerUnavailable,
    #[error("no permitted local path")]
    NoLocalPath,
    #[error("operation timed out")]
    Timeout,
    #[error("network changed")]
    NetworkChanged,
    #[error("direct paths exhausted")]
    DirectUnavailable,
    #[error("authentication failed")]
    Authentication,
    #[error("invalid protocol record")]
    Protocol,
    #[error("stale or replayed operation")]
    Replay,
    #[error("denied by policy")]
    PolicyDenied,
    #[error("authorization revoked")]
    Revoked,
    #[error("endpoint busy")]
    Busy,
    #[error("operation cancelled")]
    Cancelled,
    #[error("endpoint closed")]
    Closed,
    #[error("connection interrupted")]
    Interrupted,
    #[error("random source unavailable")]
    Random,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<foctet_discovery::Error> for Error {
    fn from(e: foctet_discovery::Error) -> Self {
        match e {
            foctet_discovery::Error::Authentication => Self::Authentication,
            foctet_discovery::Error::Replay | foctet_discovery::Error::Expired => Self::Replay,
            _ => Self::Protocol,
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Interrupted
    }
}
impl From<foctet_core::CoreError> for Error {
    fn from(_: foctet_core::CoreError) -> Self {
        Self::Authentication
    }
}
impl From<tokio::time::error::Elapsed> for Error {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    if bytes == [0; N] {
        return Err(Error::Random);
    }
    Ok(bytes)
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Replay)?
        .as_secs())
}
fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}
#[cfg(test)]
mod tests;

// Use the same TLS provider as the existing Quion adapter, including in mixed builds.
#[cfg(feature = "internet")]
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// An existing, user-authorized provisioning channel. The caller negotiates any
/// temporary network switch before supplying the resulting control socket.
#[cfg(feature = "nearby")]
pub enum NearbyChannel<'a> {
    Ble(&'a foctet_ble::BleChannel),
    Wifi(&'a foctet_wifi::WifiChannel),
    Nan(&'a foctet_nan::NanChannel),
}
#[cfg(feature = "nearby")]
impl NearbyChannel<'_> {
    /// Bind a short-lived bootstrap hint to the proven identity. Pass the result
    /// to an endpoint with an explicitly selected source and NearbyOnly scope.
    pub fn bootstrap(
        &self,
        expected: EndpointId,
        address: SocketAddr,
        expires: u64,
    ) -> Result<EndpointAddr> {
        let peer = match self {
            Self::Ble(c) => c.peer(),
            Self::Wifi(c) => c.peer(),
            Self::Nan(c) => c.peer(),
        };
        if !peer.matches(&expected.into()) {
            return Err(Error::Authentication);
        }
        foctet_discovery::remaining(expires, now()?, 60)?;
        Ok(
            EndpointAddr::from(expected).with_hint(EndpointHint::Bootstrap {
                address,
                expires,
                source: Provenance::Nearby,
            })?,
        )
    }
}
