//! Portable FD01 primitives. Hosts supply clocks, randomness, socket ownership and policy.
//! A decoded record has structural validity only. Verify service admissions and authenticate
//! a fresh pinned Foctet session before accepting peer data.
#![forbid(unsafe_code)]

mod address;
mod lifecycle;
pub use lifecycle::*;
mod negotiation;
mod wire;
pub use address::*;
pub use foctet_core::EndpointId;
pub use negotiation::*;
use sha2::{Digest, Sha256};
pub use wire::*;

/// Application namespace, operator profile, nonce, lease or attempt identifier.
pub type Id = [u8; 16];
/// SHA-256 commitment.
pub type Hash = [u8; 32];
/// Reserved local profile.
pub const LOCAL: Id = [0; 16];

/// Failures never include peer, profile or record bytes.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("malformed discovery input")]
    Invalid,
    #[error("discovery authentication failed")]
    Authentication,
    #[error("stale discovery input")]
    Expired,
    #[error("duplicate or out-of-order record")]
    Replay,
    #[error("discovery limit exceeded")]
    Limit,
}
type Result<T> = std::result::Result<T, Error>;
fn check(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Invalid)
}
fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}
fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N]> {
    let (front, rest) = b.split_first_chunk().ok_or(Error::Invalid)?;
    *b = rest;
    Ok(*front)
}
fn key(b: &mut &[u8]) -> Result<EndpointId> {
    EndpointId::from_bytes(take(b)?).map_err(|_| Error::Invalid)
}
fn number(b: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(take(b)?))
}
fn fresh(b: &mut &[u8]) -> Result<Id> {
    let id = take(b)?;
    check(id != LOCAL)?;
    Ok(id)
}
