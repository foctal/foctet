use crate::{AuthenticatedPeer, IdentityKeyPair, PeerIdentity};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

/// A canonical, non-weak Ed25519 public key. A pin still needs trusted distribution.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct EndpointId([u8; 32]);

/// Invalid key, spelling or checksum. Never includes the input.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[error("invalid endpoint identity")]
pub struct InvalidEndpointId;

impl EndpointId {
    /// Check the point itself, including encodings that Dalek accepts but normalizes.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, InvalidEndpointId> {
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| InvalidEndpointId)?;
        if key.is_weak() || key.to_edwards().compress().to_bytes() != bytes {
            return Err(InvalidEndpointId);
        }
        Ok(Self(bytes))
    }

    /// Borrow the raw public key.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Return the raw public key.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl IdentityKeyPair {
    /// Return the identity derived from this signing key.
    pub fn endpoint_id(&self) -> EndpointId {
        EndpointId(self.public_key())
    }
}

impl TryFrom<[u8; 32]> for EndpointId {
    type Error = InvalidEndpointId;
    fn try_from(value: [u8; 32]) -> Result<Self, Self::Error> {
        Self::from_bytes(value)
    }
}
impl TryFrom<PeerIdentity> for EndpointId {
    type Error = InvalidEndpointId;
    fn try_from(value: PeerIdentity) -> Result<Self, Self::Error> {
        Self::from_bytes(value.public_key)
    }
}
impl TryFrom<AuthenticatedPeer> for EndpointId {
    type Error = InvalidEndpointId;
    fn try_from(value: AuthenticatedPeer) -> Result<Self, Self::Error> {
        Self::from_bytes(value.identity_public_key())
    }
}
impl From<EndpointId> for PeerIdentity {
    fn from(value: EndpointId) -> Self {
        Self::new(value.0)
    }
}
impl fmt::Debug for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndpointId(<redacted>)")
    }
}
impl fmt::Display for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = Sha256::new()
            .chain_update(b"foctet/id/1")
            .chain_update(self.0)
            .finalize();
        let mut raw = [0; 36];
        raw[..32].copy_from_slice(&self.0);
        raw[32..].copy_from_slice(&digest[..4]);
        write!(f, "fep1-{}", BASE32_NOPAD.encode(&raw).to_ascii_lowercase())
    }
}
impl FromStr for EndpointId {
    type Err = InvalidEndpointId;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 63 || !text.is_ascii() {
            return Err(InvalidEndpointId);
        }
        let raw = BASE32_NOPAD
            .decode(text[5..].to_ascii_uppercase().as_bytes())
            .map_err(|_| InvalidEndpointId)?;
        let id = Self::from_bytes(raw[..32].try_into().map_err(|_| InvalidEndpointId)?)?;
        if id.to_string() != text {
            return Err(InvalidEndpointId);
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_boundary() {
        let id = IdentityKeyPair::from_secret_key_bytes([1; 32]).endpoint_id();
        let text = id.to_string();
        assert_eq!(text.parse(), Ok(id));
        assert_eq!(EndpointId::try_from(PeerIdentity::from(id)), Ok(id));
        assert_eq!(
            EndpointId::try_from(AuthenticatedPeer::new(id.to_bytes())),
            Ok(id)
        );
        for bad in [
            text.to_uppercase(),
            format!(" {text}"),
            format!("{}z", &text[..62]),
            text.replace("fep1", "fep2"),
            format!("{}a", &text[..62]),
        ] {
            assert!(bad.parse::<EndpointId>().is_err());
        }
        let mut noncanonical = [255; 32];
        noncanonical[31] = 127;
        for bad in [[0; 32], noncanonical, [255; 32]] {
            assert!(EndpointId::try_from(PeerIdentity::new(bad)).is_err());
            assert!(EndpointId::try_from(AuthenticatedPeer::new(bad)).is_err());
        }
    }
}
