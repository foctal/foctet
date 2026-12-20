use super::*;
use foctet_core::PeerIdentity;
pub(crate) struct Binding {
    pub local: [u8; 32],
    pub remote: PeerIdentity,
    pub protocol: String,
}
/// A single live request. Dropping it invalidates the corresponding response.
pub struct Request {
    id: [u8; 16],
    mask: u16,
    start: Instant,
    binding: Binding,
}
impl Request {
    pub fn new(
        auth: &PinnedWifiAuth,
        peer: AuthenticatedPeer,
        allowed: &[HostMethod],
    ) -> Result<Self> {
        auth.verify(peer)?;
        let mut mask = 0;
        for method in allowed {
            if mask & method.mask() != 0 {
                return Err(WifiError::Malformed);
            }
            mask |= method.mask();
        }
        if mask == 0 {
            return Err(WifiError::Malformed);
        }
        Ok(Self {
            id: profile::random()?,
            mask,
            start: Instant::now(),
            binding: auth.binding(),
        })
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut b = profile::prefix(1, self.id);
        profile::text(&mut b, &self.binding.protocol);
        b.extend(self.mask.to_be_bytes());
        b
    }
    pub fn import(self, peer: AuthenticatedPeer, bytes: &[u8]) -> Result<JoinOffer> {
        if !peer.matches(&self.binding.remote) {
            return Err(WifiError::Authentication);
        }
        if bytes.get(5) == Some(&4) {
            return Err(profile::reject(bytes, self.id)?);
        }
        let (context, protocol, lifetime, link) = profile::parse_offer(bytes)?;
        if context.request != self.id
            || self.mask & context.method.mask() == 0
            || protocol != self.binding.protocol
        {
            return Err(WifiError::InvalidOffer);
        }
        let deadline = self.start + Duration::from_secs(lifetime.into());
        if Instant::now() >= deadline {
            return Err(WifiError::Expired);
        }
        Ok(JoinOffer {
            context,
            deadline,
            link,
            binding: self.binding,
        })
    }
}
pub struct JoinOffer {
    pub(crate) context: profile::Context,
    pub(crate) deadline: Instant,
    pub(crate) link: backend::Link,
    pub(crate) binding: Binding,
}
impl JoinOffer {
    pub fn receipt(&self) -> Zeroizing<Vec<u8>> {
        self.context.receipt()
    }
    pub fn method(&self) -> HostMethod {
        self.context.method
    }
}
