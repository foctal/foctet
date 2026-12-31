use super::*;
use std::net::SocketAddr;

/// A routing suggestion. The endpoint must independently authorize every destination.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum EndpointHint {
    /// Select only an already installed service.
    Profile(Id),
    /// Local control socket, never a final data listener.
    Bootstrap {
        address: SocketAddr,
        expires: u64,
        source: Provenance,
    },
}

/// Origin of a bootstrap hint.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Provenance {
    Manual,
    Contact,
    Nearby,
}

/// A mandatory pin and up to eight hints. No secret or operator URL.
#[derive(Clone)]
pub struct EndpointAddr {
    id: EndpointId,
    hints: Vec<EndpointHint>,
}
impl From<EndpointId> for EndpointAddr {
    fn from(id: EndpointId) -> Self {
        Self { id, hints: vec![] }
    }
}
impl EndpointAddr {
    /// Append a hint without changing the pin.
    pub fn with_hint(mut self, hint: EndpointHint) -> Result<Self> {
        if self.hints.len() >= 8 {
            return Err(Error::Limit);
        }
        match hint {
            EndpointHint::Bootstrap {
                address, expires, ..
            } => check(address.port() != 0 && expires > 0)?,
            EndpointHint::Profile(p) => check(
                p != LOCAL
                    && !self
                        .hints
                        .iter()
                        .any(|h| matches!(h, EndpointHint::Profile(_))),
            )?,
        }
        self.hints.push(hint);
        Ok(self)
    }
    /// Expected authenticated peer.
    pub fn id(&self) -> EndpointId {
        self.id
    }
    /// Untrusted, bounded hints.
    pub fn hints(&self) -> &[EndpointHint] {
        &self.hints
    }
}

/// Operator signing key and half-open validity interval.
#[derive(Clone, Copy)]
pub struct ServicePin {
    pub key: EndpointId,
    pub from: u64,
    pub until: u64,
}
impl ServicePin {
    /// Check the trusted time, independent of the service clock.
    pub fn valid(&self, now: u64) -> bool {
        (self.from..self.until).contains(&now)
    }
}

/// An authenticated, locally installed WSS profile. The path and subprotocol are fixed.
#[derive(Clone)]
pub struct DiscoveryProfile {
    id: Id,
    namespace: Id,
    version: u64,
    host: String,
    port: u16,
    pins: Vec<ServicePin>,
    stun: Vec<SocketAddr>,
}
impl DiscoveryProfile {
    /// Accept a named DNS host, without a scheme, path, query, proxy or credentials.
    pub fn new(
        id: Id,
        namespace: Id,
        version: u64,
        host: &str,
        port: u16,
        current: ServicePin,
    ) -> Result<Self> {
        check(id != LOCAL && version != 0 && port != 0 && current.from < current.until)?;
        check(
            host.len() <= 253
                && host.contains('.')
                && host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
                && host
                    .rsplit('.')
                    .next()
                    .is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic())),
        )?;
        Ok(Self {
            id,
            namespace,
            version,
            host: host.into(),
            port,
            pins: vec![current],
            stun: vec![],
        })
    }
    /// Add one pre-provisioned successor key.
    pub fn with_next(mut self, next: ServicePin) -> Result<Self> {
        check(
            self.pins.len() == 1
                && next.key != self.pins[0].key
                && next.from < next.until
                && next.from >= self.pins[0].from,
        )?;
        self.pins.push(next);
        Ok(self)
    }
    /// Install up to four explicitly approved UDP services.
    pub fn with_stun(mut self, servers: &[SocketAddr]) -> Result<Self> {
        check(
            servers.len() <= 4
                && servers
                    .iter()
                    .all(|s| s.port() != 0 && !s.ip().is_multicast() && !s.ip().is_unspecified()),
        )?;
        self.stun = servers.to_vec();
        Ok(self)
    }
    /// Apply an independently authenticated operator update, rejecting rollback or a new authority.
    pub fn update(&mut self, new: Self) -> Result<()> {
        check(self.id == new.id && self.namespace == new.namespace && new.version > self.version)?;
        *self = new;
        Ok(())
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn namespace(&self) -> Id {
        self.namespace
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn pins(&self) -> &[ServicePin] {
        &self.pins
    }
    pub fn stun(&self) -> &[SocketAddr] {
        &self.stun
    }
}
