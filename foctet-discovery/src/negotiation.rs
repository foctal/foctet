use super::*;
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

/// Discovery authorization mode.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    Mutual = 1,
    Private = 2,
    Guest = 3,
}
impl TryFrom<u8> for Mode {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Mutual),
            2 => Ok(Self::Private),
            3 => Ok(Self::Guest),
            _ => Err(Error::Invalid),
        }
    }
}

/// Public login scope. Only a peer can verify possession of a private or guest secret.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Room {
    pub profile: Id,
    pub namespace: Id,
    pub mode: Mode,
    pub receiver: EndpointId,
    pub locator: Hash,
}
impl Room {
    pub fn validate(&self) -> Result<()> {
        check((self.mode == Mode::Mutual) == (self.locator == [0; 32]))
    }
    /// Compute the operator routing commitment.
    pub fn digest(&self) -> Hash {
        hash(&[
            b"foctet/room/1",
            &self.profile,
            &self.namespace,
            &[self.mode as u8],
            self.receiver.as_bytes(),
            &self.locator,
        ])
    }
    /// Truncated DNS-SD hint, valid only for a local room.
    pub fn hint(&self, slot: u64) -> Result<Id> {
        check(self.profile == LOCAL)?;
        Ok(first(hash(&[
            b"foctet/lan/1",
            &self.digest(),
            &slot.to_be_bytes(),
        ])))
    }
    /// Bind both roles and one fresh attempt.
    pub fn binding(&self, attempt: Id, requester: EndpointId) -> Result<Hash> {
        self.validate()?;
        check(attempt != LOCAL && requester != self.receiver)?;
        Ok(hash(&[
            b"foctet/control/1",
            &self.digest(),
            &attempt,
            requester.as_bytes(),
            self.receiver.as_bytes(),
        ]))
    }
}
fn first(h: Hash) -> Id {
    h[..16].try_into().expect("fixed digest")
}

/// Secret-bearing invitation. The owner must reserve and burn it atomically.
#[derive(Clone)]
pub struct GuestCard {
    profile: Id,
    namespace: Id,
    receiver: EndpointId,
    issued: u64,
    expiry: u64,
    secret: Zeroizing<Id>,
}
impl GuestCard {
    /// Supply a freshly generated guest key and one-time secret.
    pub fn issue(
        profile: Id,
        namespace: Id,
        receiver: EndpointId,
        issued: u64,
        expiry: u64,
        secret: Id,
    ) -> Result<Self> {
        check(expiry > issued && expiry - issued <= 300 && secret != LOCAL)?;
        Ok(Self {
            profile,
            namespace,
            receiver,
            issued,
            expiry,
            secret: Zeroizing::new(secret),
        })
    }
    /// Validate before reserving, confirming and sharing any candidates.
    pub fn validate(&self, p: Id, n: Id, b: EndpointId, now: u64) -> Result<()> {
        check((p, n, b) == (self.profile, self.namespace, self.receiver))?;
        if now >= self.expiry || self.issued > now.saturating_add(15) {
            return Err(Error::Expired);
        }
        Ok(())
    }
    pub fn receiver(&self) -> EndpointId {
        self.receiver
    }
    pub fn expiry(&self) -> u64 {
        self.expiry
    }
    pub fn profile(&self) -> Id {
        self.profile
    }
    /// Explicitly export for an independent, confidential channel.
    pub fn export(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(100));
        for part in [
            b"FG01".as_slice(),
            &self.profile,
            &self.namespace,
            self.receiver.as_bytes(),
            &self.issued.to_be_bytes(),
            &self.expiry.to_be_bytes(),
            &*self.secret,
        ] {
            raw.extend_from_slice(part);
        }
        Zeroizing::new(BASE64URL_NOPAD.encode(&raw))
    }
    /// Strict, unpadded base64url import under the expected authority.
    pub fn import(card: &str, p: Id, n: Id, now: u64) -> Result<Self> {
        check(card.len() == 134)?;
        let bytes = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(card.as_bytes())
                .map_err(|_| Error::Invalid)?,
        );
        let b = &mut bytes.as_slice();
        check(take::<4>(b)? == *b"FG01")?;
        let c = Self::issue(
            take(b)?,
            take(b)?,
            key(b)?,
            number(b)?,
            number(b)?,
            take(b)?,
        )?;
        check(b.is_empty())?;
        c.validate(p, n, c.receiver, now)?;
        Ok(c)
    }
}

/// Credentials are kept separate from addresses and wire records.
#[derive(Clone, Default)]
pub struct Credentials(Secret);
#[derive(Clone, Default)]
enum Secret {
    #[default]
    Mutual,
    Private(Zeroizing<Hash>),
    Guest(GuestCard),
}
impl Credentials {
    pub fn private(k: Hash) -> Result<Self> {
        check(k != [0; 32])?;
        Ok(Self(Secret::Private(Zeroizing::new(k))))
    }
    pub fn guest(card: GuestCard) -> Self {
        Self(Secret::Guest(card))
    }
    pub fn card(&self) -> Option<&GuestCard> {
        if let Secret::Guest(c) = &self.0 {
            Some(c)
        } else {
            None
        }
    }
    pub fn mode(&self) -> Mode {
        match self.0 {
            Secret::Mutual => Mode::Mutual,
            Secret::Private(_) => Mode::Private,
            Secret::Guest(_) => Mode::Guest,
        }
    }
    fn mac(&self, parts: &[&[u8]]) -> Option<Hmac<Sha256>> {
        let k: &[u8] = match &self.0 {
            Secret::Mutual => return None,
            Secret::Private(k) => &**k,
            Secret::Guest(c) => &*c.secret,
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(k).expect("fixed HMAC key");
        for part in parts {
            mac.update(part);
        }
        Some(mac)
    }
    fn proof(&self, parts: &[&[u8]]) -> Hash {
        self.mac(parts)
            .map(|m| m.finalize().into_bytes().into())
            .unwrap_or([0; 32])
    }
    fn verify(&self, parts: &[&[u8]], proof: &[u8]) -> Result<()> {
        let valid = match self.mac(parts) {
            Some(m) => m.verify_slice(proof).is_ok(),
            None => proof == [0; 32],
        };
        valid.then_some(()).ok_or(Error::Authentication)
    }
    /// Derive a fresh room from local configuration and an injected Unix clock.
    pub fn room(&self, p: Id, n: Id, b: EndpointId, now: u64) -> Result<Room> {
        let locator = match &self.0 {
            Secret::Mutual => [0; 32],
            Secret::Private(_) => self.proof(&[
                b"foctet/private/1",
                &p,
                &n,
                b.as_bytes(),
                &(now / 60).to_be_bytes(),
            ]),
            Secret::Guest(c) => {
                c.validate(p, n, b, now)?;
                self.proof(&[
                    b"foctet/guest/1",
                    &p,
                    &n,
                    b.as_bytes(),
                    &c.expiry.to_be_bytes(),
                ])
            }
        };
        let room = Room {
            profile: p,
            namespace: n,
            receiver: b,
            mode: self.mode(),
            locator,
        };
        room.validate()?;
        Ok(room)
    }
    /// Create the protected requester body.
    pub fn init(&self, c: &Hash, nonce: Id, capabilities: u16) -> Result<Init> {
        check(nonce != LOCAL && (1..=7).contains(&capabilities))?;
        let mut v = [0; 51];
        v[0] = 1;
        v[1..17].copy_from_slice(&nonce);
        v[17..19].copy_from_slice(&capabilities.to_be_bytes());
        let proof = self.proof(&[b"foctet/init/1", c, &v[..19]]);
        v[19..].copy_from_slice(&proof);
        Ok(Init(v))
    }
    /// Authenticate Init before exposing an incoming decision.
    pub fn verify_init(&self, c: &Hash, b: &[u8]) -> Result<Init> {
        check(
            b.len() == 51
                && b[0] == 1
                && b[1..17] != LOCAL
                && b[17] == 0
                && (1..=7).contains(&b[18]),
        )?;
        self.verify(&[b"foctet/init/1", c, &b[..19]], &b[19..])?;
        Ok(Init(b.try_into().map_err(|_| Error::Invalid)?))
    }
    pub fn pick(&self, c: &Hash, i: &Init, nonce: Id, carrier: Carrier) -> Result<Pick> {
        check(nonce != LOCAL && nonce != i.0[1..17] && carrier.bit() & i.capabilities() != 0)?;
        let mut v = [0; 50];
        v[0] = 2;
        v[1..17].copy_from_slice(&nonce);
        v[17] = carrier as u8;
        let proof = self.proof(&[b"foctet/pick/1", c, &i.0, &v[..18]]);
        v[18..].copy_from_slice(&proof);
        Ok(Pick(v, carrier))
    }
    pub fn verify_pick(&self, c: &Hash, i: &Init, b: &[u8]) -> Result<Pick> {
        check(b.len() == 50 && b[0] == 2 && b[1..17] != LOCAL && b[1..17] != i.0[1..17])?;
        let carrier = match b[17] {
            1 => Carrier::Tcp,
            2 => Carrier::Punch,
            3 => Carrier::Ice,
            _ => return Err(Error::Invalid),
        };
        check(carrier.bit() & i.capabilities() != 0)?;
        self.verify(&[b"foctet/pick/1", c, &i.0, &b[..18]], &b[18..])?;
        Ok(Pick(b.try_into().map_err(|_| Error::Invalid)?, carrier))
    }
}

/// Authenticated requester contribution.
pub struct Init([u8; 51]);
impl Init {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn capabilities(&self) -> u16 {
        self.0[18] as u16
    }
    /// Both guest users must compare all 16 bytes via an independent channel.
    pub fn comparison(&self, c: &Hash) -> Id {
        first(hash(&[b"foctet/guest-check/1", c, &self.0]))
    }
}
/// Authenticated receiver contribution.
pub struct Pick([u8; 50], Carrier);
impl Pick {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn carrier(&self) -> Carrier {
        self.1
    }
    pub fn exchange(&self, c: &Hash, i: &Init) -> Result<Id> {
        let e = first(hash(&[b"foctet/exchange/1", c, &i.0, &self.0]));
        check(e != LOCAL)?;
        Ok(e)
    }
    pub fn transcript(&self, c: &Hash, i: &Init, ca: &[u8], cb: &[u8]) -> Hash {
        hash(&[b"foctet/confirm/1", c, &i.0, &self.0, ca, cb])
    }
}
/// FD01 direct path numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Carrier {
    Tcp = 1,
    Punch = 2,
    Ice = 3,
}
impl Carrier {
    pub const fn bit(self) -> u16 {
        1 << ((self as u8) - 1)
    }
}

/// Exact candidate fields. P2P must additionally verify the signed offer before use.
pub struct Candidates<'a> {
    pub leaf: &'a [u8],
    pub offer: &'a [u8],
}
impl<'a> Candidates<'a> {
    fn validate(
        &self,
        carrier: Carrier,
        requester: bool,
        author: EndpointId,
        peer: EndpointId,
    ) -> Result<()> {
        check(author != peer)?;
        let leaf = carrier != Carrier::Tcp && author > peer;
        let offer = carrier != Carrier::Tcp || !requester;
        check(if leaf {
            (1..=1024).contains(&self.leaf.len())
        } else {
            self.leaf.is_empty()
        })?;
        check(if offer {
            (65..=4096).contains(&self.offer.len())
        } else {
            self.offer.is_empty()
        })
    }
    pub fn encode(
        &self,
        carrier: Carrier,
        requester: bool,
        author: EndpointId,
        peer: EndpointId,
    ) -> Result<Vec<u8>> {
        self.validate(carrier, requester, author, peer)?;
        Ok([
            &[if requester { 3 } else { 4 }][..],
            &(self.leaf.len() as u16).to_be_bytes(),
            self.leaf,
            &(self.offer.len() as u16).to_be_bytes(),
            self.offer,
        ]
        .concat())
    }
    pub fn decode(
        mut b: &'a [u8],
        carrier: Carrier,
        requester: bool,
        author: EndpointId,
        peer: EndpointId,
    ) -> Result<Self> {
        check(take::<1>(&mut b)? == [if requester { 3 } else { 4 }])?;
        let n = u16::from_be_bytes(take(&mut b)?) as usize;
        let (leaf, mut tail) = b.split_at_checked(n).ok_or(Error::Invalid)?;
        check(u16::from_be_bytes(take(&mut tail)?) as usize == tail.len())?;
        let result = Self { leaf, offer: tail };
        result.validate(carrier, requester, author, peer)?;
        Ok(result)
    }
}
/// First strict application record on the independent direct channel.
pub fn confirmation(f: &Hash, requester: bool) -> [u8; 37] {
    let mut b = [0; 37];
    b[..4].copy_from_slice(b"FDC1");
    b[4] = if requester { 1 } else { 2 };
    b[5..].copy_from_slice(f);
    b
}
