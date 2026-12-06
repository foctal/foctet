//! End-to-end encrypted multi-device delivery. Wire objects use versioned
//! postcard records and Foctet signatures. All times are Unix seconds.
#![forbid(unsafe_code)]
use foctet_archive::{ArchiveLimits, ArchiveOptions, SignedArchive};
use foctet_core::{HandshakeSigner, PeerIdentity, sign_ciphertext, verify_ciphertext};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[cfg(feature = "gateway")]
pub mod gateway;
#[cfg(feature = "journal")]
pub mod journal;
#[cfg(feature = "network")]
pub mod network;
pub mod rpc;
pub mod state;

/// Opaque application namespace or collection identifier.
pub type Id = [u8; 16];
/// Pinned Ed25519 device identity.
pub type Key = [u8; 32];
/// Upper bound on active devices and recipients per namespace.
pub const MAX_DEVICES: usize = 64;
/// Maximum endpoint payload before archive encryption.
pub const MAX_PLAINTEXT: usize = 128 * 1024;
/// Maximum encoded delivery accepted by the client.
pub const MAX_ENVELOPE: usize = 192 * 1024;

#[derive(Debug, thiserror::Error)]
/// Protocol, authorization, concurrency or storage failure.
pub enum Error {
    /// Invalid or oversized protocol object.
    #[error("invalid sync record")]
    Invalid,
    /// Signature, authorization, namespace or membership failure.
    #[error("sync authentication failed")]
    Unauthorized,
    /// Stale checkpoint, conflicting retry or wrong generation.
    #[error("sync revision conflict")]
    Conflict,
    /// An operational limit prevents insertion.
    #[error("sync quota reached")]
    Quota,
    /// Storage failed or returned an invalid record.
    #[error("sync storage failure")]
    Storage,
    /// A trusted endpoint could not encrypt or decrypt the archive.
    #[error("sync archive authentication or encryption failed")]
    Archive,
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    postcard::to_allocvec(value).map_err(|_| Error::Invalid)
}
fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, Error> {
    if bytes.len() > limit {
        return Err(Error::Quota);
    }
    let (v, tail) = postcard::take_from_bytes(bytes).map_err(|_| Error::Invalid)?;
    if !tail.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(v)
}
fn wire_encode<T: Serialize>(magic: &[u8; 4], value: &T) -> Result<Vec<u8>, Error> {
    postcard::to_extend(value, magic.to_vec()).map_err(|_| Error::Invalid)
}
fn wire_size<T: Serialize>(value: &T, limit: usize) -> Result<(), Error> {
    let size = postcard::experimental::serialized_size(value).map_err(|_| Error::Invalid)?;
    if size > limit.saturating_sub(4) {
        return Err(Error::Quota);
    }
    Ok(())
}
fn wire_decode<T: DeserializeOwned>(
    magic: &[u8; 4],
    bytes: &[u8],
    limit: usize,
) -> Result<T, Error> {
    decode(
        bytes.strip_prefix(magic).ok_or(Error::Invalid)?,
        limit.saturating_sub(4),
    )
}
mod signature {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(sig)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        <&[u8]>::deserialize(d)?
            .try_into()
            .map_err(|_| D::Error::custom("invalid signature size"))
    }
}
/// Device identity and the X25519 public key authorized for it.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Device {
    /// Long-term Ed25519 identity.
    pub identity: Key,
    /// X25519 delivery key.
    pub encryption: Key,
}

#[derive(Clone, Serialize, Deserialize)]
struct Directory {
    namespace: Id,
    epoch: u64,
    devices: Vec<Device>,
}
#[derive(Clone, Serialize, Deserialize)]
struct SignedDirectory {
    roster: Directory,
    #[serde(with = "signature")]
    signature: [u8; 64],
}
/// Verified roster. Keep its epoch and digest in a trusted durable checkpoint.
#[derive(Clone)]
pub struct TrustedDirectory(SignedDirectory);

impl TrustedDirectory {
    /// Approves an entire membership epoch with the independently provisioned authority.
    pub fn issue(
        namespace: Id,
        epoch: u64,
        devices: Vec<Device>,
        authority: &dyn HandshakeSigner,
    ) -> Result<Self, Error> {
        let roster = Directory {
            namespace,
            epoch,
            devices,
        };
        roster.validate()?;
        let signature = sign_ciphertext(&encode(&roster)?, b"foctet sync directory v1", authority);
        Ok(Self(SignedDirectory { roster, signature }))
    }
    /// Encodes the signed roster for distribution.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        wire_encode(b"FSD1", &self.0)
    }
    /// Verifies authority, namespace and the minimum trusted epoch.
    pub fn verify(
        bytes: &[u8],
        namespace: Id,
        minimum_epoch: u64,
        authority: PeerIdentity,
    ) -> Result<Self, Error> {
        let d: SignedDirectory = wire_decode(b"FSD1", bytes, 8192)?;
        d.roster.validate()?;
        if d.roster.namespace != namespace || d.roster.epoch < minimum_epoch {
            return Err(Error::Conflict);
        }
        verify_ciphertext(
            &encode(&d.roster)?,
            b"foctet sync directory v1",
            d.signature,
            authority,
        )
        .map_err(|_| Error::Unauthorized)?;
        Ok(Self(d))
    }
    /// Active device records suitable for discovery after verifying the authority.
    pub fn devices(&self) -> &[Device] {
        &self.0.roster.devices
    }
    /// Namespace bound by the authority signature.
    pub fn namespace(&self) -> Id {
        self.0.roster.namespace
    }
    /// Trusted roster generation.
    pub fn epoch(&self) -> u64 {
        self.0.roster.epoch
    }
    fn device(&self, key: Key) -> Result<&Device, Error> {
        self.devices()
            .iter()
            .find(|d| d.identity == key)
            .ok_or(Error::Unauthorized)
    }
}
impl Directory {
    fn validate(&self) -> Result<(), Error> {
        if self.epoch == 0 || self.devices.len() > MAX_DEVICES {
            return Err(Error::Invalid);
        }
        let mut identities = BTreeSet::new();
        let mut keys = BTreeSet::new();
        if self
            .devices
            .iter()
            .any(|d| !identities.insert(d.identity) || !keys.insert(d.encryption))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Retention selected by the sender and enforced against gateway policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Retention {
    /// Retain until explicitly deleted.
    Persistent,
    /// Delete at the given age in seconds since first durable admission.
    TimeToLive(u32),
    /// Delete once every required device has signed a durable receipt.
    UntilDelivered,
    /// Delete at the earlier of complete delivery and expiry.
    UntilDeliveredOrExpired(u32),
}
/// Sender-side retention defaults and hard application limits. The chosen value
/// is signed into each envelope and checked independently by the gateway.
#[derive(Clone, Copy, Debug)]
pub struct RetentionRules {
    /// Default for the namespace, inherited by collections and envelopes.
    pub default: Retention,
    /// Maximum finite lifetime allowed by the application (seconds).
    pub max_ttl: u32,
    /// Allow policies without an expiry deadline.
    pub allow_unbounded: bool,
}
impl RetentionRules {
    /// Applies the most specific choice, rejecting values beyond application limits.
    pub fn resolve(
        self,
        collection: Option<Retention>,
        envelope: Option<Retention>,
    ) -> Result<Retention, Error> {
        let value = envelope.or(collection).unwrap_or(self.default);
        match value.ttl() {
            Some(ttl) if ttl > 0 && ttl <= self.max_ttl => Ok(value),
            None if self.allow_unbounded => Ok(value),
            _ => Err(Error::Quota),
        }
    }
}
impl Retention {
    /// Time limit in seconds, when present.
    pub fn ttl(self) -> Option<u32> {
        match self {
            Self::TimeToLive(t) | Self::UntilDeliveredOrExpired(t) => Some(t),
            _ => None,
        }
    }
    #[cfg(feature = "gateway")]
    fn delete_on_delivery(self) -> bool {
        matches!(
            self,
            Self::UntilDelivered | Self::UntilDeliveredOrExpired(_)
        )
    }
}
/// Sender-selected metadata authenticated along with the ciphertext.
#[derive(Clone, Serialize, Deserialize)]
struct Header {
    namespace: Id,
    epoch: u64,
    collection: Id,
    writer: Key,
    sequence: u64,
    retention: Retention,
    recipients: Vec<Key>,
}
impl Header {
    fn context(&self) -> Result<Vec<u8>, Error> {
        let mut v = b"foctet sync delivery v1\0".to_vec();
        v.extend(encode(self)?);
        Ok(v)
    }
}
/// An immutable signed ciphertext for a frozen recipient set.
#[derive(Clone, Serialize, Deserialize)]
pub struct Envelope {
    header: Header,
    ciphertext: Vec<u8>,
    #[serde(with = "signature")]
    signature: [u8; 64],
}

impl Envelope {
    /// Encrypts once for the selected devices. Allocate sequence numbers durably
    /// per writer and namespace and retry the identical resulting envelope.
    pub fn seal(
        directory: &TrustedDirectory,
        collection: Id,
        sequence: u64,
        retention: Retention,
        mut recipients: Vec<Key>,
        plaintext: &[u8],
        writer: &dyn HandshakeSigner,
    ) -> Result<Self, Error> {
        if plaintext.len() > MAX_PLAINTEXT
            || sequence == 0
            || retention.ttl() == Some(0)
            || recipients.is_empty()
            || recipients.len() > MAX_DEVICES
        {
            return Err(Error::Invalid);
        }
        recipients.sort_unstable();
        if recipients.windows(2).any(|p| p[0] == p[1]) {
            return Err(Error::Invalid);
        }
        directory.device(writer.public_key())?;
        let keys = recipients
            .iter()
            .map(|&r| directory.device(r).map(|d| d.encryption))
            .collect::<Result<Vec<_>, _>>()?;
        let header = Header {
            namespace: directory.0.roster.namespace,
            epoch: directory.epoch(),
            collection,
            writer: writer.public_key(),
            sequence,
            retention,
            recipients,
        };
        let archive = SignedArchive::create(
            plaintext,
            &keys,
            ArchiveOptions::default(),
            &header.context()?,
            writer,
        )
        .map_err(|_| Error::Archive)?;
        Ok(Self {
            header,
            ciphertext: archive.ciphertext,
            signature: archive.signature,
        })
    }
    /// Encodes a retry-stable delivery.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        wire_size(self, MAX_ENVELOPE)?;
        wire_encode(b"FSE1", self)
    }
    /// Parses a bounded wire envelope. Consumption also requires directory verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        wire_decode(b"FSE1", bytes, MAX_ENVELOPE)
    }
    /// Stable content commitment for cursors, deduplication and receipts.
    pub fn commitment(&self) -> [u8; 32] {
        *blake3::hash(&self.signature).as_bytes()
    }
    /// Sender sequence within this namespace.
    pub fn sequence(&self) -> u64 {
        self.header.sequence
    }
    /// Originating Ed25519 device key.
    pub fn writer(&self) -> Key {
        self.header.writer
    }
    /// Frozen destination set.
    pub fn recipients(&self) -> &[Key] {
        &self.header.recipients
    }
    /// Historical roster required to verify and open this delivery.
    pub fn epoch(&self) -> u64 {
        self.header.epoch
    }
    /// Signed retention commitment.
    pub fn retention(&self) -> Retention {
        self.header.retention
    }
    /// Signed collection identifier.
    pub fn collection(&self) -> Id {
        self.header.collection
    }
    /// Verifies signature and authorization against the historical issuance roster.
    pub fn verify(&self, directory: &TrustedDirectory) -> Result<(), Error> {
        let h = &self.header;
        if h.namespace != directory.0.roster.namespace
            || h.epoch != directory.epoch()
            || h.sequence == 0
            || h.retention.ttl() == Some(0)
            || h.recipients.is_empty()
            || h.recipients.len() > MAX_DEVICES
            || h.recipients.windows(2).any(|w| w[0] >= w[1])
            || !self.ciphertext.starts_with(&foctet_archive::ARCHIVE_MAGIC)
            || self.ciphertext.len() > MAX_ENVELOPE
        {
            return Err(Error::Invalid);
        }
        directory.device(h.writer)?;
        for &id in &h.recipients {
            directory.device(id)?;
        }
        self.verify_signature()
    }
    fn verify_signature(&self) -> Result<(), Error> {
        wire_size(self, MAX_ENVELOPE)?;
        verify_ciphertext(
            &self.ciphertext,
            &self.header.context()?,
            self.signature,
            PeerIdentity::new(self.writer()),
        )
        .map_err(|_| Error::Unauthorized)
    }
    /// Checks that both writer and local recipient remain authorized with the
    /// same keys in the current roster before accepting a historical delivery.
    pub fn authorize_delivery(
        &self,
        issuance: &TrustedDirectory,
        current: &TrustedDirectory,
        device: Key,
    ) -> Result<(), Error> {
        if current.namespace() != self.header.namespace
            || issuance.namespace() != current.namespace()
            || issuance.epoch() != self.epoch()
            || current.epoch() < issuance.epoch()
            || (current.epoch() == issuance.epoch() && current.0.signature != issuance.0.signature)
            || !self.recipients().contains(&device)
        {
            return Err(Error::Unauthorized);
        }
        for id in [device, self.writer()] {
            if issuance.device(id)? != current.device(id)? {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }
    /// Opens, verifies, calls the durable idempotent commit, then signs a receipt.
    /// Supply the current roster or call `authorize_delivery` before accepting
    /// an envelope that predates the current membership epoch.
    /// The callback must return success only after the commit survives a crash.
    pub fn receive(
        &self,
        directory: &TrustedDirectory,
        identity: &dyn HandshakeSigner,
        secret: Key,
        commit: impl FnOnce(&[u8; 32], &[u8]) -> Result<(), Error>,
    ) -> Result<Receipt, Error> {
        let plain = self.open(directory, identity.public_key(), secret)?;
        let digest = self.commitment();
        commit(&digest, &plain)?;
        Ok(Receipt::committed(digest, identity))
    }
    /// Opens a verified ciphertext for a member of the signed recipient set.
    pub fn open(
        &self,
        directory: &TrustedDirectory,
        device: Key,
        secret: Key,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.verify(directory)?;
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
        if !self.recipients().contains(&device)
            || public.to_bytes() != directory.device(device)?.encryption
        {
            return Err(Error::Unauthorized);
        }
        let limits = ArchiveLimits {
            max_archive_bytes: MAX_ENVELOPE,
            max_total_output_bytes: MAX_PLAINTEXT,
            max_wrapped_recipients: MAX_DEVICES,
            ..Default::default()
        };
        Ok(Zeroizing::new(
            foctet_archive::decrypt_archive_to_bytes_with_limits(&self.ciphertext, secret, &limits)
                .map_err(|_| Error::Archive)?,
        ))
    }
}

/// Portable signed evidence for the exact delivery commitment and recipient.
#[derive(Clone, Serialize, Deserialize)]
pub struct Receipt {
    device: Key,
    digest: Key,
    #[serde(with = "signature")]
    signature: [u8; 64],
}
impl Receipt {
    fn committed(digest: Key, identity: &dyn HandshakeSigner) -> Self {
        Self {
            device: identity.public_key(),
            digest,
            signature: sign_ciphertext(&digest, b"foctet sync durable receipt v1", identity),
        }
    }
    /// Validates against the sender's saved envelope and required device.
    pub fn verify(&self, envelope: &Envelope) -> Result<(), Error> {
        if self.digest != envelope.commitment() || !envelope.recipients().contains(&self.device) {
            return Err(Error::Unauthorized);
        }
        verify_ciphertext(
            &self.digest,
            b"foctet sync durable receipt v1",
            self.signature,
            PeerIdentity::new(self.device),
        )
        .map_err(|_| Error::Unauthorized)
    }
    /// Recipient that attested to a durable commit.
    pub fn device(&self) -> Key {
        self.device
    }
    /// Encodes for an authenticated gateway request or sender verification.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        wire_encode(b"FSR1", self)
    }
    /// Parses the bounded receipt before verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        wire_decode(b"FSR1", bytes, 192)
    }
}
