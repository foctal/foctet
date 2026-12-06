//! Bounded namespace mailboxes. Each transition commits with one authoritative
//! compare-and-swap. Supply authenticated caller identities and gateway time.
use super::*;
use std::collections::BTreeMap;

#[cfg(any(feature = "sql", feature = "worker-storage"))]
mod database;
#[cfg(any(feature = "sql", feature = "worker-storage"))]
pub use database::*;

/// Hard serialized-state bound, also suitable for a D1 TEXT row after base64.
pub const STATE_LIMIT: usize = 512 * 1024;
/// Authoritative, atomic storage contract. A missing row has revision zero.
/// Errors may have unknown commit outcomes. Never reset a live revision.
#[allow(async_fn_in_trait)]
pub trait Backend {
    /// Read the current revision and committed bytes together.
    async fn load(&mut self, namespace: Id) -> Result<Option<(u64, Vec<u8>)>, Error>;
    /// Insert or replace only at the exact revision. A successful commit advances by one.
    async fn swap(&mut self, namespace: Id, revision: u64, bytes: &[u8]) -> Result<bool, Error>;
}
/// Single-namespace in-memory backend. Dropping it loses all state.
#[derive(Default)]
pub struct Memory {
    row: Option<(Id, u64, Vec<u8>)>,
}
impl Backend for Memory {
    async fn load(&mut self, ns: Id) -> Result<Option<(u64, Vec<u8>)>, Error> {
        match &self.row {
            Some((id, v, b)) if *id == ns => Ok(Some((*v, b.clone()))),
            Some(_) => Err(Error::Unauthorized),
            None => Ok(None),
        }
    }
    async fn swap(&mut self, ns: Id, rev: u64, b: &[u8]) -> Result<bool, Error> {
        let old = match &self.row {
            Some((id, v, _)) if *id == ns => *v,
            Some(_) => return Err(Error::Unauthorized),
            None => 0,
        };
        if old != rev {
            return Ok(false);
        }
        if b.len() > STATE_LIMIT {
            return Err(Error::Quota);
        }
        self.row = Some((ns, rev.checked_add(1).ok_or(Error::Quota)?, b.to_vec()));
        Ok(true)
    }
}
/// Operator policy bounds the number of live deliveries and receipt tombstones.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Maximum records including tombstones.
    pub records: usize,
    /// Hard maximum age for TTL modes.
    pub max_ttl: u32,
    /// Permit unbounded retention (persistent and until-delivered).
    pub allow_unbounded: bool,
    /// Age for retained completion metadata after logical payload deletion.
    pub receipt_seconds: u32,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            records: 256,
            max_ttl: 30 * 86400,
            allow_unbounded: false,
            receipt_seconds: 86400,
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Entry {
    cursor: u64,
    writer: Key,
    sequence: u64,
    digest: Key,
    envelope: Option<Envelope>,
    receipts: Vec<Receipt>,
    expires: Option<u64>,
    deleted: Option<u64>,
}
impl Entry {
    fn remove(&mut self, now: u64) {
        self.envelope = None;
        self.deleted = Some(now);
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Mailbox {
    directory: Vec<u8>,
    last: BTreeMap<Key, u64>,
    cursor: u64,
    entries: Vec<Entry>,
    clock: u64,
}
/// Gateway scoped to one namespace and one independently pinned directory authority.
pub struct Gateway<B> {
    backend: B,
    namespace: Id,
    authority: PeerIdentity,
    policy: Policy,
}
impl<B: Backend> Gateway<B> {
    /// Creates a gateway without network access or schema mutation.
    pub fn new(
        backend: B,
        namespace: Id,
        authority: PeerIdentity,
        policy: Policy,
    ) -> Result<Self, Error> {
        if policy.records == 0
            || policy.records > 4096
            || policy.receipt_seconds == 0
            || policy.max_ttl == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            backend,
            namespace,
            authority,
            policy,
        })
    }
    /// Returns the backend.
    pub fn into_backend(self) -> B {
        self.backend
    }
    async fn load(&mut self) -> Result<(u64, Mailbox), Error> {
        match self.backend.load(self.namespace).await? {
            Some((rev, b)) if rev > 0 => Ok((rev, decode(&b, STATE_LIMIT)?)),
            Some(_) => Err(Error::Storage),
            None => Ok((0, Mailbox::default())),
        }
    }
    fn directory(&self, state: &Mailbox) -> Result<TrustedDirectory, Error> {
        TrustedDirectory::verify(&state.directory, self.namespace, 1, self.authority)
    }
    async fn save(&mut self, rev: u64, state: &Mailbox) -> Result<(), Error> {
        let bytes = encode(state)?;
        // Keep enough room for one receipt per outstanding destination so
        // acknowledging an admitted delivery cannot exhaust its own mailbox.
        let reserve: usize = state
            .entries
            .iter()
            .filter_map(|entry| {
                entry
                    .envelope
                    .as_ref()
                    .map(|env| env.recipients().len().saturating_sub(entry.receipts.len()) * 144)
            })
            .sum();
        if bytes.len().saturating_add(reserve) > STATE_LIMIT {
            return Err(Error::Quota);
        }
        if !self.backend.swap(self.namespace, rev, &bytes).await? {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn expire(&self, state: &mut Mailbox, now: u64) -> bool {
        let mut changed = false;
        let before = state.entries.len();
        let now = state.clock.max(now);
        state.clock = now;
        for entry in &mut state.entries {
            if entry.envelope.is_some() && entry.expires.is_some_and(|t| t <= now) {
                entry.remove(now);
                changed = true;
            }
        }
        state.entries.retain(|e| {
            e.deleted
                .is_none_or(|t| now.saturating_sub(t) < u64::from(self.policy.receipt_seconds))
        });
        changed || before != state.entries.len()
    }
    // Expiration is independent of the caller's operation, which may return early.
    async fn expire_before_update(
        &mut self,
        rev: u64,
        state: &mut Mailbox,
        now: u64,
    ) -> Result<u64, Error> {
        if self.expire(state, now) {
            let next = rev.checked_add(1).ok_or(Error::Quota)?;
            self.save(rev, state).await?;
            Ok(next)
        } else {
            Ok(rev)
        }
    }
    /// Installs the next authority-signed snapshot. Repeating the same update is idempotent.
    pub async fn install(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let next = TrustedDirectory::verify(bytes, self.namespace, 1, self.authority)?;
        let (rev, mut state) = self.load().await?;
        if state.directory == bytes {
            return Ok(());
        }
        let old = if rev == 0 {
            0
        } else {
            self.directory(&state)?.epoch()
        };
        if old.checked_add(1) != Some(next.epoch()) {
            return Err(Error::Conflict);
        }
        state.directory = bytes.to_vec();
        state.last.retain(|k, _| next.device(*k).is_ok());
        self.save(rev, &state).await
    }
    /// Returns the authority-approved current directory for an authenticated member.
    pub async fn authorized_directory(&mut self, caller: Key) -> Result<Vec<u8>, Error> {
        let (_, state) = self.load().await?;
        self.directory(&state)?.device(caller)?;
        Ok(state.directory)
    }
    /// Publishes a higher sender sequence, or reconciles an identical retained retry.
    /// Gaps may represent direct-only deliveries. Send pending cloud records in
    /// ascending sequence order so a later delivery cannot seal an earlier gap.
    pub async fn publish(
        &mut self,
        caller: Key,
        envelope: &Envelope,
        now: u64,
    ) -> Result<u64, Error> {
        let (rev, mut state) = self.load().await?;
        let directory = self.directory(&state)?;
        directory.device(caller)?;
        if caller != envelope.writer() {
            return Err(Error::Unauthorized);
        }
        let rev = self.expire_before_update(rev, &mut state, now).await?;
        let digest = envelope.commitment();
        if let Some(entry) = state.entries.iter().find(|e| e.digest == digest) {
            // Authenticate the retry even if its original roster has since rotated.
            envelope.verify_signature()?;
            return Ok(entry.cursor);
        }
        envelope.verify(&directory)?;
        let retention = envelope.header.retention;
        if retention
            .ttl()
            .map_or(!self.policy.allow_unbounded, |t| t > self.policy.max_ttl)
        {
            return Err(Error::Quota);
        }
        if envelope.sequence() <= state.last.get(&caller).copied().unwrap_or(0) {
            return Err(Error::Conflict);
        }
        if state.entries.len() >= self.policy.records {
            return Err(Error::Quota);
        }
        let cursor = state.cursor.checked_add(1).ok_or(Error::Quota)?;
        state.entries.push(Entry {
            cursor,
            writer: caller,
            sequence: envelope.sequence(),
            digest,
            envelope: Some(envelope.clone()),
            receipts: vec![],
            expires: retention
                .ttl()
                .map(|t| state.clock.saturating_add(t.into())),
            deleted: None,
        });
        state.last.insert(caller, envelope.sequence());
        state.cursor = cursor;
        self.save(rev, &state).await?;
        Ok(cursor)
    }
    /// Reads a bounded page for one current member. Use history to include
    /// acknowledged retained records. Restart pending scans from zero after disruption.
    pub async fn fetch(
        &mut self,
        caller: Key,
        after: u64,
        count: usize,
        history: bool,
        now: u64,
    ) -> Result<Vec<(u64, Envelope)>, Error> {
        if !(1..=64).contains(&count) {
            return Err(Error::Invalid);
        }
        let (rev, mut state) = self.load().await?;
        self.directory(&state)?.device(caller)?;
        if self.expire(&mut state, now) {
            self.save(rev, &state).await?;
        }
        Ok(state
            .entries
            .into_iter()
            .filter(|e| {
                e.cursor > after && (history || !e.receipts.iter().any(|r| r.device == caller))
            })
            .filter_map(|e| {
                e.envelope
                    .filter(|v| v.recipients().contains(&caller))
                    .map(|v| (e.cursor, v))
            })
            .take(count)
            .collect())
    }
    /// Applies one signed durable receipt and performs last-recipient deletion atomically.
    pub async fn acknowledge(
        &mut self,
        caller: Key,
        receipt: &Receipt,
        now: u64,
    ) -> Result<(), Error> {
        let (rev, mut state) = self.load().await?;
        self.directory(&state)?.device(caller)?;
        if receipt.device != caller {
            return Err(Error::Unauthorized);
        }
        let rev = self.expire_before_update(rev, &mut state, now).await?;
        let entry = state
            .entries
            .iter_mut()
            .find(|e| e.digest == receipt.digest)
            .ok_or(Error::Conflict)?;
        if entry
            .receipts
            .iter()
            .any(|r| r.device == caller && r.signature == receipt.signature)
        {
            return Ok(());
        }
        let envelope = entry.envelope.as_ref().ok_or(Error::Conflict)?;
        receipt.verify(envelope)?;
        if entry.receipts.iter().any(|r| r.device == caller) {
            return Ok(());
        }
        entry.receipts.push(receipt.clone());
        if envelope.header.retention.delete_on_delivery()
            && entry.receipts.len() == envelope.recipients().len()
        {
            entry.remove(state.clock);
        }
        self.save(rev, &state).await
    }
    /// Returns verifiable completion evidence to the authenticated original writer.
    pub async fn receipts(
        &mut self,
        caller: Key,
        commitment: Key,
        now: u64,
    ) -> Result<Vec<Receipt>, Error> {
        let (rev, mut state) = self.load().await?;
        self.directory(&state)?.device(caller)?;
        if self.expire(&mut state, now) {
            self.save(rev, &state).await?;
        }
        let entry = state
            .entries
            .into_iter()
            .find(|e| e.digest == commitment && e.writer == caller)
            .ok_or(Error::Conflict)?;
        Ok(entry.receipts)
    }
    /// Explicit writer-authorized logical deletion, including persistent history.
    pub async fn delete(&mut self, caller: Key, commitment: Key, now: u64) -> Result<(), Error> {
        let (rev, mut state) = self.load().await?;
        self.directory(&state)?.device(caller)?;
        let rev = self.expire_before_update(rev, &mut state, now).await?;
        let entry = state
            .entries
            .iter_mut()
            .find(|e| e.digest == commitment && e.writer == caller)
            .ok_or(Error::Unauthorized)?;
        if entry.envelope.is_some() {
            entry.remove(state.clock);
        }
        self.save(rev, &state).await
    }
    /// Scheduled maintenance. Materializes TTL and metadata deletion without a reader.
    pub async fn sweep(&mut self, now: u64) -> Result<(), Error> {
        let (rev, mut state) = self.load().await?;
        if rev == 0 {
            return Ok(());
        }
        if self.expire(&mut state, now) {
            self.save(rev, &state).await?;
        }
        Ok(())
    }
}
