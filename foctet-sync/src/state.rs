//! Client-side causality and explicit state replacement rules.
use crate::{Error, Key, MAX_DEVICES};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BTreeMap};

/// Bounded version vector for an object in one membership era.
#[derive(Default, Clone, PartialEq, Eq, Serialize)]
pub struct VersionVector(BTreeMap<Key, u64>);
impl<'de> Deserialize<'de> for VersionVector {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bounded;
        impl<'de> serde::de::Visitor<'de> for Bounded {
            type Value = VersionVector;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded causal clock")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let mut v = BTreeMap::new();
                while let Some((k, n)) = map.next_entry::<Key, u64>()? {
                    if n == 0 || v.len() >= MAX_DEVICES || v.insert(k, n).is_some() {
                        return Err(A::Error::custom("invalid causal clock"));
                    }
                }
                Ok(VersionVector(v))
            }
        }
        d.deserialize_map(Bounded)
    }
}
impl VersionVector {
    /// Advances the author's local counter after a durable update.
    pub fn advance(&mut self, author: Key) -> Result<(), Error> {
        if self.0.len() >= MAX_DEVICES && !self.0.contains_key(&author) {
            return Err(Error::Quota);
        }
        let counter = self.0.entry(author).or_default();
        *counter = counter.checked_add(1).ok_or(Error::Quota)?;
        Ok(())
    }
    /// Merges causal history after application-level conflict resolution.
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        if self.0.len() + other.0.keys().filter(|k| !self.0.contains_key(*k)).count() > MAX_DEVICES
        {
            return Err(Error::Quota);
        }
        for (&k, &v) in &other.0 {
            let n = self.0.entry(k).or_default();
            *n = (*n).max(v);
        }
        Ok(())
    }
}
impl PartialOrd for VersionVector {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let greater = self
            .0
            .iter()
            .any(|(k, v)| *v > other.0.get(k).copied().unwrap_or(0));
        let less = other
            .0
            .iter()
            .any(|(k, v)| *v > self.0.get(k).copied().unwrap_or(0));
        match (less, greater) {
            (false, false) => Some(Ordering::Equal),
            (true, false) => Some(Ordering::Less),
            (false, true) => Some(Ordering::Greater),
            (true, true) => None,
        }
    }
}
/// Content semantics, encrypted inside application records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateKind {
    /// Complete state for one object.
    Snapshot,
    /// Sequential change requiring its causal base.
    Delta,
    /// Ordered application event.
    Event,
    /// Causal deletion marker. Persist its vector to prevent resurrection.
    Tombstone,
}
/// Determines if a complete update safely supersedes the current state of the
/// same object. Concurrent versions require the application's merge policy.
pub fn supersedes(current: &VersionVector, incoming: &VersionVector, kind: UpdateKind) -> bool {
    matches!(kind, UpdateKind::Snapshot | UpdateKind::Tombstone) && incoming > current
}

/// Application decision when comparing a decrypted update with local state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Install a complete snapshot, a deletion or an applicable delta.
    Apply,
    /// A durable local version already contains this update.
    AlreadyApplied,
    /// Fetch the missing base or request an authenticated full snapshot.
    NeedSnapshot,
    /// Concurrent versions require application-specific reconciliation.
    Conflict,
}
/// Classifies a same-object mutation. A delta or event needs its exact base.
/// A deleted object's stored vector continues to participate in this comparison.
pub fn classify(
    local: &VersionVector,
    base: &VersionVector,
    incoming: &VersionVector,
    kind: UpdateKind,
) -> Decision {
    if incoming.partial_cmp(base) != Some(Ordering::Greater) {
        return Decision::NeedSnapshot;
    }
    match incoming.partial_cmp(local) {
        Some(Ordering::Less | Ordering::Equal) => Decision::AlreadyApplied,
        None => Decision::Conflict,
        Some(Ordering::Greater) if supersedes(local, incoming, kind) || local == base => {
            Decision::Apply
        }
        _ => Decision::NeedSnapshot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_conflicts_missing_bases_and_stale_resurrection() {
        let base = VersionVector::default();
        let mut a = base.clone();
        a.advance([1; 32]).unwrap();
        let mut b = base.clone();
        b.advance([2; 32]).unwrap();
        assert_eq!(
            classify(&a, &base, &b, UpdateKind::Snapshot),
            Decision::Conflict
        );
        let mut merged = a.clone();
        merged.merge(&b).unwrap();
        merged.advance([1; 32]).unwrap();
        assert_eq!(
            classify(&b, &a, &merged, UpdateKind::Delta),
            Decision::NeedSnapshot
        );
        assert_eq!(
            classify(&b, &a, &merged, UpdateKind::Tombstone),
            Decision::Apply
        );
        assert_eq!(
            classify(&merged, &base, &a, UpdateKind::Snapshot),
            Decision::AlreadyApplied
        );
    }
}

/// Encrypted application-level mutation. Every mutation applies to one object.
#[derive(Serialize, Deserialize)]
pub struct Mutation {
    /// Object identifier scoped to the containing namespace and collection.
    pub object: crate::Id,
    /// Required causal base.
    pub base: VersionVector,
    /// Resulting object version.
    pub version: VersionVector,
    /// Indicates snapshot, delta, event or deletion.
    pub kind: UpdateKind,
    /// Snapshot contents or application-defined operation bytes.
    pub content: Vec<u8>,
}
impl Mutation {
    /// Encodes inside an encrypted envelope, enforcing the endpoint payload budget.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let b = crate::wire_encode(b"FSM1", self)?;
        if b.len() > crate::MAX_PLAINTEXT {
            return Err(Error::Quota);
        }
        Ok(b)
    }
    /// Decodes the authenticated plaintext after writer verification and decryption.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let m: Self = crate::wire_decode(b"FSM1", bytes, crate::MAX_PLAINTEXT)?;
        m.validate()?;
        Ok(m)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.version.partial_cmp(&self.base) != Some(Ordering::Greater)
            || self.content.len() > crate::MAX_PLAINTEXT
            || (self.kind == UpdateKind::Tombstone && !self.content.is_empty())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
/// Client materialization of one object. Persist the vector and the deletion
/// marker together at the application's durable commit boundary.
#[derive(Serialize, Deserialize)]
pub struct Replica {
    object: crate::Id,
    version: VersionVector,
    content: Option<Vec<u8>>,
}
impl Replica {
    /// Creates an empty local object.
    pub fn new(object: crate::Id) -> Self {
        Self {
            object,
            version: VersionVector::default(),
            content: None,
        }
    }
    /// Current state. None represents an absent or causally deleted object.
    pub fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }
    /// Current causal checkpoint.
    pub fn version(&self) -> &VersionVector {
        &self.version
    }
    /// Applies a complete state or deletion, or calls the application's reducer
    /// for a delta, event or concurrent change. Returning an error leaves state intact.
    /// The reducer must explicitly resolve conflicts or report an error.
    pub fn apply(
        &mut self,
        update: &Mutation,
        reduce: impl FnOnce(Decision, Option<&[u8]>, &Mutation) -> Result<Option<Vec<u8>>, Error>,
    ) -> Result<Decision, Error> {
        update.validate()?;
        if update.object != self.object {
            return Err(Error::Invalid);
        }
        let decision = classify(&self.version, &update.base, &update.version, update.kind);
        let mut version = update.version.clone();
        let content = match (decision, update.kind) {
            (Decision::AlreadyApplied | Decision::NeedSnapshot, _) => return Ok(decision),
            (Decision::Apply, UpdateKind::Tombstone) => None,
            (Decision::Apply, UpdateKind::Snapshot) => Some(update.content.clone()),
            (Decision::Apply, _) => reduce(decision, self.content(), update)?,
            (Decision::Conflict, _) => {
                // A concurrent delta cannot be reconstructed without its own base.
                if matches!(update.kind, UpdateKind::Delta | UpdateKind::Event) {
                    return Ok(Decision::NeedSnapshot);
                }
                version.merge(&self.version)?;
                reduce(decision, self.content(), update)?
            }
        };
        if content
            .as_ref()
            .is_some_and(|v| v.len() > crate::MAX_PLAINTEXT)
        {
            return Err(Error::Quota);
        }
        self.content = content;
        self.version = version;
        Ok(decision)
    }
}

#[cfg(test)]
mod replica_tests {
    use super::*;
    #[test]
    fn mutation_round_trip_and_durable_deletion() {
        let mut replica = Replica::new([1; 16]);
        let mut version = VersionVector::default();
        version.advance([2; 32]).unwrap();
        let snapshot = Mutation {
            object: [1; 16],
            base: VersionVector::default(),
            version: version.clone(),
            kind: UpdateKind::Snapshot,
            content: b"original".to_vec(),
        };
        let snapshot = Mutation::from_bytes(&snapshot.to_bytes().unwrap()).unwrap();
        replica.apply(&snapshot, |_, _, _| unreachable!()).unwrap();
        assert_eq!(replica.content(), Some(b"original".as_slice()));
        let base = version.clone();
        version.advance([2; 32]).unwrap();
        let delete = Mutation {
            object: snapshot.object,
            base,
            version,
            kind: UpdateKind::Tombstone,
            content: vec![],
        };
        replica.apply(&delete, |_, _, _| unreachable!()).unwrap();
        let mut reopened: Replica =
            postcard::from_bytes(&postcard::to_allocvec(&replica).unwrap()).unwrap();
        assert_eq!(
            reopened.apply(&snapshot, |_, _, _| unreachable!()).unwrap(),
            Decision::AlreadyApplied
        );
        assert!(reopened.content().is_none());
    }
}
