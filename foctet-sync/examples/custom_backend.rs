//! Process-local backend shared by concurrent gateways. Restart loses the data.
use foctet_sync::{
    Error, Id,
    gateway::{Backend, STATE_LIMIT},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

struct Row {
    revision: u64,
    bytes: Vec<u8>,
}
#[derive(Clone, Default)]
struct SharedMailbox(Arc<Mutex<BTreeMap<Id, Row>>>);
impl Backend for SharedMailbox {
    async fn load(&mut self, namespace: Id) -> Result<Option<(u64, Vec<u8>)>, Error> {
        let rows = self.0.lock().map_err(|_| Error::Storage)?;
        Ok(rows.get(&namespace).map(|r| (r.revision, r.bytes.clone())))
    }
    async fn swap(&mut self, namespace: Id, revision: u64, bytes: &[u8]) -> Result<bool, Error> {
        if bytes.len() > STATE_LIMIT {
            return Err(Error::Quota);
        }
        let mut rows = self.0.lock().map_err(|_| Error::Storage)?;
        if rows.get(&namespace).map_or(0, |r| r.revision) != revision {
            return Ok(false);
        }
        let next = revision.checked_add(1).ok_or(Error::Quota)?;
        rows.insert(
            namespace,
            Row {
                revision: next,
                bytes: bytes.to_vec(),
            },
        );
        Ok(true)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let mut primary = SharedMailbox::default();
    let mut second = primary.clone();
    let ns = [1; 16];
    let (first, retry) = tokio::join!(primary.swap(ns, 0, b"first"), second.swap(ns, 0, b"second"));
    assert_ne!(first?, retry?);
    assert_eq!(primary.load(ns).await?.unwrap().0, 1);
    Ok(())
}
