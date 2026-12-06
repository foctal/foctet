//! Durable SQLite endpoint outbox and inbox. A verified inbox retains ciphertext
//! and the identity receipts needed to recover after a process restart.
use super::*;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use std::path::Path;
fn storage_error(error: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db) = error
        && db.code().as_deref() == Some("13")
    // SQLITE_FULL
    {
        return Error::Quota;
    }
    Error::Storage
}

/// Local journal. The application provisions a private directory and protects
/// device keys independently. Only signed ciphertext and delivery metadata persist.
pub struct Journal(SqlitePool);
impl Journal {
    /// Creates or reopens the local WAL journal using FULL synchronous commits.
    pub async fn open(path: &Path) -> Result<Self, Error> {
        Self::open_with_page_limit(path, 65_536).await
    }
    /// Caps the logical database on every pooled connection (default 65,536
    /// pages, typically 256 MiB). Allow extra filesystem space for WAL and SHM.
    /// Existing files larger than the requested limit are rejected.
    pub async fn open_with_page_limit(path: &Path, max_pages: u32) -> Result<Self, Error> {
        if max_pages == 0 {
            return Err(Error::Invalid);
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .after_connect(move |connection, _| {
                Box::pin(async move {
                    let statement = format!("PRAGMA max_page_count={max_pages}");
                    let pages: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(statement.as_str()))
                        .fetch_one(connection)
                        .await?;
                    if pages > i64::from(max_pages) {
                        return Err(sqlx::Error::Protocol("journal exceeds page quota".into()));
                    }
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .map_err(storage_error)?;
        for sql in [
            "CREATE TABLE IF NOT EXISTS foctet_sequence_v1 (namespace BLOB NOT NULL, writer BLOB NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(namespace,writer))",
            "CREATE TABLE IF NOT EXISTS foctet_directory_v1 (namespace BLOB NOT NULL, epoch INTEGER NOT NULL, roster BLOB NOT NULL, PRIMARY KEY(namespace,epoch))",
            "CREATE TABLE IF NOT EXISTS foctet_outbox_v1 (namespace BLOB NOT NULL, writer BLOB NOT NULL, seq INTEGER NOT NULL, digest BLOB NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY(namespace,writer,seq))",
            "CREATE TABLE IF NOT EXISTS foctet_inbox_v1 (namespace BLOB NOT NULL, device BLOB NOT NULL, writer BLOB NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL, digest BLOB NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY(namespace,device,writer,epoch,seq))",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .map_err(storage_error)?;
        }
        Ok(Self(pool))
    }
    /// Verifies and stores an authority-approved roster. Older snapshots or
    /// a different roster at the same epoch cannot replace a trusted checkpoint.
    pub async fn checkpoint(
        &self,
        bytes: &[u8],
        namespace: Id,
        minimum_epoch: u64,
        authority: PeerIdentity,
    ) -> Result<TrustedDirectory, Error> {
        let dir = TrustedDirectory::verify(bytes, namespace, minimum_epoch, authority)?;
        let epoch = i64::try_from(dir.epoch()).map_err(|_| Error::Invalid)?;
        let mut tx = self
            .0
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(storage_error)?;
        let row = sqlx::query(
            "SELECT epoch,roster FROM foctet_directory_v1 WHERE namespace=? ORDER BY epoch DESC LIMIT 1",
        )
        .bind(namespace.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        if let Some(row) = row {
            let latest: i64 = row.try_get(0).map_err(storage_error)?;
            if latest > epoch {
                return Err(Error::Conflict);
            }
            if latest == epoch {
                let saved: Vec<u8> = row.try_get(1).map_err(storage_error)?;
                if saved != bytes {
                    return Err(Error::Conflict);
                }
                tx.commit().await.map_err(storage_error)?;
                return Ok(dir);
            }
        }
        sqlx::query("INSERT INTO foctet_directory_v1 VALUES(?,?,?)")
            .bind(namespace.as_slice())
            .bind(epoch)
            .bind(bytes)
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(dir)
    }
    /// Restores an issuance roster for verification of retained ciphertext.
    pub async fn directory(
        &self,
        namespace: Id,
        epoch: u64,
        authority: PeerIdentity,
    ) -> Result<TrustedDirectory, Error> {
        let row =
            sqlx::query("SELECT roster FROM foctet_directory_v1 WHERE namespace=? AND epoch=?")
                .bind(namespace.as_slice())
                .bind(i64::try_from(epoch).map_err(|_| Error::Invalid)?)
                .fetch_optional(&self.0)
                .await
                .map_err(storage_error)?
                .ok_or(Error::Conflict)?;
        let directory = TrustedDirectory::verify(
            &row.try_get::<Vec<u8>, _>(0).map_err(storage_error)?,
            namespace,
            epoch,
            authority,
        )?;
        if directory.epoch() != epoch {
            return Err(Error::Conflict);
        }
        Ok(directory)
    }
    /// Allocates a sender sequence and persists its envelope in one transaction.
    /// The builder must seal with the supplied sequence, namespace and writer.
    pub async fn compose(
        &self,
        namespace: Id,
        writer: Key,
        build: impl FnOnce(u64) -> Result<Envelope, Error>,
    ) -> Result<Envelope, Error> {
        let mut tx = self
            .0
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(storage_error)?;
        let last: Option<i64> =
            sqlx::query_scalar("SELECT seq FROM foctet_sequence_v1 WHERE namespace=? AND writer=?")
                .bind(namespace.as_slice())
                .bind(writer.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage_error)?;
        let seq = last.unwrap_or(0).checked_add(1).ok_or(Error::Quota)?;
        let env = build(seq as u64)?;
        if env.writer() != writer
            || env.header.namespace != namespace
            || env.sequence() != seq as u64
        {
            return Err(Error::Invalid);
        }
        Self::insert(&mut tx, &env).await?;
        tx.commit().await.map_err(storage_error)?;
        Ok(env)
    }
    async fn insert(tx: &mut sqlx::SqliteConnection, env: &Envelope) -> Result<(), Error> {
        env.verify_signature()?;
        let seq = i64::try_from(env.sequence()).map_err(|_| Error::Invalid)?;
        let result = sqlx::query(
            "INSERT INTO foctet_outbox_v1 VALUES(?,?,?,?,?) ON CONFLICT(namespace,writer,seq) DO \
             UPDATE SET digest=excluded.digest WHERE digest=excluded.digest",
        )
        .bind(env.header.namespace.as_slice())
        .bind(env.writer().to_vec())
        .bind(seq)
        .bind(env.commitment().to_vec())
        .bind(env.to_bytes()?)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        if result.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "INSERT INTO foctet_sequence_v1 VALUES(?,?,?) ON CONFLICT(namespace,writer) DO UPDATE \
             SET seq=max(seq,excluded.seq)",
        )
        .bind(env.header.namespace.as_slice())
        .bind(env.writer().to_vec())
        .bind(seq)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        Ok(())
    }
    /// Durably enqueues an externally sequenced signed delivery.
    pub async fn enqueue(&self, env: &Envelope) -> Result<(), Error> {
        let mut tx = self
            .0
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(storage_error)?;
        Self::insert(&mut tx, env).await?;
        tx.commit().await.map_err(storage_error)
    }
    /// Restores the oldest ordered outbox page after a restart.
    pub async fn outbox(&self, namespace: Id, writer: Key) -> Result<Vec<Envelope>, Error> {
        self.outbox_after(namespace, writer, 0).await
    }
    /// Paginates outstanding envelopes even when an older device stays offline.
    pub async fn outbox_after(
        &self,
        namespace: Id,
        writer: Key,
        after: u64,
    ) -> Result<Vec<Envelope>, Error> {
        let rows = sqlx::query(
            "SELECT envelope FROM foctet_outbox_v1 WHERE namespace=? AND writer=? AND seq>? ORDER \
             BY seq LIMIT 16",
        )
        .bind(namespace.as_slice())
        .bind(writer.as_slice())
        .bind(i64::try_from(after).map_err(|_| Error::Invalid)?)
        .fetch_all(&self.0)
        .await
        .map_err(storage_error)?;
        rows.into_iter()
            .map(|r| Envelope::from_bytes(&r.try_get::<Vec<u8>, _>(0).map_err(storage_error)?))
            .collect()
    }
    /// Retires the outbox only after all signed recipient receipts are verified.
    pub async fn finish(&self, env: &Envelope, receipts: &[Receipt]) -> Result<(), Error> {
        env.verify_signature()?;
        let mut devices = BTreeSet::new();
        for r in receipts {
            r.verify(env)?;
            devices.insert(r.device());
        }
        if devices.len() != env.recipients().len() {
            return Err(Error::Conflict);
        }
        self.cancel(env).await
    }
    /// Explicitly abandons local retry for one exact envelope after the application
    /// decides to give up or replace it. This produces no delivery evidence and
    /// does not delete copies already accepted by the gateway or recipient.
    pub async fn cancel(&self, env: &Envelope) -> Result<(), Error> {
        sqlx::query(
            "DELETE FROM foctet_outbox_v1 WHERE namespace=? AND writer=? AND seq=? AND digest=? AND envelope=?",
        )
        .bind(env.header.namespace.as_slice())
        .bind(env.writer().to_vec())
        .bind(i64::try_from(env.sequence()).map_err(|_| Error::Invalid)?)
        .bind(env.commitment().to_vec())
        .bind(env.to_bytes()?)
        .execute(&self.0)
        .await
        .map_err(storage_error)?;
        Ok(())
    }
    /// Verifies and decrypts, stores the exact ciphertext idempotently, then
    /// returns a signed durable receipt. A failed local commit emits no receipt.
    pub async fn accept(
        &self,
        env: &Envelope,
        directory: &TrustedDirectory,
        identity: &dyn HandshakeSigner,
        secret: Key,
    ) -> Result<Receipt, Error> {
        env.open(directory, identity.public_key(), secret)?;
        let digest = env.commitment();
        let mut tx = self
            .0
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(storage_error)?;
        // Serialize admission with membership checkpoints, including revocation.
        let latest: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT roster FROM foctet_directory_v1 WHERE namespace=? ORDER BY epoch DESC LIMIT 1",
        )
        .bind(directory.namespace().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        if let Some(bytes) = latest {
            // Only checkpoint() can write this local authority-verified record.
            let current = TrustedDirectory(wire_decode(b"FSD1", &bytes, 8192)?);
            env.authorize_delivery(directory, &current, identity.public_key())?;
        }
        let result = sqlx::query(
            "INSERT INTO foctet_inbox_v1 VALUES(?,?,?,?,?,?,?) ON \
             CONFLICT(namespace,device,writer,epoch,seq) DO UPDATE SET digest=excluded.digest WHERE \
             digest=excluded.digest",
        )
        .bind(env.header.namespace.as_slice())
        .bind(identity.public_key().to_vec())
        .bind(env.writer().to_vec())
        .bind(i64::try_from(env.header.epoch).map_err(|_| Error::Invalid)?)
        .bind(i64::try_from(env.sequence()).map_err(|_| Error::Invalid)?)
        .bind(digest.to_vec())
        .bind(env.to_bytes()?)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        if result.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        tx.commit().await.map_err(storage_error)?;
        Ok(Receipt::committed(digest, identity))
    }
    /// Restores a verified ciphertext for application processing after a restart.
    pub async fn inbox(
        &self,
        namespace: Id,
        device: Key,
        writer: Key,
        epoch: u64,
        seq: u64,
    ) -> Result<Option<Envelope>, Error> {
        let row = sqlx::query(
            "SELECT envelope FROM foctet_inbox_v1 WHERE namespace=? AND device=? AND writer=? AND \
             epoch=? AND seq=?",
        )
        .bind(namespace.as_slice())
        .bind(device.as_slice())
        .bind(writer.as_slice())
        .bind(i64::try_from(epoch).map_err(|_| Error::Invalid)?)
        .bind(i64::try_from(seq).map_err(|_| Error::Invalid)?)
        .fetch_optional(&self.0)
        .await
        .map_err(storage_error)?;
        row.map(|r| Envelope::from_bytes(&r.try_get::<Vec<u8>, _>(0).map_err(storage_error)?))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foctet_core::IdentityKeyPair;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn retirement_requires_the_original_signed_recipient_set() {
        let signer = IdentityKeyPair::generate();
        let recipient = IdentityKeyPair::generate();
        let devices = [&signer, &recipient]
            .into_iter()
            .enumerate()
            .map(|(i, key)| Device {
                identity: key.public_key(),
                encryption: PublicKey::from(&StaticSecret::from([i as u8 + 1; 32])).to_bytes(),
            })
            .collect();
        let ns = [7; 16];
        let directory = TrustedDirectory::issue(ns, 1, devices, &signer).unwrap();
        let env = Envelope::seal(
            &directory,
            [0; 16],
            1,
            Retention::Persistent,
            vec![signer.public_key(), recipient.public_key()],
            b"delivery",
            &signer,
        )
        .unwrap();
        let receipt = Receipt::committed(env.commitment(), &recipient);
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(&dir.path().join("journal.db")).await.unwrap();
        journal.enqueue(&env).await.unwrap();
        let mut changed = env.clone();
        changed.header.recipients = vec![recipient.public_key()];
        assert!(journal.enqueue(&changed).await.is_err());
        assert!(journal.finish(&changed, &[receipt]).await.is_err());
        journal.cancel(&changed).await.unwrap();
        assert_eq!(
            journal.outbox(ns, signer.public_key()).await.unwrap().len(),
            1
        );
    }
}
