#![cfg(feature = "gateway")]
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_sync::{gateway::*, *};
use x25519_dalek::{PublicKey, StaticSecret};

const NS: Id = [5; 16];
struct Fixture {
    authority: IdentityKeyPair,
    ids: Vec<IdentityKeyPair>,
    devices: Vec<Device>,
    directory: TrustedDirectory,
}
impl Fixture {
    fn new() -> Self {
        let authority = IdentityKeyPair::generate();
        let ids: Vec<_> = (0..3).map(|_| IdentityKeyPair::generate()).collect();
        let devices: Vec<_> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Device {
                identity: id.public_key(),
                encryption: PublicKey::from(&StaticSecret::from([i as u8 + 1; 32])).to_bytes(),
            })
            .collect();
        let directory = TrustedDirectory::issue(NS, 1, devices.clone(), &authority).unwrap();
        Self {
            authority,
            ids,
            devices,
            directory,
        }
    }
    fn id(&self, n: usize) -> Key {
        self.ids[n].public_key()
    }
    fn seal(&self, seq: u64, policy: Retention) -> Envelope {
        Envelope::seal(
            &self.directory,
            [2; 16],
            seq,
            policy,
            vec![self.id(1), self.id(2)],
            b"private update",
            &self.ids[0],
        )
        .unwrap()
    }
    fn ack(&self, e: &Envelope, index: usize) -> Receipt {
        e.receive(
            &self.directory,
            &self.ids[index],
            [index as u8 + 1; 32],
            |_, plain| {
                assert_eq!(plain, b"private update");
                Ok(())
            },
        )
        .unwrap()
    }
    fn gateway<B: Backend>(&self, b: B) -> Gateway<B> {
        Gateway::new(
            b,
            NS,
            PeerIdentity::new(self.authority.public_key()),
            Policy {
                allow_unbounded: true,
                ..Default::default()
            },
        )
        .unwrap()
    }
}
async fn retention_matrix<B: Backend>(g: &mut Gateway<B>, f: &Fixture) {
    g.install(&f.directory.to_bytes().unwrap()).await.unwrap();
    for (i, policy) in [
        Retention::Persistent,
        Retention::TimeToLive(10),
        Retention::UntilDelivered,
        Retention::UntilDeliveredOrExpired(10),
    ]
    .into_iter()
    .enumerate()
    {
        let now = 100 * i as u64;
        let e = f.seal(i as u64 + 1, policy);
        let cursor = g.publish(f.id(0), &e, now).await.unwrap();
        assert_eq!(g.publish(f.id(0), &e, now + 1).await.unwrap(), cursor);
        let page = g.fetch(f.id(1), cursor - 1, 1, false, now).await.unwrap();
        assert_eq!(page[0].1.commitment(), e.commitment());
        let a = f.ack(&e, 1);
        let b = f.ack(&e, 2);
        assert!(g.acknowledge(f.id(2), &a, now).await.is_err());
        g.acknowledge(f.id(1), &a, now).await.unwrap();
        g.acknowledge(f.id(1), &a, now).await.unwrap();
        assert!(
            g.fetch(f.id(1), cursor - 1, 1, false, now)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            g.fetch(f.id(2), cursor - 1, 1, false, now)
                .await
                .unwrap()
                .len(),
            1
        );
        g.acknowledge(f.id(2), &b, now + 1).await.unwrap();
        assert_eq!(
            g.receipts(f.id(0), e.commitment(), now + 1)
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            g.fetch(f.id(2), cursor - 1, 1, true, now + 1)
                .await
                .unwrap()
                .is_empty(),
            matches!(
                policy,
                Retention::UntilDelivered | Retention::UntilDeliveredOrExpired(_)
            )
        );
        if policy.ttl().is_some() {
            g.sweep(now + 10).await.unwrap();
            assert!(
                g.fetch(f.id(2), cursor - 1, 1, true, now + 10)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        g.delete(f.id(0), e.commitment(), now + 11).await.unwrap();
    }
}
#[tokio::test]
async fn memory_retention_conformance() {
    let f = Fixture::new();
    retention_matrix(&mut f.gateway(Memory::default()), &f).await;
}
#[tokio::test]
async fn expiry_revocation_authentication_and_atomic_commit() {
    let f = Fixture::new();
    let mut g = f.gateway(Memory::default());
    g.install(&f.directory.to_bytes().unwrap()).await.unwrap();
    let e = f.seal(1, Retention::UntilDeliveredOrExpired(5));
    let r = f.ack(&e, 1);
    assert!(
        e.receive(&f.directory, &f.ids[1], [2; 32], |_, _| Err(Error::Storage))
            .is_err()
    );
    assert!(e.open(&f.directory, f.id(1), [3; 32]).is_err());
    assert!(e.open(&f.directory, f.id(1), [8; 32]).is_err());
    let mut altered = e.to_bytes().unwrap();
    let n = altered.len();
    altered[n - 1] ^= 1;
    assert!(
        Envelope::from_bytes(&altered)
            .unwrap()
            .verify(&f.directory)
            .is_err()
    );
    assert!(g.publish(f.id(1), &e, 10).await.is_err());
    g.publish(f.id(0), &e, 10).await.unwrap();
    let epoch = TrustedDirectory::issue(NS, 2, f.devices[..2].to_vec(), &f.authority).unwrap();
    g.install(&epoch.to_bytes().unwrap()).await.unwrap();
    assert!(g.install(&f.directory.to_bytes().unwrap()).await.is_err());
    assert!(g.fetch(f.id(2), 0, 1, false, 11).await.is_err());
    assert!(g.acknowledge(f.id(2), &f.ack(&e, 2), 11).await.is_err());
    g.acknowledge(f.id(1), &r, 12).await.unwrap();
    assert_eq!(g.fetch(f.id(1), 0, 1, true, 14).await.unwrap().len(), 1);
    g.sweep(15).await.unwrap();
    assert!(g.fetch(f.id(1), 0, 1, true, 14).await.unwrap().is_empty());
    g.sweep(15 + 86400).await.unwrap();
    assert!(g.publish(f.id(0), &e, 99999).await.is_err());
}
#[cfg(feature = "sql")]
#[tokio::test]
async fn sqlite_durable_concurrent_receipts_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cloud # % \u{65e5}.db");
    let f = Fixture::new();
    let db = SqlBackend::open_sqlite(&path).await.unwrap();
    let mut first = f.gateway(db.clone());
    let mut second = f.gateway(db.clone());
    retention_matrix(&mut first, &f).await;
    let e = f.seal(5, Retention::UntilDelivered);
    first.publish(f.id(0), &e, 600).await.unwrap();
    let a = f.ack(&e, 1);
    let b = f.ack(&e, 2);
    let (ra, rb) = tokio::join!(
        first.acknowledge(f.id(1), &a, 601),
        second.acknowledge(f.id(2), &b, 601)
    );
    for res in [ra, rb] {
        assert!(matches!(res, Ok(()) | Err(Error::Conflict)));
    }
    db.close().await;
    let mut g = f.gateway(SqlBackend::open_sqlite(&path).await.unwrap());
    g.acknowledge(f.id(1), &a, 602).await.unwrap();
    g.acknowledge(f.id(2), &b, 602).await.unwrap();
    assert_eq!(
        g.receipts(f.id(0), e.commitment(), 602)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(g.fetch(f.id(2), 0, 1, true, 602).await.unwrap().is_empty());
}
#[cfg(feature = "sql")]
#[tokio::test]
#[ignore = "requires a disposable database"]
async fn server_database_conformance() {
    let f = Fixture::new();
    let db = SqlBackend::open(&std::env::var("FOCTET_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    retention_matrix(&mut f.gateway(db), &f).await;
}
#[cfg(feature = "journal")]
#[tokio::test]
async fn durable_endpoint_recovery_and_equivocation() {
    use journal::Journal;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.db");
    let f = Fixture::new();
    let e = f.seal(1, Retention::UntilDelivered);
    let j = Journal::open(&path).await.unwrap();
    j.enqueue(&e).await.unwrap();
    j.enqueue(&e).await.unwrap();
    let r = j
        .accept(&e, &f.directory, &f.ids[1], [2; 32])
        .await
        .unwrap();
    drop(j);
    let j = Journal::open(&path).await.unwrap();
    assert_eq!(
        j.outbox(NS, f.id(0)).await.unwrap()[0].commitment(),
        e.commitment()
    );
    let stored = j.inbox(NS, f.id(1), f.id(0), 1, 1).await.unwrap().unwrap();
    r.verify(&stored).unwrap();
    let other = f.seal(1, Retention::Persistent);
    assert!(j.enqueue(&other).await.is_err());
    assert!(
        j.accept(&other, &f.directory, &f.ids[1], [2; 32])
            .await
            .is_err()
    );
    assert!(j.finish(&e, std::slice::from_ref(&r)).await.is_err());
    j.finish(&e, &[r, f.ack(&e, 2)]).await.unwrap();
    assert!(j.outbox(NS, f.id(0)).await.unwrap().is_empty());
}
#[cfg(feature = "server")]
#[tokio::test]
async fn real_gateway_socket_and_pinned_client() {
    use tokio::net::{TcpListener, TcpStream};
    let f = Fixture::new();
    let mut g = f.gateway(Memory::default());
    g.install(&f.directory.to_bytes().unwrap()).await.unwrap();
    let server = IdentityKeyPair::generate();
    let pin = PeerIdentity::new(server.public_key());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let job = tokio::spawn(async move {
        network::serve(listener.accept().await.unwrap().0, server, NS, &mut g).await
    });
    let mut client = network::Client::connect(
        TcpStream::connect(addr).await.unwrap(),
        NS,
        f.ids[0].clone(),
        pin,
    )
    .await
    .unwrap();
    let bytes = client.directory().await.unwrap();
    assert_eq!(bytes, f.directory.to_bytes().unwrap());
    let e = f.seal(1, Retention::UntilDelivered);
    assert_eq!(client.publish(&e).await.unwrap(), 1);
    assert!(client.next(0, false).await.unwrap().is_none());
    drop(client);
    let _ = job.await.unwrap();
}

#[cfg(feature = "worker-storage")]
#[test]
#[ignore = "requires local Worker build, Miniflare and a disposable libSQL primary"]
fn worker_real_backends() {
    use rpc::{Request, Response};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let f = Fixture::new();
    let env = f.seal(1, Retention::UntilDelivered);
    let fixture = serde_json::json!({
        "namespace":hex::encode(NS),"authority":hex::encode(f.authority.public_key()),
        "roster":hex::encode(f.directory.to_bytes().unwrap()),
        "ids":f.ids.iter().map(|k|hex::encode(k.public_key())).collect::<Vec<_>>(),
        "publish":hex::encode(Request::Publish(env.clone()).to_bytes().unwrap()),
        "fetch":hex::encode(Request::Fetch{after:0,history:true}.to_bytes().unwrap()),
        "ack1":hex::encode(Request::Ack(f.ack(&env,1)).to_bytes().unwrap()),
        "ack2":hex::encode(Request::Ack(f.ack(&env,2)).to_bytes().unwrap()),
        "accepted":hex::encode(Response::Accepted(1).to_bytes().unwrap()),
        "done":hex::encode(Response::Done.to_bytes().unwrap()),
        "page":hex::encode(Response::Page(vec![(1,env)]).to_bytes().unwrap()),
        "empty":hex::encode(Response::Page(vec![]).to_bytes().unwrap()),
        "conflict":hex::encode(Response::Rejected(rpc::Fault::Conflict).to_bytes().unwrap()),
    });
    let mut child = Command::new("node")
        .arg("../packages/worker-storage/test/sync-worker.mjs")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(fixture.to_string().as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[cfg(feature = "journal")]
#[tokio::test]
async fn full_journal_refuses_ack_and_can_resume() {
    use journal::Journal;
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bounded.db");
    let e = Envelope::seal(
        &f.directory,
        [1; 16],
        1,
        Retention::TimeToLive(600),
        vec![f.id(1)],
        &vec![0x43; MAX_PLAINTEXT],
        &f.ids[0],
    )
    .unwrap();
    {
        let bounded = Journal::open_with_page_limit(&path, 16).await.unwrap();
        assert!(matches!(
            bounded.accept(&e, &f.directory, &f.ids[1], [2; 32]).await,
            Err(Error::Quota)
        ));
        assert!(
            bounded
                .inbox(NS, f.id(1), f.id(0), 1, 1)
                .await
                .unwrap()
                .is_none()
        );
    }
    let reopened = Journal::open(&path).await.unwrap();
    reopened
        .accept(&e, &f.directory, &f.ids[1], [2; 32])
        .await
        .unwrap()
        .verify(&e)
        .unwrap();
}

#[cfg(feature = "server")]
#[tokio::test]
async fn daemon_crash_recovers_pending_publication() {
    use network::Client;
    use std::{
        fs,
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
    };
    use tokio::net::TcpStream;
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let f = Fixture::new();
    let server = IdentityKeyPair::try_generate().unwrap();
    let pin = PeerIdentity::new(server.public_key());
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("seed"),
        server.expose_secret_key_bytes().as_slice(),
    )
    .unwrap();
    fs::write(dir.path().join("roster"), f.directory.to_bytes().unwrap()).unwrap();
    let launch = || {
        let mut child = Process(
            Command::new(env!("CARGO_BIN_EXE_foctet-syncd"))
                .current_dir(dir.path())
                .args([
                    "127.0.0.1:0",
                    "seed",
                    &hex::encode(NS),
                    &hex::encode(f.authority.public_key()),
                    "roster",
                    "ttl-only",
                ])
                .env("FOCTET_SYNC_DATABASE_URL", "sqlite://cloud.db?mode=rwc")
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(child.0.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let addr = line
            .split_whitespace()
            .find_map(|s| s.strip_prefix("address="))
            .expect("gateway ready")
            .to_owned();
        (child, addr)
    };
    let env = f.seal(1, Retention::UntilDeliveredOrExpired(300));
    let (process, addr) = launch();
    let mut writer = Client::connect(
        TcpStream::connect(addr).await.unwrap(),
        NS,
        f.ids[0].clone(),
        pin,
    )
    .await
    .unwrap();
    let cursor = writer.publish(&env).await.unwrap();
    drop(process);
    let (_process, addr) = launch();
    let mut writer = Client::connect(
        TcpStream::connect(&addr).await.unwrap(),
        NS,
        f.ids[0].clone(),
        pin,
    )
    .await
    .unwrap();
    assert_eq!(writer.publish(&env).await.unwrap(), cursor);
    for i in [1, 2] {
        let mut reader = Client::connect(
            TcpStream::connect(&addr).await.unwrap(),
            NS,
            f.ids[i].clone(),
            pin,
        )
        .await
        .unwrap();
        let (_, retrieved) = reader.next(0, false).await.unwrap().unwrap();
        reader.acknowledge(&f.ack(&retrieved, i)).await.unwrap();
    }
    assert_eq!(writer.receipts(&env).await.unwrap().len(), 2);
}

#[cfg(feature = "journal")]
#[tokio::test]
async fn checkpointed_revocation_rejects_old_writer_even_with_valid_historical_signature() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let journal = journal::Journal::open(&dir.path().join("inbox.db"))
        .await
        .unwrap();
    let pin = PeerIdentity::new(f.authority.public_key());
    journal
        .checkpoint(&f.directory.to_bytes().unwrap(), NS, 1, pin)
        .await
        .unwrap();
    let remove_writer =
        TrustedDirectory::issue(NS, 2, f.devices[1..].to_vec(), &f.authority).unwrap();
    journal
        .checkpoint(&remove_writer.to_bytes().unwrap(), NS, 2, pin)
        .await
        .unwrap();
    let stale = f.seal(1, Retention::TimeToLive(600));
    assert!(matches!(
        journal
            .accept(&stale, &f.directory, &f.ids[1], [2; 32])
            .await,
        Err(Error::Unauthorized)
    ));
}

#[tokio::test]
async fn lost_backend_responses_are_safe_to_retry() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct AmbiguousCommit {
        inner: Memory,
        lose_response: Arc<AtomicBool>,
    }
    impl Backend for AmbiguousCommit {
        async fn load(&mut self, ns: Id) -> Result<Option<(u64, Vec<u8>)>, Error> {
            self.inner.load(ns).await
        }
        async fn swap(&mut self, ns: Id, rev: u64, bytes: &[u8]) -> Result<bool, Error> {
            let committed = self.inner.swap(ns, rev, bytes).await?;
            if committed && self.lose_response.swap(false, Ordering::Relaxed) {
                return Err(Error::Storage);
            }
            Ok(committed)
        }
    }
    let f = Fixture::new();
    let lose = Arc::new(AtomicBool::new(false));
    let mut g = f.gateway(AmbiguousCommit {
        inner: Memory::default(),
        lose_response: lose.clone(),
    });
    g.install(&f.directory.to_bytes().unwrap()).await.unwrap();
    let e = f.seal(1, Retention::UntilDelivered);
    lose.store(true, Ordering::Relaxed);
    assert!(matches!(
        g.publish(f.id(0), &e, 1).await,
        Err(Error::Storage)
    ));
    assert_eq!(g.publish(f.id(0), &e, 2).await.unwrap(), 1);
    g.acknowledge(f.id(1), &f.ack(&e, 1), 3).await.unwrap();
    let last = f.ack(&e, 2);
    lose.store(true, Ordering::Relaxed);
    assert!(matches!(
        g.acknowledge(f.id(2), &last, 4).await,
        Err(Error::Storage)
    ));
    g.acknowledge(f.id(2), &last, 5).await.unwrap();
    assert_eq!(
        g.receipts(f.id(0), e.commitment(), 5).await.unwrap().len(),
        2
    );
    assert!(g.fetch(f.id(2), 0, 1, true, 5).await.unwrap().is_empty());
}

#[tokio::test]
async fn direct_only_sequence_gap_does_not_block_later_cloud_delivery() {
    let f = Fixture::new();
    let mut g = f.gateway(Memory::default());
    g.install(&f.directory.to_bytes().unwrap()).await.unwrap();
    let later = f.seal(2, Retention::TimeToLive(60));
    g.publish(f.id(0), &later, 100).await.unwrap();
    assert!(matches!(
        g.publish(f.id(0), &f.seal(1, Retention::TimeToLive(60)), 101)
            .await,
        Err(Error::Conflict)
    ));
    g.sweep(100_000).await.unwrap();
    g.sweep(200_000).await.unwrap();
    assert!(matches!(
        g.publish(f.id(0), &later, 200_001).await,
        Err(Error::Conflict)
    ));
}

#[tokio::test]
async fn rejected_ack_keeps_expiration_after_clock_rollback() {
    let f = Fixture::new();
    let mut gateway = f.gateway(Memory::default());
    gateway
        .install(&f.directory.to_bytes().unwrap())
        .await
        .unwrap();
    let env = f.seal(1, Retention::TimeToLive(10));
    gateway.publish(f.id(0), &env, 100).await.unwrap();
    let receipt = f.ack(&env, 1);
    assert!(matches!(
        gateway.acknowledge(f.id(1), &receipt, 110).await,
        Err(Error::Conflict)
    ));
    assert!(
        gateway
            .fetch(f.id(1), 0, 1, true, 109)
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn rpc_writer_rejects_oversized_response() {
    let response = rpc::Response::Directory(vec![0; MAX_ENVELOPE + 4096]);
    assert!(matches!(response.to_bytes(), Err(Error::Quota)));
}
