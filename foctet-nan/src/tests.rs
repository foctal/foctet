use super::*;
use foctet_core::{IdentityKeyPair, PeerIdentity, Tlv};
use foctet_transport::SecureChannel;
use future::{block_on, poll_once, zip};
use profile::{MAX, Record, SERVICE};

fn auth(me: u8, other: u8, label: &str) -> PinnedNanAuth {
    let key = |n| IdentityKeyPair::from_secret_key_bytes([n; 32]);
    PinnedNanAuth::new(key(me), PeerIdentity::new(key(other).public_key()), label).unwrap()
}
async fn connected(fragment: usize, max: usize) -> (NanChannel, NanChannel, testing::Control) {
    let (a, b, control) = testing::controlled(fragment, 1024 * 1024);
    let mut listener = b.publish(Default::default()).await.unwrap();
    let mut scan = a.subscribe(Default::default()).await.unwrap();
    let peer = scan.next().await.unwrap().unwrap();
    let (tx, rx) = zip(
        a.connect(peer, auth(1, 2, "echo/1"), Default::default()),
        listener.accept(
            auth(2, 1, "echo/1"),
            NanConfig {
                max_payload: max,
                ..Default::default()
            },
        ),
    )
    .await;
    (tx.unwrap(), rx.unwrap(), control)
}
#[test]
fn vectors() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/nan-v1.json")).unwrap();
    fn hex(v: &serde_json::Value) -> Vec<u8> {
        v.as_str()
            .unwrap()
            .as_bytes()
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    for (k, r) in [
        ("hello", Record::Hello(SERVICE, "echo/1", MAX)),
        ("ready", Record::Ready(SERVICE, "echo/1", MAX)),
        ("empty_data", Record::Data(&[])),
        ("binary", Record::Data(&[0, 255, 0])),
        ("close", Record::Close),
        ("closed", Record::Closed),
    ] {
        let bytes = hex(&v[k]);
        assert_eq!(r.encode().unwrap(), bytes);
        assert!(profile::decode(&bytes).unwrap() == r);
    }
    for (field, value) in v["invalid"].as_object().unwrap() {
        assert!(profile::decode(&hex(value)).is_err(), "{field}")
    }
}
#[test]
fn configuration() {
    for s in [
        "_123._tcp",
        "_X._tcp",
        "_-a._tcp",
        "_a-._tcp",
        "_a--b._tcp",
        "_a._udp",
        "_a._tcp.",
        "_aaaaaaaaaaaaaaaa._tcp",
        "_é._tcp",
    ] {
        assert!(!profile::valid_service(s))
    }
    assert!(profile::valid_service("_a._tcp"));
    let key = IdentityKeyPair::try_generate().unwrap();
    let pin = PeerIdentity::new(key.public_key());
    assert!(PinnedNanAuth::new(key, pin, "echo").is_err());
    for p in ["", "x\n", "é", &"a".repeat(65)] {
        assert!(PinnedNanAuth::new(IdentityKeyPair::try_generate().unwrap(), pin, p).is_err())
    }
}
#[test]
fn conformance_and_ratchet() {
    block_on(async {
        for (fragment, max) in [(1, 4096), (65536, MAX)] {
            let (mut a, mut b, _) = connected(fragment, max).await;
            assert_eq!(a.max_payload_len(), max);
            assert_eq!(a.send(&vec![0; max + 1]).await, Err(NanError::TooLarge));
            for value in [&[][..], b"one", b"\0x\0"] {
                a.send_payload(value).await.unwrap()
            }
            for value in [&[][..], b"one", b"\0x\0"] {
                assert_eq!(b.recv_payload().await.unwrap(), value)
            }
            for _ in 0..2 {
                a.wire.as_mut().unwrap().rekey_now().await.unwrap();
                let data = vec![55; max];
                a.send_payload(&data).await.unwrap();
                assert_eq!(b.recv_payload().await.unwrap(), data);
                std::mem::swap(&mut a, &mut b)
            }
            assert_eq!(a.stats().sent, max as u64 + 6);
            assert!(a.stats().peak_block <= backend::BLOCK);
            let (x, y) = zip(a.close(), b.recv()).await;
            assert_eq!(x, Ok(()));
            assert_eq!(y, Err(NanError::Closed));
        }
    })
}
#[test]
fn cancellation_and_stale_completion() {
    block_on(async {
        let (mut a, mut b, control) = connected(64, 4096).await;
        control.hold_writes(true, true);
        let port = control.port(true).unwrap();
        {
            let mut send = std::pin::pin!(a.send(b"once"));
            for _ in 0..4 {
                assert!(poll_once(send.as_mut()).await.is_none());
                port.complete(u64::MAX, vec![]);
            }
            control.hold_writes(true, false);
            send.await.unwrap()
        }
        assert_eq!(b.recv().await.unwrap(), b"once");
        assert!(poll_once(b.recv()).await.is_none());
        assert_eq!(b.recv().await, Err(NanError::Closed));
        assert_eq!(b.stats().terminal, Some(NanError::Cancelled));
        assert_eq!(a.recv().await, Err(NanError::UnexpectedEof));
        assert_eq!(a.recv().await, Err(NanError::Closed));
        assert!(control.port(true).is_none());
        port.fail(NanError::PathLost);
        let (mut a, _b, c) = connected(512, MAX).await;
        c.hold_writes(true, true);
        assert!(poll_once(a.send(b"ambiguous")).await.is_none());
        assert_eq!(a.send(b"x").await, Err(NanError::Closed));
    })
}
#[test]
fn wrong_pin_service_and_protocol() {
    block_on(async {
        for i in 0..3 {
            let (a, b) = testing::pair();
            let mut listener = b.publish(Default::default()).await.unwrap();
            let service = if i == 1 { "_other._tcp" } else { SERVICE };
            let mut sub = a
                .subscribe(DiscoveryConfig::new(service, Duration::from_secs(1)).unwrap())
                .await
                .unwrap();
            let hint = sub.next().await.unwrap().unwrap();
            let (x, y) = zip(
                a.connect(
                    hint,
                    auth(1, if i == 0 { 3 } else { 2 }, "app"),
                    Default::default(),
                ),
                listener.accept(
                    auth(2, 1, if i == 2 { "other" } else { "app" }),
                    Default::default(),
                ),
            )
            .await;
            assert!(x.is_err() && y.is_err());
            match i {
                0 => assert_eq!(x.err(), Some(NanError::Authentication)),
                1 => assert_eq!(y.err(), Some(NanError::ServiceMismatch)),
                _ => assert_eq!(y.err(), Some(NanError::ProtocolMismatch)),
            }
        }
    })
}
#[test]
fn lifecycle() {
    block_on(async {
        let (a, b, control) = testing::controlled(256, 65536);
        for _ in 0..100 {
            let listener = b.publish(Default::default()).await.unwrap();
            let mut sub = a.subscribe(Default::default()).await.unwrap();
            let hint = sub.next().await.unwrap().unwrap();
            sub.cancel();
            assert_eq!(
                a.connect(hint, auth(1, 2, "x"), Default::default())
                    .await
                    .err(),
                Some(NanError::StalePeer)
            );
            listener.close();
            assert!(control.port(true).is_none() && control.port(false).is_none());
        }
        let mut l = b.publish(Default::default()).await.unwrap();
        let mut sub = a.subscribe(Default::default()).await.unwrap();
        let peer = sub.next().await.unwrap().unwrap();
        assert_eq!(
            b.connect(peer, auth(1, 2, "x"), Default::default())
                .await
                .err(),
            Some(NanError::StalePeer)
        );
        control.port(true).unwrap().discovered(2);
        let peer = sub.next().await.unwrap().unwrap();
        let (x, y) = zip(
            a.connect(peer, auth(1, 2, "x"), Default::default()),
            l.accept(auth(2, 1, "x"), Default::default()),
        )
        .await;
        let (mut x, mut y) = (x.unwrap(), y.unwrap());
        drop(sub);
        x.send(b"live").await.unwrap();
        assert_eq!(y.recv().await.unwrap(), b"live");
        l.close();
        assert_eq!(y.recv().await, Err(NanError::Cancelled));
    })
}
#[test]
fn reject_authenticated_data_on_the_wrong_stream_or_with_flags() {
    block_on(async {
        for (stream, flags) in [(2, 0), (1, foctet_core::frame::flags::ACK_REQUIRED)] {
            let (mut x, mut y, _) = connected(1024, 4096).await;
            let mut sender = x
                .wire
                .take()
                .unwrap()
                .into_core_channel()
                .with_app_stream_id(stream)
                .with_app_flags(flags);
            sender.send_data(&[3, 42]).await.unwrap();
            assert_eq!(y.recv().await, Err(NanError::Malformed));
            assert_eq!(y.recv().await, Err(NanError::Closed));
        }
    })
}

#[test]
fn reject_oversize_header_without_waiting_for_the_body() {
    block_on(async {
        let (_sender, mut receiver, link) = connected(1024, 4096).await;
        let header = foctet_core::FrameHeader::new(0, 1, 0, 1, 1, 4096 + 23 + 1);
        link.inject(false, &header.encode());
        assert_eq!(
            poll_once(receiver.recv()).await,
            Some(Err(NanError::TooLarge))
        );
    })
}

#[test]
fn reject_non_profile_frames() {
    block_on(async {
        for tlvs in [
            vec![Tlv::application_data(&[3]).unwrap(); 2],
            vec![Tlv::new(0xffff, vec![3]).unwrap()],
            vec![
                Tlv::application_data(&Record::Hello(SERVICE, "echo/1", MAX).encode().unwrap())
                    .unwrap(),
            ],
            vec![Tlv::application_data(&[5]).unwrap()],
            vec![Tlv::application_data(&vec![3; 4098]).unwrap()],
        ] {
            let (mut a, mut b, _) = connected(1024, 4096).await;
            a.wire
                .as_mut()
                .unwrap()
                .core_channel_mut()
                .send_tlvs(&tlvs)
                .await
                .unwrap();
            assert!(matches!(
                b.recv().await,
                Err(NanError::Malformed | NanError::TooLarge)
            ));
            assert_eq!(b.recv().await, Err(NanError::Closed))
        }
        let (_a, mut b, c) = connected(1024, 4096).await;
        let header = foctet_core::FrameHeader::new(0, 1, 0, 1, 1, 262168);
        c.inject(false, &header.encode());
        assert_eq!(b.recv().await, Err(NanError::TooLarge));
    })
}
#[test]
fn loss_and_simultaneous_close() {
    block_on(async {
        let (a, b, _) = connected(65536, MAX).await;
        assert_eq!(zip(a.close(), b.close()).await, (Ok(()), Ok(())));
        let (mut a, _b, c) = connected(64, 4096).await;
        let p = c.port(true).unwrap();
        p.fail(NanError::PathLost);
        p.fail(NanError::Io);
        assert_eq!(a.recv().await, Err(NanError::PathLost));
        assert_eq!(a.stats().terminal, Some(NanError::PathLost));
        let (mut a, _b, c) = connected(64, 4096).await;
        c.inject(true, &[0xf0, 0xc7]);
        c.eof(true);
        assert!(a.recv().await.is_err());
    })
}

#[test]
fn discovery_expiry_waits_for_backend_stop() {
    use backend::{Mode, Port, Session};
    use std::sync::{Mutex, mpsc};

    struct PausedStop {
        stopping: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }
    impl Backend for Arc<PausedStop> {
        fn start(&self, _: Mode, _: &str, _: Port) -> Result<Box<dyn Session>, NanError> {
            Ok(Box::new(self.clone()))
        }
    }
    impl Session for Arc<PausedStop> {
        fn select(&self, _: u64) -> Result<(), NanError> {
            unreachable!()
        }
        fn read(&self, _: u64) -> Result<(), NanError> {
            unreachable!()
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), NanError> {
            unreachable!()
        }
        fn stop(&self) {
            self.stopping.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
    }

    block_on(async {
        let (stopping, entered) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        let adapter = NanAdapter::new(Arc::new(PausedStop {
            stopping,
            resume: Mutex::new(gate),
        }));
        let mut scan = adapter.subscribe(Default::default()).await.unwrap();
        let lease = scan.lease.clone();
        let expiring = lease.clone();
        let mut next = std::pin::pin!(scan.next());
        assert!(poll_once(next.as_mut()).await.is_none());
        let timer = std::thread::spawn(move || {
            expiring.cancel_discovery(NanError::Timeout(Phase::Discovery));
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let pending = poll_once(next.as_mut()).await.is_none();
        let late = poll_once(lease.next()).await.is_none();
        resume.send(()).unwrap();
        timer.join().unwrap();
        assert!(
            pending && late,
            "discovery ended while the backend was still stopping"
        );
        assert!(next.await.unwrap().is_none());
    });
}

#[test]
fn deadlines_and_admission() {
    block_on(async {
        let (a, b, control) = testing::controlled(256, 65536);
        let mut scan = a
            .subscribe(DiscoveryConfig::new(SERVICE, Duration::from_millis(5)).unwrap())
            .await
            .unwrap();
        assert!(scan.next().await.unwrap().is_none());
        drop(scan);
        let listener = b.publish(Default::default()).await.unwrap();
        assert!(matches!(
            b.publish(Default::default()).await,
            Err(NanError::NoResources)
        ));
        let mut scan = a.subscribe(Default::default()).await.unwrap();
        control.port(true).unwrap().require_pairing();
        let hint = scan.next().await.unwrap().unwrap();
        let cfg = NanConfig {
            pairing: Duration::from_millis(5),
            ..Default::default()
        };
        assert_eq!(
            a.connect(hint, auth(1, 2, "x"), cfg).await.err(),
            Some(NanError::Timeout(Phase::Pairing))
        );
        drop(scan);
        listener.close();
        let _listener = b.publish(Default::default()).await.unwrap();
        let mut scan = a.subscribe(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let one = a.0.concurrency.acquire().unwrap();
        let two = a.clone().0.concurrency.acquire().unwrap();
        assert_eq!(
            a.connect(hint, auth(1, 2, "x"), Default::default())
                .await
                .err(),
            Some(NanError::Admission)
        );
        drop((one, two));
        assert_eq!(a.0.concurrency.active(), 0);
    })
}

#[test]
fn reconnect_after_pending_handshake_and_loss() {
    block_on(async {
        let (a, b, c) = testing::controlled(1024, 65536);
        let mut old = None;
        for attempt in 0..3 {
            let mut listener = b.publish(Default::default()).await.unwrap();
            let mut scan = a.subscribe(Default::default()).await.unwrap();
            let hint = scan.next().await.unwrap().unwrap();
            let client = a.connect(hint, auth(1, 2, "a"), Default::default());
            if attempt == 0 {
                old = c.port(true);
                assert!(poll_once(client).await.is_none());
                assert_eq!(a.0.concurrency.active(), 0);
                continue;
            }
            old.as_ref().unwrap().fail(NanError::Permission);
            let (x, y) = zip(client, listener.accept(auth(2, 1, "a"), Default::default())).await;
            let (mut tx, mut rx) = (x.unwrap(), y.unwrap());
            let bytes = vec![17; MAX];
            let (send, recv) = zip(tx.send(&bytes), rx.recv()).await;
            send.unwrap();
            assert_eq!(recv.unwrap(), bytes);
            assert!(tx.stats().stalls > 0);
            c.port(false).unwrap().fail(NanError::PathLost);
            assert_eq!(rx.recv().await, Err(NanError::PathLost));
        }
    })
}

#[test]
fn stalled_write_and_cancelled_rekey_retire_link() {
    block_on(async {
        let (a, b, c) = testing::controlled(256, 65536);
        let mut listener = b.publish(Default::default()).await.unwrap();
        let mut scan = a.subscribe(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let mut pins = auth(1, 2, "a");
        pins.thresholds.max_frames = 2;
        let (tx, rx) = zip(
            a.connect(hint, pins, Default::default()),
            listener.accept(auth(2, 1, "a"), Default::default()),
        )
        .await;
        let (mut tx, _rx) = (tx.unwrap(), rx.unwrap());
        // HELLO and DATA reach the threshold. The same flush carries a key update.
        c.hold_writes(true, true);
        assert!(poll_once(tx.send(b"rotate")).await.is_none());
        assert!(c.pending_control(false));
        assert_eq!(tx.send(b"retired").await, Err(NanError::Closed));
        let (a, b, c) = testing::controlled(256, 65536);
        let mut listener = b.publish(Default::default()).await.unwrap();
        let mut scan = a.subscribe(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let cfg = NanConfig {
            progress: Duration::from_millis(5),
            ..Default::default()
        };
        let (tx, rx) = zip(
            a.connect(hint, auth(1, 2, "a"), cfg),
            listener.accept(auth(2, 1, "a"), Default::default()),
        )
        .await;
        let (mut tx, _rx) = (tx.unwrap(), rx.unwrap());
        c.hold_writes(true, true);
        assert_eq!(tx.send(&[0]).await, Err(NanError::Timeout(Phase::Progress)));
        assert_eq!(tx.recv().await, Err(NanError::Closed));
        assert!(c.port(true).is_none());
    })
}

#[test]
fn reject_data_before_ready_and_invalid_signatures() {
    use foctet_core::{HandshakeSigner, ProductionSessionAuth};
    use foctet_transport::FuturesTransportBuilder;

    struct Broken(IdentityKeyPair);
    impl HandshakeSigner for Broken {
        fn public_key(&self) -> [u8; 32] {
            self.0.public_key()
        }
        fn sign(&self, _: &[u8]) -> [u8; 64] {
            [0; 64]
        }
    }
    block_on(async {
        for invalid_signature in [false, true] {
            let (a, b) = testing::pair();
            let mut listener = b.publish(Default::default()).await.unwrap();
            let mut scan = a.subscribe(Default::default()).await.unwrap();
            let hint = scan.next().await.unwrap().unwrap();
            let client = IdentityKeyPair::try_generate().unwrap();
            let server = IdentityKeyPair::try_generate().unwrap();
            let local = PeerIdentity::new(client.public_key());
            let expected = PeerIdentity::new(server.public_key());
            let pins = if invalid_signature {
                PinnedNanAuth::new(Broken(client), expected, "app")
            } else {
                PinnedNanAuth::new(client, expected, "app")
            }
            .unwrap();
            let (result, ()) = zip(a.connect(hint, pins, Default::default()), async {
                let lease = listener.lease.take().unwrap();
                lease.select(lease.next().await.unwrap()).unwrap();
                let io = backend::NanIo::new(lease);
                let auth = ProductionSessionAuth::pinned_signer(server, local);
                let wire = FuturesTransportBuilder::new()
                    .with_app_stream_id(1)
                    .establish_production_responder(io, Default::default(), auth)
                    .await;
                if invalid_signature {
                    assert!(wire.is_err());
                    return;
                }
                let mut wire = wire.unwrap();
                wire.recv_application().await.unwrap();
                wire.send_application(&[3, 42]).await.unwrap();
            })
            .await;
            assert_eq!(
                result.err(),
                Some(if invalid_signature {
                    NanError::Authentication
                } else {
                    NanError::Malformed
                })
            );
        }
    })
}

#[test]
fn deferred_discovery_requires_registration_and_cancels_on_drop() {
    use backend::{Backend, Mode, Port, Session};
    use std::sync::mpsc;
    struct Deferred(async_channel::Sender<Port>, mpsc::Sender<()>);
    struct Pending(mpsc::Sender<()>);
    impl Session for Pending {
        fn select(&self, _: u64) -> Result<(), NanError> {
            unreachable!()
        }
        fn read(&self, _: u64) -> Result<(), NanError> {
            unreachable!()
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), NanError> {
            unreachable!()
        }
        fn stop(&self) {
            self.0.send(()).unwrap();
        }
    }
    impl Backend for Deferred {
        fn start(&self, _: Mode, _: &str, port: Port) -> Result<Box<dyn Session>, NanError> {
            port.defer_registration();
            self.0.try_send(port).unwrap();
            Ok(Box::new(Pending(self.1.clone())))
        }
    }
    block_on(async {
        let (tx, rx) = async_channel::bounded(1);
        let (stop, stops) = mpsc::channel();
        let a = NanAdapter::new(Deferred(tx, stop));
        assert!(poll_once(a.subscribe(Default::default())).await.is_none());
        let old = rx.recv().await.unwrap();
        stops.try_recv().unwrap();
        let mut publish = std::pin::pin!(a.publish(Default::default()));
        assert!(poll_once(publish.as_mut()).await.is_none());
        old.registered();
        assert!(poll_once(publish.as_mut()).await.is_none());
        let current = rx.recv().await.unwrap();
        current.fail(NanError::UndeclaredService);
        assert_eq!(publish.await.err(), Some(NanError::UndeclaredService));
        // Registration failure must also wait for the backend to stop.
        stops.try_recv().unwrap();
        let mut subscribe = std::pin::pin!(a.subscribe(Default::default()));
        assert!(poll_once(subscribe.as_mut()).await.is_none());
        rx.recv().await.unwrap().registered();
        subscribe.await.unwrap().cancel();
        stops.try_recv().unwrap();
        assert!(stops.try_recv().is_err());
    });
}
