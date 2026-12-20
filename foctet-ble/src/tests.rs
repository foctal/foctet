use super::*;
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_transport::SecureChannel;
use profile::{Cursor, MAX, Setup};

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../tests/fixtures/ble-v1.json")).unwrap()
}
fn decode(value: &serde_json::Value) -> Vec<u8> {
    let s = value.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn vectors() {
    let v = fixture();
    let setup = Setup {
        id: 0x0102030405060708,
        limits: Limits::default(),
    };
    assert_eq!(setup.encode(false), decode(&v["open"]));
    assert_eq!(setup.encode(true), decode(&v["accept"]));
    assert_eq!([profile::EMPTY], decode(&v["empty"]).as_slice());
    assert_eq!([profile::BUSY], decode(&v["busy"]).as_slice());
    let body = channel::preface((setup, setup), "echo");
    for (kind, name) in [(1, "confirm_plaintext"), (2, "confirmed_plaintext")] {
        assert_eq!([&[kind][..], &body].concat(), decode(&v[name]));
    }
    let mut tx = link::Outgoing::new();
    let (done, rx) = async_channel::bounded(1);
    tx.start(link::Send {
        data: (0..12).collect(),
        done,
    })
    .unwrap();
    for (data, advance) in [("first", "advance"), ("last", "final")] {
        let (bytes, end) = tx.expose(20).unwrap();
        assert_eq!(bytes, decode(&v[data]));
        assert_eq!(tx.expose(20).unwrap().0, bytes);
        assert_eq!(end.advance(), decode(&v[advance]));
        assert!(rx.is_empty());
        tx.advance(Cursor::parse_advance(&end.advance()).unwrap())
            .unwrap();
    }
    assert!(rx.try_recv().is_ok());
    for bad in v["invalid"].as_array().unwrap() {
        let bytes = decode(bad);
        assert!(Setup::parse(&bytes, true).is_err() && Setup::parse(&bytes, false).is_err());
        assert!(Cursor::parse_advance(&bytes).is_err());
        assert!(Cursor::first().decode(&bytes, 20, MAX).is_err());
    }
}

#[test]
fn fragment_boundaries_and_state() {
    let limits = [20, 21, 64, 182, 244];
    for up in limits {
        for down in limits {
            let selected = Limits::new(247, up, 244)
                .unwrap()
                .intersect(Limits::new(247, 244, down).unwrap());
            assert_eq!((selected.up(), selected.down()), (up, down));
        }
        let capacity = usize::from(up) - 9;
        for len in [
            1,
            capacity - 1,
            capacity,
            capacity + 1,
            167,
            199,
            4095,
            4096,
            4097,
        ] {
            let data = vec![8; len];
            let mut c = Cursor::first();
            let mut rx = link::Incoming::new();
            loop {
                let (fragment, end) = c.fragment(&data, up);
                if len > MAX {
                    assert!(rx.push(&fragment, up, true).is_err());
                    break;
                }
                assert_eq!(rx.push(&fragment, up, true).unwrap(), end);
                assert!(rx.push(&fragment, up, true).is_err());
                c = end;
                if let Some(bytes) = rx.finish().unwrap() {
                    assert_eq!(data, bytes);
                    break;
                }
            }
        }
    }
    let mut rx = link::Incoming::new();
    let (first, end) = Cursor::first().fragment(&[0; 200], 20);
    assert!(rx.push(&first, 20, false).is_err());
    rx.push(&first, 20, true).unwrap();
    assert!(rx.push(&end.fragment(&[0; 201], 20).0, 20, true).is_err());
    assert!(link::Outgoing::new().advance(end).is_err());
    assert!(
        Cursor {
            number: u32::MAX,
            offset: 0
        }
        .next()
        .is_err()
    );
}

pub(crate) fn auth(a: u8, b: u8, protocol: &str) -> PinnedBleAuth {
    let key = |byte| IdentityKeyPair::from_secret_key_bytes([byte; 32]);
    PinnedBleAuth::new(key(a), PeerIdentity::new(key(b).public_key()), protocol).unwrap()
}

pub(crate) async fn connect(
    a: &BleAdapter,
    b: &BleAdapter,
    ca: PinnedBleAuth,
    cb: PinnedBleAuth,
    limits: Limits,
) -> (Result<BleChannel, BleError>, Result<BleChannel, BleError>) {
    let mut listener = b.listen(Default::default()).await.unwrap();
    let mut scan = a.scan(Default::default()).await.unwrap();
    let hint = scan.next().await.unwrap().unwrap();
    assert_eq!(hint.rssi(), -42);
    let config = BleConfig::default().with_limits(limits);
    future::zip(a.connect(hint, ca, config), listener.accept(cb, config)).await
}
pub(crate) async fn connected(limits: Limits) -> (BleChannel, BleChannel) {
    let (a, b) = testing::pair(limits, limits);
    let (x, y) = connect(&a, &b, auth(1, 2, "echo"), auth(2, 1, "echo"), limits).await;
    (x.unwrap(), y.unwrap())
}

#[test]
fn secure_conformance() {
    future::block_on(async {
        for limit in [20, 244] {
            let (mut a, mut b) = connected(Limits::new(247, limit, limit).unwrap()).await;
            assert_eq!(a.max_payload_len(), 4057);
            assert_eq!(a.stats().unwrap().limits.up(), limit);
            assert_eq!(a.send(&[0; 4058]).await, Err(BleError::TooLarge));
            let messages = [vec![], vec![1; 4057], vec![2; 1000]];
            for m in &messages {
                a.send_payload(m).await.unwrap();
            }
            for m in &messages {
                assert_eq!(&b.recv_payload().await.unwrap(), m);
            }
            for m in &messages {
                b.send_payload(m).await.unwrap();
            }
            for m in &messages {
                assert_eq!(&a.recv_payload().await.unwrap(), m);
            }
            let (closed, received) = future::zip(a.close(), b.recv()).await;
            assert_eq!(received, Err(BleError::Closed));
            closed.unwrap();
        }
    });
}

#[test]
fn incompatible_pins_and_protocols() {
    future::block_on(async {
        for (expected, protocol) in [(3, "echo"), (2, "different")] {
            let (a, b) = testing::pair(Default::default(), Default::default());
            let (x, y) = connect(
                &a,
                &b,
                auth(1, expected, protocol),
                auth(2, 1, "echo"),
                Default::default(),
            )
            .await;
            assert!(x.is_err() && y.is_err());
            assert!(
                matches!(x, Err(BleError::Authentication))
                    || matches!(y, Err(BleError::Authentication))
            );
        }
    });
}

#[test]
fn abandoned_receive_and_scan_expiry() {
    future::block_on(async {
        let (mut a, _b) = connected(Default::default()).await;
        assert!(future::poll_once(a.recv()).await.is_none());
        assert_eq!(a.send(&[]).await, Err(BleError::Closed));
        let (a, b) = testing::pair(Default::default(), Default::default());
        let _listener = b.listen(Default::default()).await.unwrap();
        let mut scan = a.scan(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        scan.cancel();
        assert!(matches!(
            a.connect(hint, auth(1, 2, "echo"), Default::default())
                .await,
            Err(BleError::StaleConnection)
        ));
    });
}

#[test]
fn bounded_queues_backpressure_and_cancellation() {
    future::block_on(async {
        let (mut a, mut b) = connected(Default::default()).await;
        for n in 0..4 {
            a.send(&[n]).await.unwrap();
        }
        assert_eq!(b.stats().unwrap().inbound_high_water, 4);
        let (sent, first) = future::zip(a.send(&[4]), b.recv()).await;
        sent.unwrap();
        assert_eq!(first.unwrap(), [0]);
        for n in 1..=4 {
            assert_eq!(b.recv().await.unwrap(), [n]);
        }
        for n in 0..4 {
            b.send(&[n]).await.unwrap();
        }
        assert!(future::poll_once(b.send(b"blocked")).await.is_none());
        assert_eq!(b.send(b"retry").await, Err(BleError::Closed));
    });
}

#[test]
fn protocol_and_limits_validation() {
    let key = IdentityKeyPair::from_secret_key_bytes([3; 32]);
    let peer = PeerIdentity::new(key.public_key());
    for bad in ["", "\0", "\n", "\u{7f}", "é", &"x".repeat(65)] {
        assert!(PinnedBleAuth::new(key.clone(), peer, bad).is_err());
    }
    assert!(PinnedBleAuth::new(key, peer, &"x".repeat(64)).is_ok());
    assert!(Limits::new(22, 244, 244).is_err());
    assert_eq!(Limits::new(23, 244, 244).unwrap(), Limits::default());
    assert!(ScanConfig::new(Duration::ZERO).is_err());
    assert!(ScanConfig::new(Duration::from_secs(31)).is_err());
}

struct Trial(BleCapabilities);
impl Backend for Trial {
    fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
        port.ready(self.0)?;
        future::block_on(port.stopped());
        Ok(())
    }
}

#[test]
fn denied_capabilities_and_expiring_discovery() {
    future::block_on(async {
        let adapter = BleAdapter::new(Trial(BleCapabilities::default()));
        assert!(matches!(
            adapter.listen(Default::default()).await,
            Err(BleError::PeerIsolation)
        ));
        let mut scan = adapter
            .scan(ScanConfig::new(Duration::from_millis(15)).unwrap())
            .await
            .unwrap();
        assert!(scan.next().await.unwrap().is_none());
        for reason in [
            BleError::Permission,
            BleError::RadioUnavailable,
            BleError::NoComplementaryRole,
        ] {
            let caps = BleCapabilities {
                scan: Support::Unavailable(reason),
                ..Default::default()
            };
            assert!(
                matches!(BleAdapter::new(Trial(caps)).scan(Default::default()).await,Err(e) if e==reason)
            );
        }
    })
}

#[test]
fn signed_peer_and_shared_admission() {
    future::block_on(async {
        let (a, b) = testing::pair(Default::default(), Default::default());
        let (x, y) = connect(
            &a,
            &b,
            auth(1, 2, "echo"),
            auth(2, 1, "echo"),
            Default::default(),
        )
        .await;
        let x = x.unwrap();
        let _y = y.unwrap();
        assert_eq!(
            x.peer().identity_public_key(),
            IdentityKeyPair::from_secret_key_bytes([2; 32]).public_key()
        );
        assert!(matches!(
            b.clone().listen(Default::default()).await,
            Err(BleError::Admission)
        ));
        b.clone().0.rate.admit().unwrap();
        assert!(b.0.rate.admit().is_err());
    });
}

#[test]
fn rejection_before_open_and_stable_accept() {
    struct Script;
    impl Backend for Script {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            use backend::Operation::*;
            let device = Device([0; 16]);
            port.ready(BleCapabilities {
                peer_isolation: Support::Available,
                ..Default::default()
            })?;
            future::block_on(async {
                let v = fixture();
                assert!(port.request(device, Read).await.is_err());
                port.request(device, Write(decode(&v["open"]))).await?;
                for _ in 0..2 {
                    assert_eq!(port.request(device, Read).await?, decode(&v["accept"]));
                }
                let _ = port.request(device, Write(decode(&v["open"]))).await;
                Ok(())
            })
        }
    }
    future::block_on(async {
        let mut listener = BleAdapter::new(Script)
            .listen(Default::default())
            .await
            .unwrap();
        let result = listener
            .accept(auth(1, 2, "test"), Default::default())
            .await;
        assert!(matches!(result, Err(BleError::InvalidFragment)));
    });
}

#[test]
fn malformed_fragments_never_reserve_unbounded_space() {
    let mut state = 101u32;
    for length in 0..=256 {
        let mut bytes = vec![0; length];
        for byte in &mut bytes {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (state >> 16) as u8;
        }
        if length >= 9 {
            bytes[..5].copy_from_slice(&[0x12, 0, 0, 0, 1]);
        }
        let mut rx = link::Incoming::new();
        let _ = rx.push(&bytes, 244, true);
        assert!(rx.allocated() <= MAX);
    }
}

#[test]
fn encrypted_preface_vectors() {
    use foctet_core::{
        Direction::{C2S, S2C},
        KeyHandle, MessageEndpoint, derive_traffic_keys,
    };
    let v = fixture();
    let keys = KeyHandle::new(derive_traffic_keys(&[0x11; 32], &[0x22; 32], 7).unwrap());
    // Public vector keys only. Exactly one sender owns each direction.
    let endpoint = MessageEndpoint::dangerously_from_shared_keys_without_nonce_ownership;
    let mut client = endpoint(keys.clone(), S2C, C2S);
    let mut server = endpoint(keys, C2S, S2C);
    let confirm = client.seal(1, 0, &decode(&v["confirm_plaintext"])).unwrap();
    let confirmed = server
        .seal(1, 0, &decode(&v["confirmed_plaintext"]))
        .unwrap();
    assert_eq!(confirm, decode(&v["confirm_frame"]));
    assert_eq!(confirmed, decode(&v["confirmed_frame"]));
    assert_eq!(
        client.open(&confirmed).unwrap().plaintext,
        decode(&v["confirmed_plaintext"])
    );
    assert_eq!(
        server.open(&confirm).unwrap().plaintext,
        decode(&v["confirm_plaintext"])
    );
}

#[test]
fn listener_close_revokes_reserved_connection() {
    future::block_on(async {
        let (a, b) = testing::pair(Default::default(), Default::default());
        let mut listener = b.listen(Default::default()).await.unwrap();
        let mut scan = a.scan(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let (x, y) = future::zip(
            a.connect(hint, auth(1, 2, "echo"), Default::default()),
            listener.accept(auth(2, 1, "echo"), Default::default()),
        )
        .await;
        let _x = x.unwrap();
        let mut y = y.unwrap();
        assert!(matches!(
            listener
                .accept(auth(2, 1, "echo"), Default::default())
                .await,
            Err(BleError::Admission)
        ));
        listener.close();
        assert_eq!(y.recv().await, Err(BleError::Cancelled));
    });
}

#[test]
fn delayed_native_completion_cannot_answer_another_request() {
    struct Capture(async_channel::Sender<backend::Command>);
    impl Backend for Capture {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            port.ready(Default::default())?;
            future::block_on(async {
                while let Some(command) = port.next().await {
                    self.0.send(command).await.map_err(|_| BleError::Closed)?;
                }
                Ok(())
            })
        }
    }
    future::block_on(async {
        let (tx, rx) = async_channel::bounded(1);
        let driver = Driver::start(Arc::new(Capture(tx)), Mode::Connect(Device([0; 16]))).unwrap();
        driver.capabilities().await.unwrap();
        assert!(future::poll_once(driver.read()).await.is_none());
        let old = rx.recv().await.unwrap();
        let (result, _) = future::zip(driver.read(), async {
            let current = rx.recv().await.unwrap();
            assert_ne!(old.id(), current.id());
            old.complete(Ok(vec![1]));
            current.complete(Ok(vec![2]));
        })
        .await;
        assert_eq!(result.unwrap(), [2]);
    });
}

#[test]
fn scan_reports_driver_failure_instead_of_empty_discovery() {
    struct Interrupted(async_channel::Receiver<()>);
    impl Backend for Interrupted {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            port.ready(BleCapabilities::default())?;
            self.0.recv_blocking().unwrap();
            Err(BleError::RadioUnavailable)
        }
    }
    future::block_on(async {
        let (interrupt, signal) = async_channel::bounded(1);
        let adapter = BleAdapter::new(Interrupted(signal));
        let mut scan = adapter.scan(Default::default()).await.unwrap();
        // Reproduce a watcher abort between successful startup and the first poll.
        interrupt.send(()).await.unwrap();
        while !scan.driver.failure.is_closed() {
            future::yield_now().await;
        }
        assert!(matches!(scan.next().await, Err(BleError::RadioUnavailable)));
    });
}

#[test]
fn abrupt_disconnect_is_not_an_authenticated_close() {
    future::block_on(async {
        let (central, mut peripheral) = connected(Default::default()).await;
        drop(central);
        assert_eq!(peripheral.recv().await, Err(BleError::Disconnected));
        assert_eq!(peripheral.recv().await, Err(BleError::Closed));
    });
}

#[test]
fn both_close_directions_and_simultaneous_close() {
    future::block_on(async {
        for limit in [20, 244] {
            let limits = Limits::new(247, limit, limit).unwrap();
            let (mut central, peripheral) = connected(limits).await;
            let (sent, received) = future::zip(peripheral.close(), central.recv()).await;
            sent.unwrap();
            assert_eq!(received, Err(BleError::Closed));
            let (central, peripheral) = connected(limits).await;
            let (left, right) = future::zip(central.close(), peripheral.close()).await;
            left.unwrap();
            right.unwrap();
        }
    });
}

#[test]
fn expired_scan_stops_even_if_the_deadline_task_has_not_run() {
    future::block_on(async {
        let adapter = BleAdapter::new(Trial(Default::default()));
        let mut scan = adapter.scan(Default::default()).await.unwrap();
        scan.window.expire_for_test();
        scan.window.stop();
        assert!(scan.driver.failure.is_closed());
    });
}

#[test]
fn connect_waits_for_native_scan_teardown() {
    struct Barrier {
        release: async_channel::Receiver<()>,
        stopping: async_channel::Sender<()>,
    }
    impl Backend for Barrier {
        fn run(&self, mode: Mode, port: backend::Port) -> Result<(), BleError> {
            match mode {
                Mode::Scan => {
                    port.ready(Default::default())?;
                    port.discovered(Device([1; 16]), -40);
                    future::block_on(port.stopped());
                    let _ = self.stopping.try_send(());
                    let _ = self.release.recv_blocking();
                    Ok(())
                }
                Mode::Connect(_) if !self.release.is_closed() => Err(BleError::Transport),
                _ => Err(BleError::Permission),
            }
        }
    }
    future::block_on(async {
        let (release, gate) = async_channel::bounded(1);
        let (stopping, stopped) = async_channel::bounded(1);
        let adapter = BleAdapter::new(Barrier {
            release: gate,
            stopping,
        });
        let mut scan = adapter.scan(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let mut connect =
            std::pin::pin!(adapter.connect(hint, auth(1, 2, "test"), Default::default()));
        assert!(future::poll_once(&mut connect).await.is_none());
        stopped.recv().await.unwrap();
        let early = future::or(async { Some(connect.as_mut().await) }, async {
            Delay::new(Duration::from_millis(50)).await;
            None
        })
        .await;
        release.close();
        assert!(early.is_none());
        assert!(matches!(connect.await, Err(BleError::Permission)));
    });
}

#[test]
fn driver_failure_retires_idle_native_jobs_and_rejects_late_requests() {
    struct Job(async_channel::Sender<backend::Port>);
    impl Backend for Job {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            port.ready(Default::default())?;
            self.0.try_send(port.clone()).unwrap();
            future::block_on(port.stopped());
            Ok(())
        }
    }
    future::block_on(async {
        let (send, rx) = async_channel::bounded(1);
        let driver = Driver::start(Arc::new(Job(send)), Mode::Scan).unwrap();
        driver.capabilities().await.unwrap();
        let port = rx.recv().await.unwrap();
        port.fail(BleError::Permission);
        assert!(future::poll_once(port.stopped()).await.is_some());
        port.fail(BleError::Transport);
        assert_eq!(driver.error(), BleError::Permission);
        assert_eq!(
            port.request(Device([0; 16]), backend::Operation::Read)
                .await,
            Err(BleError::Closed)
        );
        assert!(driver.requests.is_empty());
    });
}

#[test]
fn radio_failure_interrupts_an_outstanding_gatt_operation() {
    struct Held;
    impl Backend for Held {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            port.ready(Default::default())?;
            let command = future::block_on(port.next()).unwrap();
            port.fail(BleError::RadioUnavailable);
            // Model a completion already queued on a native dispatcher.
            command.complete(Ok(vec![1]));
            Ok(())
        }
    }
    future::block_on(async {
        let driver = Driver::start(Arc::new(Held), Mode::Connect(Device([1; 16]))).unwrap();
        driver.capabilities().await.unwrap();
        assert_eq!(driver.read().await, Err(BleError::RadioUnavailable));
    });
}

#[test]
fn dropping_idle_listener_keeps_admission_until_unpublished() {
    struct Unpublish(async_channel::Receiver<()>, async_channel::Sender<()>);
    impl Backend for Unpublish {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            port.ready(BleCapabilities {
                peer_isolation: Support::Available,
                ..Default::default()
            })?;
            future::block_on(port.stopped());
            let _ = self.1.try_send(());
            let _ = self.0.recv_blocking();
            Ok(())
        }
    }
    future::block_on(async {
        let (release, wait) = async_channel::bounded(1);
        let (stopping, stopped) = async_channel::bounded(1);
        let adapter = BleAdapter::new(Unpublish(wait, stopping));
        let listener = adapter.listen(Default::default()).await.unwrap();
        let retired = listener.pending.as_ref().unwrap().0.retired.clone();
        listener.close();
        stopped.recv().await.unwrap();
        let second = adapter.listen(Default::default()).await;
        release.close();
        assert!(matches!(second, Err(BleError::Admission)));
        let _ = retired.recv().await;
        adapter.listen(Default::default()).await.unwrap().close();
    });
}

#[test]
fn stopped_driver_never_submits_a_queued_write() {
    struct Queue(async_channel::Sender<backend::Port>);
    impl Backend for Queue {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            self.0.try_send(port.clone()).unwrap();
            future::block_on(port.stopped());
            Ok(())
        }
    }
    future::block_on(async {
        let (tx, rx) = async_channel::bounded(1);
        let driver = Driver::start(Arc::new(Queue(tx)), Mode::Connect(Device([1; 16]))).unwrap();
        let port = rx.recv().await.unwrap();
        assert!(future::poll_once(driver.write(vec![1])).await.is_none());
        drop(driver);
        assert!(port.next().await.is_none());
    });
}

#[test]
fn automatic_limits_intersect_both_peers_and_an_explicit_ceiling() {
    future::block_on(async {
        let limits = |up, down| Limits::new(247, up, down).unwrap();
        let legacy = Limits::default();
        let fast = limits(244, 244);
        for (client, server, ceiling, expected) in [
            (legacy, fast, None, legacy),
            (fast, legacy, None, legacy),
            (fast, fast, Some(legacy), legacy),
            (limits(182, 244), limits(244, 64), None, limits(182, 64)),
            (fast, fast, None, fast),
        ] {
            let (a, b) = testing::pair(client, server);
            let mut listener = b.listen(Default::default()).await.unwrap();
            let mut scan = a.scan(Default::default()).await.unwrap();
            let hint = scan.next().await.unwrap().unwrap();
            let config = ceiling
                .map(|cap| BleConfig::default().with_limits(cap))
                .unwrap_or_default();
            let (a, b) = future::zip(
                a.connect(hint, auth(1, 2, "mtu"), config),
                listener.accept(auth(2, 1, "mtu"), BleConfig::default()),
            )
            .await;
            let (mut a, mut b) = (a.unwrap(), b.unwrap());
            assert_eq!(a.stats().unwrap().limits, expected);
            assert_eq!(b.stats().unwrap().limits, expected);
            let payload = vec![7; a.max_payload_len()];
            a.send(&payload).await.unwrap();
            assert_eq!(b.recv().await.unwrap(), payload);
            b.send(&payload).await.unwrap();
            assert_eq!(a.recv().await.unwrap(), payload);
            let (tx, rx) = future::zip(a.close(), b.recv()).await;
            tx.unwrap();
            assert_eq!(rx, Err(BleError::Closed));
        }
    });
}

#[test]
fn observed_mtu_is_conservative_and_capped() {
    for (mtu, expected) in [
        (0, 20),
        (22, 20),
        (23, 20),
        (185, 182),
        (247, 244),
        (517, 244),
        (518, 20),
        (u16::MAX, 20),
    ] {
        let limits = Limits::from_att_mtu(mtu);
        assert_eq!((limits.up(), limits.down()), (expected, expected));
    }
    assert_eq!(Limits::single_value(usize::MAX), Limits::default());
}

#[test]
fn gatt_counts_distinguish_data_from_flow_control() {
    future::block_on(async {
        for (limit, fragments) in [(20, 373), (182, 24), (244, 18)] {
            let (mut a, mut b) = connected(Limits::single_value(limit)).await;
            assert!(b.gatt_stats().is_none());
            let before = a.gatt_stats().unwrap();
            assert_eq!(before.setup.count, 2);
            let msg = vec![42; 4057];
            a.send(&msg).await.unwrap();
            assert_eq!(b.recv().await.unwrap(), msg);
            b.send(&msg).await.unwrap();
            assert_eq!(a.recv().await.unwrap(), msg);
            let after = a.gatt_stats().unwrap();
            assert_eq!(
                after.data_writes.count - before.data_writes.count,
                fragments
            );
            assert_eq!(after.data_reads.count - before.data_reads.count, fragments);
            assert_eq!(
                after.advance_writes.count - before.advance_writes.count,
                fragments
            );
            assert!(after.empty_reads.count > before.empty_reads.count);
            assert!(after.data_reads.mean().unwrap() <= after.data_reads.max);
        }
    });
    let mut m = GattStats::default();
    assert_eq!(m.busy_reads.mean(), None);
    for ms in [4, 8] {
        m.record(
            &backend::Operation::Read,
            &[profile::BUSY],
            Duration::from_millis(ms),
        );
    }
    assert_eq!(m.busy_reads.count, 2);
    assert_eq!(m.busy_reads.mean(), Some(Duration::from_millis(6)));
    assert_eq!(m.busy_reads.max, Duration::from_millis(8));
    assert_eq!(m.empty_reads.count, 0);
}

#[test]
fn only_the_reserved_peers_mtu_can_end_a_link() {
    struct VariableMtu(std::sync::mpsc::Sender<()>);
    impl Backend for VariableMtu {
        fn run(&self, _: Mode, port: backend::Port) -> Result<(), BleError> {
            use backend::Operation::*;
            port.ready(BleCapabilities {
                peer_isolation: Support::Available,
                limits: Limits::MAXIMUM,
                ..Default::default()
            })?;
            future::block_on(async {
                let owner = Device([3; 16]);
                let other = Device([8; 16]);
                let offer = Setup {
                    id: 7,
                    limits: Limits::MAXIMUM,
                };
                let initial = Limits::new(185, 64, 182).unwrap();
                port.request_with_limits(owner, Write(offer.encode(false)), initial)
                    .await?;
                let expected = offer.select(initial).encode(true);
                assert_eq!(
                    port.request_with_limits(owner, Read, Limits::MAXIMUM)
                        .await?,
                    expected
                );
                assert_eq!(
                    port.request_with_limits(other, Read, Limits::default())
                        .await,
                    Err(BleError::PeerIsolation)
                );
                assert_eq!(
                    port.request_with_limits(owner, Read, initial).await?,
                    expected
                );
                let smaller = Limits::new(185, 64, 181).unwrap();
                assert_eq!(
                    port.request_with_limits(owner, Read, smaller).await,
                    Err(BleError::UnsupportedProfile)
                );
                assert!(future::poll_once(port.stopped()).await.is_some());
                self.0.send(()).unwrap();
                Ok(())
            })
        }
    }
    future::block_on(async {
        let (done, completed) = std::sync::mpsc::channel();
        let adapter = BleAdapter::new(VariableMtu(done));
        let mut listener = adapter.listen(Default::default()).await.unwrap();
        assert!(matches!(
            listener.accept(auth(2, 1, "mtu"), Default::default()).await,
            Err(BleError::UnsupportedProfile)
        ));
        completed.recv_timeout(Duration::from_secs(2)).unwrap();
    });
}
