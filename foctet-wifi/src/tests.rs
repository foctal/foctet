use super::*;
use foctet_core::{IdentityKeyPair, PeerIdentity};
use future::{block_on, poll_once, zip};
#[test]
fn throughput_requires_a_nonzero_measurement_interval() {
    let measurement = bulk::Measurement {
        verified_bytes: 125_000,
        elapsed: Duration::ZERO,
    };
    assert_eq!(measurement.mbps(), None);
    assert_eq!(
        bulk::Measurement {
            elapsed: Duration::from_secs(1),
            ..measurement
        }
        .mbps(),
        Some(1.0)
    );
}

const METHOD: HostMethod = HostMethod::AndroidLohs;
fn key(i: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_key_bytes([i; 32])
}
fn peer(i: u8) -> AuthenticatedPeer {
    AuthenticatedPeer::new(key(i).public_key())
}
fn auth(i: u8, j: u8) -> PinnedWifiAuth {
    let mut a = PinnedWifiAuth::new(
        key(i),
        PeerIdentity::new(key(j).public_key()),
        bulk::PROTOCOL,
    )
    .unwrap();
    a.thresholds.max_frames = 4;
    a
}
async fn invite(a: &WifiAdapter) -> (WifiListener, JoinOffer) {
    let mut host = a.host(HostConfig::new(METHOD), auth(1, 2)).await.unwrap();
    let r = Request::new(&auth(2, 1), peer(1), &[METHOD]).unwrap();
    let b = host.take_offer(peer(2), &r.encode()).unwrap();
    assert!(host.take_offer(peer(2), &r.encode()).is_err());
    (host, r.import(peer(1), &b).unwrap())
}
async fn open(a: WifiAdapter, b: WifiAdapter) -> (WifiChannel, WifiChannel) {
    let (l, o) = invite(&a).await;
    let receipt = o.receipt();
    let (x, y) = zip(
        l.accept(peer(2), &receipt),
        b.join(
            o,
            JoinConfig {
                max_payload: 4096,
                ..Default::default()
            },
            auth(2, 1),
        ),
    )
    .await;
    (x.unwrap(), y.unwrap())
}
#[test]
fn reject_misplaced_or_invalid_ubuntu_channel() {
    for (method, band, channel) in [
        (HostMethod::AndroidLohs, BandRequest::Prefer5GHz, 44),
        (HostMethod::UbuntuAp, BandRequest::SystemDefault, 44),
        (HostMethod::UbuntuAp, BandRequest::Prefer5GHz, 0),
        (HostMethod::UbuntuAp, BandRequest::Prefer5GHz, 43),
        (HostMethod::UbuntuAp, BandRequest::Prefer5GHz, 156),
    ] {
        let mut config = HostConfig::new(method);
        config.link.band = band;
        config.ubuntu_5ghz_channel = Some(channel);
        assert_eq!(
            block_on(testing::loopback().host(config, auth(1, 2))).err(),
            Some(WifiError::Malformed)
        );
    }
}

#[test]
fn loopback_rekey_and_bulk() {
    block_on(async {
        let (mut a, mut b) = open(testing::loopback(), testing::loopback()).await;
        assert_eq!(a.send(&[1; 4097]).await, Err(WifiError::TooLarge));
        for n in [0, 1, 4095, 4096, 4097, 1048576] {
            let input = vec![33; n];
            let mut out = vec![];
            let (x, y) = zip(
                bulk::send(&mut a, &mut input.as_slice(), n as u64),
                bulk::receive(&mut b, &mut out, n as u64),
            )
            .await;
            assert_eq!(x.unwrap().verified_bytes, y.unwrap().verified_bytes);
            assert_eq!(out, input);
            std::mem::swap(&mut a, &mut b);
        }
        assert_eq!(zip(a.close(), b.close()).await, (Ok(()), Ok(())));
    })
}
#[test]
fn cancellation_and_oversize() {
    block_on(async {
        let (a, b, c) = testing::controlled(1, 65536);
        let (mut a, mut b) = open(a, b).await;
        a.send(&[0; 4096]).await.unwrap();
        assert_eq!(b.recv().await.unwrap().len(), 4096);
        c.hold_writes(false, true);
        assert!(poll_once(a.send(b"lost")).await.is_none());
        assert!(c.port(false).is_none());
        assert_eq!(a.send(b"x").await, Err(WifiError::Closed));
    })
}
#[test]
fn quota_and_truncation() {
    block_on(async {
        let (a, b) = testing::pair();
        let (mut a, mut b) = open(a, b).await;
        let (x, y) = zip(
            bulk::send(&mut a, &mut &[][..], 2),
            bulk::receive(&mut b, &mut vec![], 1),
        )
        .await;
        assert_eq!(x.unwrap_err(), WifiError::Quota);
        assert_eq!(a.stats().terminal, None);
        assert_eq!(b.stats().terminal, None);
        assert_eq!(y.unwrap_err(), WifiError::Quota);
        let (x, y) = zip(
            bulk::send(&mut a, &mut &[][..], 2),
            bulk::receive(&mut b, &mut vec![], 2),
        )
        .await;
        assert_eq!(x.unwrap_err(), WifiError::UnexpectedEof);
        assert_eq!(a.stats().terminal, Some(WifiError::UnexpectedEof));
        assert!(y.is_err());
    })
}
#[test]
fn wrong_identity_and_attempt() {
    block_on(async {
        let (a, b) = testing::pair();
        let (l, mut o) = invite(&a).await;
        let receipt = o.receipt();
        o.context.attempt[0] ^= 1;
        let (x, y) = zip(
            l.accept(peer(2), &receipt),
            b.join(o, Default::default(), auth(2, 1)),
        )
        .await;
        assert!(x.is_err() && y.is_err());
        let (_, o) = invite(&a).await;
        assert_eq!(
            b.join(o, Default::default(), auth(3, 1)).await.err(),
            Some(WifiError::Authentication)
        );
        assert!(Request::new(&auth(1, 2), peer(3), &[METHOD]).is_err());
    })
}
#[cfg(feature = "ble")]
#[test]
fn pinned_handoff() {
    block_on(async {
        let (central, peripheral) =
            foctet_ble::testing::pair(Default::default(), Default::default());
        let pins = |i, j| {
            ble::pinned(
                key(i),
                PeerIdentity::new(key(j).public_key()),
                bulk::PROTOCOL,
            )
            .unwrap()
        };
        let (ca, wc) = pins(2, 1);
        let (pa, wp) = pins(1, 2);
        let mut listener = peripheral.listen(Default::default()).await.unwrap();
        let mut scan = central.scan(Default::default()).await.unwrap();
        let hint = scan.next().await.unwrap().unwrap();
        let (x, y) = zip(
            central.connect(hint, ca, Default::default()),
            listener.accept(pa, Default::default()),
        )
        .await;
        let (mut x, mut y) = (x.unwrap(), y.unwrap());
        assert!(ble::request(&mut x, &auth(3, 1), &[METHOD]).await.is_err());
        let (a, b) = testing::pair();
        let host = a.host(HostConfig::new(METHOD), wp).await.unwrap();
        let (o, h) = zip(
            ble::request(&mut x, &wc, &[METHOD]),
            ble::provide(&mut y, host),
        )
        .await;
        drop((x, y, listener, scan));
        let (c, d) = zip(
            b.join(o.unwrap(), Default::default(), wc),
            h.unwrap().accept(),
        )
        .await;
        let (mut c, mut d) = (c.unwrap(), d.unwrap());
        c.send(b"ok").await.unwrap();
        assert_eq!(d.recv().await.unwrap(), b"ok");
    })
}

#[test]
fn wire_vectors_and_truncation() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/wifi-v1.json")).unwrap();
    let hex = |s: &str| {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect::<Vec<_>>()
    };
    let bytes = |name: &str| hex(v[name].as_str().unwrap());
    let request = bytes("request");
    let id = profile::request(&request, "echo/1", METHOD).unwrap();
    assert_eq!(
        profile::reject(&bytes("reject"), id),
        Ok(WifiError::UserDeclined)
    );
    let offer = bytes("offer");
    let (ctx, app, life, link) = profile::parse_offer(&offer).unwrap();
    assert_eq!(ctx.request, id);
    assert_eq!(profile::offer(ctx, app, life, &link).as_slice(), offer);
    assert_eq!(ctx.receipt().as_slice(), bytes("receipt"));
    for i in 0..offer.len() {
        assert!(profile::parse_offer(&offer[..i]).is_err())
    }
    for i in 0..request.len() {
        assert!(profile::request(&request[..i], app, METHOD).is_err())
    }
    for b in v["invalid_offers"].as_array().unwrap() {
        assert!(profile::parse_offer(&hex(b.as_str().unwrap())).is_err())
    }
    for (i, value) in [
        (45, 0),
        (45, 6),
        (47, 121),
        (48, 2),
        (49, 255),
        (54, 7),
        (63, 3),
        (64, 224),
    ] {
        let mut altered = offer.clone();
        altered[i] = value;
        assert!(profile::parse_offer(&altered).is_err(), "{i}");
    }
    for name in ["hello", "ready", "close", "closed", "data"] {
        let mut b = bytes(name);
        assert_eq!(profile::decode(&b).unwrap().encode().unwrap(), b);
        if name != "data" {
            for i in 0..b.len() {
                assert!(profile::decode(&b[..i]).is_err())
            }
            b.push(0);
            assert!(profile::decode(&b).is_err());
        }
    }
    for name in ["begin", "accept", "chunk", "end", "complete", "quota"] {
        let mut b = bytes(name);
        assert_eq!(bulk::parse(&b).unwrap(), b[0]);
        for i in 0..b.len() {
            assert!(bulk::parse(&b[..i]).is_err())
        }
        if name != "chunk" {
            b.push(0);
            assert!(bulk::parse(&b).is_err())
        }
    }
    for cross in [b"\x01FNAN\x01".as_slice(), b"FBLE\x01"] {
        assert!(profile::decode(cross).is_err());
        assert!(profile::parse_offer(cross).is_err())
    }
}

#[test]
fn expiry_late_events_and_cancellation() {
    block_on(async {
        let (a, b, control) = testing::controlled(64, 65536);
        let (l, mut o) = invite(&a).await;
        let stale = control.port(false).unwrap();
        o.deadline = Instant::now();
        assert_eq!(
            b.join(o, Default::default(), auth(2, 1)).await.err(),
            Some(WifiError::Expired)
        );
        assert!(control.port(true).is_none());
        drop(l);
        let (l, o) = invite(&a).await;
        stale.fail(WifiError::Permission);
        stale.tcp_ready();
        let receipt = o.receipt();
        assert!(poll_once(l.accept(peer(2), &receipt)).await.is_none());
        assert!(control.port(false).is_none());
        let (mut a, mut b) = open(a, b).await;
        assert!(poll_once(a.recv()).await.is_none());
        assert_eq!(a.recv().await, Err(WifiError::Closed));
        assert!(b.recv().await.is_err());
    })
}
#[test]
fn stalled_join_releases_station_at_expiry() {
    block_on(async {
        let (host, station, control) = testing::controlled(64, 65536);
        let (listener, mut offer) = invite(&host).await;
        drop(listener);
        offer.deadline = Instant::now() + Duration::from_millis(200);
        let mut joining = Box::pin(station.join(offer, Default::default(), auth(2, 1)));
        assert!(poll_once(joining.as_mut()).await.is_none());
        assert!(control.port(true).is_some());

        // Keep the future alive without polling it while the invitation expires.
        let limit = Instant::now() + Duration::from_secs(3);
        while control.port(true).is_some() && Instant::now() < limit {
            Delay::new(Duration::from_millis(10)).await;
        }
        assert!(control.port(true).is_none());
        assert_eq!(joining.await.err(), Some(WifiError::Expired));
    })
}
#[test]
fn malformed_frame_retires_channel() {
    block_on(async {
        let (a, b, c) = testing::controlled(65536, 65536);
        let (mut a, mut b) = open(a, b).await;
        c.inject(true, &[0; 64]);
        assert!(b.recv().await.is_err());
        assert_eq!(b.recv().await, Err(WifiError::Closed));
        assert!(a.recv().await.is_err());
    })
}

#[test]
fn reject_authenticated_data_on_the_wrong_stream_or_with_flags() {
    block_on(async {
        for (stream, flags) in [(2, 0), (1, foctet_core::frame::flags::ACK_REQUIRED)] {
            let (a, b) = testing::pair();
            let (mut x, mut y) = open(a, b).await;
            let mut sender = x
                .wire
                .take()
                .unwrap()
                .into_core_channel()
                .with_app_stream_id(stream)
                .with_app_flags(flags);
            sender.send_data(&[3, 42]).await.unwrap();
            assert_eq!(y.recv().await, Err(WifiError::Malformed));
            assert_eq!(y.recv().await, Err(WifiError::Closed));
        }
    })
}

#[test]
fn reject_duplicate_application_tlvs() {
    block_on(async {
        let (a, b) = testing::pair();
        let (mut x, mut y) = open(a, b).await;
        let tlv = foctet_core::Tlv::application_data(&[3]).unwrap();
        x.wire
            .as_mut()
            .unwrap()
            .core_channel_mut()
            .send_tlvs(&[tlv.clone(), tlv])
            .await
            .unwrap();
        assert_eq!(y.recv().await, Err(WifiError::Malformed));
        assert_eq!(y.recv().await, Err(WifiError::Closed));
    })
}

#[test]
fn strict_band_and_cancelled_lease() {
    block_on(async {
        let (a, _, control) = testing::controlled(64, 65536);
        let mut cfg = HostConfig::new(METHOD);
        cfg.link.band = BandRequest::Require5GHz;
        assert_eq!(
            a.host(cfg, auth(1, 2)).await.err(),
            Some(WifiError::PathUnverifiable)
        );
        assert!(control.port(false).is_none());
        for _ in 0..10 {
            let (listener, _) = invite(&a).await;
            assert_eq!(
                a.host(HostConfig::new(METHOD), auth(1, 2)).await.err(),
                Some(WifiError::Busy)
            );
            listener.close().await.unwrap();
            assert!(control.port(false).is_none());
        }
    })
}

#[test]
fn provisioning_cannot_substitute_for_the_wifi_pin() {
    block_on(async {
        let (a, b, control) = testing::controlled(97, 65536);
        let mut l = a.host(HostConfig::new(METHOD), auth(1, 3)).await.unwrap();
        let r = Request::new(&auth(2, 1), peer(1), &[METHOD]).unwrap();
        assert_eq!(
            l.take_offer(peer(2), &r.encode()).err(),
            Some(WifiError::Authentication)
        );
        // The trusted provisioner claims device 3 received the invitation,
        // but the actual TCP connection comes from device 2.
        let bytes = l.take_offer(peer(3), &r.encode()).unwrap();
        let offer = r.import(peer(1), &bytes).unwrap();
        let receipt = offer.receipt();
        let (host, station) = zip(
            l.accept(peer(3), &receipt),
            b.join(offer, Default::default(), auth(2, 1)),
        )
        .await;
        assert_eq!(host.err(), Some(WifiError::Authentication));
        assert!(station.is_err());
        assert!(control.port(false).is_none() && control.port(true).is_none());
    })
}

#[test]
fn verification_requires_complete_and_a_working_sink() {
    use futures_lite::io;
    block_on(async {
        let (a, b) = testing::pair();
        let (mut x, mut y) = open(a, b).await;
        let (sent, received) = zip(
            bulk::send(&mut x, &mut io::repeat(42), 1 << 20),
            bulk::receive(&mut y, &mut io::Cursor::new(&mut [0u8; 4][..]), 1 << 20),
        )
        .await;
        assert_eq!(received.unwrap_err(), WifiError::Io);
        assert_eq!(y.stats().terminal, Some(WifiError::Io));
        assert!(sent.is_err());
        assert_eq!(y.recv().await, Err(WifiError::Closed));

        let (a, b) = testing::pair();
        let (mut x, mut y) = open(a, b).await;
        let (sent, ()) = zip(bulk::send(&mut x, &mut io::repeat(42), 1), async move {
            let begin = y.recv().await.unwrap();
            let mut accept = begin[..17].to_vec();
            accept[0] = 2;
            y.send(&accept).await.unwrap();
            assert_eq!(y.recv().await.unwrap(), [3, 42]);
            assert_eq!(y.recv().await.unwrap()[0], 4);
            drop(y);
        })
        .await;
        assert!(sent.is_err());
        assert_eq!(x.recv().await, Err(WifiError::Closed));
    })
}

#[test]
fn cancelled_sink_and_progress_accounting() {
    use futures_lite::io;
    block_on(async {
        let (a, b) = testing::pair();
        let (mut a, mut b) = open(a, b).await;
        let mut sent = Vec::new();
        let mut received = Vec::new();
        let size = 8191;
        let (x, y) = zip(
            bulk::send_with_progress(&mut a, &mut io::repeat(33), size, |n| sent.push(n)),
            bulk::receive_with_progress(&mut b, &mut io::sink(), size, |n| received.push(n)),
        )
        .await;
        assert_eq!(x.unwrap().verified_bytes, size);
        assert_eq!(y.unwrap().verified_bytes, size);
        assert_eq!(sent, [4095, 8190, 8191]);
        assert_eq!(sent, received);

        // A stalled sink must prevent both COMPLETE and unbounded input.
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        struct Stalled(async_channel::Sender<()>);
        impl io::AsyncWrite for Stalled {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                let _ = self.0.try_send(());
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                unreachable!()
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                unreachable!()
            }
        }
        let (tx, rx) = async_channel::bounded(1);
        let mut sink = Stalled(tx);
        let (result, ()) = zip(
            async {
                let result = bulk::send(&mut a, &mut io::repeat(33), 1 << 28).await;
                assert!(a.send(b"reuse").await.is_err());
                result
            },
            async {
                let mut pending = Box::pin(bulk::receive(&mut b, &mut sink, 1 << 28));
                future::or(
                    async {
                        let _ = rx.recv().await;
                    },
                    async {
                        let _ = pending.as_mut().await;
                        panic!("a pending sink must never finish");
                    },
                )
                .await;
                drop(pending);
                assert_eq!(b.stats().terminal, Some(WifiError::Cancelled));
                assert_eq!(b.recv().await, Err(WifiError::Closed));
                assert_eq!(
                    bulk::receive(&mut b, &mut io::sink(), 1).await.err(),
                    Some(WifiError::Closed)
                );
                assert_eq!(b.stats().terminal, Some(WifiError::Cancelled));
            },
        )
        .await;
        assert!(result.is_err());
    })
}

#[test]
fn failed_close_waits_for_radio_release_and_preserves_the_cause() {
    block_on(async {
        let (host, guest, control) = testing::controlled(512, 4096);
        let (a, b) = open(host, guest).await;
        let released = control.delay_teardown(false);
        drop(b);
        let mut close = Box::pin(a.close());
        assert!(poll_once(close.as_mut()).await.is_none());
        released.try_send(Err(WifiError::Cleanup)).unwrap();
        assert_eq!(close.await, Err(WifiError::NetworkLost));
    });
}

#[test]
fn cancelled_receive_can_still_await_radio_release() {
    block_on(async {
        let (host, guest, control) = testing::controlled(512, 4096);
        let (mut a, _b) = open(host, guest).await;
        let released = control.delay_teardown(false);
        assert!(poll_once(a.recv()).await.is_none());
        let mut close = Box::pin(a.close());
        assert!(poll_once(close.as_mut()).await.is_none());
        released.try_send(Ok(())).unwrap();
        assert_eq!(close.await, Err(WifiError::Closed));
    });
}

#[test]
fn late_success_and_teardown_error() {
    use backend::{Port, Session};
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    #[derive(Default, Clone)]
    struct Fake {
        latest: Arc<Mutex<Option<Port>>>,
        stops: Arc<AtomicUsize>,
    }
    impl Session for Fake {
        fn stop(&self) -> Result<()> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Err(WifiError::Cleanup)
        }
        fn read(&self, _: u64) -> Result<()> {
            unreachable!()
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<()> {
            unreachable!()
        }
    }
    impl Backend for Fake {
        fn start(&self, _: Mode, port: Port) -> Result<Box<dyn Session>> {
            self.latest.lock().unwrap().replace(port);
            Ok(Box::new(self.clone()))
        }
    }
    let bound = |p: &Port| {
        p.bound(
            backend::Link {
                ssid: Zeroizing::new("test".into()),
                password: Zeroizing::new("test-only".into()),
                endpoint: backend::Endpoint::Address([10, 0, 0, 1].into(), 12345),
            },
            None,
        )
    };
    block_on(async {
        let radio = Fake::default();
        let a = WifiAdapter::new(radio.clone());
        let cfg = HostConfig::new(METHOD);
        assert!(poll_once(a.host(cfg, auth(1, 2))).await.is_none());
        assert_eq!(radio.stops.load(Ordering::SeqCst), 1);
        let old = radio.latest.lock().unwrap().clone().unwrap();
        let mut preparing = Box::pin(a.host(cfg, auth(1, 2)));
        assert!(poll_once(preparing.as_mut()).await.is_none());
        let current = radio.latest.lock().unwrap().clone().unwrap();
        assert_ne!(old.generation(), current.generation());
        bound(&old);
        old.fail(WifiError::Permission);
        assert!(poll_once(preparing.as_mut()).await.is_none());
        bound(&current);
        let listener = preparing.await.unwrap();
        assert_eq!(listener.close().await, Err(WifiError::Cleanup));
        assert_eq!(radio.stops.load(Ordering::SeqCst), 2);
    })
}
