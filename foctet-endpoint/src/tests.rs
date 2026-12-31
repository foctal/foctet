use super::*;
fn builder() -> EndpointBuilder {
    Endpoint::builder()
        .identity(IdentityKeyPair::try_generate().unwrap())
        .namespace([42; 16])
        .source("127.0.0.1".parse().unwrap())
}
fn addr(b: &Endpoint, l: &ReceiveLease) -> EndpointAddr {
    EndpointAddr::from(b.id())
        .with_hint(EndpointHint::Bootstrap {
            address: l.addresses()[0],
            expires: now().unwrap() + 120,
            source: Provenance::Manual,
        })
        .unwrap()
}
async fn connect(
    a: &Endpoint,
    b: &Endpoint,
    l: &ReceiveLease,
) -> Result<(DirectConnection, DirectConnection)> {
    timeout(seconds(4), async {
        tokio::try_join!(a.connect(addr(b, l)), async {
            b.accept().await?.approve().await
        })
    })
    .await?
}
#[tokio::test]
async fn mutual_records_and_revoke() -> Result<()> {
    let a = builder().bind().await?;
    let b = builder().allow_peer(a.id()).bind().await?;
    let l = b.listen().await?;
    let (mut x, mut y) = connect(&a, &b, &l).await?;
    assert_eq!((x.peer_id(), y.peer_id()), (b.id(), a.id()));
    assert_eq!(x.transcript(), y.transcript());
    assert!(matches!(a.connect(addr(&b, &l)).await, Err(Error::Busy)));
    x.send_record(b"hello").await?;
    assert_eq!(y.recv_record(5).await?, b"hello");
    let old = x.metadata().exchange;
    assert!(matches!(
        a.reconnect(&x, b.id(), ConnectOptions::default()).await,
        Err(Error::Busy)
    ));
    a.network_changed().await?;
    assert!(x.is_closed());
    assert!(y.recv_record(1).await.is_err());
    y.closed().await;
    assert!(matches!(
        a.reconnect(&x, a.id(), ConnectOptions::default()).await,
        Err(Error::PolicyDenied)
    ));
    let (mut x, _y) = tokio::try_join!(
        a.reconnect(&x, addr(&b, &l), ConnectOptions::default()),
        async { b.accept().await?.approve().await }
    )?;
    assert_ne!(old, x.metadata().exchange);
    a.revoke(b.id()).await?;
    assert!(x.send_record(b"no").await.is_err());
    assert!(matches!(a.connect(b.id()).await, Err(Error::Revoked)));
    a.close().await;
    b.close().await;
    b.close().await;
    Ok(())
}
#[tokio::test]
async fn guest_and_private() -> Result<()> {
    let a = builder().guest()?.bind().await?;
    let (b, card) = builder().invite().await?;
    let l = b.listen().await?;
    let (tx, rx) = oneshot::channel();
    let opts = ConnectOptions::default().guest(card, move |c| async move { tx.send(c).is_ok() });
    let (x, y) = tokio::try_join!(a.connect_with(addr(&b, &l), opts), async {
        let i = b.accept().await?;
        assert_eq!(Some(rx.await.unwrap()), i.comparison());
        i.approve().await
    })?;
    assert_eq!(x.transcript(), y.transcript());
    assert!(matches!(
        a.reconnect(&x, b.id(), ConnectOptions::default()).await,
        Err(Error::PolicyDenied)
    ));
    drop((x, y));
    l.close().await?;
    let a = builder().bind().await?;
    let b = builder().allow_private(a.id(), [9; 32])?.bind().await?;
    let l = b.listen().await?;
    assert!(a.connect(addr(&b, &l)).await.is_err());
    let (mut x, mut y) = tokio::try_join!(
        a.connect_with(addr(&b, &l), ConnectOptions::default().private([9; 32])?),
        async { b.accept().await?.approve().await }
    )?;
    x.send_record(b"too big").await?;
    assert!(y.recv_record(3).await.is_err());
    assert!(y.is_closed());
    Ok(())
}
#[tokio::test]
async fn cancellation_and_denial() -> Result<()> {
    let a = builder().bind().await?;
    let b = builder().allow_peer(a.id()).bind().await?;
    let l = b.listen().await?;
    let (r, _) = tokio::join!(a.connect(addr(&b, &l)), async {
        b.accept().await.unwrap().reject()
    });
    assert!(r.is_err());
    let mut dial = Box::pin(a.connect(addr(&b, &l)));
    let pending = tokio::select! {p=b.accept()=>p?,_= &mut dial=>panic!("unexpected completion")};
    drop(dial);
    timeout(seconds(1), async {
        while !pending.decision.is_closed() {
            tokio::task::yield_now().await
        }
    })
    .await?;
    assert!(pending.approve().await.is_err());
    let (mut x, _y) = connect(&a, &b, &l).await?;
    assert!(
        timeout(Duration::from_millis(20), x.recv_record(128))
            .await
            .is_err()
    );
    timeout(seconds(1), x.closed()).await?;
    l.close().await?;
    Ok(())
}

#[cfg(feature = "internet")]
mod service {
    use super::*;
    use foctet_discovery::{
        Admission, PATH, Registration, Reservation, Role, SUBPROTOCOL, ServicePin,
    };
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio_rustls::{TlsAcceptor, server::TlsStream};
    use tokio_tungstenite::{
        WebSocketStream, accept_hdr_async,
        tungstenite::{
            Message,
            handshake::server::{Request, Response},
        },
    };
    type Ws = WebSocketStream<TlsStream<TcpStream>>;
    const HOST: &str = "service.example.invalid";
    async fn read(s: &mut Ws) -> Record {
        let Message::Binary(b) = s.next().await.unwrap().unwrap() else {
            panic!("expected binary")
        };
        Record::decode(&b).unwrap()
    }
    async fn send(s: &mut Ws, r: Record) {
        s.send(Message::Binary(r.encode().unwrap().into()))
            .await
            .unwrap()
    }
    async fn login(
        listener: &TcpListener,
        tls: &TlsAcceptor,
        k: &IdentityKeyPair,
        room: Room,
        role: Role,
    ) -> (Ws, Id) {
        let socket = tls
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        #[allow(clippy::result_large_err)]
        let mut s = accept_hdr_async(socket, |req: &Request, mut resp: Response| {
            assert_eq!(req.uri().path(), PATH);
            assert_eq!(
                req.headers()["foctet-room"],
                data_encoding::HEXLOWER.encode(&room.digest())
            );
            assert_eq!(req.headers()["sec-websocket-protocol"], SUBPROTOCOL);
            resp.headers_mut()
                .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
            Ok(resp)
        })
        .await
        .unwrap();
        let q = random().unwrap();
        let (mut admission, r) =
            Admission::issue(k, room.digest(), q, random().unwrap(), now().unwrap()).unwrap();
        send(&mut s, r).await;
        let login = read(&mut s).await;
        assert_eq!(
            admission
                .admit(
                    q,
                    &login,
                    room.profile,
                    room.namespace,
                    room.mode,
                    now().unwrap()
                )
                .unwrap()
                .1,
            role
        );
        (s, q)
    }
    async fn run(carrier: Carrier) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
        let root = cert.cert.der().clone();
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![root.clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(tls));
        let k = IdentityKeyPair::try_generate()?;
        let profile = DiscoveryProfile::new(
            [17; 16],
            [42; 16],
            1,
            HOST,
            addr.port(),
            ServicePin {
                key: k.endpoint_id(),
                from: 0,
                until: u64::MAX,
            },
        )?;
        let build = || {
            let mut b = builder()
                .discovery(Discovery::self_hosted(profile.clone()))
                .service_address(addr)
                .carriers(&[carrier])
                .unwrap();
            b.internet.root = Some(root.clone());
            b
        };
        let a = build().bind().await?;
        let b = build()
            .allow_peer(a.id())
            .remote_presence(true)
            .bind()
            .await?;
        let (aid, bid) = (a.id(), b.id());
        let room = Credentials::default().room(profile.id(), profile.namespace(), bid, now()?)?;
        let server = tokio::spawn(async move {
            let (mut b, qb) = login(&listener, &tls, &k, room, Role::Receiver).await;
            let reg = Registration::grant(qb, [1; 16], now().unwrap()).unwrap();
            send(&mut b, reg.record()).await;
            let (mut a, qa) = login(&listener, &tls, &k, room, Role::Requester).await;
            let mut attempt =
                Reservation::reserve(&reg, qa, [2; 16], aid, bid, now().unwrap()).unwrap();
            send(&mut b, attempt.pending()).await;
            send(&mut a, attempt.pending()).await;
            let start = attempt
                .permit(&reg, qb, &read(&mut b).await, now().unwrap())
                .unwrap();
            send(&mut b, start.clone()).await;
            send(&mut a, start).await;
            for n in 1..=6 {
                let (from, to, q, dest) = if n % 2 == 1 {
                    (&mut a, &mut b, qa, qb)
                } else {
                    (&mut b, &mut a, qb, qa)
                };
                let r = read(from).await;
                assert_eq!(
                    attempt
                        .forward(&reg, q, &r, room.mode, now().unwrap())
                        .unwrap(),
                    dest
                );
                assert!(
                    attempt
                        .forward(&reg, q, &r, room.mode, now().unwrap())
                        .is_err()
                );
                send(to, r).await;
            }
            assert!(attempt.complete());
            // Drop the entire service before the first application record.
        });
        let _lease = b.listen().await?;
        let (mut x, mut y) =
            tokio::try_join!(a.connect(bid), async { b.accept().await?.approve().await })?;
        server.await.unwrap();
        assert_eq!(x.metadata().carrier, carrier);
        assert_eq!(x.transcript(), y.transcript());
        x.send_record(b"direct after service shutdown").await?;
        assert_eq!(y.recv_record(128).await?, b"direct after service shutdown");
        y.send_record(b"receipt").await?;
        assert_eq!(x.recv_record(7).await?, b"receipt");
        a.set_scope(Scope::LocalOnly).await?;
        assert!(x.is_closed());
        b.close().await;
        Ok(())
    }
    #[tokio::test]
    async fn remote_tcp() -> Result<()> {
        timeout(seconds(15), run(Carrier::Tcp)).await?
    }
    #[tokio::test]
    async fn remote_punch() -> Result<()> {
        timeout(seconds(20), run(Carrier::Punch)).await?
    }
    #[cfg(feature = "ice-quion")]
    #[tokio::test]
    async fn remote_ice() -> Result<()> {
        timeout(seconds(25), run(Carrier::Ice)).await?
    }
}

#[tokio::test]
async fn simultaneous_dial_prefers_lower_requester() -> Result<()> {
    let mut low = IdentityKeyPair::try_generate()?;
    let mut high = IdentityKeyPair::try_generate()?;
    if low.endpoint_id() > high.endpoint_id() {
        std::mem::swap(&mut low, &mut high)
    }
    let a = builder()
        .allow_peer(high.endpoint_id())
        .identity(low)
        .bind()
        .await?;
    let b = builder().allow_peer(a.id()).identity(high).bind().await?;
    let la = a.listen().await?;
    let lb = b.listen().await?;
    let (send, other, receive) = timeout(seconds(5), async {
        tokio::join!(a.connect(addr(&b, &lb)), b.connect(addr(&a, &la)), async {
            b.accept().await?.approve().await
        })
    })
    .await?;
    let (x, y) = (send?, receive?);
    assert!(other.is_err());
    assert_eq!(x.transcript(), y.transcript());
    assert!(matches!(b.connect(addr(&a, &la)).await, Err(Error::Busy)));
    Ok(())
}

#[tokio::test]
async fn scope_and_candidate_policy() -> Result<()> {
    let deny = NetworkPolicy {
        destination: Arc::new(|_| false),
        ..Default::default()
    };
    let a = builder().network_policy(deny).bind().await?;
    let b = builder().allow_peer(a.id()).bind().await?;
    let l = b.listen().await?;
    assert!(matches!(
        a.connect(addr(&b, &l)).await,
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        a.connect_with(
            b.id(),
            ConnectOptions::default().scope(Scope::InternetDirect)
        )
        .await,
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(a.connect(a.id()).await, Err(Error::PolicyDenied)));
    assert!(matches!(a.listen().await, Err(Error::PolicyDenied)));
    assert!(matches!(
        Discovery::official(),
        Err(Error::ProfileUnavailable)
    ));
    assert!(matches!(b.listen().await, Err(Error::Busy)));
    l.close().await?;
    let _second = b.listen().await?;
    assert!(matches!(
        builder()
            .network_policy(NetworkPolicy {
                disclose: Arc::new(|_| false),
                ..Default::default()
            })
            .allow_peer(a.id())
            .bind()
            .await?
            .listen()
            .await,
        Err(Error::NoLocalPath)
    ));
    Ok(())
}

#[tokio::test]
async fn revocation_drains_pending_and_recovers_capacity() -> Result<()> {
    let a = builder().bind().await?;
    let other = builder().bind().await?;
    let b = builder()
        .allow_peer(a.id())
        .allow_peer(other.id())
        .limits(Limits {
            attempts: 1,
            decisions: 1,
            ..Default::default()
        })
        .bind()
        .await?;
    let l = b.listen().await?;
    let mut dial = Box::pin(a.connect(addr(&b, &l)));
    let pending = tokio::select! {p=b.accept()=>p?,_= &mut dial=>panic!("unexpected completion")};
    timeout(seconds(2), b.revoke(a.id())).await??;
    timeout(seconds(1), l.stopped()).await?;
    assert!(pending.approve().await.is_err());
    assert!(dial.await.is_err());
    let l = b.listen().await?;
    let (x, y) = connect(&other, &b, &l).await?;
    assert_eq!(x.transcript(), y.transcript());
    Ok(())
}

#[tokio::test]
async fn guest_rejection_consumes_the_card() -> Result<()> {
    let a = builder().guest()?.bind().await?;
    let (b, card) = builder().invite().await?;
    let l = b.listen().await?;
    let options = ConnectOptions::default().guest(card.clone(), |_| async { true });
    let (out, _) = tokio::join!(a.connect_with(addr(&b, &l), options), async {
        b.accept().await.unwrap().reject()
    });
    assert!(out.is_err());
    let other = builder().guest()?.bind().await?;
    assert!(
        other
            .connect_with(
                addr(&b, &l),
                ConnectOptions::default().guest(card, |_| async { true })
            )
            .await
            .is_err()
    );
    l.close().await?;
    assert!(matches!(b.listen().await, Err(Error::Replay)));
    Ok(())
}

#[tokio::test]
async fn deadline_and_usage_ceiling() -> Result<()> {
    let a = builder()
        .limits(Limits {
            frames: 1,
            ..Default::default()
        })
        .bind()
        .await?;
    let b = builder().allow_peer(a.id()).bind().await?;
    let l = b.listen().await?;
    // A timeout is local. Observe its propagation to the pending remote
    // decision before requesting a fresh connection with the same pin.
    let (dial, cancelled) = tokio::join!(
        a.connect_with(
            addr(&b, &l),
            ConnectOptions::default().timeout(Duration::from_millis(500))
        ),
        timeout(seconds(3), async {
            let mut pending = b.accept().await.unwrap();
            pending.cancelled().await;
            assert!(pending.approve().await.is_err());
        })
    );
    assert!(matches!(dial, Err(Error::Timeout)));
    cancelled?;
    let (mut x, mut y) = connect(&a, &b, &l).await?;
    x.send_record(b"first").await?;
    assert_eq!(y.recv_record(5).await?, b"first");
    assert!(x.send_record(b"second").await.is_err());
    timeout(seconds(1), x.closed()).await?;
    Ok(())
}

#[tokio::test]
async fn ordered_records_and_digest_receipt() -> Result<()> {
    use sha2::{Digest, Sha256};

    let a = builder().bind().await?;
    let b = builder().allow_peer(a.id()).bind().await?;
    let lease = b.listen().await?;
    let (mut sender, mut receiver) = connect(&a, &b, &lease).await?;
    const RECORD_BYTES: usize = 64 * 1024;
    let send = async {
        let mut digest = Sha256::new();
        for index in 0..16u8 {
            let record = vec![index; RECORD_BYTES];
            sender.send_record(&record).await?;
            digest.update(&record);
        }
        assert_eq!(sender.recv_record(32).await?, digest.finalize().as_slice());
        sender.close().await
    };
    let receive = async {
        let mut digest = Sha256::new();
        for _ in 0..16 {
            let record = receiver.recv_record(RECORD_BYTES).await?;
            assert_eq!(record.len(), RECORD_BYTES);
            digest.update(&record);
        }
        receiver.send_record(&digest.finalize()).await?;
        receiver.close().await
    };
    timeout(seconds(10), async { tokio::try_join!(send, receive) }).await??;
    Ok(())
}

#[tokio::test]
async fn lease_drop_wakes_waiter_and_retires_unclaimed_decisions() -> Result<()> {
    let a = builder().bind().await?;
    let b = builder()
        .allow_peer(a.id())
        .limits(Limits {
            decisions: 1,
            ..Default::default()
        })
        .bind()
        .await?;
    assert!(matches!(b.accept().await, Err(Error::Closed)));
    let lease = b.listen().await?;
    let (waiter, closed) = tokio::join!(b.accept(), lease.close());
    closed?;
    assert!(matches!(waiter, Err(Error::Closed)));
    let lease = b.listen().await?;
    let addr_target = addr(&b, &lease);
    let stop = async {
        while b.usage().queued_decisions == 0 {
            tokio::task::yield_now().await;
        }
        lease.close().await
    };
    let (dial, stopped) = timeout(seconds(3), async {
        tokio::join!(a.connect(addr_target), stop)
    })
    .await?;
    stopped?;
    assert_eq!(b.usage(), Usage::default());
    assert!(dial.is_err());
    let lease = b.listen().await?;
    let (x, y) = connect(&a, &b, &lease).await?;
    assert_eq!(x.transcript(), y.transcript());
    Ok(())
}

#[test]
fn reject_off_link_ambiguous_and_reserved_hints() {
    use crate::network::{Link, Snapshot};
    let link = Link {
        index: 1,
        net: "10.1.0.2/24".parse().unwrap(),
        multicast: true,
    };
    let mut snap = Snapshot {
        links: vec![link],
        local: vec![link.ip()],
    };
    for addr in [
        "10.1.0.2:4500",
        "10.1.0.0:4500",
        "10.1.0.1:80",
        "10.1.0.255:4500",
        "10.1.1.2:4500",
        "127.0.0.1:4500",
        "224.0.0.251:5353",
        "[::ffff:10.1.0.3]:4500",
    ] {
        assert!(snap.on_link(addr.parse().unwrap()).is_err());
    }
    let addr = "10.1.0.3:4500".parse().unwrap();
    assert!(snap.on_link(addr).is_ok());
    snap.links.push(Link {
        index: 2,
        net: "10.1.0.4/24".parse().unwrap(),
        ..link
    });
    assert!(snap.on_link(addr).is_err());
}
