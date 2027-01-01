#[cfg(feature = "udp-quic")]
#[path = "support/stun.rs"]
mod stun;
#[cfg(feature = "udp-quic")]
mod support;
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::*;
#[cfg(feature = "udp-quic")]
use support::tls_pair;
use tokio::net::TcpListener;
#[tokio::test]
async fn direct_only_requires_matching_scope_pins_and_address_policy() {
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let exchange = Exchange::new([0; 16]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let offer = advertise(exchange, &b, pa, &[addr]).unwrap();
    assert!(candidates(&offer, Exchange::new([0; 16]).unwrap(), pb, a.public_key()).is_err());
    assert!(candidates(&offer, exchange, pa, a.public_key()).is_err());
    assert!(matches!(
        connect(&offer, exchange, a.clone(), pb, None, |_| false).await,
        Err(Error::Exhausted)
    ));
    let (mut x, mut y) = tokio::try_join!(
        connect(&offer, exchange, a.clone(), pb, None, |c| c == addr),
        async { secure(listener.accept().await?.0, exchange, b.clone(), pa).await }
    )
    .unwrap();
    x.send_application(b"direct").await.unwrap();
    assert_eq!(y.recv_application().await.unwrap(), b"direct");
    let (x, y) = tokio::join!(
        connect(&offer, exchange, a, pb, None, |c| c == addr),
        async { secure(listener.accept().await?.0, Exchange::new([1; 16])?, b, pa).await }
    );
    assert!(x.is_err() || y.is_err());
}
#[cfg(feature = "udp-quic")]
#[tokio::test]
async fn same_socket_stun_and_quic() {
    use tokio::net::UdpSocket;
    let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(stun::mapped_address(&sa).await, sa.local_addr().unwrap());
    let (client, server) = tls_pair();
    let mut a = IdentityKeyPair::generate();
    let mut b = IdentityKeyPair::generate();
    if a.public_key() > b.public_key() {
        std::mem::swap(&mut a, &mut b);
    }
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ex = Exchange::new([1; 16]).unwrap();
    let aa = sa.local_addr().unwrap();
    let ab = sb.local_addr().unwrap();
    let oa = udp::advertise(ex, &a, pb, &[aa]).unwrap();
    let ob = udp::advertise(ex, &b, pa, &[ab]).unwrap();
    assert!(candidates(&ob, ex, pb, pa.public_key).is_err());
    let (mut x, mut y) = tokio::try_join!(
        udp::connect(sa, &ob, ex, a, pb, client, |c| c == ab),
        udp::connect(sb, &oa, ex, b, pa, server, |c| c == aa)
    )
    .unwrap();
    x.channel.send_application(b"quic direct").await.unwrap();
    assert_eq!(y.channel.recv_application().await.unwrap(), b"quic direct");
}

#[tokio::test]
async fn ipv6_direct_and_interface_retry() {
    use foctet_p2p::{Error, retry_direct};
    let a = IdentityKeyPair::try_generate().unwrap();
    let b = IdentityKeyPair::try_generate().unwrap();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let exchange = Exchange::new([9; 16]).unwrap();
    let offer = advertise(exchange, &b, pa, &[addr]).unwrap();
    let (changed, interfaces) = tokio::sync::watch::channel(());
    let mut attempts = 0;
    let dial = retry_direct(2, interfaces, || {
        attempts += 1;
        let first = attempts == 1;
        let (offer, identity, changed) = (&offer, a.clone(), &changed);
        async move {
            if first {
                changed.send_replace(());
                return Err(Error::Exhausted);
            }
            connect(offer, exchange, identity, pb, None, |c| c == addr).await
        }
    });
    let (mut x, mut y) = tokio::try_join!(dial, async {
        secure(listener.accept().await?.0, exchange, b, pa).await
    })
    .unwrap();
    x.send_application(b"after network change").await.unwrap();
    assert_eq!(y.recv_application().await.unwrap(), b"after network change");
    assert_eq!(attempts, 2);
}

#[cfg(feature = "ice")]
#[tokio::test]
async fn full_ice_nomination_and_pinned_quic() {
    let (client, server) = tls_pair();
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let (a, b) = if a.public_key() < b.public_key() {
        (a, b)
    } else {
        (b, a)
    };
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ex = Exchange::new([42; 16]).unwrap();
    let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let aa = sa.local_addr().unwrap();
    let ab = sb.local_addr().unwrap();
    // Both peers advertise a higher-priority socket that peer policy excludes.
    let other_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ga = ice::Gathering::new(vec![other_a, sa], &[], ex, a.clone(), pb)
        .await
        .unwrap();
    let gb = ice::Gathering::new(vec![other_b, sb], &[], ex, b, pa)
        .await
        .unwrap();
    let oa = ga.offer().unwrap();
    let ob = gb.offer().unwrap();
    match_offers(&oa, &ob, pa, pb).unwrap();
    let rejected = ice::Gathering::new(
        vec![tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()],
        &[],
        ex,
        a,
        pb,
    )
    .await
    .unwrap();
    assert_ne!(rejected.offer().unwrap(), oa);
    assert!(matches!(
        rejected.connect(&ob, tls_pair().0, |_| false).await,
        Err(Error::Exhausted)
    ));
    let (mut x, mut y) = tokio::try_join!(
        ga.connect(&ob, client, move |a| a == ab),
        gb.connect(&oa, server, move |a| a == aa)
    )
    .unwrap();
    x.channel.send_application(b"nominated").await.unwrap();
    assert_eq!(y.channel.recv_application().await.unwrap(), b"nominated");
}

#[cfg(feature = "lan")]
#[tokio::test]
async fn dns_sd_discovers_signed_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let exchange = Exchange::new([4; 16]).unwrap();
    let _ad = lan::publish(&listener, exchange, b.clone(), pa, Some(addr.ip())).unwrap();
    let offer = lan::discover(
        exchange,
        pb,
        a.public_key(),
        Some(addr.ip()),
        std::time::Duration::from_secs(8),
    )
    .await
    .unwrap();
    assert_eq!(
        candidates(&offer, exchange, pb, a.public_key()).unwrap(),
        vec![addr]
    );
    let (mut x, mut y) = tokio::try_join!(
        connect(&offer, exchange, a, pb, None, |c| c == addr),
        async { secure(listener.accept().await?.0, exchange, b, pa).await }
    )
    .unwrap();
    x.send_application(b"LAN").await.unwrap();
    assert_eq!(y.recv_application().await.unwrap(), b"LAN");
}

#[cfg(feature = "ice")]
#[tokio::test]
async fn ice_learns_unadvertised_peer_reflexive_address() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        translated_pair(address).await;
    }
}

#[cfg(feature = "ice")]
async fn translated_pair(bind_address: &str) {
    use tokio::net::UdpSocket;
    let (client, server) = tls_pair();
    let mut a = IdentityKeyPair::generate();
    let mut b = IdentityKeyPair::generate();
    if a.public_key() > b.public_key() {
        std::mem::swap(&mut a, &mut b);
    }
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let exchange = Exchange::new([91; 16]).unwrap();
    let bind = || UdpSocket::bind(bind_address);
    let (sa, sb, front, back) = tokio::try_join!(bind(), bind(), bind(), bind()).unwrap();
    let aa = sa.local_addr().unwrap();
    let ab = sb.local_addr().unwrap();
    let mapped_b = front.local_addr().unwrap();
    let observed_a = back.local_addr().unwrap();
    // Emulate an address/port translation in each direction. B observes a
    // source port for A that the signaling service has never received.
    let translation = tokio::spawn(async move {
        let mut to_b = vec![0; 65536];
        let mut to_a = vec![0; 65536];
        loop {
            tokio::select! {
                datagram = front.recv_from(&mut to_b) => {
                    let (n, source) = datagram.unwrap();
                    if source == aa {back.send_to(&to_b[..n], ab).await.unwrap();}
                }
                datagram = back.recv_from(&mut to_a) => {
                    let (n, source) = datagram.unwrap();
                    if source == ab {front.send_to(&to_a[..n], aa).await.unwrap();}
                }
            }
        }
    });
    let ga = ice::Gathering::new(vec![sa], &[], exchange, a, pb)
        .await
        .unwrap();
    let mut gb = ice::Gathering::new(vec![sb], &[], exchange, b, pa)
        .await
        .unwrap();
    gb.add_mapped(ab, mapped_b).unwrap();
    let oa = ga.offer().unwrap();
    let ob = gb.offer().unwrap();
    let (mut x, mut y) = tokio::try_join!(
        ga.connect(&ob, client, move |addr| addr == mapped_b),
        gb.connect(&oa, server, move |addr| addr == aa || addr == observed_a)
    )
    .unwrap();
    assert_eq!(x.remote_address(), mapped_b);
    assert_eq!(y.remote_address(), observed_a);
    x.channel
        .send_application(b"translated pair")
        .await
        .unwrap();
    assert_eq!(
        y.channel.recv_application().await.unwrap(),
        b"translated pair"
    );
    translation.abort();
}

#[cfg(feature = "ice-quion")]
#[tokio::test]
async fn quion_ice_preserves_ports_and_exchanges_a_receipt() {
    use ice::QuionRole;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = quion::ClientConfig::builder()
        .with_alpn_protocols([ice::QUION_ALPN.to_vec()])
        .with_root_certificates(roots)
        .unwrap()
        .build();
    let client = QuionRole::Client(config.clone(), "localhost".into());
    let server = QuionRole::Server(
        quion::ServerConfig::builder()
            .with_alpn_protocols([ice::QUION_ALPN.to_vec()])
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap()
            .build()
            .unwrap(),
    );
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let (a, b) = if a.public_key() < b.public_key() {
        (a, b)
    } else {
        (b, a)
    };
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ex = Exchange::new([42; 16]).unwrap();
    let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let aa = sa.local_addr().unwrap();
    let ab = sb.local_addr().unwrap();
    // Both peers advertise a higher-priority socket that peer policy excludes.
    let other_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ga = ice::Gathering::new(vec![other_a, sa], &[], ex, a.clone(), pb)
        .await
        .unwrap();
    let gb = ice::Gathering::new(vec![other_b, sb], &[], ex, b, pa)
        .await
        .unwrap();
    let oa = ga.offer().unwrap();
    let ob = gb.offer().unwrap();
    match_offers(&oa, &ob, pa, pb).unwrap();
    let rejected = ice::Gathering::new(
        vec![tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()],
        &[],
        ex,
        a,
        pb,
    )
    .await
    .unwrap();
    assert_ne!(rejected.offer().unwrap(), oa);
    assert!(matches!(
        rejected
            .connect_quion(&ob, QuionRole::Client(config, "localhost".into()), |_| {
                false
            })
            .await,
        Err(Error::Exhausted)
    ));
    let (mut x, mut y) = tokio::try_join!(
        ga.connect_quion(&ob, client, move |a| a == ab),
        gb.connect_quion(&oa, server, move |a| a == aa)
    )
    .unwrap();
    assert_eq!((x.local_address(), x.remote_address()), (aa, ab));
    assert_eq!((y.local_address(), y.remote_address()), (ab, aa));
    // Exercise backpressure across the bounded ICE queues and multiple
    // congestion windows before acknowledging delivery on the reverse path.
    let data = vec![0x53; 256 * 1024];
    let ((), received) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::try_join!(
            x.channel.send_application(&data),
            y.channel.recv_application()
        )
    })
    .await
    .expect("nominated stream stalled")
    .unwrap();
    assert_eq!(received, data);
    y.channel.send_application(b"receipt").await.unwrap();
    assert_eq!(x.channel.recv_application().await.unwrap(), b"receipt");
    tokio::join!(x.close(), y.close());
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        for addr in [aa, ab] {
            while tokio::net::UdpSocket::bind(addr).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    })
    .await
    .expect("ICE driver retained a socket");
}

#[cfg(feature = "lan")]
#[tokio::test]
async fn lan_invitation_binds_the_protocol_endpoint_and_certificate() {
    use lan::{Protocol, Service};
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ex = Exchange::new([9; 16]).unwrap();
    let addr = "127.0.0.1:2048".parse().unwrap();
    for (protocol, other) in [
        (Protocol::Quic, Protocol::Muxtls),
        (Protocol::Muxtls, Protocol::Quic),
    ] {
        let service = Service::new(protocol, b"leaf").unwrap();
        let mut bytes = service.advertise(ex, &b, pa, &[addr]).unwrap();
        let verify = |bytes: &[u8], protocol| lan::verify(bytes, protocol, ex, pb, a.public_key());
        assert!(verify(&bytes, other).is_err());
        assert!(candidates(&bytes, ex, pb, a.public_key()).is_err());
        let profile = verify(&bytes, protocol).unwrap();
        bytes[0] ^= 1;
        assert!(verify(&bytes, protocol).is_err());
        for (p, remote, cert) in [
            (protocol, addr, b"fake"),
            (protocol, "127.0.0.1:2049".parse().unwrap(), b"leaf"),
            (other, addr, b"leaf"),
        ] {
            let (tx, mut rx) = tokio::io::duplex(1024);
            assert!(matches!(
                profile.connect(tx, p, remote, cert, a.clone()).await,
                Err(Error::Offer)
            ));
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut rx, &mut [0])
                    .await
                    .unwrap(),
                0
            );
        }
        let (tx, rx) = tokio::io::duplex(4096);
        let (mut x, mut y) = tokio::try_join!(
            profile.connect(tx, protocol, addr, b"leaf", a.clone()),
            service.accept(rx, ex, b.clone(), pa)
        )
        .unwrap();
        x.send_application(b"lan").await.unwrap();
        assert_eq!(y.recv_application().await.unwrap(), b"lan");
    }
}

#[cfg(feature = "lan")]
#[tokio::test]
async fn dns_sd_separates_signed_udp_and_tcp_listeners() {
    use lan::{Protocol, Service};
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let exchange = Exchange::new([21; 16]).unwrap();
    for (protocol, addr) in [
        (Protocol::Quic, udp.local_addr().unwrap()),
        (Protocol::Muxtls, tcp.local_addr().unwrap()),
    ] {
        let service = Service::new(protocol, b"test-certificate").unwrap();
        let _ad =
            lan::publish_secure(addr, service, exchange, b.clone(), pa, Some(addr.ip())).unwrap();
        let found = lan::discover_secure(
            protocol,
            exchange,
            pb,
            a.public_key(),
            Some(addr.ip()),
            std::time::Duration::from_secs(8),
        )
        .await
        .unwrap();
        assert_eq!(found.addresses(), &[addr]);
    }
}

#[cfg(any(feature = "ice", feature = "ice-quion"))]
#[tokio::test]
async fn ice_reaches_last_stun_server_within_one_fd01_flight() {
    use std::time::Duration;
    use stun_types::{
        attribute::XorMappedAddress,
        message::{Message, MessageWriteVec},
        prelude::*,
    };
    use tokio::net::UdpSocket;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut servers = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..4 {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        addresses.push(server.local_addr().unwrap());
        servers.push(server);
    }
    let mapped = "192.0.2.1:55000".parse().unwrap();
    let reply = async {
        let mut buf = [0; 256];
        let (size, peer) = servers[3].recv_from(&mut buf).await.unwrap();
        let req = Message::from_bytes(&buf[..size]).unwrap();
        let mut msg = Message::builder_success(&req, MessageWriteVec::new());
        msg.add_attribute(&XorMappedAddress::new(mapped, req.transaction_id()))
            .unwrap();
        servers[3].send_to(&msg.finish(), peer).await.unwrap();
    };
    let gather = ice::Gathering::new(
        vec![client],
        &addresses,
        Exchange::new([8; 16]).unwrap(),
        IdentityKeyPair::try_generate().unwrap(),
        IdentityKeyPair::try_generate()
            .unwrap()
            .endpoint_id()
            .into(),
    );
    let (gathered, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(gather, reply)
    })
    .await
    .unwrap();
    let gathered = gathered.unwrap();
    assert!(gathered.offer().is_ok());
    assert!(gathered.offer_with_policy(|addr| addr != mapped).is_err());
}

#[cfg(any(feature = "ice", feature = "ice-quion"))]
#[tokio::test]
async fn ice_disclosure_includes_related_addresses_before_signing() {
    use std::cell::Cell;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let base = socket.local_addr().unwrap();
    let mapped = "192.0.2.1:55000".parse().unwrap();
    let a = IdentityKeyPair::try_generate().unwrap();
    let b = IdentityKeyPair::try_generate().unwrap();
    let mut gathering = ice::Gathering::new(
        vec![socket],
        &[],
        Exchange::new([7; 16]).unwrap(),
        a,
        b.endpoint_id().into(),
    )
    .await
    .unwrap();
    gathering.add_mapped(base, mapped).unwrap();
    assert!(gathering.offer_with_policy(|a| a != base).is_err());
    assert!(gathering.offer_with_policy(|a| a != mapped).is_err());
    let seen_base = Cell::new(false);
    // Allow the host once and deny its second occurrence as a related address.
    assert!(
        gathering
            .offer_with_policy(|a| a != base || !seen_base.replace(true))
            .is_err()
    );
    assert!(
        gathering
            .offer_with_policy(|a| a == base || a == mapped)
            .is_ok()
    );
}
