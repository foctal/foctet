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
