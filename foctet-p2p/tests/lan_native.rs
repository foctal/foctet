#![cfg(feature = "lan-auto")]
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{
    Error, Exchange,
    lan::{self, Protocol, Service, VerifiedService},
};
use foctet_transport::{
    SplitIo,
    native::Client,
    selection::{DialError, Preference},
};
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

struct Pair {
    local: IdentityKeyPair,
    peer: IdentityKeyPair,
    exchange: Exchange,
    leaf: Vec<u8>,
    client: Client,
    server: ServerConfig,
}

impl Pair {
    fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut invalid = tls.clone();
        invalid.enable_early_data = true;
        assert!(Client::new(invalid, "localhost").is_err());
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        Self {
            local: IdentityKeyPair::generate(),
            peer: IdentityKeyPair::generate(),
            exchange: Exchange::new([3; 16]).unwrap(),
            leaf: cert.cert.der().to_vec(),
            client: Client::new(tls, "localhost").unwrap(),
            server,
        }
    }

    fn profile(
        &self,
        protocol: Protocol,
        addr: SocketAddr,
        leaf: &[u8],
    ) -> (Service, VerifiedService) {
        let svc = Service::new(protocol, leaf).unwrap();
        let offer = svc
            .advertise(
                self.exchange,
                &self.peer,
                PeerIdentity::new(self.local.public_key()),
                &[addr],
            )
            .unwrap();
        let verified = lan::verify(
            &offer,
            protocol,
            self.exchange,
            PeerIdentity::new(self.peer.public_key()),
            self.local.public_key(),
        )
        .unwrap();
        (svc, verified)
    }

    fn quic(&self, alpn: &[u8]) -> (quion::Endpoint, quion::EndpointServerUdpDriverHandle) {
        let cfg = quion::ServerConfig::builder()
            .with_rustls_config(self.server.clone())
            .with_alpn_protocols([alpn.to_vec()])
            .build()
            .unwrap();
        let ep = quion::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let driver = ep.spawn_default_server_udp_driver(65535).unwrap();
        (ep, driver)
    }
}

#[tokio::test]
async fn auto_prefers_quic_and_never_retries_a_pin_failure() {
    let p = Pair::new();
    let (ep, _driver) = p.quic(lan::QUIC_ALPN);
    let addr = ep.local_addr();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let (svc, q) = p.profile(Protocol::Quic, addr, &p.leaf);
    let (_, t) = p.profile(Protocol::Muxtls, addr, &p.leaf);
    let accept = async {
        let conn = ep.accept().await.unwrap().await.unwrap();
        assert_eq!(conn.alpn_protocol().as_deref(), Some(lan::QUIC_ALPN));
        let (tx, rx) = conn.accept_bi().await.unwrap();
        let mut channel = svc
            .accept(
                SplitIo::from_split(rx, tx),
                p.exchange,
                p.peer.clone(),
                PeerIdentity::new(p.local.public_key()),
            )
            .await
            .unwrap();
        assert_eq!(channel.recv_application().await.unwrap(), b"hello");
        channel.send_application(b"receipt").await.unwrap();
        conn
    };
    let dial = async {
        let (protocol, mut channel) = lan::connect_auto(
            &p.client,
            Preference::Auto,
            Some(&q),
            Some(&t),
            p.local.clone(),
            |a| a == addr,
        )
        .await
        .unwrap();
        assert_eq!(protocol, Protocol::Quic);
        channel.send_application(b"hello").await.unwrap();
        assert_eq!(channel.recv_application().await.unwrap(), b"receipt");
    };
    timeout(Duration::from_secs(8), async { tokio::join!(accept, dial) })
        .await
        .unwrap();
    let (_, wrong) = p.profile(Protocol::Quic, addr, b"different leaf");
    assert!(matches!(
        lan::connect_auto(
            &p.client,
            Preference::Auto,
            Some(&wrong),
            Some(&t),
            p.local.clone(),
            |_| true
        )
        .await,
        Err(Error::Offer)
    ));
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    ep.abort();
}

#[tokio::test]
async fn silent_udp_allows_muxtls_but_strict_modes_never_switch() {
    let p = Pair::new();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sink.local_addr().unwrap();
    let mut server = p.server.clone();
    server.alpn_protocols = vec![lan::MUXTLS_ALPN.to_vec()];
    let ep = muxtls::Endpoint::server(addr, muxtls::ServerConfig::from_rustls(server).unwrap())
        .await
        .unwrap();
    let (_, q) = p.profile(Protocol::Quic, addr, &p.leaf);
    let (svc, t) = p.profile(Protocol::Muxtls, addr, &p.leaf);
    let client = p
        .client
        .clone()
        .with_timeout(Duration::from_millis(750))
        .unwrap();
    assert!(matches!(
        lan::connect_auto(
            &client,
            Preference::QuicOnly,
            Some(&q),
            Some(&t),
            p.local.clone(),
            |_| true
        )
        .await,
        Err(Error::Carrier(DialError::Unavailable(_)))
    ));
    assert!(matches!(
        lan::connect_auto(
            &client,
            Preference::Auto,
            Some(&q),
            Some(&t),
            p.local.clone(),
            |_| false
        )
        .await,
        Err(Error::Exhausted)
    ));
    assert!(
        timeout(Duration::from_millis(50), ep.accept_tcp())
            .await
            .is_err()
    );
    for mode in [Preference::Auto, Preference::TlsOnly] {
        let accept = async {
            let conn = ep.accept().await.unwrap();
            let (tx, rx) = conn.accept_bi().await.unwrap();
            let mut channel = svc
                .accept(
                    SplitIo::from_split(rx, tx),
                    p.exchange,
                    p.peer.clone(),
                    PeerIdentity::new(p.local.public_key()),
                )
                .await
                .unwrap();
            channel.send_application(b"fallback").await.unwrap();
            assert_eq!(channel.recv_application().await.unwrap(), b"receipt");
        };
        let dial = async {
            let (protocol, mut channel) =
                lan::connect_auto(&client, mode, Some(&q), Some(&t), p.local.clone(), |a| {
                    a == addr
                })
                .await
                .unwrap();
            assert_eq!(protocol, Protocol::Muxtls);
            assert_eq!(channel.recv_application().await.unwrap(), b"fallback");
            channel.send_application(b"receipt").await.unwrap();
            channel
        };
        timeout(Duration::from_secs(5), async { tokio::join!(accept, dial) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn wrong_alpn_is_terminal_before_tcp_or_application_data() {
    let p = Pair::new();
    let (ep, _driver) = p.quic(b"other/1");
    let addr = ep.local_addr();
    let tcp = TcpListener::bind(addr).await.unwrap();
    assert!(matches!(
        p.client
            .dial(Preference::Auto, addr, lan::QUIC_ALPN, lan::MUXTLS_ALPN)
            .await,
        Err(DialError::Terminal(_))
    ));
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    ep.abort();
}

#[tokio::test]
async fn untrusted_server_is_terminal_and_offers_cannot_mix_exchanges() {
    let p = Pair::new();
    let other = Pair::new();
    let (ep, _driver) = p.quic(lan::QUIC_ALPN);
    let addr = ep.local_addr();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let (_, q) = p.profile(Protocol::Quic, addr, &p.leaf);
    let (_, t) = other.profile(Protocol::Muxtls, addr, &other.leaf);
    assert!(matches!(
        lan::connect_auto(
            &p.client,
            Preference::Auto,
            Some(&q),
            Some(&t),
            p.local.clone(),
            |_| panic!("mixed peers reached address policy")
        )
        .await,
        Err(Error::Offer)
    ));
    assert!(matches!(
        other
            .client
            .dial(Preference::Auto, addr, lan::QUIC_ALPN, lan::MUXTLS_ALPN)
            .await,
        Err(DialError::Terminal(_))
    ));
    assert!(
        timeout(Duration::from_millis(50), tcp.accept())
            .await
            .is_err()
    );
    ep.abort();
}
