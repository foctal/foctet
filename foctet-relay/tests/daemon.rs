#![cfg(feature = "server")]
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_relay::{Circuit, connect};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Arc,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::PrivatePkcs8KeyDer},
};
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
async fn self_hosted_mutual_tls_circuits() {
    exercise(Some("tls")).await;
}

#[cfg(feature = "dual-server")]
#[tokio::test]
async fn dual_daemon_matches_quic_and_muxtls_with_the_same_acl() {
    tokio::time::timeout(std::time::Duration::from_secs(15), exercise(None))
        .await
        .expect("dual relay timed out");
}

#[cfg(all(feature = "dual-server", feature = "dual-client"))]
#[tokio::test]
async fn auto_uses_the_same_relay_over_muxtls_when_udp_is_silent() {
    tokio::time::timeout(std::time::Duration::from_secs(15), exercise(Some("muxtls")))
        .await
        .expect("muxtls fallback timed out");
}

async fn exercise(mode: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let signer = Issuer::new(ca, ca_key);
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    fs::write(dir.path().join("ca.pem"), ca_cert.pem()).unwrap();
    let leaf = || {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &signer)
            .unwrap();
        (cert, key)
    };
    let (server, key) = leaf();
    fs::write(dir.path().join("server.pem"), server.pem()).unwrap();
    fs::write(dir.path().join("key.pem"), key.serialize_pem()).unwrap();
    let client = || {
        let (cert, key) = leaf();
        let fp = hex::encode(Sha256::digest(cert.der()));
        #[allow(
            deprecated,
            reason = "Select the explicitly enabled ring TLS provider."
        )]
        let config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        (config, fp)
    };
    let (a, fa) = client();
    let (b, fb) = client();
    let (unknown, _) = client();
    fs::write(
        dir.path().join("routes"),
        format!("{} {fa} {fb}\n", hex::encode([1; 16])),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_foctet-relayd"));
    command.env_remove("FOCTET_RELAY_TRANSPORT");
    if let Some(mode) = mode {
        command.env("FOCTET_RELAY_TRANSPORT", mode);
    }
    let mut process = Server(
        command
            .current_dir(dir.path())
            .args(["127.0.0.1:0", "server.pem", "key.pem", "ca.pem", "routes"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    let mut log = BufReader::new(process.0.stderr.take().unwrap());
    log.read_line(&mut line).unwrap();
    let addr = line.trim().strip_prefix("event=ready address=").unwrap();
    let carrier = |tls: ClientConfig| async move {
        TlsConnector::from(Arc::new(tls))
            .connect(
                "localhost".try_into().unwrap(),
                tokio::net::TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap()
    };
    let own = IdentityKeyPair::generate();
    let other = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(own.public_key());
    let pb = PeerIdentity::new(other.public_key());
    let circuit = Circuit([3; 16]);
    #[cfg(feature = "dual-server")]
    if mode != Some("tls") {
        use foctet_transport::SplitIo;
        let address = addr.parse().unwrap();
        let mux = |mut cfg: ClientConfig| async move {
            cfg.alpn_protocols = vec![foctet_relay::MUXTLS_ALPN.to_vec()];
            let ep = muxtls::Endpoint::client(muxtls::ClientConfig::from_rustls(cfg).unwrap());
            let conn = ep.connect(address, "localhost").unwrap().await.unwrap();
            let (tx, rx) = conn.open_bi().await.unwrap();
            (conn, SplitIo::from_split(rx, tx))
        };
        let (_unknown, bad) = mux(unknown.clone()).await;
        assert!(
            connect(bad, [1; 16], circuit, own.clone(), pb)
                .await
                .is_err()
        );
        #[cfg(feature = "dual-client")]
        {
            use foctet_relay::connect_auto;
            use foctet_transport::{
                native::{Client, Protocol},
                selection::Preference,
            };
            if mode.is_none() {
                // Reject a trusted but unlisted certificate over QUIC. The
                // shared UDP listener must still serve the next circuit after
                // this peer disconnects, including on Windows.
                let unlisted = Client::new(unknown, "localhost").unwrap();
                let rejected = tokio::time::timeout(
                    std::time::Duration::from_secs(4),
                    connect_auto(
                        &unlisted,
                        Preference::Auto,
                        address,
                        [1; 16],
                        circuit,
                        own.clone(),
                        pb,
                    ),
                )
                .await
                .expect("unlisted QUIC client waited for the circuit timeout");
                // The close can arrive before stream creation or during registration.
                use foctet_relay::ConnectError;
                use foctet_transport::{native::Error, selection::DialError};
                match rejected {
                    Err(ConnectError::Carrier(DialError::Terminal(Error::Quic(
                        quion::ConnectionError::ApplicationClosed { code, reason },
                    )))) => {
                        assert_eq!(code.into_inner(), 1);
                        assert!(reason.is_empty());
                    }
                    Err(ConnectError::Circuit(_)) => {}
                    Err(e) => panic!("unexpected relay failure: {e}"),
                    Ok(_) => panic!("unlisted relay client was admitted"),
                }
            }
            // Bind without reading to emulate a firewall dropping UDP.
            let sink = if mode == Some("muxtls") {
                Some(tokio::net::UdpSocket::bind(address).await.unwrap())
            } else {
                None
            };
            let left = Client::new(a.clone(), "localhost")
                .unwrap()
                .with_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let right = Client::new(b.clone(), "localhost").unwrap();
            let id = Circuit([7; 16]);
            let ((first, mut x), (second, mut y)) = tokio::try_join!(
                connect_auto(
                    &left,
                    Preference::Auto,
                    address,
                    [1; 16],
                    id,
                    own.clone(),
                    pb
                ),
                connect_auto(
                    &right,
                    Preference::TlsOnly,
                    address,
                    [1; 16],
                    id,
                    other.clone(),
                    pa
                ),
            )
            .unwrap();
            assert_eq!(
                first,
                if sink.is_some() {
                    Protocol::Muxtls
                } else {
                    Protocol::Quic
                }
            );
            assert_eq!(second, Protocol::Muxtls);
            let data = vec![9; 1024 * 1024];
            let ((), received) =
                tokio::try_join!(x.send_application(&data), y.recv_application()).unwrap();
            assert_eq!(received, data);
            y.send_application(b"receipt").await.unwrap();
            assert_eq!(x.recv_application().await.unwrap(), b"receipt");
            if let Some(sink) = sink {
                assert!(sink.try_recv_from(&mut [0; 2048]).is_ok());
                return;
            }
        }
        let (mux_conn, sa) = mux(a.clone()).await;
        let ep = quion::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(
            quion::ClientConfig::builder()
                .with_rustls_config(b)
                .with_alpn_protocols([foctet_relay::QUIC_ALPN.to_vec()])
                .build(),
        );
        let conn = ep.connect(address, "localhost").unwrap().await.unwrap();
        assert_eq!(
            conn.alpn_protocol().as_deref(),
            Some(foctet_relay::QUIC_ALPN)
        );
        let (tx, rx) = conn.open_bi().await.unwrap();
        let sb = SplitIo::from_split(rx, tx);
        let (mut x, mut y) = tokio::try_join!(
            connect(sa, [1; 16], circuit, own.clone(), pb),
            connect(sb, [1; 16], circuit, other, pa)
        )
        .unwrap();
        // Re-registering an active circuit must fail immediately and
        // leave the original pair running.
        let (_duplicate, stream) = mux(a).await;
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                connect(stream, [1; 16], circuit, own, pb)
            )
            .await
            .expect("duplicate waited for pairing")
            .is_err()
        );
        x.send_application(b"private data").await.unwrap();
        assert_eq!(y.recv_application().await.unwrap(), b"private data");
        y.send_application(b"receipt").await.unwrap();
        assert_eq!(x.recv_application().await.unwrap(), b"receipt");
        fs::write(dir.path().join("routes"), "").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), mux_conn.wait_closed())
            .await
            .expect("revoked circuit still open");
        assert!(process.0.try_wait().unwrap().is_none());
        ep.abort();
        return;
    }
    assert!(
        connect(carrier(unknown).await, [1; 16], circuit, own.clone(), pb)
            .await
            .is_err()
    );
    let (sa, sb) = tokio::join!(carrier(a), carrier(b));
    let (mut x, mut y) = tokio::try_join!(
        connect(sa, [1; 16], circuit, own, pb),
        connect(sb, [1; 16], circuit, other, pa)
    )
    .unwrap();
    x.send_application(b"private data").await.unwrap();
    assert_eq!(y.recv_application().await.unwrap(), b"private data");
    y.send_application(b"reply").await.unwrap();
    assert_eq!(x.recv_application().await.unwrap(), b"reply");
}
