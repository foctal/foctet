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
        (TlsConnector::from(Arc::new(config)), fp)
    };
    let (a, fa) = client();
    let (b, fb) = client();
    let (unknown, _) = client();
    fs::write(
        dir.path().join("routes"),
        format!("{} {fa} {fb}\n", hex::encode([1; 16])),
    )
    .unwrap();
    let mut process = Server(
        Command::new(env!("CARGO_BIN_EXE_foctet-relayd"))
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
    let carrier = |tls: TlsConnector| async move {
        tls.connect(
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
