use foctet_p2p::udp;

pub fn tls_pair() -> (udp::TlsRole, udp::TlsRole) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = udp::TlsRole::Client(
        quinn::ClientConfig::with_root_certificates(std::sync::Arc::new(roots)).unwrap(),
        "localhost".into(),
    );
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server = udp::TlsRole::Server(
        quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap(),
    );
    (client, server)
}
