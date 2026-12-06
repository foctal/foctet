#![cfg(feature = "udp-quion")]
#[path = "support/stun.rs"]
mod stun;

use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{Exchange, udp};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{error::Error, time::Duration};
use tokio::net::UdpSocket;

#[tokio::test]
async fn authenticated_transfer_preserves_both_udp_ports() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(20), run()).await?
}
async fn run() -> Result<(), Box<dyn Error>> {
    let client_socket = UdpSocket::bind("127.0.0.1:0").await?;
    let server_socket = UdpSocket::bind("127.0.0.1:0").await?;
    let (ca, sa) = tokio::join!(
        stun::mapped_address(&client_socket),
        stun::mapped_address(&server_socket),
    );
    let mut a = IdentityKeyPair::try_generate()?;
    let mut b = IdentityKeyPair::try_generate()?;
    if a.public_key() > b.public_key() {
        std::mem::swap(&mut a, &mut b);
    }
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ex = Exchange::new([1; 16])?;
    let offer_a = udp::advertise(ex, &a, pb, &[ca])?;
    let offer_b = udp::advertise(ex, &b, pa, &[sa])?;
    let (path_a, path_b) = tokio::try_join!(
        udp::prepare(&client_socket, &offer_b, ex, a, pb, |v| v == sa),
        udp::prepare(&server_socket, &offer_a, ex, b, pa, |v| v == ca)
    )?;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone())?;
    let server = quion::Endpoint::server_from_socket(
        quion::ServerConfig::builder()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )?
            .build()?,
        server_socket.into_std()?,
    )?;
    let driver = server.spawn_default_server_udp_driver(65535)?;
    let client =
        quion::Endpoint::client_from_socket(Default::default(), client_socket.into_std()?)?;
    client.set_default_client_config(
        quion::ClientConfig::builder()
            .with_root_certificates(roots)?
            .build(),
    );
    assert_eq!(client.local_addr(), ca);
    assert_eq!(server.local_addr(), sa);
    let (a, b) = tokio::try_join!(client.connect(sa, "localhost")?, async {
        server.accept().await.expect("open endpoint").await
    })?;
    let (mut left, mut right) = tokio::try_join!(path_a.open_quion(&a), path_b.open_quion(&b))?;
    left.send_application(b"quion handoff").await?;
    assert_eq!(right.recv_application().await?, b"quion handoff");
    right.send_application(b"reply").await?;
    assert_eq!(left.recv_application().await?, b"reply");
    a.close(0u32.into(), b"complete");
    driver.stop().await?;
    Ok(())
}
