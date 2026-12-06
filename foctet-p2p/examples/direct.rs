//! Real listener, signed discovery, pinned session and bidirectional application I/O.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{Exchange, advertise, connect, secure};
use tokio::net::TcpListener;
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let exchange = Exchange::new([1; 16])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let offer = advertise(exchange, &b, pa, &[addr])?;
    let (mut client, mut server) = tokio::try_join!(
        connect(&offer, exchange, a, pb, None, |candidate| candidate == addr),
        async { secure(listener.accept().await?.0, exchange, b, pa).await }
    )?;
    client.send_application(b"direct message").await?;
    assert_eq!(server.recv_application().await?, b"direct message");
    server.send_application(b"received").await?;
    assert_eq!(client.recv_application().await?, b"received");
    Ok(())
}
