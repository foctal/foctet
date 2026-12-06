//! Two authorized loopback streams, one transient circuit and a pinned inner session.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_relay::{Circuit, Limits, connect, forward, read_circuit};
use tokio::net::{TcpListener, TcpStream};
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let (sa, sb) = tokio::try_join!(TcpStream::connect(addr), TcpStream::connect(addr))?;
    let (mut ra, _) = listener.accept().await?;
    let (mut rb, _) = listener.accept().await?;
    let relay = tokio::spawn(async move {
        // The self-hosted binary authenticates carriers with mutual TLS before matching.
        let (x, y) = tokio::try_join!(read_circuit(&mut ra), read_circuit(&mut rb))?;
        assert_eq!(x, y);
        forward(ra, rb, Limits::default()).await
    });
    let (mut x, mut y) = tokio::try_join!(
        connect(sa, [1; 16], Circuit([2; 16]), a, pb),
        connect(sb, [1; 16], Circuit([2; 16]), b, pa)
    )?;
    x.send_application(b"relayed message").await?;
    assert_eq!(y.recv_application().await?, b"relayed message");
    y.send_application(b"received").await?;
    assert_eq!(x.recv_application().await?, b"received");
    drop(x);
    drop(y);
    relay.await??;
    Ok(())
}
