//! Sequential fresh direct handshakes and encrypted echo round trips.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{Exchange, advertise, connect, secure};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut setup = Vec::new();
    let mut echo = Duration::ZERO;
    let payload = vec![0; 16 * 1024];
    for _ in 0..32 {
        let ex = Exchange::new([1; 16])?;
        let offer = advertise(ex, &b, pa, &[addr])?;
        let then = Instant::now();
        let (mut left, mut right) = tokio::try_join!(
            connect(&offer, ex, a.clone(), pb, None, |c| c == addr),
            async { secure(listener.accept().await?.0, ex, b.clone(), pa).await }
        )?;
        setup.push(then.elapsed());
        echo += echoes(&mut left, &mut right, &payload).await?;
    }
    report("tcp", setup, echo);
    #[cfg(feature = "ice")]
    measure_ice(&payload).await?;
    Ok(())
}

async fn echoes<A, B>(
    left: &mut foctet_transport::TokioTransportChannel<A>,
    right: &mut foctet_transport::TokioTransportChannel<B>,
    payload: &[u8],
) -> Result<Duration, foctet_core::CoreError>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let then = Instant::now();
    for _ in 0..16 {
        left.send_application(payload).await?;
        let data = right.recv_application().await?;
        right.send_application(&data).await?;
        assert_eq!(left.recv_application().await?, payload);
    }
    Ok(then.elapsed())
}

fn report(transport: &str, mut setup: Vec<Duration>, echo: Duration) {
    setup.sort();
    println!(
        "transport={transport} connections=32 successful=32 setup_p50_us={} setup_p95_us={} echo_payload_bytes=16384 round_trips=512 mean_rtt_us={} bidirectional_MiB_s={:.2}",
        setup[15].as_micros(),
        setup[30].as_micros(),
        echo.as_micros() / 512,
        16.0 / echo.as_secs_f64()
    );
}

#[cfg(feature = "ice")]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(feature = "ice")]
async fn measure_ice(payload: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    use foctet_p2p::ice::Gathering;
    use tokio::net::UdpSocket;
    let mut a = IdentityKeyPair::try_generate()?;
    let mut b = IdentityKeyPair::try_generate()?;
    if a.public_key() > b.public_key() {
        std::mem::swap(&mut a, &mut b);
    }
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let mut setup = Vec::new();
    let mut echo = Duration::ZERO;
    for _ in 0..32 {
        let ex = Exchange::new([2; 16])?;
        let (client, server) = support::tls_pair();
        let sa = UdpSocket::bind("127.0.0.1:0").await?;
        let sb = UdpSocket::bind("127.0.0.1:0").await?;
        let aa = sa.local_addr()?;
        let ab = sb.local_addr()?;
        let ga = Gathering::new(vec![sa], &[], ex, a.clone(), pb).await?;
        let gb = Gathering::new(vec![sb], &[], ex, b.clone(), pa).await?;
        let oa = ga.offer()?;
        let ob = gb.offer()?;
        let then = Instant::now();
        let (mut left, mut right) = tokio::try_join!(
            ga.connect(&ob, client, move |addr| addr == ab),
            gb.connect(&oa, server, move |addr| addr == aa)
        )?;
        setup.push(then.elapsed());
        echo += echoes(&mut left.channel, &mut right.channel, payload).await?;
    }
    report("ice-quic", setup, echo);
    Ok(())
}
