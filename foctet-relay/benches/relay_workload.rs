//! Concurrent bounded TCP circuits with pinned end-to-end sessions.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_relay::{Circuit, connect, forward, read_circuit};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
type Failure = Box<dyn std::error::Error + Send + Sync>;
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    for count in [1, 8] {
        let start = Instant::now();
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..count {
            jobs.spawn(circuit());
        }
        let mut echo = Duration::ZERO;
        while let Some(job) = jobs.join_next().await {
            echo += job??;
        }
        println!(
            "circuits={count} round_trips_per_circuit=64 payload_bytes=16384 elapsed_ms={} aggregate_MiB_s={:.2} mean_rtt_us={}",
            start.elapsed().as_millis(),
            2. * f64::from(count) / start.elapsed().as_secs_f64(),
            echo.as_micros() / (64 * count as u128)
        );
    }
    Ok(())
}
async fn circuit() -> Result<Duration, Failure> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (sa, sb) = tokio::try_join!(TcpStream::connect(addr), TcpStream::connect(addr))?;
    let (mut ra, _) = listener.accept().await?;
    let (mut rb, _) = listener.accept().await?;
    for stream in [&sa, &sb, &ra, &rb] {
        stream.set_nodelay(true)?;
    }
    let relay = tokio::spawn(async move {
        tokio::try_join!(read_circuit(&mut ra), read_circuit(&mut rb))?;
        forward(ra, rb, Default::default()).await
    });
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let c = Circuit([1; 16]);
    let (mut x, mut y) = tokio::try_join!(
        connect(sa, [2; 16], c, a, pb),
        connect(sb, [2; 16], c, b, pa)
    )?;
    let payload = vec![0; 16384];
    let start = Instant::now();
    for _ in 0..64 {
        x.send_application(&payload).await?;
        let data = y.recv_application().await?;
        y.send_application(&data).await?;
        assert_eq!(x.recv_application().await?, payload);
    }
    let elapsed = start.elapsed();
    drop(x);
    drop(y);
    relay.await??;
    Ok(elapsed)
}
