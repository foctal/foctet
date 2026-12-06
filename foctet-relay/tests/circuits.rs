use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_relay::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
#[tokio::test]
async fn forwarding_enforces_budget_and_idle_deadline() {
    let (mut a, ra) = duplex(64);
    let (rb, mut b) = duplex(64);
    let task = tokio::spawn(forward(
        ra,
        rb,
        Limits {
            bytes: 3,
            ..Default::default()
        },
    ));
    assert_eq!(a.read_u8().await.unwrap(), 1);
    assert_eq!(b.read_u8().await.unwrap(), 1);
    a.write_all(b"abcx").await.unwrap();
    let mut msg = [0; 3];
    b.read_exact(&mut msg).await.unwrap();
    assert_eq!(&msg, b"abc");
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::QuotaExceeded
    );
    let (_a, ra) = duplex(32);
    let (rb, _b) = duplex(32);
    assert_eq!(
        forward(
            ra,
            rb,
            Limits {
                idle: std::time::Duration::from_millis(10),
                ..Default::default()
            }
        )
        .await
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::TimedOut
    );
}
#[tokio::test]
async fn mismatched_relay_tenants_fail_end_to_end() {
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let (sa, mut ra) = duplex(2048);
    let (mut rb, sb) = duplex(2048);
    let relay = tokio::spawn(async move {
        let (x, y) = tokio::try_join!(read_circuit(&mut ra), read_circuit(&mut rb)).unwrap();
        assert_eq!(x, y);
        forward(ra, rb, Default::default()).await
    });
    let (x, y) = tokio::join!(
        connect(sa, [1; 16], Circuit([3; 16]), a, pb),
        connect(sb, [2; 16], Circuit([3; 16]), b, pa)
    );
    assert!(x.is_err() || y.is_err());
    drop(x);
    drop(y);
    let _ = relay.await.unwrap();
}

#[tokio::test]
async fn slow_reader_backpressures_and_resumes_without_loss() {
    use tokio::time::{Duration, timeout};
    let (mut source, left) = duplex(64);
    let (right, mut sink) = duplex(64);
    let forwarder = tokio::spawn(forward(left, right, Default::default()));
    assert_eq!(source.read_u8().await.unwrap(), 1);
    assert_eq!(sink.read_u8().await.unwrap(), 1);
    let data = vec![0x17; 32768];
    let mut send = Box::pin(source.write_all(&data));
    assert!(timeout(Duration::from_millis(20), &mut send).await.is_err());
    let mut copy = vec![0; data.len()];
    let (sent, received) = tokio::join!(send, sink.read_exact(&mut copy));
    sent.unwrap();
    received.unwrap();
    assert_eq!(data, copy);
    drop(source);
    forwarder.await.unwrap().unwrap();
}
