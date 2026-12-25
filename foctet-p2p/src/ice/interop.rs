//! Optional independent ICE wire tests. The Python peer uses only loopback.
use super::*;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};

#[test]
fn rfc8839_foundations_preserve_identity() {
    let fields = "1 UDP 2130706431 127.0.0.1 5000 typ host";
    let parse = |f| parse_candidate(&format!("a=candidate:{f} {fields}"));
    assert_ne!(
        parse("a/b").unwrap().foundation,
        parse("a+b").unwrap().foundation
    );
    assert!(parse("a-b").is_err());
    assert!(parse("é").is_err());
}

#[tokio::test]
#[ignore = "requires FOCTET_ICE_PYTHON with aioice 0.10.2"]
async fn aioice_interoperability() {
    for (local_controls, python_controls) in
        [(true, false), (false, true), (true, true), (false, false)]
    {
        timeout(
            Duration::from_secs(50),
            exchange(local_controls, python_controls),
        )
        .await
        .unwrap();
    }
}

async fn exchange(local_controls: bool, python_controls: bool) {
    let mut a = IdentityKeyPair::generate();
    let mut b = IdentityKeyPair::generate();
    if (a.public_key() < b.public_key()) != local_controls {
        std::mem::swap(&mut a, &mut b);
    }
    let audience = a.public_key();
    let ex = Exchange::new([11; 16]).unwrap();
    let gathering = Gathering::new(
        vec![UdpSocket::bind("127.0.0.1:0").await.unwrap()],
        &[],
        ex,
        a,
        PeerIdentity::new(b.public_key()),
    )
    .await
    .unwrap();
    let mut child = tokio::process::Command::new(
        std::env::var_os("FOCTET_ICE_PYTHON").expect("set FOCTET_ICE_PYTHON"),
    )
    .arg(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ice_peer.py"
    ))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    let local = serde_json::json!({
        "controlling":python_controls,
        "ufrag":gathering.credentials.ufrag,
        "password":gathering.credentials.passwd,
        "candidates":gathering.candidates.iter().map(Candidate::to_sdp_string).collect::<Vec<_>>(),
    });
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{local}\n").as_bytes())
        .await
        .unwrap();
    let input = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .next_line()
        .await
        .unwrap()
        .expect("Python ICE offer");
    let params: IceParameters = serde_json::from_str(&input).unwrap();
    let addresses = params
        .candidates
        .iter()
        .map(|s| s.parse::<Candidate>().unwrap().address)
        .collect();
    let offer = sign_offer(
        Offer {
            transport: Transport::Ice,
            audience,
            exchange: ex,
            expires: now().unwrap() + 120,
            ice: Some(params),
            addresses,
        },
        &b,
    )
    .unwrap();
    let (socket, _, _driver) = gathering
        .nominate(&offer, |addr| addr.ip().is_loopback())
        .await
        .unwrap();
    if local_controls && !python_controls {
        // An independent responder must sustain consent beyond the first expiry.
        tokio::time::sleep(Duration::from_secs(32)).await;
    }
    socket.socket.writable().await.unwrap();
    exchange_datagrams(socket).await;
    assert!(child.wait().await.unwrap().success());
}

#[cfg(feature = "ice-quion")]
async fn exchange_datagrams(socket: socket::NominatedSocket) {
    use quion::PacketIo;
    let remote = socket.remote;
    let path = quion_path::Path::new(socket);
    path.try_send(remote, b"ping").unwrap();
    std::future::poll_fn(|cx| path.poll_readable(cx)).await;
    let (reply, source) = path.try_recv().unwrap().unwrap();
    assert_eq!(source, remote);
    assert_eq!(reply, b"pong");
}

#[cfg(not(feature = "ice-quion"))]
async fn exchange_datagrams(socket: socket::NominatedSocket) {
    use quinn::AsyncUdpSocket as _;
    use std::io::IoSliceMut;
    socket
        .try_send(&quinn::udp::Transmit {
            destination: socket.remote,
            ecn: None,
            contents: b"ping",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    let mut buffer = [0; 32];
    let mut meta = [quinn::udp::RecvMeta::default()];
    std::future::poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut meta))
        .await
        .unwrap();
    assert_eq!(&buffer[..meta[0].len], b"pong");
}
