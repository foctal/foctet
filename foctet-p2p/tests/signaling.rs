#![cfg(feature = "signaling-server")]
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_p2p::{Exchange, advertise, candidates, rendezvous};
use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};
use tokio::net::TcpStream;
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
async fn real_pinned_rendezvous() {
    let dir = tempfile::tempdir().unwrap();
    let server = IdentityKeyPair::generate();
    let a = IdentityKeyPair::generate();
    let b = IdentityKeyPair::generate();
    let pa = PeerIdentity::new(a.public_key());
    let pb = PeerIdentity::new(b.public_key());
    let ps = PeerIdentity::new(server.public_key());
    fs::write(
        dir.path().join("seed"),
        server.expose_secret_key_bytes().as_slice(),
    )
    .unwrap();
    let mut p = Server(
        Command::new(env!("CARGO_BIN_EXE_foctet-signald"))
            .current_dir(dir.path())
            .args([
                "127.0.0.1:0",
                "seed",
                &hex::encode(pa.public_key),
                &hex::encode(pb.public_key),
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    let mut log = BufReader::new(p.0.stderr.take().unwrap());
    log.read_line(&mut line).unwrap();
    let addr = line
        .split_whitespace()
        .find_map(|s| s.strip_prefix("address="))
        .unwrap();
    let ex = Exchange::new([0; 16]).unwrap();
    let sa = TcpStream::connect(addr).await.unwrap();
    let sb = TcpStream::connect(addr).await.unwrap();
    let aa = sa.local_addr().unwrap();
    let ab = sb.local_addr().unwrap();
    let (oa, ob) = tokio::try_join!(
        rendezvous(sa, a.clone(), ps, |seen| advertise(ex, &a, pb, &[seen])),
        rendezvous(sb, b.clone(), ps, |seen| advertise(ex, &b, pa, &[seen]))
    )
    .unwrap();
    assert_eq!(candidates(&oa, ex, pb, pa.public_key).unwrap(), [ab]);
    assert_eq!(candidates(&ob, ex, pa, pb.public_key).unwrap(), [aa]);
}
