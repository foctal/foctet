//! Local TCP only. No result from this executable qualifies a radio.
use foctet_core::{AuthenticatedPeer, IdentityKeyPair, PeerIdentity};
use foctet_wifi::*;
use futures_lite::{
    future::{block_on, zip},
    io,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count = std::env::args()
        .nth(1)
        .unwrap_or("67108864".into())
        .parse::<u64>()?;
    let cap = std::env::args()
        .nth(2)
        .unwrap_or("65536".into())
        .parse::<usize>()?;
    let a = IdentityKeyPair::try_generate()?;
    let b = IdentityKeyPair::try_generate()?;
    let (pa, pb) = (
        AuthenticatedPeer::new(a.public_key()),
        AuthenticatedPeer::new(b.public_key()),
    );
    let pins = |key, peer: AuthenticatedPeer| {
        PinnedWifiAuth::new(
            key,
            PeerIdentity::new(peer.identity_public_key()),
            bulk::PROTOCOL,
        )
    };
    let (sa, sb) = (pins(a, pb)?, pins(b, pa)?);
    block_on(async {
        let method = HostMethod::AndroidLohs;
        let mut cfg = HostConfig::new(method);
        cfg.link.max_payload = cap;
        let mut l = testing::loopback().host(cfg, sa).await?;
        let r = Request::new(&sb, pa, &[method])?;
        let bytes = l.take_offer(pb, &r.encode())?;
        let o = r.import(pa, &bytes)?;
        let (x, y) = zip(
            l.accept(pb, &o.receipt()),
            testing::loopback().join(o, cfg.link, sb),
        )
        .await;
        let (mut x, mut y) = (x?, y?);
        for _ in 0..2 {
            let (s, r) = zip(
                bulk::send(&mut x, &mut io::repeat(90), count),
                bulk::receive(&mut y, &mut io::sink(), count),
            )
            .await;
            println!(
                "loopback bytes {count} cap {cap} sender {:?} Mbps receiver {:?} Mbps peak block {}",
                s?.mbps(),
                r?.mbps(),
                y.stats().peak_block
            );
            std::mem::swap(&mut x, &mut y);
        }
        let (a, b) = zip(x.close(), y.close()).await;
        a?;
        b?;
        Ok(())
    })
}
